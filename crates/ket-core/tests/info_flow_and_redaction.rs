//! Integration tests for Issue #170 in `ket-core`:
//! - Strict information-flow lattice (`Public < BodyOnly < OpaqueScope < PrivateLens`)
//! - Central `RedactionRegistry` across UTF-8, Base64, URL-encoded secrets, token patterns,
//!   and `OpaqueScope` / private-lens identifiers
//! - OTLP trace span and Prometheus metric redaction in `TelemetryCollector`

use ket_core::{
    validate_patch_info_flow, Assumption, CausalPatch, ConfidentialityEnvelope,
    ConfidentialityLevel, ConfidentialityMode, Contract, Edge, EdgeKind, EncryptedEnvValue,
    GraphOp, InfoFlowContext, InfoFlowViolationKind, NodeKind, OtlpSpanRecord, QueryKind,
    RedactionRegistry, SemanticGraph, SemanticNode, SpanBindingMode, SymbolRefTarget,
    SymbolSpanKind, SymbolSpanRef, TelemetryCollector, OPAQUE_SCOPE_LANGUAGE, OPAQUE_SCOPE_MODULE,
    REDACTED_OPAQUE_SCOPE_MARKER, REDACTED_SECRET_MARKER, SECRET_ENVELOPE_ALGORITHM,
};
use serde_json::json;
use std::collections::BTreeMap;

fn make_public_node(id: &str, module: &str, name: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "ts".into(),
        file_path: Some(format!("{module}.ts").into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}(): number"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: format!("export function {name}(): number {{ return 1; }}"),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn make_envelope(node_id: &str, scope_id: &str, mode: ConfidentialityMode) -> ConfidentialityEnvelope {
    ConfidentialityEnvelope {
        mode,
        scope_id: scope_id.to_string(),
        envelope: EncryptedEnvValue {
            version: 1,
            algorithm: SECRET_ENVELOPE_ALGORITHM.to_string(),
            workspace_id: "ws-1".to_string(),
            node_id: node_id.to_string(),
            patch_id: "p_0".to_string(),
            scope_id: scope_id.to_string(),
            dek_epoch: 1,
            contract_hash: "a".repeat(96),
            author: "alice".to_string(),
            nonce_b64: "bm9uY2UxMjM0NTY=".to_string(),
            ciphertext_b64: "Y2lwaGVydGV4dF9wYXlsb2FkXzEyMzQ1Njc4OTA=".to_string(),
            envelope_sha512: "b".repeat(128),
            signature: None,
            updated_at_unix: 1,
        },
    }
}

fn make_body_only_node(id: &str, module: &str, name: &str) -> SemanticNode {
    let mut node = make_public_node(id, module, name);
    let env = make_envelope(id, "code/proprietary", ConfidentialityMode::BodyOnly);
    node.body = env.canonical_body_json().unwrap();
    node.confidentiality = Some(Box::new(env));
    node
}

fn make_opaque_node(id: &str, scope_id: &str) -> SemanticNode {
    let env = make_envelope(id, scope_id, ConfidentialityMode::OpaqueScope);
    SemanticNode {
        id: id.to_string(),
        module: OPAQUE_SCOPE_MODULE.into(),
        kind: NodeKind::Statement,
        name: id.to_string(),
        language: OPAQUE_SCOPE_LANGUAGE.into(),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract::default(),
        body: env.canonical_body_json().unwrap(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: Some(Box::new(env)),
        source_layout: None,
    }
}

fn make_patch(intent: &str, assumes: Vec<Assumption>, mutates: Vec<GraphOp>) -> CausalPatch {
    CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: "p_test".to_string(),
        author: "alice".to_string(),
        intent: intent.to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes,
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

#[test]
fn information_flow_lattice_enforces_no_write_down_and_allows_body_only_contracts() {
    assert!(ConfidentialityLevel::Public < ConfidentialityLevel::BodyOnly);
    assert!(ConfidentialityLevel::BodyOnly < ConfidentialityLevel::OpaqueScope);
    assert!(ConfidentialityLevel::OpaqueScope < ConfidentialityLevel::PrivateLens);

    assert!(ConfidentialityLevel::Public.may_depend_on(ConfidentialityLevel::Public));
    assert!(ConfidentialityLevel::Public.may_depend_on(ConfidentialityLevel::BodyOnly));
    assert!(!ConfidentialityLevel::Public.may_depend_on(ConfidentialityLevel::OpaqueScope));
    assert!(!ConfidentialityLevel::Public.may_depend_on(ConfidentialityLevel::PrivateLens));
    assert!(ConfidentialityLevel::OpaqueScope.may_depend_on(ConfidentialityLevel::Public));
    assert!(ConfidentialityLevel::OpaqueScope.may_depend_on(ConfidentialityLevel::BodyOnly));
    assert!(!ConfidentialityLevel::OpaqueScope.may_depend_on(ConfidentialityLevel::PrivateLens));
    assert!(ConfidentialityLevel::PrivateLens.may_depend_on(ConfidentialityLevel::OpaqueScope));

    let pub_node = make_public_node("fn_public_api", "public_api", "greet");
    let body_only = make_body_only_node("fn_prop_margin", "prop", "computeMargin");
    let opaque = make_opaque_node("opaque_99887766", "code/stealth");
    let private_lens = make_opaque_node("private_lens_cve_42", "private_lens/cve");
    let graph = SemanticGraph::new([pub_node, body_only, opaque, private_lens]);

    let mut ctx = InfoFlowContext::default();
    ctx.restricted_file_paths
        .insert("stealth/kernel.ts".to_string());
    ctx.restricted_module_names
        .insert("stealth_project".to_string());

    let pub_to_body_only = make_patch(
        "Call BodyOnly contract stub fn_prop_margin",
        vec![Assumption::Contract {
            node_id: "fn_prop_margin".to_string(),
            expected_contract_hash: "h".to_string(),
            expected_summary: "export function computeMargin(): number".to_string(),
        }],
        vec![GraphOp::MutateBody {
            node_id: "fn_public_api".to_string(),
            new_body: "export function greet(): number { return computeMargin(); }".to_string(),
            new_edges: vec![Edge {
                to: "fn_prop_margin".into(),
                kind: EdgeKind::Calls,
            }],
            new_symbol_spans: Some(vec![SymbolSpanRef {
                start: 43,
                end: 56,
                target: SymbolRefTarget::Node {
                    node_id: "fn_prop_margin".into(),
                },
                kind: SymbolSpanKind::Reference,
                binding_mode: SpanBindingMode::Direct,
            }]),
            new_blob_ref: None,
        }],
    );
    assert!(validate_patch_info_flow(&graph, &pub_to_body_only, Some(&ctx)).is_ok());

    let opaque_to_pub = make_patch(
        "Update opaque node depending on public api",
        vec![],
        vec![GraphOp::MutateBody {
            node_id: "opaque_99887766".to_string(),
            new_body: make_envelope(
                "opaque_99887766",
                "code/stealth",
                ConfidentialityMode::OpaqueScope,
            )
            .canonical_body_json()
            .unwrap(),
            new_edges: vec![Edge {
                to: "fn_public_api".into(),
                kind: EdgeKind::Calls,
            }],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
    );
    assert!(validate_patch_info_flow(&graph, &opaque_to_pub, Some(&ctx)).is_ok());

    let edge_leak = make_patch(
        "Update public api",
        vec![],
        vec![GraphOp::MutateBody {
            node_id: "fn_public_api".to_string(),
            new_body: "export function greet(): number { return 2; }".to_string(),
            new_edges: vec![Edge {
                to: "opaque_99887766".into(),
                kind: EdgeKind::Calls,
            }],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
    );
    let errs = validate_patch_info_flow(&graph, &edge_leak, Some(&ctx)).unwrap_err();
    assert!(errs
        .iter()
        .any(|v| v.kind == InfoFlowViolationKind::EdgeToRestrictedScope));

    let span_leak = make_patch(
        "Update public api",
        vec![],
        vec![GraphOp::ChangeContract {
            node_id: "fn_public_api".to_string(),
            new_contract: Contract {
                signature: "export function greet(): number".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![SymbolSpanRef {
                    start: 16,
                    end: 21,
                    target: SymbolRefTarget::Node {
                        node_id: "private_lens_cve_42".into(),
                    },
                    kind: SymbolSpanKind::TypeReference,
                    binding_mode: SpanBindingMode::Direct,
                }],
            },
            new_body: "export function greet(): number { return 3; }".to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
    );
    let errs = validate_patch_info_flow(&graph, &span_leak, Some(&ctx)).unwrap_err();
    assert!(errs
        .iter()
        .any(|v| v.kind == InfoFlowViolationKind::SpanRefToRestrictedScope));

    let assume_leak = make_patch(
        "Update public api",
        vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: OPAQUE_SCOPE_MODULE.to_string(),
            expected_node_ids: vec!["opaque_99887766".to_string()],
        }],
        vec![GraphOp::MutateBody {
            node_id: "fn_public_api".to_string(),
            new_body: "export function greet(): number { return 4; }".to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
    );
    let errs = validate_patch_info_flow(&graph, &assume_leak, Some(&ctx)).unwrap_err();
    assert!(errs
        .iter()
        .any(|v| v.kind == InfoFlowViolationKind::AssumptionOnRestrictedScope));

    let intent_leak = make_patch(
        "Wire public API to opaque_99887766 in stealth/kernel.ts",
        vec![],
        vec![GraphOp::MutateBody {
            node_id: "fn_public_api".to_string(),
            new_body: "export function greet(): number { return 5; }".to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
    );
    let errs = validate_patch_info_flow(&graph, &intent_leak, Some(&ctx)).unwrap_err();
    assert!(errs
        .iter()
        .any(|v| v.kind == InfoFlowViolationKind::IntentMentionsRestrictedScope));

    let opaque_to_private = make_patch(
        "Opaque node cannot depend on private lens",
        vec![],
        vec![GraphOp::MutateBody {
            node_id: "opaque_99887766".to_string(),
            new_body: make_envelope(
                "opaque_99887766",
                "code/stealth",
                ConfidentialityMode::OpaqueScope,
            )
            .canonical_body_json()
            .unwrap(),
            new_edges: vec![Edge {
                to: "private_lens_cve_42".into(),
                kind: EdgeKind::Calls,
            }],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
    );
    let errs = validate_patch_info_flow(&graph, &opaque_to_private, Some(&ctx)).unwrap_err();
    assert!(errs
        .iter()
        .any(|v| v.kind == InfoFlowViolationKind::EdgeToRestrictedScope));
}

#[test]
fn redaction_registry_and_telemetry_collector_scrub_all_encodings_and_opaque_identifiers() {
    let raw_secret = "s3cr3t/p@ss+val=99!";
    let url_encoded = "s3cr3t%2Fp%40ss%2Bval%3D99%21";
    let b64_secret = "czNjcjN0L3BAc3MrdmFsPTk5IQ==";
    let stripe_token = format!("{}{}", "sk_live_", "99887766554433221100aabbcc");

    let mut reg = RedactionRegistry::new();
    reg.register_secret_str(raw_secret);
    reg.register_opaque_node(
        "opaque_deadbeef1234",
        Some("stealth_core"),
        Some("secretKernel"),
        Some("stealth/kernel.ts"),
    );

    let input = format!(
        "raw={raw_secret} url={url_encoded} b64={b64_secret} tok={stripe_token} id=opaque_deadbeef1234 sym=secretKernel path=stealth/kernel.ts mod=stealth_core"
    );
    let scrubbed = reg.redact_text(&input);
    for forbidden in [
        raw_secret,
        url_encoded,
        b64_secret,
        stripe_token.as_str(),
        "opaque_deadbeef1234",
        "secretKernel",
        "stealth/kernel.ts",
        "stealth_core",
    ] {
        assert!(
            !scrubbed.contains(forbidden),
            "forbidden value '{forbidden}' leaked into scrubbed output: {scrubbed}"
        );
    }
    assert!(scrubbed.contains(REDACTED_SECRET_MARKER));
    assert!(scrubbed.contains(REDACTED_OPAQUE_SCOPE_MARKER));

    let mut val = json!({
        "stealth/kernel.ts": format!("token={raw_secret}"),
        "nested": [b64_secret, "secretKernel"]
    });
    reg.redact_json_value(&mut val);
    let val_str = val.to_string();
    assert!(!val_str.contains(raw_secret));
    assert!(!val_str.contains(b64_secret));
    assert!(!val_str.contains("stealth/kernel.ts"));
    assert!(!val_str.contains("secretKernel"));

    let collector = TelemetryCollector::new("ket-test");
    collector.apply_redaction_registry(&reg);
    let mut attrs = BTreeMap::new();
    attrs.insert("file.path".to_string(), "stealth/kernel.ts".to_string());
    attrs.insert("error.detail".to_string(), format!("failed with {raw_secret} and {stripe_token}"));
    collector.record_span(OtlpSpanRecord {
        trace_id: "0".repeat(32),
        span_id: "1".repeat(16),
        parent_span_id: None,
        name: "verify secretKernel".to_string(),
        target: "ket.verify".to_string(),
        start_time_unix_nano: 100,
        end_time_unix_nano: 200,
        duration_ms: 1.0,
        attributes: attrs,
    });
    collector.record_security_denial(
        format!("denial_{raw_secret}"),
        "alice",
        format!("blocked stealth/kernel.ts with {url_encoded}"),
        Some("acme/stealth_core".to_string()),
    );
    collector.record_storage_usage("acme/stealth_core", 1024, 1, None);

    let otlp_str = collector.to_otlp_trace_json().to_string();
    let prom = collector.render_prometheus();
    for out in [&otlp_str, &prom] {
        for forbidden in [
            raw_secret,
            url_encoded,
            b64_secret,
            stripe_token.as_str(),
            "opaque_deadbeef1234",
            "secretKernel",
            "stealth/kernel.ts",
            "stealth_core",
        ] {
            assert!(
                !out.contains(forbidden),
                "forbidden value '{forbidden}' leaked into observability output: {out}"
            );
        }
    }
    assert!(otlp_str.contains(REDACTED_SECRET_MARKER));
    assert!(otlp_str.contains(REDACTED_OPAQUE_SCOPE_MARKER));
    assert!(prom.contains(REDACTED_OPAQUE_SCOPE_MARKER));
}
