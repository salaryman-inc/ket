//! Integration tests for Issue #167 in `ket-daemon` and `ket-lang`:
//! - Granular read capability enforcement across `ket_read`, `ket_explore`, `ket_status`,
//!   `ket_diff`, `ket_story`, and Web Review UI APIs.
//! - `BodyOnly` confidentiality mode with automatic contract-stub lens projection (`.d.ts`,
//!   `.pyi`, Rust `unimplemented!()`), clean caller verification/landing without exposing bodies,
//!   and transparent decryption for authorized principals holding the scope DEK.
//! - `OpaqueScope` confidentiality mode hiding names/paths/contracts/bodies with zero-key
//!   offline `ket fsck` verification.
//! - Secret injection guard, shared verification cache bypass, and diagnostic secret scrubbing.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    ConfidentialityMode, Contract, NodeKind, SecretValueKind, SemanticGraph, SemanticNode,
    VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use ket_crypto::{
    sign_cert, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    init_ket_workspace_in, open_lens_for_actor, sign_read_args, KetHttpDaemon, KetWorkspaceServer,
    McpProfile, SetSecretRequest,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

fn signed_call(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, key).unwrap());
    ws.call_tool(tool, &args).unwrap()
}

fn http_get_with_headers(daemon: &KetHttpDaemon, path: &str, extra_headers: &[(&str, &str)]) -> (u16, String) {
    let host_port = daemon.addr.strip_prefix("http://").unwrap();
    let mut s = TcpStream::connect(host_port).unwrap();
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
        daemon.token()
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[test]
fn read_capabilities_enforced_across_tools_and_web_review_ui() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("public_api.ts"),
        "export function greet(name: string): string {\n  return `hi ${name}`;\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("internal_billing.ts"),
        "export function secretMargin(x: number): number {\n  return x * 99;\n}\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["public_api".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    let land_pub = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "alice",
            "symbol": "public_api::greet",
            "goalId": "goal-read-acl",
            "intent": "Update public greeting",
            "code": "export function greet(name: string): string { return `hello ${name}`; }"
        }),
        &alice_kp,
    );
    assert_eq!(land_pub["ok"], true, "{land_pub}");

    let land_priv = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "alice",
            "symbol": "internal_billing::secretMargin",
            "goalId": "goal-read-acl",
            "intent": "Adjust internal billing formula",
            "code": "export function secretMargin(x: number): number { return x * 123; }"
        }),
        &alice_kp,
    );
    assert_eq!(land_priv["ok"], true, "{land_priv}");

    let read_allowed = ws
        .call_tool(
            "ket_read",
            &sign_read_args(&bob_kp, json!({ "symbol": "public_api::greet" }), None).unwrap(),
        )
        .unwrap();
    assert_eq!(read_allowed["ok"], true, "{read_allowed}");
    assert!(read_allowed["code"].as_str().unwrap().contains("hello"));

    let read_denied = ws
        .call_tool(
            "ket_read",
            &sign_read_args(
                &bob_kp,
                json!({ "symbol": "internal_billing::secretMargin" }),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(read_denied["ok"], false, "{read_denied}");
    assert_eq!(read_denied["status"], "security_rejected");
    assert_eq!(read_denied["reason"], "read_module_denied");

    for tool in ["ket_status", "ket_explore"] {
        let out = ws
            .call_tool(tool, &json!({ "actorId": "bob" }))
            .unwrap();
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["filtered"], true);
        let nodes = out["nodes"].as_array().unwrap();
        assert!(nodes.iter().any(|n| n["module"] == "public_api"));
        assert!(!nodes.iter().any(|n| n["module"] == "internal_billing"));
    }

    let diff_bob = ws
        .call_tool(
            "ket_diff",
            &json!({ "actorId": "bob", "fromFrontier": "F0" }),
        )
        .unwrap();
    assert_eq!(diff_bob["ok"], true, "{diff_bob}");
    assert_eq!(diff_bob["filtered"], true);
    let changes = diff_bob["changes"].as_array().unwrap();
    assert!(changes.iter().any(|c| c["module"] == "public_api"));
    assert!(!changes.iter().any(|c| c["module"] == "internal_billing"));

    let story_bob = ws
        .call_tool(
            "ket_story",
            &json!({ "actorId": "bob", "goalId": "goal-read-acl" }),
        )
        .unwrap();
    assert_eq!(story_bob["ok"], true, "{story_bob}");
    assert_eq!(story_bob["filtered"], true);
    let story_entries = story_bob["entries"].as_array().unwrap();
    assert_eq!(story_entries.len(), 1);
    assert!(story_entries[0]["summary"]
        .as_str()
        .unwrap()
        .contains("public greeting"));

    let ca = ActorKeyPair::generate("ca").unwrap();
    ws.add_trusted_ca(&ca);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bob_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "bob-cert-read".to_string(),
            actor_id: "bob".to_string(),
            issuer_id: ca.actor_id.clone(),
            not_before: now - 10,
            not_after: now + 600,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: bob_kp.public_key_b64.clone(),
            scope: Some(CertScope {
                allowed_read_modules: vec!["public_api".to_string()],
                allowed_secret_scopes: vec![],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let bob_cert_b64 = B64.encode(serde_json::to_vec(&bob_cert).unwrap());

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_auth(shared, 0, None).unwrap();

    let (st, body) = http_get_with_headers(&daemon, "/api/ui/state?actorId=bob", &[]);
    assert_eq!(st, 200, "{body}");
    let ui_state: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ui_state["filtered"], true);
    let ui_nodes = ui_state["nodes"].as_array().unwrap();
    assert!(ui_nodes.iter().any(|n| n["module"] == "public_api"));
    assert!(!ui_nodes.iter().any(|n| n["module"] == "internal_billing"));

    let (st_hdr, body_hdr) = http_get_with_headers(
        &daemon,
        "/api/ui/story/goal-read-acl",
        &[("x-ket-actor", "bob"), ("x-ket-cert", &bob_cert_b64)],
    );
    assert_eq!(st_hdr, 200, "{body_hdr}");
    let ui_story: Value = serde_json::from_str(&body_hdr).unwrap();
    assert_eq!(ui_story["entries"].as_array().unwrap().len(), 1);

    let (st_unknown, _) = http_get_with_headers(&daemon, "/api/ui/state?actorId=ghost", &[]);
    assert_eq!(st_unknown, 403);

    daemon.stop();
}

#[test]
fn body_only_contract_stubs_project_for_ts_python_rust_and_allow_caller_edits() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("secret_pricing.ts"),
        "export function computeMargin(cents: number): number {\n  return Math.floor(cents * 0.421337);\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("checkout.ts"),
        "import { computeMargin } from \"./secret_pricing.ts\";\n\nexport function checkoutTotal(cents: number): number {\n  return cents + computeMargin(cents);\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("secret_py.py"),
        "def secret_discount(amount: int) -> int:\n    return amount - 777123999\n",
    )
    .unwrap();
    fs::write(
        src.path().join("caller_py.py"),
        "from secret_py import secret_discount\n\ndef apply_discount(amount: int) -> int:\n    return secret_discount(amount)\n",
    )
    .unwrap();
    fs::write(
        src.path().join("secret_rs.rs"),
        "pub fn secret_fee(x: u64) -> u64 {\n    x + 987654\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("caller_rs.rs"),
        "pub fn total_with_fee(x: u64) -> u64 {\n    secret_fee(x)\n}\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let agent_kp = ActorKeyPair::generate("agent-caller").unwrap();
    ws.register_public_key_agent(
        "agent-caller",
        &agent_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["*".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    for module in ["secret_pricing", "secret_py", "secret_rs"] {
        let rep = ws
            .set_module_confidentiality(
                "code/proprietary",
                module,
                ConfidentialityMode::BodyOnly,
                Some(&alice_kp),
                Some(&alice_enc),
                None,
            )
            .unwrap();
        assert_eq!(rep.mode, ConfidentialityMode::BodyOnly);
        assert!(!rep.encrypted_node_ids.is_empty());
    }

    for node in ws.repo.graph.nodes.values() {
        assert!(!node.body.contains("0.421337"), "node {} leaked ts body", node.id);
        assert!(!node.body.contains("777123999"), "node {} leaked py body", node.id);
        assert!(!node.body.contains("987654"), "node {} leaked rs body", node.id);
    }

    let read_stub = ws
        .call_tool(
            "ket_read",
            &sign_read_args(
                &agent_kp,
                json!({ "symbol": "secret_pricing::computeMargin" }),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(read_stub["ok"], true, "{read_stub}");
    assert_eq!(read_stub["redacted"], true);
    assert_eq!(read_stub["confidentialityMode"], "body_only");
    let stub_code = read_stub["code"].as_str().unwrap();
    assert!(stub_code.contains("computeMargin"), "{stub_code}");
    assert!(!stub_code.contains("0.421337"), "{stub_code}");

    let unauthorized_lens = tempdir().unwrap();
    let agent_policy = ws.effective_actor_policy("agent-caller").unwrap();
    open_lens_for_actor(&ws, unauthorized_lens.path(), &agent_policy, None).unwrap();

    let dts_path = unauthorized_lens.path().join("secret_pricing.d.ts");
    assert!(dts_path.exists(), "expected .d.ts contract stub in unauthorized lens");
    let dts_text = fs::read_to_string(&dts_path).unwrap();
    assert!(dts_text.contains("declare function computeMargin"), "{dts_text}");
    assert!(!dts_text.contains("0.421337"), "{dts_text}");

    let pyi_path = unauthorized_lens.path().join("secret_py.pyi");
    assert!(pyi_path.exists(), "expected .pyi contract stub in unauthorized lens");
    let pyi_text = fs::read_to_string(&pyi_path).unwrap();
    assert!(pyi_text.contains("def secret_discount"), "{pyi_text}");
    assert!(pyi_text.contains("..."), "{pyi_text}");
    assert!(!pyi_text.contains("777123999"), "{pyi_text}");

    let rs_stub_path = unauthorized_lens.path().join("secret_rs.rs");
    assert!(rs_stub_path.exists(), "expected Rust stub in unauthorized lens");
    let rs_stub_text = fs::read_to_string(&rs_stub_path).unwrap();
    assert!(rs_stub_text.contains("pub fn secret_fee"), "{rs_stub_text}");
    assert!(rs_stub_text.contains("unimplemented!"), "{rs_stub_text}");
    assert!(!rs_stub_text.contains("987654"), "{rs_stub_text}");

    let check_caller = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-caller",
                "symbol": "checkout::checkoutTotal",
                "code": "export function checkoutTotal(cents: number): number { return cents + computeMargin(cents) + 5; }"
            }),
        )
        .unwrap();
    assert_eq!(check_caller["ok"], true, "{check_caller}");

    let land_caller = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-caller",
            "symbol": "checkout::checkoutTotal",
            "intent": "Add flat handling fee on top of encrypted margin helper",
            "code": "export function checkoutTotal(cents: number): number { return cents + computeMargin(cents) + 5; }"
        }),
        &agent_kp,
    );
    assert_eq!(land_caller["ok"], true, "{land_caller}");

    let edit_encrypted_denied = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-caller",
                "symbol": "secret_pricing::computeMargin",
                "prepareOnly": true,
                "code": "export function computeMargin(cents: number): number { return 0; }"
            }),
        )
        .unwrap();
    assert_eq!(edit_encrypted_denied["ok"], false);
    assert_eq!(edit_encrypted_denied["status"], "security_rejected");

    let authorized_lens = tempdir().unwrap();
    let alice_policy = ws.effective_actor_policy("alice").unwrap();
    open_lens_for_actor(&ws, authorized_lens.path(), &alice_policy, Some(&alice_enc)).unwrap();

    let full_ts = fs::read_to_string(authorized_lens.path().join("secret_pricing.ts")).unwrap();
    assert!(full_ts.contains("0.421337"), "{full_ts}");
    let full_py = fs::read_to_string(authorized_lens.path().join("secret_py.py")).unwrap();
    assert!(full_py.contains("777123999"), "{full_py}");
    let full_rust_src = fs::read_to_string(authorized_lens.path().join("secret_rs.rs")).unwrap();
    assert!(full_rust_src.contains("987654"), "{full_rust_src}");

    let py_nodes: Vec<_> = ws
        .repo
        .graph
        .nodes
        .values()
        .filter(|n| n.language == "py")
        .cloned()
        .collect();
    let py_graph = SemanticGraph::new(py_nodes);
    let py_proj = ws.registry.get_adapter("py").unwrap().project(&py_graph).unwrap();
    assert!(py_proj.iter().any(|m| m.file_path.as_deref() == Some("secret_py.pyi")));
    assert!(py_proj.iter().any(|m| m.file_path.as_deref() == Some("caller_py.py")));
}

#[test]
fn opaque_scope_hides_names_paths_contracts_and_passes_zero_key_fsck() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("public_api.ts"),
        "export function ping(): string { return 'pong'; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let peer_kp = ActorKeyPair::generate("peer").unwrap();
    ws.register_public_key_agent("peer", &peer_kp.public_key_b64, CapabilityPolicy::default());

    let stealth_node = SemanticNode {
        id: "fn_stealth_secretKernel".to_string(),
        kind: NodeKind::Function,
        module: "stealth_project".into(),
        name: "secretKernel".to_string(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("stealth/kernel.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function secretKernel(seed: number): number".to_string(),
            behavior_tags: vec!["classified".to_string()],
            signature_spans: vec![],
        },
        body: "export function secretKernel(seed: number): number { return seed * 31337; }"
            .to_string(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };

    let rep = ws
        .add_confidential_node(
            "code/stealth",
            &stealth_node,
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap();
    assert_eq!(rep.mode, ConfidentialityMode::OpaqueScope);
    let opaque_node_id = rep.encrypted_node_ids[0].clone();

    let stored_json = serde_json::to_string(&ws.repo.graph).unwrap();
    assert!(!stored_json.contains("secretKernel"));
    assert!(!stored_json.contains("stealth_project"));
    assert!(!stored_json.contains("stealth/kernel.ts"));
    assert!(!stored_json.contains("31337"));

    let peer_status = ws
        .call_tool("ket_status", &json!({ "actorId": "peer" }))
        .unwrap();
    assert_eq!(peer_status["ok"], true);
    let peer_status_str = peer_status.to_string();
    assert!(!peer_status_str.contains(&opaque_node_id));
    assert!(!peer_status_str.contains("secretKernel"));

    let peer_read = ws
        .call_tool(
            "ket_read",
            &sign_read_args(&peer_kp, json!({ "nodeId": opaque_node_id }), None).unwrap(),
        )
        .unwrap();
    assert_eq!(peer_read["ok"], false);
    assert_eq!(peer_read["reason"], "opaque_scope_read_denied");

    let peer_lens = tempdir().unwrap();
    let peer_policy = ws.effective_actor_policy("peer").unwrap();
    open_lens_for_actor(&ws, peer_lens.path(), &peer_policy, None).unwrap();
    assert!(!peer_lens.path().join("stealth/kernel.ts").exists());

    let alice_lens = tempdir().unwrap();
    let alice_policy = ws.effective_actor_policy("alice").unwrap();
    open_lens_for_actor(&ws, alice_lens.path(), &alice_policy, Some(&alice_enc)).unwrap();
    let restored = fs::read_to_string(alice_lens.path().join("stealth/kernel.ts")).unwrap();
    assert!(restored.contains("secretKernel"));
    assert!(restored.contains("31337"));

    ws.persist_all().unwrap();
    let fsck_report = fsck(store.path(), false, None).unwrap();
    assert!(fsck_report.contains("OK") || fsck_report.contains("ok"), "{fsck_report}");
}

#[test]
fn verification_enforces_secret_injection_guard_cache_bypass_and_diagnostic_scrubbing() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("app.ts"),
        "export function run(): number { return 42; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let secret_plaintext = "sk_live_SUPER_SECRET_9911223344";
    let secret_b64 = B64.encode(secret_plaintext.as_bytes());
    ws.set_secret(
        SetSecretRequest {
            key_name: "STRIPE_LIVE_KEY".to_string(),
            env_name: "prod".to_string(),
            scope_id: "secrets/prod".to_string(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: secret_plaintext.as_bytes().to_vec(),
            description: None,
            required_envs: vec!["prod".to_string()],
            default_value: None,
            client_exposed: false,
            rotation_ttl_secs: None,
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    let agent_kp = ActorKeyPair::generate("untrusted-agent").unwrap();
    ws.enroll_actor(&agent_kp, ActorRole::Agent).unwrap();
    let agent_enc = ActorEncryptionKeyPair::generate_bound(&agent_kp).unwrap();

    let denied_inject = ws
        .verify_for_actor(
            &ws.repo.graph,
            &[],
            "untrusted-agent",
            None,
            Some("prod"),
            Some(&agent_enc),
            true,
        )
        .unwrap_err();
    assert!(denied_inject.contains("security_rejected"), "{denied_inject}");

    let check_denied = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "untrusted-agent",
                "symbol": "app::run",
                "code": "export function run(): number { return 43; }",
                "injectSecrets": true
            }),
        )
        .unwrap();
    assert_eq!(check_denied["ok"], false, "{check_denied}");
    assert_eq!(check_denied["reason"], "secret_injection_denied");

    let leaked_plain = secret_plaintext.to_string();
    let leaked_b64 = secret_b64.clone();
    ws.set_custom_verifier(Some(Arc::new(move |_graph, _witnesses| VerificationResult {
        ok: false,
        type_errors: vec![format!("compiler diagnostic leaked {leaked_plain}")],
        witness_results: vec![WitnessResult {
            witness_id: "w_leak".to_string(),
            description: format!("TOKEN={leaked_plain}"),
            passed: false,
            error: Some(format!("stderr leaked {leaked_plain} and b64 {leaked_b64}")),
            sandbox: None,
            counterexample: None,
        }],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));

    let bypass_before = ws.verification_cache.stats().bypassed_non_deterministic;
    let res = ws
        .verify_for_actor(
            &ws.repo.graph,
            &[Witness {
                id: "w_leak".to_string(),
                description: "test witness".to_string(),
                target_nodes: vec!["fn_app_run".to_string()],
                code: "assert(true)".to_string(),
            }],
            "alice",
            None,
            Some("prod"),
            Some(&alice_enc),
            true,
        )
        .unwrap();

    assert_eq!(res.timings.cache_hits, 0);
    assert!(
        ws.verification_cache.stats().bypassed_non_deterministic > bypass_before,
        "secret-bearing verification run must bypass shared verification cache"
    );

    let serialized = serde_json::to_string(&res).unwrap();
    assert!(
        !serialized.contains(secret_plaintext),
        "plaintext secret leaked in diagnostics: {serialized}"
    );
    assert!(
        !serialized.contains(&secret_b64),
        "base64 secret leaked in diagnostics: {serialized}"
    );
    assert!(
        serialized.contains(ket_lang::SCRUBBED_SECRET_PLACEHOLDER),
        "expected scrubbed placeholder in diagnostics: {serialized}"
    );

    let res2 = ws
        .verify_for_actor(
            &ws.repo.graph,
            &[],
            "alice",
            None,
            Some("prod"),
            Some(&alice_enc),
            true,
        )
        .unwrap();
    assert_eq!(res2.timings.cache_hits, 0);
}
