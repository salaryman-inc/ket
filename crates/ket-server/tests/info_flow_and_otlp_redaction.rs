//! Integration tests for Issue #170 in `ket-server`:
//! - Server-side sync push rejects information-flow ("no write-down") violations.
//! - OTLP HTTP trace export and Prometheus `/v1/metrics` redact plaintext secrets and
//!   `OpaqueScope` identifiers end-to-end.

use ket_core::{
    ConfidentialityMode, Contract, Edge, EdgeKind, GraphOp, NodeKind, OtlpSpanRecord,
    RedactionRegistry, SemanticNode, TelemetryCollector, REDACTED_OPAQUE_SCOPE_MARKER,
    REDACTED_SECRET_MARKER,
};
use ket_crypto::{
    sign_cert, ActorEncryptionKeyPair, CapabilityPolicy, CertScope, OrgCapabilityPolicy,
    ShortLivedCert,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_server::{export_otlp_traces_http, KetServerConfig, KetServerHandle};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

#[test]
fn ket_server_sync_push_rejects_write_down_and_redacts_prometheus_metrics() {
    let srv_dir = tempdir().unwrap();
    let admin_token = "issue-170-admin-token";
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let ca_kp = cfg.ca_keys.clone();
    let mut server = KetServerHandle::start(cfg).unwrap();
    let base_url = server.addr.clone();
    let agent = http_agent();

    let org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    let create_org = agent
        .post(format!("{base_url}/v1/orgs"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme Corp",
            "policy": org_policy,
        }))
        .unwrap();
    assert_eq!(create_org.status().as_u16(), 201);

    let create_repo = agent
        .post(format!("{base_url}/v1/orgs/acme/repos"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": "app" }))
        .unwrap();
    assert_eq!(create_repo.status().as_u16(), 201);

    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();
    fs::write(
        src.path().join("public_api.ts"),
        "export function hello(): number { return 1; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.add_trusted_ca(&ca_kp);
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let enroll = agent
        .post(format!("{base_url}/v1/repos/acme/app/actors"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "alice",
            "publicKeyB64": alice_kp.public_key_b64,
            "policy": CapabilityPolicy::operator_full(),
        }))
        .unwrap();
    assert_eq!(enroll.status().as_u16(), 200);

    let now = unix_now();
    let alice_cert = sign_cert(
        &ca_kp,
        ShortLivedCert {
            cert_id: "cert-alice-170".to_string(),
            actor_id: "alice".to_string(),
            issuer_id: ca_kp.actor_id.clone(),
            not_before: now - 10,
            not_after: now + 600,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: alice_kp.public_key_b64.clone(),
            issuer_cert_id: None,
            scope: Some(CertScope {
                allowed_repos: vec!["acme/app".to_string()],
                allowed_tracks: vec!["*".to_string()],
                allowed_modules: vec!["*".to_string()],
                allowed_read_modules: vec!["*".to_string()],
                allowed_secret_scopes: vec!["*".to_string()],
                can_sync_remote: true,
                can_manage_scopes: true,
                can_rotate_deks: true,
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();

    let stealth_node = SemanticNode {
        id: "fn_stealth_srv".to_string(),
        kind: NodeKind::Function,
        module: "stealth_srv".into(),
        name: "secretSrvKernel".to_string(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("stealth/srv.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function secretSrvKernel(): number".to_string(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: "export function secretSrvKernel(): number { return 777; }".to_string(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };

    let opaque_id = ws
        .add_confidential_node(
            "code/stealth",
            &stealth_node,
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap()
        .encrypted_node_ids[0]
        .clone();
    ws.persist_all().unwrap();

    let repo_url = format!("{base_url}/v1/repos/acme/app");
    let auth = RemoteAuth {
        bearer_token: None,
        cert: Some(alice_cert),
        cert_key: Some(alice_kp.clone()),
        cert_chain: vec![],
    };

    remote::push_target(&ws, &repo_url, Some(&auth)).unwrap();

    let mut malicious_patch = ket_core::CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: "p_malicious_writedown".to_string(),
        author: "alice".to_string(),
        intent: format!("Write-down referencing {opaque_id}"),
        goal_id: None,
        base_frontier: ws.repo.frontier_id(),
        parents: ws.repo.tip_patch_ids_at(&ws.repo.frontier_id()),
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: "fn_public_api_hello".to_string(),
            new_body: "export function hello(): number { return 2; }".to_string(),
            new_edges: vec![Edge {
                to: opaque_id.as_str().into(),
                kind: EdgeKind::Calls,
            }],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(ket_core::Principal {
            actor_id: "alice".to_string(),
            actor_type: ket_core::ActorType::Human,
            delegated_by: "ket-operator".to_string(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };
    ket_crypto::sign_patch(&mut malicious_patch, &alice_kp).unwrap();
    ws.log.append(malicious_patch).unwrap();
    drop(ws);

    let ws_malicious =
        KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
            .unwrap()
            .with_key_home(home.path());
    ws_malicious.persist_all().unwrap();

    let err = remote::push_target(&ws_malicious, &repo_url, Some(&auth)).unwrap_err();
    assert!(
        err.contains("Information-flow violation") || err.contains("403"),
        "expected server to reject write-down push, got: {err}"
    );

    let mut prom_resp = agent
        .get(format!("{base_url}/v1/metrics?format=prometheus"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(prom_resp.status().as_u16(), 200);
    let prom_body = prom_resp.body_mut().read_to_string().unwrap();
    assert!(
        !prom_body.contains(&opaque_id),
        "Prometheus output leaked opaque node ID: {prom_body}"
    );
    assert!(prom_body.contains("information_flow_violation"));

    let mut json_resp = agent
        .get(format!("{base_url}/v1/metrics"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(json_resp.status().as_u16(), 200);
    let json_body = json_resp.body_mut().read_to_string().unwrap();
    assert!(
        !json_body.contains(&opaque_id),
        "JSON metrics/OTLP endpoint leaked opaque node ID: {json_body}"
    );

    server.stop();
}

#[test]
fn otlp_http_export_and_prometheus_redaction_strip_secrets_and_opaque_identifiers() {
    let collector = TelemetryCollector::new("ket-server-test");
    let raw_secret = "super_secret_otlp_token_987654";
    let mut reg = RedactionRegistry::new();
    reg.register_secret_str(raw_secret);
    reg.register_opaque_node(
        "opaque_aabbccddeeff",
        Some("stealth_otlp_mod"),
        Some("secretOtlpHandler"),
        Some("stealth/otlp_secret.ts"),
    );
    collector.apply_redaction_registry(&reg);

    let mut attrs = BTreeMap::new();
    attrs.insert("node.path".to_string(), "stealth/otlp_secret.ts".to_string());
    attrs.insert(
        "error".to_string(),
        format!("auth failed with {raw_secret} in secretOtlpHandler (opaque_aabbccddeeff)"),
    );
    collector.record_span(OtlpSpanRecord {
        trace_id: "a".repeat(32),
        span_id: "b".repeat(16),
        parent_span_id: None,
        name: "ket.sync stealth_otlp_mod::secretOtlpHandler".to_string(),
        target: "ket_server".to_string(),
        start_time_unix_nano: 1000,
        end_time_unix_nano: 2000,
        duration_ms: 1.0,
        attributes: attrs,
    });
    collector.record_security_denial(
        "information_flow_violation",
        "alice",
        format!("blocked {raw_secret} referencing stealth/otlp_secret.ts"),
        Some("acme/stealth_otlp_mod".to_string()),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let cap_clone = Arc::clone(&captured);
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_len: Option<usize> = None;
            let mut header_end: Option<usize> = None;
            loop {
                let n = stream.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                }
                if let (Some(h_end), Some(c_len)) = (header_end, content_len) {
                    if raw.len() >= h_end + c_len {
                        let body = String::from_utf8_lossy(&raw[h_end..h_end + c_len]).to_string();
                        *cap_clone.lock().unwrap() = body;
                        break;
                    }
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        }
    });

    let endpoint = format!("http://{addr}/v1/traces");
    export_otlp_traces_http(&collector, &endpoint).unwrap();
    handle.join().unwrap();

    let otlp_body = captured.lock().unwrap().clone();
    assert!(!otlp_body.is_empty());
    let prom_body = collector.render_prometheus();
    for payload in [&otlp_body, &prom_body] {
        for forbidden in [
            raw_secret,
            "opaque_aabbccddeeff",
            "stealth_otlp_mod",
            "secretOtlpHandler",
            "stealth/otlp_secret.ts",
        ] {
            assert!(
                !payload.contains(forbidden),
                "exported telemetry leaked '{forbidden}': {payload}"
            );
        }
    }
    assert!(otlp_body.contains(REDACTED_SECRET_MARKER));
    assert!(otlp_body.contains(REDACTED_OPAQUE_SCOPE_MARKER));
}
