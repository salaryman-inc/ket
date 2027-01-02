//! End-to-end tests for Issue #167 defense-in-depth read filtering on `ket-server`:
//! - Enforcing `allowed_read_modules` and `allowed_secret_scopes` across `/sync/pull`,
//!   `/sync/refs`, `/sync/objects`, `/mcp`, and `/events` (SSE).
//! - Serving public contract stubs (with zero ciphertext) for `BodyOnly` redacted modules.
//! - Suppressing `OpaqueScope` ciphertexts, paths, and SSE event payloads for unauthorized peers.
//! - Zero-key cryptographic verification of `BodyOnly` and `OpaqueScope` envelopes on sync push.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{ConfidentialityMode, Contract, GraphOp, NodeKind, SecretValueKind, SemanticNode};
use ket_crypto::{
    sign_cert, sign_cert_pop_request, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
    CertScope, OrgCapabilityPolicy, ShortLivedCert,
};
use ket_workspace::remote::{self, RemoteAuth, SyncRefsResponse};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile, SetSecretRequest};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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

fn apply_pop_headers<B>(
    mut req: ureq::RequestBuilder<B>,
    cert: &ShortLivedCert,
    key: &ActorKeyPair,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    nonce: &str,
) -> ureq::RequestBuilder<B> {
    let ts = unix_now();
    let sig = sign_cert_pop_request(key, cert, method, path_and_query, body, ts, nonce).unwrap();
    let cert_b64 = B64.encode(serde_json::to_vec(cert).unwrap());
    req = req
        .header("X-Ket-Cert", &cert_b64)
        .header("X-Ket-Cert-Timestamp", &ts.to_string())
        .header("X-Ket-Cert-Nonce", nonce)
        .header("X-Ket-Cert-Signature", &sig);
    req
}

fn open_workspace(dir: &Path) -> KetWorkspaceServer {
    let root = dir.join("project");
    let _ = fs::create_dir_all(&root);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

#[test]
fn ket_server_enforces_read_filtering_on_sync_mcp_and_sse() {
    let srv_dir = tempdir().unwrap();
    let admin_token = "issue-167-admin-token";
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
        .send_json(json!({ "repo": "vault" }))
        .unwrap();
    assert_eq!(create_repo.status().as_u16(), 201);

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("public_api.ts"),
        "export function publicGreet(): string { return 'hello'; }\n",
    )
    .unwrap();
    fs::write(
        root.join("internal_billing.ts"),
        "export function internalCalc(x: number): number { return x * 111; }\n",
    )
    .unwrap();
    fs::write(
        root.join("proprietary_algo.ts"),
        "export function secretFormula(x: number): number { return x * 424242; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = open_workspace(ws_dir.path());
    ws.add_trusted_ca(&ca_kp);

    ws.set_module_confidentiality(
        "code/proprietary",
        "proprietary_algo",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();

    ws.set_secret(
        SetSecretRequest {
            key_name: "PROD_API_KEY".to_string(),
            env_name: "prod".to_string(),
            scope_id: "secrets/prod".to_string(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: b"super_secret_prod_token_888".to_vec(),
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

    let stealth_node = SemanticNode {
        id: "fn_stealth_op".to_string(),
        kind: NodeKind::Function,
        module: "stealth_ops".into(),
        name: "hiddenKernel".to_string(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("stealth/hidden.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function hiddenKernel(n: number): number".to_string(),
            behavior_tags: vec!["classified".to_string()],
            signature_spans: vec![],
        },
        body: "export function hiddenKernel(n: number): number { return n + 99999; }".to_string(),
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
    let stealth_rep = ws
        .add_confidential_node(
            "code/stealth",
            &stealth_node,
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap();
    let opaque_node_id = stealth_rep.encrypted_node_ids[0].clone();
    ws.persist_all().unwrap();

    let enroll_alice = agent
        .post(format!("{base_url}/v1/repos/acme/vault/actors"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "alice",
            "publicKeyB64": alice_kp.public_key_b64,
            "policy": CapabilityPolicy::operator_full(),
        }))
        .unwrap();
    assert_eq!(enroll_alice.status().as_u16(), 200);

    let now = unix_now();
    let alice_cert = sign_cert(
        &ca_kp,
        ShortLivedCert {
            cert_id: "cert-alice-full".to_string(),
            actor_id: "alice".to_string(),
            issuer_id: ca_kp.actor_id.clone(),
            not_before: now - 10,
            not_after: now + 600,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: alice_kp.public_key_b64.clone(),
            issuer_cert_id: None,
            scope: Some(CertScope {
                allowed_repos: vec!["acme/vault".to_string()],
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

    let repo_url = format!("{base_url}/v1/repos/acme/vault");
    let alice_auth = RemoteAuth {
        bearer_token: None,
        cert: Some(alice_cert.clone()),
        cert_key: Some(alice_kp.clone()),
        cert_chain: vec![],
    };
    let push_res = remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    assert!(push_res.new_entries > 0);

    let create_draft = |ws: &mut KetWorkspaceServer| ws.create_private_lens(
        "ket-tenant-v1:acme/vault",
        &alice_kp,
        &[alice_enc.public_only()],
        &std::collections::BTreeMap::new(),
        ket_workspace::workspace::private_lens::PrivateDraft {
            name: "hidden-proposal-title".into(),
            intent: "confidential-rationale".into(),
            changes: vec![json!({"file":"public_api.ts","code":"export function publicGreet(): string { return 'private-replacement'; }"})],
        },
    );
    let Err(denial) = create_draft(&mut ws) else {
        panic!("opaque reads must prevent public edits");
    };
    assert!(denial.contains("information_flow_violation"), "{denial}");
    assert!(!denial.contains(&opaque_node_id));
    drop(ws);
    let mut ws = open_workspace(ws_dir.path());
    let private = create_draft(&mut ws).unwrap();
    remote::sync_private_lenses(&repo_url, &alice_auth, Some(&private)).unwrap();
    let assert_private_absent = |wire: &str| {
        for marker in [
            "hidden-proposal-title",
            "confidential-rationale",
            "private-replacement",
            &private.certificate.scope,
            private.tip().unwrap(),
            &private.revisions[0].ciphertext_b64,
        ] {
            assert!(!wire.contains(marker));
        }
    };

    let limited_kp = ActorKeyPair::generate("reader-limited").unwrap();
    let limited_cert = sign_cert(
        &ca_kp,
        ShortLivedCert {
            cert_id: "cert-reader-limited".to_string(),
            actor_id: "reader-limited".to_string(),
            issuer_id: ca_kp.actor_id.clone(),
            not_before: now - 10,
            not_after: now + 600,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: limited_kp.public_key_b64.clone(),
            issuer_cert_id: None,
            scope: Some(CertScope {
                allowed_repos: vec!["acme/vault".to_string()],
                allowed_tracks: vec!["*".to_string()],
                allowed_modules: vec!["public_api".to_string()],
                allowed_read_modules: vec![
                    "public_api".to_string(),
                    "proprietary_algo".to_string(),
                ],
                allowed_secret_scopes: vec![],
                can_sync_remote: true,
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();

    let pull_path = "/v1/repos/acme/vault/sync/pull";
    let mut limited_pull_resp = apply_pop_headers(
        agent.post(format!("{base_url}{pull_path}")),
        &limited_cert,
        &limited_kp,
        "POST",
        pull_path,
        b"{}",
        "nonce-pull-limited-1",
    )
    .header("Content-Type", "application/json")
    .send(b"{}")
    .unwrap();
    assert_eq!(limited_pull_resp.status().as_u16(), 200);
    let pull_wire = limited_pull_resp.body_mut().read_to_string().unwrap();
    assert_private_absent(&pull_wire);
    let limited_refs: SyncRefsResponse = serde_json::from_str(&pull_wire).unwrap();
    assert_eq!(limited_refs.filtered, Some(true));
    let filtered_nodes = limited_refs.filtered_nodes.as_ref().unwrap();
    assert!(filtered_nodes.iter().any(|n| n.module == "public_api"));
    assert!(!filtered_nodes
        .iter()
        .any(|n| n.module == "internal_billing"));
    assert!(!filtered_nodes.iter().any(|n| n.id == opaque_node_id));
    assert!(!filtered_nodes.iter().any(|n| n.kind.is_secret()));

    let prop_stub = filtered_nodes
        .iter()
        .find(|n| n.module == "proprietary_algo")
        .expect("BodyOnly proprietary_algo must be present as contract stub");
    assert!(
        prop_stub.confidentiality.is_none(),
        "ciphertext envelope must be stripped"
    );
    assert!(prop_stub.body.contains("secretFormula"));
    assert!(!prop_stub.body.contains("424242"));
    assert!(!prop_stub.body.contains("ciphertextB64"));

    let stubs = limited_refs.contract_stubs.as_ref().unwrap();
    assert!(stubs
        .iter()
        .any(|s| s.file_path.as_deref() == Some("proprietary_algo.d.ts")));

    let mut full_pull_resp = apply_pop_headers(
        agent.post(format!("{base_url}{pull_path}")),
        &alice_cert,
        &alice_kp,
        "POST",
        pull_path,
        b"{}",
        "nonce-pull-full-1",
    )
    .header("Content-Type", "application/json")
    .send(b"{}")
    .unwrap();
    assert_eq!(full_pull_resp.status().as_u16(), 200);
    let full_refs: SyncRefsResponse = full_pull_resp.body_mut().read_json().unwrap();
    assert_eq!(full_refs.filtered, None);
    let push1_seq = full_refs
        .event_seq
        .expect("sync/pull must include a consistent eventSeq cursor");
    assert!(push1_seq >= 1);
    let push1_cursor = push1_seq.to_string();
    let full_latest_hash = full_refs.inventory.as_ref().unwrap().latest.clone();

    let obj_path = format!("/v1/repos/acme/vault/sync/objects/{full_latest_hash}?ext=json");
    let blocked_obj = apply_pop_headers(
        agent.get(format!("{base_url}{obj_path}")),
        &limited_cert,
        &limited_kp,
        "GET",
        &obj_path,
        b"",
        "nonce-obj-blocked-1",
    )
    .call()
    .unwrap();
    assert_eq!(blocked_obj.status().as_u16(), 403);

    let artifact = b"private test artifact";
    let path = format!(
        "/v1/repos/acme/vault/plugins/{}",
        ket_lang::sha512_hex(artifact)
    );
    let url = format!("{base_url}{path}");
    let manager_token = server
        .manager
        .issue_tenant_token_with_options("acme", "vault", &alice_cert.actor_id, true, true, 300)
        .unwrap()
        .token;
    let upload = agent
        .put(&url)
        .header("Authorization", format!("Bearer {manager_token}"))
        .header("Ket-Redistribution", "permitted")
        .send(artifact)
        .unwrap();
    assert_eq!(upload.status().as_u16(), 200);
    for offset in [100_000, 200_000] {
        server
            .manager
            .run_repo_gc(
                "acme",
                "vault",
                &ket_server::ServerGcRequest {
                    grace_secs: Some(0),
                    now_unix: Some(unix_now() + offset),
                    ..ket_server::ServerGcRequest::default()
                },
            )
            .unwrap();
    }
    let blocked = apply_pop_headers(
        agent.get(&url),
        &limited_cert,
        &limited_kp,
        "GET",
        &path,
        b"",
        "nonce-private-plugin",
    )
    .call()
    .unwrap();
    assert_eq!(blocked.status().as_u16(), 403);
    let mut authorized = apply_pop_headers(
        agent.get(&url),
        &alice_cert,
        &alice_kp,
        "GET",
        &path,
        b"",
        "nonce-allowed-plugin",
    )
    .call()
    .unwrap();
    assert_eq!(authorized.body_mut().read_to_vec().unwrap(), artifact);
    let mcp_path = "/v1/repos/acme/vault/mcp";
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    })
    .to_string();
    let init_resp = apply_pop_headers(
        agent.post(format!("{base_url}{mcp_path}")),
        &limited_cert,
        &limited_kp,
        "POST",
        mcp_path,
        init_body.as_bytes(),
        "nonce-mcp-init-1",
    )
    .header("Content-Type", "application/json")
    .send(init_body.as_bytes())
    .unwrap();
    assert_eq!(init_resp.status().as_u16(), 200);
    let sid = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let mcp_call = |tool: &str, args: Value, nonce: &str| -> Value {
        let req_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        })
        .to_string();
        let mut resp = apply_pop_headers(
            agent.post(format!("{base_url}{mcp_path}")),
            &limited_cert,
            &limited_kp,
            "POST",
            mcp_path,
            req_body.as_bytes(),
            nonce,
        )
        .header("Content-Type", "application/json")
        .header("Mcp-Session-Id", &sid)
        .send(req_body.as_bytes())
        .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let rpc: Value = resp.body_mut().read_json().unwrap();
        serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    let read_pub = mcp_call(
        "ket_read",
        json!({ "symbol": "public_api::publicGreet" }),
        "nonce-mcp-pub",
    );
    assert!(read_pub["body"].as_str().unwrap().contains("hello"));

    let read_prop = mcp_call(
        "ket_read",
        json!({ "symbol": "proprietary_algo::secretFormula" }),
        "nonce-mcp-prop",
    );
    assert_eq!(read_prop["redacted"], true);
    assert_eq!(read_prop["confidentialityMode"], "body_only");
    assert!(read_prop["contractStub"]
        .as_str()
        .unwrap()
        .contains("secretFormula"));
    assert!(!read_prop.to_string().contains("424242"));
    assert!(!read_prop.to_string().contains("ciphertextB64"));

    let read_internal = mcp_call(
        "ket_read",
        json!({ "symbol": "internal_billing::internalCalc" }),
        "nonce-mcp-internal",
    );
    assert_eq!(read_internal["status"], "security_rejected");
    assert_eq!(read_internal["reason"], "read_module_denied");

    let read_opaque = mcp_call(
        "ket_read",
        json!({ "nodeId": opaque_node_id }),
        "nonce-mcp-opaque",
    );
    assert_eq!(read_opaque["status"], "security_rejected");
    assert_eq!(read_opaque["reason"], "opaque_scope_read_denied");

    let explore = mcp_call("ket_explore", json!({}), "nonce-mcp-explore");
    assert_eq!(explore["filtered"], true);
    let explore_str = explore.to_string();
    assert_private_absent(&explore_str);
    assert!(explore_str.contains("public_api"));
    assert!(explore_str.contains("proprietary_algo"));
    assert!(!explore_str.contains("internal_billing"));
    assert!(!explore_str.contains(&opaque_node_id));
    assert!(!explore_str.contains("PROD_API_KEY"));

    let open_sse = |cert: &ShortLivedCert,
                    key: &ActorKeyPair,
                    nonce: &str|
     -> BufReader<TcpStream> {
        let host_port = base_url.strip_prefix("http://").unwrap();
        let path = "/v1/repos/acme/vault/events";
        let ts = unix_now();
        let sig = sign_cert_pop_request(key, cert, "GET", path, b"", ts, nonce).unwrap();
        let cert_b64 = B64.encode(serde_json::to_vec(cert).unwrap());
        let mut stream = TcpStream::connect(host_port).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(600)))
            .unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nX-Ket-Cert: {cert_b64}\r\nX-Ket-Cert-Timestamp: {ts}\r\nX-Ket-Cert-Nonce: {nonce}\r\nX-Ket-Cert-Signature: {sig}\r\nAccept: text/event-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0);
            if line == "\r\n" {
                break;
            }
        }
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0);
            if line.starts_with("data:") {
                break;
            }
        }
        reader
    };

    let mut limited_sse = open_sse(&limited_cert, &limited_kp, "nonce-sse-limited");
    let mut full_sse = open_sse(&alice_cert, &alice_kp, "nonce-sse-full");

    let stealth_node_2 = SemanticNode {
        id: "fn_stealth_op2".to_string(),
        kind: NodeKind::Function,
        module: "stealth_ops".into(),
        name: "hiddenKernelTwo".to_string(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("stealth/hidden2.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function hiddenKernelTwo(): number".to_string(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: "export function hiddenKernelTwo(): number { return 77777; }".to_string(),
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
    ws.add_confidential_node(
        "code/stealth",
        &stealth_node_2,
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();

    let read_next_sse_event = |reader: &mut BufReader<TcpStream>| -> Option<String> {
        let mut buf = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return if buf.is_empty() { None } else { Some(buf) },
                Ok(_) => {
                    buf.push_str(&line);
                    if buf.contains("event: frontier.advanced") && line.starts_with("data:") {
                        return Some(buf);
                    }
                }
            }
        }
    };

    let full_got_opaque = read_next_sse_event(&mut full_sse);
    assert!(
        full_got_opaque
            .as_deref()
            .is_some_and(|s| s.contains("event: frontier.advanced")),
        "authorized SSE client must receive opaque frontier event: {full_got_opaque:?}"
    );
    let limited_got_opaque = read_next_sse_event(&mut limited_sse);
    assert!(
        limited_got_opaque
            .as_deref()
            .is_none_or(|s| !s.contains("event: frontier.advanced")),
        "unauthorized SSE client must NOT receive opaque-scope frontier event: {limited_got_opaque:?}"
    );

    let pub_node = ws
        .repo
        .graph
        .get_node("fn_public_api_publicGreet")
        .unwrap()
        .clone();
    let op = GraphOp::MutateBody {
        node_id: pub_node.id.clone(),
        new_body: "export function @{self}(): string { return 'hello v2'; }".to_string(),
        new_edges: pub_node.edges,
        new_symbol_spans: None,
        new_blob_ref: None,
    };
    ws.land_ops_patch_with_signer(
        "alice",
        "Update public greeting",
        ws.repo.frontier_id(),
        vec![],
        vec![op],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();

    let path = format!(
        "/v1/repos/acme/vault/diff?from=F0&to={}",
        ws.repo.frontier_id()
    );
    let diff: Value = apply_pop_headers(
        agent.get(format!("{base_url}{path}")),
        &limited_cert,
        &limited_kp,
        "GET",
        &path,
        b"",
        "nonce-range-diff",
    )
    .call()
    .unwrap()
    .body_mut()
    .read_json()
    .unwrap();
    assert_eq!(diff["restrictedContentOmitted"], true);
    assert_eq!(diff["changes"][0]["nodeId"], pub_node.id);
    for hidden in [
        "stealth",
        "secretFormula",
        "internalCalc",
        "PROD_API_KEY",
        "super_secret_prod_token_888",
    ] {
        assert!(!diff.to_string().contains(hidden), "{diff}");
    }

    let limited_got_public = read_next_sse_event(&mut limited_sse);
    assert!(
        limited_got_public
            .as_deref()
            .is_some_and(|s| s.contains("event: frontier.advanced")),
        "restricted SSE client MUST still receive permitted public-module frontier event: {limited_got_public:?}"
    );

    let open_sse_cursor = |cert: &ShortLivedCert,
                           key: &ActorKeyPair,
                           nonce: &str,
                           last_event_id: Option<&str>,
                           since: Option<&str>|
     -> BufReader<TcpStream> {
        let host_port = base_url.strip_prefix("http://").unwrap();
        let path = match since {
            Some(q) => format!("/v1/repos/acme/vault/events?since={q}"),
            None => "/v1/repos/acme/vault/events".to_string(),
        };
        let ts = unix_now();
        let sig = sign_cert_pop_request(key, cert, "GET", &path, b"", ts, nonce).unwrap();
        let cert_b64 = B64.encode(serde_json::to_vec(cert).unwrap());
        let mut stream = TcpStream::connect(host_port).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        let last_id_hdr = match last_event_id {
            Some(id) => format!("Last-Event-ID: {id}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nX-Ket-Cert: {cert_b64}\r\nX-Ket-Cert-Timestamp: {ts}\r\nX-Ket-Cert-Nonce: {nonce}\r\nX-Ket-Cert-Signature: {sig}\r\n{last_id_hdr}Accept: text/event-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0);
            if line == "\r\n" {
                break;
            }
        }
        reader
    };

    let read_ket_event_frame =
        |reader: &mut BufReader<TcpStream>| -> Option<(Option<u64>, String, ket_core::KetEvent)> {
            let mut id = None;
            let mut event_name = String::new();
            let mut data_lines = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return None,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            if !data_lines.is_empty() {
                                let raw = data_lines.join("\n");
                                assert_private_absent(&raw);
                                let ev: ket_core::KetEvent = serde_json::from_str(&raw).unwrap();
                                return Some((id, event_name, ev));
                            }
                        } else if let Some(v) = trimmed.strip_prefix("id:") {
                            id = v.trim().parse::<u64>().ok();
                        } else if let Some(v) = trimmed.strip_prefix("event:") {
                            event_name = v.trim().to_string();
                        } else if let Some(v) = trimmed.strip_prefix("data:") {
                            data_lines.push(v.strip_prefix(' ').unwrap_or(v).to_string());
                        }
                    }
                }
            }
        };

    let mut full_replay = open_sse_cursor(
        &alice_cert,
        &alice_kp,
        "nonce-replay-full-1",
        Some(push1_cursor.as_str()),
        None,
    );
    let (r2_id, r2_name, r2_ev) = read_ket_event_frame(&mut full_replay)
        .expect("full client must replay the opaque frontier");
    assert_eq!(r2_id, Some(r2_ev.seq));
    assert!(
        r2_ev.seq > push1_seq + 1,
        "read probes must consume shared cursor positions"
    );
    assert_eq!(r2_name, "frontier.advanced");
    assert_eq!(r2_ev.schema_version, 1);
    let public_seq = r2_ev.seq + 1;
    let live_seq = public_seq + 1;
    assert_eq!(r2_ev.tenant, "acme/vault");
    assert!(r2_ev.event_id.starts_with("evt_"));
    let (r3_id, r3_name, r3_ev) = read_ket_event_frame(&mut full_replay)
        .expect("full client must replay the public frontier");
    assert_eq!(r3_id, Some(public_seq));
    assert_eq!(r3_name, "frontier.advanced");
    assert_eq!(r3_ev.seq, public_seq);
    drop(full_replay);

    let mut limited_replay = open_sse_cursor(
        &limited_cert,
        &limited_kp,
        "nonce-replay-limited-1",
        Some(push1_cursor.as_str()),
        None,
    );
    let (lr_id, lr_name, lr_ev) = read_ket_event_frame(&mut limited_replay)
        .expect("limited client must replay the public frontier without leaking protected events");
    assert_eq!(lr_id, Some(public_seq));
    assert_eq!(lr_name, "frontier.advanced");
    assert_eq!(lr_ev.seq, public_seq);
    assert_eq!(lr_ev.tenant, "acme/vault");

    let mut limited_since = open_sse_cursor(
        &limited_cert,
        &limited_kp,
        "nonce-replay-limited-since",
        None,
        Some(push1_cursor.as_str()),
    );
    let (since_id, since_name, since_ev) = read_ket_event_frame(&mut limited_since).expect(
        "limited client ?since=1 must replay the public frontier without leaking protected events",
    );
    assert_eq!(since_id, Some(public_seq));
    assert_eq!(since_name, "frontier.advanced");
    assert_eq!(since_ev.seq, public_seq);
    drop(limited_since);

    server.manager.set_event_replay_capacity(2);
    let pub_node_v3 = ws
        .repo
        .graph
        .get_node("fn_public_api_publicGreet")
        .unwrap()
        .clone();
    ws.land_ops_patch_with_signer(
        "alice",
        "Update public greeting v3",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: pub_node_v3.id.clone(),
            new_body: "export function @{self}(): string { return 'hello v3'; }".to_string(),
            new_edges: pub_node_v3.edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();

    let (live4_id, live4_name, live4_ev) = read_ket_event_frame(&mut limited_replay)
        .expect("limited client must seamlessly transition from replay to the next live event");
    assert_eq!(live4_id, Some(live_seq));
    assert_eq!(live4_name, "frontier.advanced");
    assert_eq!(live4_ev.seq, live_seq);
    drop(limited_replay);

    let mut lagged_replay = open_sse_cursor(
        &limited_cert,
        &limited_kp,
        "nonce-replay-limited-lagged",
        Some(push1_cursor.as_str()),
        None,
    );
    let (rst_id, rst_name, rst_ev) =
        read_ket_event_frame(&mut lagged_replay).expect("lagged cursor must receive stream.reset");
    assert_eq!(rst_id, Some(live_seq));
    assert_eq!(rst_name, "stream.reset");
    assert_eq!(rst_ev.schema_version, 1);
    assert_eq!(rst_ev.seq, live_seq);
    assert_eq!(rst_ev.tenant, "acme/vault");
    assert_eq!(rst_ev.payload["earliestAvailableSeq"], public_seq);
    assert_eq!(rst_ev.payload["latestSeq"], live_seq);
    assert_eq!(rst_ev.payload["reason"], "cursor_evicted");
    drop(lagged_replay);

    let mut ahead_replay = open_sse_cursor(
        &limited_cert,
        &limited_kp,
        "nonce-replay-limited-ahead",
        None,
        Some("99"),
    );
    let (ah_id, ah_name, ah_ev) =
        read_ket_event_frame(&mut ahead_replay).expect("future cursor must receive stream.reset");
    assert_eq!(ah_id, Some(live_seq));
    assert_eq!(ah_name, "stream.reset");
    assert_eq!(ah_ev.payload["earliestAvailableSeq"], public_seq);
    assert_eq!(ah_ev.payload["latestSeq"], live_seq);
    assert_eq!(ah_ev.payload["reason"], "cursor_ahead_of_stream");

    let path = format!(
        "/v1/repos/acme/vault/inventory?at={}",
        ws.repo.frontier_id()
    );
    let unauthorized = agent.get(format!("{base_url}{path}")).call().unwrap();
    assert_eq!(unauthorized.status().as_u16(), 401);
    let inventory = |cert, key, nonce| {
        let mut response = apply_pop_headers(
            agent.get(format!("{base_url}{path}")),
            cert,
            key,
            "GET",
            &path,
            b"",
            nonce,
        )
        .call()
        .unwrap();
        assert_eq!(response.headers()["cache-control"], "private, no-store");
        response.body_mut().read_json::<Value>().unwrap()
    };
    let limited = inventory(&limited_cert, &limited_kp, "nonce-inventory-reader");
    let wire = limited.to_string();
    assert_private_absent(&wire);
    assert!(wire.contains("publicGreet") && wire.contains("restricted"));
    for hidden in [
        "stealth",
        "secretFormula",
        "internalCalc",
        "internal_billing",
        "PROD_API_KEY",
        "super_secret_prod_token_888",
        "hello v3",
        "ciphertext",
    ] {
        assert!(!wire.contains(hidden), "{wire}");
    }
    let full = inventory(&alice_cert, &alice_kp, "nonce-inventory-full");
    let local = ws
        .dependency_inventory(&ket_workspace::range::inventory::Query {
            at: ws.repo.frontier_id(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(full["changes"], json!(local.changes));
    assert_eq!(full["gaps"], json!(local.gaps));
    assert!(full.to_string().contains("internalCalc"));
    assert!(!full.to_string().contains("secretFormula"));

    let first_path = format!("{path}&limit=1");
    let first: Value = apply_pop_headers(
        agent.get(format!("{base_url}{first_path}")),
        &alice_cert,
        &alice_kp,
        "GET",
        &first_path,
        b"",
        "nonce-inventory-first",
    )
    .call()
    .unwrap()
    .body_mut()
    .read_json()
    .unwrap();
    let cursor = first["nextCursor"].as_str().unwrap();
    let next_path = format!("{first_path}&cursor={cursor}");
    let mut denied = apply_pop_headers(
        agent.get(format!("{base_url}{next_path}")),
        &limited_cert,
        &limited_kp,
        "GET",
        &next_path,
        b"",
        "nonce-inventory-replay",
    )
    .call()
    .unwrap();
    assert_eq!(denied.status().as_u16(), 400);
    let error = denied.body_mut().read_to_string().unwrap();
    assert!(!error.contains(cursor) && !error.contains("internalCalc"));

    server.stop();
}
