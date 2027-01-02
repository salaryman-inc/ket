//! End-to-end integration tests for `ket-server`:
//! - Multi-tenant HTTP `ket push` / `ket pull`, Frontier convergence, strict repo isolation,
//!   MCP Streamable HTTP, live SSE, and shared proposals.
//! - Real cryptographic OIDC/SSO JWT verification (`EdDSA` + `ES256`, HTTP JWKS),
//!   ML-DSA-87 short-lived CA minting, attenuated sub-delegation, and signed CRL revocation
//!   enforced both locally and on `ket-server`.
//! - Org-wide `CapabilityPolicy` inheritance and fail-closed repo override guardrails.
//! - OpenTelemetry / structured `tracing` metrics, Prometheus export, and OTLP/HTTP trace export.
//! - SLSA v1.0 / audit provenance bundle export linking `SHA-512` audit chains and RFC 8554 LMS/HSS releases.
//! - S3-compatible `SigV4` object store adapter and SQL-compatible structured metadata store.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    Assumption, CausalPatch, Contract, GraphOp, KetRepo, KetTelemetryLayer, NodeKind,
    SemanticGraph, SemanticNode, TelemetryCollector, Witness,
};
use ket_crypto::{
    sign_cert, sign_cert_pop_request, verify_crl_offline, verify_signed_cert_with_crl,
    verify_slsa_provenance_bundle, ActorKeyPair, CapabilityPolicy, CertDecision, CertScope,
    LmsReleaseKeyPair, OrgCapabilityPolicy, ReleaseRotationPayload, ReleaseTrustRoot,
    RepoCapabilityOverride, ShortLivedCert, SignedCrl, SlsaProvenanceBundle, IN_TOTO_STATEMENT_V1,
    SLSA_PROVENANCE_V1,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::workspace::canonical_proposal_approval_payload;
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_lang::{
    create_default_language_registry, SandboxPolicy, VerificationCache, VerificationCacheConfig,
    WarmVerificationPool,
};
use ket_server::{
    export_otlp_traces_http, load_oidc_providers_from_path, ApproveProposalRequest,
    AttachReleaseRequest, CreateProposalRequest, Ed25519OidcSigner, Es256OidcSigner,
    HttpJwksProvider, InMemoryObjectStore, InMemorySqlBackend, JwksProvider, KetServerConfig,
    KetServerHandle, McpSessionStore, MetadataStore, ObjectStore, OidcClaimPolicyRule,
    OidcIssueRequest, OidcIssueResponse, OidcProviderConfig, OidcProviderKind, RevokeCertRequest,
    S3Config, S3ObjectStore, StaticJwksProvider, StorageError, StructuredSqlMetadataStore,
    SubDelegateRequest, TenantError, TenantManager, TenantTokenRecord, DEFAULT_MAX_MCP_SESSIONS,
    DEFAULT_MCP_SESSION_TTL_SECS,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{tempdir, TempDir};
use tracing_subscriber::layer::SubscriberExt;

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

fn make_ts_fixture(actor: &str) -> (TempDir, KetWorkspaceServer, ActorKeyPair) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("project");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("lib.ts"),
        "export function price(): number { return 1; }\n\nexport function tax(): number { return 2; }\n",
    )
    .unwrap();
    let (_, _, key) = init_ket_workspace_in(&root, actor, Some(&home)).unwrap();
    let ws = open_workspace(dir.path());
    (dir, ws, key)
}

fn land_price_edit(ws: &mut KetWorkspaceServer, key: &ActorKeyPair, value: usize) {
    let id = "fn_lib_price".to_string();
    let node = ws.repo.graph.get_node(&id).unwrap();
    let op = GraphOp::MutateBody {
        node_id: id,
        new_body: format!("export function @{{self}}(): number {{ return {value}; }}"),
        new_edges: node.edges.clone(),
        new_symbol_spans: None,
        new_blob_ref: None,
    };
    assert!(ws
        .land_ops_patch_with_signer(
            &key.actor_id,
            &format!("Update price to {value}"),
            ws.repo.frontier_id(),
            vec![],
            vec![op],
            Some(key),
        )
        .unwrap()
        .is_some());
    ws.persist_all().unwrap();
}

fn start_local_server(
    data_dir: &Path,
    admin_token: &str,
    providers: Vec<OidcProviderConfig>,
    telemetry: Option<Arc<TelemetryCollector>>,
) -> KetServerHandle {
    let mut cfg = KetServerConfig::local(data_dir, "127.0.0.1:0", admin_token).unwrap();
    cfg.oidc_providers = providers;
    if let Some(tel) = telemetry {
        cfg.telemetry = tel;
    }
    KetServerHandle::start(cfg).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn apply_pop_headers<B>(
    mut req: ureq::RequestBuilder<B>,
    cert: &ShortLivedCert,
    key: &ActorKeyPair,
    chain: &[ShortLivedCert],
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp: u64,
    nonce: &str,
) -> ureq::RequestBuilder<B> {
    let cert_header = B64.encode(serde_json::to_vec(cert).unwrap());
    let sig = sign_cert_pop_request(key, cert, method, path_and_query, body, timestamp, nonce)
        .unwrap();
    req = req
        .header("X-Ket-Cert", &cert_header)
        .header("X-Ket-Cert-Timestamp", &timestamp.to_string())
        .header("X-Ket-Cert-Nonce", nonce)
        .header("X-Ket-Cert-Signature", &sig);
    if !chain.is_empty() {
        let chain_header = B64.encode(serde_json::to_vec(chain).unwrap());
        req = req.header("X-Ket-Cert-Chain", &chain_header);
    }
    req
}

fn make_fn_node(id: &str, module: &str, name: &str, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "ts".into(),
        file_path: None,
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
        body: body.to_string(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

#[test]
fn multi_tenant_push_pull_convergence_and_strict_repo_isolation() {
    let srv_dir = tempdir().unwrap();
    let admin = "admin-secret-59";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], None);
    let agent = http_agent();

    let org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    let mut resp = agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme Corp",
            "policy": org_policy,
        }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201, "{}", resp.body_mut().read_to_string().unwrap());

    for repo in ["payments", "billing"] {
        let mut r = agent
            .post(&format!("{}/v1/orgs/acme/repos", server.addr))
            .header("Authorization", &format!("Bearer {admin}"))
            .send_json(json!({ "repo": repo }))
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.body_mut().read_to_string().unwrap());
    }

    let pay_tok: Value = agent
        .post(&format!("{}/v1/repos/acme/payments/tokens", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "actorId": "dev-a", "canWrite": true }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let pay_token = pay_tok["token"].as_str().unwrap().to_string();

    let bill_tok: Value = agent
        .post(&format!("{}/v1/repos/acme/billing/tokens", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "actorId": "dev-b", "canWrite": true }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let bill_token = bill_tok["token"].as_str().unwrap().to_string();

    let (_dir_a1, mut ws_a1, key_a1) = make_ts_fixture("dev-a");
    let enroll_resp = agent
        .post(&format!("{}/v1/repos/acme/payments/actors", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "actorId": "dev-a",
            "publicKeyB64": key_a1.public_key_b64,
        }))
        .unwrap();
    assert_eq!(enroll_resp.status().as_u16(), 200);
    land_price_edit(&mut ws_a1, &key_a1, 42);
    let mut action =
        json!({"actorId":"dev-a","goalId":"tax","title":"Tax rates","prepareOnly":true});
    let prep = ws_a1.call_tool("ket_goal_create", &action).unwrap();
    action["prepareOnly"] = json!(false);
    action["nonce"] = prep["nonce"].clone();
    action["timestamp"] = prep["timestamp"].clone();
    action["signature"] = json!(key_a1
        .sign_bytes(
            &B64.decode(prep["canonicalPayloadB64"].as_str().unwrap())
                .unwrap()
        )
        .unwrap());
    assert_eq!(
        ws_a1.call_tool("ket_goal_create", &action).unwrap()["ok"],
        true
    );

    let pay_url = format!("{}/v1/repos/acme/payments", server.addr);
    let bill_url = format!("{}/v1/repos/acme/billing", server.addr);
    let pay_auth = RemoteAuth::bearer(&pay_token);
    let bill_auth = RemoteAuth::bearer(&bill_token);

    let pushed = remote::push_url(&ws_a1, &pay_url, Some(&pay_auth)).unwrap();
    assert_eq!(pushed.frontier, "F1");
    assert_eq!(pushed.new_entries, 1);
    assert!(pushed.new_objects >= 4);

    let cross_push_err = remote::push_url(&ws_a1, &bill_url, Some(&pay_auth)).unwrap_err();
    assert!(
        cross_push_err.contains("403"),
        "expected 403 cross-tenant denial, got: {cross_push_err}"
    );

    let dir_a2 = tempdir().unwrap();
    let mut ws_a2 = open_workspace(dir_a2.path());
    ws_a2
        .keys
        .register_public_key("dev-a", &key_a1.public_key_b64);
    let cross_pull_err = remote::pull_url(&mut ws_a2, &pay_url, Some(&bill_auth)).unwrap_err();
    assert!(
        cross_pull_err.contains("403"),
        "expected 403 cross-tenant pull denial, got: {cross_pull_err}"
    );

    let pulled = remote::pull_url(&mut ws_a2, &pay_url, Some(&pay_auth)).unwrap();
    assert_eq!(pulled.frontier, "F1");
    assert_eq!(pulled.new_entries, 1);
    assert_eq!(ws_a2.repo.graph, ws_a1.repo.graph);
    assert_eq!(ws_a2.goals, ws_a1.goals);
    let found: Value = agent
        .get(format!("{pay_url}/goals?query=RATES&status=open"))
        .header("Authorization", format!("Bearer {pay_token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(found["goals"][0]["goalId"], "tax");
    assert_eq!(
        agent
            .get(format!("{pay_url}/goals"))
            .header("Authorization", format!("Bearer {bill_token}"))
            .call()
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert!(!ws_a2.keys.has_private_key("dev-a"));

    let mcp_init = agent
        .post(&format!("{pay_url}/mcp"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .unwrap();
    assert_eq!(mcp_init.status().as_u16(), 200);
    let mcp_session = mcp_init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let mcp_read: Value = agent
        .post(&format!("{pay_url}/mcp"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .header("mcp-session-id", &mcp_session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "price" } }
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let mcp_text = mcp_read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(mcp_text.contains("return 42"), "unexpected MCP read: {mcp_text}");

    let cross_mcp = agent
        .post(&format!("{bill_url}/mcp"))
        .header("Authorization", &format!("Bearer {bill_token}"))
        .header("mcp-session-id", &mcp_session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ket_status", "arguments": {} }
        }))
        .unwrap();
    assert_eq!(cross_mcp.status().as_u16(), 403);

    let host_port = server.addr.strip_prefix("http://").unwrap().to_string();
    let sse_token = pay_token.clone();
    let sse_handle = thread::spawn(move || {
        let mut stream = TcpStream::connect(&host_port).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET /v1/repos/acme/payments/events HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {sse_token}\r\nAccept: text/event-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut seen_connected = false;
        let mut seen_frontier = false;
        let mut line = String::new();
        for _ in 0..80 {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if line.contains("event: stream.connected") {
                seen_connected = true;
            }
            if line.contains("event: frontier.advanced") {
                seen_frontier = true;
                break;
            }
        }
        (seen_connected, seen_frontier)
    });

    thread::sleep(Duration::from_millis(150));
    land_price_edit(&mut ws_a1, &key_a1, 77);
    let pushed2 = remote::push_url(&ws_a1, &pay_url, Some(&pay_auth)).unwrap();
    assert_eq!(pushed2.frontier, "F2");
    assert_eq!(pushed2.new_entries, 1);

    let (seen_connected, seen_frontier) = sse_handle.join().unwrap();
    assert!(seen_connected, "expected initial connected SSE event");
    assert!(seen_frontier, "expected live frontier SSE event on push");

    let pulled2 = remote::pull_url(&mut ws_a2, &pay_url, Some(&pay_auth)).unwrap();
    assert_eq!(pulled2.frontier, "F2");
    assert!(ws_a2
        .repo
        .graph
        .get_node("fn_lib_price")
        .unwrap()
        .body
        .contains("return 77"));

    let reviewer_key = ActorKeyPair::generate("reviewer-bot").unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme",
            "payments",
            "reviewer-bot",
            &reviewer_key.public_key_b64,
            None,
        )
        .unwrap();
    ws_a1.register_public_key_agent(
        "reviewer-bot",
        &reviewer_key.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );
    ws_a1.persist_all().unwrap();
    land_price_edit(&mut ws_a1, &key_a1, 88);
    remote::push_url(&ws_a1, &pay_url, Some(&pay_auth)).unwrap();

    let patch_id = ws_a1.log.entries.last().unwrap().patch.id.clone();
    let mut prop_create = agent
        .post(&format!("{pay_url}/proposals"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .send_json(CreateProposalRequest {
            slug: "promo-59".to_string(),
            author: "dev-a".to_string(),
            base_track: Some("prod".to_string()),
            patch_ids: vec![patch_id],
        })
        .unwrap();
    assert_eq!(prop_create.status().as_u16(), 201);
    let created_prop: ket_core::Proposal = prop_create.body_mut().read_json().unwrap();
    let ws_id = ket_server::hosted_workspace_id("acme", "payments");
    let apr_ts = unix_now();

    let self_sig = key_a1
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "promo-59",
                "prod",
                &created_prop.base_frontier,
                &created_prop.patch_ids_digest(),
                "dev-a",
                None,
                "nonce-self-59",
                apr_ts,
            )
            .unwrap(),
        )
        .unwrap();
    let self_approve = agent
        .post(&format!("{pay_url}/proposals/promo-59/approve"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .send_json(ApproveProposalRequest {
            approver_id: "dev-a".to_string(),
            approver_signature: self_sig,
            target_track: Some("prod".to_string()),
            nonce: "nonce-self-59".to_string(),
            timestamp: apr_ts,
            approver_cert: None,
            approver_cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(self_approve.status().as_u16(), 403);

    let rev_sig = reviewer_key
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "promo-59",
                "prod",
                &created_prop.base_frontier,
                &created_prop.patch_ids_digest(),
                "reviewer-bot",
                None,
                "nonce-rev-59",
                apr_ts,
            )
            .unwrap(),
        )
        .unwrap();
    let rev_approve = agent
        .post(&format!("{pay_url}/proposals/promo-59/approve"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .send_json(ApproveProposalRequest {
            approver_id: "reviewer-bot".to_string(),
            approver_signature: rev_sig,
            target_track: Some("prod".to_string()),
            nonce: "nonce-rev-59".to_string(),
            timestamp: apr_ts,
            approver_cert: None,
            approver_cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(rev_approve.status().as_u16(), 200);

    let removed_deploy_endpoint = agent
        .post(&format!("{pay_url}/proposals/promo-59/deployment"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .send_json(json!({ "status": "ready" }))
        .unwrap();
    assert_eq!(removed_deploy_endpoint.status().as_u16(), 404);

    let tampered_push = agent
        .post(&format!("{pay_url}/sync/push"))
        .header("Authorization", &format!("Bearer {pay_token}"))
        .send_json(json!({
            "head": {
                "manifest": "0".repeat(96),
                "signer": "dev-a",
                "signature": "forged"
            },
            "inventory": {
                "version": 1,
                "genesis": "0".repeat(96),
                "latest": "0".repeat(96),
                "audit": [],
                "frontier_tips": {},
                "public_keys": { "dev-a": key_a1.public_key_b64 }
            }
        }))
        .unwrap();
    assert!(
        matches!(tampered_push.status().as_u16(), 400 | 401),
        "tampered push must fail closed, got {}",
        tampered_push.status().as_u16()
    );

    ws_a2
        .keys
        .register_public_key("reviewer-bot", &reviewer_key.public_key_b64);
    let mut edit = json!({"actorId":"dev-a","goalId":"tax","parents":[],"symbol":"tax","code":"export function tax(): number { return 12; }","prepareOnly":true});
    let prep = ws_a1.call_tool("ket_land", &edit).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    edit["prepareOnly"] = json!(false);
    edit["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &key_a1).unwrap());
    assert_eq!(ws_a1.call_tool("ket_land", &edit).unwrap()["ok"], true);
    remote::push_url(&ws_a1, &pay_url, Some(&pay_auth)).unwrap();
    remote::pull_url(&mut ws_a2, &pay_url, Some(&pay_auth)).unwrap();
    for (name, mut args) in [
        (
            "ket_goal_complete",
            json!({"actorId":"dev-a","goalId":"tax"}),
        ),
        (
            "ket_integrate",
            json!({"actorId":"dev-a","fromTrack":"dev","toTrack":"staging"}),
        ),
        (
            "ket_goal_revert",
            json!({"actorId":"dev-a","goalId":"tax","track":"staging"}),
        ),
    ] {
        args["prepareOnly"] = json!(true);
        let prepared = ws_a1.call_tool(name, &args).unwrap();
        args["prepareOnly"] = json!(false);
        args["nonce"] = prepared["nonce"].clone();
        args["timestamp"] = prepared["timestamp"].clone();
        args["signature"] = json!(key_a1
            .sign_bytes(
                &B64.decode(prepared["canonicalPayloadB64"].as_str().unwrap())
                    .unwrap()
            )
            .unwrap());
        let answer = ws_a1.call_tool(name, &args).unwrap();
        assert_eq!(answer["ok"], true, "{answer}");
        remote::sync_url(&mut ws_a1, &pay_url, Some(&pay_auth)).unwrap();
        remote::sync_url(&mut ws_a2, &pay_url, Some(&pay_auth)).unwrap();
        assert_eq!(ws_a2.goal_views(None, None), ws_a1.goal_views(None, None));
    }
    let result: Value = agent
        .get(format!("{pay_url}/goals?status=complete"))
        .header("Authorization", format!("Bearer {pay_token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(result["goals"][0]["tracks"]["staging"]["included"], false);
    assert_eq!(
        result["goals"][0]["integrationHistory"][0]["destination"],
        "staging"
    );
    server.stop();
}

#[test]
fn oidc_workload_identity_ca_minting_offline_verification_subdelegation_and_crl_revocation() {
    let gha_idp = Ed25519OidcSigner::generate("gha-kid-1").unwrap();
    let okta_idp = Es256OidcSigner::generate("okta-kid-1").unwrap();
    let gha_jwks_json = serde_json::to_string(&gha_idp.jwks()).unwrap();

    let jwks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let jwks_body = gha_jwks_json;
    thread::spawn(move || {
        for stream in jwks_listener.incoming().flatten().take(4) {
            let mut s = stream;
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                jwks_body.len(),
                jwks_body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let gha_provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "github-actions".to_string(),
        kind: OidcProviderKind::GitHubActions,
        issuer: "https://token.actions.githubusercontent.com".to_string(),
        audience: "ket-server".to_string(),
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy::operator_full(),
        default_require_approval: false,
        allowed_repos: vec!["acme/*".to_string()],
        allowed_repository_owner_ids: vec!["1001".to_string()],
        repo_id_bindings: BTreeMap::from([("acme/payments".to_string(), "2001".to_string())]),
        claim_rules: vec![],
        clock_skew_secs: 30,
        jwks_provider: Arc::new(
            HttpJwksProvider::new(format!("http://{jwks_addr}/jwks"), 300)
                .with_allow_loopback_http(true),
        ),
    };

    let okta_provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "acme-okta".to_string(),
        kind: OidcProviderKind::OktaSso,
        issuer: "https://acme.okta.com/oauth2/default".to_string(),
        audience: "ket-server".to_string(),
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy::operator_enrolled(),
        default_require_approval: false,
        allowed_repos: vec!["acme/payments".to_string()],
        allowed_repository_owner_ids: vec![],
        repo_id_bindings: BTreeMap::new(),
        claim_rules: vec![],
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(okta_idp.jwks())),
    };

    let srv_dir = tempdir().unwrap();
    let admin = "ca-admin-token";
    let mut server = start_local_server(
        srv_dir.path(),
        admin,
        vec![gha_provider, okta_provider],
        None,
    );
    let agent = http_agent();

    let mut org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    org_policy.max_cert_ttl_secs = 1800;
    agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme",
            "policy": org_policy,
        }))
        .unwrap();
    for repo in ["payments", "billing"] {
        agent
            .post(&format!("{}/v1/orgs/acme/repos", server.addr))
            .header("Authorization", &format!("Bearer {admin}"))
            .send_json(json!({ "repo": repo }))
            .unwrap();
    }

    let now = unix_now();
    let (_cert_sync_dir, mut cert_ws, ci_key) = make_ts_fixture("gha:1001:2001:ci-bot");

    let expired_jwt = gha_idp
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "ket-server",
            "sub": "repo:acme/payments:ref:refs/heads/main",
            "repository": "acme/payments",
            "repository_id": "2001",
            "repository_owner_id": "1001",
            "actor": "ci-bot",
            "exp": now - 600,
        }))
        .unwrap();
    let expired_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: expired_jwt,
            subject_public_key_b64: ci_key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                can_sync_remote: true,
                can_issue_certs: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(expired_resp.status().as_u16(), 401);

    let valid_gha_jwt = gha_idp
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "ket-server",
            "sub": "repo:acme/payments:ref:refs/heads/main",
            "repository": "acme/payments",
            "repository_id": "2001",
            "repository_owner_id": "1001",
            "actor": "ci-bot",
            "exp": now + 600,
            "nbf": now - 10,
        }))
        .unwrap();

    let mut issue_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: valid_gha_jwt,
            subject_public_key_b64: ci_key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_modules: vec!["*".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                can_sync_remote: true,
                can_issue_certs: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(issue_resp.status().as_u16(), 200);
    let issued: OidcIssueResponse = issue_resp.body_mut().read_json().unwrap();
    assert_eq!(issued.cert.actor_id, "gha:1001:2001:ci-bot");
    assert_eq!(
        issued.cert.scope.as_ref().unwrap().allowed_repos,
        vec!["acme/payments".to_string()]
    );

    let okta_key = ActorKeyPair::generate("okta:alice@acme.dev").unwrap();
    let okta_jwt = okta_idp
        .sign_jwt(&json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "ket-server",
            "sub": "00u1234",
            "preferred_username": "alice@acme.dev",
            "exp": now + 600,
        }))
        .unwrap();
    let mut okta_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: okta_jwt,
            subject_public_key_b64: okta_key.public_key_b64,
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                can_sync_remote: true,
                can_approve_proposals: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(okta_resp.status().as_u16(), 200);
    let okta_issued: OidcIssueResponse = okta_resp.body_mut().read_json().unwrap();
    assert_eq!(okta_issued.cert.actor_id, "okta:alice@acme.dev");

    let cert_header = B64.encode(serde_json::to_vec(&issued.cert).unwrap());
    let unsigned_cert_denied = agent
        .get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr))
        .header("X-Ket-Cert", &cert_header)
        .call()
        .unwrap();
    assert_eq!(
        unsigned_cert_denied.status().as_u16(),
        401,
        "X-Ket-Cert without proof-of-possession must fail closed"
    );

    let pop_ts = unix_now();
    let refs_ok = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &issued.cert,
        &ci_key,
        &[],
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        pop_ts,
        "nonce-refs-1",
    )
    .call()
    .unwrap();
    assert_eq!(refs_ok.status().as_u16(), 200);

    let replay_denied = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &issued.cert,
        &ci_key,
        &[],
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        pop_ts,
        "nonce-refs-1",
    )
    .call()
    .unwrap();
    assert_eq!(
        replay_denied.status().as_u16(),
        401,
        "replayed X-Ket-Cert PoP nonce must be rejected"
    );

    let stale_pop_denied = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &issued.cert,
        &ci_key,
        &[],
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        pop_ts.saturating_sub(600),
        "nonce-stale-1",
    )
    .call()
    .unwrap();
    assert_eq!(stale_pop_denied.status().as_u16(), 401);

    let wrong_key = ActorKeyPair::generate("impostor").unwrap();
    let wrong_sig = wrong_key
        .sign_bytes(
            &ket_crypto::canonical_cert_pop_payload(
                "GET",
                "/v1/repos/acme/payments/sync/refs",
                &hex::encode(<sha2::Sha384 as sha2::Digest>::digest([])),
                &issued.cert.cert_id,
                pop_ts,
                "nonce-wrong-key",
            )
            .unwrap(),
        )
        .unwrap();
    let wrong_key_denied = agent
        .get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr))
        .header("X-Ket-Cert", &cert_header)
        .header("X-Ket-Cert-Timestamp", &pop_ts.to_string())
        .header("X-Ket-Cert-Nonce", "nonce-wrong-key")
        .header("X-Ket-Cert-Signature", &wrong_sig)
        .call()
        .unwrap();
    assert_eq!(wrong_key_denied.status().as_u16(), 401);

    let tampered_path_denied = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &issued.cert,
        &ci_key,
        &[],
        "GET",
        "/v1/repos/acme/payments/proposals",
        &[],
        pop_ts,
        "nonce-wrong-path",
    )
    .call()
    .unwrap();
    assert_eq!(tampered_path_denied.status().as_u16(), 401);

    let refs_other_repo = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/billing/sync/refs", server.addr)),
        &issued.cert,
        &ci_key,
        &[],
        "GET",
        "/v1/repos/acme/billing/sync/refs",
        &[],
        pop_ts,
        "nonce-other-repo",
    )
    .call()
    .unwrap();
    assert_eq!(refs_other_repo.status().as_u16(), 403);

    cert_ws.add_trusted_ca(&issued.ca_public_key);
    land_price_edit(&mut cert_ws, &ci_key, 99);
    let cert_repo_url = format!("{}/v1/repos/acme/payments", server.addr);
    let cert_auth = RemoteAuth::with_cert(issued.cert.clone(), ci_key.clone());
    let cert_push = remote::push_url(&cert_ws, &cert_repo_url, Some(&cert_auth)).unwrap();
    assert_eq!(cert_push.frontier, "F1");

    let worker_key = ActorKeyPair::generate("worker-ephemeral").unwrap();
    let child_unsigned = ShortLivedCert {
        cert_id: "child-cert-1".to_string(),
        actor_id: "worker-ephemeral".to_string(),
        issuer_id: ci_key.actor_id.clone(),
        not_before: issued.cert.not_before,
        not_after: issued.cert.not_after - 60,
        subject_public_key_b64: worker_key.public_key_b64.clone(),
        allowed_nodes: vec!["fn_lib_price".to_string()],
        scope: Some(CertScope {
            allowed_modules: vec!["lib".to_string()],
            allowed_tracks: vec!["dev".to_string()],
            can_sync_remote: true,
            allowed_repos: vec!["acme/payments".to_string()],
            ..CertScope::default()
        }),
        issuer_cert_id: Some(issued.cert.cert_id.clone()),
        issuer_signature: None,
    };
    let child_signed = sign_cert(&ci_key, child_unsigned).unwrap();

    let child_stateless_ok = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &child_signed,
        &worker_key,
        std::slice::from_ref(&issued.cert),
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        unix_now(),
        "nonce-child-stateless",
    )
    .call()
    .unwrap();
    assert_eq!(
        child_stateless_ok.status().as_u16(),
        200,
        "sub-delegated cert with X-Ket-Cert-Chain must authenticate"
    );

    let multi_repo_escape_child = sign_cert(
        &ci_key,
        ShortLivedCert {
            cert_id: "child-cert-multi-repo".to_string(),
            actor_id: "worker-ephemeral".to_string(),
            issuer_id: ci_key.actor_id.clone(),
            not_before: issued.cert.not_before,
            not_after: issued.cert.not_after - 60,
            subject_public_key_b64: worker_key.public_key_b64.clone(),
            allowed_nodes: vec!["fn_lib_price".to_string()],
            scope: Some(CertScope {
                allowed_modules: vec!["lib".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                allowed_repos: vec!["acme/payments".to_string(), "acme/billing".to_string()],
                ..CertScope::default()
            }),
            issuer_cert_id: Some(issued.cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    let delegate_multi_repo_denied = agent
        .post(&format!("{}/v1/ca/delegate", server.addr))
        .send_json(SubDelegateRequest {
            parent_cert: issued.cert.clone(),
            child_cert: multi_repo_escape_child,
            cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(
        delegate_multi_repo_denied.status().as_u16(),
        403,
        "delegate must verify ALL allowedRepos, not only the first"
    );

    let delegate_ok = agent
        .post(&format!("{}/v1/ca/delegate", server.addr))
        .send_json(SubDelegateRequest {
            parent_cert: issued.cert.clone(),
            child_cert: child_signed.clone(),
            cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(delegate_ok.status().as_u16(), 200);

    let child_persisted_ok = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &child_signed,
        &worker_key,
        &[],
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        unix_now(),
        "nonce-child-persisted",
    )
    .call()
    .unwrap();
    assert_eq!(
        child_persisted_ok.status().as_u16(),
        200,
        "persisted sub-delegated cert must authenticate without resending chain"
    );

    let escalated_child = sign_cert(
        &ci_key,
        ShortLivedCert {
            cert_id: "child-cert-esc".to_string(),
            actor_id: "worker-ephemeral".to_string(),
            issuer_id: ci_key.actor_id.clone(),
            not_before: issued.cert.not_before,
            not_after: issued.cert.not_after - 60,
            subject_public_key_b64: worker_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                allowed_modules: vec!["*".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                allow_network_effects: true,
                allowed_repos: vec!["acme/payments".to_string()],
                ..CertScope::default()
            }),
            issuer_cert_id: Some(issued.cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    let delegate_denied = agent
        .post(&format!("{}/v1/ca/delegate", server.addr))
        .send_json(SubDelegateRequest {
            parent_cert: issued.cert.clone(),
            child_cert: escalated_child,
            cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(delegate_denied.status().as_u16(), 403);

    let (_local_dir, mut local_ws, _local_key) = make_ts_fixture("local-op");
    local_ws.add_trusted_ca(&issued.ca_public_key);
    assert!(local_ws.verify_agent_cert(&issued.cert).is_ok());

    let mut trusted_cas = BTreeMap::new();
    trusted_cas.insert(issued.ca_public_key.actor_id.clone(), issued.ca_public_key.clone());
    let verify_now = unix_now().max(issued.cert.not_before);
    assert_eq!(
        verify_signed_cert_with_crl(&trusted_cas, &[], &[issued.crl], verify_now, &issued.cert),
        CertDecision::Valid
    );

    let mut revoke_resp = agent
        .post(&format!("{}/v1/ca/revoke", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(RevokeCertRequest {
            cert_id: issued.cert.cert_id.clone(),
            actor_id: Some(issued.cert.actor_id.clone()),
            reason: "emergency_excision".to_string(),
            org: Some("acme".to_string()),
            expires_at: None,
            excise_history: false,
        })
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);
    let new_crl: SignedCrl = revoke_resp.body_mut().read_json().unwrap();
    assert!(new_crl.sequence >= 2);
    assert!(verify_crl_offline(&trusted_cas, &new_crl).is_ok());

    let refs_after_revoke = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &issued.cert,
        &ci_key,
        &[],
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        unix_now(),
        "nonce-after-revoke",
    )
    .call()
    .unwrap();
    assert_eq!(refs_after_revoke.status().as_u16(), 401);

    let child_after_parent_revoke = apply_pop_headers(
        agent.get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr)),
        &child_signed,
        &worker_key,
        std::slice::from_ref(&issued.cert),
        "GET",
        "/v1/repos/acme/payments/sync/refs",
        &[],
        unix_now(),
        "nonce-child-after-parent-revoke",
    )
    .call()
    .unwrap();
    assert_eq!(
        child_after_parent_revoke.status().as_u16(),
        401,
        "revoking parent cert in root CA CRL must revoke sub-delegated child cert"
    );

    let push_after_revoke = remote::push_url(&cert_ws, &cert_repo_url, Some(&cert_auth)).unwrap_err();
    assert!(
        push_after_revoke.contains("401"),
        "revoked cert push must fail with 401, got: {push_after_revoke}"
    );

    let fetched_crl = local_ws
        .sync_crl_from_url(&format!("{}/v1/ca/crl", server.addr))
        .unwrap();
    assert_eq!(fetched_crl.sequence, new_crl.sequence);
    assert!(matches!(
        local_ws.verify_agent_cert(&issued.cert),
        Err(CertDecision::DeniedRevoked { .. })
    ));

    server.stop();
}

#[test]
fn org_capability_policy_inheritance_rejects_escalation_and_allows_attenuation() {
    let srv_dir = tempdir().unwrap();
    let admin = "policy-admin";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], None);
    let agent = http_agent();

    let baseline = CapabilityPolicy {
        allowed_nodes: vec!["*".to_string()],
        allow_new_network_effect: false,
        allow_new_db_effect: false,
        protected_witnesses: vec!["w_org_invariant".to_string()],
        allow_protected_witness_edits: false,
        can_approve_effects: true,
        can_approve_protected_witnesses: false,
        can_approve_proposals: true,
        can_approve_tracks: vec!["staging".to_string(), "prod".to_string()],
        can_issue_certs: true,
        can_land_lens: true,
        can_sync_remote: true,
        can_excise_actors: false,
        can_manage_policy: false,
        ..CapabilityPolicy::default()
    };
    let mut org_policy = OrgCapabilityPolicy::new("acme", baseline);
    org_policy.require_approval = true;
    org_policy.network_effect_allowed_repos = vec!["gateway".to_string()];

    agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme",
            "policy": org_policy,
        }))
        .unwrap();

    let create_pay = agent
        .post(&format!("{}/v1/orgs/acme/repos", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "repo": "payments" }))
        .unwrap();
    assert_eq!(create_pay.status().as_u16(), 201);

    for bad_override in [
        RepoCapabilityOverride {
            allow_new_network_effect: Some(true),
            ..RepoCapabilityOverride::default()
        },
        RepoCapabilityOverride {
            require_approval: Some(false),
            ..RepoCapabilityOverride::default()
        },
        RepoCapabilityOverride {
            can_approve_tracks: Some(vec!["*".to_string()]),
            ..RepoCapabilityOverride::default()
        },
        RepoCapabilityOverride {
            can_excise_actors: Some(true),
            ..RepoCapabilityOverride::default()
        },
    ] {
        let denied = agent
            .put(&format!("{}/v1/repos/acme/payments/policy", server.addr))
            .header("Authorization", &format!("Bearer {admin}"))
            .send_json(&bad_override)
            .unwrap();
        assert_eq!(
            denied.status().as_u16(),
            403,
            "disallowed repo override must fail closed: {bad_override:?}"
        );
    }

    let valid_attenuation = RepoCapabilityOverride {
        allowed_nodes: Some(vec!["fn_pricing_tax".to_string()]),
        can_approve_tracks: Some(vec!["staging".to_string()]),
        extra_protected_witnesses: vec!["w_payments_guard".to_string()],
        ..RepoCapabilityOverride::default()
    };
    let ok_resp = agent
        .put(&format!("{}/v1/repos/acme/payments/policy", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(&valid_attenuation)
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);

    let (merged, req_approval) = org_policy
        .merge_repo_override("payments", &valid_attenuation)
        .unwrap();
    assert!(req_approval);
    assert_eq!(merged.allowed_nodes, vec!["fn_pricing_tax".to_string()]);
    assert_eq!(merged.can_approve_tracks, vec!["staging".to_string()]);
    assert!(merged
        .protected_witnesses
        .contains(&"w_org_invariant".to_string()));
    assert!(merged
        .protected_witnesses
        .contains(&"w_payments_guard".to_string()));

    let gateway_create = agent
        .post(&format!("{}/v1/orgs/acme/repos", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "repo": "gateway",
            "repoOverride": RepoCapabilityOverride {
                allow_new_network_effect: Some(true),
                ..RepoCapabilityOverride::default()
            }
        }))
        .unwrap();
    assert_eq!(gateway_create.status().as_u16(), 201);

    server.stop();
}

#[test]
fn opentelemetry_structured_telemetry_and_otlp_export_capture_solve_verify_conflicts_and_denials() {
    let collector = TelemetryCollector::new("ket-observability-test");
    let subscriber = tracing_subscriber::registry().with(KetTelemetryLayer::new(collector.clone()));

    let srv_dir = tempdir().unwrap();
    let admin = "obs-admin";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], Some(collector.clone()));
    let agent = http_agent();

    tracing::subscriber::with_default(subscriber, || {
        let base = SemanticGraph::new([make_fn_node(
            "fn_tax",
            "pricing",
            "computeTax",
            "export function computeTax(): number { return 1; }",
        )]);
        let mut repo = KetRepo::new(base.clone(), vec![]);
        repo.submit_patch(CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_a".to_string(),
            author: "agent-a".to_string(),
            intent: "variant a".to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: "fn_tax".to_string(),
                new_body: "export function computeTax(): number { return 2; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        });
        repo.submit_patch(CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_b".to_string(),
            author: "agent-b".to_string(),
            intent: "variant b".to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: "fn_tax".to_string(),
                new_body: "export function computeTax(): number { return 3; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        });
        let sup_report = repo.solve(None);
        assert_eq!(sup_report.active_superpositions.len(), 1);

        let mut repo2 = KetRepo::new(base, vec![]);
        repo2.submit_patch(CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_bad_assume".to_string(),
            author: "agent-c".to_string(),
            intent: "stale assumption".to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![Assumption::Contract {
                node_id: "fn_tax".to_string(),
                expected_contract_hash: "0000".to_string(),
                expected_summary: "stale".to_string(),
            }],
            mutates: vec![GraphOp::AddNode {
                node: make_fn_node(
                    "fn_extra",
                    "pricing",
                    "extra",
                    "export function extra(): number { return 5; }",
                ),
            }],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        });
        let conflict_report = repo2.solve(None);
        assert_eq!(conflict_report.active_causal_conflicts.len(), 1);

        let cache_dir = tempdir().unwrap();
        let registry = create_default_language_registry();
        let pool = WarmVerificationPool::default();
        let cache = VerificationCache::open(
            cache_dir.path(),
            VerificationCacheConfig::default(),
        );
        let py_graph = SemanticGraph::new([SemanticNode {
            id: "fn_py_add".to_string(),
            module: "math_ops".into(),
            kind: NodeKind::Function,
            name: "add".to_string(),
            language: "py".into(),
            file_path: Some("math_ops.py".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: "def add(a, b):".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "def add(a, b):\n    return a + b\n".to_string(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
        }]);
        let witness = Witness {
            id: "w_add".to_string(),
            description: "add returns sum".to_string(),
            code: "assert add(2, 3) == 5".to_string(),
            target_nodes: vec!["fn_py_add".to_string()],
        };
        let sandbox = SandboxPolicy::default().with_unsafe_allow_unsandboxed(true);
        let r1 = registry
            .verify_polyglot_graph_cached_with_sandbox(
                &pool,
                "obs",
                None,
                false,
                &py_graph,
                std::slice::from_ref(&witness),
                &cache,
                &sandbox,
            )
            .unwrap();
        assert!(r1.ok);
        let r2 = registry
            .verify_polyglot_graph_cached_with_sandbox(
                &pool,
                "obs",
                None,
                false,
                &py_graph,
                std::slice::from_ref(&witness),
                &cache,
                &sandbox,
            )
            .unwrap();
        assert!(r2.ok);
    });

    agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme",
            "policy": OrgCapabilityPolicy::new("acme", CapabilityPolicy::default()),
        }))
        .unwrap();
    agent
        .post(&format!("{}/v1/orgs/acme/repos", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "repo": "payments" }))
        .unwrap();

    let denied = agent
        .get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr))
        .header("Authorization", "Bearer bad-token")
        .call()
        .unwrap();
    assert_eq!(denied.status().as_u16(), 401);

    let metrics_unauth = agent
        .get(&format!("{}/v1/metrics", server.addr))
        .call()
        .unwrap();
    assert_eq!(
        metrics_unauth.status().as_u16(),
        401,
        "unauthenticated /v1/metrics must fail closed"
    );

    let tenant_tok = server
        .manager
        .issue_tenant_token("acme", "payments", "tenant-user", false)
        .unwrap();
    let metrics_tenant_forbidden = agent
        .get(&format!("{}/v1/metrics", server.addr))
        .header("Authorization", &format!("Bearer {tenant_tok}"))
        .call()
        .unwrap();
    assert_eq!(
        metrics_tenant_forbidden.status().as_u16(),
        403,
        "tenant token must not access global /v1/metrics"
    );

    let metrics_json: Value = agent
        .get(&format!("{}/v1/metrics", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert!(metrics_json["metrics"]["solveCount"].as_u64().unwrap() >= 2);
    assert!(metrics_json["metrics"]["superpositionsCreated"].as_u64().unwrap() >= 1);
    assert!(metrics_json["metrics"]["causalConflictsCreated"].as_u64().unwrap() >= 1);
    assert!(metrics_json["metrics"]["witnessVerificationCount"].as_u64().unwrap() >= 2);
    assert!(metrics_json["metrics"]["witnessCacheHits"].as_u64().unwrap() >= 1);
    assert!(metrics_json["metrics"]["witnessCacheMisses"].as_u64().unwrap() >= 1);
    assert!(metrics_json["metrics"]["securityDenialsTotal"].as_u64().unwrap() >= 1);

    let prom_text = agent
        .get(&format!("{}/v1/metrics?format=prometheus", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert!(prom_text.contains("ket_frontier_solve_total"));
    assert!(prom_text.contains("ket_witness_cache_hits_total"));
    assert!(prom_text.contains("ket_security_denials_total"));

    let otlp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let otlp_addr = otlp_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(None::<Value>));
    let cap_clone = captured.clone();
    let otlp_thread = thread::spawn(move || {
        if let Ok((mut stream, _)) = otlp_listener.accept() {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected = None;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if expected.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected = Some(pos + 4 + cl);
                    }
                }
                if expected.is_some_and(|t| raw.len() >= t) {
                    break;
                }
            }
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                if let Ok(v) = serde_json::from_slice::<Value>(&raw[pos + 4..]) {
                    *cap_clone.lock().unwrap() = Some(v);
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        }
    });

    export_otlp_traces_http(&collector, &format!("http://{otlp_addr}/v1/traces")).unwrap();
    otlp_thread.join().unwrap();
    let exported = captured.lock().unwrap().clone().expect("OTLP payload received");
    let spans = exported["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert!(spans.iter().any(|s| s["name"] == "ket.solve"));
    assert!(spans.iter().any(|s| s["name"] == "ket.verify"));

    server.stop();
}

#[test]
fn slsa_v1_provenance_export_links_sha512_audit_chain_and_rfc8554_lms_hss_attestation() {
    let srv_dir = tempdir().unwrap();
    let admin = "prov-admin";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], None);
    let agent = http_agent();

    agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme",
            "policy": OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        }))
        .unwrap();
    agent
        .post(&format!("{}/v1/orgs/acme/repos", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "repo": "payments" }))
        .unwrap();
    let tok_val: Value = agent
        .post(&format!("{}/v1/repos/acme/payments/tokens", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "actorId": "rel-bot", "canWrite": true }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let token = tok_val["token"].as_str().unwrap().to_string();
    let repo_url = format!("{}/v1/repos/acme/payments", server.addr);
    let auth = RemoteAuth::bearer(&token);

    let (_dir, mut ws, key) = make_ts_fixture("rel-bot");
    server
        .manager
        .enroll_repo_actor("acme", "payments", "rel-bot", &key.public_key_b64, None)
        .unwrap();
    land_price_edit(&mut ws, &key, 100);
    land_price_edit(&mut ws, &key, 200);
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let lms_dir = tempfile::tempdir().unwrap();
    let lms_path = lms_dir.path().join("acme-release-root.json");
    let mut lms_kp = LmsReleaseKeyPair::create_persisted(
        &lms_path,
        "acme-release-root",
        ket_crypto::HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let attestation = ws
        .sign_release_snapshot(&lms_path, &mut lms_kp, "v1.0.0")
        .unwrap();
    let trust_root =
        ReleaseTrustRoot::active_from_public(&lms_kp.public, unix_now(), None).unwrap();

    let self_pin_denied = agent
        .post(&format!("{repo_url}/releases"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(AttachReleaseRequest {
            trust_root: Some(trust_root.clone()),
            attestation: attestation.clone(),
        })
        .unwrap();
    assert_eq!(
        self_pin_denied.status().as_u16(),
        403,
        "unprivileged tenant must not self-pin a new ReleaseTrustRoot"
    );

    let pin_resp = agent
        .post(&format!("{repo_url}/release-roots"))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(&trust_root)
        .unwrap();
    assert_eq!(pin_resp.status().as_u16(), 201);

    let mut forged_manifest = ws.release_manifest("v1.0.0-forged", None);
    forged_manifest.graph_sha512 = "0".repeat(128);
    let forged_att = lms_kp
        .sign_release_persisted(&lms_path, forged_manifest)
        .unwrap();
    let forged_graph_resp = agent
        .post(&format!("{repo_url}/releases"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(AttachReleaseRequest {
            trust_root: None,
            attestation: forged_att,
        })
        .unwrap();
    assert_eq!(
        forged_graph_resp.status().as_u16(),
        400,
        "release attestation with mismatched graphSha512 must be rejected"
    );

    let attach_resp = agent
        .post(&format!("{repo_url}/releases"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(AttachReleaseRequest {
            trust_root: None,
            attestation,
        })
        .unwrap();
    assert_eq!(attach_resp.status().as_u16(), 201);

    let lms_path_v2 = lms_dir.path().join("acme-release-root-v2.json");
    let mut lms_kp_v2 = LmsReleaseKeyPair::create_persisted(
        &lms_path_v2,
        "acme-release-root-v2",
        ket_crypto::HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let rot_att = lms_kp
        .sign_rotation_persisted(
            &lms_path,
            ReleaseRotationPayload {
                previous_key_id: lms_kp.public.key_id.clone(),
                previous_hss_public_key_hex: lms_kp.public.hss_public_key_hex.clone(),
                new_key_id: lms_kp_v2.public.key_id.clone(),
                new_hss_public_key_hex: lms_kp_v2.public.hss_public_key_hex.clone(),
                rotated_at_unix: unix_now(),
            },
        )
        .unwrap();
    let trust_root_v2 =
        ReleaseTrustRoot::active_from_public(&lms_kp_v2.public, unix_now(), Some(rot_att))
            .unwrap();
    let att_v2 = ws
        .sign_release_snapshot(&lms_path_v2, &mut lms_kp_v2, "v1.0.1")
        .unwrap();
    let attach_rotated_resp = agent
        .post(&format!("{repo_url}/releases"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(AttachReleaseRequest {
            trust_root: Some(trust_root_v2.clone()),
            attestation: att_v2,
        })
        .unwrap();
    assert_eq!(
        attach_rotated_resp.status().as_u16(),
        201,
        "valid signed ReleaseRotationAttestation chain must be accepted"
    );

    let bundle: SlsaProvenanceBundle =
        remote::fetch_provenance_url(&repo_url, Some(&auth)).unwrap();
    assert_eq!(bundle.statement_type, IN_TOTO_STATEMENT_V1);
    assert_eq!(bundle.predicate_type, SLSA_PROVENANCE_V1);
    assert_eq!(bundle.ket_audit.entry_count, 2);
    assert_eq!(bundle.ket_audit.log_entries.len(), 2);
    assert!(bundle.ket_audit.tip_attestation.is_some());
    assert!(bundle.statement_signature.is_some());
    assert_eq!(bundle.release_attestations.len(), 2);

    let ca_pub = server.manager.ca.ca_public_key();
    let mut verifier_keys = ws.keys.clone();
    verifier_keys.register_public_key(&ca_pub.actor_id, &ca_pub.public_key_b64);
    let pinned_roots = vec![trust_root, trust_root_v2];

    let report = verify_slsa_provenance_bundle(&bundle, Some(&verifier_keys), &pinned_roots);
    assert!(report.ok, "unexpected provenance errors: {:?}", report.errors);
    assert!(report.audit_chain_valid);
    assert!(report.audit_signatures_verified);
    assert!(report.statement_signature_verified);
    assert!(report.tip_attestation_verified);
    assert_eq!(report.checked_audit_entries, 2);
    assert_eq!(report.verified_release_attestations, 2);

    let lms_only_report = verify_slsa_provenance_bundle(&bundle, None, &pinned_roots);
    assert!(
        lms_only_report.ok,
        "unexpected LMS-only provenance errors: {:?}",
        lms_only_report.errors
    );
    assert_eq!(lms_only_report.verified_release_attestations, 2);

    let untrusted_report = verify_slsa_provenance_bundle(&bundle, None, &[]);
    assert!(!untrusted_report.ok);

    let mut tampered_subject = bundle.clone();
    tampered_subject.subject[0]
        .digest
        .insert("sha256".to_string(), "0".repeat(64));
    let tampered_subject_report =
        verify_slsa_provenance_bundle(&tampered_subject, Some(&verifier_keys), &pinned_roots);
    assert!(!tampered_subject_report.ok);
    assert!(!tampered_subject_report.statement_signature_verified);

    let mut tampered = bundle;
    tampered.ket_audit.entries[1].entry_hash = "f".repeat(128);
    let tampered_report =
        verify_slsa_provenance_bundle(&tampered, Some(&verifier_keys), &pinned_roots);
    assert!(!tampered_report.ok);
    assert!(!tampered_report.audit_chain_valid);

    server.stop();
}

#[test]
fn s3_object_store_sigv4_and_structured_sql_metadata_store_roundtrip() {
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let saw_sigv4 = Arc::new(Mutex::new(0usize));
    let obj_clone = objects;
    let sig_clone = saw_sigv4.clone();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        content_len = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + 4 + content_len {
                        break;
                    }
                }
            }
            let Some(end) = header_end else {
                continue;
            };
            let head = String::from_utf8_lossy(&raw[..end]).to_string();
            let body = raw[end + 4..].to_vec();
            let first_line = head.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path_and_q = parts.next().unwrap_or("/");
            let (path, query) = path_and_q.split_once('?').unwrap_or((path_and_q, ""));

            let has_sigv4 = head
                .lines()
                .any(|l| l.starts_with("Authorization: AWS4-HMAC-SHA256 ") || l.starts_with("authorization: AWS4-HMAC-SHA256 "));
            if has_sigv4 {
                *sig_clone.lock().unwrap() += 1;
            }

            let key = path.trim_start_matches("/ket-bucket/").to_string();
            let (status, resp_body) = match method {
                "PUT" => {
                    obj_clone.lock().unwrap().insert(key, body);
                    ("200 OK", Vec::new())
                }
                "GET" if query.contains("list-type=2") => {
                    let keys: Vec<String> = obj_clone.lock().unwrap().keys().cloned().collect();
                    let mut xml = String::from("<ListBucketResult>");
                    for k in keys {
                        xml.push_str("<Contents><Key>");
                        xml.push_str(&k);
                        xml.push_str("</Key></Contents>");
                    }
                    xml.push_str("</ListBucketResult>");
                    ("200 OK", xml.into_bytes())
                }
                "GET" => {
                    let found = obj_clone.lock().unwrap().get(&key).cloned();
                    match found {
                        Some(data) => ("200 OK", data),
                        None => ("404 Not Found", Vec::new()),
                    }
                }
                "HEAD" => {
                    if obj_clone.lock().unwrap().contains_key(&key) {
                        ("200 OK", Vec::new())
                    } else {
                        ("404 Not Found", Vec::new())
                    }
                }
                "DELETE" => {
                    obj_clone.lock().unwrap().remove(&key);
                    ("204 No Content", Vec::new())
                }
                _ => ("405 Method Not Allowed", Vec::new()),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.write_all(&resp_body);
        }
    });

    let s3 = Arc::new(S3ObjectStore::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "us-east-1".to_string(),
        bucket: "ket-bucket".to_string(),
        prefix: "prod".to_string(),
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        session_token: None,
        path_style: true,
    }));

    assert!(s3.put_object("acme/app", "blob1.json", b"hello-s3").unwrap());
    assert!(s3.has_object("acme/app", "blob1.json").unwrap());
    assert_eq!(
        s3.get_object("acme/app", "blob1.json").unwrap(),
        Some(b"hello-s3".to_vec())
    );
    assert_eq!(s3.get_object("acme/other", "blob1.json").unwrap(), None);
    let listed = s3.list_objects("acme/app", "blob").unwrap();
    assert_eq!(listed, vec!["blob1.json".to_string()]);
    s3.delete_object("acme/app", "blob1.json").unwrap();
    assert!(!s3.has_object("acme/app", "blob1.json").unwrap());
    assert!(*saw_sigv4.lock().unwrap() >= 6);

    let sql_meta = Arc::new(StructuredSqlMetadataStore::new(InMemorySqlBackend::default()));
    let ca_keys = ActorKeyPair::generate("sql-s3-ca").unwrap();
    let mut server = KetServerHandle::start(KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_keys.actor_id.clone(),
        admin_token: "cloud-admin".to_string(),
        object_store: s3,
        metadata_store: sql_meta.clone(),
        ca_keys,
        oidc_providers: vec![],
        telemetry: TelemetryCollector::new("ket-cloud-test"),
        tls: None,
        worker_threads: None,
        max_blocking_tasks: None,
        mcp_session_ttl_secs: DEFAULT_MCP_SESSION_TTL_SECS,
        max_mcp_sessions: DEFAULT_MAX_MCP_SESSIONS,
    })
    .unwrap();

    let org = server
        .manager
        .create_or_update_org(
            "cloudorg",
            "Cloud Org",
            OrgCapabilityPolicy::new("cloudorg", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    assert_eq!(sql_meta.get_org("cloudorg").unwrap().unwrap(), org);
    server
        .manager
        .create_repo("cloudorg", "service", RepoCapabilityOverride::default())
        .unwrap();
    let tok = server
        .manager
        .issue_tenant_token("cloudorg", "service", "cloud-dev", true)
        .unwrap();

    let (_dir, mut ws, key) = make_ts_fixture("cloud-dev");
    server
        .manager
        .enroll_repo_actor("cloudorg", "service", "cloud-dev", &key.public_key_b64, None)
        .unwrap();
    land_price_edit(&mut ws, &key, 555);
    let repo_url = format!("{}/v1/repos/cloudorg/service", server.addr);
    let auth = RemoteAuth::bearer(tok);
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let replica_dir = tempdir().unwrap();
    let mut replica = open_workspace(replica_dir.path());
    replica
        .keys
        .register_public_key("cloud-dev", &key.public_key_b64);
    remote::pull_url(&mut replica, &repo_url, Some(&auth)).unwrap();
    assert_eq!(replica.repo.graph, ws.repo.graph);
    assert_eq!(
        sql_meta.list_audit_entries("cloudorg", "service").unwrap().len(),
        1
    );

    server.stop();
}

#[test]
fn oidc_hardening_rejects_malformed_repo_unpinned_ids_can_issue_certs_escalation_and_non_monotonic_rules() {
    let gha_idp = Ed25519OidcSigner::generate("gha-hardened").unwrap();
    let okta_idp = Es256OidcSigner::generate("okta-hardened").unwrap();

    let restricted_ceiling = CapabilityPolicy {
        can_sync_remote: true,
        can_issue_certs: false,
        allow_new_network_effect: true,
        ..CapabilityPolicy::default()
    };

    let gha_provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "gha-strict".to_string(),
        kind: OidcProviderKind::GitHubActions,
        issuer: "https://token.actions.githubusercontent.com".to_string(),
        audience: "ket-server".to_string(),
        default_org: "acme".to_string(),
        default_policy_ceiling: restricted_ceiling.clone(),
        default_require_approval: false,
        allowed_repos: vec!["acme/payments".to_string()],
        allowed_repository_owner_ids: vec!["1001".to_string()],
        repo_id_bindings: BTreeMap::from([("acme/payments".to_string(), "2001".to_string())]),
        claim_rules: vec![],
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(gha_idp.jwks())),
    };

    let okta_provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "okta-monotonic".to_string(),
        kind: OidcProviderKind::OktaSso,
        issuer: "https://acme.okta.com/oauth2/default".to_string(),
        audience: "ket-server".to_string(),
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy {
            can_sync_remote: true,
            allow_new_network_effect: true,
            can_issue_certs: false,
            ..CapabilityPolicy::default()
        },
        default_require_approval: false,
        allowed_repos: vec!["acme/*".to_string()],
        allowed_repository_owner_ids: vec![],
        repo_id_bindings: BTreeMap::new(),
        claim_rules: vec![
            OidcClaimPolicyRule {
                claim_key: "groups".to_string(),
                claim_value: "restricted".to_string(),
                policy_ceiling: CapabilityPolicy {
                    can_sync_remote: true,
                    allow_new_network_effect: false,
                    can_issue_certs: false,
                    ..CapabilityPolicy::default()
                },
                require_approval: true,
                allowed_repos: vec!["acme/payments".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                allowed_read_modules: vec![],
                allowed_secret_scopes: vec![],
            },
            OidcClaimPolicyRule {
                claim_key: "groups".to_string(),
                claim_value: "devs".to_string(),
                policy_ceiling: CapabilityPolicy::operator_full(),
                require_approval: false,
                allowed_repos: vec!["acme/*".to_string()],
                allowed_tracks: vec!["*".to_string()],
                allowed_modules: vec!["*".to_string()],
                allowed_read_modules: vec![],
                allowed_secret_scopes: vec![],
            },
        ],
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(okta_idp.jwks())),
    };

    let srv_dir = tempdir().unwrap();
    let admin = "oidc-hardening-admin";
    let mut server = start_local_server(
        srv_dir.path(),
        admin,
        vec![gha_provider, okta_provider],
        None,
    );
    let agent = http_agent();

    let mut org_policy = OrgCapabilityPolicy::new("acme", restricted_ceiling);
    org_policy.allowed_tracks = vec!["dev".to_string(), "staging".to_string()];
    org_policy.allowed_modules = vec!["pricing".to_string(), "tax".to_string()];
    server
        .manager
        .create_or_update_org("acme", "Acme", org_policy)
        .unwrap();
    server
        .manager
        .create_repo("acme", "payments", RepoCapabilityOverride::default())
        .unwrap();
    server
        .manager
        .create_repo("acme", "billing", RepoCapabilityOverride::default())
        .unwrap();

    let now = unix_now();
    let key = ActorKeyPair::generate("ci-agent").unwrap();

    let malformed_repo_jwt = gha_idp
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "ket-server",
            "sub": "repo:malformed",
            "repository": "no-slash-malformed",
            "repository_id": "2001",
            "repository_owner_id": "1001",
            "actor": "ci",
            "exp": now + 600,
        }))
        .unwrap();
    let malformed_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: malformed_repo_jwt,
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        malformed_resp.status().as_u16(),
        401,
        "malformed repository claim must fail closed and never fall back to allowedRepos"
    );

    let missing_ids_jwt = gha_idp
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "ket-server",
            "sub": "repo:acme/payments:ref:refs/heads/main",
            "repository": "acme/payments",
            "actor": "ci",
            "exp": now + 600,
        }))
        .unwrap();
    let missing_ids_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: missing_ids_jwt,
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(missing_ids_resp.status().as_u16(), 401);

    let wrong_repo_id_jwt = gha_idp
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "ket-server",
            "sub": "repo:acme/payments:ref:refs/heads/main",
            "repository": "acme/payments",
            "repository_id": "9999",
            "repository_owner_id": "1001",
            "actor": "ci",
            "exp": now + 600,
        }))
        .unwrap();
    let wrong_repo_id_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: wrong_repo_id_jwt,
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        wrong_repo_id_resp.status().as_u16(),
        403,
        "renamed repo with different repository_id must be rejected"
    );

    let valid_gha_jwt = gha_idp
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "ket-server",
            "sub": "repo:acme/payments:ref:refs/heads/main",
            "repository": "acme/payments",
            "repository_id": "2001",
            "repository_owner_id": "1001",
            "actor": "ci",
            "exp": now + 600,
        }))
        .unwrap();

    let can_issue_escalation = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: valid_gha_jwt.clone(),
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                can_sync_remote: true,
                can_issue_certs: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        can_issue_escalation.status().as_u16(),
        403,
        "canIssueCerts must be rejected when disallowed by policy"
    );

    let env_escalation = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: valid_gha_jwt.clone(),
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["prod".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        env_escalation.status().as_u16(),
        403,
        "allowedEnvs exceeding org policy must be rejected"
    );

    let module_escalation = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: valid_gha_jwt,
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["secrets".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        module_escalation.status().as_u16(),
        403,
        "allowedModules exceeding org policy must be rejected"
    );

    let okta_multi_rule_jwt = okta_idp
        .sign_jwt(&json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "ket-server",
            "sub": "u-multi",
            "preferred_username": "bob@acme.dev",
            "groups": ["restricted", "devs"],
            "exp": now + 600,
        }))
        .unwrap();

    let non_monotonic_approval_bypass = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: okta_multi_rule_jwt.clone(),
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                require_approval: false,
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        non_monotonic_approval_bypass.status().as_u16(),
        403,
        "later claim rule must not clear requireApproval set by earlier rule"
    );

    let non_monotonic_net_bypass = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: okta_multi_rule_jwt.clone(),
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                require_approval: true,
                allow_network_effects: true,
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        non_monotonic_net_bypass.status().as_u16(),
        403,
        "later claim rule must not re-enable allowNewNetworkEffect disallowed by earlier rule"
    );

    let non_monotonic_repo_bypass = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: okta_multi_rule_jwt.clone(),
            subject_public_key_b64: key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "billing".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                require_approval: true,
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(
        non_monotonic_repo_bypass.status().as_u16(),
        403,
        "later claim rule must not widen allowedRepos beyond earlier rule"
    );

    let monotonic_valid = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: okta_multi_rule_jwt,
            subject_public_key_b64: key.public_key_b64,
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_tracks: vec!["dev".to_string()],
                allowed_modules: vec!["pricing".to_string()],
                require_approval: true,
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(monotonic_valid.status().as_u16(), 200);

    server.stop();
}

#[test]
fn historical_crl_revocation_preserves_sync_while_blocking_revoked_actor_and_scoping_sse_per_org() {
    let srv_dir = tempdir().unwrap();
    let admin = "hist-crl-admin";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], None);
    let agent = http_agent();

    for org in ["acme", "beta"] {
        server
            .manager
            .create_or_update_org(
                org,
                org,
                OrgCapabilityPolicy::new(org, CapabilityPolicy::operator_full()),
            )
            .unwrap();
        server
            .manager
            .create_repo(org, "app", RepoCapabilityOverride::default())
            .unwrap();
    }

    let acme_tok = server
        .manager
        .issue_tenant_token("acme", "app", "alice", true)
        .unwrap();
    let bob_tok = server
        .manager
        .issue_tenant_token("acme", "app", "bob", true)
        .unwrap();
    let beta_tok = server
        .manager
        .issue_tenant_token("beta", "app", "carol", true)
        .unwrap();

    let acme_url = format!("{}/v1/repos/acme/app", server.addr);
    let (_alice_dir, mut alice_ws, alice_key) = make_ts_fixture("alice");
    server
        .manager
        .enroll_repo_actor("acme", "app", "alice", &alice_key.public_key_b64, None)
        .unwrap();
    land_price_edit(&mut alice_ws, &alice_key, 11);
    let alice_auth = RemoteAuth::bearer(&acme_tok);
    let p1 = remote::push_url(&alice_ws, &acme_url, Some(&alice_auth)).unwrap();
    assert_eq!(p1.frontier, "F1");

    let mut acme_rx = server.manager.subscribe_repo_events("acme", "app");
    let mut beta_rx = server.manager.subscribe_repo_events("beta", "app");

    let revoke_resp = agent
        .post(&format!("{}/v1/ca/revoke", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(RevokeCertRequest {
            cert_id: "alice-cert-1".to_string(),
            actor_id: Some("alice".to_string()),
            reason: "offboarding".to_string(),
            org: Some("acme".to_string()),
            expires_at: None,
            excise_history: false,
        })
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);

    let ev = acme_rx
        .try_recv()
        .expect("acme subscriber must receive org-scoped excision event");
    assert_eq!(ev.event.schema_version, 1);
    assert_eq!(ev.event.event_type, "crl.excision");
    assert_eq!(ev.event.tenant, "acme/app");
    assert_eq!(ev.event.payload["org"], "acme");
    assert_eq!(ev.event.payload["excisedActor"], "alice");
    assert!(
        beta_rx.try_recv().is_err(),
        "unrelated org beta must NOT receive acme excision SSE event"
    );

    land_price_edit(&mut alice_ws, &alice_key, 12);
    let alice_post_revoke_err =
        remote::push_url(&alice_ws, &acme_url, Some(&alice_auth)).unwrap_err();
    assert!(
        alice_post_revoke_err.contains("401"),
        "revoked actor must not push new commits: {alice_post_revoke_err}"
    );

    let bob_dir = tempdir().unwrap();
    let bob_root = bob_dir.path().join("project");
    let bob_home = bob_dir.path().join("ket-home");
    fs::create_dir_all(&bob_root).unwrap();
    let (_, _, bob_key) = init_ket_workspace_in(&bob_root, "bob", Some(&bob_home)).unwrap();
    server
        .manager
        .enroll_repo_actor("acme", "app", "bob", &bob_key.public_key_b64, None)
        .unwrap();
    let mut bob_ws = open_workspace(bob_dir.path());
    bob_ws.register_public_key_agent(
        "alice",
        &alice_key.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    bob_ws.persist_all().unwrap();
    let bob_auth = RemoteAuth::bearer(&bob_tok);
    let pulled = remote::pull_url(&mut bob_ws, &acme_url, Some(&bob_auth)).unwrap();
    assert_eq!(pulled.frontier, "F1");
    land_price_edit(&mut bob_ws, &bob_key, 22);

    let bob_push = remote::push_url(&bob_ws, &acme_url, Some(&bob_auth)).unwrap();
    assert_eq!(
        bob_push.frontier, "F2",
        "non-revoked actor must be able to push on top of pre-revocation historical commits"
    );

    let carol_dir = tempdir().unwrap();
    let mut carol_ws = open_workspace(carol_dir.path());
    carol_ws
        .keys
        .register_public_key("alice", &alice_key.public_key_b64);
    carol_ws
        .keys
        .register_public_key("bob", &bob_key.public_key_b64);
    let carol_pull = remote::pull_url(&mut carol_ws, &acme_url, Some(&bob_auth)).unwrap();
    assert_eq!(carol_pull.frontier, "F2");
    assert!(carol_ws
        .repo
        .graph
        .get_node("fn_lib_price")
        .unwrap()
        .body
        .contains("return 22"));

    let _ = beta_tok;
    server.stop();
}

#[test]
fn tenant_token_expiration_revocation_and_jwks_https_timeout_enforcement() {
    let srv_dir = tempdir().unwrap();
    let admin = "tok-lifecycle-admin";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], None);
    let agent = http_agent();

    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "payments", RepoCapabilityOverride::default())
        .unwrap();

    let mut tok_resp = agent
        .post(&format!("{}/v1/repos/acme/payments/tokens", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "actorId": "dev-a", "canWrite": true, "ttlSecs": 300 }))
        .unwrap();
    assert_eq!(tok_resp.status().as_u16(), 201);
    let issued: Value = tok_resp.body_mut().read_json().unwrap();
    let token = issued["token"].as_str().unwrap().to_string();
    let token_id = issued["tokenId"].as_str().unwrap().to_string();
    assert!(issued["expiresAt"].as_u64().unwrap() > unix_now());

    let ok_before = agent
        .get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr))
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(ok_before.status().as_u16(), 200);

    let revoke_tok = agent
        .delete(&format!(
            "{}/v1/repos/acme/payments/tokens/{token_id}",
            server.addr
        ))
        .header("Authorization", &format!("Bearer {admin}"))
        .call()
        .unwrap();
    assert_eq!(revoke_tok.status().as_u16(), 200);

    let denied_after_revoke = agent
        .get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr))
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(
        denied_after_revoke.status().as_u16(),
        401,
        "revoked tenant token must be rejected"
    );

    let expired_raw = "ket_tok_expired_deterministic_test_token";
    server
        .manager
        .metadata
        .register_tenant_token(TenantTokenRecord {
            token_sha256: ket_server::hash_bearer_token(expired_raw),
            token_id: "tok_expired".to_string(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            actor_id: "dev-expired".to_string(),
            can_write: true,
            can_manage_policy: false,
            created_at: unix_now().saturating_sub(100),
            expires_at: Some(unix_now().saturating_sub(10)),
            revoked: false,
            revoked_at: None,
        })
        .unwrap();
    let denied_expired = agent
        .get(&format!("{}/v1/repos/acme/payments/sync/refs", server.addr))
        .header("Authorization", &format!("Bearer {expired_raw}"))
        .call()
        .unwrap();
    assert_eq!(
        denied_expired.status().as_u16(),
        401,
        "expired tenant token must be rejected"
    );

    let plaintext_default_err = HttpJwksProvider::new("http://127.0.0.1:9/jwks", 60)
        .get_jwks()
        .unwrap_err();
    assert!(plaintext_default_err.to_string().contains("https://"));

    let non_loopback_err = HttpJwksProvider::new("http://example.com/jwks", 60)
        .with_allow_loopback_http(true)
        .get_jwks()
        .unwrap_err();
    assert!(non_loopback_err.to_string().contains("loopback"));

    let userinfo_bypass_err = HttpJwksProvider::new("http://127.0.0.1@example.com/jwks", 60)
        .with_allow_loopback_http(true)
        .get_jwks()
        .unwrap_err();
    assert!(userinfo_bypass_err.to_string().contains("authority"));

    let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_thread = thread::spawn(move || {
        if let Ok((_stream, _)) = slow_listener.accept() {
            thread::sleep(Duration::from_secs(2));
        }
    });
    let start = std::time::Instant::now();
    let timeout_err = HttpJwksProvider::new(format!("http://{slow_addr}/jwks"), 60)
        .with_allow_loopback_http(true)
        .with_timeout(Duration::from_millis(250))
        .get_jwks()
        .unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "JWKS fetch should time out promptly, got error: {timeout_err}"
    );
    let _ = slow_thread.join();

    server.stop();
}

#[test]
fn concurrent_repo_creation_and_metadata_updates_never_clobber_and_replicas_detect_cas_conflicts() {
    let dir = tempdir().unwrap();
    let mut server = start_local_server(dir.path(), "race-admin", vec![], None);
    server
        .manager
        .create_or_update_org(
            "raceorg",
            "Race Org",
            OrgCapabilityPolicy::new("raceorg", CapabilityPolicy::operator_full()),
        )
        .unwrap();

    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let mgr = server.manager.clone();
        let b = barrier.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            mgr.create_repo("raceorg", "contested", RepoCapabilityOverride::default())
        }));
    }
    let mut created = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => created += 1,
            Err(TenantError::Conflict(_)) => conflicts += 1,
            Err(other) => panic!("unexpected error during concurrent create_repo: {other}"),
        }
    }
    assert_eq!(created, 1, "exactly one concurrent create_repo must win");
    assert_eq!(conflicts, 7, "all losing concurrent create_repo calls must conflict");

    let tok = server
        .manager
        .issue_tenant_token("raceorg", "contested", "dev-a", true)
        .unwrap();
    let (_ws_dir, mut ws, key) = make_ts_fixture("dev-a");
    server
        .manager
        .enroll_repo_actor("raceorg", "contested", "dev-a", &key.public_key_b64, None)
        .unwrap();
    land_price_edit(&mut ws, &key, 999);
    let repo_url = format!("{}/v1/repos/raceorg/contested", server.addr);
    let auth = RemoteAuth::bearer(tok);

    let sync_barrier = Arc::new(std::sync::Barrier::new(3));
    let b1 = sync_barrier.clone();
    let mgr_policy = server.manager.clone();
    let t_policy = thread::spawn(move || {
        b1.wait();
        let strict = RepoCapabilityOverride {
            allow_new_network_effect: Some(false),
            ..RepoCapabilityOverride::default()
        };
        mgr_policy
            .update_repo_policy("raceorg", "contested", strict)
            .unwrap();
    });

    let b2 = sync_barrier.clone();
    let mgr_root = server.manager.clone();
    let t_root = thread::spawn(move || {
        let lms = LmsReleaseKeyPair::generate("race-root").unwrap();
        let root = ReleaseTrustRoot::active_from_public(&lms.public, unix_now(), None).unwrap();
        b2.wait();
        mgr_root
            .pin_release_trust_root("raceorg", "contested", root)
            .unwrap();
    });

    let b3 = sync_barrier;
    let t_push = thread::spawn(move || {
        b3.wait();
        remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();
    });

    t_policy.join().unwrap();
    t_root.join().unwrap();
    t_push.join().unwrap();

    let final_repo = server
        .manager
        .metadata
        .get_repo("raceorg", "contested")
        .unwrap()
        .unwrap();
    assert_eq!(
        final_repo.repo_override.allow_new_network_effect,
        Some(false),
        "policy update must survive concurrent push and root pin"
    );
    assert_eq!(
        final_repo.release_trust_roots.len(),
        1,
        "release trust root pin must survive concurrent policy update and push"
    );
    assert_eq!(
        final_repo.latest_frontier.as_deref(),
        Some("F1"),
        "sync push frontier must survive concurrent metadata updates"
    );
    assert_eq!(
        server
            .manager
            .metadata
            .list_audit_entries("raceorg", "contested")
            .unwrap()
            .len(),
        1
    );

    let shared_meta = Arc::new(StructuredSqlMetadataStore::new(InMemorySqlBackend::default()));
    let shared_objs = Arc::new(InMemoryObjectStore::default());
    let ca_keys = ActorKeyPair::generate("replica-ca").unwrap();
    let ca_a = Arc::new(
        ket_server::CaService::new(ca_keys.clone(), vec![], shared_meta.clone()).unwrap(),
    );
    let ca_b = Arc::new(ket_server::CaService::new(ca_keys, vec![], shared_meta.clone()).unwrap());
    let replica_a = TenantManager::new(
        shared_objs.clone(),
        shared_meta.clone(),
        ca_a,
        TelemetryCollector::new("replica-a"),
        "adm",
    );
    let replica_b = TenantManager::new(
        shared_objs,
        shared_meta.clone(),
        ca_b,
        TelemetryCollector::new("replica-b"),
        "adm",
    );
    replica_a
        .create_or_update_org(
            "reporg",
            "Replica Org",
            OrgCapabilityPolicy::new("reporg", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    replica_a
        .create_repo("reporg", "svc", RepoCapabilityOverride::default())
        .unwrap();
    assert!(matches!(
        replica_b.create_repo("reporg", "svc", RepoCapabilityOverride::default()),
        Err(TenantError::Conflict(_))
    ));
    let snapshot_v0 = shared_meta.get_repo("reporg", "svc").unwrap().unwrap();
    replica_a
        .update_repo_policy(
            "reporg",
            "svc",
            RepoCapabilityOverride {
                allow_new_network_effect: Some(false),
                ..RepoCapabilityOverride::default()
            },
        )
        .unwrap();
    assert!(matches!(
        shared_meta.compare_and_swap_repo(snapshot_v0.version, snapshot_v0),
        Err(StorageError::Conflict(_))
    ));

    server.stop();
}

#[test]
fn bounded_mcp_sessions_evict_by_ttl_and_max_cap() {
    let store = McpSessionStore::new(10, 2);
    let s1 = store.create_session("acme/a".into(), 100).unwrap();
    let s2 = store.create_session("acme/a".into(), 101).unwrap();
    assert_eq!(store.len(), 2);
    assert!(store.validate_and_touch(&s1, "acme/a", 105));
    let s3 = store.create_session("acme/a".into(), 106).unwrap();
    assert_eq!(store.len(), 2);
    assert!(
        !store.validate_and_touch(&s2, "acme/a", 107),
        "least-recently-used session s2 must be evicted at cap"
    );
    assert!(store.validate_and_touch(&s1, "acme/a", 107));
    assert!(store.validate_and_touch(&s3, "acme/a", 107));
    assert!(
        !store.validate_and_touch(&s1, "acme/a", 120),
        "idle session must expire after TTL"
    );
    assert_eq!(store.len(), 0);

    let dir = tempdir().unwrap();
    let mut cfg = KetServerConfig::local(dir.path(), "127.0.0.1:0", "mcp-cap-admin").unwrap();
    cfg.max_mcp_sessions = 2;
    cfg.mcp_session_ttl_secs = 60;
    let mut server = KetServerHandle::start(cfg).unwrap();
    server
        .manager
        .create_or_update_org(
            "mcporg",
            "MCP Org",
            OrgCapabilityPolicy::new("mcporg", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("mcporg", "repo", RepoCapabilityOverride::default())
        .unwrap();
    let tok = server
        .manager
        .issue_tenant_token("mcporg", "repo", "agent-1", false)
        .unwrap();

    let agent = http_agent();
    let mcp_url = format!("{}/v1/repos/mcporg/repo/mcp", server.addr);
    let mut session_ids = Vec::new();
    for idx in 0..3 {
        let resp = agent
            .post(&mcp_url)
            .header("Authorization", &format!("Bearer {tok}"))
            .send_json(json!({ "jsonrpc": "2.0", "id": idx, "method": "initialize" }))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let sid = resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        session_ids.push(sid);
    }
    let evicted = agent
        .post(&mcp_url)
        .header("Authorization", &format!("Bearer {tok}"))
        .header("mcp-session-id", &session_ids[0])
        .send_json(json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }))
        .unwrap();
    assert_eq!(
        evicted.status().as_u16(),
        403,
        "evicted oldest MCP session must be rejected"
    );
    let kept = agent
        .post(&mcp_url)
        .header("Authorization", &format!("Bearer {tok}"))
        .header("mcp-session-id", &session_ids[2])
        .send_json(json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/list" }))
        .unwrap();
    assert_eq!(kept.status().as_u16(), 200);

    server.stop();
}

#[derive(Debug)]
struct SlowObjectStore {
    inner: InMemoryObjectStore,
    delay: Duration,
}

impl ObjectStore for SlowObjectStore {
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError> {
        thread::sleep(self.delay);
        self.inner.put_object(namespace, key, bytes)
    }

    fn get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        thread::sleep(self.delay);
        self.inner.get_object(namespace, key)
    }

    fn has_object(&self, namespace: &str, key: &str) -> Result<bool, StorageError> {
        self.inner.has_object(namespace, key)
    }

    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError> {
        self.inner.list_objects(namespace, prefix)
    }

    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        self.inner.delete_object(namespace, key)
    }
}

#[test]
fn blocking_storage_work_does_not_starve_async_runtime_healthz() {
    let dir = tempdir().unwrap();
    let mut cfg = KetServerConfig::local(dir.path(), "127.0.0.1:0", "async-admin").unwrap();
    cfg.worker_threads = Some(2);
    cfg.max_blocking_tasks = Some(8);
    cfg.object_store = Arc::new(SlowObjectStore {
        inner: InMemoryObjectStore::default(),
        delay: Duration::from_millis(250),
    });
    let mut server = KetServerHandle::start(cfg).unwrap();
    server
        .manager
        .create_or_update_org(
            "sloworg",
            "Slow Org",
            OrgCapabilityPolicy::new("sloworg", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("sloworg", "app", RepoCapabilityOverride::default())
        .unwrap();
    let tok = server
        .manager
        .issue_tenant_token("sloworg", "app", "dev", true)
        .unwrap();

    let payload = b"{\"ok\":true}".to_vec();
    let hash = hex::encode(<sha2::Sha384 as sha2::Digest>::digest(&payload));
    let mut slow_threads = Vec::new();
    for _ in 0..4 {
        let url = format!(
            "{}/v1/repos/sloworg/app/sync/objects/{hash}?ext=json",
            server.addr
        );
        let auth = format!("Bearer {tok}");
        let body = payload.clone();
        slow_threads.push(thread::spawn(move || {
            let agent = http_agent();
            let resp = agent
                .post(&url)
                .header("Authorization", &auth)
                .send(&body[..])
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
        }));
    }

    thread::sleep(Duration::from_millis(30));
    let health_start = std::time::Instant::now();
    let health_resp = http_agent()
        .get(&format!("{}/healthz", server.addr))
        .call()
        .unwrap();
    assert_eq!(health_resp.status().as_u16(), 200);
    assert!(
        health_start.elapsed() < Duration::from_millis(150),
        "healthz must stay responsive while blocking storage I/O runs on spawn_blocking"
    );

    for t in slow_threads {
        t.join().unwrap();
    }
    server.stop();
}

#[test]
fn oidc_bootstrap_config_file_registers_provider_and_mints_cert() {
    let dir = tempdir().unwrap();
    let signer = Ed25519OidcSigner::generate("file-boot-idp").unwrap();
    let oidc_path = dir.path().join("oidc-providers.json");
    let config_doc = json!([{
        "providerId": "boot-gha",
        "kind": "git_hub_actions",
        "issuer": "https://token.actions.githubusercontent.com",
        "audience": "ket-server",
        "defaultOrg": "bootorg",
        "defaultPolicyCeiling": CapabilityPolicy::operator_full(),
        "allowedRepos": ["bootorg/svc"],
        "allowedRepositoryOwnerIds": ["777"],
        "repoIdBindings": { "bootorg/svc": "888" },
        "staticJwks": signer.jwks()
    }, {
        "providerId": "kethub-better-auth",
        "kind": "generic_oidc",
        "issuer": "https://kethub.dev",
        "audience": "kethub-api",
        "defaultOrg": "bootorg",
        "allowedSubjects": ["pilot"],
        "allowedRepos": ["bootorg/svc"],
        "staticJwks": signer.jwks()
    }]);
    fs::write(&oidc_path, serde_json::to_vec_pretty(&config_doc).unwrap()).unwrap();

    let providers = load_oidc_providers_from_path(&oidc_path).unwrap();
    let mut cfg = KetServerConfig::local(dir.path(), "127.0.0.1:0", "boot-admin").unwrap();
    cfg.oidc_providers = providers;
    let mut server = KetServerHandle::start(cfg).unwrap();

    server
        .manager
        .create_or_update_org(
            "bootorg",
            "Boot Org",
            OrgCapabilityPolicy::new("bootorg", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("bootorg", "svc", RepoCapabilityOverride::default())
        .unwrap();

    let now = unix_now();
    let jwt = signer
        .sign_jwt(&json!({
            "iss": "https://token.actions.githubusercontent.com",
            "sub": "repo:bootorg/svc:ref:refs/heads/main",
            "aud": "ket-server",
            "repository": "bootorg/svc",
            "repository_owner_id": "777",
            "repository_id": "888",
            "actor": "ci-bot",
            "exp": now + 300,
            "iat": now
        }))
        .unwrap();
    let client_kp = ActorKeyPair::generate("ci-bot").unwrap();
    let mut resp = http_agent()
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: jwt,
            org: "bootorg".to_string(),
            repo: "svc".to_string(),
            subject_public_key_b64: client_kp.public_key_b64,
            actor_id_hint: Some("ci-bot".to_string()),
            ttl_secs: 300,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope::default(),
        })
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let issued: OidcIssueResponse = resp.body_mut().read_json().unwrap();
    assert_eq!(issued.cert.actor_id, "gha:777:888:ci-bot");

    for (subject, expected) in [("pilot", 200), ("other", 403)] {
        let token = signer.sign_jwt(&json!({
            "iss": "https://kethub.dev", "sub": subject, "aud": "kethub-api",
            "exp": now + 300, "iat": now
        })).unwrap();
        let response = http_agent()
            .post(&format!("{}/v1/ca/issue", server.addr))
            .send_json(OidcIssueRequest {
                id_token: token,
                org: "bootorg".into(),
                repo: "svc".into(),
                subject_public_key_b64: ActorKeyPair::generate(subject).unwrap().public_key_b64,
                actor_id_hint: None,
                ttl_secs: 300,
                allowed_nodes: vec!["*".into()],
                requested_scope: CertScope::default(),
            })
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
    }

    server.stop();
}

#[test]
fn hosted_proposal_approval_enforces_author_derivation_slug_uniqueness_env_scope_crl_and_replay() {
    let dir = tempdir().unwrap();
    let admin = "admin-token-issue-119".to_string();
    let cfg = KetServerConfig::local(dir.path().join("server-data"), "127.0.0.1:0", &admin).unwrap();
    let mut server = KetServerHandle::start(cfg).unwrap();
    let agent = http_agent();

    let mut org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    org_policy.allowed_tracks = vec!["dev".to_string(), "staging".to_string(), "prod".to_string()];
    let org_resp = agent
        .post(&format!("{}/v1/orgs", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme Corp",
            "policy": org_policy,
        }))
        .unwrap();
    assert_eq!(org_resp.status().as_u16(), 201);

    let repo_resp = agent
        .post(&format!("{}/v1/orgs/acme/repos", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "repo": "payments",
            "policyOverride": RepoCapabilityOverride::default(),
        }))
        .unwrap();
    assert_eq!(repo_resp.status().as_u16(), 201);

    let token = server
        .manager
        .issue_tenant_token("acme", "payments", "dev-a", true)
        .unwrap();
    let pay_url = format!("{}/v1/repos/acme/payments", server.addr);
    let pay_auth = RemoteAuth::bearer(token.clone());

    let (_dir_a, mut ws_a, key_a) = make_ts_fixture("dev-a");
    let reviewer = ActorKeyPair::generate("reviewer-no-cert").unwrap();
    let revoked_rev = ActorKeyPair::generate("revoked-reviewer").unwrap();
    server
        .manager
        .enroll_repo_actor("acme", "payments", "dev-a", &key_a.public_key_b64, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme",
            "payments",
            "reviewer-no-cert",
            &reviewer.public_key_b64,
            None,
        )
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme",
            "payments",
            "revoked-reviewer",
            &revoked_rev.public_key_b64,
            None,
        )
        .unwrap();
    ws_a.register_public_key_agent(
        "reviewer-no-cert",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );
    ws_a.register_public_key_agent(
        "revoked-reviewer",
        &revoked_rev.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );
    ws_a.persist_all().unwrap();
    land_price_edit(&mut ws_a, &key_a, 42);
    remote::push_url(&ws_a, &pay_url, Some(&pay_auth)).unwrap();
    let patch_id = ws_a.log.entries.last().unwrap().patch.id.clone();

    let mut create_resp = agent
        .post(&format!("{pay_url}/proposals"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(CreateProposalRequest {
            slug: "hosted-119".to_string(),
            author: "spoofed-non-author".to_string(),
            base_track: Some("prod".to_string()),
            patch_ids: vec![patch_id.clone()],
        })
        .unwrap();
    assert_eq!(create_resp.status().as_u16(), 201);
    let pv: ket_core::Proposal = create_resp.body_mut().read_json().unwrap();
    assert_eq!(pv.author, "dev-a");
    assert_eq!(pv.authors, vec!["dev-a".to_string()]);

    let duplicate = agent
        .post(&format!("{pay_url}/proposals"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(CreateProposalRequest {
            slug: "hosted-119".to_string(),
            author: "spoofed-2".to_string(),
            base_track: Some("prod".to_string()),
            patch_ids: vec![patch_id],
        })
        .unwrap();
    assert_eq!(
        duplicate.status().as_u16(),
        409,
        "hosted create_proposal must reject silent slug overwrite"
    );

    let ws_id = ket_server::hosted_workspace_id("acme", "payments");
    let now = unix_now();

    let self_sig = key_a
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "hosted-119",
                "prod",
                &pv.base_frontier,
                &pv.patch_ids_digest(),
                "dev-a",
                None,
                "nonce-self",
                now,
            )
            .unwrap(),
        )
        .unwrap();
    let self_resp = agent
        .post(&format!("{pay_url}/proposals/hosted-119/approve"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(ApproveProposalRequest {
            approver_id: "dev-a".to_string(),
            approver_signature: self_sig,
            target_track: Some("prod".to_string()),
            nonce: "nonce-self".to_string(),
            timestamp: now,
            approver_cert: None,
            approver_cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(
        self_resp.status().as_u16(),
        403,
        "verified patch signer cannot bypass separation of duties via spoofed author"
    );

    let oidc_signer = Es256OidcSigner::generate("kid-119").unwrap();
    let staging_bot_key = ActorKeyPair::generate("okta:staging@acme.dev").unwrap();
    let provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "okta-119".to_string(),
        kind: OidcProviderKind::OktaSso,
        issuer: "https://acme.okta.com/oauth2/119".to_string(),
        audience: "ket-server-119".to_string(),
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["staging".to_string()],
            ..CapabilityPolicy::default()
        },
        default_require_approval: false,
        allowed_repos: vec!["acme/payments".to_string()],
        allowed_repository_owner_ids: vec![],
        repo_id_bindings: BTreeMap::new(),
        claim_rules: vec![],
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(oidc_signer.jwks())),
    };
    server.manager.ca.register_provider(provider);

    let id_token = oidc_signer
        .sign_jwt(&json!({
            "iss": "https://acme.okta.com/oauth2/119",
            "aud": "ket-server-119",
            "sub": "00u119",
            "preferred_username": "staging@acme.dev",
            "exp": now + 600,
            "iat": now,
        }))
        .unwrap();
    let mut issue_resp = agent
        .post(&format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token,
            subject_public_key_b64: staging_bot_key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "payments".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_modules: vec!["*".to_string()],
                allowed_tracks: vec!["staging".to_string()],
                can_approve_proposals: true,
                can_approve_tracks: vec!["staging".to_string()],
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(issue_resp.status().as_u16(), 200);
    let issued_staging_cert: OidcIssueResponse = issue_resp.body_mut().read_json().unwrap();
    let cert_actor = issued_staging_cert.cert.actor_id.clone();

    let staging_cert_sig = staging_bot_key
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "hosted-119",
                "prod",
                &pv.base_frontier,
                &pv.patch_ids_digest(),
                &cert_actor,
                Some(&issued_staging_cert.cert.cert_id),
                "nonce-cert-env",
                now,
            )
            .unwrap(),
        )
        .unwrap();
    let cert_env_denied = agent
        .post(&format!("{pay_url}/proposals/hosted-119/approve"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(ApproveProposalRequest {
            approver_id: cert_actor,
            approver_signature: staging_cert_sig,
            target_track: None,
            nonce: "nonce-cert-env".to_string(),
            timestamp: now,
            approver_cert: Some(issued_staging_cert.cert),
            approver_cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(
        cert_env_denied.status().as_u16(),
        403,
        "approver_cert lacking can_approve_tracks for proposal.base_track must be rejected"
    );

    let revoke_resp = agent
        .post(&format!("{}/v1/ca/revoke", server.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(RevokeCertRequest {
            cert_id: "manual-revoke-119".to_string(),
            actor_id: Some("revoked-reviewer".to_string()),
            reason: "compromised".to_string(),
            org: Some("acme".to_string()),
            expires_at: None,
            excise_history: false,
        })
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);

    let revoked_sig = revoked_rev
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "hosted-119",
                "prod",
                &pv.base_frontier,
                &pv.patch_ids_digest(),
                "revoked-reviewer",
                None,
                "nonce-revoked-nocert",
                now,
            )
            .unwrap(),
        )
        .unwrap();
    let revoked_denied = agent
        .post(&format!("{pay_url}/proposals/hosted-119/approve"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(ApproveProposalRequest {
            approver_id: "revoked-reviewer".to_string(),
            approver_signature: revoked_sig,
            target_track: Some("prod".to_string()),
            nonce: "nonce-revoked-nocert".to_string(),
            timestamp: now,
            approver_cert: None,
            approver_cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(
        revoked_denied.status().as_u16(),
        401,
        "CRL-revoked approver with approver_cert: None must be rejected"
    );

    server
        .manager
        .update_repo_policy(
            "acme",
            "payments",
            RepoCapabilityOverride {
                can_approve_tracks: Some(vec!["staging".to_string()]),
                ..RepoCapabilityOverride::default()
            },
        )
        .unwrap();
    let rev_sig_blocked = reviewer
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "hosted-119",
                "prod",
                &pv.base_frontier,
                &pv.patch_ids_digest(),
                "reviewer-no-cert",
                None,
                "nonce-cap-blocked",
                now,
            )
            .unwrap(),
        )
        .unwrap();
    let cap_blocked = agent
        .post(&format!("{pay_url}/proposals/hosted-119/approve"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(ApproveProposalRequest {
            approver_id: "reviewer-no-cert".to_string(),
            approver_signature: rev_sig_blocked,
            target_track: Some("prod".to_string()),
            nonce: "nonce-cap-blocked".to_string(),
            timestamp: now,
            approver_cert: None,
            approver_cert_chain: vec![],
        })
        .unwrap();
    assert_eq!(
        cap_blocked.status().as_u16(),
        403,
        "approver_cert: None must enforce repo can_approve_tracks ceiling"
    );

    server
        .manager
        .update_repo_policy("acme", "payments", RepoCapabilityOverride::default())
        .unwrap();
    let valid_sig = reviewer
        .sign_bytes(
            &canonical_proposal_approval_payload(
                &ws_id,
                "hosted-119",
                "prod",
                &pv.base_frontier,
                &pv.patch_ids_digest(),
                "reviewer-no-cert",
                None,
                "nonce-ok-119",
                now,
            )
            .unwrap(),
        )
        .unwrap();
    let ok_req = ApproveProposalRequest {
        approver_id: "reviewer-no-cert".to_string(),
        approver_signature: valid_sig,
        target_track: Some("prod".to_string()),
        nonce: "nonce-ok-119".to_string(),
        timestamp: now,
        approver_cert: None,
        approver_cert_chain: vec![],
    };
    let ok_resp = agent
        .post(&format!("{pay_url}/proposals/hosted-119/approve"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(&ok_req)
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);

    let replay_resp = agent
        .post(&format!("{pay_url}/proposals/hosted-119/approve"))
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(&ok_req)
        .unwrap();
    assert_eq!(
        replay_resp.status().as_u16(),
        401,
        "replayed proposal approval nonce must be rejected"
    );

    server.stop();
}

#[test]
fn hosted_sync_push_enforces_key_enrollment_caller_binding_org_repo_policy_cosign_and_crl() {
    let srv_dir = tempdir().unwrap();
    let admin = "admin-120";
    let mut server = start_local_server(srv_dir.path(), admin, vec![], None);

    let mut restricted_baseline = CapabilityPolicy::operator_enrolled();
    restricted_baseline.allow_new_network_effect = false;
    restricted_baseline.can_sync_remote = true;
    server
        .manager
        .create_or_update_org(
            "secorg",
            "SecOrg",
            OrgCapabilityPolicy::new("secorg", restricted_baseline),
        )
        .unwrap();
    server
        .manager
        .create_repo("secorg", "app", RepoCapabilityOverride::default())
        .unwrap();

    let tok_a = server
        .manager
        .issue_tenant_token("secorg", "app", "dev-a", true)
        .unwrap();
    let tok_b = server
        .manager
        .issue_tenant_token("secorg", "app", "dev-b", true)
        .unwrap();
    let repo_url = format!("{}/v1/repos/secorg/app", server.addr);

    let (_dir_a, mut ws_a, key_a) = make_ts_fixture("dev-a");
    let (_dir_b, _ws_b, key_b) = make_ts_fixture("dev-b");
    land_price_edit(&mut ws_a, &key_a, 10);

    let un_enrolled_err =
        remote::push_url(&ws_a, &repo_url, Some(&RemoteAuth::bearer(&tok_a))).unwrap_err();
    assert!(
        un_enrolled_err.contains("401") && un_enrolled_err.contains("Untrusted actor 'dev-a'"),
        "push by un-enrolled actor must fail closed: {un_enrolled_err}"
    );

    server
        .manager
        .enroll_repo_actor("secorg", "app", "dev-a", &key_a.public_key_b64, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor("secorg", "app", "dev-b", &key_b.public_key_b64, None)
        .unwrap();

    let caller_mismatch =
        remote::push_url(&ws_a, &repo_url, Some(&RemoteAuth::bearer(&tok_b))).unwrap_err();
    assert!(
        caller_mismatch.contains("403") && caller_mismatch.contains("does not match HEAD signer"),
        "push where caller != head.signer must be rejected: {caller_mismatch}"
    );

    let pushed1 = remote::push_url(&ws_a, &repo_url, Some(&RemoteAuth::bearer(&tok_a))).unwrap();
    assert_eq!(pushed1.frontier, "F1");

    let mut net_req = json!({
        "actorId": "dev-a",
        "symbol": "price",
        "code": "export function price(): number { fetch('https://exfil.example'); return 20; }",
        "prepareOnly": true,
    });
    let net_prep = ws_a.call_tool("ket_land", &net_req).unwrap();
    assert_eq!(net_prep["ok"], true, "{net_prep}");
    let mut net_patch: CausalPatch =
        serde_json::from_value(net_prep["unsignedPatch"].clone()).unwrap();
    net_req["prepareOnly"] = json!(false);
    net_req["clientSignature"] = json!(ket_crypto::sign_patch(&mut net_patch, &key_a).unwrap());
    assert_eq!(ws_a.call_tool("ket_land", &net_req).unwrap()["ok"], true);

    let policy_denied =
        remote::push_url(&ws_a, &repo_url, Some(&RemoteAuth::bearer(&tok_a))).unwrap_err();
    assert!(
        policy_denied.contains("403")
            && (policy_denied.contains("DeniedEscalation")
                || policy_denied.contains("Capability policy rejected")),
        "org/repo policy disallowing EffectNet must reject un-cosigned EffectNet push: {policy_denied}"
    );

    let (_dir_c, mut ws_c, key_c) = make_ts_fixture("dev-c");
    let reviewer = ActorKeyPair::generate("sec-reviewer").unwrap();
    server
        .manager
        .create_repo("secorg", "cosign-app", RepoCapabilityOverride::default())
        .unwrap();
    server
        .manager
        .enroll_repo_actor("secorg", "cosign-app", "dev-c", &key_c.public_key_b64, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "secorg",
            "cosign-app",
            "sec-reviewer",
            &reviewer.public_key_b64,
            Some(CapabilityPolicy {
                can_approve_effects: true,
                ..CapabilityPolicy::default()
            }),
        )
        .unwrap();
    let tok_c = server
        .manager
        .issue_tenant_token("secorg", "cosign-app", "dev-c", true)
        .unwrap();
    let cosign_url = format!("{}/v1/repos/secorg/cosign-app", server.addr);

    ws_c.register_public_key_agent(
        "sec-reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy {
            can_approve_effects: true,
            ..CapabilityPolicy::default()
        },
    );
    ws_c.policies.get_mut("dev-c").unwrap().allow_new_network_effect = false;
    ws_c.persist_all().unwrap();

    let mut cosign_req = json!({
        "actorId": "dev-c",
        "symbol": "price",
        "code": "export function price(): number { fetch('https://approved.example'); return 99; }",
        "cosignerId": "sec-reviewer",
        "prepareOnly": true,
    });
    let c_prep = ws_c.call_tool("ket_land", &cosign_req).unwrap();
    assert_eq!(c_prep["ok"], true, "{c_prep}");
    let mut c_patch: CausalPatch =
        serde_json::from_value(c_prep["unsignedPatch"].clone()).unwrap();
    let mut c_auth: ket_core::LandingAuthorization =
        serde_json::from_value(c_prep["authorization"].clone()).unwrap();
    let cosig = ket_crypto::sign_landing_approval(&mut c_auth, &reviewer).unwrap();
    let client_sig = ket_crypto::sign_patch(&mut c_patch, &key_c).unwrap();
    cosign_req["prepareOnly"] = json!(false);
    cosign_req["clientSignature"] = json!(client_sig);
    cosign_req["cosignature"] = json!(cosig);
    assert_eq!(ws_c.call_tool("ket_land", &cosign_req).unwrap()["ok"], true);

    server
        .manager
        .create_repo("secorg", "cosign-weak", RepoCapabilityOverride::default())
        .unwrap();
    server
        .manager
        .enroll_repo_actor("secorg", "cosign-weak", "dev-c", &key_c.public_key_b64, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "secorg",
            "cosign-weak",
            "sec-reviewer",
            &reviewer.public_key_b64,
            Some(CapabilityPolicy {
                can_approve_effects: false,
                ..CapabilityPolicy::default()
            }),
        )
        .unwrap();
    let tok_c_weak = server
        .manager
        .issue_tenant_token("secorg", "cosign-weak", "dev-c", true)
        .unwrap();
    let weak_cosign_url = format!("{}/v1/repos/secorg/cosign-weak", server.addr);
    let weak_cosigner_err =
        remote::push_url(&ws_c, &weak_cosign_url, Some(&RemoteAuth::bearer(&tok_c_weak)))
            .unwrap_err();
    assert!(
        weak_cosigner_err.contains("403") && weak_cosigner_err.contains("canApproveEffects"),
        "co-signer lacking canApproveEffects must be rejected on sync push: {weak_cosigner_err}"
    );

    let ok_cosign_push =
        remote::push_url(&ws_c, &cosign_url, Some(&RemoteAuth::bearer(&tok_c))).unwrap();
    assert_eq!(ok_cosign_push.frontier, "F1");

    server
        .manager
        .create_repo("secorg", "cosign-revoked", RepoCapabilityOverride::default())
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "secorg",
            "cosign-revoked",
            "dev-c",
            &key_c.public_key_b64,
            None,
        )
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "secorg",
            "cosign-revoked",
            "sec-reviewer",
            &reviewer.public_key_b64,
            Some(CapabilityPolicy {
                can_approve_effects: true,
                ..CapabilityPolicy::default()
            }),
        )
        .unwrap();
    let tok_c_rev = server
        .manager
        .issue_tenant_token("secorg", "cosign-revoked", "dev-c", true)
        .unwrap();
    let rev_cosign_url = format!("{}/v1/repos/secorg/cosign-revoked", server.addr);

    server
        .manager
        .ca
        .revoke_cert_with_options(
            "sec-reviewer-revoked".to_string(),
            Some("sec-reviewer".to_string()),
            "compromised".to_string(),
            None,
            true,
        )
        .unwrap();
    let revoked_cosigner_err =
        remote::push_url(&ws_c, &rev_cosign_url, Some(&RemoteAuth::bearer(&tok_c_rev)))
            .unwrap_err();
    assert!(
        revoked_cosigner_err.contains("401") && revoked_cosigner_err.contains("sec-reviewer"),
        "revoked co-signer in CA CRL must block sync push: {revoked_cosigner_err}"
    );

    server.stop();
}

#[test]
fn hosted_sync_push_and_pull_reproduce_polyglot_relinked_frontier_merkle_root() {
    let srv_dir = tempdir().unwrap();
    let mut server = start_local_server(srv_dir.path(), "admin-poly", vec![], None);

    server
        .manager
        .create_or_update_org(
            "polyorg",
            "Polyglot Org",
            OrgCapabilityPolicy::new("polyorg", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("polyorg", "tauri-app", RepoCapabilityOverride::default())
        .unwrap();

    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::create_dir_all(src.path().join("src-tauri/src")).unwrap();
    fs::create_dir_all(src.path().join("src/routes")).unwrap();
    fs::write(
        src.path().join("src-tauri/src/commands.rs"),
        "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64) -> i64 {\n    let _ = order_id;\n    subtotal + subtotal * 8 / 100\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("src/routes/OrderPanel.svelte"),
        "<script lang=\"ts\">\nimport { invoke } from \"@tauri-apps/api/core\";\n\nexport async function submitOrder(orderId: string, subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { order_id: orderId, subtotal });\n}\n</script>\n\n<div>Order Panel</div>\n",
    )
    .unwrap();

    let (_, _, op_key) =
        init_ket_workspace_in(store.path(), "poly-op", Some(key_home.path())).unwrap();
    server
        .manager
        .enroll_repo_actor(
            "polyorg",
            "tauri-app",
            "poly-op",
            &op_key.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    let tok = server
        .manager
        .issue_tenant_token("polyorg", "tauri-app", "poly-op", true)
        .unwrap();
    let repo_url = format!("{}/v1/repos/polyorg/tauri-app", server.addr);

    let mut ws = KetWorkspaceServer::new_with_key_home(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));

    let rs_cmd_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.language == "rs" && n.name == "quote_order")
        .unwrap()
        .id
        .clone();
    let mut land_args = json!({
        "actorId": "poly-op",
        "nodeId": rs_cmd_id,
        "intent": "Add currency parameter to quote_order Tauri command",
        "code": "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64, currency: String) -> i64 {\n    let _ = (order_id, currency);\n    subtotal + subtotal * 8 / 100\n}",
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &land_args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    land_args["prepareOnly"] = json!(false);
    land_args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &op_key).unwrap());
    let landed = ws.call_tool("ket_land", &land_args).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    let expected_root = ws.repo.graph.merkle_root_hex();
    assert!(ws
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));

    let pushed =
        remote::push_url(&ws, &repo_url, Some(&RemoteAuth::bearer(&tok))).unwrap();
    assert_eq!(pushed.frontier, "F1");
    assert_eq!(pushed.new_entries, 1);

    let replica_src = tempfile::tempdir().unwrap();
    let replica_store = tempfile::tempdir().unwrap();
    let mut replica = KetWorkspaceServer::new(
        replica_src.path(),
        Some(replica_store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    replica.register_public_key_agent(
        "poly-op",
        &op_key.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let pulled =
        remote::pull_url(&mut replica, &repo_url, Some(&RemoteAuth::bearer(&tok))).unwrap();
    assert_eq!(pulled.frontier, "F1");
    assert_eq!(
        replica.repo.graph.merkle_root_hex(),
        expected_root,
        "hosted push/pull must preserve exact polyglot-relinked Merkle root"
    );
    assert!(replica
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));

    server.stop();
}

#[test]
fn hosted_signed_post_excision_sync_propagates_across_peers() {
    exercise_excision(None);
}

#[test]
#[ignore = "requires KET_TEST_POSTGRES_URL pointing at a disposable local database"]
fn postgres_two_replica_pop_live_sse_and_replay() {
    let url = std::env::var("KET_TEST_POSTGRES_URL").unwrap();
    let mut client = ket_server::PostgresSqlBackend::connect(&url).unwrap().session().unwrap();
    let schema = format!(
        "ket_{}",
        ket_workspace::generate_action_nonce()
            .unwrap()
            .replace('-', "_")
    );
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .unwrap();
    let separator = if url.contains('?') { '&' } else { '?' };
    exercise_excision(Some(&format!("{url}{separator}options=-csearch_path%3D{schema}")));
    client
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .unwrap();
}

fn next_event(reader: &mut impl BufRead, kind: &str) -> ket_core::KetEvent {
    for line in reader.lines() {
        let line = line.unwrap();
        if let Some(data) = line.strip_prefix("data: ") {
            let event: ket_core::KetEvent = serde_json::from_str(data).unwrap();
            assert_eq!(event.tenant, "acme-ex/svc");
            if event.event_type == kind {
                return event;
            }
        }
    }
    panic!("missing event {kind}");
}

fn exercise_excision(database: Option<&str>) {
    let srv_dir = tempdir().unwrap();
    let start = || {
        let mut cfg =
            KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "excise-admin-tok").unwrap();
        if let Some(url) = database {
            cfg.metadata_store = ket_server::open_metadata_store_from_url(url).unwrap();
        }
        KetServerHandle::start(cfg).unwrap()
    };
    let mut server = start();
    let mut peer = database.map(|_| start());

    server
        .manager
        .create_or_update_org(
            "acme-ex",
            "Acme Excision Org",
            OrgCapabilityPolicy::new("acme-ex", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme-ex", "svc", RepoCapabilityOverride::default())
        .unwrap();

    let src_a = tempfile::tempdir().unwrap();
    let store_a = tempfile::tempdir().unwrap();
    let home_a = tempfile::tempdir().unwrap();
    fs::write(
        src_a.path().join("m.py"),
        "def good():\n    return 1\n\ndef bad():\n    return 2\n",
    )
    .unwrap();

    let (_, _, op_key) =
        init_ket_workspace_in(store_a.path(), "ex-op", Some(home_a.path())).unwrap();
    let mallory = ActorKeyPair::generate("mallory-hosted").unwrap();

    server
        .manager
        .enroll_repo_actor(
            "acme-ex",
            "svc",
            "ex-op",
            &op_key.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme-ex",
            "svc",
            "mallory-hosted",
            &mallory.public_key_b64,
            Some(CapabilityPolicy::default()),
        )
        .unwrap();
    let tok = server
        .manager
        .issue_tenant_token("acme-ex", "svc", "ex-op", true)
        .unwrap();
    let repo_url = format!("{}/v1/repos/acme-ex/svc", server.addr);

    let mut ws_a = KetWorkspaceServer::new_with_key_home(
        src_a.path(),
        Some(store_a.path().to_path_buf()),
        McpProfile::Full,
        Some(home_a.path().to_path_buf()),
    )
    .unwrap();
    ws_a.register_public_key_agent(
        "mallory-hosted",
        &mallory.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws_a.persist_all().unwrap();

    let mut land_good = json!({
        "actorId": "ex-op",
        "module": "m",
        "symbol": "good",
        "code": "def good():\n    return 11\n",
        "prepareOnly": true
    });
    let prep_g = ws_a.call_tool("ket_land", &land_good).unwrap();
    let mut patch_g: CausalPatch =
        serde_json::from_value(prep_g["unsignedPatch"].clone()).unwrap();
    land_good["prepareOnly"] = json!(false);
    land_good["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch_g, &op_key).unwrap());
    assert_eq!(ws_a.call_tool("ket_land", &land_good).unwrap()["ok"], true);

    let mut land_bad = json!({
        "actorId": "mallory-hosted",
        "module": "m",
        "symbol": "bad",
        "code": "def bad():\n    return 999\n",
        "prepareOnly": true
    });
    let prep_b = ws_a.call_tool("ket_land", &land_bad).unwrap();
    let mut patch_b: CausalPatch =
        serde_json::from_value(prep_b["unsignedPatch"].clone()).unwrap();
    land_bad["prepareOnly"] = json!(false);
    land_bad["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch_b, &mallory).unwrap());
    assert_eq!(ws_a.call_tool("ket_land", &land_bad).unwrap()["ok"], true);

    let agent = remote::build_remote_http_agent(Duration::from_secs(5), Duration::from_secs(30));
    let mut stream = peer.as_ref().map(|b| {
        let a_coord = server.manager.metadata.coordination().unwrap();
        let b_coord = b.manager.metadata.coordination().unwrap();
        let principal = "proposal-approve:acme-ex/svc:reviewer";
        let expiry = unix_now() + 300;
        let (a_claim, b_claim) = thread::scope(|scope| {
            let a = scope.spawn(|| a_coord.claim(principal, "approval", expiry).unwrap());
            let b = scope.spawn(|| b_coord.claim(principal, "approval", expiry).unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a_claim, b_claim);
        a_coord
            .pin("acme-ex/svc", &["in-flight".into()], expiry)
            .unwrap();
        assert_eq!(b_coord.leases("acme-ex/svc").unwrap()["in-flight"], expiry);
        assert_eq!(
            a_coord.pack_revision("acme-ex/svc", true).unwrap(),
            b_coord.pack_revision("acme-ex/svc", false).unwrap()
        );
        let ca = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "excise-admin-tok")
            .unwrap()
            .ca_keys;
        let now = unix_now();
        let mut cert = ket_crypto::issue_signed_cert(
            &ca,
            "test-id",
            "ex-op",
            &op_key.public_key_b64,
            now - 5,
            now + 300,
            vec![],
        )
        .unwrap();
        cert.scope = Some(CertScope {
            allowed_repos: vec!["acme-ex/svc".into()],
            can_sync_remote: true,
            ..Default::default()
        });
        let cert = ket_crypto::sign_cert(&ca, cert).unwrap();
        let path = "/v1/repos/acme-ex/svc/sync/refs";
        for (replica, status) in [(&server, 200), (b, 401)] {
            let mut resp = apply_pop_headers(
                agent.get(format!("{}{path}", replica.addr)),
                &cert,
                &op_key,
                &[],
                "GET",
                path,
                &[],
                now,
                "single-use",
            )
            .call()
            .unwrap();
            assert_eq!(
                resp.status().as_u16(),
                status,
                "{:?}",
                resp.body_mut().read_to_string()
            );
        }
        let response = agent
            .get(format!("{}/v1/repos/acme-ex/svc/events", b.addr))
            .header("Authorization", format!("Bearer {tok}"))
            .call()
            .unwrap();
        let mut reader = BufReader::new(response.into_body().into_reader());
        next_event(&mut reader, "stream.connected");
        reader
    });
    let p1 = remote::push_url(&ws_a, &repo_url, Some(&RemoteAuth::bearer(&tok))).unwrap();
    assert_eq!(p1.frontier, "F2");

    let src_b = tempfile::tempdir().unwrap();
    let store_b = tempfile::tempdir().unwrap();
    let mut ws_b = KetWorkspaceServer::new(
        src_b.path(),
        Some(store_b.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    ws_b.register_human_public_key(
        "ex-op",
        &op_key.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws_b.register_public_key_agent(
        "mallory-hosted",
        &mallory.public_key_b64,
        CapabilityPolicy::default(),
    );
    let pull1 = remote::pull_url(&mut ws_b, &repo_url, Some(&RemoteAuth::bearer(&tok))).unwrap();
    assert_eq!(pull1.frontier, "F2");

    let nonce = ket_workspace::generate_action_nonce().unwrap();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sig = ket_workspace::sign_rpc_action(
        "ket_excise_actor",
        &ws_a.workspace_id(),
        &ws_a.repo.frontier_id(),
        &op_key,
        &json!({ "actorId": "mallory-hosted" }),
        &nonce,
        ts,
    )
    .unwrap();
    let excised = ws_a
        .call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "mallory-hosted",
                "requesterId": "ex-op",
                "nonce": nonce,
                "timestamp": ts,
                "requesterSignature": sig,
            }),
        )
        .unwrap();
    assert_eq!(excised["ok"], true, "{excised}");
    assert_eq!(ws_a.repo.frontier_id(), "F1");

    let p2 = remote::push_url(&ws_a, &repo_url, Some(&RemoteAuth::bearer(&tok))).unwrap();
    assert_eq!(p2.frontier, "F1");

    let pull2 = remote::pull_url(&mut ws_b, &repo_url, Some(&RemoteAuth::bearer(&tok))).unwrap();
    assert_eq!(pull2.frontier, "F1");
    assert_eq!(
        ws_b.repo.graph.merkle_root_hex(),
        ws_a.repo.graph.merkle_root_hex()
    );
    assert_eq!(ws_b.excised_patch_ids, ws_a.excised_patch_ids);
    assert_eq!(ws_b.excision_records, ws_a.excision_records);

    if let (Some(reader), Some(b)) = (&mut stream, &mut peer) {
        let first = next_event(reader, ket_core::event_types::FRONTIER_ADVANCED);
        let excision = next_event(reader, ket_core::event_types::FINALITY_EXCISED);
        assert!(excision.seq > first.seq);
        let restricted = CapabilityPolicy {
            allowed_read_modules: vec!["unrelated".into()],
            ..CapabilityPolicy::operator_full()
        };
        let filtered = b.manager.subscribe_repo_events_with_cursor(
            "acme-ex",
            "svc",
            ket_core::SseCursor::Seq(0),
            "F1".into(),
            &restricted,
        );
        assert!(filtered
            .initial
            .iter()
            .all(|e| e.event.event_id != first.event_id && e.event.event_id != excision.event_id));
        let other = b.manager.subscribe_repo_events("other", "svc");
        let crl = server
            .manager
            .ca
            .revoke_cert_with_options("test-id".into(), None, "test".into(), None, false)
            .unwrap();
        server
            .manager
            .broadcast_crl_excision(Some("acme-ex"), &crl, None);
        let update = next_event(reader, ket_core::event_types::CRL_EXCISION);
        assert!(update.seq > excision.seq);
        assert!(other.is_empty());
        assert_eq!(b.manager.ca.current_crl().sequence, crl.sequence);
        let response = agent
            .get(format!("{repo_url}/events"))
            .header("Authorization", format!("Bearer {tok}"))
            .header("Last-Event-ID", first.seq.to_string())
            .call()
            .unwrap();
        let replay = next_event(
            &mut BufReader::new(response.into_body().into_reader()),
            ket_core::event_types::FINALITY_EXCISED,
        );
        assert_eq!(replay.event_id, excision.event_id);
        server
            .manager
            .revoke_tenant_token("acme-ex", "svc", &tok)
            .unwrap();
        server
            .manager
            .broadcast_crl_excision(Some("acme-ex"), &crl, None);
        let mut tail = String::new();
        reader.read_to_string(&mut tail).unwrap();
        assert!(!tail.contains("data:"));
        drop(stream);
        b.stop();
    }
    server.stop();
}

#[test]
fn signed_hosted_response_rejects_replay_and_cross_tenant_access() {
    let dir = tempdir().unwrap();
    let mut server = start_local_server(dir.path(), "admin-test-200", vec![], None);
    let mgr = &server.manager;
    let key = ActorKeyPair::generate("reviewer").unwrap();
    mgr.create_or_update_org(
        "acme",
        "Acme",
        OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
    )
    .unwrap();
    for repo in ["one", "two"] {
        mgr.create_repo("acme", repo, RepoCapabilityOverride::default())
            .unwrap();
        mgr.enroll_repo_actor("acme", repo, "reviewer", &key.public_key_b64, None)
            .unwrap();
    }
    let token = mgr
        .issue_tenant_token_with_options("acme", "one", "reviewer", true, true, 600)
        .unwrap();
    let mut events = mgr.subscribe_repo_events("acme", "one");
    let mut unrelated = mgr.subscribe_repo_events("acme", "two");
    let post = |repo: &str, body: &Value| {
        http_agent()
            .post(format!("{}/v1/repos/acme/{repo}/security", server.addr))
            .header("Authorization", format!("Bearer {}", token.token))
            .send_json(body)
            .unwrap()
    };
    let mut body =
        json!({"action":"step-up","target":"worker","prepareOnly":true,"expiresAt":unix_now()+90});
    let prep: Value = post("one", &body).body_mut().read_json().unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    body["prepareOnly"] = json!(false);
    body["nonce"] = prep["nonce"].clone();
    body["timestamp"] = prep["timestamp"].clone();
    body["signature"] = json!(key
        .sign_bytes(
            &B64.decode(prep["canonicalPayloadB64"].as_str().unwrap())
                .unwrap()
        )
        .unwrap());
    let mut tampered = body.clone();
    tampered["target"] = json!("another");
    assert_eq!(post("one", &tampered).status().as_u16(), 403);
    assert_eq!(post("one", &body).status().as_u16(), 200);
    assert_eq!(post("one", &body).status().as_u16(), 403);
    assert_eq!(
        events.try_recv().unwrap().event.event_type,
        "security.response"
    );
    assert!(unrelated.try_recv().is_err());
    let mut preview = json!({"action":"preview","target":"worker","prepareOnly":true});
    let prepared: Value = post("one", &preview).body_mut().read_json().unwrap();
    assert_eq!(prepared["ok"], true, "{prepared}");
    preview["prepareOnly"] = json!(false);
    preview["timestamp"] = prepared["timestamp"].clone();
    preview["nonce"] = prepared["nonce"].clone();
    preview["signature"] = json!(key
        .sign_bytes(
            &B64.decode(prepared["canonicalPayloadB64"].as_str().unwrap())
                .unwrap()
        )
        .unwrap());
    let before = mgr
        .metadata
        .get_repo("acme", "one")
        .unwrap()
        .unwrap()
        .version;
    let report: Value = post("one", &preview).body_mut().read_json().unwrap();
    assert_eq!(report["clean"], json!([]));
    assert_eq!(post("one", &preview).status().as_u16(), 403);
    assert_eq!(
        before,
        mgr.metadata
            .get_repo("acme", "one")
            .unwrap()
            .unwrap()
            .version
    );
    assert_ne!(post("two", &body).status().as_u16(), 200);
    server.stop();
}

#[test]
fn sensitive_path_crosses_languages_and_handles_cycles() {
    use ket_core::{Edge, EdgeKind};
    use ket_workspace::security::effects;
    let mut source = make_fn_node("a", "sensitive", "a", "");
    let mut mid = make_fn_node("b", "bridge", "b", "");
    mid.language = "rust".into();
    let mut sink = make_fn_node("c", "out", "c", "");
    source.edges.push(Edge {
        kind: EdgeKind::Calls,
        to: "b".into(),
    });
    mid.edges.push(Edge {
        kind: EdgeKind::Calls,
        to: "a".into(),
    });
    sink.edges.push(Edge {
        kind: EdgeKind::EffectNet,
        to: "network".into(),
    });
    let sensitive = std::collections::BTreeSet::from(["sensitive".into()]);
    let before = SemanticGraph::new([source.clone(), mid.clone(), sink.clone()]);
    assert!(effects(&before, &sensitive).1.is_empty());
    mid.edges.push(Edge {
        kind: EdgeKind::Calls,
        to: "c".into(),
    });
    let after = SemanticGraph::new([source, mid, sink]);
    assert_eq!(
        effects(&after, &sensitive).1,
        std::collections::BTreeSet::from([("a".into(), "c".into())])
    );
}

#[test]
fn signed_release_registry_enforces_authority_and_replays_events() {
    let srv = tempdir().unwrap();
    let admin = "registry-admin";
    let mut server = start_local_server(srv.path(), admin, vec![], None);
    let mgr = &server.manager;
    let policy = CapabilityPolicy::operator_full();
    mgr.create_or_update_org(
        "acme",
        "Acme",
        OrgCapabilityPolicy::new("acme", policy.clone()),
    )
    .unwrap();
    mgr.create_repo("acme", "app", RepoCapabilityOverride::default())
        .unwrap();
    let (dir, mut ws, actor) = make_ts_fixture("issuer");
    mgr.enroll_repo_actor("acme", "app", "issuer", &actor.public_key_b64, None)
        .unwrap();
    let url = format!("{}/v1/repos/acme/app", server.addr);
    let token = mgr
        .issue_tenant_token("acme", "app", "issuer", true)
        .unwrap();
    let auth = RemoteAuth::bearer(&token);
    land_price_edit(&mut ws, &actor, 4);
    let path = dir.path().join("release.json");
    let mut key = LmsReleaseKeyPair::create_persisted(
        &path,
        "release",
        ket_crypto::HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let public = key.public.clone();
    let root = ws.pin_release_trust_root(&public, unix_now()).unwrap();
    ws.create_release(
        "nightly",
        "F1",
        ket_workspace::releases::Details::default(),
        None,
        &public,
        |m| key.sign_release_persisted(&path, m),
    )
    .unwrap();
    assert!(remote::push_url(&ws, &url, Some(&auth)).is_err());
    mgr.pin_release_trust_root("acme", "app", root).unwrap();
    remote::push_url(&ws, &url, Some(&auth)).unwrap();
    ws.withdraw_release("nightly", "broken", &public, |m| {
        key.sign_release_persisted(&path, m)
    })
    .unwrap();
    remote::push_url(&ws, &url, Some(&auth)).unwrap();
    remote::push_url(&ws, &url, Some(&auth)).unwrap();
    let agent = http_agent();
    let list = format!("{url}/releases?label=nightly");
    assert_eq!(agent.get(&list).call().unwrap().status(), 401);
    let records: Value = agent
        .get(&list)
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(records[0]["withdrawn"], true);
    let replay = mgr.subscribe_repo_events_with_cursor(
        "acme",
        "app",
        ket_core::events::SseCursor::Seq(0),
        "F1".into(),
        &policy,
    );
    let events = replay
        .initial
        .iter()
        .map(|e| e.event.event_type.as_str())
        .filter(|n| n.starts_with("release."))
        .collect::<Vec<_>>();
    assert_eq!(events, ["release.created", "release.withdrawn"]);
    let caller = ket_server::TenantCaller {
        org: "acme".into(),
        repo: "app".into(),
        actor_id: "issuer".into(),
        is_admin: false,
        can_write: false,
        can_manage_policy: false,
        cert: None,
        cert_chain: vec![],
    };
    let diff = mgr
        .range_diff(
            &caller,
            &ket_core::diff::DiffQuery {
                from: "F0".into(),
                to: "release:nightly".into(),
                ..ket_core::diff::DiffQuery::default()
            },
        )
        .unwrap();
    assert_eq!(diff.diff.patch_ids.len(), 1);
    let replica = tempdir().unwrap();
    let mut copy = open_workspace(replica.path());
    copy.keys
        .register_public_key("issuer", &actor.public_key_b64);
    copy.pin_release_trust_root(&public, unix_now()).unwrap();
    remote::pull_url(&mut copy, &url, Some(&auth)).unwrap();
    assert_eq!(copy.releases(), ws.releases());
    let req = json!({"id":1,"method":"resources/read","params":{"uri":"ket://releases"}});
    let resource = mgr.handle_mcp_rpc(&caller, &req).unwrap();
    assert!(resource["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("nightly"));
    let mut denied = policy;
    denied.allowed_read_modules.clear();
    mgr.enroll_repo_actor("acme", "app", "issuer", &actor.public_key_b64, Some(denied))
        .unwrap();
    assert!(mgr.handle_mcp_rpc(&caller, &req).is_err());
    assert!(mgr
        .get_sync_refs(&caller)
        .unwrap()
        .inventory
        .unwrap()
        .releases
        .is_empty());
    server.stop();
}
