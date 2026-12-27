//! End-to-end conformance tests for Issue #173 SQLite WAL & PostgreSQL `SqlTableBackend`
//! across multi-instance `ket-server` replicas, concurrent CAS, and token revocation.

use ket_core::GraphOp;
use ket_crypto::{ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy};
use ket_daemon::remote::{self, RemoteAuth};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_server::{
    open_metadata_store_from_url, KetServerConfig, KetServerHandle, LocalFsObjectStore,
    MetadataStore, ObjectStore,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

fn open_ws(dir: &Path) -> KetWorkspaceServer {
    let root = dir.join("project");
    fs::create_dir_all(&root).unwrap();
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

fn make_ts_ws(actor: &str) -> (TempDir, KetWorkspaceServer, ActorKeyPair) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("project");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("lib.ts"),
        "export function price(): number { return 10; }\n\nexport function tax(): number { return 2; }\n",
    )
    .unwrap();
    let (_, _, key) = init_ket_workspace_in(&root, actor, Some(&home)).unwrap();
    let ws = open_ws(dir.path());
    (dir, ws, key)
}

fn land_fn_edit(ws: &mut KetWorkspaceServer, key: &ActorKeyPair, func: &str, value: usize) {
    let id = format!("fn_lib_{func}");
    let node = ws.repo.graph.get_node(&id).unwrap().clone();
    let op = GraphOp::MutateBody {
        node_id: id,
        new_body: format!("export function @{{self}}(): number {{ return {value}; }}"),
        new_edges: node.edges,
        new_symbol_spans: None,
    };
    assert!(ws
        .land_ops_patch_with_signer(
            &key.actor_id,
            &format!("Set {func} to {value}"),
            ws.repo.frontier_id(),
            vec![],
            vec![op],
            Some(key),
        )
        .unwrap()
        .is_some());
    ws.persist_all().unwrap();
}

fn run_two_replica_conformance(
    meta_a: Arc<dyn MetadataStore>,
    meta_b: Arc<dyn MetadataStore>,
    objects: Arc<dyn ObjectStore>,
) {
    let ca_key = ActorKeyPair::generate("ket-sql-e2e-ca").unwrap();
    let admin = "adm-sql-e2e";

    let cfg_a = KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin.to_string(),
        object_store: objects.clone(),
        metadata_store: meta_a,
        ca_keys: ca_key.clone(),
        oidc_providers: vec![],
        telemetry: ket_core::TelemetryCollector::new("replica-a"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 128,
    };
    let cfg_b = KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin.to_string(),
        object_store: objects,
        metadata_store: meta_b,
        ca_keys: ca_key,
        oidc_providers: vec![],
        telemetry: ket_core::TelemetryCollector::new("replica-b"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 128,
    };

    let mut srv_a = KetServerHandle::start(cfg_a).unwrap();
    let mut srv_b = KetServerHandle::start(cfg_b).unwrap();
    let agent = http_agent();

    let (_dir_a, mut ws_a, key_a) = make_ts_ws("alice");
    let (_dir_b, mut ws_b, key_b) = make_ts_ws("bob");
    ws_a.keys.register_public_key(&key_b.actor_id, &key_b.public_key_b64);
    ws_b.keys.register_public_key(&key_a.actor_id, &key_a.public_key_b64);
    ws_a.persist_all().unwrap();
    ws_b.persist_all().unwrap();

    // Create org & repo via Replica A.
    let baseline = CapabilityPolicy {
        can_sync_remote: true,
        ..CapabilityPolicy::default()
    };
    let r = agent
        .post(&format!("{}/v1/orgs", srv_a.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme Corp",
            "policy": OrgCapabilityPolicy::new("acme", baseline.clone()),
        }))
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);

    let r = agent
        .post(&format!("{}/v1/orgs/acme/repos", srv_a.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "repo": "core" }))
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);

    // Replica B immediately sees the repo via GET /v1/orgs/acme/repos!
    let mut list_resp = agent
        .get(&format!("{}/v1/orgs/acme/repos", srv_b.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .call()
        .unwrap();
    assert_eq!(list_resp.status().as_u16(), 200);
    let list_json: Value = list_resp.body_mut().read_json().unwrap();
    assert_eq!(list_json["repos"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["repos"][0]["repo"], "core");

    // Enroll Alice on Replica A and Bob on Replica B.
    for (srv_addr, kp) in [(&srv_a.addr, &key_a), (&srv_b.addr, &key_b)] {
        let r = agent
            .post(&format!("{srv_addr}/v1/repos/acme/core/actors"))
            .header("Authorization", &format!("Bearer {admin}"))
            .send_json(json!({
                "actorId": kp.actor_id,
                "publicKeyB64": kp.public_key_b64,
                "policy": baseline,
            }))
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
    }

    // Issue token for Alice on Replica A and for Bob on Replica B.
    let mut tok_a_resp = agent
        .post(&format!("{}/v1/repos/acme/core/tokens", srv_a.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "actorId": "alice", "canWrite": true }))
        .unwrap();
    assert_eq!(tok_a_resp.status().as_u16(), 201);
    let tok_a_json: Value = tok_a_resp.body_mut().read_json().unwrap();
    let tok_a = tok_a_json["token"].as_str().unwrap().to_string();
    let tok_a_id = tok_a_json["tokenId"].as_str().unwrap().to_string();

    let mut bob_tok_resp = agent
        .post(&format!("{}/v1/repos/acme/core/tokens", srv_b.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .send_json(json!({ "actorId": "bob", "canWrite": true }))
        .unwrap();
    assert_eq!(bob_tok_resp.status().as_u16(), 201);
    let tok_b = bob_tok_resp
        .body_mut()
        .read_json::<Value>()
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Alice pushes F1 to Replica A; Bob pulls F1 from Replica B!
    land_fn_edit(&mut ws_a, &key_a, "price", 42);
    let url_a = format!("{}/v1/repos/acme/core", srv_a.addr);
    let url_b = format!("{}/v1/repos/acme/core", srv_b.addr);
    let push1 = remote::push_url(&ws_a, &url_a, Some(&RemoteAuth::bearer(&tok_a))).unwrap();
    assert_eq!(push1.frontier, "F1");

    let pull1 = remote::pull_url(&mut ws_b, &url_b, Some(&RemoteAuth::bearer(&tok_b))).unwrap();
    assert_eq!(pull1.frontier, "F1");
    assert_eq!(ws_a.repo.graph.merkle_root_hex(), ws_b.repo.graph.merkle_root_hex());

    // Bob lands tax=88 and pushes to Replica B; Alice syncs against Replica A and converges!
    land_fn_edit(&mut ws_b, &key_b, "tax", 88);
    let push2 = remote::push_url(&ws_b, &url_b, Some(&RemoteAuth::bearer(&tok_b))).unwrap();
    assert_eq!(push2.frontier, "F2");
    let pull2 = remote::pull_url(&mut ws_a, &url_a, Some(&RemoteAuth::bearer(&tok_a))).unwrap();
    assert_eq!(pull2.frontier, "F2");
    assert!(ws_a.repo.graph.get_node("fn_lib_tax").unwrap().body.contains("88"));

    // Revoke Alice's token on Replica B -> Replica A MUST immediately reject Alice's token!
    let rev = agent
        .delete(&format!("{}/v1/repos/acme/core/tokens/{tok_a_id}", srv_b.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .call()
        .unwrap();
    assert_eq!(rev.status().as_u16(), 200);

    land_fn_edit(&mut ws_a, &key_a, "price", 55);
    let err = remote::push_url(&ws_a, &url_a, Some(&RemoteAuth::bearer(&tok_a))).unwrap_err();
    assert!(
        err.contains("401") || err.contains("403"),
        "expected auth rejection after cross-replica token revoke, got: {err}"
    );

    // Revoke enrolled actor `alice` via DELETE /v1/repos/acme/core/actors/alice on Replica A.
    let rev_actor = agent
        .delete(&format!("{}/v1/repos/acme/core/actors/alice", srv_a.addr))
        .header("Authorization", &format!("Bearer {admin}"))
        .call()
        .unwrap();
    assert_eq!(rev_actor.status().as_u16(), 200);

    srv_a.stop();
    srv_b.stop();
}

#[test]
fn two_ket_server_replicas_sharing_sqlite_wal_pass_e2e_conformance() {
    let dir = tempdir().unwrap();
    let db_url = format!("sqlite://{}", dir.path().join("shared.sqlite").display());
    let meta_a = open_metadata_store_from_url(&db_url).unwrap();
    let meta_b = open_metadata_store_from_url(&db_url).unwrap();
    let objects: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap());
    run_two_replica_conformance(meta_a, meta_b, objects);
}

#[test]
fn postgres_url_backend_conformance_when_configured_or_fail_closed_on_invalid_url() {
    let bad = open_metadata_store_from_url("mysql://user:pass@localhost/ket").unwrap_err();
    assert!(bad.to_string().contains("Unsupported database URL scheme"));

    if let Ok(pg_url) = std::env::var("KET_TEST_POSTGRES_URL") {
        let dir = tempdir().unwrap();
        let meta_a = open_metadata_store_from_url(&pg_url).unwrap();
        let meta_b = open_metadata_store_from_url(&pg_url).unwrap();
        let objects: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap());
        run_two_replica_conformance(meta_a, meta_b, objects);
    }
}
