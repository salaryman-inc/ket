//! Integration tests verifying `ket-server` adopts `ket-workspace-host` primitives
//! cleanly in live HTTP hosting without coupling to `ket-daemon`, local `.ket/`
//! stores, per-user IPC, or in-process contributor code execution (#421).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, TelemetryCollector};
use ket_crypto::{
    sign_patch, ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride,
};
use ket_server::{
    hosted_workspace_id, open_metadata_store_from_url, CaService, HostedWorkspaceRegistry,
    InMemoryObjectStore, KetServerConfig, KetServerHandle, LocalJsonMetadataStore, TenantManager,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::{
    init_ket_workspace_in, KetWorkspaceServer, McpProfile, ProposalReviewContext,
    ReadOnlyWorkspaceSnapshot,
};
use ket_workspace_host::{
    CanonicalStoreId, HostError, HostEvictionPolicy, LeaseKind, LifecycleClock, ManualClock,
    WorkspaceLifecyclePolicy, WorkspaceResidencyState,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn build_test_tenant_manager(dir: &Path) -> Arc<TenantManager> {
    let objects = Arc::new(InMemoryObjectStore::default());
    let metadata = Arc::new(LocalJsonMetadataStore::open(dir).expect("open metadata"));
    let ca_key = ActorKeyPair::generate("ket-test-ca").expect("ca key");
    let ca = Arc::new(CaService::new(ca_key, vec![], metadata.clone()).expect("ca service"));
    let telemetry = TelemetryCollector::new("ket-server-host-test");
    Arc::new(TenantManager::new(
        objects,
        metadata,
        ca,
        telemetry,
        "test-admin-token",
    ))
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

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
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        let sig = key.sign_bytes(&payload).unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(sig);
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

const fn percentile_us(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

#[test]
fn hosted_workspace_registry_enforces_identity_isolation_leases_and_cold_eviction() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tenants = build_test_tenant_manager(tmp.path());

    let alpha_org_policy = OrgCapabilityPolicy::new(
        "org-a",
        CapabilityPolicy {
            allowed_read_modules: vec!["src/a/**".to_owned()],
            ..CapabilityPolicy::default()
        },
    );
    let beta_org_policy = OrgCapabilityPolicy::new(
        "org-b",
        CapabilityPolicy {
            allowed_read_modules: vec!["src/b/**".to_owned()],
            ..CapabilityPolicy::default()
        },
    );
    tenants
        .create_or_update_org("org-a", "Org A", alpha_org_policy)
        .expect("create org-a");
    tenants
        .create_or_update_org("org-b", "Org B", beta_org_policy)
        .expect("create org-b");
    tenants
        .create_repo("org-a", "repo-1", RepoCapabilityOverride::default())
        .expect("create org-a/repo-1");
    tenants
        .create_repo("org-b", "repo-2", RepoCapabilityOverride::default())
        .expect("create org-b/repo-2");

    let actor_a = ActorKeyPair::generate("alice-a").expect("alice key");
    let actor_b = ActorKeyPair::generate("bob-b").expect("bob key");
    tenants
        .enroll_repo_actor("org-a", "repo-1", "alice-a", &actor_a.public_key_b64, None)
        .expect("enroll alice in org-a/repo-1");
    tenants
        .enroll_repo_actor("org-b", "repo-2", "bob-b", &actor_b.public_key_b64, None)
        .expect("enroll bob in org-b/repo-2");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = HostEvictionPolicy {
        workspace: WorkspaceLifecyclePolicy {
            foreground: false,
            idle_unload_after: Duration::from_secs(30),
            idle_exit_after: Duration::from_secs(300),
            pressure_unload_after: Duration::from_secs(10),
            ..WorkspaceLifecyclePolicy::managed_default()
        },
        max_resident_workspaces: None,
        max_total_attributed_bytes: None,
        strict_resident_cap: false,
    };
    let registry = HostedWorkspaceRegistry::with_clock(
        Arc::clone(&tenants),
        policy,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
    );

    let missing_err = registry
        .acquire_repo_lease("org-a", "does-not-exist", LeaseKind::ReadSession, "probe")
        .expect_err("nonexistent hosted repo must fail activation cleanly");
    assert!(matches!(missing_err, HostError::StoreUnavailable { .. }));

    let cold_id = registry
        .register_repo("org-a", "repo-1")
        .expect("register cold hosted repo");
    assert_eq!(cold_id.as_key(), hosted_workspace_id("org-a", "repo-1"));
    assert_eq!(
        registry.host().residency_state(&cold_id),
        Some(WorkspaceResidencyState::Dormant)
    );
    assert_eq!(registry.host().resident_count(), 0);

    let lease_a = registry
        .acquire_repo_lease("org-a", "repo-1", LeaseKind::WriteOperation, "sync-push")
        .expect("activate org-a/repo-1");
    let lease_b = registry
        .acquire_repo_lease("org-b", "repo-2", LeaseKind::ReadSession, "mcp-read")
        .expect("activate org-b/repo-2");

    assert_eq!(
        lease_a.runtime().workspace_id(),
        hosted_workspace_id("org-a", "repo-1")
    );
    assert_eq!(
        lease_b.runtime().workspace_id(),
        hosted_workspace_id("org-b", "repo-2")
    );

    assert_eq!(
        lease_a.scope().keys_snapshot().get_public_key("alice-a"),
        Some(actor_a.public_key_b64.as_str())
    );
    assert!(lease_a.scope().keys_snapshot().get_public_key("bob-b").is_none());
    assert_eq!(
        lease_b.scope().keys_snapshot().get_public_key("bob-b"),
        Some(actor_b.public_key_b64.as_str())
    );
    assert!(lease_b.scope().keys_snapshot().get_public_key("alice-a").is_none());

    let sub_a = lease_a
        .scope()
        .subscriptions()
        .subscribe("sse-a", vec!["sync.pushed".to_owned()]);
    let sub_b = lease_b
        .scope()
        .subscriptions()
        .subscribe("sse-b", vec!["sync.pushed".to_owned()]);
    lease_a
        .scope()
        .subscriptions()
        .publish("sync.pushed", json!({"tenant": "org-a/repo-1"}));
    assert_eq!(
        lease_a
            .scope()
            .subscriptions()
            .poll(sub_a.subscription_id)
            .expect("poll a")
            .len(),
        1
    );
    assert!(lease_b
        .scope()
        .subscriptions()
        .poll(sub_b.subscription_id)
        .expect("poll b")
        .is_empty());
    assert!(lease_a.scope().subscriptions().unsubscribe(sub_a.subscription_id));
    assert!(lease_b.scope().subscriptions().unsubscribe(sub_b.subscription_id));

    lease_a.scope().cache().insert("tip", vec![1u8; 2048]);
    assert!(lease_b.scope().cache().get("tip").is_none());

    let blocked = registry
        .try_unload_repo("org-a", "repo-1")
        .expect_err("active write lease must block hosted unload");
    assert!(matches!(
        blocked,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_writes")
    ));

    let sse_sub = tenants.subscribe_repo_events("org-a", "repo-1");
    lease_a.release();
    let sse_blocked = registry
        .try_unload_repo("org-a", "repo-1")
        .expect_err("live TenantManager SSE subscriber must block hosted unload");
    assert!(matches!(
        sse_blocked,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_sse_subscribers")
    ));
    drop(sse_sub);

    lease_b.release();
    clock.advance(Duration::from_secs(40));
    let sweep = registry.sweep_idle();
    assert_eq!(sweep.unloaded_stores.len(), 2);
    assert_eq!(registry.host().resident_count(), 0);
    assert_eq!(tenants.tenant_tip_cache_bytes("org-a", "repo-1"), 0);
    assert_eq!(tenants.tenant_tip_cache_bytes("org-b", "repo-2"), 0);

    let report = registry.telemetry_report();
    assert_eq!(report.resident_count, 0);
    assert_eq!(report.total_scoped_cache_bytes, 0);

    assert!(CanonicalStoreId::hosted("../bad", "repo").is_err());
}

#[test]
fn live_ket_server_adopts_workspace_host_with_client_compat_isolation_and_idle_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let admin_token = "ket421-admin-token";
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = HostEvictionPolicy {
        workspace: WorkspaceLifecyclePolicy {
            foreground: false,
            idle_unload_after: Duration::from_secs(30),
            idle_exit_after: Duration::ZERO,
            pressure_unload_after: Duration::from_secs(10),
            min_residency_after_wake: Duration::from_secs(5),
            ..WorkspaceLifecyclePolicy::managed_default()
        },
        max_resident_workspaces: None,
        max_total_attributed_bytes: None,
        strict_resident_cap: false,
    };
    let cfg = KetServerConfig::local(root.join("server"), "127.0.0.1:0", admin_token).unwrap();
    let mut server = KetServerHandle::start_with_host_options(
        cfg,
        policy,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Duration::from_secs(600),
    )
    .unwrap();
    let base_url = server.addr.clone();
    let http = http_agent();

    for (org, name) in [("org-alpha", "Alpha Corp"), ("org-beta", "Beta Corp")] {
        let org_policy = OrgCapabilityPolicy::new(org, CapabilityPolicy::operator_full());
        let resp = http
            .post(format!("{base_url}/v1/orgs"))
            .header("Authorization", format!("Bearer {admin_token}"))
            .send_json(json!({
                "orgId": org,
                "displayName": name,
                "policy": org_policy,
            }))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);

        let resp = http
            .post(format!("{base_url}/v1/orgs/{org}/repos"))
            .header("Authorization", format!("Bearer {admin_token}"))
            .send_json(json!({ "repo": "app" }))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
    }

    let initial_metrics = server.workspace_host.aggregate_metrics();
    assert_eq!(initial_metrics.registered_repos, 2);
    assert_eq!(initial_metrics.resident_repos, 0);
    assert_eq!(initial_metrics.cold_repos, 2);
    assert_eq!(initial_metrics.attributed_live_bytes, 0);

    let alpha_dir = root.join("alpha-ws");
    let alpha_home = root.join("alpha-home");
    let beta_dir = root.join("beta-ws");
    let beta_home = root.join("beta-home");
    fs::create_dir_all(&alpha_dir).unwrap();
    fs::create_dir_all(&beta_dir).unwrap();
    fs::write(
        alpha_dir.join("alpha.py"),
        "def alpha_secret_fn():\n    return 'ALPHA_ONLY_BODY'\n",
    )
    .unwrap();
    fs::write(
        beta_dir.join("beta.py"),
        "def beta_secret_fn():\n    return 'BETA_ONLY_BODY'\n",
    )
    .unwrap();

    let (_, _, alpha_key) = init_ket_workspace_in(&alpha_dir, "alice", Some(&alpha_home)).unwrap();
    let (_, _, beta_key) = init_ket_workspace_in(&beta_dir, "bob", Some(&beta_home)).unwrap();

    for (org, key) in [("org-alpha", &alpha_key), ("org-beta", &beta_key)] {
        let resp = http
            .post(format!("{base_url}/v1/repos/{org}/app/actors"))
            .header("Authorization", format!("Bearer {admin_token}"))
            .send_json(json!({
                "actorId": key.actor_id,
                "publicKeyB64": key.public_key_b64,
                "policy": CapabilityPolicy::operator_full(),
            }))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    let alpha_token = server
        .manager
        .issue_tenant_token("org-alpha", "app", "alice", true)
        .unwrap();
    let beta_token = server
        .manager
        .issue_tenant_token("org-beta", "app", "bob", true)
        .unwrap();

    assert_eq!(
        server.workspace_host.aggregate_metrics().resident_repos,
        0,
        "admin provisioning must not wake cold hosted repositories"
    );

    let unauth_resp = http
        .get(format!("{base_url}/v1/repos/org-alpha/app/sync/refs"))
        .header("Authorization", "Bearer invalid-token")
        .call()
        .unwrap();
    assert_eq!(unauth_resp.status().as_u16(), 401);

    let cross_tenant_resp = http
        .get(format!("{base_url}/v1/repos/org-alpha/app/sync/refs"))
        .header("Authorization", format!("Bearer {beta_token}"))
        .call()
        .unwrap();
    assert_eq!(cross_tenant_resp.status().as_u16(), 403);
    assert_eq!(
        server.workspace_host.aggregate_metrics().resident_repos,
        0,
        "unauthorized or cross-tenant calls must never wake cold repositories"
    );

    let mut metrics_json_resp = http
        .get(format!("{base_url}/v1/metrics"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(metrics_json_resp.status().as_u16(), 200);
    let metrics_json: Value = metrics_json_resp.body_mut().read_json().unwrap();
    assert_eq!(metrics_json["workspaceHost"]["registeredRepos"], 2);
    assert_eq!(metrics_json["workspaceHost"]["residentRepos"], 0);
    assert_eq!(metrics_json["workspaceHost"]["coldRepos"], 2);
    let metrics_host_raw = metrics_json["workspaceHost"].to_string();
    assert!(!metrics_host_raw.contains("org-alpha"));
    assert!(!metrics_host_raw.contains("org-beta"));
    let metrics_raw = metrics_json.to_string();
    assert!(!metrics_raw.contains("ALPHA_ONLY_BODY"));
    assert!(!metrics_raw.contains("BETA_ONLY_BODY"));

    let mut prom_resp = http
        .get(format!("{base_url}/v1/metrics?format=prometheus"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(prom_resp.status().as_u16(), 200);
    let prom_body = prom_resp.body_mut().read_to_string().unwrap();
    assert!(prom_body.contains("ket_server_workspace_host_registered_repos 2"));
    assert!(prom_body.contains("ket_server_workspace_host_resident_repos 0"));
    for line in prom_body
        .lines()
        .filter(|l| l.starts_with("ket_server_workspace_host_"))
    {
        assert!(!line.contains("org-alpha"), "leaked tenant in host metric: {line}");
        assert!(!line.contains("org-beta"), "leaked tenant in host metric: {line}");
    }

    let alpha_ws =
        KetWorkspaceServer::new_with_key_home(&alpha_dir, None, McpProfile::Full, Some(alpha_home))
            .unwrap();
    let beta_ws =
        KetWorkspaceServer::new_with_key_home(&beta_dir, None, McpProfile::Full, Some(beta_home))
            .unwrap();
    let alpha_url = format!("{base_url}/v1/repos/org-alpha/app");
    let beta_url = format!("{base_url}/v1/repos/org-beta/app");

    remote::push_url(
        &alpha_ws,
        &alpha_url,
        Some(&RemoteAuth::bearer(alpha_token.clone())),
    )
    .unwrap();
    remote::push_url(
        &beta_ws,
        &beta_url,
        Some(&RemoteAuth::bearer(beta_token.clone())),
    )
    .unwrap();

    let after_push = server.workspace_host.aggregate_metrics();
    assert_eq!(after_push.resident_repos, 2);
    assert_eq!(after_push.opens_total, 2);
    assert!(server.manager.tenant_tip_cache_bytes("org-alpha", "app") > 0);
    assert!(server.manager.tenant_tip_cache_bytes("org-beta", "app") > 0);

    let alpha_init = http
        .post(format!("{alpha_url}/mcp"))
        .header("Authorization", format!("Bearer {alpha_token}"))
        .send_json(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .unwrap();
    assert_eq!(alpha_init.status().as_u16(), 200);
    let alpha_sid = alpha_init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let cross_sid_resp = http
        .post(format!("{beta_url}/mcp"))
        .header("Authorization", format!("Bearer {beta_token}"))
        .header("mcp-session-id", &alpha_sid)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "ket_status", "arguments": {}}
        }))
        .unwrap();
    assert_eq!(cross_sid_resp.status().as_u16(), 403);

    let mut alpha_read = http
        .post(format!("{alpha_url}/mcp"))
        .header("Authorization", format!("Bearer {alpha_token}"))
        .header("mcp-session-id", &alpha_sid)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "ket_read", "arguments": {"symbol": "alpha::alpha_secret_fn"}}
        }))
        .unwrap();
    assert_eq!(alpha_read.status().as_u16(), 200);
    let alpha_read_json: Value = alpha_read.body_mut().read_json().unwrap();
    assert!(alpha_read_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("ALPHA_ONLY_BODY"));

    {
        let alpha_lease = server
            .workspace_host
            .acquire_repo_lease("org-alpha", "app", LeaseKind::ReadSession, "inspect-scope")
            .unwrap();
        let beta_lease = server
            .workspace_host
            .acquire_repo_lease("org-beta", "app", LeaseKind::ReadSession, "inspect-scope")
            .unwrap();
        assert_eq!(
            alpha_lease.scope().keys_snapshot().get_public_key("alice"),
            Some(alpha_key.public_key_b64.as_str())
        );
        assert!(alpha_lease.scope().keys_snapshot().get_public_key("bob").is_none());
        assert_eq!(
            beta_lease.scope().keys_snapshot().get_public_key("bob"),
            Some(beta_key.public_key_b64.as_str())
        );
        assert!(beta_lease.scope().keys_snapshot().get_public_key("alice").is_none());
    }

    let extra_key = ActorKeyPair::generate("charlie").unwrap();
    let enroll_resp = http
        .post(format!("{alpha_url}/actors"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "charlie",
            "publicKeyB64": extra_key.public_key_b64,
            "policy": CapabilityPolicy::operator_full(),
        }))
        .unwrap();
    assert_eq!(enroll_resp.status().as_u16(), 200);
    {
        let alpha_lease = server
            .workspace_host
            .acquire_repo_lease("org-alpha", "app", LeaseKind::ReadSession, "check-charlie")
            .unwrap();
        assert_eq!(
            alpha_lease.scope().keys_snapshot().get_public_key("charlie"),
            Some(extra_key.public_key_b64.as_str())
        );
    }

    let mut preview_resp = http
        .delete(format!("{alpha_url}/actors/charlie?dryRun=true"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(preview_resp.status().as_u16(), 200);
    let preview_json: Value = preview_resp.body_mut().read_json().unwrap();
    let plan_id = preview_json["planId"].as_str().unwrap();

    let revoke_resp = http
        .delete(format!("{alpha_url}/actors/charlie?planId={plan_id}"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);
    assert_eq!(server.manager.tenant_tip_cache_bytes("org-alpha", "app"), 0);
    assert!(
        server.manager.tenant_tip_cache_bytes("org-beta", "app") > 0,
        "revoking actor in org-alpha must not invalidate org-beta tip cache"
    );
    {
        let alpha_lease = server
            .workspace_host
            .acquire_repo_lease("org-alpha", "app", LeaseKind::ReadSession, "check-revoked")
            .unwrap();
        assert!(alpha_lease
            .scope()
            .keys_snapshot()
            .get_public_key("charlie")
            .is_none());
    }

    let sse_resp = http
        .get(format!("{alpha_url}/events"))
        .header("Authorization", format!("Bearer {alpha_token}"))
        .call()
        .unwrap();
    assert_eq!(sse_resp.status().as_u16(), 200);
    let mut sse_reader = BufReader::new(sse_resp.into_body().into_reader());
    let mut first_line = String::new();
    sse_reader.read_line(&mut first_line).unwrap();
    assert!(
        !first_line.is_empty(),
        "live SSE stream must deliver initial connected event"
    );

    clock.advance(Duration::from_secs(45));
    let sweep1 = server.workspace_host.sweep_idle();
    assert!(
        sweep1
            .unloaded_stores
            .contains(&hosted_workspace_id("org-beta", "app")),
        "idle org-beta/app must unload on sweep: {sweep1:?}"
    );
    assert!(
        !sweep1
            .unloaded_stores
            .contains(&hosted_workspace_id("org-alpha", "app")),
        "SSE-pinned org-alpha/app must remain protected: {sweep1:?}"
    );
    assert_eq!(server.manager.tenant_tip_cache_bytes("org-beta", "app"), 0);
    assert_eq!(server.workspace_host.aggregate_metrics().resident_repos, 1);

    drop(sse_reader);
    let deadline = Instant::now() + Duration::from_secs(3);
    while server.workspace_host.aggregate_metrics().active_leases > 0 && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }

    clock.advance(Duration::from_secs(45));
    let sweep2 = server.workspace_host.sweep_idle();
    assert!(
        sweep2
            .unloaded_stores
            .contains(&hosted_workspace_id("org-alpha", "app")),
        "org-alpha/app must unload once SSE stream closes: {sweep2:?}"
    );
    let quiet = server.workspace_host.aggregate_metrics();
    assert_eq!(quiet.resident_repos, 0);
    assert_eq!(quiet.attributed_live_bytes, 0);
    assert_eq!(quiet.unloads_total, 2);

    server.stop();
}

#[test]
fn ket_server_restart_recovers_cold_workspaces_without_local_service_or_registry_loss() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let data_dir = root.join("server-data");
    let db_url = format!("sqlite://{}", root.join("meta.sqlite").display());
    let admin_token = "restart-admin-token";

    let mut cfg1 = KetServerConfig::local(&data_dir, "127.0.0.1:0", admin_token).unwrap();
    cfg1.metadata_store = open_metadata_store_from_url(&db_url).unwrap();
    let mut server1 = KetServerHandle::start(cfg1).unwrap();
    let http = http_agent();

    let org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    server1
        .manager
        .create_or_update_org("acme", "Acme", org_policy)
        .unwrap();
    server1
        .manager
        .create_repo("acme", "svc", RepoCapabilityOverride::default())
        .unwrap();

    let ws_dir = root.join("client-ws");
    let ws_home = root.join("client-home");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::write(ws_dir.join("svc.py"), "def ping():\n    return 42\n").unwrap();
    let (_, _, dev_key) = init_ket_workspace_in(&ws_dir, "dev", Some(&ws_home)).unwrap();
    server1
        .manager
        .enroll_repo_actor(
            "acme",
            "svc",
            "dev",
            &dev_key.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    let token = server1
        .manager
        .issue_tenant_token("acme", "svc", "dev", true)
        .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&ws_dir, None, McpProfile::Full, Some(ws_home))
            .unwrap();
    let landed = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "dev",
            "symbol": "svc::ping",
            "code": "def ping():\n    return 99\n",
        }),
        &dev_key,
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let patch_id = landed["patchId"].as_str().unwrap().to_owned();

    let url1 = format!("{}/v1/repos/acme/svc", server1.addr);
    remote::push_url(&ws, &url1, Some(&RemoteAuth::bearer(token.clone()))).unwrap();

    let prop_resp = http
        .post(format!("{url1}/proposals"))
        .header("Authorization", format!("Bearer {token}"))
        .send_json(json!({
            "slug": "restart-check",
            "author": "dev",
            "baseTrack": "prod",
            "patchIds": [patch_id],
        }))
        .unwrap();
    assert_eq!(prop_resp.status().as_u16(), 201);

    let mut refs1_resp = http
        .get(format!("{url1}/sync/refs"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(refs1_resp.status().as_u16(), 200);
    let refs1: Value = refs1_resp.body_mut().read_json().unwrap();
    assert_eq!(server1.workspace_host.aggregate_metrics().resident_repos, 1);

    server1.stop();
    assert_eq!(
        server1.workspace_host.aggregate_metrics().resident_repos,
        0,
        "graceful shutdown must unload resident hosted workspaces"
    );
    assert_eq!(server1.manager.tenant_tip_cache_bytes("acme", "svc"), 0);
    assert!(
        !data_dir.join(".ket").exists(),
        "ket-server data dir must not require local .ket workspace directories"
    );

    let mut cfg2 = KetServerConfig::local(&data_dir, "127.0.0.1:0", admin_token).unwrap();
    cfg2.metadata_store = open_metadata_store_from_url(&db_url).unwrap();
    let mut server2 = KetServerHandle::start(cfg2).unwrap();
    assert_eq!(server2.workspace_host.aggregate_metrics().registered_repos, 0);
    assert_eq!(server2.workspace_host.aggregate_metrics().resident_repos, 0);

    let url2 = format!("{}/v1/repos/acme/svc", server2.addr);
    let mut refs2_resp = http
        .get(format!("{url2}/sync/refs"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(refs2_resp.status().as_u16(), 200);
    let refs2: Value = refs2_resp.body_mut().read_json().unwrap();
    assert_eq!(refs2["head"], refs1["head"]);
    assert_eq!(refs2["inventory"]["latest"], refs1["inventory"]["latest"]);

    let mut mcp_read = http
        .post(format!("{url2}/mcp"))
        .header("Authorization", format!("Bearer {token}"))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ket_read", "arguments": {"symbol": "svc::ping"}}
        }))
        .unwrap();
    assert_eq!(mcp_read.status().as_u16(), 200);
    let mcp_json: Value = mcp_read.body_mut().read_json().unwrap();
    assert!(mcp_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("return 99"));

    let mut props2_resp = http
        .get(format!("{url2}/proposals"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(props2_resp.status().as_u16(), 200);
    let props2: Value = props2_resp.body_mut().read_json().unwrap();
    assert!(props2
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["slug"] == "restart-check"));

    let post_restart = server2.workspace_host.aggregate_metrics();
    assert_eq!(post_restart.resident_repos, 1);
    assert_eq!(post_restart.opens_total, 1);

    let env_policy = HostedWorkspaceRegistry::policy_from_env_with(|k| match k {
        "KET_DAEMON_WORKSPACE_UNLOAD_SECS" => Some("1".to_owned()),
        "KET_DAEMON_IDLE_TIMEOUT_SECS" => Some("2".to_owned()),
        "KET_SERVER_WORKSPACE_UNLOAD_SECS" => Some("90".to_owned()),
        "KET_SERVER_MAX_RESIDENT_REPOS" => Some("12".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(env_policy.workspace.idle_unload_after, Duration::from_secs(90));
    assert_eq!(env_policy.workspace.idle_exit_after, Duration::ZERO);
    assert_eq!(env_policy.max_resident_workspaces, Some(12));

    server2.stop();
}

#[test]
fn hosted_intake_review_parity_never_executes_contributor_code_and_preserves_async_gates() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let marker_path = root.join("contributor_code_must_never_execute.marker");
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = HostEvictionPolicy {
        workspace: WorkspaceLifecyclePolicy {
            foreground: false,
            idle_unload_after: Duration::from_secs(20),
            idle_exit_after: Duration::ZERO,
            ..WorkspaceLifecyclePolicy::managed_default()
        },
        max_resident_workspaces: None,
        max_total_attributed_bytes: None,
        strict_resident_cap: false,
    };
    let mut server = KetServerHandle::start_with_host_options(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
        policy,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Duration::from_secs(600),
    )
    .unwrap();
    let cap_policy = CapabilityPolicy::operator_full();
    server
        .manager
        .create_or_update_org(
            "org",
            "Org",
            OrgCapabilityPolicy::new("org", cap_policy.clone()),
        )
        .unwrap();
    server
        .manager
        .create_repo("org", "app", RepoCapabilityOverride::default())
        .unwrap();

    let up_dir = root.join("upstream");
    let up_home = root.join("up-home");
    let contrib_dir = root.join("contrib");
    let contrib_home = root.join("contrib-home");
    for d in [&up_dir, &contrib_dir] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("app.py"), "def rate():\n    return 10\n").unwrap();
    }
    let (_, _, up_key) = init_ket_workspace_in(&up_dir, "up", Some(&up_home)).unwrap();
    let (_, _, contrib_key) =
        init_ket_workspace_in(&contrib_dir, "outside", Some(&contrib_home)).unwrap();
    let reviewer_key = ActorKeyPair::generate("reviewer").unwrap();
    for key in [&up_key, &reviewer_key] {
        server
            .manager
            .enroll_repo_actor(
                "org",
                "app",
                &key.actor_id,
                &key.public_key_b64,
                Some(cap_policy.clone()),
            )
            .unwrap();
    }

    let up_ws =
        KetWorkspaceServer::new_with_key_home(&up_dir, None, McpProfile::Full, Some(up_home))
            .unwrap();
    let repo_url = format!("{}/v1/repos/org/app", server.addr);
    let up_token = server
        .manager
        .issue_tenant_token("org", "app", "up", true)
        .unwrap();
    remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(up_token))).unwrap();

    let mut contrib_ws = KetWorkspaceServer::new_with_key_home(
        &contrib_dir,
        None,
        McpProfile::Full,
        Some(contrib_home),
    )
    .unwrap();
    let payload_code = format!(
        "def rate():\n    open({:?}, 'w').write('pwned')\n    return 99\n",
        marker_path.to_string_lossy()
    );
    let landed = signed_call(
        &mut contrib_ws,
        "ket_land",
        json!({
            "actorId": "outside",
            "symbol": "app::rate",
            "code": payload_code,
        }),
        &contrib_key,
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let patch_id = landed["patchId"].as_str().unwrap().to_owned();
    let created = signed_call(
        &mut contrib_ws,
        "ket_proposal_create",
        json!({
            "actorId": "outside",
            "slug": "untrusted-side-effect",
            "baseTrack": "prod",
            "patchIds": [patch_id],
        }),
        &contrib_key,
    );
    assert_eq!(created["ok"], true, "{created}");
    let (bundle_bytes, _) = contrib_ws.signed_proposal("untrusted-side-effect").unwrap();
    let bundle_str = String::from_utf8(bundle_bytes.clone()).unwrap();

    let review_token = server
        .manager
        .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
        .unwrap()
        .token;
    let contrib_token = server
        .manager
        .issue_tenant_token("org", "app", "outside", false)
        .unwrap();
    let http = http_agent();

    let post = |auth: &str, path: &str, body: Value| -> (u16, Value) {
        let mut res = http
            .post(format!("{repo_url}/{path}"))
            .header("Authorization", format!("Bearer {auth}"))
            .send_json(body)
            .unwrap();
        (
            res.status().as_u16(),
            res.body_mut().read_json::<Value>().unwrap(),
        )
    };

    let (cfg_code, _) = post(
        &review_token,
        "intake/configure",
        json!({"grants": {"outside": ["prod"]}}),
    );
    assert_eq!(cfg_code, 200);

    let (sub_code, sub_body) = post(
        &contrib_token,
        "intake/submit",
        json!({"repository": "org/app", "target": "prod", "bundle": bundle_str}),
    );
    assert_eq!(sub_code, 200, "{sub_body}");
    let slug = sub_body["slug"].as_str().unwrap().to_owned();
    assert!(!marker_path.exists(), "intake/submit must never execute contributor code");

    let (insp_code, insp_body) = post(&review_token, "intake/inspect", json!({"slug": slug}));
    assert_eq!(insp_code, 200, "{insp_body}");
    assert!(!marker_path.exists(), "intake/inspect must never execute contributor code");

    let local_offer = up_ws
        .hosted_offer(&bundle_bytes, "prod", &cap_policy)
        .unwrap();
    let ro_snap = ReadOnlyWorkspaceSnapshot::load(&up_dir).unwrap();
    let ro_offer = ro_snap
        .review_proposal_bundle(&bundle_bytes, "prod", &[], &cap_policy)
        .unwrap();
    let mem_offer = ProposalReviewContext::from_persisted_state(
        up_ws.genesis_graph.clone(),
        up_ws.repo.graph.clone(),
        up_ws.tracks.export_persisted_state(),
        up_ws.excised_patch_ids,
    )
    .review_offer(&bundle_bytes, "prod", &[], &cap_policy)
    .unwrap();
    assert_eq!(&insp_body["review"], &local_offer.view);
    assert_eq!(&insp_body["review"], &ro_offer.view);
    assert_eq!(&insp_body["review"], &mem_offer.view);

    clock.advance(Duration::from_secs(30));
    let sweep = server.workspace_host.sweep_idle();
    assert_eq!(sweep.unloaded_stores.len(), 1);
    assert_eq!(server.workspace_host.aggregate_metrics().resident_repos, 0);

    let (recheck_code, recheck_body) = post(&review_token, "intake/inspect", json!({"slug": slug}));
    assert_eq!(recheck_code, 200, "{recheck_body}");
    assert_eq!(
        recheck_body["review"], insp_body["review"],
        "cold wake after idle eviction must preserve identical intake review output"
    );

    let (admit_code, admit_body) = post(
        &review_token,
        "intake/admit",
        json!({
            "slug": slug,
            "revision": recheck_body["review"]["sourceRevision"],
            "bundle": recheck_body["review"]["bundle"],
            "targetHash": recheck_body["targetHash"],
        }),
    );
    assert_eq!(admit_code, 200, "{admit_body}");
    assert!(
        !marker_path.exists(),
        "intake/admit must only queue asynchronous outbound verifier jobs and never execute contributor code"
    );
    let last_event = admit_body["events"].as_array().unwrap().last().unwrap();
    assert_eq!(
        last_event["payload"]["status"], "infrastructure_unavailable",
        "without an enrolled outbound runner, async verification gate must report infrastructure_unavailable rather than executing locally: {admit_body}"
    );

    server.stop();
}

#[test]
fn cold_workspace_cost_measurement_and_zero_cold_resources() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = HostEvictionPolicy {
        workspace: WorkspaceLifecyclePolicy {
            foreground: false,
            idle_unload_after: Duration::from_secs(15),
            idle_exit_after: Duration::ZERO,
            min_residency_after_wake: Duration::ZERO,
            ..WorkspaceLifecyclePolicy::managed_default()
        },
        max_resident_workspaces: None,
        max_total_attributed_bytes: None,
        strict_resident_cap: false,
    };
    let mut server = KetServerHandle::start_with_host_options(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
        policy,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
        Duration::from_secs(600),
    )
    .unwrap();

    let cap_policy = CapabilityPolicy::operator_full();
    server
        .manager
        .create_or_update_org("fleet", "Fleet", OrgCapabilityPolicy::new("fleet", cap_policy.clone()))
        .unwrap();

    let src_dir = root.join("template-ws");
    let src_home = root.join("template-home");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(
        src_dir.join("module.py"),
        "def compute(x):\n    return x * 2 + 1\n",
    )
    .unwrap();
    let (_, _, dev_key) = init_ket_workspace_in(&src_dir, "fleet-dev", Some(&src_home)).unwrap();
    let ws =
        KetWorkspaceServer::new_with_key_home(&src_dir, None, McpProfile::Full, Some(src_home))
            .unwrap();

    let repo_count = 20usize;
    let mut tokens = Vec::with_capacity(repo_count);
    for idx in 0..repo_count {
        let repo_name = format!("repo-{idx:02}");
        server
            .manager
            .create_repo("fleet", &repo_name, RepoCapabilityOverride::default())
            .unwrap();
        server
            .manager
            .enroll_repo_actor(
                "fleet",
                &repo_name,
                "fleet-dev",
                &dev_key.public_key_b64,
                Some(cap_policy.clone()),
            )
            .unwrap();
        let token = server
            .manager
            .issue_tenant_token("fleet", &repo_name, "fleet-dev", true)
            .unwrap();
        let repo_url = format!("{}/v1/repos/fleet/{repo_name}", server.addr);
        remote::push_url(&ws, &repo_url, Some(&RemoteAuth::bearer(token.clone()))).unwrap();
        tokens.push((repo_name, token));
    }

    let warm_metrics = server.workspace_host.aggregate_metrics();
    assert_eq!(warm_metrics.resident_repos, repo_count);
    assert!(warm_metrics.attributed_live_bytes > 0);

    clock.advance(Duration::from_secs(30));
    let unload_start = Instant::now();
    let sweep = server.workspace_host.sweep_idle();
    let unload_total_us = unload_start.elapsed().as_micros() as u64;
    assert_eq!(sweep.unloaded_stores.len(), repo_count);

    let cold_metrics = server.workspace_host.aggregate_metrics();
    assert_eq!(cold_metrics.registered_repos, repo_count);
    assert_eq!(cold_metrics.resident_repos, 0);
    assert_eq!(cold_metrics.cold_repos, repo_count);
    assert_eq!(cold_metrics.attributed_live_bytes, 0);
    assert_eq!(cold_metrics.scoped_cache_bytes, 0);
    assert_eq!(cold_metrics.active_leases, 0);

    let http = http_agent();
    let mut cold_open_us = Vec::with_capacity(repo_count);
    let mut warm_req_us = Vec::with_capacity(repo_count);
    for (repo_name, token) in &tokens {
        let url = format!("{}/v1/repos/fleet/{repo_name}/sync/refs", server.addr);
        let t0 = Instant::now();
        let resp = http
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .call()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        cold_open_us.push(t0.elapsed().as_micros() as u64);

        let t1 = Instant::now();
        let resp2 = http
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .call()
            .unwrap();
        assert_eq!(resp2.status().as_u16(), 200);
        warm_req_us.push(t1.elapsed().as_micros() as u64);
    }

    cold_open_us.sort_unstable();
    warm_req_us.sort_unstable();
    let cold_p50 = percentile_us(&cold_open_us, 50);
    let cold_p95 = percentile_us(&cold_open_us, 95);
    let warm_p50 = percentile_us(&warm_req_us, 50);
    let warm_p95 = percentile_us(&warm_req_us, 95);

    eprintln!(
        "ket-server cold workspace cost ({repo_count} repos): cold_attributed_bytes=0, unload_all_us={unload_total_us}, cold_wake_http_p50_us={cold_p50}, cold_wake_http_p95_us={cold_p95}, warm_http_p50_us={warm_p50}, warm_http_p95_us={warm_p95}"
    );

    let report = server.workspace_host.telemetry_report();
    assert_eq!(report.resident_count, repo_count);
    assert!(
        report
            .slots
            .iter()
            .all(|slot| slot.last_open_duration_us.is_some()),
        "every activated hosted slot must record cold open duration"
    );

    clock.advance(Duration::from_secs(30));
    let final_sweep = server.workspace_host.sweep_idle();
    assert_eq!(final_sweep.unloaded_stores.len(), repo_count);
    assert_eq!(server.workspace_host.aggregate_metrics().resident_repos, 0);
    assert_eq!(
        server.workspace_host.aggregate_metrics().attributed_live_bytes,
        0
    );

    let cargo_toml =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(
        !cargo_toml.contains("ket-daemon"),
        "ket-server Cargo.toml must not depend on ket-daemon"
    );

    server.stop();
}
