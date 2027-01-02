//! End-to-end deterministic PR CI tests for Issue #412:
//!
//! - Zero-polling event-driven `serve_until_shutdown` loop in quiet idle (0 wakeups/s).
//! - Isolation-scoped language worker reuse within identical `(store, actor, policy)` scope
//!   and strict non-reuse across different actors or different repositories.
//! - Worker crash detection, clean discard, and transparent respawn.
//! - Event-driven idle worker retirement without periodic polling.
//! - Low-memory churn LRU eviction preserving durable state and reporting wake latency.
//! - Revocation immediately retiring actor workers, blocking queued requests on dequeue, and
//!   denying scoped diagnostics.
//! - Strictly caller-scoped workspace diagnostics preventing cross-workspace and cross-actor
//!   information disclosure.

use ket_crypto::{
    sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::server::{LifecycleClock, ManualClock, SystemClock};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, AggregateBudgetConfig,
    CallerSigner, DiscoveryTrigger, HostEvictionPolicy, ServiceShutdownReason, UserServiceBackend,
    UserServiceClient, UserServiceConfig, UserServiceServer, WorkClass, WorkRequest,
};
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile, WorkspaceErrorCode,
};
use ket_lang::{
    current_worker_scope_checked, enter_service_worker_thread, live_worker_snapshots,
    retire_all_idle_workers, set_worker_pool_policy, worker_pool_telemetry, LanguageAdapter,
    WorkerPoolPolicy,
};
use ket_workspace_host::CanonicalStoreId;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static WORKER_TEST_SERIAL: Mutex<()> = Mutex::new(());

fn init_rust_repo(
    root: &Path,
    key_home: &Path,
    actor: &str,
    fn_name: &str,
) -> (ActorKeyPair, CanonicalStoreIdentity) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        format!("pub fn {fn_name}(x: i64) -> i64 {{\n    x + 1\n}}\n"),
    )
    .unwrap();
    let (_, _, human_key) = init_ket_workspace_in(root, actor, Some(key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    ws.persist_all().unwrap();
    let identity = resolve_local_store_identity(root).unwrap();
    drop(ws);
    (human_key, identity)
}

fn enroll_scoped_agent(
    root: &Path,
    key_home: &Path,
    issuer_key: &ActorKeyPair,
    agent_id: &str,
    allowed_repos: Vec<String>,
    now_unix: u64,
) -> (ActorKeyPair, ShortLivedCert) {
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    let agent_key = ActorKeyPair::generate(agent_id).unwrap();
    let cert = sign_cert(
        issuer_key,
        ShortLivedCert {
            cert_id: format!("cert-{agent_id}"),
            actor_id: agent_id.to_owned(),
            issuer_id: issuer_key.actor_id.clone(),
            not_before: now_unix.saturating_sub(60),
            not_after: now_unix.saturating_add(3600),
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_repos,
                allowed_modules: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    ws.add_trusted_ca(&issuer_key.public_only());
    ws.register_public_key_agent(
        agent_id,
        &agent_key.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.persist_all().unwrap();
    drop(ws);
    (agent_key, cert)
}

fn connect_client(
    state_dir: &Path,
    client_id: &str,
    caller_id: &str,
    clock: &ManualClock,
) -> UserServiceClient {
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 30_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected service backend when enabled"),
    }
}

fn rust_prepare_edit(
    client: &UserServiceClient,
    store_id: &CanonicalStoreIdentity,
    signer: &CallerSigner,
    actor_id: &str,
    fn_name: &str,
    delta: i64,
    clock: &ManualClock,
) {
    let search = client
        .call_tool(
            store_id,
            signer,
            None,
            "ket_search",
            json!({ "query": fn_name, "limit": 5 }),
            clock,
        )
        .unwrap();
    let symbol = search["matches"][0]["symbol"]
        .as_str()
        .expect("expected rust symbol")
        .to_owned();
    let prep = client
        .call_tool(
            store_id,
            signer,
            None,
            "ket_land",
            json!({
                "actorId": actor_id,
                "baseFrontier": "F0",
                "symbol": symbol,
                "code": format!("pub fn {fn_name}(x: i64) -> i64 {{\n    x + {delta}\n}}\n"),
                "intent": format!("prepare edit delta {delta}"),
                "prepareOnly": true
            }),
            clock,
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed: {prep}");
}

#[test]
fn event_driven_serve_until_shutdown_has_zero_wakeups_in_quiet_idle() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo_a = tmp.path().join("quiet-a");
    let repo_b = tmp.path().join("quiet-b");
    let _ = init_rust_repo(&repo_a, &key_home, "alice", "quiet_a");
    let _ = init_rust_repo(&repo_b, &key_home, "alice", "quiet_b");
    let _ = retire_all_idle_workers();

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server = UserServiceServer::start(cfg).unwrap();
    let _ = server
        .register_local_store(&repo_a, DiscoveryTrigger::Clone)
        .unwrap();
    let _ = server
        .register_local_store(&repo_b, DiscoveryTrigger::FirstAccess)
        .unwrap();

    let handle = server.shutdown_handle();
    assert!(
        server.next_idle_deadline().is_none(),
        "cold fleet must arm zero idle timers"
    );

    let loop_thread = thread::spawn(move || server.serve_until_shutdown(|| false));

    let client = connect_client(&state_dir, "quiet-probe", "alice", &clock);
    let st_start = client.status().unwrap();
    assert!(st_start.event_driven_wait_mode);
    assert_eq!(st_start.host.resident_count, 0);
    assert_eq!(st_start.host.cold_count, 2);
    assert_eq!(st_start.worker_pool.live_workers, 0);
    assert!(st_start.next_idle_deadline_ms.is_none());
    let wakeups_before = st_start.idle_sweep_wakeups_total;

    thread::sleep(Duration::from_millis(600));

    let st_after = client.status().unwrap();
    assert_eq!(
        st_after.idle_sweep_wakeups_total, wakeups_before,
        "event-driven quiet idle loop must perform zero periodic wakeups over 600ms"
    );
    assert_eq!(st_after.host.resident_count, 0);
    assert_eq!(st_after.worker_pool.live_workers, 0);

    let t_cancel = Instant::now();
    handle.cancel();
    let reason = loop_thread.join().unwrap().unwrap();
    assert_eq!(reason, ServiceShutdownReason::Cancelled);
    assert!(
        t_cancel.elapsed() < Duration::from_secs(2),
        "cancellation handle must wake blocked serve_until_shutdown immediately"
    );
}

#[test]
fn worker_reuse_within_scope_and_strict_isolation_across_actors_and_workspaces() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 6,
        max_idle_workers: 6,
        idle_timeout_ms: Some(30_000),
        ..WorkerPoolPolicy::default()
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo_a = tmp.path().join("iso-repo-a");
    let repo_b = tmp.path().join("iso-repo-b");

    let now_unix = SystemClock::new().now_unix_secs();
    let (alice_a, id_a) = init_rust_repo(&repo_a, &key_home, "alice", "fn_a");
    let (alice_b, id_b) = init_rust_repo(&repo_b, &key_home, "alice", "fn_b");
    let (agent_key, agent_cert) = enroll_scoped_agent(
        &repo_a,
        &key_home,
        &alice_a,
        "agent-a",
        vec!["iso-repo-a".to_owned()],
        now_unix,
    );
    let _ = retire_all_idle_workers();

    let clock = Arc::new(ManualClock::new(now_unix));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client_alice = connect_client(&state_dir, "cli-alice", "alice", &clock);
    let client_agent = connect_client(&state_dir, "cli-agent", "agent-a", &clock);
    let signer_alice_a = CallerSigner::human(alice_a).unwrap();
    let signer_alice_b = CallerSigner::human(alice_b).unwrap();
    let signer_agent_a = CallerSigner::agent(agent_key, agent_cert).unwrap();

    let reused_before = worker_pool_telemetry().reused_total;
    rust_prepare_edit(&client_alice, &id_a, &signer_alice_a, "alice", "fn_a", 10, &clock);
    let store_key_a = CanonicalStoreId::local(&id_a.canonical_store_root).as_key();
    let store_key_b = CanonicalStoreId::local(&id_b.canonical_store_root).as_key();

    let snaps_after_1 = live_worker_snapshots();
    let alice_a_pid_1 = snaps_after_1
        .iter()
        .find(|s| s.store_key == store_key_a && s.plugin_id == "rs")
        .and_then(|s| s.pid)
        .expect("expected live rust worker for alice in repo A");

    rust_prepare_edit(&client_alice, &id_a, &signer_alice_a, "alice", "fn_a", 11, &clock);
    let snaps_after_2 = live_worker_snapshots();
    let alice_a_pid_2 = snaps_after_2
        .iter()
        .find(|s| s.store_key == store_key_a && s.plugin_id == "rs")
        .and_then(|s| s.pid)
        .expect("expected reused rust worker for alice in repo A");
    assert_eq!(
        alice_a_pid_1, alice_a_pid_2,
        "same actor and repository with unchanged policy must reuse warm worker PID"
    );
    assert!(
        worker_pool_telemetry().reused_total > reused_before,
        "reused_total counter must increment on compatible scope reuse"
    );

    let misses_before_agent = worker_pool_telemetry().scope_misses_total;
    rust_prepare_edit(
        &client_agent,
        &id_a,
        &signer_agent_a,
        "agent-a",
        "fn_a",
        12,
        &clock,
    );
    let snaps_after_agent = live_worker_snapshots();
    let repo_a_pids: Vec<u32> = snaps_after_agent
        .iter()
        .filter(|s| s.store_key == store_key_a && s.plugin_id == "rs")
        .filter_map(|s| s.pid)
        .collect();
    assert_eq!(
        repo_a_pids.len(),
        2,
        "different actors in same repo must NOT share a worker (got pids {repo_a_pids:?})"
    );
    assert_ne!(repo_a_pids[0], repo_a_pids[1]);
    assert!(worker_pool_telemetry().scope_misses_total > misses_before_agent);

    rust_prepare_edit(&client_alice, &id_b, &signer_alice_b, "alice", "fn_b", 20, &clock);
    let snaps_after_b = live_worker_snapshots();
    let repo_b_pid = snaps_after_b
        .iter()
        .find(|s| s.store_key == store_key_b && s.plugin_id == "rs")
        .and_then(|s| s.pid)
        .expect("expected dedicated rust worker for repo B");
    assert!(
        !repo_a_pids.contains(&repo_b_pid),
        "different repositories must NEVER reuse each other's worker PIDs"
    );

    let retired_a = server
        .host()
        .try_unload(&CanonicalStoreId::local(&id_a.canonical_store_root))
        .unwrap();
    assert_eq!(retired_a, 2, "unloading repo A must retire both repo A workers");

    let snaps_after_unload_a = live_worker_snapshots();
    assert!(
        snaps_after_unload_a
            .iter()
            .all(|s| s.store_key != store_key_a),
        "zero repo A workers may survive repo A unload"
    );
    assert!(
        snaps_after_unload_a
            .iter()
            .any(|s| s.store_key == store_key_b && s.pid == Some(repo_b_pid)),
        "unloading repo A must leave sibling repo B's warm worker alive"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}

#[cfg(unix)]
#[test]
fn worker_crash_is_detected_discarded_and_respawned_cleanly() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 4,
        max_idle_workers: 4,
        idle_timeout_ms: Some(30_000),
        ..WorkerPoolPolicy::default()
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("crash-repo");
    let (alice_key, id) = init_rust_repo(&repo, &key_home, "alice", "crash_fn");

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-crash", "alice", &clock);
    let signer = CallerSigner::human(alice_key).unwrap();
    let store_key = CanonicalStoreId::local(&id.canonical_store_root).as_key();

    rust_prepare_edit(&client, &id, &signer, "alice", "crash_fn", 5, &clock);
    let initial_pid = live_worker_snapshots()
        .into_iter()
        .find(|s| s.store_key == store_key && s.plugin_id == "rs")
        .and_then(|s| s.pid)
        .expect("expected live rust worker");

    let crashes_before = worker_pool_telemetry().crashed_total;
    let kill_status = std::process::Command::new("kill")
        .args(["-9", &initial_pid.to_string()])
        .status()
        .expect("invoke kill -9");
    assert!(kill_status.success());
    thread::sleep(Duration::from_millis(100));

    rust_prepare_edit(&client, &id, &signer, "alice", "crash_fn", 6, &clock);
    let new_pid = live_worker_snapshots()
        .into_iter()
        .find(|s| s.store_key == store_key && s.plugin_id == "rs")
        .and_then(|s| s.pid)
        .expect("expected respawned rust worker");

    assert_ne!(
        initial_pid, new_pid,
        "crashed worker must be replaced with a fresh PID"
    );
    assert!(
        worker_pool_telemetry().crashed_total > crashes_before,
        "crashed_total counter must record the dead worker"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}

#[test]
fn revocation_retires_actor_workers_blocks_queued_work_and_enforces_scoped_diagnostics() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 6,
        max_idle_workers: 6,
        idle_timeout_ms: Some(30_000),
        ..WorkerPoolPolicy::default()
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo_a = tmp.path().join("rev-repo-a");
    let repo_b = tmp.path().join("rev-repo-b");

    let now_unix = SystemClock::new().now_unix_secs();
    let (alice_a, id_a) = init_rust_repo(&repo_a, &key_home, "alice", "rev_fn_a");
    let (alice_b, id_b) = init_rust_repo(&repo_b, &key_home, "alice", "rev_fn_b");
    let (agent_key, agent_cert) = enroll_scoped_agent(
        &repo_a,
        &key_home,
        &alice_a,
        "agent-rev",
        vec!["rev-repo-a".to_owned()],
        now_unix,
    );
    let _ = retire_all_idle_workers();

    let clock = Arc::new(ManualClock::new(now_unix));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.aggregate_budget = AggregateBudgetConfig::default()
        .with_concurrency(1, 1)
        .with_queue_bounds(8, 4, 4, Duration::from_secs(10));
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client_alice = connect_client(&state_dir, "cli-rev-alice", "alice", &clock);
    let client_agent = connect_client(&state_dir, "cli-rev-agent", "agent-rev", &clock);
    let signer_alice_a = CallerSigner::human(alice_a).unwrap();
    let signer_alice_b = CallerSigner::human(alice_b).unwrap();
    let signer_agent = CallerSigner::agent(agent_key, agent_cert.clone()).unwrap();

    rust_prepare_edit(&client_alice, &id_a, &signer_alice_a, "alice", "rev_fn_a", 1, &clock);
    rust_prepare_edit(&client_alice, &id_b, &signer_alice_b, "alice", "rev_fn_b", 2, &clock);
    rust_prepare_edit(
        &client_agent,
        &id_a,
        &signer_agent,
        "agent-rev",
        "rev_fn_a",
        3,
        &clock,
    );

    let diag_a = client_agent
        .workspace_diagnostics(&id_a, &signer_agent, &*clock)
        .unwrap();
    let diag_json = serde_json::to_string(&diag_a).unwrap();
    assert_eq!(
        diag_a.workspace.workspace_id.as_deref(),
        Some(id_a.workspace_id.as_str())
    );
    assert_eq!(diag_a.workers.caller_scope_live_workers, 1);
    assert!(
        !diag_json.contains(&id_b.workspace_id),
        "caller-scoped diagnostics for repo A must never leak repo B workspace ID"
    );
    assert!(
        !diag_json.contains("rev-repo-b"),
        "caller-scoped diagnostics for repo A must never leak repo B path"
    );

    let cross_repo_err = client_agent
        .workspace_diagnostics(&id_b, &signer_agent, &*clock)
        .expect_err("agent scoped to repo A must be denied diagnostics for repo B");
    assert_eq!(cross_repo_err.code, WorkspaceErrorCode::PermissionDenied);

    let store_id_a = CanonicalStoreId::local(&id_a.canonical_store_root);
    let blocker = server
        .host()
        .acquire_work_permit(
            WorkRequest {
                store_key: store_id_a.as_key(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-alice".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 1024 * 1024,
                operation_label: "hold-slot".to_owned(),
            },
            None,
            Some(&store_id_a),
        )
        .unwrap();

    let state_dir_q = state_dir;
    let id_a_q = id_a.clone();
    let signer_agent_q = signer_agent.clone();
    let clock_q = Arc::clone(&clock);
    let queued_req = thread::spawn(move || {
        let c = connect_client(&state_dir_q, "cli-rev-queued", "agent-rev", &clock_q);
        c.call_tool(
            &id_a_q,
            &signer_agent_q,
            None,
            "ket_check",
            json!({ "code": "pub fn rev_fn_a(x: i64) -> i64 { x + 99 }\n" }),
            &*clock_q,
        )
    });

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while server.host().scheduler().telemetry_report().queued_ops < 1
        && Instant::now() < wait_deadline
    {
        thread::yield_now();
    }
    assert_eq!(
        server.host().scheduler().telemetry_report().queued_ops,
        1,
        "agent expensive check must be queued behind alice's active slot"
    );

    let revoked_workers_before = worker_pool_telemetry().retired_revocation_total;
    {
        let leased_a = server
            .host()
            .acquire_lease(
                &store_id_a,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "revoke-test",
            )
            .unwrap();
        leased_a
            .runtime()
            .with_workspace(|ws| {
                ws.revoked_cert_ids.push(agent_cert.cert_id.clone());
                ws.persist_all()?;
                Ok(())
            })
            .unwrap();
        leased_a.release();
    }

    drop(blocker);

    let queued_result = queued_req.join().unwrap();
    let queued_err = queued_result.expect_err("revoked agent must be rejected on dequeue");
    assert_eq!(queued_err.code, WorkspaceErrorCode::PermissionDenied);
    assert!(
        worker_pool_telemetry().retired_revocation_total > revoked_workers_before,
        "revoking agent must immediately retire its idle workers"
    );

    let diag_after_revoke = client_agent
        .workspace_diagnostics(&id_a, &signer_agent, &*clock)
        .expect_err("revoked agent must be denied scoped diagnostics");
    assert_eq!(diag_after_revoke.code, WorkspaceErrorCode::PermissionDenied);

    let alice_still_works = client_alice
        .workspace_status(&id_a, &signer_alice_a, json!({}), &*clock)
        .unwrap();
    assert_eq!(alice_still_works["frontier"], "F0");

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}

#[test]
fn low_memory_churn_evicts_cold_repos_without_losing_durable_state_and_tracks_wake_latency() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let mut repos = Vec::new();
    for idx in 0..4 {
        let dir = tmp.path().join(format!("churn-repo-{idx}"));
        let (key, id) = init_rust_repo(&dir, &key_home, "alice", &format!("churn_fn_{idx}"));
        repos.push((dir, key, id));
    }

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.host_policy = HostEvictionPolicy::default().with_max_resident_workspaces(Some(2));
    cfg.aggregate_budget = AggregateBudgetConfig::custom(
        4 * 1024 * 1024,
        16 * 1024 * 1024,
        64 * 1024 * 1024,
    );
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-churn", "alice", &clock);
    let signer0 = CallerSigner::human(repos[0].1.clone()).unwrap();

    let search0 = client
        .call_tool(
            &repos[0].2,
            &signer0,
            None,
            "ket_search",
            json!({ "query": "churn_fn_0", "limit": 5 }),
            &*clock,
        )
        .unwrap();
    assert!(!search0["matches"].as_array().unwrap().is_empty());

    for (_, key, id) in &repos[1..] {
        clock.advance(Duration::from_secs(2));
        let signer = CallerSigner::human(key.clone()).unwrap();
        let st = client
            .workspace_status(id, &signer, json!({}), &*clock)
            .unwrap();
        assert_eq!(st["frontier"], "F0");
        assert!(server.status_report().host.resident_count <= 2);
    }

    let store0 = CanonicalStoreId::local(&repos[0].2.canonical_store_root);
    assert!(
        !server.host().is_resident(&store0),
        "repo 0 must have been evicted under resident cap churn"
    );

    clock.advance(Duration::from_secs(2));
    let st0_after_wake = client
        .workspace_status(&repos[0].2, &signer0, json!({}), &*clock)
        .unwrap();
    assert_eq!(st0_after_wake["frontier"], "F0");

    let status = server.status_report();
    assert_eq!(status.host.aggregate_memory.contract_status, "proposed");
    assert!(!status.host.aggregate_memory.limits_frozen);
    let slot0 = status
        .host
        .slots
        .iter()
        .find(|s| s.workspace_id.as_deref() == Some(repos[0].2.workspace_id.as_str()))
        .unwrap();
    assert!(slot0.open_count >= 2);
    assert!(slot0.unload_count >= 1);
    assert!(slot0.last_open_duration_us.is_some());

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
}

#[test]
fn idle_worker_pool_retires_workers_event_driven_without_periodic_polling() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 4,
        max_idle_workers: 4,
        idle_timeout_ms: Some(300),
        ..WorkerPoolPolicy::default()
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("retire-worker-repo");
    let (alice_key, id) = init_rust_repo(&repo, &key_home, "alice", "retire_fn");

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-retire", "alice", &clock);
    let signer = CallerSigner::human(alice_key).unwrap();

    rust_prepare_edit(&client, &id, &signer, "alice", "retire_fn", 7, &clock);
    assert!(worker_pool_telemetry().live_workers >= 1);

    let deadline = Instant::now() + Duration::from_secs(3);
    while worker_pool_telemetry().live_workers > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        worker_pool_telemetry().live_workers,
        0,
        "event-driven reaper must retire idle language workers after idle_timeout_ms"
    );
    assert!(ket_lang::next_idle_worker_deadline().is_none());

    let wakeups_at_rest = worker_pool_telemetry().reaper_wakeups_total;
    thread::sleep(Duration::from_millis(500));
    assert_eq!(
        worker_pool_telemetry().reaper_wakeups_total,
        wakeups_at_rest,
        "event-driven worker reaper must have zero wakeups after all idle workers retire"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}

#[test]
fn policy_narrowed_while_queued_fails_closed_and_purges_old_worker() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 4,
        max_idle_workers: 4,
        idle_timeout_ms: Some(30_000),
        ..WorkerPoolPolicy::default()
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("narrow-repo");

    let now_unix = SystemClock::new().now_unix_secs();
    let (alice_key, id) = init_rust_repo(&repo, &key_home, "alice", "narrow_fn");
    let (agent_key, agent_cert) = enroll_scoped_agent(
        &repo,
        &key_home,
        &alice_key,
        "agent-narrow",
        vec!["narrow-repo".to_owned()],
        now_unix,
    );
    let _ = retire_all_idle_workers();

    let clock = Arc::new(ManualClock::new(now_unix));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.aggregate_budget = AggregateBudgetConfig::default()
        .with_concurrency(1, 1)
        .with_queue_bounds(8, 4, 4, Duration::from_secs(10));
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client_agent = connect_client(&state_dir, "cli-narrow-warm", "agent-narrow", &clock);
    let signer_agent = CallerSigner::agent(agent_key, agent_cert).unwrap();

    rust_prepare_edit(
        &client_agent,
        &id,
        &signer_agent,
        "agent-narrow",
        "narrow_fn",
        2,
        &clock,
    );
    let store_id = CanonicalStoreId::local(&id.canonical_store_root);
    let store_key = store_id.as_key();
    assert!(
        live_worker_snapshots()
            .iter()
            .any(|s| s.store_key == store_key && s.plugin_id == "rs"),
        "expected warm rust worker before narrowing"
    );

    let blocker = server
        .host()
        .acquire_work_permit(
            WorkRequest {
                store_key: store_key.clone(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-alice".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 1024 * 1024,
                operation_label: "hold-slot".to_owned(),
            },
            None,
            Some(&store_id),
        )
        .unwrap();

    let state_dir_q = state_dir;
    let id_q = id;
    let signer_q = signer_agent;
    let clock_q = Arc::clone(&clock);
    let queued_req = thread::spawn(move || {
        let c = connect_client(&state_dir_q, "cli-narrow-queued", "agent-narrow", &clock_q);
        c.call_tool(
            &id_q,
            &signer_q,
            None,
            "ket_check",
            json!({ "code": "pub fn narrow_fn(x: i64) -> i64 { x + 77 }\n" }),
            &*clock_q,
        )
    });

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while server.host().scheduler().telemetry_report().queued_ops < 1
        && Instant::now() < wait_deadline
    {
        thread::yield_now();
    }
    assert_eq!(server.host().scheduler().telemetry_report().queued_ops, 1);

    let retired_before = worker_pool_telemetry().retired_revocation_total;
    {
        let leased = server
            .host()
            .acquire_lease(
                &store_id,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "narrow-policy",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                let mut narrowed = CapabilityPolicy::operator_full();
                narrowed.allowed_nodes = vec!["other_module::*".to_owned()];
                narrowed.can_land_lens = false;
                ws.policies.insert("agent-narrow".to_owned(), narrowed);
                ws.persist_all()?;
                Ok(())
            })
            .unwrap();
        leased.release();
    }

    drop(blocker);

    let err = queued_req
        .join()
        .unwrap()
        .expect_err("narrowed policy while queued must fail closed on dequeue");
    assert_eq!(err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        err.details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("policy_changed_while_queued")
    );
    assert!(
        worker_pool_telemetry().retired_revocation_total > retired_before,
        "stale worker for narrowed policy must be purged immediately"
    );
    assert!(
        live_worker_snapshots()
            .iter()
            .all(|s| s.store_key != store_key),
        "no worker bound to the pre-narrowing policy may survive"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}

#[test]
fn credential_rotation_forces_new_worker_scope_and_key_rotation_while_queued_fails_closed() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 6,
        max_idle_workers: 6,
        idle_timeout_ms: Some(30_000),
        ..WorkerPoolPolicy::default()
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("rotate-repo");

    let now_unix = SystemClock::new().now_unix_secs();
    let (alice_key, id) = init_rust_repo(&repo, &key_home, "alice", "rot_fn");
    let (agent_key, cert_v1) = enroll_scoped_agent(
        &repo,
        &key_home,
        &alice_key,
        "agent-rot",
        vec!["rotate-repo".to_owned()],
        now_unix,
    );
    let cert_v2 = sign_cert(
        &alice_key,
        ShortLivedCert {
            cert_id: "cert-agent-rot-v2-narrowed".to_owned(),
            actor_id: "agent-rot".to_owned(),
            issuer_id: alice_key.actor_id.clone(),
            not_before: now_unix.saturating_sub(60),
            not_after: now_unix.saturating_add(3600),
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_repos: vec!["rotate-repo".to_owned()],
                allowed_modules: vec!["lib".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let _ = retire_all_idle_workers();

    let clock = Arc::new(ManualClock::new(now_unix));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.aggregate_budget = AggregateBudgetConfig::default()
        .with_concurrency(1, 1)
        .with_queue_bounds(8, 4, 4, Duration::from_secs(10));
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client_rot = connect_client(&state_dir, "cli-rot", "agent-rot", &clock);
    let signer_v1 = CallerSigner::agent(agent_key.clone(), cert_v1).unwrap();
    let signer_v2 = CallerSigner::agent(agent_key, cert_v2).unwrap();
    let store_id = CanonicalStoreId::local(&id.canonical_store_root);
    let store_key = store_id.as_key();

    rust_prepare_edit(&client_rot, &id, &signer_v1, "agent-rot", "rot_fn", 1, &clock);
    let pid_v1 = live_worker_snapshots()
        .into_iter()
        .find(|s| s.store_key == store_key && s.plugin_id == "rs")
        .and_then(|s| s.pid)
        .expect("expected live worker for cert v1");

    let misses_before = worker_pool_telemetry().scope_misses_total;
    rust_prepare_edit(&client_rot, &id, &signer_v2, "agent-rot", "rot_fn", 2, &clock);
    let pids_after: Vec<u32> = live_worker_snapshots()
        .into_iter()
        .filter(|s| s.store_key == store_key && s.plugin_id == "rs")
        .filter_map(|s| s.pid)
        .collect();
    assert_eq!(
        pids_after.len(),
        2,
        "rotated/narrowed agent cert must NOT reuse old cert's worker (pids={pids_after:?})"
    );
    assert!(pids_after.contains(&pid_v1));
    assert_ne!(pids_after[0], pids_after[1]);
    assert!(worker_pool_telemetry().scope_misses_total > misses_before);

    let blocker = server
        .host()
        .acquire_work_permit(
            WorkRequest {
                store_key,
                actor_id: "agent-rot".to_owned(),
                trust_boundary_id: "tb-hold".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 1024 * 1024,
                operation_label: "hold-key-rot".to_owned(),
            },
            None,
            Some(&store_id),
        )
        .unwrap();

    let state_dir_q = state_dir;
    let id_q = id;
    let signer_alice = CallerSigner::human(alice_key).unwrap();
    let clock_q = Arc::clone(&clock);
    let queued_human = thread::spawn(move || {
        let c = connect_client(&state_dir_q, "cli-alice-rot", "alice", &clock_q);
        c.call_tool(
            &id_q,
            &signer_alice,
            None,
            "ket_check",
            json!({ "code": "pub fn rot_fn(x: i64) -> i64 { x + 55 }\n" }),
            &*clock_q,
        )
    });

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while server.host().scheduler().telemetry_report().queued_ops < 1
        && Instant::now() < wait_deadline
    {
        thread::yield_now();
    }
    assert_eq!(server.host().scheduler().telemetry_report().queued_ops, 1);

    let replacement_key = ActorKeyPair::generate("alice").unwrap();
    {
        let leased = server
            .host()
            .acquire_lease(
                &store_id,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "rotate-human-key",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.keys
                    .keys
                    .insert("alice".to_owned(), replacement_key.public_only());
                ws.persist_all()?;
                Ok(())
            })
            .unwrap();
        leased.release();
    }

    drop(blocker);

    let err = queued_human
        .join()
        .unwrap()
        .expect_err("human key rotation while queued must fail closed on dequeue");
    assert_eq!(err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        err.details
            .as_ref()
            .and_then(|d| d.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("key_rotated_while_queued")
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}

#[test]
fn concurrent_worker_starts_respect_cap_one_isolate_scopes_and_forbid_standalone_fallback() {
    let _serial = WORKER_TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = retire_all_idle_workers();

    {
        let _svc_thread = enter_service_worker_thread();
        assert!(
            current_worker_scope_checked().is_err(),
            "service worker thread without explicit isolation scope must fail closed"
        );
        let rs_adapter = ket_lang::RustLanguageAdapter;
        let bind_err = rs_adapter
            .bind_edit(
                &ket_core::SemanticGraph::new(std::iter::empty()),
                &ket_lang::LanguageBindRequest {
                    module: "lib".to_owned(),
                    code: "pub fn blocked() -> i64 { 1 }\n".to_owned(),
                    target_node_id: None,
                    behavior_tags: Vec::new(),
                },
            )
            .expect_err("service worker thread must refuse standalone language worker spawn");
        assert!(
            bind_err.contains("standalone"),
            "expected standalone-fallback refusal, got: {bind_err}"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo_a = tmp.path().join("conc-repo-a");
    let repo_b = tmp.path().join("conc-repo-b");

    let now_unix = SystemClock::new().now_unix_secs();
    let (alice_a, id_a) = init_rust_repo(&repo_a, &key_home, "alice", "conc_fn_a");
    let (alice_b, id_b) = init_rust_repo(&repo_b, &key_home, "alice", "conc_fn_b");
    let (agent_key, agent_cert) = enroll_scoped_agent(
        &repo_a,
        &key_home,
        &alice_a,
        "agent-conc",
        vec!["conc-repo-a".to_owned()],
        now_unix,
    );
    let _ = retire_all_idle_workers();

    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 1,
        max_idle_workers: 1,
        idle_timeout_ms: Some(30_000),
        acquire_wait_timeout_ms: 15_000,
        ..WorkerPoolPolicy::default()
    });

    let clock = Arc::new(ManualClock::new(now_unix));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let t1 = {
        let state_dir = state_dir.clone();
        let id_a = id_a.clone();
        let signer_a = CallerSigner::human(alice_a.clone()).unwrap();
        let clock = Arc::clone(&clock);
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            let client = connect_client(&state_dir, "cli-cap1-a", "alice", &clock);
            barrier.wait();
            rust_prepare_edit(&client, &id_a, &signer_a, "alice", "conc_fn_a", 1, &clock);
        })
    };
    let t2 = {
        let state_dir = state_dir.clone();
        let signer_b = CallerSigner::human(alice_b).unwrap();
        let clock = Arc::clone(&clock);
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            let client = connect_client(&state_dir, "cli-cap1-b", "alice", &clock);
            barrier.wait();
            rust_prepare_edit(&client, &id_b, &signer_b, "alice", "conc_fn_b", 2, &clock);
        })
    };
    t1.join().unwrap();
    t2.join().unwrap();

    let tel_cap1 = worker_pool_telemetry();
    assert!(
        tel_cap1.live_workers <= 1 && tel_cap1.reserved_live_workers <= 1,
        "parallel starts under cap=1 must never exceed 1 live worker (tel={tel_cap1:?})"
    );
    assert_eq!(tel_cap1.in_flight_spawns, 0);

    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy {
        max_live_workers: 4,
        max_idle_workers: 4,
        idle_timeout_ms: Some(30_000),
        acquire_wait_timeout_ms: 15_000,
        ..WorkerPoolPolicy::default()
    });

    let iso_barrier = Arc::new(Barrier::new(2));
    let i1 = {
        let state_dir = state_dir.clone();
        let id_a = id_a.clone();
        let signer_a = CallerSigner::human(alice_a).unwrap();
        let clock = Arc::clone(&clock);
        let barrier = Arc::clone(&iso_barrier);
        thread::spawn(move || {
            let client = connect_client(&state_dir, "cli-iso-alice", "alice", &clock);
            barrier.wait();
            rust_prepare_edit(&client, &id_a, &signer_a, "alice", "conc_fn_a", 10, &clock);
        })
    };
    let i2 = {
        let id_a = id_a.clone();
        let signer_agent = CallerSigner::agent(agent_key, agent_cert).unwrap();
        let clock = Arc::clone(&clock);
        let barrier = Arc::clone(&iso_barrier);
        thread::spawn(move || {
            let client = connect_client(&state_dir, "cli-iso-agent", "agent-conc", &clock);
            barrier.wait();
            rust_prepare_edit(
                &client,
                &id_a,
                &signer_agent,
                "agent-conc",
                "conc_fn_a",
                11,
                &clock,
            );
        })
    };
    i1.join().unwrap();
    i2.join().unwrap();

    let store_key_a = CanonicalStoreId::local(&id_a.canonical_store_root).as_key();
    let snaps = live_worker_snapshots();
    let repo_a_pids: Vec<u32> = snaps
        .iter()
        .filter(|s| s.store_key == store_key_a && s.plugin_id == "rs")
        .filter_map(|s| s.pid)
        .collect();
    assert_eq!(
        repo_a_pids.len(),
        2,
        "concurrent alice + agent calls must isolate into 2 distinct workers: {repo_a_pids:?}"
    );
    assert_ne!(repo_a_pids[0], repo_a_pids[1]);
    assert!(
        snaps.iter().all(|s| s.store_key != "standalone"),
        "service worker threads must never spawn standalone workers"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    let _ = retire_all_idle_workers();
    set_worker_pool_policy(WorkerPoolPolicy::default());
}
