//! Deterministic integration tests for the optional per-user service runtime (`#408`),
//! covering `#407` lazy hosting + zero cold resources, `#410` hardened mutual auth + route-bound
//! human/agent proofs + server-side policy + journal-backed receipts + bounded drain + cursors,
//! simultaneous launches, multi-user isolation, legacy daemon transition, registry loss, and
//! unavailable paths.

use ket_core::CausalPatch;
use ket_crypto::{sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::server::{KetHttpDaemon, ManualClock};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CursorResetReason, DrainReason, NegotiationOffer, OwnershipCoordinator,
    OwnershipPhase, ReconciliationOutcome, ResumeSubscriptionResponse, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, DiscoveryTrigger,
    HostEvictionPolicy, UserServiceBackend, UserServiceClient, UserServiceConfig,
    UserServiceServer, OP_LENS_LAND_SUBMIT, OP_MCP_TOOL_CALL, SERVICE_REGISTRY_FILE,
};
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, DaemonLandPrepareRequest, KetWorkspaceServer,
    LensPatchOutcome, McpProfile, WorkspaceErrorCode, OPERATION_ID_METADATA_KEY,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

fn init_sample_repo(
    root: &Path,
    key_home: &Path,
    actor: &str,
    fn_name: &str,
) -> (ActorKeyPair, ket_daemon::service_ipc::CanonicalStoreIdentity) {
    fs::create_dir_all(root).unwrap();
    fs::write(
        root.join("pricing.py"),
        format!("def {fn_name}(x):\n    return x + 1\n"),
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

#[allow(clippy::too_many_arguments)]
fn sign_mcp_tool(
    client: &UserServiceClient,
    store: &ket_daemon::service_ipc::CanonicalStoreIdentity,
    caller: &CallerSigner,
    signing_key: &ActorKeyPair,
    tool: &str,
    mut args: Value,
    request_id: &str,
    clock: &ManualClock,
) -> Value {
    args["metadata"] = json!({ OPERATION_ID_METADATA_KEY: request_id });
    args["prepareOnly"] = json!(true);
    let prep = client
        .call_tool(store, caller, None, tool, args.clone(), clock)
        .unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed: {prep}");
    args["prepareOnly"] = json!(false);
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signing_key).unwrap();
    args["clientSignature"] = json!(sig);
    client
        .call_tool(store, caller, Some(request_id.to_owned()), tool, args, clock)
        .unwrap()
}

#[test]
fn cold_clone_registration_first_access_aliases_and_clone_disambiguation() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("key-home");
    let state_dir = tmp.path().join("user-state");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");

    let (key_a, id_a) = init_sample_repo(&repo_a, &key_home, "alice", "calcA");
    let (key_b, id_b) = init_sample_repo(&repo_b, &key_home, "alice", "calcB");

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server = UserServiceServer::start(cfg).unwrap();

    let status0 = server.status_report();
    assert_eq!(status0.host.registered_count, 0);
    assert_eq!(status0.host.resident_count, 0);
    assert_eq!(status0.host.total_attributed_live_bytes, 0);

    let client = connect_client(&state_dir, "cli-1", "alice", &clock);
    let reg_a = client
        .register_local_store(&repo_a, DiscoveryTrigger::Clone)
        .unwrap();
    assert_eq!(reg_a.identity, id_a);
    assert!(!reg_a.was_resident);

    let status1 = client.status().unwrap();
    assert_eq!(status1.host.registered_count, 1);
    assert_eq!(status1.host.resident_count, 0);
    assert_eq!(status1.host.cold_count, 1);
    assert_eq!(status1.host.total_attributed_live_bytes, 0);

    #[cfg(unix)]
    let alias_b = {
        let link = tmp.path().join("repo-b-symlink");
        std::os::unix::fs::symlink(&repo_b, &link).unwrap();
        link
    };
    #[cfg(not(unix))]
    let alias_b = repo_b;

    let resolved_alias_b = resolve_local_store_identity(&alias_b).unwrap();
    assert_eq!(resolved_alias_b, id_b);

    let signer_b = CallerSigner::human(key_b).unwrap();
    let ctx_b = client
        .workspace_context(&resolved_alias_b, &signer_b, &*clock)
        .unwrap();
    assert_eq!(ctx_b.workspace_id, id_b.workspace_id);

    let status2 = client.status().unwrap();
    assert_eq!(status2.host.registered_count, 2);
    assert_eq!(status2.host.resident_count, 1);
    assert_eq!(status2.host.cold_count, 1);

    let slot_a = status2
        .host
        .slots
        .iter()
        .find(|s| s.workspace_id.as_deref() == Some(id_a.workspace_id.as_str()))
        .unwrap();
    assert_eq!(slot_a.open_count, 0);

    let slot_b = status2
        .host
        .slots
        .iter()
        .find(|s| s.workspace_id.as_deref() == Some(id_b.workspace_id.as_str()))
        .unwrap();
    assert_eq!(slot_b.open_count, 1);

    let _ = client.workspace_status(&id_b, &signer_b, json!({}), &*clock).unwrap();
    let status3 = client.status().unwrap();
    let slot_b_after = status3
        .host
        .slots
        .iter()
        .find(|s| s.workspace_id.as_deref() == Some(id_b.workspace_id.as_str()))
        .unwrap();
    assert_eq!(slot_b_after.open_count, 1);

    let repo_a_clone2 = tmp.path().join("repo-a-copy");
    copy_dir_recursive(&repo_a, &repo_a_clone2);
    let id_a_copy = resolve_local_store_identity(&repo_a_clone2).unwrap();
    assert_eq!(id_a_copy.workspace_id, id_a.workspace_id);
    assert_ne!(id_a_copy.store_fingerprint, id_a.store_fingerprint);

    let signer_a = CallerSigner::human(key_a).unwrap();
    let ctx_a1 = client.workspace_context(&id_a, &signer_a, &*clock).unwrap();
    let ctx_a2 = client
        .workspace_context(&id_a_copy, &signer_a, &*clock)
        .unwrap();
    assert_eq!(ctx_a1.store_root, id_a.canonical_store_root);
    assert_eq!(ctx_a2.store_root, id_a_copy.canonical_store_root);
    assert_ne!(ctx_a1.store_root, ctx_a2.store_root);

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn per_user_isolation_and_idle_unload_preserves_service_lifetime() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_a = tmp.path().join("user-a-state");
    let state_b = tmp.path().join("user-b-state");
    let repo_1 = tmp.path().join("repo-1");
    let repo_2 = tmp.path().join("repo-2");

    let (key_1, id_1) = init_sample_repo(&repo_1, &key_home, "user-a", "fnOne");
    let (key_2, id_2) = init_sample_repo(&repo_2, &key_home, "user-b", "fnTwo");

    let clock_a = Arc::new(ManualClock::new(1_760_000_000));
    let clock_b = Arc::new(ManualClock::new(1_760_000_000));

    let mut cfg_a = UserServiceConfig::new(&state_a);
    cfg_a.clock = clock_a.clone();
    cfg_a.host_policy = HostEvictionPolicy::default();
    cfg_a.host_policy.workspace.idle_unload_after = Duration::from_secs(30);
    cfg_a.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    let svc_a = UserServiceServer::start(cfg_a).unwrap();

    let mut cfg_b = UserServiceConfig::new(&state_b);
    cfg_b.clock = clock_b.clone();
    let svc_b = UserServiceServer::start(cfg_b).unwrap();

    assert_ne!(svc_a.descriptor().service_id, svc_b.descriptor().service_id);
    assert_ne!(svc_a.descriptor().addr, svc_b.descriptor().addr);

    let client_a = connect_client(&state_a, "cli-a", "user-a", &clock_a);
    let client_b = connect_client(&state_b, "cli-b", "user-b", &clock_b);

    let signer_1 = CallerSigner::human(key_1).unwrap();
    let signer_2 = CallerSigner::human(key_2).unwrap();

    let st_1 = client_a
        .workspace_status(&id_1, &signer_1, json!({}), &*clock_a)
        .unwrap();
    assert_eq!(st_1["frontier"], "F0");

    let st_2 = client_b
        .workspace_status(&id_2, &signer_2, json!({}), &*clock_b)
        .unwrap();
    assert_eq!(st_2["frontier"], "F0");

    assert_eq!(svc_a.host().registered_count(), 1);
    assert_eq!(svc_a.host().resident_count(), 1);
    assert_eq!(svc_b.host().registered_count(), 1);
    assert_eq!(svc_b.host().resident_count(), 1);

    let epoch_before = svc_a.descriptor().service_epoch;
    clock_a.advance(Duration::from_secs(60));
    let swept = svc_a.sweep_idle();
    assert_eq!(swept.unloaded_stores.len(), 1);
    assert_eq!(svc_a.host().resident_count(), 0);
    assert_eq!(svc_b.host().resident_count(), 1);

    let health_a = client_a.health(&*clock_a).unwrap();
    assert_eq!(health_a.service_epoch, epoch_before);
    assert!(!health_a.draining);

    let st_1_woken = client_a
        .workspace_status(&id_1, &signer_1, json!({}), &*clock_a)
        .unwrap();
    assert_eq!(st_1_woken["frontier"], "F0");
    assert_eq!(svc_a.host().resident_count(), 1);

    let wrong_secret_err = ket_daemon::service_ipc::ServiceIpcClient::connect(
        &ket_daemon::service_ipc::ServiceEndpointDescriptor {
            shared_secret_hex: svc_a.descriptor().shared_secret_hex.clone(),
            ..svc_b.descriptor().clone()
        },
        "cli-cross",
        "user-b",
        NegotiationOffer::default_v1(),
        &*clock_b,
        Some(Duration::from_secs(2)),
    )
    .unwrap_err();
    assert_eq!(wrong_secret_err.code, WorkspaceErrorCode::PermissionDenied);

    svc_a.disable_and_release(BoundedWaitPolicy::default()).unwrap();
    svc_b.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn simultaneous_launches_yield_single_owner_without_competing_writers() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("race-state");
    let barrier = Arc::new(Barrier::new(6));
    let winners = Arc::new(Mutex::new(Vec::<UserServiceServer>::new()));
    let conflicts = Arc::new(Mutex::new(0usize));

    let mut handles = Vec::new();
    for _ in 0..6 {
        let dir = state_dir.clone();
        let b = Arc::clone(&barrier);
        let w = Arc::clone(&winners);
        let c = Arc::clone(&conflicts);
        handles.push(thread::spawn(move || {
            b.wait();
            match UserServiceServer::start(UserServiceConfig::new(dir)) {
                Ok(server) => w.lock().unwrap().push(server),
                Err(err) => {
                    assert_eq!(err.code, WorkspaceErrorCode::Conflict, "unexpected err: {err}");
                    *c.lock().unwrap() += 1;
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let mut winners = winners.lock().unwrap();
    assert_eq!(winners.len(), 1);
    assert_eq!(*conflicts.lock().unwrap(), 5);
    let winner = winners.pop().unwrap();
    winner.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn legacy_per_repo_daemon_transition_blocks_or_stops_without_competing_writers() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-legacy");
    let (human_key, store_id) = init_sample_repo(&repo, &key_home, "dev", "legacyFn");
    let signer = CallerSigner::human(human_key).unwrap();

    fs::write(
        repo.join(".ket").join("daemon.json"),
        json!({ "schemaVersion": 1, "addr": "http://127.0.0.1:19999", "token": "stale", "pid": 999_999 }).to_string(),
    )
    .unwrap();

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg_strict = UserServiceConfig::new(&state_dir);
    cfg_strict.clock = clock.clone();
    cfg_strict.auto_stop_legacy_daemons = false;
    let svc_strict = UserServiceServer::start(cfg_strict).unwrap();

    let client = connect_client(&state_dir, "cli-legacy", "dev", &clock);
    let status = client
        .workspace_status(&store_id, &signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(status["frontier"], "F0");
    assert!(!repo.join(".ket").join("daemon.json").exists());

    let legacy_ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    let legacy_daemon =
        KetHttpDaemon::start_with_auth(Arc::new(Mutex::new(legacy_ws)), 0, None).unwrap();
    let legacy_runner = thread::spawn(move || {
        while !legacy_daemon.should_stop(Duration::ZERO) {
            thread::sleep(Duration::from_millis(10));
        }
        drop(legacy_daemon);
    });

    let err = client
        .workspace_status(&store_id, &signer, json!({}), &*clock)
        .unwrap_err();
    assert_eq!(err.code, WorkspaceErrorCode::Conflict);
    assert_eq!(
        err.details.as_ref().and_then(|d| d["kind"].as_str()),
        Some("legacy_daemon_competing_writer")
    );

    svc_strict
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();

    let mut cfg_auto = UserServiceConfig::new(&state_dir);
    cfg_auto.clock = clock.clone();
    cfg_auto.auto_stop_legacy_daemons = true;
    let svc_auto = UserServiceServer::start(cfg_auto).unwrap();

    let client2 = connect_client(&state_dir, "cli-legacy-2", "dev", &clock);
    let status2 = client2
        .workspace_status(&store_id, &signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(status2["frontier"], "F0");
    assert!(!repo.join(".ket").join("daemon.json").exists());

    legacy_runner.join().unwrap();
    svc_auto
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn separate_human_and_agent_auth_live_revocation_expiry_and_scope_enforcement() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo_a = tmp.path().join("repo-alpha");
    let repo_b = tmp.path().join("repo-beta");

    let (human_a, id_a) = init_sample_repo(&repo_a, &key_home, "alice", "alphaFn");
    let (_human_b, id_b) = init_sample_repo(&repo_b, &key_home, "alice", "betaFn");

    let ca_key = ActorKeyPair::generate("ca-alpha").unwrap();
    let agent_key = ActorKeyPair::generate("bot-alpha").unwrap();
    let now = ket_daemon::LifecycleClock::now_unix_secs(&ket_daemon::SystemClock::new());
    let cert_scope = CertScope {
        allowed_repos: vec![id_a.workspace_id.clone()],
        allowed_modules: vec!["pricing".to_owned()],
        allowed_read_modules: vec!["pricing".to_owned()],
        ..CertScope::default()
    };
    let agent_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-alpha-1".to_owned(),
            actor_id: agent_key.actor_id.clone(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(cert_scope),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo_a,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        let agent_pol = CapabilityPolicy {
            can_land_lens: false,
            allowed_read_modules: vec!["pricing".to_owned()],
            allowed_nodes: vec!["*".to_owned()],
            ..CapabilityPolicy::default()
        };
        ws.register_public_key_agent("bot-alpha", &agent_key.public_key_b64, agent_pol);
        ws.persist_all().unwrap();
    }

    let clock = Arc::new(ManualClock::new(now));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server = UserServiceServer::start(cfg).unwrap();

    let human_client = connect_client(&state_dir, "cli-human", "alice", &clock);
    let human_signer = CallerSigner::human(human_a).unwrap();
    let human_status = human_client
        .workspace_status(&id_a, &human_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(human_status["frontier"], "F0");

    let unknown_err = human_client
        .dispatch_operation(
            &id_a,
            &human_signer,
            None,
            "unknown.op",
            json!({}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(unknown_err.code, WorkspaceErrorCode::InvalidInvocation);

    let agent_client = connect_client(&state_dir, "cli-agent", "bot-alpha", &clock);
    let spoof_human_signer = CallerSigner::human(agent_key.clone()).unwrap();
    let spoof_err = agent_client
        .workspace_status(&id_a, &spoof_human_signer, json!({}), &*clock)
        .unwrap_err();
    assert_eq!(spoof_err.code, WorkspaceErrorCode::PermissionDenied);

    let agent_signer = CallerSigner::agent(agent_key.clone(), agent_cert.clone()).unwrap();
    let agent_status = agent_client
        .workspace_status(&id_a, &agent_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(agent_status["frontier"], "F0");

    let cross_repo_err = agent_client
        .workspace_status(&id_b, &agent_signer, json!({}), &*clock)
        .unwrap_err();
    assert_eq!(cross_repo_err.code, WorkspaceErrorCode::PermissionDenied);

    let denied_land_err = agent_client
        .prepare_lens_land(
            &id_a,
            &agent_signer,
            &DaemonLandPrepareRequest {
                work_dir: repo_a.clone(),
                actor_id: "bot-alpha".to_owned(),
                intent: "unauthorized".to_owned(),
                correlation: ket_core::PatchCorrelation::default(),
                operation_id: None,
                target_track: None,
                fresh: false,
                cert: None,
            },
            &*clock,
        )
        .unwrap_err();
    assert_eq!(denied_land_err.code, WorkspaceErrorCode::PermissionDenied);

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo_a,
            None,
            McpProfile::Full,
            Some(key_home),
        )
        .unwrap();
        ws.revoked_cert_ids.push(agent_cert.cert_id);
        ws.persist_all().unwrap();
    }
    let revoked_err = agent_client
        .workspace_status(&id_a, &agent_signer, json!({}), &*clock)
        .unwrap_err();
    assert_eq!(revoked_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        revoked_err.details.as_ref().and_then(|d| d["kind"].as_str()),
        Some("cert_revoked")
    );

    let cert2 = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-alpha-2".to_owned(),
            actor_id: agent_key.actor_id.clone(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 120,
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_repos: vec![id_a.workspace_id.clone()],
                allowed_modules: vec!["pricing".to_owned()],
                allowed_read_modules: vec!["pricing".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let agent_signer_2 = CallerSigner::agent(agent_key, cert2).unwrap();
    assert!(agent_client
        .workspace_status(&id_a, &agent_signer_2, json!({}), &*clock)
        .is_ok());

    clock.advance(Duration::from_secs(200));
    let expired_err = agent_client
        .workspace_status(&id_a, &agent_signer_2, json!({}), &*clock)
        .unwrap_err();
    assert_eq!(expired_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(
        expired_err.details.as_ref().and_then(|d| d["kind"].as_str()),
        Some("cert_expired")
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn journal_reconciliation_before_retries_drain_restart_disable_and_subscriptions() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-reconcile");
    let (human_key, store_id) = init_sample_repo(&repo, &key_home, "carol", "calcPrice");
    let signer = CallerSigner::human(human_key.clone()).unwrap();

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server1 = UserServiceServer::start(cfg.clone()).unwrap();
    let epoch1 = server1.descriptor().service_epoch;

    let client1 = connect_client(&state_dir, "cli-1", "carol", &clock);
    let sub1 = client1
        .subscribe(&store_id, &signer, None, &*clock)
        .unwrap();
    assert_eq!(sub1.current_frontier, "F0");

    let op_id_1 = "op-crash-after-commit-001";
    let tool_args = json!({
        "actorId": "carol",
        "symbol": "pricing::calcPrice",
        "intent": "Bump calcPrice by 2",
        "code": "def calcPrice(x):\n    return x + 2\n"
    });
    let land_res = sign_mcp_tool(
        &client1,
        &store_id,
        &signer,
        &human_key,
        "ket_land",
        tool_args.clone(),
        op_id_1,
        &clock,
    );
    assert_eq!(land_res["ok"], true, "{land_res}");
    assert_eq!(land_res["frontier"], "F1");

    let resumed_same_epoch = client1
        .resume_subscription(&store_id, &signer, sub1.cursor_token, None, &*clock)
        .unwrap();
    let next_cursor_token = match resumed_same_epoch {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor_token,
            ..
        } => {
            assert!(
                events.iter().any(|ev| ev["type"] == "frontier.advanced")
                    && events.iter().any(|ev| ev["type"] == "symbol.changed"),
                "expected frontier.advanced and symbol.changed in {events:?}"
            );
            next_cursor_token
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected incremental replay on same epoch, got {other:?}")
        }
    };

    let drain_out = server1
        .begin_drain_and_wait(DrainReason::Restart, BoundedWaitPolicy::default())
        .unwrap();
    assert_eq!(drain_out.remaining_in_flight, 0);

    let fenced_err = client1
        .call_tool(
            &store_id,
            &signer,
            Some("op-during-drain-001".to_owned()),
            "ket_land",
            json!({
                "actorId": "carol",
                "symbol": "pricing::calcPrice",
                "intent": "Should be fenced",
                "code": "def calcPrice(x):\n    return x + 3\n"
            }),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(fenced_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        fenced_err.details.as_ref().and_then(|d| d["kind"].as_str()),
        Some("service_draining")
    );

    let stopped_fence = server1
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();
    assert!(matches!(
        stopped_fence.phase,
        OwnershipPhase::IntentionallyStopped { .. }
    ));

    let stopped_err = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        "cli-after-stop",
        "carol",
        &NegotiationOffer::default_v1(),
        &*clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 50,
            max_attempts: 2,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap_err();
    assert_eq!(stopped_err.code, WorkspaceErrorCode::ServiceUnavailable);
    assert_eq!(
        stopped_err.details.as_ref().and_then(|d| d["kind"].as_str()),
        Some("service_intentionally_stopped")
    );

    let server2 = UserServiceServer::start(cfg).unwrap();
    let epoch2 = server2.descriptor().service_epoch;
    assert!(epoch2 > epoch1);

    let client2 = connect_client(&state_dir, "cli-2", "carol", &clock);
    let resumed_after_restart = client2
        .resume_subscription(&store_id, &signer, next_cursor_token, None, &*clock)
        .unwrap();
    match resumed_after_restart {
        ResumeSubscriptionResponse::ResetRequired {
            reason: CursorResetReason::EpochRolledOver { previous_service_epoch, current_service_epoch, .. },
            current_frontier,
            ..
        } => {
            assert_eq!(previous_service_epoch, epoch1);
            assert_eq!(current_service_epoch, epoch2);
            assert_eq!(current_frontier, "F1");
        }
        other => panic!("expected EpochRolledOver reset after restart, got {other:?}"),
    }

    let reconcile_committed = client2
        .reconcile_mutation(
            &store_id,
            &signer,
            op_id_1,
            OP_MCP_TOOL_CALL,
            &json!({
                "name": "ket_land",
                "arguments": tool_args,
            }),
            None,
            &*clock,
        )
        .unwrap();
    assert!(matches!(
        reconcile_committed,
        ReconciliationOutcome::AlreadyCompleted {
            from_commit_journal: true,
            ..
        } | ReconciliationOutcome::Conflict { .. }
    ));

    let op_id_uncertain = "op-before-commit-002";
    let fail_once = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag_clone = Arc::clone(&fail_once);
    server2.set_pre_mutation_hook(Some(Arc::new(move |op, req_id| {
        if op == OP_LENS_LAND_SUBMIT
            && req_id == op_id_uncertain
            && flag_clone.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(ket_daemon::WorkspaceError::service_unavailable(
                "Simulated crash before commit journal write",
            ));
        }
        Ok(())
    })));

    let synced = client2
        .sync_worktree(
            &store_id,
            &signer,
            &ket_daemon::DaemonSyncWorktreeRequest {
                work_dir: repo.clone(),
                expected_revision: None,
                only_if_behind: false,
                refresh_conflicts: false,
                ensure_in_place: true,
                filesystem_policy: ket_lang::MaterializerPolicy::default(),
            },
            &*clock,
        )
        .unwrap();
    assert_eq!(synced.frontier, "F1");

    fs::write(
        repo.join("pricing.py"),
        "def calcPrice(x):\n    return x + 10\n",
    )
    .unwrap();
    let prepared = client2
        .prepare_lens_land(
            &store_id,
            &signer,
            &DaemonLandPrepareRequest {
                work_dir: repo,
                actor_id: "carol".to_owned(),
                intent: "Retry after pre-commit failure".to_owned(),
                correlation: ket_core::PatchCorrelation::default(),
                operation_id: Some(op_id_uncertain.to_owned()),
                target_track: None,
                fresh: false,
                cert: None,
            },
            &*clock,
        )
        .unwrap();
    let mut patch = prepared.batches[0].unsigned_patch.clone().unwrap();
    sign_patch(&mut patch, &human_key).unwrap();
    let submit_payload = serde_json::to_value(ket_daemon::user_service::LandSubmitRequest {
        patch: patch.clone(),
        cert: None,
        fresh: false,
        diagnostic_options: ket_core::DiagnosticOptions::default(),
    })
    .unwrap();

    let first_err = client2
        .land_with_options(
            &store_id,
            &signer,
            op_id_uncertain.to_owned(),
            &patch,
            None,
            false,
            &*clock,
        )
        .unwrap_err();
    assert_eq!(first_err.code, WorkspaceErrorCode::ServiceUnavailable);

    let rec_before_retry = client2
        .reconcile_mutation(
            &store_id,
            &signer,
            op_id_uncertain,
            OP_LENS_LAND_SUBMIT,
            &submit_payload,
            None,
            &*clock,
        )
        .unwrap();
    assert!(matches!(
        rec_before_retry,
        ReconciliationOutcome::SafeToRetry { .. }
    ));

    let second_outcome = client2
        .land_with_options(
            &store_id,
            &signer,
            op_id_uncertain.to_owned(),
            &patch,
            None,
            false,
            &*clock,
        )
        .unwrap();
    let committed_patch_id = match second_outcome {
        LensPatchOutcome::Landed { patch_id, frontier } => {
            assert_eq!(frontier, "F2");
            patch_id
        }
        other => panic!("expected Landed on safe retry, got {other:?}"),
    };

    let duplicate_replay = client2
        .land_with_options(
            &store_id,
            &signer,
            op_id_uncertain.to_owned(),
            &patch,
            None,
            false,
            &*clock,
        )
        .unwrap();
    match duplicate_replay {
        LensPatchOutcome::Landed { patch_id, frontier } => {
            assert_eq!(patch_id, committed_patch_id);
            assert_eq!(frontier, "F2");
        }
        other => panic!("expected idempotent Landed replay, got {other:?}"),
    }

    let final_fence = server2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
    assert!(matches!(final_fence.phase, OwnershipPhase::Standalone));
    let standalone = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Disabled,
        "cli-standalone",
        "carol",
        &NegotiationOffer::default_v1(),
        &*clock,
        BoundedWaitPolicy::default(),
        false,
    )
    .unwrap();
    assert!(matches!(standalone, UserServiceBackend::Embedded));
}

#[test]
fn registry_deletion_and_unavailable_paths_recover_cleanly_on_demand() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo_keep = tmp.path().join("repo-keep");
    let repo_vanish = tmp.path().join("repo-vanish");

    let (key_keep, id_keep) = init_sample_repo(&repo_keep, &key_home, "dave", "keepFn");
    let (key_vanish, id_vanish) = init_sample_repo(&repo_vanish, &key_home, "dave", "vanishFn");
    let signer_keep = CallerSigner::human(key_keep).unwrap();
    let signer_vanish = CallerSigner::human(key_vanish).unwrap();

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server1 = UserServiceServer::start(cfg.clone()).unwrap();
    server1
        .register_local_store(&repo_keep, DiscoveryTrigger::Clone)
        .unwrap();
    server1
        .register_local_store(&repo_vanish, DiscoveryTrigger::Clone)
        .unwrap();
    assert_eq!(server1.host().registered_count(), 2);
    server1
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();

    let reg_path = state_dir.join(SERVICE_REGISTRY_FILE);
    assert!(reg_path.is_file());
    fs::remove_file(&reg_path).unwrap();

    let server2 = UserServiceServer::start(cfg).unwrap();
    assert_eq!(server2.host().registered_count(), 0);
    assert_eq!(server2.host().resident_count(), 0);

    let client = connect_client(&state_dir, "cli-recover", "dave", &clock);
    let keep_st = client
        .workspace_status(&id_keep, &signer_keep, json!({}), &*clock)
        .unwrap();
    assert_eq!(keep_st["frontier"], "F0");
    assert_eq!(server2.host().registered_count(), 1);

    let _ = client
        .workspace_status(&id_vanish, &signer_vanish, json!({}), &*clock)
        .unwrap();
    fs::remove_dir_all(&repo_vanish).unwrap();

    let vanished_err = client
        .workspace_status(&id_vanish, &signer_vanish, json!({}), &*clock)
        .unwrap_err();
    assert_eq!(vanished_err.code, WorkspaceErrorCode::MissingDependency);

    let keep_still_ok = client
        .workspace_status(&id_keep, &signer_keep, json!({}), &*clock)
        .unwrap();
    assert_eq!(keep_still_ok["frontier"], "F0");

    let coordinator = OwnershipCoordinator::new(&state_dir);
    let diag = coordinator.inspect(&*clock).unwrap();
    assert!(diag.owner_lock_held);

    server2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), dst_path).unwrap();
        }
    }
}

fn call_mcp_both(
    client: &UserServiceClient,
    store: &ket_daemon::service_ipc::CanonicalStoreIdentity,
    caller: &CallerSigner,
    tool: &str,
    args: &Value,
    clock: &ManualClock,
) -> (
    Result<Value, ket_daemon::WorkspaceError>,
    Result<Value, ket_daemon::WorkspaceError>,
) {
    let direct = client.call_tool(store, caller, None, tool, args.clone(), clock);
    let rpc = client.call_mcp_rpc(
        store,
        caller,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": args,
            }
        }),
        clock,
    );
    (direct, rpc)
}

#[test]
fn mcp_allowlist_prepare_only_actor_binding_and_nested_scope_negative_tests() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-scoped");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("pricing.py"),
        "def calcPrice(x):\n    return x + 1\n\ndef calcDiscount(x):\n    return x - 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("billing.py"),
        "def chargeCard(amount):\n    return amount * 2\n",
    )
    .unwrap();

    let (_, _, owner_key) = ket_daemon::init_ket_workspace_in(&repo, "owner", Some(&key_home))
        .unwrap();

    let ca_key = ActorKeyPair::generate("ca-scope").unwrap();
    let readonly_key = ActorKeyPair::generate("readonly-bot").unwrap();
    let pricing_key = ActorKeyPair::generate("pricing-bot").unwrap();
    let now = ket_daemon::LifecycleClock::now_unix_secs(&ket_daemon::SystemClock::new());

    let (store_id, calc_price_id, calc_discount_id, charge_card_id) = {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home),
        )
        .unwrap();
        ws.with_snapshot(|_| Ok(())).unwrap();
        let price_id = ket_lang::surgical::resolve_symbol_alias(&ws.repo.graph, "pricing::calcPrice")
            .expect("pricing::calcPrice node");
        let discount_id =
            ket_lang::surgical::resolve_symbol_alias(&ws.repo.graph, "pricing::calcDiscount")
                .expect("pricing::calcDiscount node");
        let charge_id =
            ket_lang::surgical::resolve_symbol_alias(&ws.repo.graph, "billing::chargeCard")
                .expect("billing::chargeCard node");

        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "readonly-bot",
            &readonly_key.public_key_b64,
            CapabilityPolicy {
                can_land_lens: false,
                allowed_read_modules: vec!["pricing".to_owned()],
                allowed_nodes: Vec::new(),
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "pricing-bot",
            &pricing_key.public_key_b64,
            CapabilityPolicy {
                can_land_lens: false,
                allowed_read_modules: vec!["pricing".to_owned()],
                allowed_nodes: vec![price_id.clone()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
        let id = resolve_local_store_identity(&repo).unwrap();
        (id, price_id, discount_id, charge_id)
    };

    let readonly_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-readonly-1".to_owned(),
            actor_id: readonly_key.actor_id.clone(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: readonly_key.public_key_b64.clone(),
            allowed_nodes: Vec::new(),
            scope: Some(CertScope {
                allowed_repos: vec![store_id.workspace_id.clone()],
                allowed_modules: Vec::new(),
                allowed_read_modules: vec!["pricing".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let pricing_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-pricing-1".to_owned(),
            actor_id: pricing_key.actor_id.clone(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: pricing_key.public_key_b64.clone(),
            allowed_nodes: vec![calc_price_id.clone()],
            scope: Some(CertScope {
                allowed_repos: vec![store_id.workspace_id.clone()],
                allowed_modules: vec!["pricing".to_owned()],
                allowed_read_modules: vec!["pricing".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let clock = Arc::new(ManualClock::new(now));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let server = UserServiceServer::start(cfg).unwrap();

    let owner_client = connect_client(&state_dir, "cli-owner", "owner", &clock);
    let owner_signer = CallerSigner::human(owner_key).unwrap();
    let readonly_client = connect_client(&state_dir, "cli-ro", "readonly-bot", &clock);
    let readonly_signer = CallerSigner::agent(readonly_key, readonly_cert).unwrap();
    let pricing_client = connect_client(&state_dir, "cli-pricing", "pricing-bot", &clock);
    let pricing_signer = CallerSigner::agent(pricing_key, pricing_cert).unwrap();

    for unsupported_args in [
        json!({ "prepareOnly": true }),
        json!({ "reconcileOnly": true }),
        json!({}),
    ] {
        let (d, r) = call_mcp_both(
            &owner_client,
            &store_id,
            &owner_signer,
            "ket_arbitrary_unknown_tool",
            &unsupported_args,
            &clock,
        );
        assert_eq!(d.unwrap_err().code, WorkspaceErrorCode::InvalidInvocation);
        assert_eq!(r.unwrap_err().code, WorkspaceErrorCode::InvalidInvocation);
    }

    for (tool, bad_flag) in [
        ("ket_read", json!({ "symbol": "pricing::calcPrice", "prepareOnly": true })),
        ("ket_status", json!({ "prepareOnly": true })),
        ("ket_read", json!({ "symbol": "pricing::calcPrice", "reconcileOnly": true })),
        ("ket_solve", json!({ "reconcileOnly": true })),
    ] {
        let (d, r) = call_mcp_both(&owner_client, &store_id, &owner_signer, tool, &bad_flag, &clock);
        assert_eq!(
            d.unwrap_err().code,
            WorkspaceErrorCode::InvalidInvocation,
            "direct {tool} {bad_flag}"
        );
        assert_eq!(
            r.unwrap_err().code,
            WorkspaceErrorCode::InvalidInvocation,
            "rpc {tool} {bad_flag}"
        );
    }

    let (d_ro_prep, r_ro_prep) = call_mcp_both(
        &readonly_client,
        &store_id,
        &readonly_signer,
        "ket_edit",
        &json!({
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 99\n",
            "prepareOnly": true,
        }),
        &clock,
    );
    assert_eq!(d_ro_prep.unwrap_err().code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(r_ro_prep.unwrap_err().code, WorkspaceErrorCode::PermissionDenied);

    let (d_omitted_read, r_omitted_read) = call_mcp_both(
        &pricing_client,
        &store_id,
        &pricing_signer,
        "ket_read",
        &json!({ "symbol": "pricing::calcPrice" }),
        &clock,
    );
    let direct_read = d_omitted_read.expect("scoped agent reading allowed symbol without actorId");
    assert_ne!(direct_read["status"], "security_rejected");
    let rpc_read = r_omitted_read.expect("rpc scoped agent reading allowed symbol without actorId");
    assert!(rpc_read.get("error").is_none());

    let (d_omitted_status, r_omitted_status) = call_mcp_both(
        &pricing_client,
        &store_id,
        &pricing_signer,
        "ket_status",
        &json!({ "includeNodes": true }),
        &clock,
    );
    let direct_status_text = serde_json::to_string(&d_omitted_status.unwrap()).unwrap();
    assert!(
        !direct_status_text.contains("chargeCard"),
        "omitted actorId must bind agent scope and filter out billing: {direct_status_text}"
    );
    let rpc_status_text = serde_json::to_string(&r_omitted_status.unwrap()).unwrap();
    assert!(
        !rpc_status_text.contains("chargeCard"),
        "rpc omitted actorId must bind agent scope and filter out billing: {rpc_status_text}"
    );

    for bad_actor_args in [
        json!({ "actorId": "owner", "symbol": "pricing::calcPrice" }),
        json!({ "actorId": 123, "symbol": "pricing::calcPrice" }),
        json!({ "actorId": null, "symbol": "pricing::calcPrice" }),
        json!({ "actorId": ["pricing-bot"], "symbol": "pricing::calcPrice" }),
        json!({ "actorId": { "id": "pricing-bot" }, "symbol": "pricing::calcPrice" }),
        json!({ "requesterId": "owner", "symbol": "pricing::calcPrice" }),
        json!({ "author": 7, "symbol": "pricing::calcPrice" }),
    ] {
        let (d, r) = call_mcp_both(
            &pricing_client,
            &store_id,
            &pricing_signer,
            "ket_read",
            &bad_actor_args,
            &clock,
        );
        assert_eq!(
            d.unwrap_err().code,
            WorkspaceErrorCode::PermissionDenied,
            "direct bad actor {bad_actor_args}"
        );
        assert_eq!(
            r.unwrap_err().code,
            WorkspaceErrorCode::PermissionDenied,
            "rpc bad actor {bad_actor_args}"
        );
    }

    for (tool, out_of_scope_read) in [
        ("ket_read", json!({ "symbol": "billing::chargeCard" })),
        ("ket_read", json!({ "nodeId": charge_card_id })),
        ("ket_read", json!({ "file": "billing.py" })),
        ("ket_read", json!({ "module": "billing" })),
        ("ket_read", json!({ "module": "pricing", "nodeId": charge_card_id })),
        (
            "ket_read",
            json!({ "symbols": ["pricing::calcPrice", "billing::chargeCard"] }),
        ),
        (
            "ket_read",
            json!({ "nodeIds": [calc_price_id, charge_card_id] }),
        ),
        ("ket_search", json!({ "module": "billing", "query": "charge" })),
        ("ket_search", json!({ "file": "billing.py", "query": "charge" })),
        ("ket_search", json!({ "callersOf": "billing::chargeCard" })),
        ("ket_explore", json!({ "file": "billing.py" })),
        ("ket_explore", json!({ "module": "billing" })),
        (
            "ket_changes",
            json!({ "symbols": ["pricing::calcPrice", "billing::chargeCard"] }),
        ),
    ] {
        let (d, r) = call_mcp_both(
            &pricing_client,
            &store_id,
            &pricing_signer,
            tool,
            &out_of_scope_read,
            &clock,
        );
        assert_eq!(
            d.unwrap_err().code,
            WorkspaceErrorCode::PermissionDenied,
            "direct {tool} {out_of_scope_read}"
        );
        assert_eq!(
            r.unwrap_err().code,
            WorkspaceErrorCode::PermissionDenied,
            "rpc {tool} {out_of_scope_read}"
        );
    }

    let (d_allowed_prep, r_allowed_prep) = call_mcp_both(
        &pricing_client,
        &store_id,
        &pricing_signer,
        "ket_edit",
        &json!({
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 2\n",
            "prepareOnly": true,
        }),
        &clock,
    );
    assert_eq!(d_allowed_prep.unwrap()["ok"], true);
    let rpc_ok = r_allowed_prep.unwrap();
    assert!(rpc_ok.get("error").is_none());

    for (tool, out_of_scope_edit) in [
        (
            "ket_edit",
            json!({
                "symbol": "pricing::calcDiscount",
                "code": "def calcDiscount(x):\n    return x - 2\n",
                "prepareOnly": true,
            }),
        ),
        (
            "ket_edit",
            json!({
                "nodeId": calc_discount_id,
                "code": "def calcDiscount(x):\n    return x - 2\n",
                "prepareOnly": true,
            }),
        ),
        (
            "ket_edit",
            json!({
                "module": "pricing",
                "changes": [
                    {
                        "symbol": "pricing::calcPrice",
                        "code": "def calcPrice(x):\n    return x + 2\n"
                    },
                    {
                        "symbol": "billing::chargeCard",
                        "code": "def chargeCard(amount):\n    return amount * 3\n"
                    }
                ],
                "prepareOnly": true,
            }),
        ),
        (
            "ket_edit",
            json!({
                "changes": [
                    {
                        "symbol": "pricing::calcPrice",
                        "code": "def calcPrice(x):\n    return x + 2\n"
                    },
                    {
                        "symbol": "pricing::calcDiscount",
                        "code": "def calcDiscount(x):\n    return x - 2\n"
                    }
                ],
                "prepareOnly": true,
            }),
        ),
        (
            "ket_edit",
            json!({
                "changes": [
                    {
                        "file": "billing.py",
                        "code": "def chargeCard(amount):\n    return amount * 3\n"
                    }
                ],
                "prepareOnly": true,
            }),
        ),
        (
            "ket_check",
            json!({
                "changes": [
                    {
                        "symbol": "billing::chargeCard",
                        "code": "def chargeCard(amount):\n    return amount * 3\n"
                    }
                ]
            }),
        ),
    ] {
        let (d, r) = call_mcp_both(
            &pricing_client,
            &store_id,
            &pricing_signer,
            tool,
            &out_of_scope_edit,
            &clock,
        );
        assert_eq!(
            d.unwrap_err().code,
            WorkspaceErrorCode::PermissionDenied,
            "direct {tool} {out_of_scope_edit}"
        );
        assert_eq!(
            r.unwrap_err().code,
            WorkspaceErrorCode::PermissionDenied,
            "rpc {tool} {out_of_scope_edit}"
        );
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn disjoint_agents_same_os_account_resources_events_rotation_revocation_eviction_and_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("key-home");
    let state_dir = tmp.path().join("svc-state");
    let repo = tmp.path().join("disjoint-repo");
    fs::create_dir_all(&key_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("beta.py"),
        "def calcBeta(y):\n    return y * 2\n",
    )
    .unwrap();

    let (_, _, human_key) = init_ket_workspace_in(&repo, "os-human", Some(&key_home)).unwrap();
    let ca_key = ActorKeyPair::generate("shared-ca").unwrap();
    let alpha_key = ActorKeyPair::generate("alpha-agent").unwrap();
    let beta_key = ActorKeyPair::generate("beta-agent").unwrap();

    let alpha_node_id;
    let beta_node_id;
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home),
        )
        .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, &repo, &ws.repo.frontier_id()).unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alpha-agent",
            &alpha_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                can_manage_policy: false,
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "beta-agent",
            &beta_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                can_manage_policy: false,
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
        alpha_node_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "calcAlpha")
            .unwrap()
            .id
            .clone();
        beta_node_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "calcBeta")
            .unwrap()
            .id
            .clone();
    }

    let store_id = resolve_local_store_identity(&repo).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let clock = Arc::new(ManualClock::new(now));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(30);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    let server = UserServiceServer::start(cfg).unwrap();

    let alpha_cert_1 = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "alpha-cert-1".to_owned(),
            actor_id: "alpha-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 3600,
            subject_public_key_b64: alpha_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["alpha".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                allowed_tracks: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let beta_cert_1 = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "beta-cert-1".to_owned(),
            actor_id: "beta-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 3600,
            subject_public_key_b64: beta_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["beta".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                allowed_tracks: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let alpha_signer_1 = CallerSigner::agent(alpha_key.clone(), alpha_cert_1).unwrap();
    let beta_signer_1 = CallerSigner::agent(beta_key.clone(), beta_cert_1).unwrap();
    let human_signer = CallerSigner::human(human_key).unwrap();

    let alpha_client = connect_client(&state_dir, "cli-alpha", "alpha-agent", &clock);
    let beta_client = connect_client(&state_dir, "cli-beta", "beta-agent", &clock);
    let human_client = connect_client(&state_dir, "cli-human", "os-human", &clock);

    let list_res = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"resources/list","params":{}}),
            &*clock,
        )
        .unwrap();
    assert!(list_res["result"]["resources"].is_array());

    let alpha_read_ok = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"ket://symbol/alpha::calcAlpha"}}),
            &*clock,
        )
        .unwrap();
    assert!(alpha_read_ok["error"].is_null());
    assert!(alpha_read_ok["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("calcAlpha"));

    let alpha_read_beta_err = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"ket://symbol/beta::calcBeta"}}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(alpha_read_beta_err.code, WorkspaceErrorCode::PermissionDenied);

    let alpha_sub_beta_err = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":4,"method":"resources/subscribe","params":{"uri":format!("ket://node/{beta_node_id}")}}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(alpha_sub_beta_err.code, WorkspaceErrorCode::PermissionDenied);

    let alpha_spoof_human_err = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ket://status","actorId":"os-human"}}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(alpha_spoof_human_err.code, WorkspaceErrorCode::PermissionDenied);

    let beta_read_ok = beta_client
        .call_mcp_rpc(
            &store_id,
            &beta_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":format!("ket://node/{beta_node_id}")}}),
            &*clock,
        )
        .unwrap();
    assert!(beta_read_ok["error"].is_null());
    assert!(beta_read_ok["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("calcBeta"));

    let beta_read_alpha_err = beta_client
        .call_mcp_rpc(
            &store_id,
            &beta_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":format!("ket://node/{alpha_node_id}")}}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(beta_read_alpha_err.code, WorkspaceErrorCode::PermissionDenied);

    let alpha_sub = alpha_client
        .subscribe(&store_id, &alpha_signer_1, None, &*clock)
        .unwrap();
    let beta_sub = beta_client
        .subscribe(&store_id, &beta_signer_1, None, &*clock)
        .unwrap();

    let alpha_edit_res = sign_mcp_tool(
        &alpha_client,
        &store_id,
        &alpha_signer_1,
        &alpha_key,
        "ket_edit",
        json!({
            "symbol": "alpha::calcAlpha",
            "code": "def calcAlpha(x):\n    return x + 10\n",
            "intent": "alpha agent edit",
        }),
        "op-alpha-edit-1",
        &clock,
    );
    assert_eq!(alpha_edit_res["ok"], true, "{alpha_edit_res}");

    let alpha_resume_1 = alpha_client
        .resume_subscription(&store_id, &alpha_signer_1, alpha_sub.cursor_token, None, &*clock)
        .unwrap();
    let alpha_cursor_2 = match alpha_resume_1 {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor_token,
            ..
        } => {
            assert!(
                events.iter().any(|ev| ev["type"] == "symbol.changed"),
                "alpha should see its alpha symbol.changed event: {events:?}"
            );
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(serialized.contains("alpha"));
            assert!(!serialized.contains("beta"));
            assert!(!serialized.contains("privateKeyB64"));
            next_cursor_token
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay for alpha, got {other:?}")
        }
    };

    let beta_resume_1 = beta_client
        .resume_subscription(&store_id, &beta_signer_1, beta_sub.cursor_token, None, &*clock)
        .unwrap();
    let beta_cursor_2 = match beta_resume_1 {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor_token,
            ..
        } => {
            assert!(
                events.is_empty(),
                "disjoint beta agent must not see redacted alpha events: {events:?}"
            );
            next_cursor_token
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay with redacted events for beta, got {other:?}")
        }
    };

    let beta_edit_res = sign_mcp_tool(
        &beta_client,
        &store_id,
        &beta_signer_1,
        &beta_key,
        "ket_edit",
        json!({
            "symbol": "beta::calcBeta",
            "code": "def calcBeta(y):\n    return y * 3\n",
            "intent": "beta agent edit",
        }),
        "op-beta-edit-1",
        &clock,
    );
    assert_eq!(beta_edit_res["ok"], true, "{beta_edit_res}");

    let alpha_cert_2 = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "alpha-cert-2".to_owned(),
            actor_id: "alpha-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 7200,
            subject_public_key_b64: alpha_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["alpha".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                allowed_tracks: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let alpha_signer_2 = CallerSigner::agent(alpha_key, alpha_cert_2).unwrap();

    let alpha_resume_after_rotate = alpha_client
        .resume_subscription(&store_id, &alpha_signer_2, alpha_cursor_2, None, &*clock)
        .unwrap();
    let alpha_cursor_3 = match alpha_resume_after_rotate {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor_token,
            ..
        } => {
            assert!(
                events.is_empty(),
                "disjoint alpha agent must not see beta events even after rotation: {events:?}"
            );
            next_cursor_token
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay after cert rotation, got {other:?}")
        }
    };

    let beta_resume_2 = beta_client
        .resume_subscription(&store_id, &beta_signer_1, beta_cursor_2, None, &*clock)
        .unwrap();
    match beta_resume_2 {
        ResumeSubscriptionResponse::Replay { events, .. } => {
            assert!(
                events.iter().any(|ev| ev["type"] == "symbol.changed"),
                "beta should observe its own beta symbol.changed event: {events:?}"
            );
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(serialized.contains("beta"));
            assert!(!serialized.contains("alpha"));
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay for beta, got {other:?}")
        }
    }

    {
        let sid = ket_workspace_host::CanonicalStoreId::local(store_id.canonical_store_root.clone());
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "test-revoke",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.revoke_actor("alpha-agent")?;
                ws.persist_all()
            })
            .unwrap();
    }

    let alpha_after_revoke = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_2,
            None,
            json!({"jsonrpc":"2.0","id":20,"method":"resources/read","params":{"uri":"ket://symbol/alpha::calcAlpha"}}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(alpha_after_revoke.code, WorkspaceErrorCode::PermissionDenied);

    let alpha_resume_after_revoke = alpha_client
        .resume_subscription(&store_id, &alpha_signer_2, alpha_cursor_3, None, &*clock)
        .unwrap_err();
    assert_eq!(
        alpha_resume_after_revoke.code,
        WorkspaceErrorCode::PermissionDenied
    );

    clock.advance(Duration::from_secs(120));
    let sweep = server.sweep_idle();
    assert!(
        !sweep.unloaded_stores.is_empty(),
        "expected idle sweep to unload resident workspace"
    );
    assert_eq!(server.status_report().host.resident_count, 0);

    let alpha_still_denied = alpha_client
        .call_mcp_rpc(
            &store_id,
            &alpha_signer_2,
            None,
            json!({"jsonrpc":"2.0","id":21,"method":"resources/read","params":{"uri":"ket://symbol/alpha::calcAlpha"}}),
            &*clock,
        )
        .unwrap_err();
    assert_eq!(
        alpha_still_denied.code,
        WorkspaceErrorCode::PermissionDenied,
        "cache eviction must not erase durable revocation state"
    );

    let beta_after_eviction = beta_client
        .call_mcp_rpc(
            &store_id,
            &beta_signer_1,
            None,
            json!({"jsonrpc":"2.0","id":22,"method":"resources/read","params":{"uri":"ket://symbol/beta::calcBeta"}}),
            &*clock,
        )
        .unwrap();
    assert!(beta_after_eviction["error"].is_null());

    let human_after_eviction = human_client
        .workspace_status(&store_id, &human_signer, json!({}), &*clock)
        .unwrap();
    assert_eq!(human_after_eviction["frontier"], "F2");

    let registry_raw = fs::read_to_string(state_dir.join(SERVICE_REGISTRY_FILE)).unwrap();
    let status_raw = serde_json::to_string(&server.status_report()).unwrap();
    for blob in [&registry_raw, &status_raw] {
        assert!(!blob.contains("privateKeyB64"));
        assert!(!blob.contains("sharedSecretHex"));
        assert!(!blob.contains("controlSecretHex"));
        assert!(!blob.contains("calcAlpha"));
        assert!(!blob.contains("calcBeta"));
    }

    let sample_log = concat!(
        "info startup ok\n",
        "{\"privateKeyB64\":\"SUPER_SECRET_KEY\",\"controlSecretHex\":\"deadbeef\",\"ok\":true}\n",
        "Authorization: Bearer tok_live_12345 failed\n",
        "-----BEGIN PRIVATE KEY-----\nSECRET_PEM_BODY\n-----END PRIVATE KEY-----\n",
    );
    let redacted = ket_daemon::user_service::redact_diagnostic_text(sample_log);
    assert!(!redacted.contains("SUPER_SECRET_KEY"));
    assert!(!redacted.contains("deadbeef"));
    assert!(!redacted.contains("tok_live_12345"));
    assert!(!redacted.contains("SECRET_PEM_BODY"));
    assert!(redacted.contains("<redacted>"));
    assert!(redacted.contains("[REDACTED PRIVATE KEY]"));

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}
