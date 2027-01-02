//! End-to-end integration tests for `#416` opt-in background synchronization against a real
//! `ket-server` (`KetKeep`) instance, real `UserServiceServer`, real lenses, `#415` semantic
//! event subscribers, and the `ket` CLI:
//! - Remote advancement pulled cleanly without editing working files, notifying `#415` listeners
//! - Diverged local commits preserved untouched with zero implicit publishing and conflict events
//! - Explicit `update_working_files = true` updating untouched files while preserving dirty edits
//! - Real `KetKeep` CA certificate revocation halting background sync cleanly
//! - Standalone CLI commands (`ket status`, `ket doctor`, `ket service sync`) making zero
//!   unsolicited network requests and keeping production v2 writes default gated

use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_workspace::remote::{self, remote_config, RemoteAuth};
use ket_daemon::server::SystemClock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, SemanticEventCategory,
    ServiceModePolicy, SubscriptionFilter,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, load_background_sync_state, resolve_local_store_identity,
    BackgroundSyncCredentialSource, BackgroundSyncEnrollRequest, BackgroundSyncPolicy,
    BackgroundSyncQueueSubmissionRequest, BackgroundSyncState, BackgroundSyncStatusRequest,
    BackgroundSyncTriggerRequest, CallerSigner, LensInspectRequest, ServiceEventBatch,
    ServiceEventConsumer, SubmissionDeliveryStatus, UserServiceBackend, UserServiceClient,
    UserServiceConfig, UserServiceServer,
};
use ket_workspace::{
    init_ket_workspace_in, land_human_lens, open_human_lens, register_lens, KetWorkspaceServer,
    LensRegistryEntry, McpProfile, RemoteFreshnessState,
};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    cond()
}

fn connect_client(
    state_dir: &Path,
    client_id: &str,
    caller_id: &str,
    clock: &SystemClock,
) -> UserServiceClient {
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 15_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected service backend"),
    }
}

const fn fast_policy() -> BackgroundSyncPolicy {
    BackgroundSyncPolicy {
        auto_publish: false,
        update_working_files: false,
        target_lens_dir: None,
        initial_backoff_ms: 25,
        max_backoff_ms: 100,
        max_consecutive_retries: 4,
        poll_interval_ms: 120,
        sse_read_timeout_ms: 150,
        connect_timeout_ms: 3_000,
        request_timeout_ms: 5_000,
        use_sse: true,
        allow_insecure_http: false,
    }
}

fn write_private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn setup_ketkeep_and_two_clones(
    root: &Path,
) -> (
    KetServerHandle,
    String,
    String,
    String,
    ket_crypto::ActorKeyPair,
    CanonicalStoreIdentity,
) {
    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("ketkeep"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    let m = &server.manager;
    m.create_or_update_org(
        "org",
        "Org",
        OrgCapabilityPolicy::new("org", CapabilityPolicy::operator_full()),
    )
    .unwrap();
    m.create_repo("org", "app", RepoCapabilityOverride::default())
        .unwrap();
    let repo_url = format!("{}/v1/repos/org/app", server.addr);

    let up_dir = root.join("upstream");
    let up_keys = root.join("up-keys");
    fs::create_dir_all(&up_dir).unwrap();
    fs::write(up_dir.join("app.py"), "def price():\n    return 10\n").unwrap();
    fs::write(up_dir.join("other.py"), "def helper():\n    return 1\n").unwrap();
    let (_, _, up_key) = init_ket_workspace_in(&up_dir, "up", Some(&up_keys)).unwrap();
    m.enroll_repo_actor(
        "org",
        "app",
        &up_key.actor_id,
        &up_key.public_key_b64,
        Some(CapabilityPolicy::operator_full()),
    )
    .unwrap();

    let up_ws = KetWorkspaceServer::new_with_key_home(
        &up_dir,
        None,
        McpProfile::Full,
        Some(up_keys),
    )
    .unwrap();
    open_human_lens(
        &up_ws.registry,
        &up_ws.repo.graph,
        &up_dir,
        &up_ws.repo.frontier_id(),
    )
    .unwrap();
    let up_token = m.issue_tenant_token("org", "app", "up", true).unwrap();
    remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(&up_token))).unwrap();
    drop(up_ws);

    let local_dir = root.join("local");
    let local_keys = root.join("local-keys");
    fs::create_dir_all(&local_dir).unwrap();
    let (_, _, local_key) = init_ket_workspace_in(&local_dir, "dev", Some(&local_keys)).unwrap();
    let mut local_ws = KetWorkspaceServer::new_with_key_home(
        &local_dir,
        None,
        McpProfile::Full,
        Some(local_keys),
    )
    .unwrap();
    local_ws.keys.register_public_key(&up_key.actor_id, &up_key.public_key_b64);
    local_ws
        .policies
        .insert(up_key.actor_id.clone(), CapabilityPolicy::operator_full());
    local_ws.remotes.insert(
        "origin".to_owned(),
        remote_config(repo_url.clone()).unwrap(),
    );
    local_ws.persist_all().unwrap();

    m.enroll_repo_actor(
        "org",
        "app",
        &local_key.actor_id,
        &local_key.public_key_b64,
        Some(CapabilityPolicy::operator_full()),
    )
    .unwrap();
    let dev_token = m.issue_tenant_token("org", "app", "dev", true).unwrap();
    remote::pull_url(&mut local_ws, &repo_url, Some(&RemoteAuth::bearer(&dev_token))).unwrap();
    open_human_lens(
        &local_ws.registry,
        &local_ws.repo.graph,
        &local_dir,
        &local_ws.repo.frontier_id(),
    )
    .unwrap();
    register_lens(
        &local_dir,
        LensRegistryEntry {
            path: local_dir.clone(),
            actor_id: Some("dev".to_owned()),
            goal_id: None,
            cert_id: None,
            cert_file: None,
            key_file: None,
            allowed_modules: vec!["*".to_owned()],
            allowed_tracks: Vec::new(),
            created_at: 0,
        },
    )
    .unwrap();
    local_ws.persist_all().unwrap();
    let local_store = resolve_local_store_identity(&local_dir).unwrap();
    drop(local_ws);

    (server, repo_url, up_token, dev_token, local_key, local_store)
}

fn collect_events(
    consumer: &mut ServiceEventConsumer,
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    signer: &CallerSigner,
    clock: &SystemClock,
) -> Vec<Value> {
    let mut out = Vec::new();
    for _ in 0..10 {
        match consumer.poll_batch(client, store, signer, clock).unwrap() {
            ServiceEventBatch::Events {
                events, has_more, ..
            } => {
                out.extend(events);
                if !has_more {
                    break;
                }
            }
            ServiceEventBatch::ResetRequired { .. } | ServiceEventBatch::Revoked { .. } => break,
        }
    }
    out
}

#[test]
fn real_ketkeep_remote_advancement_pulls_without_editing_working_files_and_notifies_listeners() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let (server, repo_url, up_token, dev_token, dev_key, local_store) =
        setup_ketkeep_and_two_clones(root);

    let local_dir = root.join("local");
    let dirty_app = "def price():\n    return 999\n";
    fs::write(local_dir.join("app.py"), dirty_app).unwrap();
    let original_other = fs::read_to_string(local_dir.join("other.py")).unwrap();

    let token_path = root.join("dev-token.txt");
    write_private_file(&token_path, &dev_token);

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(root.join("local-keys"));
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let svc = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-adv", "dev", clock.as_ref());
    let signer = CallerSigner::human(dev_key).unwrap();

    let ctx_before = client
        .workspace_context(&local_store, &signer, clock.as_ref())
        .unwrap();
    assert!(
        !ctx_before.change_set_protocol_active,
        "production v2 writes must remain default gated"
    );

    let mut consumer = ServiceEventConsumer::new(SubscriptionFilter::default());
    consumer
        .subscribe(&client, &local_store, &signer, clock.as_ref())
        .unwrap();

    client
        .background_sync_enroll(
            &local_store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: fast_policy(),
                credential_source: BackgroundSyncCredentialSource::TokenFile {
                    path: token_path,
                },
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &local_store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Active && e.cursor.up_to_date_confirmed)
    }));

    let up_dir = root.join("upstream");
    let up_keys = root.join("up-keys");
    fs::write(up_dir.join("other.py"), "def helper():\n    return 42\n").unwrap();
    let mut up_ws = KetWorkspaceServer::new_with_key_home(
        &up_dir,
        None,
        McpProfile::Full,
        Some(up_keys),
    )
    .unwrap();
    let (landed, _, _) = land_human_lens(&up_dir, &mut up_ws, "up", "update helper").unwrap();
    assert!(!landed.is_empty(), "upstream land produced no patches");
    let remote_new_frontier = up_ws.repo.frontier_id();
    remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(&up_token))).unwrap();
    drop(up_ws);

    assert!(wait_until(Duration::from_secs(8), || {
        let ctx = client
            .workspace_context(&local_store, &signer, clock.as_ref())
            .unwrap();
        ctx.frontier == remote_new_frontier
    }));

    assert_eq!(
        fs::read_to_string(local_dir.join("app.py")).unwrap(),
        dirty_app,
        "local dirty working file must remain untouched"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("other.py")).unwrap(),
        original_other,
        "clean working file must remain untouched when update_working_files is false"
    );

    let events = collect_events(&mut consumer, &client, &local_store, &signer, clock.as_ref());
    assert!(
        events.iter().any(|e| e["type"] == "sync.updated"),
        "expected sync.updated event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["type"] == "symbol.changed"),
        "expected #415 symbol.changed event after remote fast-forward in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["type"] == "lens.drift"),
        "expected #415 lens.drift event for untouched lens after remote pull in {events:?}"
    );

    let ctx_after = client
        .workspace_context(&local_store, &signer, clock.as_ref())
        .unwrap();
    assert!(!ctx_after.change_set_protocol_active);
    assert_eq!(ctx_after.frontier, remote_new_frontier);

    let _ = svc.disable_and_release(BoundedWaitPolicy::default());
    drop(server);
}

#[test]
fn real_ketkeep_diverged_local_edits_preserved_no_implicit_publish_and_conflict_notified() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let (server, repo_url, up_token, dev_token, dev_key, local_store) =
        setup_ketkeep_and_two_clones(root);

    let local_dir = root.join("local");
    let local_keys = root.join("local-keys");
    let local_edit = "def price():\n    return 777\n";
    fs::write(local_dir.join("app.py"), local_edit).unwrap();
    let mut local_ws = KetWorkspaceServer::new_with_key_home(
        &local_dir,
        None,
        McpProfile::Full,
        Some(local_keys),
    )
    .unwrap();
    let (local_landed, _, _) =
        land_human_lens(&local_dir, &mut local_ws, "dev", "local price edit").unwrap();
    assert!(!local_landed.is_empty());
    let local_frontier_before = local_ws.repo.frontier_id();
    drop(local_ws);

    let up_dir = root.join("upstream");
    let up_keys = root.join("up-keys");
    fs::write(up_dir.join("app.py"), "def price():\n    return 222\n").unwrap();
    let mut up_ws = KetWorkspaceServer::new_with_key_home(
        &up_dir,
        None,
        McpProfile::Full,
        Some(up_keys),
    )
    .unwrap();
    let (up_landed, _, _) =
        land_human_lens(&up_dir, &mut up_ws, "up", "remote price edit").unwrap();
    assert!(!up_landed.is_empty());
    let remote_frontier = up_ws.repo.frontier_id();
    remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(&up_token))).unwrap();
    drop(up_ws);

    let token_path = root.join("dev-token.txt");
    write_private_file(&token_path, &dev_token);

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(root.join("local-keys"));
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let svc = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-div", "dev", clock.as_ref());
    let signer = CallerSigner::human(dev_key).unwrap();

    let mut consumer = ServiceEventConsumer::new(SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Sync]),
        ..SubscriptionFilter::default()
    });
    consumer
        .subscribe(&client, &local_store, &signer, clock.as_ref())
        .unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;
    client
        .background_sync_enroll(
            &local_store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::TokenFile {
                    path: token_path,
                },
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(6), || {
        let st = client
            .background_sync_status(
                &local_store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Conflict)
    }));

    let st = client
        .background_sync_status(
            &local_store,
            &signer,
            &BackgroundSyncStatusRequest::default(),
            clock.as_ref(),
        )
        .unwrap();
    let entry = &st.enrollments[0];
    assert_eq!(entry.cursor.freshness_state, RemoteFreshnessState::Diverged);
    assert!(entry.cursor.drift_detected);
    assert!(entry.cursor.conflict_detected);
    assert!(!entry.cursor.up_to_date_confirmed);
    assert_eq!(entry.cursor.remote_frontier.as_deref(), Some(remote_frontier.as_str()));
    assert_eq!(entry.cursor.local_ahead_entries, 1);

    let ctx = client
        .workspace_context(&local_store, &signer, clock.as_ref())
        .unwrap();
    assert_eq!(
        ctx.frontier, local_frontier_before,
        "local commits must be preserved untouched on divergence"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("app.py")).unwrap(),
        local_edit,
        "local working files must be preserved untouched on divergence"
    );

    let inspect = client
        .lens_inspect(
            &local_store,
            &signer,
            &LensInspectRequest {
                lens_dir: local_dir.clone(),
                diff: false,
                target: None,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(inspect["remoteFreshness"]["state"], "diverged");

    let events = collect_events(&mut consumer, &client, &local_store, &signer, clock.as_ref());
    assert!(
        events.iter().any(|e| e["type"] == "sync.drift"
            && e["payload"]["state"] == "diverged"
            && e["payload"]["localEditsPreserved"] == true),
        "expected sync.drift event in {events:?}"
    );
    assert!(
        events.iter().any(|e| e["type"] == "sync.conflict"
            && e["payload"]["kind"] == "diverged_history"
            && e["payload"]["hostedIntegrationDeferredToKetKeep"] == true),
        "expected sync.conflict event in {events:?}"
    );

    let refs_after = remote::fetch_sync_refs_classified(
        &repo_url,
        Some(&RemoteAuth::bearer(&up_token)),
        false,
        Duration::from_secs(3),
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(
        refs_after.inventory.unwrap().audit.len(),
        1,
        "KetKeep must not receive implicit background pushes"
    );

    let _ = svc.disable_and_release(BoundedWaitPolicy::default());
    drop(server);
}

#[test]
fn real_ketkeep_explicit_update_working_files_preserves_dirty_edits() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let (server, repo_url, up_token, dev_token, dev_key, local_store) =
        setup_ketkeep_and_two_clones(root);

    let local_dir = root.join("local");
    let dirty_app = "def price():\n    return 555\n";
    fs::write(local_dir.join("app.py"), dirty_app).unwrap();

    let token_path = root.join("dev-token.txt");
    write_private_file(&token_path, &dev_token);

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(root.join("local-keys"));
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let svc = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-wt", "dev", clock.as_ref());
    let signer = CallerSigner::human(dev_key).unwrap();

    let mut policy = fast_policy();
    policy.update_working_files = true;
    policy.target_lens_dir = Some(local_dir.clone());
    policy.use_sse = false;

    client
        .background_sync_enroll(
            &local_store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::TokenFile {
                    path: token_path,
                },
            },
            clock.as_ref(),
        )
        .unwrap();

    let up_dir = root.join("upstream");
    let up_keys = root.join("up-keys");
    fs::write(up_dir.join("other.py"), "def helper():\n    return 88\n").unwrap();
    let mut up_ws = KetWorkspaceServer::new_with_key_home(
        &up_dir,
        None,
        McpProfile::Full,
        Some(up_keys),
    )
    .unwrap();
    let (up_landed, _, _) =
        land_human_lens(&up_dir, &mut up_ws, "up", "update clean helper").unwrap();
    assert!(!up_landed.is_empty());
    remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(&up_token))).unwrap();
    drop(up_ws);

    let _ = client
        .background_sync_trigger(
            &local_store,
            &signer,
            &BackgroundSyncTriggerRequest {
                remote: "origin".to_owned(),
                reset_retry_budget: false,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert_eq!(
        fs::read_to_string(local_dir.join("app.py")).unwrap(),
        dirty_app,
        "dirty working file edit must be preserved even when update_working_files is enabled"
    );
    assert!(
        fs::read_to_string(local_dir.join("other.py"))
            .unwrap()
            .contains("return 88"),
        "untouched clean file should update when update_working_files is explicitly requested"
    );

    let _ = svc.disable_and_release(BoundedWaitPolicy::default());
    drop(server);
}

#[test]
fn real_ketkeep_ca_cert_revocation_halts_background_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let (server, _repo_url, _up_token, dev_token, dev_key, local_store) =
        setup_ketkeep_and_two_clones(root);

    let ca_pub = server.manager.ca.ca_public_key();
    let local_dir = root.join("local");
    let local_keys = root.join("local-keys");
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &local_dir,
            None,
            McpProfile::Full,
            Some(local_keys),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_pub);
        ws.persist_all().unwrap();
    }

    let token_path = root.join("dev-token.txt");
    write_private_file(&token_path, &dev_token);

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(root.join("local-keys"));
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let svc = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-crl", "dev", clock.as_ref());
    let signer = CallerSigner::human(dev_key).unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;
    client
        .background_sync_enroll(
            &local_store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::TokenFile {
                    path: token_path,
                },
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &local_store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Active)
    }));

    server
        .manager
        .ca
        .revoke_cert(
            "cert-dev-1".to_owned(),
            Some("dev".to_owned()),
            "compromised key".to_owned(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(6), || {
        let all = client.control_background_sync_status().unwrap();
        all.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Revoked)
    }));
    let all_status = client.control_background_sync_status().unwrap();
    assert_eq!(all_status.enrollments[0].state, BackgroundSyncState::Revoked);
    assert!(!all_status.enrollments[0].cursor.up_to_date_confirmed);
    assert!(
        client
            .background_sync_trigger(
                &local_store,
                &signer,
                &BackgroundSyncTriggerRequest {
                    remote: "origin".to_owned(),
                    reset_retry_budget: false,
                },
                clock.as_ref(),
            )
            .is_err(),
        "revoked actor must also be rejected by local #410 IPC after CRL import"
    );

    let _ = svc.disable_and_release(BoundedWaitPolicy::default());
    drop(server);
}

#[test]
fn standalone_cli_never_opens_remote_connections_and_refuses_standalone_enroll() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let repo_dir = root.join("repo");
    let ket_home = root.join("ket-home");
    let state_dir = root.join("service-state");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&ket_home).unwrap();
    fs::write(repo_dir.join("app.py"), "def value():\n    return 1\n").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let remote_url = format!("http://{}/v1/repos/org/app", listener.local_addr().unwrap());

    let run_ket = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(&repo_dir)
            .env("KET_HOME", &ket_home)
            .env("KET_SERVICE_STATE_DIR", &state_dir)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_ket(&["init", "--actor", "alice"]).status.success());
    assert!(run_ket(&["remote", "add", "origin", &remote_url]).status.success());

    let status_out = run_ket(&["status", "--json"]);
    assert!(status_out.status.success(), "{status_out:?}");
    let doctor_out = run_ket(&["doctor", "--json"]);
    assert!(doctor_out.status.success(), "{doctor_out:?}");
    let doctor_json: Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    assert!(doctor_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "background_sync"
            && c["details"]["backgroundSyncEnabled"] == false));

    let sync_status_out = run_ket(&["service", "sync", "status", "--json"]);
    assert!(sync_status_out.status.success(), "{sync_status_out:?}");
    let sync_status: Value = serde_json::from_slice(&sync_status_out.stdout).unwrap();
    assert_eq!(sync_status["enrolledCount"], 0);
    assert_eq!(sync_status["live"], false);

    let enroll_standalone = run_ket(&["service", "sync", "enroll", "origin", "--no-auth", "--json"]);
    assert!(
        !enroll_standalone.status.success(),
        "enrolling background sync in standalone mode must fail closed"
    );

    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "standalone CLI operations must make zero outbound network connections"
    );
}

struct IntakeFaultProxy {
    repo_url: String,
    drop_next_intake_response: Arc<AtomicBool>,
    intake_submit_requests: Arc<AtomicUsize>,
    dropped_after_commit: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl IntakeFaultProxy {
    fn start(upstream_addr: String, org: &str, repo: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let drop_next_intake_response = Arc::new(AtomicBool::new(false));
        let intake_submit_requests = Arc::new(AtomicUsize::new(0));
        let dropped_after_commit = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let drop_flag = Arc::clone(&drop_next_intake_response);
        let submit_count = Arc::clone(&intake_submit_requests);
        let dropped_count = Arc::clone(&dropped_after_commit);
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let upstream = upstream_addr.clone();
                        let drop_f = Arc::clone(&drop_flag);
                        let sub_c = Arc::clone(&submit_count);
                        let drp_c = Arc::clone(&dropped_count);
                        thread::spawn(move || {
                            handle_proxy_conn(stream, &upstream, &drop_f, &sub_c, &drp_c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            repo_url: format!("http://{proxy_addr}/v1/repos/{org}/{repo}"),
            drop_next_intake_response,
            intake_submit_requests,
            dropped_after_commit,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for IntakeFaultProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn handle_proxy_conn(
    mut client: TcpStream,
    upstream_addr: &str,
    drop_next_intake_response: &AtomicBool,
    intake_submit_requests: &AtomicUsize,
    dropped_after_commit: &AtomicUsize,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                req_buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = find_header_end(&req_buf) {
                    break end;
                }
            }
        }
    };

    let header_str = String::from_utf8_lossy(&req_buf[..header_end]).into_owned();
    let first_line = header_str.lines().next().unwrap_or_default();
    let is_intake_submit =
        first_line.starts_with("POST ") && first_line.contains("/intake/submit");
    let content_length: usize = header_str
        .lines()
        .skip(1)
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                val.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    while req_buf.len() < header_end + content_length {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => req_buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = &req_buf[header_end..header_end + content_length];

    let mut forwarded_headers = String::new();
    for (idx, line) in header_str[..header_end - 4].split("\r\n").enumerate() {
        if idx > 0
            && line
                .split_once(':')
                .is_some_and(|(k, _)| k.eq_ignore_ascii_case("connection"))
        {
            continue;
        }
        forwarded_headers.push_str(line);
        forwarded_headers.push_str("\r\n");
    }
    forwarded_headers.push_str("Connection: close\r\n\r\n");

    let host_port = upstream_addr
        .strip_prefix("http://")
        .unwrap_or(upstream_addr);
    let Ok(mut upstream) = TcpStream::connect(host_port) else {
        return;
    };
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
    if upstream.write_all(forwarded_headers.as_bytes()).is_err()
        || upstream.write_all(body).is_err()
        || upstream.flush().is_err()
    {
        return;
    }

    let mut resp_buf = Vec::new();
    if upstream.read_to_end(&mut resp_buf).is_err() || resp_buf.is_empty() {
        return;
    }

    if is_intake_submit {
        intake_submit_requests.fetch_add(1, Ordering::SeqCst);
        if drop_next_intake_response.swap(false, Ordering::SeqCst) {
            assert!(
                resp_buf.starts_with(b"HTTP/1.1 200"),
                "expected real KetKeep to commit intake with HTTP 200 before dropping response, got: {}",
                String::from_utf8_lossy(&resp_buf[..resp_buf.len().min(200)])
            );
            dropped_after_commit.fetch_add(1, Ordering::SeqCst);
            drop(client);
            return;
        }
    }

    let _ = client.write_all(&resp_buf);
    let _ = client.flush();
}

#[test]
fn real_ketkeep_intake_lost_response_and_crash_restart_dedup_no_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");

    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("ketkeep"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    let m = &server.manager;
    m.create_or_update_org(
        "org",
        "Org",
        OrgCapabilityPolicy::new("org", CapabilityPolicy::operator_full()),
    )
    .unwrap();
    m.create_repo("org", "app", RepoCapabilityOverride::default())
        .unwrap();
    let direct_url = format!("{}/v1/repos/org/app", server.addr);

    let run_cli = |dir: &Path, home: &Path, token: &str, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(dir)
            .env("KET_HOME", home)
            .env("KET_REMOTE_TOKEN", token)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?} failed: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };

    let up_dir = root.join("src");
    let up_home = root.join("up-home");
    fs::create_dir_all(&up_dir).unwrap();
    fs::write(up_dir.join("app.py"), "def value():\n    return 1\n").unwrap();
    fs::write(up_dir.join("extra.py"), "def extra():\n    return 1\n").unwrap();
    run_cli(&up_dir, &up_home, "", &["init", "--actor", "up"]);
    let up_ws = KetWorkspaceServer::new_with_key_home(
        &up_dir,
        None,
        McpProfile::Full,
        Some(up_home),
    )
    .unwrap();
    let up_signer = up_ws.local_signer().unwrap();
    m.enroll_repo_actor(
        "org",
        "app",
        &up_signer.actor_id,
        &up_signer.public_key_b64,
        Some(CapabilityPolicy::operator_full()),
    )
    .unwrap();
    fs::write(
        root.join("up.json"),
        serde_json::to_vec(&up_signer.public_only()).unwrap(),
    )
    .unwrap();
    let up_token = m.issue_tenant_token("org", "app", "up", true).unwrap();
    remote::push_url(&up_ws, &direct_url, Some(&RemoteAuth::bearer(&up_token))).unwrap();
    drop(up_ws);

    let review_token = m
        .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
        .unwrap()
        .token;
    let outside_token = m.issue_tenant_token("org", "app", "outside", false).unwrap();

    let http: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut cfg_resp = http
        .post(format!("{direct_url}/intake/configure"))
        .header("Authorization", format!("Bearer {review_token}"))
        .send_json(json!({"grants": {"outside": ["prod"]}}))
        .unwrap();
    assert_eq!(cfg_resp.status().as_u16(), 200);
    let _ = cfg_resp.body_mut().read_to_string();

    let list_intake_items = || -> Vec<Value> {
        let mut resp = http
            .post(format!("{direct_url}/intake/list"))
            .header("Authorization", format!("Bearer {review_token}"))
            .send_json(json!({}))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.body_mut()
            .read_json::<Value>()
            .unwrap()
            .as_array()
            .unwrap()
            .clone()
    };

    let outside_home = root.join("outside-home");
    run_cli(
        root,
        &outside_home,
        &outside_token,
        &[
            "clone",
            &direct_url,
            "copy-outside",
            "--actor",
            "outside",
            "--trusted-key",
            "up.json",
        ],
    );
    let copy_dir = root.join("copy-outside");

    let proxy = IntakeFaultProxy::start(server.addr.clone(), "org", "app");
    let outside_key = {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &copy_dir,
            None,
            McpProfile::Full,
            Some(outside_home.clone()),
        )
        .unwrap();
        ws.remotes.insert(
            "origin".to_owned(),
            remote_config(proxy.repo_url.clone()).unwrap(),
        );
        ws.persist_all().unwrap();
        ws.local_signer().unwrap()
    };
    let local_store = resolve_local_store_identity(&copy_dir).unwrap();

    fs::write(copy_dir.join("app.py"), "def value():\n    return 2\n").unwrap();
    run_cli(&copy_dir, &outside_home, &outside_token, &["land"]);
    run_cli(
        &copy_dir,
        &outside_home,
        &outside_token,
        &["proposal", "create", "rates", "--base", "prod", "p_1_outside"],
    );
    let bundle1_path = root.join("bundle1.json");
    run_cli(
        &copy_dir,
        &outside_home,
        &outside_token,
        &[
            "proposal",
            "export",
            "rates",
            "--out",
            bundle1_path.to_str().unwrap(),
        ],
    );
    let bundle1 = fs::read_to_string(&bundle1_path).unwrap();

    let token_path = root.join("outside-token.txt");
    write_private_file(&token_path, &outside_token);

    let clock = Arc::new(SystemClock::new());
    let mut cfg1 = UserServiceConfig::new(&state_dir);
    cfg1.open_options.key_home_override = Some(outside_home.clone());
    cfg1.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg1.respect_env_offline = false;
    let svc1 = UserServiceServer::start(cfg1).unwrap();
    let client1 = connect_client(&state_dir, "cli-intake-1", "outside", clock.as_ref());
    let signer = CallerSigner::human(outside_key).unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;
    policy.poll_interval_ms = 100;
    client1
        .background_sync_enroll(
            &local_store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::TokenFile {
                    path: token_path,
                },
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        let st = client1
            .background_sync_status(
                &local_store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments.first().is_some_and(|e| {
            matches!(
                e.state,
                BackgroundSyncState::Active | BackgroundSyncState::Drifted
            ) && e.cursor.last_checked_at_unix.is_some()
        })
    }));

    proxy.drop_next_intake_response.store(true, Ordering::SeqCst);
    let first_attempt = client1
        .background_sync_queue_submission(
            &local_store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "prod".to_owned(),
                bundle: bundle1,
                publish_now: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(!first_attempt.submitted);
    assert_eq!(first_attempt.record.delivery, SubmissionDeliveryStatus::InFlight);
    assert_eq!(proxy.dropped_after_commit.load(Ordering::SeqCst), 1);
    assert_eq!(list_intake_items().len(), 1);

    assert!(wait_until(Duration::from_secs(6), || {
        let st = client1
            .background_sync_status(
                &local_store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.pending_submissions == 0 && e.submitted_submissions == 1)
    }));
    let items_after_lost_resp_retry = list_intake_items();
    assert_eq!(
        items_after_lost_resp_retry.len(),
        1,
        "lost-response retry must deduplicate on KetKeep with zero duplicate intake items: {items_after_lost_resp_retry:?}"
    );
    let slug1 = items_after_lost_resp_retry[0]["slug"].as_str().unwrap().to_owned();
    let persisted_after_1 = load_background_sync_state(&state_dir).unwrap();
    let sub1 = persisted_after_1
        .enrollments
        .values()
        .next()
        .unwrap()
        .submissions
        .get(&first_attempt.submission_id)
        .unwrap();
    assert!(
        matches!(
            &sub1.delivery,
            SubmissionDeliveryStatus::Submitted {
                remote_proposal_slug: Some(s),
                ..
            } if s == &slug1
        ),
        "expected recovered slug '{slug1}', got {:?}",
        sub1.delivery
    );

    fs::write(copy_dir.join("extra.py"), "def extra():\n    return 9\n").unwrap();
    run_cli(&copy_dir, &outside_home, &outside_token, &["land"]);
    run_cli(
        &copy_dir,
        &outside_home,
        &outside_token,
        &[
            "proposal",
            "create",
            "rates2",
            "--base",
            "prod",
            "p_1_outside",
            "p_2_outside",
        ],
    );
    let bundle2_path = root.join("bundle2.json");
    run_cli(
        &copy_dir,
        &outside_home,
        &outside_token,
        &[
            "proposal",
            "export",
            "rates2",
            "--out",
            bundle2_path.to_str().unwrap(),
        ],
    );
    let bundle2 = fs::read_to_string(&bundle2_path).unwrap();

    proxy.drop_next_intake_response.store(true, Ordering::SeqCst);
    let second_attempt = client1
        .background_sync_queue_submission(
            &local_store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "prod".to_owned(),
                bundle: bundle2,
                publish_now: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(!second_attempt.submitted);
    assert_eq!(second_attempt.record.delivery, SubmissionDeliveryStatus::InFlight);
    assert_eq!(proxy.dropped_after_commit.load(Ordering::SeqCst), 2);
    assert_eq!(list_intake_items().len(), 2);

    let _ = svc1.stop_intentionally(BoundedWaitPolicy::default()).unwrap();

    let persisted_crash = load_background_sync_state(&state_dir).unwrap();
    let crashed_sub2 = persisted_crash
        .enrollments
        .values()
        .next()
        .unwrap()
        .submissions
        .get(&second_attempt.submission_id)
        .unwrap();
    assert_eq!(crashed_sub2.delivery, SubmissionDeliveryStatus::InFlight);

    let submit_calls_at_crash = proxy.intake_submit_requests.load(Ordering::SeqCst);

    let mut cfg2 = UserServiceConfig::new(&state_dir);
    cfg2.open_options.key_home_override = Some(outside_home);
    cfg2.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg2.respect_env_offline = false;
    cfg2.offline = Some(true);
    let svc2 = UserServiceServer::start(cfg2).unwrap();
    let client2 = connect_client(&state_dir, "cli-intake-2", "outside", clock.as_ref());

    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        proxy.intake_submit_requests.load(Ordering::SeqCst),
        submit_calls_at_crash,
        "offline restart must not retry durable InFlight intake submission"
    );

    client2.control_set_background_sync_offline(false).unwrap();
    assert!(wait_until(Duration::from_secs(6), || {
        let st = client2
            .background_sync_status(
                &local_store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.pending_submissions == 0 && e.submitted_submissions == 2)
    }));

    let final_items = list_intake_items();
    assert_eq!(
        final_items.len(),
        2,
        "crash-restart recovery against KetKeep must deduplicate with zero duplicate intake items: {final_items:?}"
    );
    let persisted_final = load_background_sync_state(&state_dir).unwrap();
    let recovered_sub2 = persisted_final
        .enrollments
        .values()
        .next()
        .unwrap()
        .submissions
        .get(&second_attempt.submission_id)
        .unwrap();
    assert!(
        matches!(
            recovered_sub2.delivery,
            SubmissionDeliveryStatus::Submitted {
                remote_proposal_slug: Some(_),
                ..
            }
        ),
        "expected crashed InFlight submission to recover to Submitted, got {:?}",
        recovered_sub2.delivery
    );

    let _ = svc2.disable_and_release(BoundedWaitPolicy::default());
    drop(proxy);
    drop(server);
}
