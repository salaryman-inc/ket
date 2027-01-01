//! Deterministic concurrency and lock-contention tests for Issue #453:
//!
//! - `ket check` (`prepare_dry_check_human_lens` / `DetachedLensDryCheckJob`) captures an
//!   immutable revision-consistent snapshot under a brief `.ket/lock` and releases the lock
//!   before file ingestion, candidate planning, or slow verification runs.
//! - Authorization, revocation, restricted-module enforcement, stale-revision checks, and
//!   read-only workspace inspection are preserved.
//! - An active `KetHttpDaemon`'s background freshness poller does not contend on `.ket/lock`
//!   when `.ket/` is unchanged on disk, while still picking up external commits promptly.
//! - `KetHttpDaemon` and `UserServiceServer` release both `.ket/lock` and workspace mutexes
//!   before slow `dry_check`, `sync_worktree`, and `spawn_lens` work.
//! - Remote sync releases `.ket/lock` across remote I/O and signing callbacks, and revalidates
//!   the workspace `SnapshotToken` under lock before committing pulled history.

use ket_core::{
    CausalPatch, SemanticGraph, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::persistence::WorkspaceLock;
use ket_crypto::{sign_cert, sign_patch, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::remote::{
    push as remote_push, sync_target_with_signing_mode, sync_with_retries,
    ReconciledPatchSignContext, RemoteSyncSigner, SyncHeadSignContext, SyncSigningMode,
};
use ket_daemon::server::{
    DaemonClient, DaemonLensSpawnRequest, DaemonSyncWorktreeRequest, KetHttpDaemon, ManualClock,
};
use ket_daemon::service_ipc::{BoundedWaitPolicy, NegotiationOffer, ServiceModePolicy};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, DryCheckRequest,
    UserServiceBackend, UserServiceConfig, UserServiceServer,
};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, prepare_dry_check_human_lens, CandidateScopeMode,
    CommitRetryPolicy, KetWorkspaceServer, LensBinding, LensCheckOptions, McpProfile,
    PreparedLensDryCheck,
};
use ket_workspace_host::{CanonicalStoreId, LeaseKind, LocalOpenOptions};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn ok_verification() -> VerificationResult {
    VerificationResult {
        ok: true,
        type_errors: Vec::new(),
        witness_results: Vec::new(),
        timings: VerificationTimings::default(),
        sandbox: None,
    }
}

fn setup_repo(root: &Path, key_home: &Path, actor: &str) -> (ActorKeyPair, KetWorkspaceServer) {
    fs::create_dir_all(root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def price(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_mod.py"),
        "def secret_fn(x):\n    return x + 99\n",
    )
    .unwrap();
    let (_, _, key) = init_ket_workspace_in(root, actor, Some(key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    ws.persist_all().unwrap();
    (key, ws)
}

fn open_bound_lens(ws: &KetWorkspaceServer, dir: &Path) {
    let mut manifest =
        open_human_lens(&ws.registry, &ws.repo.graph, dir, &ws.repo.frontier_id()).unwrap();
    manifest.store_root = Some(ws.store_root.clone());
    manifest.source_dir = Some(ws.source_dir.clone());
    manifest.save(dir).unwrap();
}

fn signed_mcp_edit_price(ws: &mut KetWorkspaceServer, signer: &ActorKeyPair, value: i64) {
    let target = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "price")
        .expect("price node")
        .id
        .clone();
    let base_args = json!({
        "actorId": signer.actor_id,
        "nodeId": target,
        "code": format!("def price(x):\n    return x + {value}\n"),
        "intent": format!("set price +{value}"),
    });
    let mut prep_args = base_args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed: {prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = base_args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    let landed = ws.call_tool("ket_land", &commit_args).unwrap();
    assert_eq!(landed["ok"], true, "ket_land failed: {landed}");
}

#[test]
fn dry_check_releases_workspace_lock_during_slow_verification_and_allows_concurrent_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    let lens_dir = tmp.path().join("lens");

    let (alice_key, mut ws) = setup_repo(&root, &key_home, "alice");
    open_bound_lens(&ws, &lens_dir);
    fs::write(
        lens_dir.join("pricing.py"),
        "def price(x):\n    return x + 10\n",
    )
    .unwrap();

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    ws.set_custom_verifier_fingerprint("blocking-verifier-v1");
    ws.set_custom_verifier(Some(Arc::new(
        move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            ok_verification()
        },
    )));

    let options = LensCheckOptions {
        scope: CandidateScopeMode::Frontier,
        fresh: true,
        actor_id: Some("alice".to_owned()),
        ..LensCheckOptions::default()
    };
    let prepared = prepare_dry_check_human_lens(&lens_dir, &mut ws, &options).unwrap();
    let job = match prepared {
        PreparedLensDryCheck::Immediate(report) => {
            panic!("expected detached verification job, got immediate report: {report:?}");
        }
        PreparedLensDryCheck::NeedsVerification(job) => job,
    };

    // `.ket/lock` must ALREADY be released as soon as `prepare_dry_check_human_lens` returns.
    let pre_lock = WorkspaceLock::try_acquire(&root.join(".ket"))
        .unwrap()
        .expect("workspace lock must be released after snapshot capture");
    drop(pre_lock);

    let check_handle = thread::spawn(move || job.execute());

    // Deterministically wait until the slow verifier is actively running.
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("verifier should start");

    // While verification is blocked in flight, `.ket/lock` must be completely uncontended...
    let mid_lock = WorkspaceLock::try_acquire(&root.join(".ket"))
        .unwrap()
        .expect("workspace lock must NOT be held during slow verification");
    drop(mid_lock);

    // ...and an independent writer must be able to commit concurrently without blocking!
    let mut writer = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    writer.set_custom_verifier_fingerprint("fast-writer-v1");
    writer.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    signed_mcp_edit_price(&mut writer, &alice_key, 42);
    assert_eq!(writer.repo.frontier_id(), "F1");
    drop(writer);

    // Release the slow verifier and confirm `check` finishes cleanly on its captured F0 snapshot.
    release_tx.send(()).unwrap();
    let report = check_handle.join().unwrap().unwrap();
    assert!(report.ok, "detached check failed: {report:?}");
    assert_eq!(report.frontier, "F0");
    assert!(report.dry_run);
}

#[test]
fn dry_check_preserves_revocation_restricted_module_and_readonly_safety() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    let lens_dir = tmp.path().join("lens");

    let (alice_key, mut ws) = setup_repo(&root, &key_home, "alice");
    let bob_key = ActorKeyPair::generate("bob").unwrap();
    ws.enroll_actor(&bob_key.public_only(), ActorRole::Agent)
        .unwrap();
    let bob_cert = ws
        .issue_cert_by(
            &alice_key,
            None,
            &bob_key.public_only(),
            3600,
            vec!["*".to_owned()],
            CertScope {
                allowed_modules: vec!["pricing".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                allowed_tracks: vec![ws.default_landing_track()],
                can_land_lens: true,
                ..CertScope::default()
            },
        )
        .unwrap();
    open_bound_lens(&ws, &lens_dir);

    // 1. Restricted module edit must be rejected by detached preflight.
    fs::write(
        lens_dir.join("secret_mod.py"),
        "def secret_fn(x):\n    return x + 100\n",
    )
    .unwrap();
    let bob_opts = LensCheckOptions {
        scope: CandidateScopeMode::Frontier,
        fresh: true,
        actor_id: Some("bob".to_owned()),
        cert: Some(bob_cert),
        ..LensCheckOptions::default()
    };
    let report = match prepare_dry_check_human_lens(&lens_dir, &mut ws, &bob_opts).unwrap() {
        PreparedLensDryCheck::Immediate(r) => *r,
        PreparedLensDryCheck::NeedsVerification(job) => job.execute().unwrap(),
    };
    assert!(!report.ok);
    assert_eq!(report.status.as_deref(), Some("security_rejected"));
    assert!(report.policy_denial.is_some());

    // 2. Revoking bob must be caught immediately under the snapshot lock before any verifier runs.
    ws.revoke_actor("bob").unwrap();
    let verifier_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_clone = Arc::clone(&verifier_called);
    ws.set_custom_verifier_fingerprint("should-not-run");
    ws.set_custom_verifier(Some(Arc::new(move |_: &SemanticGraph, _: &[Witness]| {
        called_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        ok_verification()
    })));
    let revoked_prep = prepare_dry_check_human_lens(&lens_dir, &mut ws, &bob_opts).unwrap();
    match revoked_prep {
        PreparedLensDryCheck::Immediate(r) => {
            assert!(!r.ok);
            assert_eq!(r.status.as_deref(), Some("security_rejected"));
        }
        PreparedLensDryCheck::NeedsVerification(_) => {
            panic!("revoked actor must be rejected immediately under lock");
        }
    }
    assert!(
        !verifier_called.load(std::sync::atomic::Ordering::SeqCst),
        "verifier must not run for revoked actor"
    );

    // 3. Read-only workspace must execute `prepare_dry_check_human_lens` without acquiring `.ket/lock`.
    fs::write(
        lens_dir.join("secret_mod.py"),
        "def secret_fn(x):\n    return x + 99\n",
    )
    .unwrap();
    let held_lock = WorkspaceLock::acquire(&root.join(".ket")).unwrap();
    let mut ro_ws = KetWorkspaceServer::open_readonly(root, None).unwrap();
    ro_ws.set_custom_verifier_fingerprint("ro-ok");
    ro_ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    let ro_opts = LensCheckOptions {
        scope: CandidateScopeMode::Frontier,
        fresh: true,
        actor_id: Some("alice".to_owned()),
        ..LensCheckOptions::default()
    };
    let ro_report = match prepare_dry_check_human_lens(&lens_dir, &mut ro_ws, &ro_opts).unwrap() {
        PreparedLensDryCheck::Immediate(r) => *r,
        PreparedLensDryCheck::NeedsVerification(job) => job.execute().unwrap(),
    };
    assert!(ro_report.ok, "readonly check failed: {ro_report:?}");
    drop(held_lock);
}

#[test]
fn active_daemon_idle_poller_does_not_contend_on_workspace_lock_and_refreshes_on_change() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");

    let (alice_key, mut ws) = setup_repo(&root, &key_home, "alice");
    ws.set_custom_verifier_fingerprint("daemon-ok");
    ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));

    let daemon = KetHttpDaemon::start(Arc::new(std::sync::Mutex::new(ws)), 0).unwrap();
    let http_agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let get_snapshot = || -> serde_json::Value {
        http_agent
            .get(format!("{}/api/snapshot", daemon.addr))
            .header("Authorization", format!("Bearer {}", daemon.token()))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap()
    };

    // Hold `.ket/lock` across >2 background refresh ticks (500ms each) while workspace is unchanged.
    let held_lock = WorkspaceLock::acquire(&root.join(".ket")).unwrap();
    let start = Instant::now();
    for _ in 0..3 {
        let t0 = Instant::now();
        let snap = get_snapshot();
        assert_eq!(snap["status"]["frontier"], "F0");
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "daemon snapshot stalled for {:?} while .ket/lock was held",
            t0.elapsed()
        );
        thread::sleep(Duration::from_millis(400));
    }
    assert!(start.elapsed() >= Duration::from_millis(1_100));
    drop(held_lock);

    // Now commit externally via a second standalone workspace; daemon background poller must detect
    // the fingerprint change and advance its published snapshot to F1.
    let mut external = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    external.set_custom_verifier_fingerprint("ext-ok");
    external.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    signed_mcp_edit_price(&mut external, &alice_key, 77);
    drop(external);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed_f1 = false;
    while Instant::now() < deadline {
        let snap = get_snapshot();
        if snap["status"]["frontier"] == "F1" {
            observed_f1 = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        observed_f1,
        "daemon background poller failed to observe external commit to F1"
    );

    drop(daemon);
}

#[test]
fn active_daemon_sync_worktree_and_spawn_lens_validate_stale_revision_and_project_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    let lens_a = tmp.path().join("lens-a");
    let lens_spawned = tmp.path().join("lens-spawned");

    let (alice_key, mut ws) = setup_repo(&root, &key_home, "alice");
    open_bound_lens(&ws, &lens_a);
    ws.set_custom_verifier_fingerprint("daemon-sync-ok");
    ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));

    let daemon = KetHttpDaemon::start(Arc::new(std::sync::Mutex::new(ws)), 0).unwrap();
    let client = DaemonClient::discover(&root)
        .unwrap()
        .expect("live daemon descriptor");

    let ctx_before = client.workspace_context_typed().unwrap();

    // Advance workspace externally so `ctx_before.revision` becomes stale.
    let mut writer = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    writer.set_custom_verifier_fingerprint("writer-ok");
    writer.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    signed_mcp_edit_price(&mut writer, &alice_key, 123);
    drop(writer);

    // Stale expected_revision must fail closed before mutating the lens.
    let stale_err = client
        .sync_worktree_typed(&DaemonSyncWorktreeRequest {
            work_dir: lens_a.clone(),
            expected_revision: Some(ctx_before.revision),
            only_if_behind: false,
            refresh_conflicts: false,
            ensure_in_place: false,
        })
        .unwrap_err();
    assert!(
        stale_err.to_string().contains("Workspace advanced"),
        "expected stale revision rejection, got: {stale_err}"
    );

    // Fresh sync must succeed and update lens_a to F1.
    let ctx_after = client.workspace_context_typed().unwrap();
    assert_eq!(ctx_after.frontier, "F1");
    let sync_resp = client
        .sync_worktree_typed(&DaemonSyncWorktreeRequest {
            work_dir: lens_a.clone(),
            expected_revision: Some(ctx_after.revision.clone()),
            only_if_behind: false,
            refresh_conflicts: false,
            ensure_in_place: false,
        })
        .unwrap();
    assert_eq!(sync_resp.frontier, "F1");
    assert!(sync_resp.synced);
    assert!(fs::read_to_string(lens_a.join("pricing.py"))
        .unwrap()
        .contains("123"));

    // Spawn an agent lens scoped to module `pricing` through the active daemon.
    let agent_key = ActorKeyPair::generate("worker-1").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = sign_cert(
        &alice_key,
        ShortLivedCert {
            cert_id: alice_key.new_cert_id().unwrap(),
            actor_id: "worker-1".to_owned(),
            issuer_id: alice_key.actor_id.clone(),
            not_before: now,
            not_after: now + 3600,
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["pricing".to_owned()],
                allowed_read_modules: vec!["pricing".to_owned()],
                allowed_tracks: vec![ctx_after.default_landing_track],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let spawn_resp = client
        .spawn_lens_typed(&DaemonLensSpawnRequest {
            work_dir: lens_spawned.clone(),
            cert,
            issuer_public_key: alice_key.public_only(),
            issuer_cert: None,
            subject_public_key: agent_key.public_only(),
            ttl: 3600,
            binding: LensBinding {
                store_root: Some(root.clone()),
                source_dir: Some(root.clone()),
                actor_id: Some("worker-1".to_owned()),
                goal_id: None,
                session_id: None,
                metadata: std::collections::BTreeMap::new(),
                key_file: None,
                cert_file: None,
            },
        })
        .unwrap();
    assert_eq!(spawn_resp.base_frontier, "F1");
    assert!(spawn_resp.files >= 1);
    assert!(fs::read_to_string(lens_spawned.join("pricing.py"))
        .unwrap()
        .contains("123"));

    // `.ket/lock` must be released immediately after spawn_lens completes.
    let lock = WorkspaceLock::try_acquire(&root.join(".ket"))
        .unwrap()
        .expect("workspace lock must be free after spawn_lens");
    drop(lock);
    drop(daemon);
}

#[test]
fn user_service_dry_check_releases_workspace_lock_and_runtime_mutex() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    let state_dir = tmp.path().join("user-state");
    let lens_dir = tmp.path().join("lens");

    let (alice_key, ws) = setup_repo(&root, &key_home, "alice");
    open_bound_lens(&ws, &lens_dir);
    let store_id = resolve_local_store_identity(&root).unwrap();
    drop(ws);

    fs::write(
        lens_dir.join("pricing.py"),
        "def price(x):\n    return x + 55\n",
    )
    .unwrap();

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.auto_stop_legacy_daemons = false;
    cfg.open_options = LocalOpenOptions {
        key_home_override: Some(key_home.clone()),
        ..LocalOpenOptions::default()
    };
    let server = UserServiceServer::start(cfg).unwrap();

    let connect = |client_id: &str| match connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        "alice",
        &NegotiationOffer::default_v1(),
        clock.as_ref(),
        BoundedWaitPolicy {
            readiness_timeout_ms: 30_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected service backend"),
    };

    let client_check = connect("client-check");
    let client_status = connect("client-status");
    let caller = CallerSigner::human(alice_key).unwrap();

    // Warm workspace inside host and attach a deterministic blocking verifier.
    let _ = client_status
        .workspace_context(&store_id, &caller, clock.as_ref())
        .unwrap();

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    {
        let canonical = CanonicalStoreId::local(store_id.canonical_store_root.clone());
        let leased = server
            .host()
            .acquire_lease(
                &canonical,
                &LocalOpenOptions {
                    key_home_override: Some(key_home),
                    ..LocalOpenOptions::default()
                },
                LeaseKind::ReadSession,
                "attach-verifier",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.set_custom_verifier_fingerprint("service-blocking-v1");
                ws.set_custom_verifier(Some(Arc::new(
                    move |_graph: &SemanticGraph, _witnesses: &[Witness]| {
                        let _ = entered_tx.send(());
                        let _ = release_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10));
                        ok_verification()
                    },
                )));
                Ok(())
            })
            .unwrap();
    }

    let store_for_check = store_id.clone();
    let caller_for_check = caller.clone();
    let clock_for_check = Arc::clone(&clock);
    let lens_for_check = lens_dir;
    let check_handle = thread::spawn(move || {
        client_check.dry_check(
            &store_for_check,
            &caller_for_check,
            &DryCheckRequest {
                lens_dir: lens_for_check,
                against_frontier: true,
                fresh: true,
                actor_id: Some("alice".to_owned()),
                cert: None,
                goal_id: None,
                session_id: None,
                metadata: std::collections::BTreeMap::new(),
                target_track: None,
            },
            clock_for_check.as_ref(),
        )
    });

    // Deterministically wait until `OP_WORKSPACE_DRY_CHECK` is blocked inside verification.
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("service dry_check verifier should start");

    // 1. `.ket/lock` must NOT be held.
    let lock = WorkspaceLock::try_acquire(&root.join(".ket"))
        .unwrap()
        .expect("per-user service dry_check must NOT hold .ket/lock during verification");
    drop(lock);

    // 2. Concurrent request on the SAME workspace must complete immediately (workspace mutex NOT held).
    let t0 = Instant::now();
    let ctx = client_status
        .workspace_context(&store_id, &caller, clock.as_ref())
        .unwrap();
    assert_eq!(ctx.frontier, "F0");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "concurrent workspace_context stalled for {:?} while dry_check ran",
        t0.elapsed()
    );

    release_tx.send(()).unwrap();
    let report = check_handle.join().unwrap().unwrap();
    assert!(report.ok, "service dry_check failed: {report:?}");

    drop(server);
}

struct BlockingRemoteSigner {
    public_key: ActorKeyPair,
    private_key: ActorKeyPair,
    entered_tx: std::sync::Mutex<Option<mpsc::Sender<()>>>,
    release_rx: std::sync::Mutex<mpsc::Receiver<()>>,
}

impl RemoteSyncSigner for BlockingRemoteSigner {
    fn public_key(&self) -> &ActorKeyPair {
        &self.public_key
    }

    fn sign_http_pop(
        &self,
        _cert: &ShortLivedCert,
        _method: &str,
        _path_and_query: &str,
        _body_sha384: &str,
        _timestamp: u64,
        _nonce: &str,
    ) -> Result<String, String> {
        Err("not used for fs remote".into())
    }

    fn sign_sync_head(&self, ctx: &SyncHeadSignContext) -> Result<String, String> {
        let tx = self.entered_tx.lock().unwrap().take();
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
        let _ = self
            .release_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10));
        let payload = format!("ket-sync-v1:{}", ctx.manifest);
        self.private_key.sign_bytes(payload.as_bytes())
    }

    fn sign_reconciled_patch(&self, ctx: &ReconciledPatchSignContext) -> Result<String, String> {
        let mut patch = ctx.patch.clone();
        sign_patch(&mut patch, &self.private_key)
    }
}

#[test]
fn remote_sync_push_releases_workspace_lock_during_signing_callback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    let remote_dir = tmp.path().join("remote");
    fs::create_dir_all(&remote_dir).unwrap();

    let (alice_key, mut ws) = setup_repo(&root, &key_home, "alice");
    ws.set_custom_verifier_fingerprint("remote-push-ok");
    ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    signed_mcp_edit_price(&mut ws, &alice_key, 9);

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let signer = Arc::new(BlockingRemoteSigner {
        public_key: alice_key.public_only(),
        private_key: alice_key,
        entered_tx: std::sync::Mutex::new(Some(entered_tx)),
        release_rx: std::sync::Mutex::new(release_rx),
    });
    let remote_str = remote_dir.to_string_lossy().to_string();

    let push_handle = thread::spawn(move || {
        let mode = SyncSigningMode::ExternalOnly(Some(signer));
        sync_target_with_signing_mode(&mut ws, &remote_str, None, &mode, 3)
    });

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("sign_sync_head should fire");

    // `.ket/lock` MUST be released while remote signing/upload is in progress!
    let lock = WorkspaceLock::try_acquire(&root.join(".ket"))
        .unwrap()
        .expect("remote push must release .ket/lock before signing callback and upload");
    drop(lock);

    release_tx.send(()).unwrap();
    let transfer = push_handle.join().unwrap().unwrap();
    assert_eq!(transfer.frontier, "F1");
    assert!(remote_dir.join("HEAD").is_file());
}

#[test]
fn remote_sync_preserves_concurrent_local_commit_without_lost_update() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let key_home = tmp.path().join("key-home");
    let remote_dir = tmp.path().join("remote");
    fs::create_dir_all(&remote_dir).unwrap();

    // Seed repo_a and push genesis to remote.
    let (alice_key, mut ws_a) = setup_repo(&repo_a, &key_home, "alice");
    ws_a.set_custom_verifier_fingerprint("sync-a");
    ws_a.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    remote_push(&ws_a, &remote_dir).unwrap();

    // Clone repo_b from remote by copying genesis store + files so both share F0.
    fs::create_dir_all(&repo_b).unwrap();
    copy_dir_recursive(&repo_a, &repo_b);
    let mut ws_b = KetWorkspaceServer::new_with_key_home(
        &repo_b,
        None,
        McpProfile::Full,
        Some(key_home.clone()),
    )
    .unwrap();
    ws_b.set_custom_verifier_fingerprint("sync-b");
    ws_b.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));

    // repo_b modifies `secret_mod.py` and pushes F1 to remote.
    let secret_node = ws_b
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "secret_fn")
        .unwrap()
        .id
        .clone();
    let prep = ws_b
        .call_tool(
            "ket_land",
            &json!({
                "actorId": alice_key.actor_id,
                "nodeId": secret_node,
                "code": "def secret_fn(x):\n    return x + 500\n",
                "intent": "remote edit secret_fn",
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, &alice_key).unwrap();
    let landed = ws_b
        .call_tool(
            "ket_land",
            &json!({
                "actorId": alice_key.actor_id,
                "nodeId": secret_node,
                "code": "def secret_fn(x):\n    return x + 500\n",
                "intent": "remote edit secret_fn",
                "prepareOnly": false,
                "clientSignature": sig,
            }),
        )
        .unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    remote_push(&ws_b, &remote_dir).unwrap();

    // Independently, a second handle on repo_a commits a disjoint edit to `pricing.py`.
    let mut ws_a_writer = KetWorkspaceServer::new_with_key_home(
        &repo_a,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    ws_a_writer.set_custom_verifier_fingerprint("sync-a-writer");
    ws_a_writer.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        ok_verification()
    })));
    signed_mcp_edit_price(&mut ws_a_writer, &alice_key, 333);
    drop(ws_a_writer);

    // Syncing ws_a (which still had F0 in memory) must reload under lock, reconcile cleanly,
    // and preserve BOTH the concurrent local edit (+333) AND the remote edit (+500)!
    ws_a.set_commit_retry_policy(CommitRetryPolicy::default());
    let stats = sync_with_retries(&mut ws_a, &remote_dir, 4).unwrap();
    assert_eq!(stats.superpositions, 0);
    assert_eq!(stats.conflicts, 0);

    let price_body = ws_a
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "price")
        .unwrap()
        .body
        .clone();
    let secret_body = ws_a
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "secret_fn")
        .unwrap()
        .body
        .clone();
    assert!(price_body.contains("333"), "lost local edit: {price_body}");
    assert!(
        secret_body.contains("500"),
        "lost remote edit: {secret_body}"
    );
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path: PathBuf = dst.join(entry.file_name());
        if src_path.is_dir() {
            fs::create_dir_all(&dst_path).unwrap();
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}
