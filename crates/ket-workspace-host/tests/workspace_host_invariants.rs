//! Rigorous integration tests covering all acceptance criteria of `#407`:
//! canonical store identity, alias resolution without scanning, clone & first-access
//! discovery, single-flight concurrent open, activation failure & panic recovery,
//! lease protection across sessions/writes/verifications/subscriptions/persistence,
//! teardown-race freedom, scoped isolation & memory reclamation, disposable registry
//! loss/corruption/moves/deletions/disconnected volumes, and `#425` recovery parity.

use ket_core::WorkspaceCacheBudgets;
use ket_crypto::{ActorKeyPair, CapabilityPolicy};
use ket_workspace::workspace::maintenance::{
    backup_workspace, restore_workspace, verify_backup, BackupOptions, RestoreOptions,
};
use ket_workspace::{
    init_ket_workspace_with_options, land_human_lens_detailed, open_human_lens, remote,
    InitKeyMode, KetWorkspaceServer, LensBinding, McpProfile, WorkspaceHistoryApi,
};
use ket_workspace_host::{
    access_local_workspace, discover_local_store, CanonicalStoreId, DiscoveryTrigger,
    DisposableRegistry, HostError, HostEvictionPolicy, LeaseKind, LocalOpenHook, LocalOpenOptions,
    LocalWorkspaceHost, ManualClock, RegistryLoadStatus, StoreHealthStatus,
    WorkspaceLifecyclePolicy, WorkspaceResidencyState,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

fn init_python_repo(dir: &Path, actor_id: &str, module_body: &str) -> ActorKeyPair {
    fs::create_dir_all(dir.join("src").join("nested")).expect("create nested src");
    fs::write(dir.join("src").join("nested").join("mod.py"), module_body).expect("write mod.py");
    let key = ActorKeyPair::generate(actor_id).expect("generate actor key");
    init_ket_workspace_with_options(
        dir,
        Some(actor_id),
        None,
        &InitKeyMode::Login(Box::new(key.clone())),
        None,
    )
    .expect("init ket workspace");
    let ws = KetWorkspaceServer::new(dir, None, McpProfile::Full).expect("open initial ws");
    ws.persist_all().expect("persist initial genesis");
    drop(ws);
    key
}

const fn fast_test_policy(unload_secs: u64, pressure_secs: u64) -> HostEvictionPolicy {
    HostEvictionPolicy {
        workspace: WorkspaceLifecyclePolicy {
            foreground: false,
            idle_unload_after: Duration::from_secs(unload_secs),
            idle_exit_after: Duration::from_secs(600),
            pressure_unload_after: Duration::from_secs(pressure_secs),
            pressure_utilization_threshold: 0.85,
            pressure_live_bytes_threshold: None,
            min_residency_after_wake: Duration::from_secs(5),
            thrash_window: Duration::from_secs(60),
            max_unload_backoff: Duration::from_secs(120),
            mcp_session_grace: Duration::from_secs(15),
        },
        max_resident_workspaces: None,
        max_total_attributed_bytes: None,
        strict_resident_cap: false,
    }
}

fn commit_python_edit(repo_dir: &Path, signer: &ActorKeyPair, updated_body: &str) -> String {
    let mut ws = KetWorkspaceServer::new(repo_dir, None, McpProfile::Full).expect("open ws");
    let graph = ws.repo.graph.clone();
    let frontier = ws.repo.frontier_id();
    let _ = open_human_lens(&ws.registry, &graph, repo_dir, &frontier).expect("open human lens");
    fs::write(repo_dir.join("src").join("nested").join("mod.py"), updated_body)
        .expect("update mod.py");
    let report =
        land_human_lens_detailed(repo_dir, &mut ws, &signer.actor_id, "test edit")
            .expect("land edit");
    assert_eq!(report.frontier, "F1");
    ws.persist_all().expect("persist edit");
    ws.repo.frontier_id()
}

#[test]
fn alias_paths_resolve_to_one_canonical_identity_without_scanning() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let unreadable = tmp.path().join("unreadable-sibling");
    fs::create_dir_all(&unreadable).expect("create unreadable sibling");

    let _key_a = init_python_repo(&repo_a, "alice", "def alpha():\n    return 1\n");
    let _key_b = init_python_repo(&repo_b, "bob", "def beta():\n    return 2\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000))
            .expect("chmod 000 unreadable sibling");
    }

    let detached_lens = tmp.path().join("detached-lens");
    fs::create_dir_all(&detached_lens).expect("create detached lens");

    #[cfg(unix)]
    let (link_root, link_sub) = {
        let lr = tmp.path().join("link-repo-a");
        let ls = tmp.path().join("link-nested-a");
        std::os::unix::fs::symlink(&repo_a, &lr).expect("symlink root");
        std::os::unix::fs::symlink(repo_a.join("src").join("nested"), &ls)
            .expect("symlink nested");
        (lr, ls)
    };

    #[cfg(unix)]
    let lens_bound_root = link_root.clone();
    #[cfg(not(unix))]
    let lens_bound_root = repo_a.clone();

    let ws_a_init = KetWorkspaceServer::new(&repo_a, None, McpProfile::Full).expect("open repo-a");
    let mut manifest = open_human_lens(
        &ws_a_init.registry,
        &ws_a_init.repo.graph,
        &detached_lens,
        &ws_a_init.repo.frontier_id(),
    )
    .expect("open detached lens");
    drop(ws_a_init);
    manifest.apply_binding(LensBinding {
        store_root: Some(lens_bound_root),
        source_dir: Some(repo_a.clone()),
        actor_id: Some("alice".to_owned()),
        key_file: None,
        cert_file: None,
        goal_id: None,
        session_id: None,
        metadata: std::collections::BTreeMap::new(),
    });
    manifest
        .save(&detached_lens)
        .expect("save detached lens manifest");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let host = LocalWorkspaceHost::with_clock(
        fast_test_policy(60, 10),
        clock,
        DisposableRegistry::in_memory(),
    );
    let options = LocalOpenOptions::default();

    let mut alias_paths: Vec<PathBuf> = vec![
        repo_a.clone(),
        repo_a.join("src").join("nested").join(".."),
        repo_a.join("src").join("nested").join("mod.py"),
        repo_a.join(".ket").join("config.json"),
        detached_lens,
    ];
    #[cfg(unix)]
    {
        alias_paths.push(link_root);
        alias_paths.push(link_sub);
    }

    let mut canonical_ids = Vec::new();
    let mut workspace_ids = Vec::new();
    for path in &alias_paths {
        let (resolution, leased) = access_local_workspace(
            &host,
            path,
            &options,
            LeaseKind::ReadSession,
            "alias-test",
        )
        .expect("access via alias");
        assert!(
            !leased.runtime().has_caller_signing_keys(),
            "host must never retain private caller signing keys"
        );
        canonical_ids.push(resolution.store_id);
        workspace_ids.push(leased.runtime().workspace_id().to_owned());
    }

    let expected_store_id = CanonicalStoreId::local(fs::canonicalize(&repo_a).expect("canon"));
    for id in &canonical_ids {
        assert_eq!(id, &expected_store_id);
    }
    for ws_id in &workspace_ids {
        assert_eq!(ws_id, &workspace_ids[0]);
        assert!(ws_id.starts_with("ket-ws-v1:"));
    }

    assert_eq!(
        host.registered_count(),
        1,
        "sibling repo-b must NEVER be discovered via scanning"
    );
    let report = host.telemetry_report();
    assert_eq!(report.slots.len(), 1);
    assert_eq!(
        report.slots[0].open_count, 1,
        "all aliases must reuse the single canonical resident slot"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn first_access_and_clone_discovery_stay_cold_until_leased_and_never_scan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin_dir = tmp.path().join("origin-repo");
    let remote_dir = tmp.path().join("origin-remote");
    let sibling_dir = tmp.path().join("untouched-sibling");
    let cloned_dir = tmp.path().join("cloned-repo");

    let signer = init_python_repo(&origin_dir, "origin-alice", "def v():\n    return 1\n");
    let _ = init_python_repo(&sibling_dir, "sibling-bob", "def s():\n    return 0\n");
    let expected_frontier = commit_python_edit(&origin_dir, &signer, "def v():\n    return 42\n");
    assert_eq!(expected_frontier, "F1");

    let expected_merkle = {
        let origin_ws =
            KetWorkspaceServer::new(&origin_dir, None, McpProfile::Full).expect("origin");
        remote::push_target(&origin_ws, &remote_dir.display().to_string(), None)
            .expect("push origin to filesystem remote");
        origin_ws.repo.graph.merkle_root_hex()
    };

    fs::create_dir_all(&cloned_dir).expect("create clone dir");
    let clone_actor = ActorKeyPair::generate("clone-user").expect("clone actor");
    init_ket_workspace_with_options(
        &cloned_dir,
        Some("clone-user"),
        None,
        &InitKeyMode::Login(Box::new(clone_actor)),
        None,
    )
    .expect("init clone workspace");
    {
        let mut ws =
            KetWorkspaceServer::new(&cloned_dir, None, McpProfile::Full).expect("open clone ws");
        let published = remote::filesystem_public_keys(&remote_dir).expect("read public keys");
        for (actor_id, public_key_b64) in published {
            ws.keys.keys.insert(
                actor_id.clone(),
                ActorKeyPair {
                    actor_id,
                    algorithm: "ML-DSA-87".to_owned(),
                    public_key_b64,
                    private_key_b64: None,
                },
            );
        }
        remote::pull_target(&mut ws, &remote_dir.display().to_string(), None)
            .expect("pull from local filesystem remote");
        let graph = ws.repo.graph.clone();
        let fid = ws.repo.frontier_id();
        let mut manifest = open_human_lens(&ws.registry, &graph, &cloned_dir, &fid)
            .expect("materialize cloned lens");
        let canon = fs::canonicalize(&cloned_dir).expect("canon clone");
        manifest.store_root = Some(canon.clone());
        manifest.source_dir = Some(canon);
        manifest.save(&cloned_dir).expect("save clone manifest");
        ws.persist_all().expect("persist clone");
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let host = LocalWorkspaceHost::with_clock(
        fast_test_policy(30, 10),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
    );

    let clone_res = host
        .register_cloned_local(&cloned_dir)
        .expect("register cloned repo");
    assert_eq!(host.registered_count(), 1);
    assert_eq!(
        host.resident_count(),
        0,
        "clone discovery alone must keep repository cold with zero loaded graphs"
    );
    assert_eq!(
        host.residency_state(&clone_res.store_id),
        Some(WorkspaceResidencyState::Dormant)
    );
    let entry = host
        .registry_entry(&clone_res.store_id)
        .expect("clone registry entry");
    assert_eq!(entry.trigger, DiscoveryTrigger::Clone);
    assert_eq!(host.telemetry_report().total_attributed_live_bytes, 0);

    let (_, leased) = access_local_workspace(
        &host,
        &cloned_dir,
        &LocalOpenOptions::default(),
        LeaseKind::ReadSession,
        "first-op-after-clone",
    )
    .expect("open cloned repo on first operation");
    let (frontier, merkle) = leased
        .runtime()
        .with_workspace(|ws| Ok((ws.repo.frontier_id(), ws.repo.graph.merkle_root_hex())))
        .expect("read cloned frontier");
    assert_eq!(frontier, "F1");
    assert_eq!(merkle, expected_merkle);
    assert!(!leased.runtime().has_caller_signing_keys());
    assert_eq!(host.resident_count(), 1);
    assert!(host.telemetry_report().total_attributed_live_bytes > 0);

    leased.release();
    clock.advance(Duration::from_secs(35));
    let sweep = host.sweep_idle();
    assert_eq!(sweep.unloaded_stores.len(), 1);
    assert_eq!(host.resident_count(), 0);
    assert_eq!(host.telemetry_report().total_attributed_live_bytes, 0);
    assert_eq!(
        host.registered_count(),
        1,
        "untouched sibling must never be registered"
    );
}

#[test]
fn concurrent_opens_are_single_flight_and_distinct_repos_open_in_parallel() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let _ka = init_python_repo(&repo_a, "alice", "def a():\n    return 1\n");
    let _kb = init_python_repo(&repo_b, "bob", "def b():\n    return 2\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let host = Arc::new(LocalWorkspaceHost::with_clock(
        fast_test_policy(60, 10),
        clock,
        DisposableRegistry::in_memory(),
    ));

    let open_calls = Arc::new(AtomicUsize::new(0));
    let open_calls_hook = Arc::clone(&open_calls);
    let slow_hook: LocalOpenHook = Arc::new(move |root, opts| {
        open_calls_hook.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(60));
        KetWorkspaceServer::open_hosted(root, None, opts.profile).map_err(|message| {
            HostError::ActivationFailed {
                store_key: root.display().to_string(),
                message,
            }
        })
    });
    let options = LocalOpenOptions::default().with_open_hook(slow_hook);

    let thread_count = 8;
    let start_barrier = Arc::new(Barrier::new(thread_count));
    let mut handles = Vec::new();
    for idx in 0..thread_count {
        let host = Arc::clone(&host);
        let options = options.clone();
        let barrier = Arc::clone(&start_barrier);
        let target = if idx % 2 == 0 {
            repo_a.clone()
        } else {
            repo_a.join("src").join("nested")
        };
        handles.push(thread::spawn(move || {
            barrier.wait();
            let (_res, leased) = access_local_workspace(
                &host,
                &target,
                &options,
                LeaseKind::ReadSession,
                format!("caller-{idx}"),
            )
            .expect("concurrent single-flight open");
            let ws_id = leased.runtime().workspace_id().to_owned();
            thread::sleep(Duration::from_millis(30));
            (ws_id, leased)
        }));
    }

    let mut held = Vec::new();
    for h in handles {
        held.push(h.join().expect("thread join"));
    }
    assert_eq!(
        open_calls.load(Ordering::SeqCst),
        1,
        "8 concurrent callers must share exactly ONE single-flight open"
    );
    let report = host.telemetry_report();
    assert_eq!(report.total_active_leases, thread_count);
    drop(held);

    let res_a = discover_local_store(&repo_a).expect("discover a");
    host.try_unload(&res_a.store_id)
        .expect("unload repo-a after leases drop");

    let parallel_barrier = Arc::new(Barrier::new(2));
    let pb_hook = Arc::clone(&parallel_barrier);
    let parallel_hook: LocalOpenHook = Arc::new(move |root, opts| {
        pb_hook.wait();
        KetWorkspaceServer::open_hosted(root, None, opts.profile).map_err(|message| {
            HostError::ActivationFailed {
                store_key: root.display().to_string(),
                message,
            }
        })
    });
    let parallel_opts = LocalOpenOptions::default().with_open_hook(parallel_hook);

    let h1 = {
        let host = Arc::clone(&host);
        let opts = parallel_opts.clone();
        let path = repo_a;
        thread::spawn(move || {
            access_local_workspace(&host, &path, &opts, LeaseKind::ReadSession, "par-a")
                .expect("parallel open a")
                .1
                .runtime()
                .workspace_id()
                .to_owned()
        })
    };
    let h2 = {
        let host = Arc::clone(&host);
        let opts = parallel_opts;
        let path = repo_b;
        thread::spawn(move || {
            access_local_workspace(&host, &path, &opts, LeaseKind::ReadSession, "par-b")
                .expect("parallel open b")
                .1
                .runtime()
                .workspace_id()
                .to_owned()
        })
    };

    let ws_a = h1.join().expect("join parallel a");
    let ws_b = h2.join().expect("join parallel b");
    assert_ne!(ws_a, ws_b);
    assert_eq!(host.resident_count(), 2);
}

#[test]
fn activation_failure_and_panic_recover_cleanly_for_subsequent_opens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let _key = init_python_repo(&repo, "alice", "def f():\n    return 7\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let host = Arc::new(LocalWorkspaceHost::with_clock(
        fast_test_policy(60, 10),
        clock,
        DisposableRegistry::in_memory(),
    ));

    let fail_calls = Arc::new(AtomicUsize::new(0));
    let fail_calls_hook = Arc::clone(&fail_calls);
    let failing_hook: LocalOpenHook = Arc::new(move |root, _opts| {
        fail_calls_hook.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(40));
        Err(HostError::ActivationFailed {
            store_key: root.display().to_string(),
            message: "simulated transient disk error".to_owned(),
        })
    });
    let fail_opts = LocalOpenOptions::default().with_open_hook(failing_hook);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for i in 0..4 {
        let host = Arc::clone(&host);
        let repo = repo.clone();
        let opts = fail_opts.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            access_local_workspace(&host, &repo, &opts, LeaseKind::ReadSession, format!("w-{i}"))
        }));
    }
    for h in handles {
        let err = h
            .join()
            .expect("join fail thread")
            .expect_err("open must fail");
        assert!(matches!(err, HostError::ActivationFailed { .. }));
    }
    assert_eq!(
        fail_calls.load(Ordering::SeqCst),
        1,
        "failed single-flight open must only invoke opener once"
    );
    assert_eq!(host.resident_count(), 0);
    let report = host.telemetry_report();
    assert_eq!(report.slots[0].failed_open_count, 1);
    assert_eq!(report.slots[0].state, WorkspaceResidencyState::Dormant);

    let (res, leased) = access_local_workspace(
        &host,
        &repo,
        &LocalOpenOptions::default(),
        LeaseKind::ReadSession,
        "retry-after-err",
    )
    .expect("subsequent retry must succeed");
    assert_eq!(host.resident_count(), 1);
    leased.release();
    host.try_unload(&res.store_id)
        .expect("unload before panic test");

    let panic_hook: LocalOpenHook = Arc::new(|_root, _opts| {
        thread::sleep(Duration::from_millis(40));
        panic!("simulated opener panic");
    });
    let panic_opts = LocalOpenOptions::default().with_open_hook(panic_hook);
    let p_barrier = Arc::new(Barrier::new(2));
    let t1 = {
        let host = Arc::clone(&host);
        let repo = repo.clone();
        let opts = panic_opts.clone();
        let b = Arc::clone(&p_barrier);
        thread::spawn(move || {
            b.wait();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                access_local_workspace(&host, &repo, &opts, LeaseKind::ReadSession, "p1")
            }))
        })
    };
    let t2 = {
        let host = Arc::clone(&host);
        let repo = repo.clone();
        let opts = panic_opts;
        let b = Arc::clone(&p_barrier);
        thread::spawn(move || {
            b.wait();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                access_local_workspace(&host, &repo, &opts, LeaseKind::ReadSession, "p2")
            }))
        })
    };
    let r1 = t1.join().expect("join t1");
    let r2 = t2.join().expect("join t2");
    assert!(
        r1.is_err() || r2.is_err(),
        "opener thread must unwind on panic"
    );
    assert!(
        matches!(r1, Ok(Err(HostError::ActivationFailed { .. })))
            || matches!(r2, Ok(Err(HostError::ActivationFailed { .. }))),
        "waiter thread must wake cleanly with ActivationFailed instead of deadlocking"
    );

    assert_eq!(
        host.residency_state(&res.store_id),
        Some(WorkspaceResidencyState::Dormant)
    );
    let (_res2, recovered) = access_local_workspace(
        &host,
        &repo,
        &LocalOpenOptions::default(),
        LeaseKind::ReadSession,
        "recover-after-panic",
    )
    .expect("retry after panic must recover cleanly");
    assert_eq!(host.resident_count(), 1);
    recovered.release();
}

#[test]
fn leases_protect_sessions_writes_verifications_subscriptions_and_persistence_from_eviction() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("protected-repo");
    let _key = init_python_repo(&repo, "alice", "def protected():\n    return 99\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let host = LocalWorkspaceHost::with_clock(
        fast_test_policy(20, 5),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
    );

    let (res, session_lease) = access_local_workspace(
        &host,
        &repo,
        &LocalOpenOptions::default(),
        LeaseKind::ReadSession,
        "mcp-session",
    )
    .expect("open repo");

    clock.advance(Duration::from_secs(60));
    let sweep = host.sweep_idle();
    assert!(sweep.unloaded_stores.is_empty());
    assert!(
        sweep
            .blocked_stores
            .get(&res.store_id.as_key())
            .is_some_and(|reasons| reasons.iter().any(|r| r == "active_read_sessions"))
    );

    let write_guard = session_lease.acquire_additional_lease(LeaseKind::WriteOperation, "land");
    let verify_guard =
        session_lease.acquire_additional_lease(LeaseKind::VerificationJob, "loop1-check");
    let sub = session_lease
        .scope()
        .subscriptions()
        .subscribe("client-1", vec!["frontier.advanced".to_owned()]);
    let sub_id = sub.subscription_id;
    let store_id = res.store_id;

    session_lease.release();
    let err = host
        .try_unload(&store_id)
        .expect_err("write + verify + sub must block unload");
    assert!(matches!(
        err,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_writes")
                && reasons.iter().any(|r| r == "active_verification_jobs")
                && reasons.iter().any(|r| r == "scoped_subscriptions")
    ));

    write_guard.release();
    let err = host
        .try_unload(&store_id)
        .expect_err("verify + sub must still block unload");
    assert!(matches!(
        err,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_verification_jobs")
    ));

    verify_guard.release();
    let err = host
        .try_unload(&store_id)
        .expect_err("active scoped subscription must block unload");
    assert!(matches!(
        err,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "scoped_subscriptions")
    ));

    let reopened = host
        .acquire_lease(
            &store_id,
            &LocalOpenOptions::default(),
            LeaseKind::ReadSession,
            "unsubscribe",
        )
        .expect("reuse resident");
    assert!(reopened.scope().subscriptions().unsubscribe(sub_id));
    reopened.release();

    let advisory_lease = vec![ket_workspace::advisory::Lease {
        path: "src/nested/mod.py".to_owned(),
        holder: "alice".to_owned(),
        expires_at: 1_700_000_200,
    }];
    fs::write(
        repo.join(".ket").join("advisory.json"),
        serde_json::to_vec(&advisory_lease).expect("encode advisory"),
    )
    .expect("write advisory");
    let err = host
        .try_unload(&store_id)
        .expect_err("unexpired advisory lease must block unload");
    assert!(matches!(
        err,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_advisory_leases")
    ));

    clock.advance(Duration::from_secs(300));
    let pending_tx_path = repo.join(".ket").join("transaction.json");
    fs::write(&pending_tx_path, b"{}").expect("simulate pending transaction journal");
    let err = host
        .try_unload(&store_id)
        .expect_err("pending transaction journal must block unload");
    assert!(matches!(
        err,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "pending_transaction")
    ));
    fs::remove_file(&pending_tx_path).expect("clear simulated tx");

    let sweep = host.sweep_idle();
    assert_eq!(sweep.unloaded_stores, vec![store_id.as_key()]);
    assert_eq!(host.resident_count(), 0);
    assert_eq!(host.telemetry_report().total_attributed_live_bytes, 0);
}

#[test]
fn teardown_races_never_evict_active_lease_or_hand_out_unloaded_handle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("race-repo");
    let _key = init_python_repo(&repo, "alice", "def race():\n    return 1\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let host = Arc::new(LocalWorkspaceHost::with_clock(
        fast_test_policy(1, 1),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
    ));
    let res = host
        .discover_and_register_local(&repo, DiscoveryTrigger::FirstAccess)
        .expect("discover race repo");
    let store_id = res.store_id;
    let options = LocalOpenOptions::default();

    let stop = Arc::new(AtomicBool::new(false));
    let active_workers = Arc::new(AtomicUsize::new(0));
    let illegal_eviction = Arc::new(AtomicBool::new(false));

    let mut worker_threads = Vec::new();
    for worker_idx in 0..4 {
        let host = Arc::clone(&host);
        let store_id = store_id.clone();
        let options = options.clone();
        let active_workers = Arc::clone(&active_workers);
        worker_threads.push(thread::spawn(move || {
            for iter in 0..35 {
                let kind = match (worker_idx + iter) % 3 {
                    0 => LeaseKind::ReadSession,
                    1 => LeaseKind::WriteOperation,
                    _ => LeaseKind::VerificationJob,
                };
                let leased = host
                    .acquire_lease(&store_id, &options, kind, format!("w-{worker_idx}-{iter}"))
                    .expect("acquire lease during teardown race");
                active_workers.fetch_add(1, Ordering::SeqCst);
                let frontier = leased
                    .runtime()
                    .with_workspace(|ws| Ok(ws.repo.frontier_id()))
                    .expect("read frontier under active lease");
                assert_eq!(frontier, "F0");
                assert!(host.is_resident(&store_id));
                thread::yield_now();
                active_workers.fetch_sub(1, Ordering::SeqCst);
                leased.release();
            }
        }));
    }

    let mut evictor_threads = Vec::new();
    for _ in 0..2 {
        let host = Arc::clone(&host);
        let store_id = store_id.clone();
        let stop = Arc::clone(&stop);
        let active_workers = Arc::clone(&active_workers);
        let illegal_eviction = Arc::clone(&illegal_eviction);
        let clock = Arc::clone(&clock);
        evictor_threads.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                clock.advance(Duration::from_secs(2));
                if host.try_unload(&store_id).is_ok()
                    && !host.is_resident(&store_id)
                    && active_workers.load(Ordering::SeqCst) > 0
                    && host
                        .telemetry_report()
                        .slots
                        .iter()
                        .any(|s| s.store_id == store_id && s.leases.total > 0)
                {
                    illegal_eviction.store(true, Ordering::SeqCst);
                }
                let _ = host.sweep_idle();
                thread::yield_now();
            }
        }));
    }

    for w in worker_threads {
        w.join().expect("worker join");
    }
    stop.store(true, Ordering::Relaxed);
    for e in evictor_threads {
        e.join().expect("evictor join");
    }

    assert!(!illegal_eviction.load(Ordering::SeqCst));
    host.try_unload(&store_id)
        .expect("final unload succeeds once all workers release");
    assert_eq!(host.resident_count(), 0);
}

#[test]
fn scoped_isolation_keeps_keys_policies_subscriptions_and_caches_separate_and_reclaims_memory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_alpha = tmp.path().join("alpha");
    let repo_beta = tmp.path().join("beta");
    let repo_gamma = tmp.path().join("gamma");

    let key_alpha = init_python_repo(&repo_alpha, "alpha-actor", "def alpha():\n    return 1\n");
    let key_beta = init_python_repo(&repo_beta, "beta-actor", "def beta():\n    return 2\n");
    let _key_gamma = init_python_repo(&repo_gamma, "gamma-actor", "def gamma():\n    return 3\n");

    {
        let mut ws_a =
            KetWorkspaceServer::new(&repo_alpha, None, McpProfile::Full).expect("open alpha");
        ws_a.policies.insert(
            "alpha-actor".to_owned(),
            CapabilityPolicy {
                allowed_read_modules: vec!["src/alpha/**".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws_a.persist_all().expect("persist alpha policy");
    }
    {
        let mut ws_b =
            KetWorkspaceServer::new(&repo_beta, None, McpProfile::Full).expect("open beta");
        ws_b.policies.insert(
            "beta-actor".to_owned(),
            CapabilityPolicy {
                allowed_read_modules: vec!["src/beta/**".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws_b.persist_all().expect("persist beta policy");
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = fast_test_policy(60, 10).with_max_resident_workspaces(Some(2));
    let host = LocalWorkspaceHost::with_clock(
        policy,
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
    );
    let opts = LocalOpenOptions::default().with_cache_budgets(WorkspaceCacheBudgets::default());

    let (res_a, lease_a) =
        access_local_workspace(&host, &repo_alpha, &opts, LeaseKind::ReadSession, "alpha")
            .expect("open alpha");
    clock.advance(Duration::from_secs(1));
    let (res_b, lease_b) =
        access_local_workspace(&host, &repo_beta, &opts, LeaseKind::ReadSession, "beta")
            .expect("open beta");

    let keys_a = lease_a.scope().keys_snapshot();
    let keys_b = lease_b.scope().keys_snapshot();
    assert_eq!(
        keys_a.get_public_key("alpha-actor"),
        Some(key_alpha.public_key_b64.as_str())
    );
    assert!(keys_a.get_public_key("beta-actor").is_none());
    assert_eq!(
        keys_b.get_public_key("beta-actor"),
        Some(key_beta.public_key_b64.as_str())
    );
    assert!(keys_b.get_public_key("alpha-actor").is_none());

    let pol_a = lease_a.scope().policies_snapshot();
    let pol_b = lease_b.scope().policies_snapshot();
    assert!(pol_a.policy_for_actor("alpha-actor").is_some());
    assert!(pol_a.policy_for_actor("beta-actor").is_none());
    assert!(pol_b.policy_for_actor("beta-actor").is_some());
    assert!(pol_b.policy_for_actor("alpha-actor").is_none());

    let sub_a = lease_a
        .scope()
        .subscriptions()
        .subscribe("sub-a", vec!["frontier.advanced".to_owned()]);
    let sub_b = lease_b
        .scope()
        .subscriptions()
        .subscribe("sub-b", vec!["frontier.advanced".to_owned()]);
    lease_a
        .scope()
        .subscriptions()
        .publish("frontier.advanced", json!({"repo": "alpha"}));
    assert_eq!(
        lease_a
            .scope()
            .subscriptions()
            .poll(sub_a.subscription_id)
            .expect("poll a")
            .len(),
        1
    );
    assert!(
        lease_b
            .scope()
            .subscriptions()
            .poll(sub_b.subscription_id)
            .expect("poll b")
            .is_empty(),
        "events published on alpha must NEVER leak to beta subscribers"
    );
    assert!(lease_a.scope().subscriptions().unsubscribe(sub_a.subscription_id));
    assert!(lease_b.scope().subscriptions().unsubscribe(sub_b.subscription_id));

    lease_a
        .scope()
        .cache()
        .insert("shared-key", vec![0xAA; 4096]);
    assert!(lease_a.scope().cache().get("shared-key").is_some());
    assert!(
        lease_b.scope().cache().get("shared-key").is_none(),
        "cache entries in alpha must NEVER be visible in beta"
    );
    assert!(lease_a.scope().cache().resident_bytes() >= 4096);

    lease_a.release();
    clock.advance(Duration::from_secs(2));

    let (_res_g, lease_g) =
        access_local_workspace(&host, &repo_gamma, &opts, LeaseKind::ReadSession, "gamma")
            .expect("open gamma under max_resident_workspaces=2");

    assert!(
        !host.is_resident(&res_a.store_id),
        "LRU unprotected alpha must be evicted when gamma opens under cap=2"
    );
    assert!(
        host.is_resident(&res_b.store_id),
        "leased beta must stay protected from LRU capacity eviction"
    );
    assert_eq!(host.resident_count(), 2);

    let report = host.telemetry_report();
    let slot_a = report
        .slots
        .iter()
        .find(|s| s.store_id == res_a.store_id)
        .expect("slot alpha");
    assert_eq!(slot_a.attributed_live_bytes, 0);
    assert_eq!(slot_a.scoped_cache_bytes, 0);
    assert_eq!(slot_a.unload_count, 1);

    lease_b.release();
    lease_g.release();
    let retired = host.shutdown();
    let _ = retired;
    assert_eq!(host.resident_count(), 0);
    assert_eq!(host.telemetry_report().total_attributed_live_bytes, 0);
    assert_eq!(host.telemetry_report().total_scoped_cache_bytes, 0);
    assert!(matches!(
        access_local_workspace(&host, &repo_alpha, &opts, LeaseKind::ReadSession, "post-stop"),
        Err(HostError::ShuttingDown)
    ));
}

#[test]
fn disposable_registry_handles_loss_corruption_moves_deletion_replacement_and_disconnected_volumes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry_path = tmp.path().join("state").join("workspace-registry.json");
    let repo_dir = tmp.path().join("workspace-one");
    let moved_dir = tmp.path().join("workspace-one-moved");
    let mount_dir = tmp.path().join("removable-mount");

    let key = init_python_repo(&repo_dir, "alice", "def one():\n    return 1\n");
    let _ = commit_python_edit(&repo_dir, &key, "def one():\n    return 11\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let opts = LocalOpenOptions::default();

    let (orig_store_id, orig_ws_id) = {
        let host = LocalWorkspaceHost::with_registry_path(
            fast_test_policy(60, 10),
            Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
            &registry_path,
        );
        assert_eq!(
            host.registry_load_status(),
            RegistryLoadStatus::MissingStartedEmpty
        );
        let (res, leased) =
            access_local_workspace(&host, &repo_dir, &opts, LeaseKind::ReadSession, "init")
                .expect("initial open");
        let ws_id = leased.runtime().workspace_id().to_owned();
        assert_eq!(
            host.resolve_workspace_id(&ws_id).expect("resolve by ws id"),
            Some(res.store_id.clone())
        );
        leased.release();
        (res.store_id, ws_id)
    };

    let persisted_text = fs::read_to_string(&registry_path).expect("read registry json");
    assert!(
        !persisted_text.contains(key.private_key_b64.as_deref().unwrap_or("NONE")),
        "disposable registry must NEVER persist private signing keys"
    );
    assert!(
        !persisted_text.contains("def one()"),
        "disposable registry must NEVER persist source content"
    );

    fs::remove_file(&registry_path).expect("delete disposable registry");
    {
        let host = LocalWorkspaceHost::with_registry_path(
            fast_test_policy(60, 10),
            Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
            &registry_path,
        );
        assert_eq!(
            host.registry_load_status(),
            RegistryLoadStatus::MissingStartedEmpty
        );
        assert_eq!(host.registered_count(), 0);
        let (res, leased) =
            access_local_workspace(&host, &repo_dir, &opts, LeaseKind::ReadSession, "rediscover")
                .expect("rediscover after registry deletion");
        assert_eq!(res.store_id, orig_store_id);
        assert_eq!(leased.runtime().workspace_id(), orig_ws_id);
        leased.release();
    }

    fs::write(&registry_path, b"{truncated corrupt json").expect("corrupt registry");
    {
        let host = LocalWorkspaceHost::with_registry_path(
            fast_test_policy(60, 10),
            Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
            &registry_path,
        );
        assert_eq!(
            host.registry_load_status(),
            RegistryLoadStatus::CorruptResetEmpty
        );
        let (_res, leased) = access_local_workspace(
            &host,
            &repo_dir,
            &opts,
            LeaseKind::ReadSession,
            "recover-corrupt",
        )
        .expect("rediscover after registry corruption");
        assert_eq!(leased.runtime().workspace_id(), orig_ws_id);
        leased.release();
    }

    let host = LocalWorkspaceHost::with_registry_path(
        fast_test_policy(60, 10),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        &registry_path,
    );
    assert_eq!(host.registry_load_status(), RegistryLoadStatus::Loaded);

    fs::rename(&repo_dir, &moved_dir).expect("move repository");
    assert!(matches!(
        access_local_workspace(&host, &repo_dir, &opts, LeaseKind::ReadSession, "old-path"),
        Err(HostError::StoreUnavailable { .. })
    ));
    assert!(
        host.registry_entry(&orig_store_id).is_none(),
        "stale cold entry at old moved path must be pruned on demand"
    );

    let (moved_res, moved_lease) =
        access_local_workspace(&host, &moved_dir, &opts, LeaseKind::ReadSession, "new-path")
            .expect("open moved repository");
    assert_eq!(moved_lease.runtime().workspace_id(), orig_ws_id);
    assert_eq!(
        moved_lease
            .runtime()
            .with_workspace(|ws| Ok(ws.repo.frontier_id()))
            .expect("moved frontier"),
        "F1"
    );
    moved_lease.release();
    host.try_unload(&moved_res.store_id)
        .expect("unload moved repo");

    let _mount_key = init_python_repo(&mount_dir, "mount-actor", "def m():\n    return 5\n");
    let (mount_res, mount_lease) =
        access_local_workspace(&host, &mount_dir, &opts, LeaseKind::ReadSession, "mounted")
            .expect("open mounted repo");
    let mount_ws_id = mount_lease.runtime().workspace_id().to_owned();
    mount_lease.release();

    let parked_volume = tmp.path().join("unmounted-volume-backup");
    fs::rename(&mount_dir, &parked_volume).expect("detach volume");
    fs::create_dir_all(&mount_dir).expect("simulate empty mountpoint directory");

    assert!(matches!(
        host.acquire_lease(&mount_res.store_id, &opts, LeaseKind::ReadSession, "disconnected"),
        Err(HostError::StoreUnavailable { .. })
    ));
    assert!(
        !mount_dir.join(".ket").exists(),
        "host must NEVER create .ket/ inside an empty disconnected mountpoint"
    );

    fs::remove_dir(&mount_dir).expect("remove empty mountpoint");
    fs::rename(&parked_volume, &mount_dir).expect("reconnect volume");
    let (_reconnected_res, reconnected_lease) =
        access_local_workspace(&host, &mount_dir, &opts, LeaseKind::ReadSession, "reconnected")
            .expect("reopen reconnected volume");
    assert_eq!(reconnected_lease.runtime().workspace_id(), mount_ws_id);
    reconnected_lease.release();

    fs::remove_dir_all(&mount_dir).expect("delete repo at mount_dir");
    let _replacement_key = init_python_repo(
        &mount_dir,
        "replacement-actor",
        "def brand_new_repo():\n    return 999\n",
    );
    let health = host
        .reconcile_store_health(&mount_res.store_id)
        .expect("reconcile replaced repo");
    assert!(matches!(
        health,
        StoreHealthStatus::Replaced { reloaded: true, .. }
    ));

    let (_replaced_res, replaced_lease) =
        access_local_workspace(&host, &mount_dir, &opts, LeaseKind::ReadSession, "replaced")
            .expect("open replacement repo");
    assert_ne!(
        replaced_lease.runtime().workspace_id(),
        mount_ws_id,
        "replaced directory must expose the new repository's genesis identity"
    );
    replaced_lease.release();
}

#[test]
fn portable_recovery_with_issue_425_without_registry_or_derived_caches() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry_path = tmp.path().join("disposable-registry.json");
    let repo_dir = tmp.path().join("portable-repo");
    let backup_dir = tmp.path().join("portable-backup");
    let restored_dir = tmp.path().join("clean-machine-restored");

    let signer = init_python_repo(&repo_dir, "portable-alice", "def calc():\n    return 10\n");
    let _ = commit_python_edit(&repo_dir, &signer, "def calc():\n    return 20\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let opts = LocalOpenOptions::default();

    let (orig_ws_id, orig_frontier, orig_merkle, orig_f0_merkle, orig_log_len) = {
        let host = LocalWorkspaceHost::with_registry_path(
            fast_test_policy(60, 10),
            Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
            &registry_path,
        );
        let (_res, leased) =
            access_local_workspace(&host, &repo_dir, &opts, LeaseKind::ReadSession, "baseline")
                .expect("open baseline");
        let summary = leased
            .runtime()
            .with_workspace(|ws| {
                let f0 = ws
                    .replay_frontier_graph("F0")?
                    .expect("F0 graph")
                    .merkle_root_hex();
                let log_len = ws.committed_log_entries()?.len();
                Ok((
                    ws.workspace_id(),
                    ws.repo.frontier_id(),
                    ws.repo.graph.merkle_root_hex(),
                    f0,
                    log_len,
                ))
            })
            .expect("capture baseline");
        leased.release();
        summary
    };

    let backup_report =
        backup_workspace(&repo_dir, &backup_dir, &BackupOptions::default()).expect("425 backup");
    assert_eq!(backup_report.manifest.workspace_id, orig_ws_id);
    assert!(!backup_report.manifest.contains_secrets);
    let verified = verify_backup(&backup_dir, None).expect("425 verify backup");
    assert_eq!(verified.merkle_root_hex, orig_merkle);

    fs::remove_file(&registry_path).expect("destroy disposable registry");
    for derived in [
        "graph",
        "search",
        "witness-index.bin",
        "checkpoints/latest.pack",
        "checkpoints/latest.prefix",
    ] {
        let path = repo_dir.join(".ket").join(derived);
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else if path.is_file() {
            let _ = fs::remove_file(&path);
        }
    }

    let restore_report =
        restore_workspace(&backup_dir, &restored_dir, &RestoreOptions::default())
            .expect("425 restore");
    assert_eq!(restore_report.workspace_id, orig_ws_id);
    assert_eq!(restore_report.merkle_root_hex, orig_merkle);

    let fresh_host = LocalWorkspaceHost::with_registry_path(
        fast_test_policy(60, 10),
        clock,
        tmp.path().join("clean-machine-registry.json"),
    );

    for (label, target) in [
        ("cache-wiped-original", &repo_dir),
        ("425-restored", &restored_dir),
    ] {
        let (_res, leased) =
            access_local_workspace(&fresh_host, target, &opts, LeaseKind::ReadSession, label)
                .expect("lazy rediscover after 425 recovery");
        let (ws_id, frontier, merkle, f0_merkle, log_len, has_alice) = leased
            .runtime()
            .with_workspace(|ws| {
                let f0 = ws
                    .replay_frontier_graph("F0")?
                    .expect("replayed F0")
                    .merkle_root_hex();
                let log_len = ws.committed_log_entries()?.len();
                let has_alice = ws.keys.get("portable-alice").is_some();
                Ok((
                    ws.workspace_id(),
                    ws.repo.frontier_id(),
                    ws.repo.graph.merkle_root_hex(),
                    f0,
                    log_len,
                    has_alice,
                ))
            })
            .expect("verify recovered workspace");
        assert_eq!(ws_id, orig_ws_id, "{label}: workspace_id parity");
        assert_eq!(frontier, orig_frontier, "{label}: frontier parity");
        assert_eq!(merkle, orig_merkle, "{label}: merkle root parity");
        assert_eq!(f0_merkle, orig_f0_merkle, "{label}: historical F0 parity");
        assert_eq!(log_len, orig_log_len, "{label}: audit log parity");
        assert!(has_alice, "{label}: public key parity");
        assert!(!leased.runtime().has_caller_signing_keys());
        leased.release();
    }

    assert!(matches!(
        fresh_host.resolve_workspace_id(&orig_ws_id),
        Err(HostError::AmbiguousWorkspaceId { ref candidates, .. }) if candidates.len() == 2
    ));
}

#[test]
fn anti_thrashing_backoff_and_strict_resident_cap_behave_deterministically() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_a = tmp.path().join("thrash-a");
    let repo_b = tmp.path().join("thrash-b");
    let _ka = init_python_repo(&repo_a, "alice", "def a():\n    return 1\n");
    let _kb = init_python_repo(&repo_b, "bob", "def b():\n    return 2\n");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = fast_test_policy(20, 5)
        .with_max_resident_workspaces(Some(1))
        .with_strict_resident_cap(true);
    let host = LocalWorkspaceHost::with_clock(
        policy,
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
    );
    let opts = LocalOpenOptions::default();

    let (res_a, lease_a) =
        access_local_workspace(&host, &repo_a, &opts, LeaseKind::WriteOperation, "hold-a")
            .expect("open repo-a");

    let cap_err =
        access_local_workspace(&host, &repo_b, &opts, LeaseKind::ReadSession, "blocked-b")
            .expect_err("strict resident cap=1 must fail closed while repo-a is leased");
    assert!(matches!(cap_err, HostError::EvictionBlocked { .. }));
    assert_eq!(host.resident_count(), 1);
    assert!(host.is_resident(&res_a.store_id));

    lease_a.release();
    clock.advance(Duration::from_secs(25));
    let sweep = host.sweep_idle();
    assert_eq!(sweep.unloaded_stores, vec![res_a.store_id.as_key()]);

    clock.advance(Duration::from_secs(10));
    let (_res_a2, lease_a2) =
        access_local_workspace(&host, &repo_a, &opts, LeaseKind::ReadSession, "rapid-rewake")
            .expect("rewake repo-a inside thrash window");
    let slot_after_rewake = host
        .telemetry_report()
        .slots
        .into_iter()
        .find(|s| s.store_id == res_a.store_id)
        .expect("slot a");
    assert_eq!(
        slot_after_rewake.backoff_level, 1,
        "rapid re-wake inside thrash window must escalate anti-thrash backoff"
    );
    lease_a2.release();

    clock.advance(Duration::from_secs(25));
    let early_sweep = host.sweep_idle();
    assert!(
        early_sweep.unloaded_stores.is_empty(),
        "backoff level 1 doubles unload threshold from 20s to 40s"
    );

    clock.advance(Duration::from_secs(20));
    let later_sweep = host.sweep_idle();
    assert_eq!(later_sweep.unloaded_stores, vec![res_a.store_id.as_key()]);

    clock.advance(Duration::from_secs(70));
    let (_res_a3, lease_a3) =
        access_local_workspace(&host, &repo_a, &opts, LeaseKind::ReadSession, "stable-rewake")
            .expect("rewake after stable dormancy");
    let slot_reset = host
        .telemetry_report()
        .slots
        .into_iter()
        .find(|s| s.store_id == res_a.store_id)
        .expect("slot a reset");
    assert_eq!(
        slot_reset.backoff_level, 0,
        "stable dormancy >= thrash_window must reset backoff level"
    );
    lease_a3.release();
}
