#![cfg(unix)]
//! Integration tests for `#356` immutable shared dependency environments:
//! coalescing of identical concurrent installs, active generation leases and `#407`/`#412`
//! host eviction protection, crash recovery and switch rollback, durable process-independent
//! identity, and standalone vs enabled per-user service parity (`#399`/`#411`).

use ket_crypto::{ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert, sign_cert};
use ket_daemon::server::{ManualClock, WorkspaceLifecyclePolicy};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, DiscoveryTrigger,
    HostEvictionPolicy, LocalOpenOptions, UserServiceBackend, UserServiceClient, UserServiceConfig,
    UserServiceServer, WorkspaceDepsRequest,
};
use ket_daemon::{
    active_dependency_environment_lease_count, dependency_coalescing_stats, init_ket_workspace_in,
    open_human_lens, KetWorkspaceServer, McpProfile,
};
use ket_workspace_host::{DisposableRegistry, LocalWorkspaceHost};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct DepsFixture {
    tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    state_dir: PathBuf,
    human_key: ActorKeyPair,
    store_id: CanonicalStoreIdentity,
}

impl DepsFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let home = tmp.path().join("home");
        let state_dir = tmp.path().join("service-state");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("package.json"), r#"{"name":"demo","version":"1.0.0"}"#).unwrap();
        fs::write(root.join("requirements.txt"), "demo==1.0\n").unwrap();
        fs::write(root.join("hello.py"), "def hello(): return 1\n").unwrap();
        let (_, _, human_key) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
        let store_id = resolve_local_store_identity(&root).unwrap();
        Self {
            tmp,
            root,
            home,
            state_dir,
            human_key,
            store_id,
        }
    }

    fn configure_deps(&self, deps_cfg: Value) {
        let path = self.root.join(".ket/config.json");
        let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        cfg["deps"] = deps_cfg;
        fs::write(path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    }

    fn open_ws(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new_with_key_home(
            &self.root,
            None,
            McpProfile::Full,
            Some(self.home.clone()),
        )
        .unwrap()
    }

    fn open_lens(&self, name: &str) -> PathBuf {
        let ws = self.open_ws();
        let dir = self.tmp.path().join(name);
        open_human_lens(&ws.registry, &ws.repo.graph, &dir, &ws.repo.frontier_id()).unwrap();
        dir
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn concurrent_identical_requests_coalesce_to_single_staged_install() {
    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "timeoutSeconds": 20,
        "commands": {
            "npm": [
                "/bin/sh",
                "-c",
                "touch waiting && while [ -e waiting ]; do sleep 0.02; done; mkdir -p node_modules && cp package.json node_modules/marker"
            ]
        }
    }));

    let lens_1 = fx.open_lens("lens-coalesce-1");
    let lens_2 = fx.open_lens("lens-coalesce-2");
    let lens_3 = fx.open_lens("lens-coalesce-3");
    let lens_4 = fx.open_lens("lens-coalesce-4");
    let shared_pkg = r#"{"name":"demo","dependencies":{"coalesced":"1.0.0"}}"#;
    for dir in [&lens_1, &lens_2, &lens_3, &lens_4] {
        fs::write(dir.join("package.json"), shared_pkg).unwrap();
    }

    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");
    let before_stats = dependency_coalescing_stats();
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for dir in [lens_1, lens_2, lens_3, lens_4] {
        let b = Arc::clone(&barrier);
        let root = fx.root.clone();
        let home = fx.home.clone();
        handles.push(thread::spawn(move || {
            let mut ws =
                KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                    .unwrap();
            let snap = ws.prepare_dependencies_snapshot().unwrap();
            b.wait();
            snap.execute(&dir, true, false).unwrap()
        }));
    }

    let staging = fx.root.join(".ket/deps-runtime/staging");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if dependency_coalescing_stats().coalesced_waiters > before_stats.coalesced_waiters {
            if let Ok(entries) = fs::read_dir(&staging) {
                if entries.flatten().any(|entry| fs::remove_file(entry.path().join("waiting")).is_ok()) {
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }

    let results: Vec<Value> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let after_stats = dependency_coalescing_stats();
    assert!(
        after_stats.coalesced_waiters > before_stats.coalesced_waiters,
        "expected coalesced waiter telemetry to advance: before={before_stats:?} after={after_stats:?}"
    );
    let published_dirs = fs::read_dir(fx.root.join(".ket/deps"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .count();
    assert_eq!(published_dirs, 1, "identical concurrent installs must publish exactly one generation");

    let first_gen = results[0]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap();
    let first_fp = results[0]["ecosystems"]["npm"]["active"].as_str().unwrap();
    for res in &results {
        assert_eq!(res["status"], "synced");
        assert_eq!(res["ecosystems"]["npm"]["certified"], true);
        assert_eq!(res["ecosystems"]["python"]["hostUnverified"], true);
        assert_eq!(res["certified"], false);
        assert_eq!(res["ecosystems"]["npm"]["activeGeneration"], first_gen);
        assert_eq!(res["ecosystems"]["npm"]["active"], first_fp);
    }
}

#[test]
fn active_generation_leases_protect_previous_generation_and_host_eviction_under_407_412() {
    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "commands": {
            "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/marker"]
        }
    }));
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");

    let lens_a = fx.open_lens("lens-lease-a");
    fs::write(
        lens_a.join("package.json"),
        r#"{"name":"demo","dependencies":{"pkg":"1.0.0"}}"#,
    )
    .unwrap();

    let mut ws = fx.open_ws();
    let sync_1 = ws.dependencies_detached(&lens_a, true, false).unwrap();
    let gen_1 = sync_1["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let fp_1 = sync_1["ecosystems"]["npm"]["active"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir_1 = fx
        .root
        .join(".ket/deps")
        .join(sync_1["environments"][&gen_1]["dirName"].as_str().unwrap());
    assert!(dir_1.is_dir());

    let lease_g1 = ws
        .acquire_dependency_generation_lease("npm", Some(&lens_a), "active-worker-v1", Some(600))
        .unwrap();
    assert_eq!(lease_g1.record().generation_id, gen_1);
    assert_eq!(
        active_dependency_environment_lease_count(&fx.root, now_unix()),
        1
    );

    fs::write(
        lens_a.join("package.json"),
        r#"{"name":"demo","dependencies":{"pkg":"2.0.0"}}"#,
    )
    .unwrap();
    let sync_2 = ws.dependencies_detached(&lens_a, true, false).unwrap();
    let gen_2 = sync_2["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(gen_1, gen_2);
    assert_eq!(
        sync_2["lens"]["ecosystems"]["npm"]["previousGeneration"],
        gen_1
    );
    assert_eq!(
        sync_2["lens"]["ecosystems"]["npm"]["previousFingerprint"],
        fp_1
    );

    let prune_while_leased = ws.prune_unused_dependency_environments().unwrap();
    assert!(
        prune_while_leased.retained_by_lease.contains(&gen_1),
        "leased previous generation must not be pruned: {prune_while_leased:?}"
    );
    assert!(dir_1.join("node_modules/marker").is_file());

    let clock = Arc::new(ManualClock::new(now_unix()));
    let host = LocalWorkspaceHost::with_clock(
        HostEvictionPolicy {
            workspace: WorkspaceLifecyclePolicy {
                idle_unload_after: Duration::from_secs(5),
                ..WorkspaceLifecyclePolicy::managed_default()
            },
            ..HostEvictionPolicy::default()
        },
        clock.clone(),
        DisposableRegistry::in_memory(),
    );
    let resolution = host
        .discover_and_register_local(&fx.root, DiscoveryTrigger::ExplicitRegister)
        .unwrap();
    let host_store_id = resolution.store_id;
    let open_opts = LocalOpenOptions::default();
    let leased_store = host
        .acquire_lease(
            &host_store_id,
            &open_opts,
            ket_workspace_host::LeaseKind::ReadSession,
            "deps-test",
        )
        .unwrap();
    drop(leased_store);

    clock.advance(Duration::from_secs(30));
    let blocked_sweep = host.sweep_idle();
    assert!(
        blocked_sweep.unloaded_stores.is_empty(),
        "active dependency generation lease must block #407/#412 store eviction: {blocked_sweep:?}"
    );
    assert_eq!(host.resident_count(), 1);
    let slot_diag = host.scoped_diagnostics(&host_store_id, "deps-test").unwrap();
    assert!(
        slot_diag
            .blocked_reasons
            .iter()
            .any(|r| r == "active_dependency_leases"),
        "expected active_dependency_leases reason: {slot_diag:?}"
    );

    lease_g1.release();
    assert_eq!(
        active_dependency_environment_lease_count(&fx.root, now_unix()),
        0
    );

    clock.advance(Duration::from_secs(30));
    let unblocked_sweep = host.sweep_idle();
    assert_eq!(unblocked_sweep.unloaded_stores.len(), 1);
    assert_eq!(host.resident_count(), 0);

    drop(ws);
    let mut reopened = fx.open_ws();
    let status_after_reopen = reopened.dependencies_detached(&lens_a, false, false).unwrap();
    assert_eq!(status_after_reopen["status"], "synced");
    assert_eq!(
        status_after_reopen["lens"]["ecosystems"]["npm"]["activeGeneration"],
        gen_2
    );

    let prune_after_release = reopened.prune_unused_dependency_environments().unwrap();
    assert!(
        prune_after_release.removed_generations.contains(&gen_1),
        "unleased superseded generation should be pruned once active user finishes: {prune_after_release:?}"
    );
    assert!(prune_after_release.retained_generations.contains(&gen_2));
    assert!(!dir_1.exists());
}

#[test]
fn crash_recovery_cleans_dead_staging_journals_leases_and_orphans_preserving_active_env() {
    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "commands": {
            "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/marker"]
        }
    }));
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");

    let lens_a = fx.open_lens("lens-crash-a");
    fs::write(
        lens_a.join("package.json"),
        r#"{"name":"demo","dependencies":{"ok":"1.0.0"}}"#,
    )
    .unwrap();

    let mut ws = fx.open_ws();
    let synced = ws.dependencies_detached(&lens_a, true, false).unwrap();
    let gen_1 = synced["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir_1 = fx
        .root
        .join(".ket/deps")
        .join(synced["environments"][&gen_1]["dirName"].as_str().unwrap());

    let ket_dir = fx.root.join(".ket");
    let dead_pid = 999_999_991u32;
    let fake_staging = ket_dir.join(format!(
        "deps-runtime/staging/deadbeef00000000-p{dead_pid}-1-crash"
    ));
    fs::create_dir_all(&fake_staging).unwrap();
    fs::write(fake_staging.join("partial"), "unfinished").unwrap();

    let orphan_dir_name = format!("{}-g99", "a".repeat(96));
    let orphan_dir = ket_dir.join("deps").join(&orphan_dir_name);
    fs::create_dir_all(&orphan_dir).unwrap();

    let j_dir = ket_dir.join("deps-runtime/journal");
    fs::create_dir_all(&j_dir).unwrap();
    fs::write(
        j_dir.join("lens-crash-npm.json"),
        serde_json::to_vec(&json!({
            "lensId": "lens-crash",
            "lensPath": lens_a.to_string_lossy(),
            "ecosystem": "npm",
            "previousFingerprint": synced["ecosystems"]["npm"]["active"],
            "previousGeneration": gen_1,
            "targetFingerprint": "a".repeat(96),
            "targetGeneration": "g99",
            "targetDirName": orphan_dir_name,
            "pid": dead_pid,
            "startedAtUnix": 100
        }))
        .unwrap(),
    )
    .unwrap();

    let l_dir = ket_dir.join("deps-runtime/leases");
    fs::create_dir_all(&l_dir).unwrap();
    fs::write(
        l_dir.join(format!("lease-{dead_pid}-100-1.json")),
        serde_json::to_vec(&json!({
            "leaseId": format!("lease-{dead_pid}-100-1"),
            "generationId": gen_1,
            "envFingerprint": synced["ecosystems"]["npm"]["active"],
            "ecosystem": "npm",
            "dirName": synced["environments"][&gen_1]["dirName"],
            "lensId": "lens-crash",
            "pid": dead_pid,
            "ownerTag": "crashed-worker",
            "acquiredAtUnix": 100,
            "expiresAtUnix": now_unix() + 3600
        }))
        .unwrap(),
    )
    .unwrap();

    let recovery = ws.recover_dependency_environments().unwrap();
    assert_eq!(recovery.removed_staging_dirs, 1);
    assert_eq!(recovery.rolled_back_journals, 1);
    assert_eq!(recovery.reaped_leases, 1);
    assert!(recovery.removed_orphan_dirs >= 1);
    assert!(!fake_staging.exists());
    assert!(!orphan_dir.exists());
    assert!(dir_1.join("node_modules/marker").is_file());

    let post_status = ws.dependencies_detached(&lens_a, false, false).unwrap();
    assert_eq!(post_status["status"], "synced");
    assert_eq!(
        post_status["lens"]["ecosystems"]["npm"]["activeGeneration"],
        gen_1
    );
}

#[test]
fn enabled_per_user_service_matches_standalone_parity_for_multi_lens_deps() {
    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "commands": {
            "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/marker"],
            "python": ["/bin/sh", "-c", "mkdir -p .venv && cp requirements.txt .venv/marker"]
        }
    }));

    let agent_key = ActorKeyPair::generate("readonly-agent").unwrap();
    let now = now_unix();
    let agent_cert = sign_cert(
        &fx.human_key,
        ShortLivedCert {
            cert_id: "cert-readonly-agent".to_owned(),
            actor_id: "readonly-agent".to_owned(),
            issuer_id: fx.human_key.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now.saturating_add(3600),
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_repos: vec!["*".to_owned()],
                allowed_modules: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    {
        let mut ws = fx.open_ws();
        ws.add_trusted_ca(&fx.human_key.public_only());
        let restricted = CapabilityPolicy {
            can_land_lens: true,
            allow_new_network_effect: false,
            ..CapabilityPolicy::default()
        };
        ws.register_public_key_agent("readonly-agent", &agent_key.public_key_b64, restricted);
        ws.persist_all().unwrap();
    }

    let lens_a = fx.open_lens("svc-lens-a");
    let lens_b = fx.open_lens("svc-lens-b");
    let lens_c = fx.open_lens("svc-lens-c");

    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");

    let clock = Arc::new(ManualClock::new(now_unix()));
    let mut cfg = UserServiceConfig::new(&fx.state_dir);
    cfg.clock = clock.clone();
    cfg.auto_stop_legacy_daemons = false;
    let server = UserServiceServer::start(cfg).unwrap();
    let connect_for = |caller_id: &str| -> UserServiceClient {
        match connect_or_select_user_service(
            &fx.state_dir,
            ServiceModePolicy::Enabled,
            "deps-parity-client",
            caller_id,
            &NegotiationOffer::default_v1(),
            clock.as_ref(),
            BoundedWaitPolicy::default(),
            false,
        )
        .unwrap()
        {
            UserServiceBackend::Service(c) => *c,
            UserServiceBackend::Embedded => panic!("expected enabled per-user service backend"),
        }
    };
    let client = connect_for("alice");
    let agent_client = connect_for("readonly-agent");
    let human_signer = CallerSigner::human(fx.human_key.clone()).unwrap();
    let agent_signer = CallerSigner::agent(agent_key, agent_cert).unwrap();

    let svc_initial = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_a.clone(),
                sync: false,
                frontier: false,
                offline: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    let standalone_initial = fx
        .open_ws()
        .dependencies_detached(&lens_a, false, false)
        .unwrap();
    assert_eq!(svc_initial["status"], standalone_initial["status"]);
    assert_eq!(svc_initial["certified"], false);
    assert_eq!(svc_initial["hostCompatibilityFallback"], true);
    assert_eq!(svc_initial["working"], standalone_initial["working"]);
    assert_eq!(svc_initial["frontier"], standalone_initial["frontier"]);

    fs::write(
        lens_a.join("package.json"),
        r#"{"name":"demo","dependencies":{"svc-a":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        lens_b.join("package.json"),
        r#"{"name":"demo","dependencies":{"svc-b":"2.0.0"}}"#,
    )
    .unwrap();
    fs::write(lens_c.join("requirements.txt"), "demo==2.0\n").unwrap();

    let denied_agent_sync = agent_client.workspace_deps(
        &fx.store_id,
        &agent_signer,
        &WorkspaceDepsRequest {
            dir: lens_a.clone(),
            sync: true,
            frontier: false,
            offline: false,
        },
        clock.as_ref(),
    );
    assert!(
        denied_agent_sync.is_err(),
        "agent without allowNewNetworkEffect must be denied new install through service"
    );

    let svc_a = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_a.clone(),
                sync: true,
                frontier: false,
                offline: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    let svc_b = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_b.clone(),
                sync: true,
                frontier: false,
                offline: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    let svc_c = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_c.clone(),
                sync: true,
                frontier: false,
                offline: false,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert_eq!(svc_a["status"], "synced");
    assert_eq!(svc_b["status"], "synced");
    assert_eq!(svc_c["status"], "synced");
    assert_ne!(
        svc_a["lens"]["ecosystems"]["npm"]["activeGeneration"],
        svc_b["lens"]["ecosystems"]["npm"]["activeGeneration"]
    );
    assert_eq!(svc_c["environments"].as_object().unwrap().len(), 3);

    let converged_pkg = r#"{"name":"demo","dependencies":{"svc-shared":"3.0.0"}}"#;
    for dir in [&lens_a, &lens_b, &lens_c] {
        fs::write(dir.join("package.json"), converged_pkg).unwrap();
    }
    let conv_a = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_a.clone(),
                sync: true,
                frontier: false,
                offline: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    let shared_gen = conv_a["lens"]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();

    let conv_b = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_b.clone(),
                sync: true,
                frontier: false,
                offline: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    let conv_c = client
        .workspace_deps(
            &fx.store_id,
            &human_signer,
            &WorkspaceDepsRequest {
                dir: lens_c.clone(),
                sync: true,
                frontier: false,
                offline: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(
        conv_b["lens"]["ecosystems"]["npm"]["activeGeneration"],
        shared_gen
    );
    assert_eq!(
        conv_c["lens"]["ecosystems"]["npm"]["activeGeneration"],
        shared_gen
    );
    assert_eq!(conv_c["environments"].as_object().unwrap().len(), 4);

    for lens in [&lens_a, &lens_b, &lens_c] {
        let svc_st = client
            .workspace_deps(
                &fx.store_id,
                &human_signer,
                &WorkspaceDepsRequest {
                    dir: lens.clone(),
                    sync: false,
                    frontier: false,
                    offline: false,
                },
                clock.as_ref(),
            )
            .unwrap();
        let standalone_st = fx
            .open_ws()
            .dependencies_detached(lens, false, false)
            .unwrap();
        assert_eq!(svc_st["status"], standalone_st["status"]);
        assert_eq!(svc_st["missing"], standalone_st["missing"]);
        assert_eq!(svc_st["frontier"], standalone_st["frontier"]);
        assert_eq!(svc_st["working"], standalone_st["working"]);
        assert_eq!(svc_st["certified"], standalone_st["certified"]);
        assert_eq!(
            svc_st["hostCompatibilityFallback"],
            standalone_st["hostCompatibilityFallback"]
        );
        assert_eq!(
            svc_st["lens"]["lensId"],
            standalone_st["lens"]["lensId"]
        );
        assert_eq!(
            svc_st["lens"]["ecosystems"]["npm"]["activeGeneration"],
            standalone_st["lens"]["ecosystems"]["npm"]["activeGeneration"]
        );
    }

    drop(server);
}

#[test]
fn modern_tampered_or_missing_metadata_is_rejected_on_all_reuse_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "commands": {
            "npm": [
                "/bin/sh",
                "-c",
                "mkdir -p node_modules && printf 'v1.0.0' > node_modules/marker && printf 'alt123' > node_modules/other && ln -s marker node_modules/link"
            ]
        }
    }));
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");

    let lens_a = fx.open_lens("lens-tamper-a");
    fs::write(
        lens_a.join("package.json"),
        r#"{"name":"demo","dependencies":{"tamper":"1.0.0"}}"#,
    )
    .unwrap();

    let mut ws = fx.open_ws();
    let sync_1 = ws.dependencies_detached(&lens_a, true, false).unwrap();
    let gen_1 = sync_1["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir_1 = fx
        .root
        .join(".ket/deps")
        .join(sync_1["environments"][&gen_1]["dirName"].as_str().unwrap());
    let meta_1 = dir_1.join(".ket-env-meta.json");
    assert!(meta_1.is_file());

    let assert_rejected = |ws: &mut KetWorkspaceServer, label: &str| {
        let status = ws.dependencies_detached(&lens_a, false, false).unwrap();
        assert_eq!(status["status"], "deps_changed", "{label}: {status}");
        assert_eq!(status["missing"], json!(["npm"]), "{label}: {status}");
        assert_eq!(status["ecosystems"]["npm"]["certified"], false, "{label}: {status}");
        assert_eq!(status["ecosystems"]["npm"]["drifted"], true, "{label}: {status}");
        assert_eq!(status["ecosystems"]["npm"]["activeGeneration"], Value::Null, "{label}: {status}");
        let offline = ws
            .prepare_dependencies_snapshot()
            .unwrap()
            .execute_with_offline(&lens_a, true, false, true);
        assert!(offline.is_err(), "{label}: offline reuse must reject tampered generation");
        assert!(
            ws.acquire_dependency_generation_lease("npm", Some(&lens_a), "tamper-check", Some(60))
                .is_err(),
            "{label}: leasing tampered generation must fail"
        );
        let readiness = ws.workspace_readiness(&ket_daemon::workspace::WorkspaceReadinessRequest {
            lens_dir: Some(lens_a.clone()),
            ..ket_daemon::workspace::WorkspaceReadinessRequest::default()
        });
        let npm_ready = readiness
            .dependencies
            .ecosystems
            .iter()
            .find(|e| e.ecosystem == "npm")
            .unwrap();
        assert!(!npm_ready.certified, "{label}: readiness must not certify tampered env");
        assert!(!npm_ready.cached_provisioned, "{label}: readiness must not report cached");
    };

    let saved_meta = fs::read(&meta_1).unwrap();
    fs::remove_file(&meta_1).unwrap();
    assert_rejected(&mut ws, "missing_metadata");
    fs::write(&meta_1, &saved_meta).unwrap();

    fs::set_permissions(&meta_1, fs::Permissions::from_mode(0o000)).unwrap();
    assert_rejected(&mut ws, "inaccessible_metadata");
    fs::set_permissions(&meta_1, fs::Permissions::from_mode(0o644)).unwrap();

    fs::write(dir_1.join("node_modules/marker"), "v9.9.9").unwrap();
    assert_rejected(&mut ws, "same_length_modified_file");
    fs::write(dir_1.join("node_modules/marker"), "v1.0.0").unwrap();

    fs::remove_file(dir_1.join("node_modules/marker")).unwrap();
    assert_rejected(&mut ws, "deleted_package_file");
    fs::write(dir_1.join("node_modules/marker"), "v1.0.0").unwrap();

    fs::remove_file(dir_1.join("node_modules/link")).unwrap();
    symlink("other", dir_1.join("node_modules/link")).unwrap();
    assert_rejected(&mut ws, "symlink_target_changed");

    let repaired = ws.dependencies_detached(&lens_a, true, false).unwrap();
    let gen_2 = repaired["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(gen_2, gen_1, "repair must publish a fresh validated generation");
    assert_eq!(repaired["ecosystems"]["npm"]["certified"], true);
}

#[test]
fn coalescing_and_recovery_replace_tampered_generation_while_protecting_leased_generation() {
    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "commands": {
            "npm": [
                "/bin/sh",
                "-c",
                "sleep 0.15 && mkdir -p node_modules && printf 'clean1' > node_modules/marker"
            ]
        }
    }));
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");

    let lens_a = fx.open_lens("lens-coal-tamper-a");
    let lens_b = fx.open_lens("lens-coal-tamper-b");
    let lens_c = fx.open_lens("lens-coal-tamper-c");
    let pkg = r#"{"name":"demo","dependencies":{"coal-tamper":"1.0.0"}}"#;
    for dir in [&lens_a, &lens_b, &lens_c] {
        fs::write(dir.join("package.json"), pkg).unwrap();
    }

    let mut ws = fx.open_ws();
    let sync_1 = ws.dependencies_detached(&lens_a, true, false).unwrap();
    let gen_1 = sync_1["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir_1 = fx
        .root
        .join(".ket/deps")
        .join(sync_1["environments"][&gen_1]["dirName"].as_str().unwrap());

    let lease_g1 = ws
        .acquire_dependency_generation_lease("npm", Some(&lens_a), "active-reader-g1", Some(600))
        .unwrap();

    fs::write(dir_1.join("node_modules/marker"), "EVIL99").unwrap();

    let rec = ws.recover_dependency_environments().unwrap();
    assert_eq!(rec.removed_orphan_dirs, 0);
    assert!(dir_1.is_dir(), "recovery must protect leased generation directory");

    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for dir in [lens_a.clone(), lens_b, lens_c] {
        let b = Arc::clone(&barrier);
        let root = fx.root.clone();
        let home = fx.home.clone();
        handles.push(thread::spawn(move || {
            let mut local_ws =
                KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                    .unwrap();
            let snap = local_ws.prepare_dependencies_snapshot().unwrap();
            b.wait();
            snap.execute(&dir, true, false).unwrap()
        }));
    }
    let results: Vec<Value> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let gen_2 = results[0]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(gen_2, gen_1, "coalescing must not reuse tampered generation");
    for res in &results {
        assert_eq!(res["status"], "synced");
        assert_eq!(res["ecosystems"]["npm"]["certified"], true);
        assert_eq!(res["ecosystems"]["npm"]["activeGeneration"], gen_2);
    }

    let late_lens = fx.open_lens("lens-coal-tamper-late");
    fs::write(late_lens.join("package.json"), pkg).unwrap();
    let late = ws.dependencies_detached(&late_lens, true, false).unwrap();
    assert_eq!(late["ecosystems"]["npm"]["activeGeneration"], gen_2);
    assert_eq!(late["ecosystems"]["python"]["certified"], false);

    let prune_leased = ws.prune_unused_dependency_environments().unwrap();
    assert!(prune_leased.retained_by_lease.contains(&gen_1));
    assert!(dir_1.is_dir(), "prune must keep leased generation intact");

    lease_g1.release();
    let prune_released = ws.prune_unused_dependency_environments().unwrap();
    assert!(prune_released.removed_generations.contains(&gen_1));
    assert!(prune_released.retained_generations.contains(&gen_2));
    assert!(!dir_1.exists());
}

#[test]
fn genuine_legacy_v1_installation_is_preserved_across_reuse_and_v2_migration() {
    use std::os::unix::fs::symlink;

    let fx = DepsFixture::new();
    fx.configure_deps(json!({
        "commands": {
            "python": ["/bin/sh", "-c", "mkdir -p .venv && cp requirements.txt .venv/marker"]
        }
    }));
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");

    let lens_a = fx.open_lens("lens-legacy-a");
    fs::write(
        lens_a.join("package.json"),
        r#"{"name":"demo","dependencies":{"legacy-pkg":"1.0.0"}}"#,
    )
    .unwrap();

    let mut ws = fx.open_ws();
    let before = ws.dependencies_detached(&lens_a, false, false).unwrap();
    assert_eq!(before["missing"], json!(["npm"]));
    let npm_hash = before["working"]["npm"].as_str().unwrap().to_owned();

    let legacy_dir_name = format!("{npm_hash}-legacy01");
    let legacy_dir = fx.root.join(".ket/deps").join(&legacy_dir_name);
    fs::create_dir_all(legacy_dir.join("node_modules")).unwrap();
    fs::write(legacy_dir.join("node_modules/marker"), "legacy-ok").unwrap();
    fs::write(
        fx.root.join(".ket/deps-state.json"),
        serde_json::to_vec(&json!({
            "installations": { &npm_hash: &legacy_dir_name },
            "last_synced": { "npm": &npm_hash }
        }))
        .unwrap(),
    )
    .unwrap();

    let legacy_status = ws.dependencies_detached(&lens_a, false, false).unwrap();
    assert_eq!(legacy_status["status"], "synced", "{legacy_status}");
    assert_eq!(legacy_status["missing"], json!([]));

    fs::write(lens_a.join("requirements.txt"), "demo==2.0\n").unwrap();
    let after_py_sync = ws.dependencies_detached(&lens_a, true, false).unwrap();
    assert_eq!(after_py_sync["status"], "synced", "{after_py_sync}");
    assert_eq!(after_py_sync["missing"], json!([]));
    assert!(
        after_py_sync["ecosystems"]["python"]["activeGeneration"]
            .as_str()
            .is_some(),
        "new modern python generation should coexist with migrated legacy npm entry"
    );

    symlink("/etc/hosts", legacy_dir.join("node_modules/escape")).unwrap();
    let escaped_status = ws.dependencies_detached(&lens_a, false, false).unwrap();
    assert_eq!(escaped_status["missing"], json!(["npm"]));
    fs::remove_file(legacy_dir.join("node_modules/escape")).unwrap();
    let restored = ws.dependencies_detached(&lens_a, false, false).unwrap();
    assert_eq!(restored["missing"], json!([]));
}
