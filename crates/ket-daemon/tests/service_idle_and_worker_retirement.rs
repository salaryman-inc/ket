//! Deterministic PR CI tests for Issue #423:
//!
//! - Zero periodic repository polling, zero loaded graphs, and zero disk writes across a cold
//!   registered fleet during repeated idle sweeps.
//! - Deterministic idle unload retiring live external language worker processes and preserving
//!   zero post-unload polling or writes.
//! - Strict separation of quiet idle vs configured subscriptions / active leases.
//! - Bounded multi-repository LRU eviction keeping cold siblings unloaded.

use ket_crypto::ActorKeyPair;
use ket_daemon::server::ManualClock;
use ket_daemon::service_ipc::{BoundedWaitPolicy, NegotiationOffer, ServiceModePolicy};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, DiscoveryTrigger,
    HostEvictionPolicy, UserServiceBackend, UserServiceClient, UserServiceConfig,
    UserServiceServer,
};
use ket_daemon::{init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile};
use ket_workspace_host::{CanonicalStoreId, LeaseKind, LocalOpenHook};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

fn init_rust_repo(
    root: &Path,
    key_home: &Path,
    actor: &str,
    fn_name: &str,
) -> (ActorKeyPair, ket_daemon::service_ipc::CanonicalStoreIdentity) {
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

fn snapshot_tree(roots: &[&Path]) -> BTreeMap<String, (u64, u128)> {
    let mut out = BTreeMap::new();
    for root in roots {
        collect_tree(root, &mut out);
    }
    out
}

fn collect_tree(dir: &Path, out: &mut BTreeMap<String, (u64, u128)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_tree(&path, out);
        } else {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            out.insert(path.display().to_string(), (meta.len(), mtime_ns));
        }
    }
}

fn counting_open_hook(counter: Arc<AtomicUsize>) -> LocalOpenHook {
    Arc::new(move |store_root, opts| {
        counter.fetch_add(1, Ordering::SeqCst);
        KetWorkspaceServer::open_hosted_with_key_home(
            store_root,
            None,
            opts.profile,
            opts.key_home_override.clone(),
        )
        .map_err(|message| ket_workspace_host::HostError::ActivationFailed {
            store_key: store_root.display().to_string(),
            message,
        })
    })
}

#[test]
fn quiet_idle_cold_registered_fleet_has_zero_opens_zero_graphs_and_zero_disk_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let mut repos = Vec::new();
    for idx in 0..4 {
        let repo = tmp.path().join(format!("cold-repo-{idx}"));
        let _ = init_rust_repo(&repo, &key_home, "alice", &format!("cold_fn_{idx}"));
        repos.push(repo);
    }

    let open_calls = Arc::new(AtomicUsize::new(0));
    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options = cfg
        .open_options
        .with_open_hook(counting_open_hook(Arc::clone(&open_calls)));
    let server = UserServiceServer::start(cfg).unwrap();

    for (idx, repo) in repos.iter().enumerate() {
        let trigger = if idx % 2 == 0 {
            DiscoveryTrigger::Clone
        } else {
            DiscoveryTrigger::FirstAccess
        };
        let (_, reg) = server.register_local_store(repo, trigger).unwrap();
        assert!(!reg.was_resident);
    }

    let status_before = server.status_report();
    assert_eq!(status_before.host.registered_count, 4);
    assert_eq!(status_before.host.resident_count, 0);
    assert_eq!(status_before.host.cold_count, 4);
    assert_eq!(status_before.host.total_attributed_live_bytes, 0);
    assert_eq!(status_before.host.total_scoped_cache_bytes, 0);
    assert_eq!(open_calls.load(Ordering::SeqCst), 0);

    let ket_dirs: Vec<_> = repos.iter().map(|r| r.join(".ket")).collect();
    let mut watched: Vec<&Path> = vec![state_dir.as_path()];
    watched.extend(ket_dirs.iter().map(Path::new));
    let fs_before = snapshot_tree(&watched);

    for _ in 0..10 {
        clock.advance(Duration::from_secs(60));
        let sweep = server.sweep_idle();
        assert!(sweep.unloaded_stores.is_empty());
        assert_eq!(sweep.retired_workers, 0);
        assert!(sweep.blocked_stores.is_empty());
        let st = server.status_report();
        assert_eq!(st.host.resident_count, 0);
        assert_eq!(st.host.cold_count, 4);
        assert_eq!(st.host.total_attributed_live_bytes, 0);
        assert_eq!(st.host.total_scoped_cache_bytes, 0);
    }

    let fs_after = snapshot_tree(&watched);
    assert_eq!(
        fs_before, fs_after,
        "quiet idle sweeps must perform zero unnecessary disk writes in state_dir or cold .ket stores"
    );
    assert_eq!(
        open_calls.load(Ordering::SeqCst),
        0,
        "quiet idle sweeps must never open or poll cold repositories"
    );
    let status_after = server.status_report();
    for slot in &status_after.host.slots {
        assert_eq!(slot.open_count, 0);
        assert_eq!(slot.attributed_live_bytes, 0);
    }

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn idle_unload_retires_external_language_workers_and_stops_polling_dormant_repos() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("rust-worker-repo");
    let (key, store_id) = init_rust_repo(&repo, &key_home, "alice", "compute_item");

    let open_calls = Arc::new(AtomicUsize::new(0));
    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(30);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    cfg.open_options = cfg
        .open_options
        .with_open_hook(counting_open_hook(Arc::clone(&open_calls)));
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-worker-test", "alice", &clock);
    let signer = CallerSigner::human(key).unwrap();

    let search = client
        .call_tool(
            &store_id,
            &signer,
            None,
            "ket_search",
            json!({ "query": "compute_item", "limit": 5 }),
            &*clock,
        )
        .unwrap();
    let symbol = search["matches"][0]["symbol"]
        .as_str()
        .expect("expected compute_item symbol")
        .to_owned();

    let prep = client
        .call_tool(
            &store_id,
            &signer,
            None,
            "ket_land",
            json!({
                "actorId": "alice",
                "baseFrontier": "F0",
                "symbol": symbol,
                "code": "pub fn compute_item(x: i64) -> i64 {\n    x + 42\n}\n",
                "intent": "exercise external rust language worker bind before idle unload",
                "prepareOnly": true
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed: {prep}");
    assert_eq!(open_calls.load(Ordering::SeqCst), 1);

    let active_status = client.status().unwrap();
    assert_eq!(active_status.host.resident_count, 1);

    clock.advance(Duration::from_secs(35));
    let sweep = server.sweep_idle();
    assert_eq!(sweep.unloaded_stores.len(), 1);
    assert!(
        sweep.retired_workers >= 1,
        "idle unload must retire the spawned ket-lang-rust worker process (got {})",
        sweep.retired_workers
    );

    let dormant_status = server.status_report();
    assert_eq!(dormant_status.host.resident_count, 0);
    assert_eq!(dormant_status.host.cold_count, 1);
    assert_eq!(dormant_status.host.total_attributed_live_bytes, 0);
    assert_eq!(dormant_status.host.total_scoped_cache_bytes, 0);
    assert!(dormant_status.host.total_retired_workers >= 1);

    let ket_dir = repo.join(".ket");
    let fs_before = snapshot_tree(&[state_dir.as_path(), ket_dir.as_path()]);
    for _ in 0..8 {
        clock.advance(Duration::from_secs(60));
        let repeat = server.sweep_idle();
        assert!(repeat.unloaded_stores.is_empty());
        assert_eq!(repeat.retired_workers, 0);
    }
    let fs_after = snapshot_tree(&[state_dir.as_path(), ket_dir.as_path()]);
    assert_eq!(
        fs_before, fs_after,
        "post-unload dormant sweeps must perform zero disk writes"
    );
    assert_eq!(
        open_calls.load(Ordering::SeqCst),
        1,
        "dormant repository must not be reopened during idle sweeps"
    );

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn configured_subscriptions_stay_separated_from_quiet_idle_and_unload_when_released() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo_sub = tmp.path().join("repo-subscribed");
    let repo_quiet = tmp.path().join("repo-quiet");

    let (key_sub, id_sub) = init_rust_repo(&repo_sub, &key_home, "alice", "sub_fn");
    let (key_quiet, id_quiet) = init_rust_repo(&repo_quiet, &key_home, "alice", "quiet_fn");

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(20);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-sub-test", "alice", &clock);
    let signer_sub = CallerSigner::human(key_sub).unwrap();
    let signer_quiet = CallerSigner::human(key_quiet).unwrap();

    let _ = client
        .workspace_status(&id_sub, &signer_sub, json!({}), &*clock)
        .unwrap();
    let _ = client
        .workspace_status(&id_quiet, &signer_quiet, json!({}), &*clock)
        .unwrap();
    assert_eq!(server.status_report().host.resident_count, 2);

    let canonical_sub = CanonicalStoreId::local(&id_sub.canonical_store_root);
    let leased = server
        .host()
        .acquire_lease(
            &canonical_sub,
            &ket_daemon::user_service::LocalOpenOptions::default(),
            LeaseKind::Subscription,
            "configured-sub-1",
        )
        .unwrap();

    clock.advance(Duration::from_secs(30));
    let sweep_with_sub = server.sweep_idle();
    assert_eq!(
        sweep_with_sub.unloaded_stores.len(),
        1,
        "quiet sibling must unload even while another repository has a configured subscription"
    );
    assert!(
        sweep_with_sub
            .blocked_stores
            .contains_key(&canonical_sub.as_key()),
        "subscribed repository must remain protected during idle sweep"
    );
    assert_eq!(server.status_report().host.resident_count, 1);

    leased.release();
    clock.advance(Duration::from_secs(30));
    let sweep_after_release = server.sweep_idle();
    assert_eq!(sweep_after_release.unloaded_stores.len(), 1);
    assert!(sweep_after_release.blocked_stores.is_empty());

    let final_status = server.status_report();
    assert_eq!(final_status.host.resident_count, 0);
    assert_eq!(final_status.host.cold_count, 2);
    assert_eq!(final_status.host.total_attributed_live_bytes, 0);
    assert_eq!(final_status.host.total_scoped_cache_bytes, 0);

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}

#[test]
fn multi_repo_resident_cap_evicts_lru_without_waking_cold_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");

    let mut repos = Vec::new();
    for idx in 0..4 {
        let dir = tmp.path().join(format!("cap-repo-{idx}"));
        let (key, id) = init_rust_repo(&dir, &key_home, "alice", &format!("cap_fn_{idx}"));
        repos.push((dir, key, id));
    }

    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.host_policy = HostEvictionPolicy::default().with_max_resident_workspaces(Some(2));
    let server = UserServiceServer::start(cfg).unwrap();

    for (dir, _, _) in &repos {
        let (_, reg) = server
            .register_local_store(dir, DiscoveryTrigger::Clone)
            .unwrap();
        assert!(!reg.was_resident);
    }

    let client = connect_client(&state_dir, "cli-cap-test", "alice", &clock);
    for (_, key, id) in &repos[..3] {
        clock.advance(Duration::from_secs(2));
        let signer = CallerSigner::human(key.clone()).unwrap();
        let st = client
            .workspace_status(id, &signer, json!({}), &*clock)
            .unwrap();
        assert_eq!(st["frontier"], "F0");
        assert!(
            server.status_report().host.resident_count <= 2,
            "resident workspace count must respect max_resident_workspaces=2"
        );
    }

    let status = server.status_report();
    assert_eq!(status.host.registered_count, 4);
    assert_eq!(status.host.resident_count, 2);
    assert_eq!(status.host.cold_count, 2);

    let untouched_id = &repos[3].2;
    let untouched_slot = status
        .host
        .slots
        .iter()
        .find(|s| s.workspace_id.as_deref() == Some(untouched_id.workspace_id.as_str()))
        .unwrap();
    assert_eq!(untouched_slot.open_count, 0);
    assert_eq!(untouched_slot.attributed_live_bytes, 0);

    server.disable_and_release(BoundedWaitPolicy::default()).unwrap();
}
