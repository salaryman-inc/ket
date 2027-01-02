//! Tests for `#441` / `#424`: numeric sandbox ceiling propagation in workspace verification,
//! verification cache invalidation on ceiling changes (in-memory and persisted), external bundle
//! isolation & strict clamping, and daemon dormancy preservation.

use ket_core::{
    resolve_config_strict, CausalPatch, ConfigPaths, SemanticGraph, VerificationResult,
    VerificationTimings, Witness,
};
use ket_daemon::{
    apply_sandbox_config, init_ket_workspace_with_options, EffectiveSandboxCaps, InitKeyMode,
    KetHttpDaemon, KetWorkspaceServer, ManualClock, McpProfile, WorkspaceLifecyclePolicy,
    WorkspaceResidencyState,
};
use ket_lang::{
    sandbox_policy_fingerprint, sandbox_policy_is_cacheable, SandboxPolicy, VerificationCache,
    VerificationCacheConfig,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct ScopedEnv {
    _guard: MutexGuard<'static, ()>,
    saved: Vec<(String, Option<std::ffi::OsString>)>,
}

impl ScopedEnv {
    fn set(vars: &[(&str, Option<&Path>)]) -> Self {
        let guard = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut saved = Vec::with_capacity(vars.len());
        for (key, val) in vars {
            saved.push(((*key).to_string(), std::env::var_os(key)));
            match val {
                Some(p) => std::env::set_var(key, p),
                None => std::env::remove_var(key),
            }
        }
        Self {
            _guard: guard,
            saved,
        }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        for (key, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(&key, v),
                None => std::env::remove_var(&key),
            }
        }
    }
}

fn init_plain_workspace(dir: &Path, home: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::create_dir_all(home).unwrap();
    fs::write(dir.join("notes.txt"), "sandbox parity test\n").unwrap();
    init_ket_workspace_with_options(
        dir,
        Some("tester"),
        Some(home),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();
}

fn external_bundle_patch() -> CausalPatch {
    let mut metadata = BTreeMap::new();
    metadata.insert("ket.bundle".to_string(), "offer-digest-v1".to_string());
    CausalPatch {
        id: "p_ext_1".to_string(),
        author: "external-actor".to_string(),
        intent: "external bundle offer".to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata,
    }
}

#[test]
fn workspace_propagates_numeric_sandbox_ceilings_matching_standalone_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    init_plain_workspace(&repo, &home);

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "sandbox.maxMemoryBytes": "256MiB",
                "sandbox.maxProcesses": 32,
                "sandbox.maxCpuSecs": 7,
                "sandbox.maxOutputBytes": "64KiB",
                "sandbox.timeoutSecs": 4,
                "sandbox.requireIsolation": true
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let _env = ScopedEnv::set(&[
        ("KET_HOME", Some(&home)),
        ("KET_MACHINE_CONFIG", Some(&machine)),
    ]);

    let ws = KetWorkspaceServer::new_with_key_home(&repo, None, McpProfile::Full, Some(home))
        .unwrap();
    let ws_policy = ws.effective_sandbox_policy(&ws.repo.graph, &[]);

    let paths = ConfigPaths::discover(Some(&repo), None, |k| std::env::var(k).ok());
    let report = resolve_config_strict(&paths, &[]).unwrap();
    let cli_policy = apply_sandbox_config(SandboxPolicy::default(), &report);

    assert_eq!(ws_policy.max_memory_bytes, 256 * 1024 * 1024);
    assert_eq!(ws_policy.max_processes, 32);
    assert_eq!(ws_policy.max_cpu_secs, 7);
    assert_eq!(ws_policy.max_output_bytes, 64 * 1024);
    assert_eq!(ws_policy.timeout, Duration::from_secs(4));
    assert!(ws_policy.require_network_isolation);
    assert!(ws_policy.require_filesystem_isolation);
    assert!(ws_policy.require_resource_limits);
    assert!(!ws_policy.unsafe_allow_unsandboxed);

    assert_eq!(ws_policy.max_memory_bytes, cli_policy.max_memory_bytes);
    assert_eq!(ws_policy.max_processes, cli_policy.max_processes);
    assert_eq!(ws_policy.max_cpu_secs, cli_policy.max_cpu_secs);
    assert_eq!(ws_policy.max_output_bytes, cli_policy.max_output_bytes);
    assert_eq!(ws_policy.timeout, cli_policy.timeout);
    assert_eq!(
        ws_policy.unsafe_allow_unsandboxed,
        cli_policy.unsafe_allow_unsandboxed
    );
}

#[test]
fn external_bundle_isolation_clamps_tighter_machine_caps_and_refuses_loosening() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    init_plain_workspace(&repo, &home);

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "sandbox.maxMemoryBytes": "4GiB",
                "sandbox.maxProcesses": 2048,
                "sandbox.maxCpuSecs": 120,
                "sandbox.maxOutputBytes": "16MiB",
                "sandbox.timeoutSecs": 60,
                "sandbox.requireIsolation": false
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let _env = ScopedEnv::set(&[
        ("KET_HOME", Some(&home)),
        ("KET_MACHINE_CONFIG", Some(&machine)),
    ]);

    let ws_loose =
        KetWorkspaceServer::new_with_key_home(&repo, None, McpProfile::Full, Some(home.clone()))
            .unwrap()
            .with_unsafe_unsandboxed_witnesses(true);
    let default_strict = SandboxPolicy::default();
    let ext_patch = external_bundle_patch();
    let ext_policy_loose =
        ws_loose.effective_sandbox_policy(&ws_loose.repo.graph, std::slice::from_ref(&ext_patch));

    assert!(!ext_policy_loose.unsafe_allow_unsandboxed);
    assert!(!ext_policy_loose.allow_network);
    assert!(ext_policy_loose.require_network_isolation);
    assert!(ext_policy_loose.require_filesystem_isolation);
    assert!(ext_policy_loose.require_resource_limits);
    assert!(ext_policy_loose.bypass_verification_cache);
    assert!(ext_policy_loose.extra_env.is_empty());
    assert_eq!(ext_policy_loose.max_memory_bytes, default_strict.max_memory_bytes);
    assert_eq!(ext_policy_loose.max_processes, default_strict.max_processes);
    assert_eq!(ext_policy_loose.max_cpu_secs, default_strict.max_cpu_secs);
    assert_eq!(ext_policy_loose.max_output_bytes, default_strict.max_output_bytes);
    assert_eq!(ext_policy_loose.timeout, default_strict.timeout);

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "sandbox.maxMemoryBytes": "128MiB",
                "sandbox.maxProcesses": 16,
                "sandbox.maxCpuSecs": 5,
                "sandbox.maxOutputBytes": "32KiB",
                "sandbox.timeoutSecs": 3
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let ws_tight = KetWorkspaceServer::new_with_key_home(&repo, None, McpProfile::Full, Some(home))
        .unwrap();
    let ext_policy_tight =
        ws_tight.effective_sandbox_policy(&ws_tight.repo.graph, std::slice::from_ref(&ext_patch));

    assert!(!ext_policy_tight.unsafe_allow_unsandboxed);
    assert!(ext_policy_tight.bypass_verification_cache);
    assert!(ext_policy_tight.require_network_isolation);
    assert!(ext_policy_tight.require_filesystem_isolation);
    assert!(ext_policy_tight.require_resource_limits);
    assert_eq!(ext_policy_tight.max_memory_bytes, 128 * 1024 * 1024);
    assert_eq!(ext_policy_tight.max_processes, 16);
    assert_eq!(ext_policy_tight.max_cpu_secs, 5);
    assert_eq!(ext_policy_tight.max_output_bytes, 32 * 1024);
    assert_eq!(ext_policy_tight.timeout, Duration::from_secs(3));
}

#[test]
fn tightening_sandbox_ceilings_invalidates_memory_and_persisted_verification_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    init_plain_workspace(&repo, &home);

    let default_policy = SandboxPolicy::default();
    let tighter_mem = SandboxPolicy::default().with_max_memory_bytes(128 * 1024 * 1024);
    let tighter_timeout = SandboxPolicy::default().with_timeout(Duration::from_secs(3));
    let no_fs_iso = SandboxPolicy {
        require_filesystem_isolation: false,
        ..SandboxPolicy::default()
    };
    let no_rlimits = SandboxPolicy {
        require_resource_limits: false,
        ..SandboxPolicy::default()
    };
    assert_ne!(
        sandbox_policy_fingerprint(&default_policy),
        sandbox_policy_fingerprint(&tighter_mem)
    );
    assert_ne!(
        sandbox_policy_fingerprint(&default_policy),
        sandbox_policy_fingerprint(&tighter_timeout)
    );
    assert!(sandbox_policy_is_cacheable(&default_policy));
    assert!(!sandbox_policy_is_cacheable(&no_fs_iso));
    assert!(!sandbox_policy_is_cacheable(&no_rlimits));

    let mem_cache = VerificationCache::in_memory(VerificationCacheConfig::default());
    assert_ne!(
        mem_cache.effective_salt_for_policy(&default_policy),
        mem_cache.effective_salt_for_policy(&tighter_mem)
    );

    let _env = ScopedEnv::set(&[
        ("KET_HOME", Some(&home)),
        ("KET_MACHINE_CONFIG", Some(&machine)),
    ]);

    let calls = Arc::new(AtomicUsize::new(0));
    let make_hook = |counter: Arc<AtomicUsize>| {
        Arc::new(move |_g: &SemanticGraph, _w: &[Witness]| {
            counter.fetch_add(1, Ordering::SeqCst);
            VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        })
    };

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&repo, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    ws.set_custom_verifier(Some(make_hook(Arc::clone(&calls))));

    let first = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(first["ok"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let second = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(second["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "identical sandbox ceilings must hit verification cache"
    );

    ws.set_sandbox_caps(EffectiveSandboxCaps {
        max_memory_bytes: 256 * 1024 * 1024,
        ..ws.sandbox_caps()
    });
    let third = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(third["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "in-process sandbox ceiling tightening must invalidate verification cache"
    );

    let fourth = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(fourth["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "repeat verification under tightened ceiling should cache cleanly"
    );
    drop(ws);

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "sandbox.maxMemoryBytes": "128MiB",
                "sandbox.timeoutSecs": 3
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&repo, None, McpProfile::Full, Some(home)).unwrap();
    reopened.set_custom_verifier(Some(make_hook(Arc::clone(&calls))));

    let fifth = reopened.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(fifth["ok"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "reopening workspace with tighter machine sandbox ceilings must miss persisted .ket/cache entries"
    );
}

#[test]
fn daemon_preserves_sandbox_caps_across_dormancy_and_wake() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    init_plain_workspace(&repo, &home);

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "sandbox.maxMemoryBytes": "256MiB",
                "sandbox.timeoutSecs": 5
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let _env = ScopedEnv::set(&[
        ("KET_HOME", Some(&home)),
        ("KET_MACHINE_CONFIG", Some(&machine)),
    ]);

    let ws = KetWorkspaceServer::new_with_key_home(&repo, None, McpProfile::Full, Some(home))
        .unwrap();
    assert_eq!(ws.sandbox_caps().max_memory_bytes, 256 * 1024 * 1024);
    assert_eq!(ws.sandbox_caps().timeout_secs, 5);

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let mut policy = WorkspaceLifecyclePolicy::managed_default();
    policy.idle_unload_after = Duration::from_secs(10);
    policy.min_residency_after_wake = Duration::from_secs(0);
    let daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        64,
        policy,
        Arc::clone(&clock) as _,
    )
    .unwrap();

    clock.advance(Duration::from_secs(15));
    let _ = daemon.poll_lifecycle();
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let cfg: serde_json::Value = client
        .get(&format!("{}/api/config?action=get&key=sandbox.maxMemoryBytes", daemon.addr))
        .header("Authorization", &format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);
    assert_eq!(cfg["ok"], true);
    assert_eq!(cfg["setting"]["effectiveValue"], 256 * 1024 * 1024);
}
