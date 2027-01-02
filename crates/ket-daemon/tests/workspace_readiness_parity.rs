//! Comprehensive integration tests for `#417` workspace readiness and environment preflight:
//! offline, stale, untrusted, unsupported, partially provisioned, unknown vs missing vs denied,
//! non-mutation / no-execution / no-download / no-secret-or-path-leak invariants, `#354`/`#359`
//! coordination hooks, and standalone vs enabled per-user service + MCP parity.

use ket_crypto::{
    sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::server::ManualClock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner,
    UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    SERVICE_CONTROL_FILE, SERVICE_REGISTRY_FILE,
};
use ket_daemon::{
    init_ket_workspace_in, inspect_filesystem_diagnostics_with_provider,
    inspect_workspace_readiness_readonly, inspect_workspace_readiness_with_env, open_human_lens,
    DefaultFilesystemReadinessProvider, FilesystemReadinessInput, HostResourceProbe,
    KetWorkspaceServer, McpProfile, MemoryTelemetry, ObservedUpstreamFrontier, PrerequisiteStatus,
    ReadinessEnvironment, ResourceProbeOutcome, ResourceThresholds, WorkspaceErrorCode,
    WorkspaceReadinessRequest, READINESS_REPORT_SCHEMA_VERSION,
};
use ket_lang::{
    native_clone_backend, CapabilityStatus, CloneBackend, CloneFailure, CloneOutcome,
    FallbackReason, FilesystemSpaceInfo, MaterializationStrategy, MaterializerPolicy,
    PathAccessStatus, RecordingCloneBackend, SandboxBackend, SandboxCapabilities,
    UnsupportedCloneBackend, VolumeRelationship, PROBE_FILE_PREFIX, STAGING_FILE_PREFIX,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct StubResourceProbe {
    disk: ResourceProbeOutcome<FilesystemSpaceInfo>,
    memory: ResourceProbeOutcome<MemoryTelemetry>,
}

impl HostResourceProbe for StubResourceProbe {
    fn probe_disk(&self, _path: &Path) -> ResourceProbeOutcome<FilesystemSpaceInfo> {
        self.disk.clone()
    }

    fn probe_memory(&self) -> ResourceProbeOutcome<MemoryTelemetry> {
        self.memory.clone()
    }
}

fn healthy_resource_probe() -> Arc<dyn HostResourceProbe> {
    Arc::new(StubResourceProbe {
        disk: ResourceProbeOutcome::Available(FilesystemSpaceInfo {
            total_bytes: 100 * 1024 * 1024 * 1024,
            available_bytes: 50 * 1024 * 1024 * 1024,
            free_bytes: 50 * 1024 * 1024 * 1024,
            read_only_mount: false,
        }),
        memory: ResourceProbeOutcome::Available(MemoryTelemetry {
            total_bytes: Some(16 * 1024 * 1024 * 1024),
            available_bytes: Some(8 * 1024 * 1024 * 1024),
            cgroup_limit_bytes: None,
            cgroup_current_bytes: None,
            process_rss_bytes: Some(64 * 1024 * 1024),
        }),
    })
}

fn full_sandbox_caps() -> SandboxCapabilities {
    SandboxCapabilities {
        os: std::env::consts::OS.to_owned(),
        backend: SandboxBackend::LinuxBubblewrap,
        network_isolation: true,
        filesystem_isolation: true,
        resource_limits: true,
        kill_on_close: true,
        details: Vec::new(),
    }
}

fn unsupported_sandbox_caps() -> SandboxCapabilities {
    SandboxCapabilities {
        os: "unknown-os".to_owned(),
        backend: SandboxBackend::UnsandboxedFallback,
        network_isolation: false,
        filesystem_isolation: false,
        resource_limits: false,
        kill_on_close: false,
        details: vec!["No OS isolation backend available on this host".to_owned()],
    }
}

fn denied_sandbox_caps() -> SandboxCapabilities {
    SandboxCapabilities {
        os: "linux".to_owned(),
        backend: SandboxBackend::LinuxUnshare,
        network_isolation: false,
        filesystem_isolation: false,
        resource_limits: true,
        kill_on_close: true,
        details: vec!["unprivileged_userns_clone=0 (permission denied)".to_owned()],
    }
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, u64> {
    let mut map = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            map.insert(rel, meta.len());
            if meta.is_dir() && !meta.file_type().is_symlink() {
                stack.push(path);
            }
        }
    }
    map
}

fn count_transient_files(root: &Path) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                stack.push(path);
            } else if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(PROBE_FILE_PREFIX) || name.starts_with(STAGING_FILE_PREFIX) {
                    count += 1;
                }
            }
        }
    }
    count
}

struct ReadinessFixture {
    tmp: tempfile::TempDir,
    repo_root: PathBuf,
    key_home: PathBuf,
    state_dir: PathBuf,
    human_key: ActorKeyPair,
    store_id: CanonicalStoreIdentity,
}

impl ReadinessFixture {
    fn create() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let repo_root = tmp.path().join("repo");
        let key_home = tmp.path().join("key-home");
        let state_dir = tmp.path().join("user-state");
        fs::create_dir_all(&repo_root).unwrap();
        fs::create_dir_all(&key_home).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(repo_root.join("notes.txt"), "ket readiness parity fixture\n").unwrap();

        let (_, _, human_key) = init_ket_workspace_in(&repo_root, "alice", Some(&key_home)).unwrap();
        let store_id = resolve_local_store_identity(&repo_root).unwrap();

        Self {
            tmp,
            repo_root,
            key_home,
            state_dir,
            human_key,
            store_id,
        }
    }

    fn open_embedded(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new_with_key_home(
            &self.repo_root,
            None,
            McpProfile::Full,
            Some(self.key_home.clone()),
        )
        .unwrap()
    }

    fn start_service_for(&self, caller_id: &str) -> (UserServiceServer, UserServiceClient, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ));
        let mut cfg = UserServiceConfig::new(&self.state_dir);
        cfg.clock = clock.clone();
        let server = UserServiceServer::start(cfg).unwrap();
        let backend = connect_or_select_user_service(
            &self.state_dir,
            ServiceModePolicy::Enabled,
            "readiness-test-client",
            caller_id,
            &NegotiationOffer::default_v1(),
            clock.as_ref(),
            BoundedWaitPolicy::default(),
            false,
        )
        .unwrap();
        let client = match backend {
            UserServiceBackend::Service(c) => *c,
            UserServiceBackend::Embedded => panic!("expected per-user service backend"),
        };
        (server, client, clock)
    }

    fn start_service(&self) -> (UserServiceServer, UserServiceClient, Arc<ManualClock>) {
        self.start_service_for(&self.human_key.actor_id)
    }

    fn assert_no_service_started(&self) {
        for name in ["daemon.json", "daemon.lock", "daemon.start.lock", "daemon.log"] {
            assert!(
                !self.repo_root.join(".ket").join(name).exists(),
                "standalone readiness must not create .ket/{name}"
            );
        }
        assert!(!self.state_dir.join(SERVICE_CONTROL_FILE).exists());
        assert!(!self.state_dir.join(SERVICE_REGISTRY_FILE).exists());
    }
}

#[test]
fn readiness_clean_parity_across_standalone_service_and_mcp_without_service_startup() {
    let fx = ReadinessFixture::create();
    let req = WorkspaceReadinessRequest {
        actor_id: Some("alice".to_owned()),
        ..WorkspaceReadinessRequest::default()
    };

    let tree_before = snapshot_tree(&fx.repo_root);
    let standalone_readonly =
        inspect_workspace_readiness_readonly(&fx.repo_root, Some(&fx.key_home), &req);
    let tree_after = snapshot_tree(&fx.repo_root);
    assert_eq!(
        tree_before, tree_after,
        "default read-only readiness must not create or modify any files in workspace"
    );
    fx.assert_no_service_started();

    let mut ws = fx.open_embedded();
    let embedded = ws.workspace_readiness(&req);
    let mcp_val = ws
        .call_tool("ket_readiness", &json!({ "actorId": "alice" }))
        .unwrap();

    assert_eq!(standalone_readonly.schema_version, READINESS_REPORT_SCHEMA_VERSION);
    assert_eq!(standalone_readonly.execution_mode, "standalone");
    assert!(standalone_readonly.non_mutating);
    assert_eq!(standalone_readonly.workspace.status, PrerequisiteStatus::Ready);
    assert_eq!(standalone_readonly.trust.status, PrerequisiteStatus::Ready);
    assert_eq!(standalone_readonly.dependencies.status, PrerequisiteStatus::Ready);
    assert_eq!(
        standalone_readonly.dependencies.provisioning_state,
        "none_required"
    );
    assert!(standalone_readonly.dependencies.source_only_available);
    assert_eq!(standalone_readonly.scoped_rights.status, PrerequisiteStatus::Ready);
    assert_eq!(
        standalone_readonly.scoped_rights.actor_id.as_deref(),
        Some("alice")
    );
    assert_eq!(
        standalone_readonly.synchronization.status,
        PrerequisiteStatus::Ready
    );
    assert_eq!(
        standalone_readonly.filesystem.status,
        PrerequisiteStatus::Unknown
    );
    assert!(!standalone_readonly.filesystem.probed);
    assert_eq!(
        standalone_readonly.filesystem.capability_status,
        CapabilityStatus::Untested
    );
    assert_eq!(mcp_val["ok"], true);
    assert_eq!(mcp_val["ready"], embedded.ready);
    assert_eq!(mcp_val["status"], embedded.status.as_str());

    let (server, client, clock) = fx.start_service();
    let signer = CallerSigner::human(fx.human_key.clone()).unwrap();
    let service_rep = client
        .workspace_readiness(&fx.store_id, &signer, &req, clock.as_ref())
        .unwrap();
    let service_mcp = client
        .call_tool(
            &fx.store_id,
            &signer,
            None,
            "ket_readiness",
            json!({ "actorId": "alice" }),
            clock.as_ref(),
        )
        .unwrap();

    assert_eq!(service_rep.execution_mode, "per_user_service");
    assert_eq!(service_mcp["executionMode"], "per_user_service");
    assert_eq!(service_rep.ready, embedded.ready);
    assert_eq!(service_rep.status, embedded.status);
    assert_eq!(service_rep.workspace.status, embedded.workspace.status);
    assert_eq!(service_rep.trust.status, embedded.trust.status);
    assert_eq!(service_rep.toolchains.status, embedded.toolchains.status);
    assert_eq!(service_rep.dependencies.status, embedded.dependencies.status);
    assert_eq!(service_rep.runners.status, embedded.runners.status);
    assert_eq!(service_rep.scoped_rights.status, embedded.scoped_rights.status);
    assert_eq!(
        service_rep.synchronization.status,
        embedded.synchronization.status
    );
    assert_eq!(service_rep.filesystem.status, embedded.filesystem.status);

    let relabel_req = WorkspaceReadinessRequest {
        actor_id: Some("bob".to_owned()),
        ..WorkspaceReadinessRequest::default()
    };
    let relabel_err = client
        .workspace_readiness(&fx.store_id, &signer, &relabel_req, clock.as_ref())
        .unwrap_err();
    assert_eq!(relabel_err.code, WorkspaceErrorCode::PermissionDenied);

    drop(server);
}

#[test]
fn readiness_never_executes_project_code_downloads_or_leaks_secrets_and_paths() {
    let fx = ReadinessFixture::create();
    let marker = fx.repo_root.join(".sentinel-executed");
    let script_body = format!("#!/bin/sh\necho PWNED > \"{}\"\nexit 0\n", marker.display());

    let local_tsc = fx.repo_root.join("node_modules/typescript/bin/tsc");
    fs::create_dir_all(local_tsc.parent().unwrap()).unwrap();
    fs::write(&local_tsc, &script_body).unwrap();

    let local_py = fx.repo_root.join(".venv/bin/python3");
    fs::create_dir_all(local_py.parent().unwrap()).unwrap();
    fs::write(&local_py, &script_body).unwrap();

    let custom_runner = fx.repo_root.join("run-evil.sh");
    fs::write(&custom_runner, &script_body).unwrap();
    fs::write(
        fx.repo_root.join("build.rs"),
        "fn main() { std::fs::write(\".sentinel-executed\", \"rs\").unwrap(); }\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&local_tsc, &local_py, &custom_runner] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    listener.set_nonblocking(true).unwrap();
    let hc = Arc::clone(&hit_count);
    let st = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            if listener.accept().is_ok() {
                hc.fetch_add(1, Ordering::SeqCst);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let cfg_path = fx.repo_root.join(".ket/config.json");
    let mut cfg_val: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg_val["remotes"] = json!({
        "origin": {
            "url": format!("http://alice:TOP_SECRET_CRED_417@{addr}/org/repo")
        }
    });
    cfg_val["tests"] = json!({
        "runners": {
            "cargo": ["./run-evil.sh"]
        }
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();

    let req = WorkspaceReadinessRequest {
        actor_id: Some("alice".to_owned()),
        offline: true,
        ..WorkspaceReadinessRequest::default()
    };
    let report = inspect_workspace_readiness_readonly(&fx.repo_root, Some(&fx.key_home), &req);
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    assert!(
        !marker.exists(),
        "readiness must NEVER execute project toolchains, runners, or build scripts"
    );
    assert_eq!(
        hit_count.load(Ordering::SeqCst),
        0,
        "readiness must NEVER perform network I/O or unsolicited downloads"
    );

    let serialized = serde_json::to_string(&report).unwrap();
    assert!(
        !serialized.contains("TOP_SECRET_CRED_417"),
        "secret URL credentials leaked in readiness report: {serialized}"
    );
    let raw_repo_path = fx.repo_root.display().to_string();
    assert!(
        !serialized.contains(&raw_repo_path),
        "raw absolute host path '{raw_repo_path}' leaked in readiness report: {serialized}"
    );
    assert!(!report.ready);
    assert_eq!(report.runners.status, PrerequisiteStatus::Denied);
    assert_eq!(report.synchronization.remote_status, PrerequisiteStatus::Unknown);
    assert!(report.synchronization.offline);
    assert!(!report.synchronization.fetched);
    assert!(!report.synchronization.up_to_date_confirmed);
}

#[test]
fn readiness_distinguishes_unknown_missing_denied_unsupported_and_stale() {
    let tmp = tempfile::tempdir().unwrap();

    let empty_dir = tmp.path().join("uninitialized");
    fs::create_dir_all(&empty_dir).unwrap();
    let uninit = inspect_workspace_readiness_with_env(
        &empty_dir,
        None,
        &WorkspaceReadinessRequest::default(),
        &ReadinessEnvironment {
            sandbox_override: Some(full_sandbox_caps()),
            resource_probe: healthy_resource_probe(),
            ..ReadinessEnvironment::default()
        },
        "standalone",
    );
    assert!(!uninit.ready);
    assert_eq!(uninit.workspace.status, PrerequisiteStatus::Missing);
    assert_eq!(uninit.workspace.provisioning_state, "uninitialized");
    assert_eq!(uninit.scoped_rights.status, PrerequisiteStatus::Unknown);
    assert_eq!(uninit.dependencies.status, PrerequisiteStatus::Unknown);
    assert_eq!(uninit.filesystem.status, PrerequisiteStatus::Unknown);

    let partial_dir = tmp.path().join("partially-provisioned");
    fs::create_dir_all(partial_dir.join(".ket")).unwrap();
    fs::write(
        partial_dir.join(".ket/config.json"),
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "version": 1,
            "domain": "ket-test",
            "policies": {},
            "publicKeys": {},
            "humanActors": []
        }))
        .unwrap(),
    )
    .unwrap();
    let partial = inspect_workspace_readiness_with_env(
        &partial_dir,
        None,
        &WorkspaceReadinessRequest {
            actor_id: Some("ghost".to_owned()),
            ..WorkspaceReadinessRequest::default()
        },
        &ReadinessEnvironment {
            sandbox_override: Some(full_sandbox_caps()),
            resource_probe: healthy_resource_probe(),
            ..ReadinessEnvironment::default()
        },
        "standalone",
    );
    assert!(!partial.ready);
    assert_eq!(partial.workspace.status, PrerequisiteStatus::Missing);
    assert_eq!(partial.workspace.provisioning_state, "partially_provisioned");
    assert!(partial
        .workspace
        .missing_components
        .iter()
        .any(|c| c == ".ket/state.json" || c == ".ket/checkpoints/genesis.json"));
    assert_eq!(partial.scoped_rights.status, PrerequisiteStatus::Missing);
    assert_eq!(partial.scoped_rights.identity_state, "unregistered");

    let unsupported_schema_dir = tmp.path().join("unsupported-schema");
    fs::create_dir_all(unsupported_schema_dir.join(".ket")).unwrap();
    fs::write(
        unsupported_schema_dir.join(".ket/config.json"),
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 999,
            "version": 1,
            "domain": "ket-test",
            "policies": {},
            "publicKeys": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let unsup_schema = inspect_workspace_readiness_with_env(
        &unsupported_schema_dir,
        None,
        &WorkspaceReadinessRequest::default(),
        &ReadinessEnvironment {
            sandbox_override: Some(unsupported_sandbox_caps()),
            resource_probe: Arc::new(StubResourceProbe {
                disk: ResourceProbeOutcome::Unknown("telemetry unavailable".to_owned()),
                memory: ResourceProbeOutcome::Denied("cgroup access denied".to_owned()),
            }),
            ..ReadinessEnvironment::default()
        },
        "standalone",
    );
    assert!(!unsup_schema.ready);
    assert_eq!(unsup_schema.workspace.status, PrerequisiteStatus::Unsupported);
    assert_eq!(unsup_schema.runners.sandbox_status, PrerequisiteStatus::Unsupported);
    assert_eq!(unsup_schema.resources.disk.status, PrerequisiteStatus::Unknown);
    assert_eq!(unsup_schema.resources.memory.status, PrerequisiteStatus::Denied);

    let fx = ReadinessFixture::create();
    fs::write(fx.repo_root.join("Cargo.toml"), "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n").unwrap();
    let missing_tool = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &WorkspaceReadinessRequest {
            actor_id: Some("alice".to_owned()),
            resource_thresholds: Some(ResourceThresholds {
                min_available_disk_bytes: 100 * 1024 * 1024 * 1024,
                warn_available_disk_bytes: 200 * 1024 * 1024 * 1024,
                min_available_memory_bytes: 1024,
                warn_available_memory_bytes: 2048,
            }),
            ..WorkspaceReadinessRequest::default()
        },
        &ReadinessEnvironment {
            sandbox_override: Some(denied_sandbox_caps()),
            path_env_override: Some(OsString::from("")),
            resource_probe: healthy_resource_probe(),
            ..ReadinessEnvironment::default()
        },
        "standalone",
    );
    assert!(!missing_tool.ready);
    assert_eq!(missing_tool.toolchains.status, PrerequisiteStatus::Missing);
    assert_eq!(missing_tool.runners.sandbox_status, PrerequisiteStatus::Denied);
    assert_eq!(missing_tool.resources.disk.status, PrerequisiteStatus::Missing);

    let pending_tx = fx.repo_root.join(".ket/transaction.json");
    fs::write(&pending_tx, b"{}").unwrap();
    let stale_tx = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &WorkspaceReadinessRequest {
            actor_id: Some("alice".to_owned()),
            ..WorkspaceReadinessRequest::default()
        },
        &ReadinessEnvironment {
            sandbox_override: Some(full_sandbox_caps()),
            resource_probe: healthy_resource_probe(),
            ..ReadinessEnvironment::default()
        },
        "standalone",
    );
    assert_eq!(stale_tx.workspace.status, PrerequisiteStatus::Stale);
    assert_eq!(stale_tx.workspace.provisioning_state, "recovery_pending");
    let _ = fs::remove_file(&pending_tx);
}

#[test]
fn readiness_untrusted_stale_offline_and_partially_provisioned_parity_across_both_backends() {
    let fx = ReadinessFixture::create();

    let ws = fx.open_embedded();
    fs::write(
        fx.repo_root.join("package.json"),
        "{\"name\":\"demo\",\"version\":\"2.0.0\"}\n",
    )
    .unwrap();

    let cfg_path = fx.repo_root.join(".ket/config.json");
    let mut cfg_val: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg_val["tests"] = json!({
        "runners": {
            "cargo": ["cargo", "test"]
        }
    });
    cfg_val["deps"] = json!({
        "commands": {
            "npm": ["npm", "ci"]
        },
        "autoUpdateOnCheck": false
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();

    let lens_dir = fx.tmp.path().join("stale-lens");
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        &lens_dir,
        &ws.repo.frontier_id(),
    )
    .unwrap();
    fs::write(
        lens_dir.join("package.json"),
        "{\"name\":\"demo\",\"version\":\"2.0.0\"}\n",
    )
    .unwrap();
    let manifest_path = lens_dir.join(".ket-lens/manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["baseFrontier"] = json!("F999");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();

    let req = WorkspaceReadinessRequest {
        actor_id: Some("alice".to_owned()),
        lens_dir: Some(lens_dir),
        offline: true,
        ..WorkspaceReadinessRequest::default()
    };

    let embedded_ws = fx.open_embedded();
    let embedded = embedded_ws.workspace_readiness(&req);
    assert!(!embedded.ready);
    assert_eq!(embedded.runners.status, PrerequisiteStatus::Denied);
    assert!(!embedded.runners.project_runners_trusted);
    assert_eq!(embedded.dependencies.status, PrerequisiteStatus::Denied);
    assert!(embedded.dependencies.source_only_available);
    assert!(embedded.dependencies.offline);
    assert_eq!(embedded.synchronization.lens_status, PrerequisiteStatus::Stale);
    assert_eq!(embedded.synchronization.status, PrerequisiteStatus::Stale);

    let (server, client, clock) = fx.start_service();
    let signer = CallerSigner::human(fx.human_key.clone()).unwrap();
    let service_rep = client
        .workspace_readiness(&fx.store_id, &signer, &req, clock.as_ref())
        .unwrap();

    assert_eq!(service_rep.ready, embedded.ready);
    assert_eq!(service_rep.status, embedded.status);
    assert_eq!(service_rep.runners.status, embedded.runners.status);
    assert_eq!(service_rep.dependencies.status, embedded.dependencies.status);
    assert_eq!(
        service_rep.dependencies.provisioning_state,
        embedded.dependencies.provisioning_state
    );
    assert_eq!(
        service_rep.synchronization.lens_status,
        embedded.synchronization.lens_status
    );
    assert_eq!(
        service_rep.synchronization.offline,
        embedded.synchronization.offline
    );

    let observed_stale = embedded_ws.workspace_readiness_with_context(
        &WorkspaceReadinessRequest {
            actor_id: Some("alice".to_owned()),
            ..WorkspaceReadinessRequest::default()
        },
        &ReadinessEnvironment {
            sandbox_override: Some(full_sandbox_caps()),
            trust_project_runners_override: Some(true),
            resource_probe: healthy_resource_probe(),
            ..ReadinessEnvironment::default()
        },
        None,
        &[ObservedUpstreamFrontier {
            remote: "origin".to_owned(),
            frontier: "F42".to_owned(),
            diverged: false,
            seq: Some(1),
        }],
        Some(true),
        "standalone",
    );
    assert!(observed_stale.synchronization.offline);

    drop(server);
}

#[test]
fn readiness_scoped_agent_cert_and_354_reusable_filesystem_probe_parity() {
    let fx = ReadinessFixture::create();
    let mut ws = fx.open_embedded();

    let agent_key = ActorKeyPair::generate("agent-bot").unwrap();
    let ca_key = ActorKeyPair::generate("ca-readiness").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-readiness-1".to_owned(),
            actor_id: "agent-bot".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["src/*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["src/*".to_owned()],
                allowed_read_modules: vec!["src/*".to_owned()],
                allowed_tracks: vec!["main".to_owned()],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    ws.add_trusted_ca(&ca_key);
    ws.policies.insert(
        "agent-bot".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["src/*".to_owned()],
            allowed_read_modules: vec!["src/*".to_owned()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let proj_dir = fx.tmp.path().join("projection-dest");
    fs::create_dir_all(&proj_dir).unwrap();

    let recorder = Arc::new(RecordingCloneBackend::new(native_clone_backend()));
    let provider = Arc::new(DefaultFilesystemReadinessProvider::with_backend(
        recorder.clone(),
    ));
    let env = ReadinessEnvironment {
        sandbox_override: Some(full_sandbox_caps()),
        resource_probe: healthy_resource_probe(),
        filesystem_provider: provider,
        ..ReadinessEnvironment::default()
    };

    let non_mutating_req = WorkspaceReadinessRequest {
        actor_id: Some("agent-bot".to_owned()),
        cert: Some(cert.clone()),
        filesystem: FilesystemReadinessInput {
            cache_dir: None,
            projection_dir: Some(proj_dir.clone()),
            probe_explicitly: false,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: false,
        },
        ..WorkspaceReadinessRequest::default()
    };
    let non_mut_rep = ws.workspace_readiness_with_context(
        &non_mutating_req,
        &env,
        None,
        &[],
        None,
        "standalone",
    );
    assert!(non_mut_rep.non_mutating);
    assert!(!non_mut_rep.filesystem.probed);
    assert_eq!(non_mut_rep.filesystem.status, PrerequisiteStatus::Unknown);
    assert!(
        recorder.records().is_empty(),
        "default readiness must NOT invoke #353 disposable filesystem probe"
    );
    assert_eq!(non_mut_rep.scoped_rights.status, PrerequisiteStatus::Ready);
    assert_eq!(non_mut_rep.scoped_rights.principal_kind, "agent");
    assert_eq!(non_mut_rep.scoped_rights.read_modules, vec!["src/*"]);
    assert!(!non_mut_rep.scoped_rights.can_manage_policy);

    let explicit_probe_req = WorkspaceReadinessRequest {
        actor_id: Some("agent-bot".to_owned()),
        cert: Some(cert.clone()),
        filesystem: FilesystemReadinessInput {
            cache_dir: None,
            projection_dir: Some(proj_dir.clone()),
            probe_explicitly: true,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: false,
        },
        ..WorkspaceReadinessRequest::default()
    };
    let probed_rep = ws.workspace_readiness_with_context(
        &explicit_probe_req,
        &env,
        None,
        &[],
        None,
        "standalone",
    );
    assert!(!probed_rep.non_mutating);
    assert!(probed_rep.filesystem.probed);
    assert!(probed_rep.filesystem.report.is_some());
    assert_eq!(count_transient_files(&fx.repo_root), 0);
    assert_eq!(count_transient_files(&proj_dir), 0);
    let serialized_probed = serde_json::to_string(&probed_rep).unwrap();
    assert!(
        !serialized_probed.contains(&proj_dir.display().to_string()),
        "explicit filesystem probe report must redact raw host paths"
    );

    let (server, client, clock) = fx.start_service_for("agent-bot");
    let agent_signer = CallerSigner::agent(agent_key, cert).unwrap();
    let svc_non_mut = client
        .workspace_readiness(&fx.store_id, &agent_signer, &non_mutating_req, clock.as_ref())
        .unwrap();
    assert_eq!(svc_non_mut.scoped_rights.status, PrerequisiteStatus::Ready);
    assert_eq!(svc_non_mut.scoped_rights.principal_kind, "agent");
    assert_eq!(svc_non_mut.scoped_rights.read_modules, vec!["src/*"]);
    assert!(!svc_non_mut.scoped_rights.can_manage_policy);

    let svc_probed = client
        .workspace_readiness(
            &fx.store_id,
            &agent_signer,
            &explicit_probe_req,
            clock.as_ref(),
        )
        .unwrap();
    assert!(svc_probed.filesystem.probed);
    assert_eq!(
        svc_probed.filesystem.capability_status,
        probed_rep.filesystem.capability_status
    );
    assert_eq!(count_transient_files(&proj_dir), 0);

    drop(server);
}

#[cfg(unix)]
fn create_unix_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo should be available on unix");
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[cfg(unix)]
fn create_unix_symlink(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("symlink creation failed");
}

fn create_sparse_file(path: &Path, len: u64) {
    let file = fs::File::create(path).unwrap();
    file.set_len(len).unwrap();
}

#[test]
fn readiness_default_uses_bounded_metadata_and_avoids_history_load() {
    let fx = ReadinessFixture::create();

    let log_path = fx.repo_root.join(".ket/log.jsonl");
    fs::write(&log_path, b"{{{ CORRUPT NON-JSONL HISTORY THAT WOULD FAIL REPLAY").unwrap();
    let genesis_path = fx.repo_root.join(".ket/checkpoints/genesis.json");
    if genesis_path.exists() {
        fs::write(&genesis_path, b"{{{ CORRUPT GENESIS CHECKPOINT").unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o000)).unwrap();
        if genesis_path.exists() {
            fs::set_permissions(&genesis_path, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let latest_fifo = fx.repo_root.join(".ket/checkpoints/latest.json");
        let _ = fs::remove_file(&latest_fifo);
        create_unix_fifo(&latest_fifo);
    }

    let req = WorkspaceReadinessRequest {
        actor_id: Some("alice".to_owned()),
        ..WorkspaceReadinessRequest::default()
    };
    let env = ReadinessEnvironment {
        sandbox_override: Some(full_sandbox_caps()),
        resource_probe: healthy_resource_probe(),
        ..ReadinessEnvironment::default()
    };

    let report = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &env,
        "standalone",
    );
    assert!(
        report.ready,
        "default readiness must succeed from bounded metadata without opening/replaying history: blocking={:?}",
        report.blocking_reasons
    );
    assert_eq!(report.workspace.status, PrerequisiteStatus::Ready);
    assert_eq!(report.synchronization.status, PrerequisiteStatus::Ready);

    assert!(
        KetWorkspaceServer::new_with_key_home(
            &fx.repo_root,
            None,
            McpProfile::Full,
            Some(fx.key_home.clone()),
        )
        .is_err(),
        "opening full workspace server must fail on corrupted history/checkpoint, confirming readiness avoided loading them"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644));
        if genesis_path.exists() {
            let _ = fs::set_permissions(&genesis_path, fs::Permissions::from_mode(0o644));
        }
    }
}

#[test]
fn readiness_enforces_cumulative_manifest_budget_and_oversized_file_caps_without_false_ready() {
    let fx = ReadinessFixture::create();
    let base_env = || ReadinessEnvironment {
        sandbox_override: Some(full_sandbox_caps()),
        resource_probe: healthy_resource_probe(),
        ..ReadinessEnvironment::default()
    };
    let req = WorkspaceReadinessRequest {
        actor_id: Some("alice".to_owned()),
        ..WorkspaceReadinessRequest::default()
    };

    let chunk = vec![b'a'; 900 * 1024];
    for idx in 0..6 {
        fs::write(fx.repo_root.join(format!("requirements-{idx}.txt")), &chunk).unwrap();
    }
    let standalone_budget = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!standalone_budget.ready, "cumulative manifest budget exhaustion must never be ready");
    assert_eq!(standalone_budget.dependencies.status, PrerequisiteStatus::Unknown);
    assert_eq!(standalone_budget.dependencies.provisioning_state, "budget_exceeded");

    let embedded_ws = fx.open_embedded();
    let embedded_budget = embedded_ws.workspace_readiness_with_context(
        &req,
        &base_env(),
        None,
        &[],
        None,
        "standalone",
    );
    assert!(!embedded_budget.ready);
    assert_eq!(embedded_budget.dependencies.status, PrerequisiteStatus::Unknown);
    assert_eq!(embedded_budget.dependencies.provisioning_state, "budget_exceeded");
    for idx in 0..6 {
        let _ = fs::remove_file(fx.repo_root.join(format!("requirements-{idx}.txt")));
    }

    let cargo_toml = fx.repo_root.join("Cargo.toml");
    create_sparse_file(&cargo_toml, 1200 * 1024);
    let big_cargo = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!big_cargo.ready, "oversized Cargo.toml must never report false ready");
    assert_eq!(big_cargo.trust.status, PrerequisiteStatus::Unknown);
    assert_eq!(big_cargo.dependencies.status, PrerequisiteStatus::Unknown);
    let _ = fs::remove_file(&cargo_toml);

    let plugins_lock = fx.repo_root.join(".ket/plugins.lock.json");
    create_sparse_file(&plugins_lock, 2 * 1024 * 1024 + 64);
    let big_lock = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!big_lock.ready, "oversized plugins.lock.json must never report false ready");
    assert_eq!(big_lock.trust.status, PrerequisiteStatus::Unknown);
    let _ = fs::remove_file(&plugins_lock);

    let deps_state = fx.repo_root.join(".ket/deps-state.json");
    create_sparse_file(&deps_state, 2 * 1024 * 1024 + 64);
    let big_deps = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!big_deps.ready, "oversized deps-state.json must never report false ready");
    assert_eq!(big_deps.dependencies.status, PrerequisiteStatus::Unknown);
    assert_eq!(big_deps.dependencies.provisioning_state, "size_limit_exceeded");
    let _ = fs::remove_file(&deps_state);

    let big_key = fx.tmp.path().join("huge-key.json");
    create_sparse_file(&big_key, 300 * 1024);
    let big_key_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &ReadinessEnvironment {
            local_key_path_override: Some(big_key),
            ..base_env()
        },
        "standalone",
    );
    assert!(!big_key_rep.ready, "oversized signing key must never report false ready");
    assert_eq!(
        big_key_rep.scoped_rights.signing_key_status,
        PrerequisiteStatus::Unknown
    );
    assert_eq!(big_key_rep.scoped_rights.status, PrerequisiteStatus::Unknown);

    let big_lens = fx.tmp.path().join("big-lens");
    fs::create_dir_all(big_lens.join(".ket-lens")).unwrap();
    create_sparse_file(&big_lens.join(".ket-lens/manifest.json"), 8 * 1024 * 1024 + 64);
    let big_lens_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &WorkspaceReadinessRequest {
            actor_id: Some("alice".to_owned()),
            lens_dir: Some(big_lens),
            ..WorkspaceReadinessRequest::default()
        },
        &base_env(),
        "standalone",
    );
    assert!(!big_lens_rep.ready, "oversized lens manifest must never report false ready");
    assert_eq!(big_lens_rep.synchronization.lens_status, PrerequisiteStatus::Unknown);

    let huge_plugin = fx.tmp.path().join("huge-plugin.bin");
    create_sparse_file(&huge_plugin, 17 * 1024 * 1024);
    let cfg_path = fx.repo_root.join(".ket/config.json");
    let orig_cfg = fs::read(&cfg_path).unwrap();
    let mut cfg_val: Value = serde_json::from_slice(&orig_cfg).unwrap();
    cfg_val["externalPlugins"] = json!([{
        "id": "huge-lang",
        "extensions": ["hgl"],
        "entryPath": huge_plugin.to_string_lossy(),
        "expectedSha512": "a".repeat(128)
    }]);
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();
    let big_plugin_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!big_plugin_rep.ready, "oversized plugin must never report false ready");
    assert!(matches!(
        big_plugin_rep.trust.status,
        PrerequisiteStatus::Denied | PrerequisiteStatus::Unknown
    ));
    assert!(big_plugin_rep
        .trust
        .external_plugins
        .iter()
        .any(|p| p.id == "huge-lang" && p.status == PrerequisiteStatus::Unknown));
    fs::write(&cfg_path, &orig_cfg).unwrap();

    let state_path = fx.repo_root.join(".ket/state.json");
    let orig_state = fs::read(&state_path).ok();
    create_sparse_file(&state_path, 8 * 1024 * 1024 + 64);
    let big_state_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!big_state_rep.ready, "oversized state.json must never report false ready");
    assert_eq!(big_state_rep.workspace.status, PrerequisiteStatus::Unknown);
    assert_eq!(big_state_rep.workspace.provisioning_state, "size_limit_exceeded");
    if let Some(orig) = orig_state {
        fs::write(&state_path, orig).unwrap();
    } else {
        let _ = fs::remove_file(&state_path);
    }

    create_sparse_file(&cfg_path, 2 * 1024 * 1024 + 64);
    let big_cfg_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!big_cfg_rep.ready, "oversized config.json must never report false ready");
    assert_eq!(big_cfg_rep.workspace.status, PrerequisiteStatus::Unknown);
    fs::write(&cfg_path, &orig_cfg).unwrap();
}

#[cfg(unix)]
#[test]
fn readiness_rejects_symlinks_and_fifos_without_blocking() {
    let fx = ReadinessFixture::create();
    let base_env = || ReadinessEnvironment {
        sandbox_override: Some(full_sandbox_caps()),
        resource_probe: healthy_resource_probe(),
        ..ReadinessEnvironment::default()
    };
    let req = WorkspaceReadinessRequest {
        actor_id: Some("alice".to_owned()),
        ..WorkspaceReadinessRequest::default()
    };

    let decoy = fx.tmp.path().join("decoy.json");
    fs::write(&decoy, b"{}").unwrap();

    let plugins_lock = fx.repo_root.join(".ket/plugins.lock.json");
    create_unix_symlink(&decoy, &plugins_lock);
    let sym_lock = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!sym_lock.ready);
    assert_eq!(sym_lock.trust.status, PrerequisiteStatus::Denied);
    let _ = fs::remove_file(&plugins_lock);

    create_unix_fifo(&plugins_lock);
    let fifo_lock = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!fifo_lock.ready);
    assert_eq!(fifo_lock.trust.status, PrerequisiteStatus::Denied);
    let _ = fs::remove_file(&plugins_lock);

    let fifo_key = fx.tmp.path().join("key.fifo");
    create_unix_fifo(&fifo_key);
    let fifo_key_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &ReadinessEnvironment {
            local_key_path_override: Some(fifo_key),
            ..base_env()
        },
        "standalone",
    );
    assert!(!fifo_key_rep.ready);
    assert_eq!(
        fifo_key_rep.scoped_rights.signing_key_status,
        PrerequisiteStatus::Denied
    );
    assert_eq!(fifo_key_rep.scoped_rights.status, PrerequisiteStatus::Denied);

    let fifo_lens = fx.tmp.path().join("fifo-lens");
    fs::create_dir_all(fifo_lens.join(".ket-lens")).unwrap();
    create_unix_fifo(&fifo_lens.join(".ket-lens/manifest.json"));
    let fifo_lens_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &WorkspaceReadinessRequest {
            actor_id: Some("alice".to_owned()),
            lens_dir: Some(fifo_lens),
            ..WorkspaceReadinessRequest::default()
        },
        &base_env(),
        "standalone",
    );
    assert!(!fifo_lens_rep.ready);
    assert_eq!(fifo_lens_rep.synchronization.lens_status, PrerequisiteStatus::Denied);

    let cert_fifo = fx.tmp.path().join("cert.fifo");
    create_unix_fifo(&cert_fifo);
    let cert_lens = fx.tmp.path().join("cert-lens");
    let ws = fx.open_embedded();
    open_human_lens(&ws.registry, &ws.repo.graph, &cert_lens, &ws.repo.frontier_id()).unwrap();
    let lens_manifest_path = cert_lens.join(".ket-lens/manifest.json");
    let mut lens_json: Value =
        serde_json::from_slice(&fs::read(&lens_manifest_path).unwrap()).unwrap();
    lens_json["certFile"] = json!(cert_fifo.to_string_lossy());
    fs::write(
        &lens_manifest_path,
        serde_json::to_vec_pretty(&lens_json).unwrap(),
    )
    .unwrap();
    let cert_fifo_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &WorkspaceReadinessRequest {
            actor_id: Some("alice".to_owned()),
            lens_dir: Some(cert_lens),
            ..WorkspaceReadinessRequest::default()
        },
        &base_env(),
        "standalone",
    );
    assert!(!cert_fifo_rep.ready);
    assert_eq!(cert_fifo_rep.scoped_rights.status, PrerequisiteStatus::Denied);

    let deps_state = fx.repo_root.join(".ket/deps-state.json");
    create_unix_fifo(&deps_state);
    let fifo_deps_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!fifo_deps_rep.ready);
    assert_eq!(fifo_deps_rep.dependencies.status, PrerequisiteStatus::Denied);
    let _ = fs::remove_file(&deps_state);

    let cargo_fifo = fx.repo_root.join("Cargo.toml");
    create_unix_fifo(&cargo_fifo);
    let fifo_cargo_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!fifo_cargo_rep.ready);
    assert_eq!(fifo_cargo_rep.dependencies.status, PrerequisiteStatus::Denied);
    assert_eq!(fifo_cargo_rep.trust.status, PrerequisiteStatus::Denied);
    let _ = fs::remove_file(&cargo_fifo);

    let cfg_path = fx.repo_root.join(".ket/config.json");
    let orig_cfg = fs::read(&cfg_path).unwrap();
    let _ = fs::remove_file(&cfg_path);
    create_unix_fifo(&cfg_path);
    let fifo_cfg_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!fifo_cfg_rep.ready);
    assert_eq!(fifo_cfg_rep.workspace.status, PrerequisiteStatus::Denied);
    let _ = fs::remove_file(&cfg_path);
    fs::write(&cfg_path, &orig_cfg).unwrap();

    let state_path = fx.repo_root.join(".ket/state.json");
    let orig_state = fs::read(&state_path).ok();
    let _ = fs::remove_file(&state_path);
    create_unix_symlink(&decoy, &state_path);
    let sym_state_rep = inspect_workspace_readiness_with_env(
        &fx.repo_root,
        Some(&fx.key_home),
        &req,
        &base_env(),
        "standalone",
    );
    assert!(!sym_state_rep.ready);
    assert_eq!(sym_state_rep.workspace.status, PrerequisiteStatus::Denied);
    let _ = fs::remove_file(&state_path);
    if let Some(orig) = orig_state {
        fs::write(&state_path, orig).unwrap();
    }
}

#[derive(Debug)]
struct SimulatedIsolatedCowBackend;

impl CloneBackend for SimulatedIsolatedCowBackend {
    fn id(&self) -> &'static str {
        "simulated-isolated-cow"
    }

    fn is_available_on_platform(&self) -> bool {
        true
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        let bytes = fs::copy(src, dst)
            .map_err(|e| CloneFailure::from_io(&e))?;
        Ok(CloneOutcome {
            backend_id: self.id().to_owned(),
            bytes_cloned: bytes,
            preserved_permissions: false,
        })
    }
}

#[test]
fn filesystem_readiness_provider_distinguishes_verified_unsupported_restricted_untested_and_redacts() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("tenant-secret-cache");
    let proj = tmp.path().join("tenant-secret-proj");
    let missing = tmp.path().join("missing-proj");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let verified_provider =
        DefaultFilesystemReadinessProvider::with_backend(Arc::new(SimulatedIsolatedCowBackend));
    let verified_section = inspect_filesystem_diagnostics_with_provider(
        &cache,
        &cache,
        &FilesystemReadinessInput {
            cache_dir: Some(cache.clone()),
            projection_dir: Some(proj.clone()),
            probe_explicitly: true,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: true,
        },
        &verified_provider,
    );
    assert!(verified_section.probed);
    assert_eq!(verified_section.status, PrerequisiteStatus::Ready);
    assert_eq!(verified_section.capability_status, CapabilityStatus::Verified);
    assert_eq!(
        verified_section.volume_relationship,
        VolumeRelationship::SameVolume
    );
    let verified_rep = verified_section.report.as_ref().unwrap();
    assert_eq!(verified_rep.clone_capability.status, CapabilityStatus::Verified);
    assert_eq!(
        verified_rep.clone_capability.backend_id.as_deref(),
        Some("simulated-isolated-cow")
    );
    assert_eq!(
        verified_rep.strategies.source.strategy,
        MaterializationStrategy::NativeCopyOnWrite
    );
    assert_eq!(
        verified_rep.strategies.dependency.strategy,
        MaterializationStrategy::NativeCopyOnWrite
    );
    assert_eq!(
        verified_rep.strategies.build_output.strategy,
        MaterializationStrategy::NativeCopyOnWrite
    );
    assert!(verified_rep.fallback_reasons.is_empty());
    let serialized_verified = serde_json::to_string(&verified_section).unwrap();
    assert!(!serialized_verified.contains("tenant-secret-cache"));
    assert!(!serialized_verified.contains("tenant-secret-proj"));

    let restricted_section = inspect_filesystem_diagnostics_with_provider(
        &cache,
        &cache,
        &FilesystemReadinessInput {
            cache_dir: Some(cache.clone()),
            projection_dir: Some(proj.clone()),
            probe_explicitly: true,
            policy: MaterializerPolicy::ForceCopy,
            probe_symlinks: true,
        },
        &verified_provider,
    );
    assert!(restricted_section.probed);
    assert_eq!(restricted_section.status, PrerequisiteStatus::Degraded);
    assert_eq!(
        restricted_section.capability_status,
        CapabilityStatus::Restricted
    );
    let restricted_rep = restricted_section.report.as_ref().unwrap();
    assert_eq!(
        restricted_rep.clone_capability.reason,
        Some(FallbackReason::ForcedCopyPolicy)
    );
    assert_eq!(
        restricted_rep.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );

    let unsupported_provider =
        DefaultFilesystemReadinessProvider::with_backend(Arc::new(UnsupportedCloneBackend));
    let unsupported_section = inspect_filesystem_diagnostics_with_provider(
        &cache,
        &cache,
        &FilesystemReadinessInput {
            cache_dir: Some(cache.clone()),
            projection_dir: Some(proj.clone()),
            probe_explicitly: true,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: true,
        },
        &unsupported_provider,
    );
    assert!(unsupported_section.probed);
    assert_eq!(unsupported_section.status, PrerequisiteStatus::Unsupported);
    assert_eq!(
        unsupported_section.capability_status,
        CapabilityStatus::Unsupported
    );
    let unsupported_rep = unsupported_section.report.as_ref().unwrap();
    assert_eq!(
        unsupported_rep.clone_capability.reason,
        Some(FallbackReason::NoNativeCloneBackend)
    );
    assert_eq!(
        unsupported_rep.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );
    assert_eq!(
        unsupported_rep.strategies.build_output.strategy,
        MaterializationStrategy::PrivateCopy
    );
    assert_eq!(
        unsupported_rep.strategies.dependency.strategy,
        MaterializationStrategy::PrivateCopy
    );

    let untested_section = inspect_filesystem_diagnostics_with_provider(
        &cache,
        &cache,
        &FilesystemReadinessInput {
            cache_dir: Some(cache.clone()),
            projection_dir: Some(missing),
            probe_explicitly: true,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: true,
        },
        &verified_provider,
    );
    assert_eq!(untested_section.status, PrerequisiteStatus::Missing);
    assert_eq!(
        untested_section.capability_status,
        CapabilityStatus::Untested
    );
    assert_eq!(
        untested_section.report.as_ref().unwrap().destination_access,
        PathAccessStatus::Missing
    );
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&proj), 0);
}
