//! CLI commands (`ket service ...`), per-user isolated service launch, and explicit
//! default-disabled backend selection with fail-closed enabled mode (`#408`).

use crate::{cli_contract, daily, find_ket_workspace_root};
use ket_core::{
    resolve_config_strict, set_scoped_config_with, ConfigPaths, ConfigScope, ConfigValue,
};
use ket_crypto::persistence::WorkspaceLock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, DrainReason, NegotiationOffer,
    OwnershipCoordinator, OwnershipPhase, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, default_user_service_state_dir, ensure_private_state_dir,
    refuse_symlink, resolve_local_store_identity, transition_legacy_daemon, CallerSigner,
    DiscoveryTrigger, DisposableRegistry, HostEvictionPolicy, LocalOpenOptions,
    UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    SERVICE_LOG_FILE, SERVICE_REGISTRY_FILE, SERVICE_START_LOCK_FILE,
};
use ket_daemon::{
    resolve_local_signer, validate_external_key_path, LocalLensManifest, SystemClock,
    WorkspaceError,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(windows)]
use win_custody::Launch as Command;

const START_LOCK_TIMEOUT_SECS: u64 = 15;
const SERVICE_STOP_WAIT_SECS: u64 = 15;
const CONTROL_CALLER_ID: &str = "ket-service-ctl";

/// Explicit optional per-user persistent service management (`ket service`).
///
/// Disabled by default: standalone Ket installations never launch or contact a background
/// service. Once enabled with `ket service enable`, the per-user service exclusively owns
/// local workspace execution on demand with zero silent fallback.
#[derive(clap::Args)]
pub(super) struct Options {
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Args, Clone, Default)]
struct LaunchFlags {
    /// Override per-user service state directory (defaults to `KET_SERVICE_STATE_DIR` / `KET_HOME/service` / `~/.ket/service`)
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Bind an explicit loopback port instead of an ephemeral port (`0`)
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Idle seconds before unloading inactive workspaces back to cold/dormant state
    #[arg(long)]
    workspace_unload_secs: Option<u64>,
    /// Idle grace seconds before unloading under memory pressure
    #[arg(long)]
    pressure_idle_secs: Option<u64>,
    /// Optional attributed live-byte ceiling that triggers memory pressure unloading (e.g. `32MiB`)
    #[arg(long)]
    pressure_live_bytes: Option<String>,
    /// Optional maximum number of simultaneously resident workspaces
    #[arg(long)]
    max_resident: Option<usize>,
    /// Refuse to auto-stop live legacy per-repository daemons instead of draining them cleanly
    #[arg(long)]
    no_auto_stop_legacy: bool,
    /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Explicitly enable and start the per-user service as the sole local workspace backend
    Enable(Box<LaunchFlags>),
    /// Gracefully drain, stop, release ownership, and restore standalone embedded execution
    Disable {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Start the per-user service (detached by default, or in-process with --foreground)
    Start {
        #[command(flatten)]
        launch: Box<LaunchFlags>,
        /// Run in the foreground attached to this terminal
        #[arg(long)]
        foreground: bool,
        #[arg(long, hide = true)]
        managed: bool,
    },
    /// Intentionally stop the per-user service while keeping enabled mode active (fail-closed)
    Stop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Drain in-flight mutations, stop the running service, and launch a fresh epoch cleanly
    Restart(Box<LaunchFlags>),
    /// Show ownership phase, fencing epoch, endpoint health, and repository residency counts
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// List lazily registered repositories and their residency state without waking cold stores
    Stores {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Print the per-user service background log
    Logs {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

/// Selected local execution backend for a specific repository store.
pub(crate) enum SelectedStoreBackend {
    /// Run standalone embedded execution (only when per-user service mode is disabled).
    Embedded,
    /// Route exclusively through the authenticated per-user service with client-side proofs.
    PerUserService {
        client: Box<UserServiceClient>,
        store: CanonicalStoreIdentity,
        signer: CallerSigner,
    },
}

impl Options {
    pub(super) const fn is_logs(&self) -> bool {
        matches!(self.action, Action::Logs { .. })
    }

    pub(super) fn run(self) -> Result<(), String> {
        match self.action {
            Action::Enable(flags) => run_enable(&flags),
            Action::Disable { state_dir } => run_disable(state_dir.as_deref()),
            Action::Start {
                launch,
                foreground,
                managed,
            } => run_start(&launch, foreground, managed),
            Action::Stop { state_dir } => run_stop(state_dir.as_deref()),
            Action::Restart(flags) => run_restart(&flags),
            Action::Status { state_dir } => run_status(state_dir.as_deref()),
            Action::Stores { state_dir } => run_stores(state_dir.as_deref()),
            Action::Logs { state_dir } => run_logs(state_dir.as_deref()),
        }
    }
}

fn resolve_state_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if !dir.is_absolute() {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::invalid_invocation("--state-dir must be an absolute path"),
            ));
        }
        return Ok(dir.to_path_buf());
    }
    default_user_service_state_dir().map_err(cli_contract::map_workspace_err)
}

fn cli_client_id() -> String {
    format!("ket-cli-{}", std::process::id())
}

/// Resolve the effective [`ServiceModePolicy`] from Ket's layered configuration (`service.mode` /
/// `KET_SERVICE_MODE`). Defaults strictly to [`ServiceModePolicy::Disabled`].
pub(crate) fn effective_service_mode(
    repo_root: Option<&Path>,
    lens_root: Option<&Path>,
) -> Result<ServiceModePolicy, String> {
    let cfg_paths = ConfigPaths::discover(repo_root, lens_root, |k| std::env::var(k).ok());
    let resolved = resolve_config_strict(&cfg_paths, &[])?;
    let raw = resolved
        .value("service.mode")
        .and_then(ConfigValue::as_str)
        .unwrap_or("embedded");
    match raw {
        "service" => Ok(ServiceModePolicy::Enabled),
        "embedded" | "auto" => Ok(ServiceModePolicy::Disabled),
        other => Err(cli_contract::map_workspace_err(
            WorkspaceError::invalid_invocation(format!(
                "Invalid effective service.mode '{other}'; expected embedded, auto, or service"
            )),
        )),
    }
}

/// Fail closed when a CLI command that still opens [`ket_daemon::KetWorkspaceServer`] directly
/// is invoked while per-user service mode (`service.mode = "service"`) is enabled.
///
/// Guarantees zero silent fallback to embedded workspace execution for unsupported commands.
pub(crate) fn fail_closed_if_service_enabled(
    command: &str,
    repo_root: Option<&Path>,
    lens_root: Option<&Path>,
) -> Result<(), String> {
    if effective_service_mode(repo_root, lens_root)? == ServiceModePolicy::Enabled {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(format!(
                "Command `ket {command}` is not routed through the enabled per-user service; refusing direct embedded workspace access (fail-closed)"
            ))
            .with_next_step(
                "Use per-user service commands (`ket status`, `ket check`, `ket land`, `ket sync`, `ket serve`, `ket agent-proxy`, `ket service ...`).",
            )
            .with_next_step(
                "Or run `ket service disable` first to restore standalone embedded execution.",
            )
            .with_details(json!({
                "kind": "service_command_unsupported",
                "command": command,
            })),
        ));
    }
    Ok(())
}

/// Fail closed when a user tries to start a legacy per-repository daemon while the optional
/// per-user service is enabled.
pub(crate) fn ensure_legacy_daemon_allowed(store_root: &Path) -> Result<(), String> {
    if effective_service_mode(Some(store_root), None)? == ServiceModePolicy::Enabled {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::conflict(
                "Legacy per-repository `ket daemon start` is blocked while per-user service mode is enabled",
            )
            .with_next_step("Use `ket service status` to inspect the active per-user service.")
            .with_next_step(
                "Or run `ket service disable` first to restore standalone/legacy execution.",
            ),
        ));
    }
    Ok(())
}

/// Notify the enabled per-user service of a newly cloned local repository in Cold state without
/// opening, warming, or subscribing it to any remote. No-op when service mode is disabled.
pub(crate) fn notify_clone_if_enabled(dest: &Path) -> Result<(), String> {
    let mode = effective_service_mode(Some(dest), Some(dest))?;
    let state_dir = default_user_service_state_dir().map_err(cli_contract::map_workspace_err)?;
    let clock = SystemClock::new();
    match connect_or_select_user_service(
        &state_dir,
        mode,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        BoundedWaitPolicy::default(),
        true,
    )
    .map_err(cli_contract::map_workspace_err)?
    {
        UserServiceBackend::Embedded => Ok(()),
        UserServiceBackend::Service(client) => {
            client
                .register_local_store(dest, DiscoveryTrigger::Clone)
                .map_err(cli_contract::map_workspace_err)?;
            Ok(())
        }
    }
}

/// Read lightweight public-key/keyId metadata from `<store_root>/.ket/config.json` without
/// opening a [`ket_daemon::KetWorkspaceServer`], and resolve the caller's client-side ML-DSA-87
/// signing identity. Private keys remain strictly inside the CLI process.
pub(crate) fn resolve_caller_signer_for_store(
    store_root: &Path,
    lens_root: Option<&Path>,
    manifest: Option<&LocalLensManifest>,
    explicit_key_file: Option<&Path>,
    explicit_cert_file: Option<&Path>,
) -> Result<(CanonicalStoreIdentity, CallerSigner), String> {
    let store = resolve_local_store_identity(store_root).map_err(cli_contract::map_workspace_err)?;
    let canonical_root = &store.canonical_store_root;

    let (key, cert) = if let Some(kp_path) = explicit_key_file {
        if let Some(lr) = lens_root {
            validate_external_key_path(kp_path, lr, &[canonical_root])?;
        }
        let key = daily::load_key_pair_from_file(kp_path)?;
        let cert = explicit_cert_file
            .map(daily::load_cert_from_file)
            .transpose()?;
        (key, cert)
    } else if let Some(env_key) = std::env::var_os("KET_SIGNING_KEY") {
        let key = daily::load_key_pair_from_file(Path::new(&env_key))?;
        let cert = explicit_cert_file
            .map(daily::load_cert_from_file)
            .transpose()?;
        (key, cert)
    } else if let (Some(lr), Some(m)) = (lens_root, manifest) {
        if let Some(ref kp_path) = m.key_file {
            m.validate_bindings(lr, &[canonical_root])?;
            let key = daily::load_key_pair_from_file(kp_path)?;
            let cert_path = explicit_cert_file.or(m.cert_file.as_deref());
            let cert = cert_path.map(daily::load_cert_from_file).transpose()?;
            (key, cert)
        } else {
            let key = resolve_default_human_key_readonly(canonical_root)?;
            let cert = explicit_cert_file
                .map(daily::load_cert_from_file)
                .transpose()?;
            (key, cert)
        }
    } else {
        let key = resolve_default_human_key_readonly(canonical_root)?;
        let cert = explicit_cert_file
            .map(daily::load_cert_from_file)
            .transpose()?;
        (key, cert)
    };

    let signer = match cert {
        Some(c) => CallerSigner::agent(key, c).map_err(cli_contract::map_workspace_err)?,
        None => CallerSigner::human(key).map_err(cli_contract::map_workspace_err)?,
    };
    Ok((store, signer))
}

fn resolve_default_human_key_readonly(
    store_root: &Path,
) -> Result<ket_crypto::ActorKeyPair, String> {
    let config_path = store_root.join(".ket").join("config.json");
    let raw = fs::read(&config_path)
        .map_err(|e| format!("Read {}: {e}", config_path.display()))?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("Parse {}: {e}", config_path.display()))?;
    let key_id = parsed
        .get("keyId")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut public_keys = BTreeMap::new();
    if let Some(map) = parsed
        .get("publicKeys")
        .and_then(serde_json::Value::as_object)
    {
        for (actor, pk) in map {
            if let Some(pk_str) = pk.as_str() {
                public_keys.insert(actor.clone(), pk_str.to_owned());
            }
        }
    }
    let mut enrolled_actors = BTreeSet::new();
    if let Some(map) = parsed
        .get("policies")
        .and_then(serde_json::Value::as_object)
    {
        for actor in map.keys() {
            enrolled_actors.insert(actor.clone());
        }
    }
    let mut revoked_actors = BTreeSet::new();
    if let Some(map) = parsed
        .pointer("/access/revokedActors")
        .and_then(serde_json::Value::as_object)
    {
        for actor in map.keys() {
            revoked_actors.insert(actor.clone());
        }
    }
    resolve_local_signer(
        store_root,
        key_id.as_deref(),
        None,
        &revoked_actors,
        &enrolled_actors,
        &public_keys,
    )
}

/// Select the sole execution backend for a repository operation with fail-closed semantics
/// when per-user service mode is enabled.
///
/// - When `service.mode` is disabled (default): returns [`SelectedStoreBackend::Embedded`]
///   (still enforcing competing-owner fencing if a service `owner.lock` is held).
/// - When `service.mode` is enabled: connects to the per-user service pinned to the resolved
///   caller identity, failing closed on any unavailability, auth, or compatibility error with
///   zero silent fallback to embedded execution.
pub(crate) fn select_backend_for_store(
    store_root: &Path,
    lens_root: Option<&Path>,
    manifest: Option<&LocalLensManifest>,
    explicit_key_file: Option<&Path>,
    explicit_cert_file: Option<&Path>,
) -> Result<SelectedStoreBackend, String> {
    let mode = effective_service_mode(Some(store_root), lens_root)?;
    let state_dir = default_user_service_state_dir().map_err(cli_contract::map_workspace_err)?;
    let clock = SystemClock::new();

    if mode == ServiceModePolicy::Disabled {
        let _ = connect_or_select_user_service(
            &state_dir,
            ServiceModePolicy::Disabled,
            &cli_client_id(),
            CONTROL_CALLER_ID,
            &NegotiationOffer::default_v1(),
            &clock,
            BoundedWaitPolicy::default(),
            false,
        )
        .map_err(cli_contract::map_workspace_err)?;
        return Ok(SelectedStoreBackend::Embedded);
    }

    let (store, signer) = resolve_caller_signer_for_store(
        store_root,
        lens_root,
        manifest,
        explicit_key_file,
        explicit_cert_file,
    )?;

    let op_wait_policy = BoundedWaitPolicy {
        readiness_timeout_ms: 60_000,
        ..BoundedWaitPolicy::default()
    };
    let backend = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        signer.actor_id(),
        &NegotiationOffer::default_v1(),
        &clock,
        op_wait_policy,
        true,
    )
    .map_err(cli_contract::map_workspace_err)?;

    match backend {
        UserServiceBackend::Service(client) => Ok(SelectedStoreBackend::PerUserService {
            client,
            store,
            signer,
        }),
        UserServiceBackend::Embedded => Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Invariant violation: embedded backend returned while per-user service is enabled",
            ),
        )),
    }
}

/// Connect directly to an active per-user service for an explicit `CallerSigner` (used by
/// `ket serve` and `ket agent-proxy` with fail-closed `--backend service` or enabled mode).
pub(crate) fn connect_service_for_signer(
    signer: &CallerSigner,
    state_dir_override: Option<&Path>,
) -> Result<UserServiceClient, String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let clock = SystemClock::new();
    let op_wait_policy = BoundedWaitPolicy {
        readiness_timeout_ms: 60_000,
        ..BoundedWaitPolicy::default()
    };
    match connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        signer.actor_id(),
        &NegotiationOffer::default_v1(),
        &clock,
        op_wait_policy,
        true,
    )
    .map_err(cli_contract::map_workspace_err)?
    {
        UserServiceBackend::Service(client) => Ok(*client),
        UserServiceBackend::Embedded => Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Per-user service is required but embedded backend was returned",
            ),
        )),
    }
}

fn build_server_config(
    state_dir: PathBuf,
    flags: &LaunchFlags,
) -> Result<UserServiceConfig, String> {
    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    let resolved_cfg = resolve_config_strict(&cfg_paths, &[])?;
    let mut host_policy = HostEvictionPolicy::default();
    if let Some(secs) = flags.workspace_unload_secs.or_else(|| {
        resolved_cfg
            .value("daemon.workspaceUnloadSecs")
            .and_then(ConfigValue::as_u64)
    }) {
        host_policy.workspace.idle_unload_after = Duration::from_secs(secs);
    }
    if let Some(secs) = flags.pressure_idle_secs.or_else(|| {
        resolved_cfg
            .value("daemon.pressureIdleSecs")
            .and_then(ConfigValue::as_u64)
    }) {
        host_policy.workspace.pressure_unload_after = Duration::from_secs(secs);
    }
    if let Some(ref raw_limit) = flags.pressure_live_bytes {
        let trimmed = raw_limit.trim();
        host_policy.workspace.pressure_live_bytes_threshold =
            if trimmed == "0" || trimmed.is_empty() {
                None
            } else {
                Some(ket_core::parse_byte_size_str(trimmed).ok_or_else(|| {
                    format!("Invalid --pressure-live-bytes value '{raw_limit}'")
                })?)
            };
    } else if let Some(val) = resolved_cfg.value("daemon.pressureLiveBytes") {
        host_policy.workspace.pressure_live_bytes_threshold = val.as_u64();
    }
    if let Some(max_res) = flags.max_resident {
        host_policy.max_resident_workspaces = Some(max_res.max(1));
    }
    if let Some(agg_bytes) = resolved_cfg
        .value("service.aggregateCacheBytes")
        .and_then(ConfigValue::as_u64)
    {
        if agg_bytes > 0 {
            host_policy.max_total_attributed_bytes = Some(agg_bytes);
        }
    }

    let effective_unsandboxed = flags.unsafe_unsandboxed_witnesses
        || resolved_cfg
            .value("sandbox.allowUnsandboxed")
            .and_then(ConfigValue::as_bool)
            .unwrap_or(false);
    let event_replay_capacity = resolved_cfg
        .value("daemon.eventReplayCapacity")
        .and_then(ConfigValue::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&c| c > 0)
        .unwrap_or(ket_core::DEFAULT_EVENT_REPLAY_CAPACITY);

    let mut open_options = LocalOpenOptions::default().with_profile(ket_daemon::McpProfile::Full);
    open_options.unsafe_unsandboxed_witnesses = effective_unsandboxed;

    let mut cfg = UserServiceConfig::new(state_dir);
    cfg.port = flags.port;
    cfg.host_policy = host_policy;
    cfg.open_options = open_options;
    cfg.clock = Arc::new(SystemClock::new());
    cfg.event_replay_capacity = event_replay_capacity;
    cfg.auto_stop_legacy_daemons = !flags.no_auto_stop_legacy;
    Ok(cfg)
}

fn start_background_service(
    state_dir: &Path,
    flags: &LaunchFlags,
) -> Result<UserServiceClient, String> {
    ensure_private_state_dir(state_dir).map_err(cli_contract::map_workspace_err)?;
    let start_lock_path = state_dir.join(SERVICE_START_LOCK_FILE);
    refuse_symlink(&start_lock_path).map_err(cli_contract::map_workspace_err)?;
    let _start_lock =
        WorkspaceLock::acquire_file(&start_lock_path, Duration::from_secs(START_LOCK_TIMEOUT_SECS))
            .map_err(|msg| {
                cli_contract::map_workspace_err(WorkspaceError::service_unavailable(msg))
            })?;

    let clock = SystemClock::new();
    let quick_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 250,
        poll_interval_ms: 25,
        max_attempts: 2,
        ..BoundedWaitPolicy::default()
    };
    if let Ok(UserServiceBackend::Service(existing)) = connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        quick_wait,
        false,
    ) {
        return Ok(*existing);
    }

    let coordinator = OwnershipCoordinator::new(state_dir);
    let diag = coordinator
        .inspect(&clock)
        .map_err(cli_contract::map_workspace_err)?;
    if matches!(diag.fence.phase, OwnershipPhase::Standalone) && !diag.owner_lock_held {
        let _ = coordinator.begin_enable_handoff(BoundedWaitPolicy::default(), &clock);
    }

    let log_path = state_dir.join(SERVICE_LOG_FILE);
    refuse_symlink(&log_path).map_err(cli_contract::map_workspace_err)?;
    ket_crypto::persistence::write_private(&log_path, &[], true)?;
    let out = File::options()
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("Open {}: {e}", log_path.display()))?;

    let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    cmd.args(["service", "start", "--managed", "--state-dir"])
        .arg(state_dir)
        .arg("--port")
        .arg(flags.port.to_string());
    if let Some(secs) = flags.workspace_unload_secs {
        cmd.arg("--workspace-unload-secs").arg(secs.to_string());
    }
    if let Some(secs) = flags.pressure_idle_secs {
        cmd.arg("--pressure-idle-secs").arg(secs.to_string());
    }
    if let Some(ref bytes) = flags.pressure_live_bytes {
        cmd.arg("--pressure-live-bytes").arg(bytes);
    }
    if let Some(max_res) = flags.max_resident {
        cmd.arg("--max-resident").arg(max_res.to_string());
    }
    if flags.no_auto_stop_legacy {
        cmd.arg("--no-auto-stop-legacy");
    }
    if flags.unsafe_unsandboxed_witnesses {
        cmd.arg("--unsafe-unsandboxed-witnesses");
    }

    #[cfg(not(windows))]
    cmd.stdin(Stdio::null())
        .stdout(out.try_clone().map_err(|e| e.to_string())?)
        .stderr(out);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    let input = win_custody::null_device().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    cmd.stdin(&input)
        .stdout(&out)
        .stderr(&out)
        .creation_flags(0x0000_0200);

    let child = cmd.spawn().map_err(|e| format!("Spawn ket service: {e}"))?;
    #[cfg(not(windows))]
    let mut child = child;

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        #[cfg(windows)]
        let exited = child.exit_code();
        #[cfg(not(windows))]
        let exited = child.try_wait();
        if exited.map_err(|e| e.to_string())?.is_some() {
            if let Ok(UserServiceBackend::Service(client)) = connect_or_select_user_service(
                state_dir,
                ServiceModePolicy::Enabled,
                &cli_client_id(),
                CONTROL_CALLER_ID,
                &NegotiationOffer::default_v1(),
                &clock,
                quick_wait,
                false,
            ) {
                return Ok(*client);
            }
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::service_unavailable(
                    "Per-user service startup failed; inspect `ket service logs`",
                ),
            ));
        }

        if let Ok(UserServiceBackend::Service(client)) = connect_or_select_user_service(
            state_dir,
            ServiceModePolicy::Enabled,
            &cli_client_id(),
            CONTROL_CALLER_ID,
            &NegotiationOffer::default_v1(),
            &clock,
            quick_wait,
            false,
        ) {
            #[cfg(not(windows))]
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Ok(*client);
        }

        if Instant::now() >= deadline {
            #[cfg(not(windows))]
            {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            {
                let _ = child.terminate(1);
                let _ = child.wait(Some(Duration::from_secs(2)));
            }
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::service_unavailable(
                    "Timed out waiting for per-user service readiness; inspect `ket service logs`",
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn wait_for_owner_lock_release(state_dir: &Path) -> Result<(), String> {
    let coordinator = OwnershipCoordinator::new(state_dir);
    let clock = SystemClock::new();
    let deadline = Instant::now() + Duration::from_secs(SERVICE_STOP_WAIT_SECS);
    loop {
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        if !diag.owner_lock_held {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::service_unavailable(
                    "Timed out waiting for per-user service to release owner.lock",
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn run_enable(flags: &LaunchFlags) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    let _ = set_scoped_config_with(
        &cfg_paths,
        ConfigScope::User,
        "service.mode",
        "service",
        |k| std::env::var(k).ok(),
    )?;

    if let Some(repo_root) = find_ket_workspace_root(Path::new(".")) {
        let _ = transition_legacy_daemon(&repo_root, !flags.no_auto_stop_legacy, None)
            .map_err(cli_contract::map_workspace_err)?;
    }

    let client = start_background_service(&state_dir, flags)?;
    let status = client.status().map_err(cli_contract::map_workspace_err)?;
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "enabled": true,
            "stateDir": state_dir,
            "status": status,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Enabled per-user service at {} (epoch {})",
            status.addr, status.service_epoch
        );
    }
    Ok(())
}

fn run_disable(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let clock = SystemClock::new();
    let quick_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 500,
        poll_interval_ms: 25,
        max_attempts: 4,
        ..BoundedWaitPolicy::default()
    };

    let mut was_running = false;
    if let Ok(UserServiceBackend::Service(client)) = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        quick_wait,
        false,
    ) {
        was_running = true;
        client.disable().map_err(cli_contract::map_workspace_err)?;
        wait_for_owner_lock_release(&state_dir)?;
    } else if state_dir.join("ownership.json").exists() || state_dir.join("owner.lock").exists() {
        let coordinator = OwnershipCoordinator::new(&state_dir);
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        if diag.owner_lock_held {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::conflict(
                    "Per-user service holds owner.lock but could not be contacted for disable",
                )
                .with_next_step("Inspect `ket service status` and `ket service logs`."),
            ));
        }
        if !diag.fence.permits_standalone() {
            let (lease, _) = coordinator
                .acquire_service_owner_lease(
                    format!("disable-recovery-{}", std::process::id()),
                    std::process::id(),
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            coordinator
                .complete_disable_handoff(lease, &clock)
                .map_err(cli_contract::map_workspace_err)?;
        }
    }

    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    let _ = set_scoped_config_with(
        &cfg_paths,
        ConfigScope::User,
        "service.mode",
        "embedded",
        |k| std::env::var(k).ok(),
    )?;

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "enabled": false,
            "wasRunning": was_running,
            "stateDir": state_dir,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!("Disabled per-user service; standalone execution restored");
    }
    Ok(())
}

fn run_start(flags: &LaunchFlags, foreground: bool, managed: bool) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    if !foreground && !managed {
        let client = start_background_service(&state_dir, flags)?;
        let status = client.status().map_err(cli_contract::map_workspace_err)?;
        if cli_contract::is_json() {
            cli_contract::emit_json_value(&json!({
                "ok": true,
                "running": true,
                "stateDir": state_dir,
                "status": status,
            }))?;
        } else if !cli_contract::is_quiet() {
            println!(
                "Per-user service running at {} (epoch {})",
                status.addr, status.service_epoch
            );
        }
        return Ok(());
    }

    let cfg = build_server_config(state_dir, flags)?;
    ket_daemon::workspace::use_genesis_worker_process()?;
    ket_daemon::workspace::set_genesis_worker_unsafe_unsandboxed(
        cfg.open_options.unsafe_unsandboxed_witnesses,
    );
    let server = UserServiceServer::start(cfg).map_err(cli_contract::map_workspace_err)?;
    println!(
        "ket per-user service listening at {} (epoch {})",
        server.descriptor().addr,
        server.descriptor().service_epoch
    );
    let _ = server
        .serve_until_shutdown(Duration::from_millis(250), cli_contract::is_cancelled)
        .map_err(cli_contract::map_workspace_err)?;
    Ok(())
}

fn run_stop(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let clock = SystemClock::new();
    let quick_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 500,
        poll_interval_ms: 25,
        max_attempts: 4,
        ..BoundedWaitPolicy::default()
    };
    let mut was_running = false;
    if let Ok(UserServiceBackend::Service(client)) = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        quick_wait,
        false,
    ) {
        was_running = true;
        client.stop().map_err(cli_contract::map_workspace_err)?;
        wait_for_owner_lock_release(&state_dir)?;
    }

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "stopped": true,
            "wasRunning": was_running,
            "stateDir": state_dir,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!("Stopped per-user service");
    }
    Ok(())
}

fn run_restart(flags: &LaunchFlags) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    let clock = SystemClock::new();
    let quick_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 500,
        poll_interval_ms: 25,
        max_attempts: 4,
        ..BoundedWaitPolicy::default()
    };
    if let Ok(UserServiceBackend::Service(client)) = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        quick_wait,
        false,
    ) {
        let _ = client
            .drain(
                DrainReason::Restart,
                BoundedWaitPolicy::default().handoff_drain_timeout_ms,
            )
            .map_err(cli_contract::map_workspace_err)?;
        client.stop().map_err(cli_contract::map_workspace_err)?;
        wait_for_owner_lock_release(&state_dir)?;
    }
    let client = start_background_service(&state_dir, flags)?;
    let status = client.status().map_err(cli_contract::map_workspace_err)?;
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "restarted": true,
            "stateDir": state_dir,
            "status": status,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Restarted per-user service at {} (epoch {})",
            status.addr, status.service_epoch
        );
    }
    Ok(())
}

fn run_status(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let mode = effective_service_mode(None, None)?;
    let clock = SystemClock::new();
    let coordinator = OwnershipCoordinator::new(&state_dir);
    let diag = coordinator
        .inspect(&clock)
        .map_err(cli_contract::map_workspace_err)?;

    let live_status = if diag.owner_lock_held {
        let quick_wait = BoundedWaitPolicy {
            readiness_timeout_ms: 500,
            poll_interval_ms: 25,
            max_attempts: 3,
            ..BoundedWaitPolicy::default()
        };
        connect_or_select_user_service(
            &state_dir,
            ServiceModePolicy::Enabled,
            &cli_client_id(),
            CONTROL_CALLER_ID,
            &NegotiationOffer::default_v1(),
            &clock,
            quick_wait,
            false,
        )
        .ok()
        .and_then(|b| match b {
            UserServiceBackend::Service(c) => c.status().ok(),
            UserServiceBackend::Embedded => None,
        })
    } else {
        None
    };

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "mode": mode,
            "stateDir": state_dir,
            "running": live_status.is_some(),
            "ownerLockHeld": diag.owner_lock_held,
            "fence": diag.fence,
            "status": live_status,
        }))?;
    } else if !cli_contract::is_quiet() {
        if let Some(st) = live_status {
            println!(
                "Running at {} (epoch={}, registered={}, resident={}, cold={}, draining={})",
                st.addr,
                st.service_epoch,
                st.host.registered_count,
                st.host.resident_count,
                st.host.cold_count,
                st.draining
            );
        } else {
            println!(
                "Stopped (mode={mode:?}, phase={:?}, epoch={})",
                diag.fence.phase, diag.fence.epoch
            );
        }
    }
    Ok(())
}

fn run_stores(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let clock = SystemClock::new();
    let quick_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 500,
        poll_interval_ms: 25,
        max_attempts: 2,
        ..BoundedWaitPolicy::default()
    };
    if let Ok(UserServiceBackend::Service(client)) = connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        quick_wait,
        false,
    ) {
        let status = client.status().map_err(cli_contract::map_workspace_err)?;
        if cli_contract::is_json() {
            cli_contract::emit_json_value(&json!({
                "ok": true,
                "live": true,
                "registeredCount": status.host.registered_count,
                "residentCount": status.host.resident_count,
                "coldCount": status.host.cold_count,
                "stores": status.host.slots,
            }))?;
        } else if !cli_contract::is_quiet() {
            if status.host.slots.is_empty() {
                println!("No repositories registered (lazy registration on clone or first access)");
            } else {
                for slot in &status.host.slots {
                    println!(
                        "{}  state={:?}  workspaceId={}",
                        slot.store_key,
                        slot.state,
                        slot.workspace_id.as_deref().unwrap_or("<unknown>")
                    );
                }
            }
        }
        return Ok(());
    }

    let registry = DisposableRegistry::load_or_empty(state_dir.join(SERVICE_REGISTRY_FILE));
    let entries = registry.list();
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "live": false,
            "registeredCount": entries.len(),
            "stores": entries,
        }))?;
    } else if !cli_contract::is_quiet() {
        if entries.is_empty() {
            println!("No repositories registered");
        } else {
            for entry in &entries {
                println!(
                    "{}  state=cold  workspaceId={}",
                    entry.store_id.as_key(),
                    entry.workspace_id.as_deref().unwrap_or("<unknown>")
                );
            }
        }
    }
    Ok(())
}

fn run_logs(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let log_path = state_dir.join(SERVICE_LOG_FILE);
    refuse_symlink(&log_path).map_err(cli_contract::map_workspace_err)?;
    let contents = fs::read_to_string(&log_path)
        .map_err(|e| format!("Read per-user service log {}: {e}", log_path.display()))?;
    if cli_contract::is_jsonl() {
        for (idx, line) in contents.lines().enumerate() {
            cli_contract::emit_jsonl_value(&json!({
                "type": "log",
                "lineNumber": idx + 1,
                "line": line,
            }))?;
        }
    } else if cli_contract::is_json() {
        let lines: Vec<&str> = contents.lines().collect();
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "lines": lines,
        }))?;
    } else {
        print!("{contents}");
    }
    Ok(())
}
