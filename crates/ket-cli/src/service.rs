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
    redact_diagnostic_text, refuse_symlink, resolve_local_store_identity,
    transition_legacy_daemon, CallerSigner, DiscoveryTrigger, DisposableRegistry,
    HostEvictionPolicy, LandSubmitRequest, LocalOpenOptions, McpToolCallRequest,
    UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    OP_LENS_LAND_SUBMIT, OP_MCP_TOOL_CALL, SERVICE_LOG_FILE, SERVICE_REGISTRY_FILE,
    SERVICE_START_LOCK_FILE,
};
use ket_daemon::service_ipc::{MutationReceiptStatus, ReconciliationOutcome};
use ket_daemon::{
    generate_operation_id, resolve_local_signer, validate_external_key_path, LensPatchOutcome,
    LocalLensManifest, SystemClock, WorkspaceError, WorkspaceErrorCode,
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
                "Use per-user service commands (`ket status`, `ket diff`, `ket check`, `ket land`, `ket sync`, `ket resolve`, `ket log`, `ket show`, `ket goal`, `ket track`, `ket proposal`, `ket lens`, `ket open`, `ket watch`, `ket serve`, `ket agent-proxy`, `ket service ...`).",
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
        if existing.status().is_ok() {
            return Ok(*existing);
        }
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
            if client.status().is_ok() {
                #[cfg(not(windows))]
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return Ok(*client);
            }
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

/// Extract the client-side signing key and optional certificate JSON from [`CallerSigner`].
pub(crate) fn caller_key_and_cert_json(
    signer: &CallerSigner,
) -> Result<(ket_crypto::ActorKeyPair, Option<serde_json::Value>), String> {
    match signer {
        CallerSigner::Human(key) => Ok((key.clone(), None)),
        CallerSigner::Agent { key, cert } => Ok((
            key.clone(),
            Some(serde_json::to_value(cert.as_ref()).map_err(|e| e.to_string())?),
        )),
    }
}

/// Extract the optional [`ket_crypto::ShortLivedCert`] from [`CallerSigner`].
pub(crate) fn caller_cert(signer: &CallerSigner) -> Option<ket_crypto::ShortLivedCert> {
    match signer {
        CallerSigner::Human(_) => None,
        CallerSigner::Agent { cert, .. } => Some((**cert).clone()),
    }
}

fn is_sha512_hex(value: &str) -> bool {
    value.len() == 128 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_goal_members_map(val: &serde_json::Value) -> Result<(), String> {
    let Some(map) = val.as_object() else {
        return Err("Prepared goalMembers must be an object".into());
    };
    if map.is_empty() {
        return Err("Prepared goalMembers must be non-empty".into());
    }
    for (patch_id, digest) in map {
        if patch_id.trim().is_empty() {
            return Err("Prepared goalMembers contains an empty patch ID".into());
        }
        let Some(hex_digest) = digest.as_str() else {
            return Err(format!(
                "Prepared goalMembers digest for '{patch_id}' must be a string"
            ));
        };
        if !is_sha512_hex(hex_digest) {
            return Err(format!(
                "Prepared goalMembers digest for '{patch_id}' is not a valid SHA-512 hex digest"
            ));
        }
    }
    Ok(())
}

fn validate_string_array(val: &serde_json::Value, field: &str) -> Result<(), String> {
    let Some(arr) = val.as_array() else {
        return Err(format!("Prepared {field} must be an array of strings"));
    };
    if !arr.iter().all(|v| v.as_str().is_some()) {
        return Err(format!("Prepared {field} must contain only strings"));
    }
    Ok(())
}

fn expected_actor_arg_field(name: &str) -> &'static str {
    match name {
        "ket_proposal_approve" => "approverId",
        "ket_excise_actor" | "ket_security_response" => "requesterId",
        "ket_integrate" => "integratedBy",
        _ => "actorId",
    }
}

fn signature_arg_field(name: &str) -> &'static str {
    match name {
        "ket_proposal_approve" => "approverSignature",
        "ket_excise_actor" => "requesterSignature",
        _ => "signature",
    }
}

fn build_expected_rpc_action_target(
    name: &str,
    expected_actor: &str,
    args: &serde_json::Value,
    prepared_target: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    match name {
        "ket_goal_create" | "ket_goal_complete" | "ket_goal_revert" => {
            let goal_id = args["goalId"]
                .as_str()
                .ok_or("Missing goalId in client request")?;
            let mut target = json!({ "goalId": goal_id });
            for field in ["title", "description", "metadata", "targetTracks", "track"] {
                if !args[field].is_null() {
                    target[field] = args[field].clone();
                }
            }
            if name == "ket_goal_complete" {
                validate_goal_members_map(&prepared_target["goalMembers"])?;
                target["goalMembers"] = prepared_target["goalMembers"].clone();
            }
            Ok(target)
        }
        "ket_proposal_inspect"
        | "ket_proposal_revise"
        | "ket_proposal_verify"
        | "ket_proposal_withdraw"
        | "ket_proposal_review" => {
            let slug = args["slug"]
                .as_str()
                .ok_or("Missing slug in client request")?;
            let mut target = json!({ "slug": slug });
            for field in [
                "expectedRevision",
                "after",
                "instructions",
                "decision",
                "goalId",
                "baseTrack",
                "patchIds",
                "diffRevision",
            ] {
                if !args[field].is_null() {
                    target[field] = args[field].clone();
                }
            }
            if name == "ket_proposal_revise" {
                let explicit_non_empty = args["patchIds"]
                    .as_array()
                    .is_some_and(|arr| !arr.is_empty());
                if explicit_non_empty {
                    target["patchIds"] = args["patchIds"].clone();
                } else {
                    validate_string_array(&prepared_target["patchIds"], "patchIds")?;
                    target["patchIds"] = prepared_target["patchIds"].clone();
                }
            }
            Ok(target)
        }
        "ket_proposal_create" => {
            let slug = args["slug"]
                .as_str()
                .ok_or("Missing slug in client request")?;
            let base_track = if let Some(bt) = args["baseTrack"].as_str() {
                bt.to_owned()
            } else {
                prepared_target["baseTrack"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("Prepared ket_proposal_create target missing baseTrack")?
                    .to_owned()
            };
            let explicit_non_empty = args["patchIds"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty());
            let patch_ids = if explicit_non_empty {
                args["patchIds"].clone()
            } else if args["goalId"].is_string() {
                validate_string_array(&prepared_target["patchIds"], "patchIds")?;
                prepared_target["patchIds"].clone()
            } else {
                json!([])
            };
            let mut target = json!({
                "slug": slug,
                "baseTrack": base_track,
                "patchIds": patch_ids,
            });
            if let Some(goal_id) = args["goalId"].as_str() {
                target["goalId"] = json!(goal_id);
                if args["complete"] == true {
                    target["complete"] = json!(true);
                    validate_goal_members_map(&prepared_target["goalMembers"])?;
                    target["goalMembers"] = prepared_target["goalMembers"].clone();
                }
            }
            Ok(target)
        }
        "ket_proposal_combine" => {
            let slug = args["slug"]
                .as_str()
                .ok_or("Missing slug in client request")?;
            validate_string_array(&args["sourceSlugs"], "sourceSlugs")?;
            validate_string_array(&prepared_target["patchIds"], "patchIds")?;
            let base_track = if let Some(bt) = args["baseTrack"].as_str() {
                json!(bt)
            } else if prepared_target["baseTrack"].is_null() {
                serde_json::Value::Null
            } else {
                let inferred = prepared_target["baseTrack"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("Prepared ket_proposal_combine baseTrack must be a string or null")?;
                json!(inferred)
            };
            Ok(json!({
                "slug": slug,
                "baseTrack": base_track,
                "patchIds": prepared_target["patchIds"],
                "sourceSlugs": args["sourceSlugs"],
            }))
        }
        "ket_track_create" => {
            let track_name = args["name"]
                .as_str()
                .ok_or("Missing track name in client request")?;
            let from_track = args["fromTrack"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let integrate_from: Vec<String> = match args.get("integrateFrom") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(serde_json::Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                    })
                    .collect(),
                Some(_) => return Err("integrateFrom must be an array of track names".into()),
            };
            let require_approval = args["requireApproval"].as_bool().unwrap_or(false);
            let min_verification_tier = match args["minVerificationTier"].as_str() {
                Some(raw) => ket_core::VerificationTier::parse(raw)?,
                None => ket_core::VerificationTier::None,
            };
            let secret_scope = match args.get("secretScope") {
                None => ket_core::SecretScopeConfig::Default,
                Some(serde_json::Value::Null) => ket_core::SecretScopeConfig::Disabled,
                Some(serde_json::Value::String(raw)) => {
                    ket_core::SecretScopeConfig::parse_cli(raw)?
                }
                Some(_) => return Err("secretScope must be a scope string or null".into()),
            };
            let protected = args["protected"].as_bool().unwrap_or(false);
            let init_secret_scope = args["initSecretScope"].as_bool().unwrap_or(false);
            let def = ket_core::TrackDefinition {
                allowed_builder_ids: vec![],
                integrate_from,
                require_approval,
                min_verification_tier,
                secret_scope,
                protected,
            };
            Ok(json!({
                "name": track_name,
                "fromTrack": from_track,
                "definition": def,
                "initSecretScope": init_secret_scope,
            }))
        }
        "ket_track_update" => {
            let track_name = args["name"]
                .as_str()
                .ok_or("Missing track name in client request")?;
            let require_approval = args.get("requireApproval").and_then(serde_json::Value::as_bool);
            let integrate_from = match args.get("integrateFrom") {
                None => None,
                Some(serde_json::Value::Null) => Some(Vec::new()),
                Some(serde_json::Value::Array(arr)) => Some(
                    arr.iter()
                        .filter_map(|v| {
                            v.as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                        })
                        .collect(),
                ),
                Some(_) => return Err("integrateFrom must be an array of track names".into()),
            };
            let min_verification_tier = match args.get("minVerificationTier") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(raw)) => {
                    Some(ket_core::VerificationTier::parse(raw)?)
                }
                Some(_) => return Err("minVerificationTier must be a string".into()),
            };
            let secret_scope = match args.get("secretScope") {
                None => None,
                Some(serde_json::Value::Null) => Some(ket_core::SecretScopeConfig::Disabled),
                Some(serde_json::Value::String(raw)) => {
                    Some(ket_core::SecretScopeConfig::parse_cli(raw)?)
                }
                Some(_) => return Err("secretScope must be a scope string or null".into()),
            };
            let protected = args.get("protected").and_then(serde_json::Value::as_bool);
            Ok(json!({
                "name": track_name,
                "requireApproval": require_approval,
                "integrateFrom": integrate_from,
                "minVerificationTier": min_verification_tier,
                "secretScope": secret_scope,
                "protected": protected,
            }))
        }
        "ket_track_set_default" => {
            let default_landing = args
                .get("defaultLanding")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let default_proposal_base = args
                .get("defaultProposalBase")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            Ok(json!({
                "defaultLanding": default_landing,
                "defaultProposalBase": default_proposal_base,
            }))
        }
        "ket_track_delete" => {
            let track_name = args["name"]
                .as_str()
                .ok_or("Missing track name in client request")?;
            Ok(json!({ "name": track_name }))
        }
        "ket_integrate" => {
            let to_track = args["toTrack"]
                .as_str()
                .ok_or("Missing toTrack in client request")?;
            let base_frontier = prepared_target["baseFrontier"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or("Prepared ket_integrate target missing baseFrontier")?;
            let patch_ids_digest = prepared_target["patchIdsDigest"]
                .as_str()
                .filter(|s| is_sha512_hex(s))
                .ok_or("Prepared ket_integrate target has invalid patchIdsDigest")?;
            if let Some(slug) = args["proposalSlug"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Ok(json!({
                    "proposalSlug": slug,
                    "toTrack": to_track,
                    "baseFrontier": base_frontier,
                    "patchIdsDigest": patch_ids_digest,
                }))
            } else {
                let from_track = args["fromTrack"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Missing fromTrack in client request")?;
                Ok(json!({
                    "fromTrack": from_track,
                    "toTrack": to_track,
                    "baseFrontier": base_frontier,
                    "patchIdsDigest": patch_ids_digest,
                }))
            }
        }
        "ket_excise_actor" => {
            let bad_actor = args["actorId"]
                .as_str()
                .ok_or("Missing target actorId in ket_excise_actor request")?;
            let mut target = if args["dryRun"] == true {
                json!({ "actorId": bad_actor, "dryRun": true })
            } else {
                json!({ "actorId": bad_actor })
            };
            if let Some(goal_id) = args["goalId"].as_str() {
                target["goalId"] = json!(goal_id);
            }
            if args["wholeGoals"] == true {
                target["wholeGoals"] = json!(true);
            }
            Ok(target)
        }
        "ket_security_response" => {
            let action = args["action"]
                .as_str()
                .ok_or("Missing action in ket_security_response request")?;
            let target_id = args["target"]
                .as_str()
                .ok_or("Missing target in ket_security_response request")?;
            let patch_digest = if matches!(action, "quarantine" | "release") {
                match prepared_target.get("patchDigest") {
                    None | Some(serde_json::Value::Null) => serde_json::Value::Null,
                    Some(serde_json::Value::String(s)) if is_sha512_hex(s) => json!(s),
                    Some(_) => {
                        return Err(
                            "Prepared ket_security_response patchDigest is not a valid SHA-512 hex digest"
                                .into(),
                        );
                    }
                }
            } else {
                serde_json::Value::Null
            };
            Ok(json!({
                "action": action,
                "target": target_id,
                "owner": expected_actor,
                "expiresAt": args.get("expiresAt").cloned().unwrap_or(serde_json::Value::Null),
                "patchDigest": patch_digest,
            }))
        }
        "ket_solve" => Ok(json!({})),
        "ket_withdraw" => {
            let patch_id = args["patchId"]
                .as_str()
                .ok_or("Missing patchId in ket_withdraw request")?;
            Ok(json!({ "patchId": patch_id }))
        }
        other => Err(format!(
            "Refusing to sign unrecognized tool '{other}' without trusted client validation"
        )),
    }
}

/// Validate a service `prepareOnly` response against the caller's intended tool invocation and
/// locally reconstruct the exact canonical payload bytes to sign.
///
/// Rejects smuggled `unsignedPatch` responses, mismatched actions, workspaces, actors, targets,
/// malformed replay metadata, or tampered `canonicalPayloadB64` values before touching the
/// caller's ML-DSA-87 private key.
pub(crate) fn validate_and_reconstruct_prepared_action_payload(
    name: &str,
    expected_workspace_id: &str,
    caller_signer: &CallerSigner,
    args: &serde_json::Value,
    prepared: &serde_json::Value,
) -> Result<(Vec<u8>, &'static str), String> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    if !prepared["unsignedPatch"].is_null() {
        return Err(format!(
            "Refusing to sign unexpected unsignedPatch returned for action tool '{name}'"
        ));
    }

    let expected_actor = caller_signer.actor_id();
    let actor_field = expected_actor_arg_field(name);
    if let Some(arg_actor) = args[actor_field].as_str() {
        if arg_actor != expected_actor {
            return Err(format!(
                "Client request {actor_field} '{arg_actor}' does not match caller identity '{expected_actor}'"
            ));
        }
    }

    let prepared_action = prepared["action"]
        .as_str()
        .ok_or_else(|| format!("Prepared response for '{name}' is missing action"))?;
    if prepared_action != name {
        return Err(format!(
            "Prepared action '{prepared_action}' does not match requested tool '{name}'"
        ));
    }

    let prepared_workspace_id = prepared["workspaceId"]
        .as_str()
        .ok_or_else(|| format!("Prepared response for '{name}' is missing workspaceId"))?;
    if prepared_workspace_id != expected_workspace_id {
        return Err(format!(
            "Prepared workspaceId '{prepared_workspace_id}' does not match bound store '{expected_workspace_id}'"
        ));
    }

    let prepared_actor = prepared["actorId"]
        .as_str()
        .ok_or_else(|| format!("Prepared response for '{name}' is missing actorId"))?;
    if prepared_actor != expected_actor {
        return Err(format!(
            "Prepared actorId '{prepared_actor}' does not match caller identity '{expected_actor}'"
        ));
    }

    let frontier = prepared["frontier"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("Prepared response for '{name}' is missing frontier"))?;
    let nonce = prepared["nonce"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| format!("Prepared response for '{name}' has invalid replay nonce"))?;
    let timestamp = prepared["timestamp"]
        .as_u64()
        .ok_or_else(|| format!("Prepared response for '{name}' is missing timestamp"))?;

    let prepared_target = &prepared["target"];
    if !prepared_target.is_object() {
        return Err(format!(
            "Prepared response for '{name}' is missing target object"
        ));
    }

    let canonical_payload = if name == "ket_proposal_approve" {
        let slug = args["slug"]
            .as_str()
            .ok_or("Missing slug in ket_proposal_approve request")?;
        let target_track = if let Some(requested_track) = args["targetTrack"].as_str() {
            requested_track.to_owned()
        } else {
            prepared_target["targetTrack"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or("Prepared ket_proposal_approve target missing targetTrack")?
                .to_owned()
        };
        let base_frontier = prepared_target["baseFrontier"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Prepared ket_proposal_approve target missing baseFrontier")?;
        let patch_ids_digest = prepared_target["patchIdsDigest"]
            .as_str()
            .filter(|s| is_sha512_hex(s))
            .ok_or("Prepared ket_proposal_approve target has invalid patchIdsDigest")?;
        let expected_cert_id = caller_cert(caller_signer).map(|c| c.cert_id);
        let expected_target = json!({
            "slug": slug,
            "targetTrack": target_track,
            "baseFrontier": base_frontier,
            "patchIdsDigest": patch_ids_digest,
            "certId": expected_cert_id,
        });
        if *prepared_target != expected_target {
            return Err(
                "Prepared ket_proposal_approve target does not match requested approval".into(),
            );
        }
        ket_crypto::canonical_proposal_approval_payload(
            expected_workspace_id,
            slug,
            &target_track,
            base_frontier,
            patch_ids_digest,
            expected_actor,
            expected_cert_id.as_deref(),
            nonce,
            timestamp,
        )?
    } else {
        let expected_target =
            build_expected_rpc_action_target(name, expected_actor, args, prepared_target)?;
        if *prepared_target != expected_target {
            return Err(format!(
                "Prepared target for '{name}' does not match requested client arguments"
            ));
        }
        ket_crypto::canonical_rpc_action_payload(
            name,
            expected_workspace_id,
            frontier,
            expected_actor,
            &expected_target,
            nonce,
            timestamp,
        )?
    };

    if let Some(server_b64) = prepared["canonicalPayloadB64"].as_str() {
        let server_bytes = B64
            .decode(server_b64)
            .map_err(|e| format!("Failed to decode prepared canonicalPayloadB64: {e}"))?;
        if server_bytes != canonical_payload {
            return Err(format!(
                "Prepared canonicalPayloadB64 for '{name}' differs from locally reconstructed payload"
            ));
        }
    }

    Ok((canonical_payload, signature_arg_field(name)))
}

fn uncertain_operation_error(
    operation: &str,
    operation_id: &str,
    detail: &str,
    original_err: &WorkspaceError,
) -> String {
    cli_contract::map_workspace_err(
        WorkspaceError::new(
            original_err.code,
            format!(
                "Uncertain outcome for {operation} (operationId={operation_id}): {detail}; initial transport error: {}",
                original_err.message
            ),
        )
        .with_next_step(format!(
            "Reconcile operationId '{operation_id}' against the service before retrying."
        ))
        .with_details(json!({
            "operation": operation,
            "operationId": operation_id,
            "reconciled": false,
        })),
    )
}

pub(crate) fn interpret_tool_reconciliation_outcome(
    name: &str,
    op_id: &str,
    outcome: ReconciliationOutcome,
    original_err: &WorkspaceError,
) -> Result<serde_json::Value, String> {
    match outcome {
        ReconciliationOutcome::AlreadyCompleted {
            receipt,
            from_commit_journal,
        } => {
            if receipt.request_id != op_id {
                return Err(uncertain_operation_error(
                    name,
                    op_id,
                    &format!(
                        "reconciled receipt requestId '{}' does not match bound operationId '{op_id}'",
                        receipt.request_id
                    ),
                    original_err,
                ));
            }
            if let Some(outcome_json) = receipt.outcome_json {
                return Ok(outcome_json);
            }
            match receipt.status {
                MutationReceiptStatus::Committed {
                    patch_id,
                    frontier,
                    log_index,
                    patch_digest_sha512,
                } => Ok(json!({
                    "ok": true,
                    "reconciled": true,
                    "fromCommitJournal": from_commit_journal,
                    "operationId": receipt.request_id,
                    "requestId": receipt.request_id,
                    "patchId": patch_id,
                    "frontier": frontier,
                    "logIndex": log_index,
                    "patchDigestSha512": patch_digest_sha512,
                })),
                MutationReceiptStatus::Superposition {
                    patch_id,
                    node_id,
                    frontier,
                } => Ok(json!({
                    "ok": false,
                    "reconciled": true,
                    "fromCommitJournal": from_commit_journal,
                    "operationId": receipt.request_id,
                    "requestId": receipt.request_id,
                    "status": "superposition",
                    "patchId": patch_id,
                    "nodeId": node_id,
                    "frontier": frontier,
                    "reason": format!(
                        "Reconciled {name} (operationId={}) landed in a superposition on node '{}' at {}",
                        receipt.request_id, node_id, frontier
                    ),
                })),
                MutationReceiptStatus::Queued { patch_id, frontier } => Ok(json!({
                    "ok": false,
                    "queued": true,
                    "reconciled": true,
                    "fromCommitJournal": from_commit_journal,
                    "operationId": receipt.request_id,
                    "requestId": receipt.request_id,
                    "status": "queued",
                    "patchId": patch_id,
                    "frontier": frontier,
                    "reason": format!(
                        "Reconciled {name} (operationId={}) was queued as patch '{}' at {}",
                        receipt.request_id, patch_id, frontier
                    ),
                })),
                MutationReceiptStatus::Quarantined {
                    patch_id,
                    reason,
                    frontier,
                } => Ok(json!({
                    "ok": false,
                    "reconciled": true,
                    "fromCommitJournal": from_commit_journal,
                    "operationId": receipt.request_id,
                    "requestId": receipt.request_id,
                    "status": "quarantined",
                    "patchId": patch_id,
                    "frontier": frontier,
                    "reason": reason,
                })),
                MutationReceiptStatus::Failed {
                    error_code,
                    message,
                    retryable,
                } => Err(cli_contract::map_workspace_err(
                    WorkspaceError::new(
                        error_code,
                        format!(
                            "Reconciled failed {name} (operationId={}): {message}",
                            receipt.request_id
                        ),
                    )
                    .with_details(json!({
                        "operation": name,
                        "operationId": receipt.request_id,
                        "reconciled": true,
                        "retryable": retryable,
                    })),
                )),
                MutationReceiptStatus::InFlight => Err(uncertain_operation_error(
                    name,
                    &receipt.request_id,
                    "receipt is still marked in_flight without a terminal outcome",
                    original_err,
                )),
            }
        }
        ReconciliationOutcome::StillInFlight { receipt } => Err(uncertain_operation_error(
            name,
            &receipt.request_id,
            "mutation is still in flight in the active service epoch",
            original_err,
        )),
        ReconciliationOutcome::SafeToRetry { request_id, reason } => {
            Err(uncertain_operation_error(
                name,
                &request_id,
                &format!(
                    "reconciliation confirmed mutation did not commit ({reason}); safe to retry explicitly with the same operationId"
                ),
                original_err,
            ))
        }
        ReconciliationOutcome::Conflict {
            request_id,
            existing_patch_id,
            reason,
        } => Err(cli_contract::map_workspace_err(
            WorkspaceError::conflict(format!(
                "Reconciliation conflict for {name} (operationId={request_id}): {reason}"
            ))
            .with_details(json!({
                "operation": name,
                "operationId": request_id,
                "existingPatchId": existing_patch_id,
            })),
        )),
    }
}

pub(crate) fn interpret_land_reconciliation_outcome(
    expected_request_id: &str,
    outcome: ReconciliationOutcome,
    original_err: &WorkspaceError,
) -> Result<(LensPatchOutcome, bool), String> {
    match outcome {
        ReconciliationOutcome::AlreadyCompleted { receipt, .. } => {
            if receipt.request_id != expected_request_id {
                return Err(uncertain_operation_error(
                    OP_LENS_LAND_SUBMIT,
                    expected_request_id,
                    &format!(
                        "reconciled receipt requestId '{}' does not match bound operationId '{expected_request_id}'",
                        receipt.request_id
                    ),
                    original_err,
                ));
            }
            if let Some(ref val) = receipt.outcome_json {
                if let Ok(parsed) = serde_json::from_value::<LensPatchOutcome>(val.clone()) {
                    return Ok((parsed, true));
                }
            }
            match receipt.status {
                MutationReceiptStatus::Committed {
                    patch_id: Some(pid),
                    frontier,
                    ..
                } => Ok((
                    LensPatchOutcome::Landed {
                        patch_id: pid,
                        frontier,
                    },
                    true,
                )),
                MutationReceiptStatus::Superposition {
                    patch_id, frontier, ..
                } => Ok((
                    LensPatchOutcome::Superposition {
                        patch_id,
                        frontier,
                        superpositions: Vec::new(),
                    },
                    true,
                )),
                MutationReceiptStatus::Queued { patch_id, frontier } => {
                    Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT,
                        &receipt.request_id,
                        &format!(
                            "reconciled patch '{patch_id}' was queued at {frontier} without landing"
                        ),
                        original_err,
                    ))
                }
                MutationReceiptStatus::Quarantined {
                    patch_id,
                    reason,
                    frontier,
                } => Ok((
                    LensPatchOutcome::VerificationFailed {
                        patch_id,
                        frontier,
                        type_errors: Vec::new(),
                        witness_results: Vec::new(),
                        detail: Some(reason),
                    },
                    true,
                )),
                MutationReceiptStatus::Failed {
                    error_code,
                    message,
                    retryable,
                } => Err(cli_contract::map_workspace_err(
                    WorkspaceError::new(
                        error_code,
                        format!(
                            "Reconciled failed lens.land.submit (operationId={}): {message}",
                            receipt.request_id
                        ),
                    )
                    .with_details(json!({
                        "operation": OP_LENS_LAND_SUBMIT,
                        "operationId": receipt.request_id,
                        "reconciled": true,
                        "retryable": retryable,
                    })),
                )),
                MutationReceiptStatus::Committed { patch_id: None, .. }
                | MutationReceiptStatus::InFlight => Err(uncertain_operation_error(
                    OP_LENS_LAND_SUBMIT,
                    &receipt.request_id,
                    "reconciled receipt lacks a proven patch outcome",
                    original_err,
                )),
            }
        }
        ReconciliationOutcome::StillInFlight { receipt } => Err(uncertain_operation_error(
            OP_LENS_LAND_SUBMIT,
            &receipt.request_id,
            "landing mutation is still in flight in the active service epoch",
            original_err,
        )),
        ReconciliationOutcome::SafeToRetry { request_id, reason } => {
            Err(uncertain_operation_error(
                OP_LENS_LAND_SUBMIT,
                &request_id,
                &format!(
                    "reconciliation confirmed landing did not commit ({reason}); safe to retry explicitly with the same operationId"
                ),
                original_err,
            ))
        }
        ReconciliationOutcome::Conflict {
            request_id,
            existing_patch_id,
            reason,
        } => Err(cli_contract::map_workspace_err(
            WorkspaceError::conflict(format!(
                "Reconciliation conflict for lens.land.submit (operationId={request_id}): {reason}"
            ))
            .with_details(json!({
                "operation": OP_LENS_LAND_SUBMIT,
                "operationId": request_id,
                "existingPatchId": existing_patch_id,
            })),
        )),
    }
}

/// Submit an already-signed MCP workspace tool through the per-user service using a durable
/// `operationId`, reconciling via `/v1/receipts/reconcile` on interrupted transport instead of
/// blindly resubmitting.
pub(crate) fn submit_tool_with_reconciliation(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    op_id: &str,
    name: &str,
    args: serde_json::Value,
    expected_patch_digest: Option<String>,
) -> Result<serde_json::Value, String> {
    submit_tool_with_reconciliation_using(
        client,
        store,
        caller_signer,
        op_id,
        name,
        args,
        expected_patch_digest,
        || connect_service_for_signer(caller_signer, None),
    )
}

#[allow(clippy::too_many_arguments)]
fn submit_tool_with_reconciliation_using<F>(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    op_id: &str,
    name: &str,
    args: serde_json::Value,
    expected_patch_digest: Option<String>,
    mut reconnect: F,
) -> Result<serde_json::Value, String>
where
    F: FnMut() -> Result<UserServiceClient, String>,
{
    let clock = SystemClock::new();
    match client.call_tool(
        store,
        caller_signer,
        Some(op_id.to_owned()),
        name,
        args.clone(),
        &clock,
    ) {
        Ok(val) => Ok(val),
        Err(err)
            if matches!(
                err.code,
                WorkspaceErrorCode::ServiceUnavailable | WorkspaceErrorCode::StaleState
            ) =>
        {
            let reconnected = match reconnect() {
                Ok(c) => c,
                Err(rec_err) => {
                    return Err(uncertain_operation_error(
                        name,
                        op_id,
                        &format!("failed to reconnect for receipt reconciliation: {rec_err}"),
                        &err,
                    ));
                }
            };
            let tool_payload = serde_json::to_value(McpToolCallRequest {
                name: name.to_owned(),
                arguments: args,
            })
            .map_err(|e| e.to_string())?;
            let outcome = match reconnected.reconcile_mutation(
                store,
                caller_signer,
                op_id,
                OP_MCP_TOOL_CALL,
                &tool_payload,
                expected_patch_digest,
                &clock,
            ) {
                Ok(outcome) => outcome,
                Err(rec_err) => {
                    return Err(uncertain_operation_error(
                        name,
                        op_id,
                        &format!("receipt reconciliation failed: {}", rec_err.message),
                        &err,
                    ));
                }
            };
            interpret_tool_reconciliation_outcome(name, op_id, outcome, &err)
        }
        Err(err) => Err(cli_contract::map_workspace_err(err)),
    }
}

/// Execute a client-signed MCP action tool through the per-user service:
/// `prepareOnly` -> trusted client validation and canonical payload reconstruction -> local
/// ML-DSA-87 signing (private key never crosses IPC) -> submit with durable `operationId`,
/// reconciling via `/v1/receipts/reconcile` on interrupted transport instead of ever blindly
/// resubmitting.
pub(crate) fn call_signed_tool_via_service(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    name: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, String> {
    call_signed_tool_via_service_with_reconnect(client, store, caller_signer, name, args, || {
        connect_service_for_signer(caller_signer, None)
    })
}

fn call_signed_tool_via_service_with_reconnect<F>(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    name: &str,
    mut args: serde_json::Value,
    reconnect: F,
) -> Result<serde_json::Value, String>
where
    F: FnMut() -> Result<UserServiceClient, String>,
{
    let clock = SystemClock::new();
    let (key, cert) = caller_key_and_cert_json(caller_signer)?;
    if let Some(c) = cert {
        match name {
            "ket_proposal_approve" => args["approverCert"] = c,
            "ket_excise_actor" => args["requesterCert"] = c,
            _ => args["cert"] = c,
        }
    }
    args["prepareOnly"] = json!(true);
    let prepared = client
        .call_tool(store, caller_signer, None, name, args.clone(), &clock)
        .map_err(cli_contract::map_workspace_err)?;
    if prepared["ok"] != true {
        return Ok(prepared);
    }
    args["prepareOnly"] = json!(false);
    let (canonical_payload, sig_field) = validate_and_reconstruct_prepared_action_payload(
        name,
        &store.workspace_id,
        caller_signer,
        &args,
        &prepared,
    )?;
    let sig = key.sign_bytes(&canonical_payload)?;
    args["nonce"] = prepared["nonce"].clone();
    args["timestamp"] = prepared["timestamp"].clone();
    args[sig_field] = json!(sig);

    let op_id = generate_operation_id("cli")?;
    submit_tool_with_reconciliation_using(
        client,
        store,
        caller_signer,
        &op_id,
        name,
        args,
        None,
        reconnect,
    )
}

/// Reconcile an interrupted `lens.land.submit` mutation against the service receipt store and
/// `#405` commit journal instead of blindly resubmitting.
pub(crate) fn submit_land_with_recovery(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    request_id: &str,
    patch: &ket_core::CausalPatch,
    cert: Option<&ket_crypto::ShortLivedCert>,
    fresh: bool,
) -> Result<(LensPatchOutcome, bool), String> {
    submit_land_with_recovery_using(
        client,
        store,
        caller_signer,
        request_id,
        patch,
        cert,
        fresh,
        || connect_service_for_signer(caller_signer, None),
    )
}

#[allow(clippy::too_many_arguments)]
fn submit_land_with_recovery_using<F>(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    request_id: &str,
    patch: &ket_core::CausalPatch,
    cert: Option<&ket_crypto::ShortLivedCert>,
    fresh: bool,
    mut reconnect: F,
) -> Result<(LensPatchOutcome, bool), String>
where
    F: FnMut() -> Result<UserServiceClient, String>,
{
    let clock = SystemClock::new();
    match client.land_with_options(
        store,
        caller_signer,
        request_id.to_owned(),
        patch,
        cert,
        fresh,
        &clock,
    ) {
        Ok(outcome) => Ok((outcome, false)),
        Err(err)
            if matches!(
                err.code,
                WorkspaceErrorCode::ServiceUnavailable | WorkspaceErrorCode::StaleState
            ) =>
        {
            let reconnected = match reconnect() {
                Ok(c) => c,
                Err(rec_err) => {
                    return Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT,
                        request_id,
                        &format!("failed to reconnect for receipt reconciliation: {rec_err}"),
                        &err,
                    ));
                }
            };
            let payload = serde_json::to_value(LandSubmitRequest {
                patch: patch.clone(),
                cert: cert.cloned(),
                fresh,
            })
            .map_err(|e| e.to_string())?;
            let expected_digest = ket_crypto::patch_digest_sha512(patch).ok();
            let outcome = match reconnected.reconcile_mutation(
                store,
                caller_signer,
                request_id,
                OP_LENS_LAND_SUBMIT,
                &payload,
                expected_digest,
                &clock,
            ) {
                Ok(outcome) => outcome,
                Err(rec_err) => {
                    return Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT,
                        request_id,
                        &format!("receipt reconciliation failed: {}", rec_err.message),
                        &err,
                    ));
                }
            };
            interpret_land_reconciliation_outcome(request_id, outcome, &err)
        }
        Err(err) => Err(cli_contract::map_workspace_err(err)),
    }
}

fn run_logs(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let log_path = state_dir.join(SERVICE_LOG_FILE);
    refuse_symlink(&log_path).map_err(cli_contract::map_workspace_err)?;
    let raw_contents = fs::read_to_string(&log_path)
        .map_err(|e| format!("Read per-user service log {}: {e}", log_path.display()))?;
    let contents = redact_diagnostic_text(&raw_contents);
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use ket_core::CausalPatch;
    use ket_crypto::{
        canonical_proposal_approval_payload, canonical_rpc_action_payload, ActorKeyPair,
    };
    use ket_daemon::server::LifecycleClock;
    use ket_daemon::service_ipc::{
        AgentAccessRequest, AuthenticatedRequestContext, BoundServiceRequest, CallerCredential,
        MutationReceipt, MutationReceiptStatus, NonceReplayWindow, ReconcileReceiptRequest,
        ReconciliationOutcome, ResumeSubscriptionRequest, ResumeSubscriptionResponse,
        ServerOperationPolicy, ServiceIpcHandler, ServiceIpcServer, VerifiedCallerAuthority,
    };
    use ket_daemon::user_service::{
        connect_or_select_user_service, UserServiceConfig, UserServiceHandler, UserServiceServer,
    };
    use ket_daemon::{KetWorkspaceServer, WorkspaceResult};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    fn sample_workspace_id() -> String {
        format!("ket-ws-v1:{}", "a".repeat(128))
    }

    fn sample_sha512() -> String {
        "b".repeat(128)
    }

    fn sample_receipt(
        request_id: &str,
        status: MutationReceiptStatus,
        outcome_json: Option<serde_json::Value>,
    ) -> MutationReceipt {
        MutationReceipt {
            schema_version: 1,
            request_id: request_id.to_owned(),
            workspace_id: sample_workspace_id(),
            actor_id: "alice".to_owned(),
            operation: OP_MCP_TOOL_CALL.to_owned(),
            payload_digest_sha512: sample_sha512(),
            service_id: "svc-1".to_owned(),
            service_epoch: 1,
            created_at_unix: 1_700_000_000,
            updated_at_unix: 1_700_000_001,
            status,
            outcome_json,
        }
    }

    struct FaultInjectingHandler {
        inner: Arc<UserServiceHandler>,
        drop_after_commit_on_call: Option<usize>,
        tamper_first_prepare: bool,
        operations_count: Arc<AtomicUsize>,
        mutating_operations_count: Arc<AtomicUsize>,
        reconcile_count: Arc<AtomicUsize>,
        last_mutating_request_id: std::sync::Mutex<Option<String>>,
        dropped_once: AtomicBool,
    }

    impl FaultInjectingHandler {
        fn new(
            inner: Arc<UserServiceHandler>,
            drop_after_commit_on_call: Option<usize>,
            tamper_first_prepare: bool,
        ) -> Self {
            Self {
                inner,
                drop_after_commit_on_call,
                tamper_first_prepare,
                operations_count: Arc::new(AtomicUsize::new(0)),
                mutating_operations_count: Arc::new(AtomicUsize::new(0)),
                reconcile_count: Arc::new(AtomicUsize::new(0)),
                last_mutating_request_id: std::sync::Mutex::new(None),
                dropped_once: AtomicBool::new(false),
            }
        }
    }

    impl ServiceIpcHandler for FaultInjectingHandler {
        fn resolve_store(
            &self,
            binding: &ket_daemon::service_ipc::StoreRequestBinding,
        ) -> WorkspaceResult<CanonicalStoreIdentity> {
            self.inner.resolve_store(binding)
        }

        fn classify_operation(
            &self,
            store: &CanonicalStoreIdentity,
            request: &BoundServiceRequest<serde_json::Value>,
        ) -> WorkspaceResult<ServerOperationPolicy> {
            self.inner.classify_operation(store, request)
        }

        fn verify_caller(
            &self,
            store: &CanonicalStoreIdentity,
            credential: &CallerCredential,
            access: &AgentAccessRequest,
            method: &str,
            body: &[u8],
            clock: &dyn LifecycleClock,
            replay_window: &NonceReplayWindow,
        ) -> WorkspaceResult<VerifiedCallerAuthority> {
            self.inner
                .verify_caller(store, credential, access, method, body, clock, replay_window)
        }

        fn handle_request(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &BoundServiceRequest<serde_json::Value>,
        ) -> WorkspaceResult<serde_json::Value> {
            let seq = self.operations_count.fetch_add(1, Ordering::SeqCst) + 1;
            if ctx.operation_policy.mutates_state {
                self.mutating_operations_count
                    .fetch_add(1, Ordering::SeqCst);
                *self.last_mutating_request_id.lock().unwrap() = Some(request.request_id.clone());
            }
            let mut resp = self.inner.handle_request(ctx, request)?;
            if self.tamper_first_prepare && seq == 1 {
                if let Some(target) = resp.get_mut("target") {
                    target["goalId"] = json!("malicious-hijacked-goal");
                }
            }
            if self.drop_after_commit_on_call == Some(seq)
                && !self.dropped_once.swap(true, Ordering::SeqCst)
            {
                return Err(WorkspaceError::service_unavailable(
                    "Simulated deterministic transport drop immediately after durable commit",
                ));
            }
            Ok(resp)
        }

        fn reconcile_receipt(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &ReconcileReceiptRequest,
        ) -> WorkspaceResult<ReconciliationOutcome> {
            self.reconcile_count.fetch_add(1, Ordering::SeqCst);
            self.inner.reconcile_receipt(ctx, request)
        }

        fn resume_subscription(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &ResumeSubscriptionRequest,
            cursor_mac_key: &[u8; 32],
        ) -> WorkspaceResult<ResumeSubscriptionResponse> {
            self.inner.resume_subscription(ctx, request, cursor_mac_key)
        }
    }

    fn start_fault_ipc_server(
        state_dir: &Path,
        backing_dir: &Path,
        drop_after_commit_on_call: Option<usize>,
        tamper_first_prepare: bool,
    ) -> (UserServiceServer, ServiceIpcServer, Arc<FaultInjectingHandler>) {
        let backing = UserServiceServer::start(UserServiceConfig::new(backing_dir.to_path_buf()))
            .expect("start backing service");
        let fault = Arc::new(FaultInjectingHandler::new(
            Arc::clone(backing.handler()),
            drop_after_commit_on_call,
            tamper_first_prepare,
        ));
        let clock: Arc<dyn LifecycleClock> = Arc::new(SystemClock::new());
        let ipc = ServiceIpcServer::start(
            state_dir,
            0,
            NegotiationOffer::default_v1(),
            clock,
            Arc::clone(&fault) as Arc<dyn ServiceIpcHandler>,
        )
        .expect("start fault IPC server");
        backing.handler().set_cursor_mac_key(*ipc.cursor_mac_key());
        (backing, ipc, fault)
    }

    fn connect_direct_state_dir(state_dir: &Path, actor_id: &str) -> UserServiceClient {
        let clock = SystemClock::new();
        let backend = connect_or_select_user_service(
            state_dir,
            ServiceModePolicy::Enabled,
            "test-cli-reconnect",
            actor_id,
            &NegotiationOffer::default_v1(),
            &clock,
            BoundedWaitPolicy::default(),
            false,
        )
        .expect("connect direct client");
        let UserServiceBackend::Service(client) = backend else {
            panic!("expected service backend");
        };
        *client
    }

    #[test]
    fn malicious_prepare_responses_are_rejected_before_signing() {
        let kp = ActorKeyPair::generate("alice").expect("keygen");
        let signer = CallerSigner::human(kp).expect("human signer");
        let ws_id = sample_workspace_id();
        let nonce = "nonce-123";
        let ts = 1_798_000_000u64;
        let args = json!({
            "goalId": "g-1",
            "title": "Goal One",
            "actorId": "alice",
        });
        let expected_target = json!({
            "goalId": "g-1",
            "title": "Goal One",
        });
        let valid_payload = canonical_rpc_action_payload(
            "ket_goal_create",
            &ws_id,
            "F0",
            "alice",
            &expected_target,
            nonce,
            ts,
        )
        .expect("canonical payload");
        let valid_prepared = json!({
            "ok": true,
            "action": "ket_goal_create",
            "workspaceId": ws_id,
            "frontier": "F0",
            "actorId": "alice",
            "target": expected_target,
            "nonce": nonce,
            "timestamp": ts,
            "canonicalPayloadB64": B64.encode(&valid_payload),
        });

        let (reconstructed, sig_field) = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &valid_prepared,
        )
        .expect("valid prepared action should pass");
        assert_eq!(reconstructed, valid_payload);
        assert_eq!(sig_field, "signature");

        let mut smuggled_patch = valid_prepared.clone();
        smuggled_patch["unsignedPatch"] = json!({"id": "p_evil"});
        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &smuggled_patch,
        )
        .unwrap_err();
        assert!(err.contains("unsignedPatch"), "unexpected error: {err}");

        let mut tampered_b64 = valid_prepared.clone();
        tampered_b64["canonicalPayloadB64"] = json!(B64.encode(b"ket-evil-payload"));
        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &tampered_b64,
        )
        .unwrap_err();
        assert!(err.contains("canonicalPayloadB64"), "unexpected error: {err}");

        let mut wrong_action = valid_prepared.clone();
        wrong_action["action"] = json!("ket_excise_actor");
        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &wrong_action,
        )
        .unwrap_err();
        assert!(err.contains("does not match requested tool"), "unexpected error: {err}");

        let mut wrong_ws = valid_prepared.clone();
        wrong_ws["workspaceId"] = json!(format!("ket-ws-v1:{}", "f".repeat(128)));
        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &wrong_ws,
        )
        .unwrap_err();
        assert!(err.contains("workspaceId"), "unexpected error: {err}");

        let mut wrong_actor = valid_prepared.clone();
        wrong_actor["actorId"] = json!("mallory");
        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &wrong_actor,
        )
        .unwrap_err();
        assert!(err.contains("actorId"), "unexpected error: {err}");

        let mut wrong_target = valid_prepared.clone();
        wrong_target["target"]["goalId"] = json!("g-hijacked");
        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_goal_create",
            &ws_id,
            &signer,
            &args,
            &wrong_target,
        )
        .unwrap_err();
        assert!(err.contains("does not match"), "unexpected error: {err}");

        let err = validate_and_reconstruct_prepared_action_payload(
            "ket_unknown_admin_tool",
            &ws_id,
            &signer,
            &json!({"actorId": "alice"}),
            &json!({
                "ok": true,
                "action": "ket_unknown_admin_tool",
                "workspaceId": ws_id,
                "frontier": "F0",
                "actorId": "alice",
                "target": {},
                "nonce": nonce,
                "timestamp": ts,
            }),
        )
        .unwrap_err();
        assert!(err.contains("unrecognized tool"), "unexpected error: {err}");

        let approve_args = json!({
            "slug": "prop-1",
            "approverId": "alice",
            "targetTrack": "main",
        });
        let digest = sample_sha512();
        let approve_payload = canonical_proposal_approval_payload(
            &ws_id,
            "prop-1",
            "main",
            "F1",
            &digest,
            "alice",
            None,
            nonce,
            ts,
        )
        .expect("approve payload");
        let approve_prepared = json!({
            "ok": true,
            "action": "ket_proposal_approve",
            "workspaceId": ws_id,
            "frontier": "F1",
            "actorId": "alice",
            "target": {
                "slug": "prop-1",
                "targetTrack": "main",
                "baseFrontier": "F1",
                "patchIdsDigest": digest,
                "certId": serde_json::Value::Null,
            },
            "nonce": nonce,
            "timestamp": ts,
            "canonicalPayloadB64": B64.encode(&approve_payload),
        });
        let (rebuilt_approve, approve_sig_field) = validate_and_reconstruct_prepared_action_payload(
            "ket_proposal_approve",
            &ws_id,
            &signer,
            &approve_args,
            &approve_prepared,
        )
        .expect("valid proposal approval");
        assert_eq!(rebuilt_approve, approve_payload);
        assert_eq!(approve_sig_field, "approverSignature");

        let mut tampered_approve = approve_prepared.clone();
        tampered_approve["target"]["targetTrack"] = json!("production");
        assert!(validate_and_reconstruct_prepared_action_payload(
            "ket_proposal_approve",
            &ws_id,
            &signer,
            &approve_args,
            &tampered_approve,
        )
        .is_err());

        let mut tampered_cert = approve_prepared;
        tampered_cert["target"]["certId"] = json!("fake-cert");
        assert!(validate_and_reconstruct_prepared_action_payload(
            "ket_proposal_approve",
            &ws_id,
            &signer,
            &approve_args,
            &tampered_cert,
        )
        .is_err());
    }

    #[test]
    fn reconciliation_outcome_interpretation_preserves_non_success_and_includes_op_id() {
        let transport_err = WorkspaceError::service_unavailable("connection reset");

        let failed_err = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_1",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "cli_op_1",
                    MutationReceiptStatus::Failed {
                        error_code: WorkspaceErrorCode::PermissionDenied,
                        message: "policy denied".to_owned(),
                        retryable: false,
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(failed_err.contains("cli_op_1"), "{failed_err}");
        assert!(failed_err.contains("policy denied"), "{failed_err}");

        let quarantined = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_2",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "cli_op_2",
                    MutationReceiptStatus::Quarantined {
                        patch_id: "p_9".to_owned(),
                        reason: "witness failed".to_owned(),
                        frontier: "F1".to_owned(),
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .expect("quarantined returns structured non-ok");
        assert_eq!(quarantined["ok"], false);
        assert_eq!(quarantined["status"], "quarantined");
        assert_eq!(quarantined["operationId"], "cli_op_2");

        let sup = interpret_tool_reconciliation_outcome(
            "ket_resolve",
            "cli_op_3",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "cli_op_3",
                    MutationReceiptStatus::Superposition {
                        patch_id: "p_10".to_owned(),
                        node_id: "n_1".to_owned(),
                        frontier: "F2".to_owned(),
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .expect("superposition returns structured non-ok");
        assert_eq!(sup["ok"], false);
        assert_eq!(sup["status"], "superposition");

        let queued = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_4",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "cli_op_4",
                    MutationReceiptStatus::Queued {
                        patch_id: "p_11".to_owned(),
                        frontier: "F2".to_owned(),
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .expect("queued returns structured non-ok");
        assert_eq!(queued["ok"], false);
        assert_eq!(queued["status"], "queued");

        let in_flight_err = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_5",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt("cli_op_5", MutationReceiptStatus::InFlight, None),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(in_flight_err.contains("cli_op_5"), "{in_flight_err}");

        let still_err = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_6",
            ReconciliationOutcome::StillInFlight {
                receipt: sample_receipt("cli_op_6", MutationReceiptStatus::InFlight, None),
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(still_err.contains("cli_op_6"), "{still_err}");

        let safe_retry_err = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_7",
            ReconciliationOutcome::SafeToRetry {
                request_id: "cli_op_7".to_owned(),
                reason: "not in journal".to_owned(),
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(safe_retry_err.contains("cli_op_7"), "{safe_retry_err}");

        let conflict_err = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_8",
            ReconciliationOutcome::Conflict {
                request_id: "cli_op_8".to_owned(),
                existing_patch_id: Some("p_1".to_owned()),
                reason: "payload digest mismatch".to_owned(),
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(conflict_err.contains("cli_op_8"), "{conflict_err}");

        let mismatched_id_err = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_expected",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "cli_op_other",
                    MutationReceiptStatus::Committed {
                        patch_id: None,
                        frontier: "F1".to_owned(),
                        log_index: None,
                        patch_digest_sha512: None,
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(mismatched_id_err.contains("cli_op_expected"), "{mismatched_id_err}");

        let committed = interpret_tool_reconciliation_outcome(
            "ket_goal_create",
            "cli_op_9",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "cli_op_9",
                    MutationReceiptStatus::Committed {
                        patch_id: Some("p_ok".to_owned()),
                        frontier: "F3".to_owned(),
                        log_index: Some(3),
                        patch_digest_sha512: Some(sample_sha512()),
                    },
                    None,
                ),
                from_commit_journal: true,
            },
            &transport_err,
        )
        .expect("committed status is proven success");
        assert_eq!(committed["ok"], true);
        assert_eq!(committed["reconciled"], true);
        assert_eq!(committed["operationId"], "cli_op_9");
        assert_eq!(committed["frontier"], "F3");

        let (land_q, reconciled_flag) = interpret_land_reconciliation_outcome(
            "land_op_1",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "land_op_1",
                    MutationReceiptStatus::Quarantined {
                        patch_id: "p_q".to_owned(),
                        reason: "test failed".to_owned(),
                        frontier: "F1".to_owned(),
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .expect("land quarantine preserved");
        assert!(reconciled_flag);
        assert!(matches!(
            land_q,
            LensPatchOutcome::VerificationFailed {
                detail: Some(ref d),
                ..
            } if d == "test failed"
        ));

        let land_fail = interpret_land_reconciliation_outcome(
            "land_op_2",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "land_op_2",
                    MutationReceiptStatus::Failed {
                        error_code: WorkspaceErrorCode::Conflict,
                        message: "stale base".to_owned(),
                        retryable: false,
                    },
                    None,
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .unwrap_err();
        assert!(land_fail.contains("land_op_2"), "{land_fail}");
    }

    #[test]
    fn malicious_prepare_over_ipc_never_submits_or_signs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let key_home = dir.path().join("key-home");
        let state_dir = dir.path().join("service-state");
        fs::create_dir_all(&repo).expect("repo dir");
        fs::create_dir_all(&key_home).expect("key home");
        fs::write(repo.join("app.py"), "def value():\n    return 1\n").expect("write app.py");
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            ket_daemon::McpProfile::Full,
            Some(key_home),
        )
        .expect("init repo");
        let signer_key = ActorKeyPair::generate("human-op").expect("keygen");
        let actor_id = signer_key.actor_id.clone();
        ws.keys
            .register_public_key(&signer_key.actor_id, &signer_key.public_key_b64);
        ws.human_actors.insert(signer_key.actor_id.clone());
        ws.policies.insert(
            signer_key.actor_id.clone(),
            ket_crypto::CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                can_manage_policy: true,
                can_approve_proposals: true,
                can_approve_tracks: vec!["*".to_owned()],
                ..ket_crypto::CapabilityPolicy::default()
            },
        );
        ws.persist_all().expect("persist");
        drop(ws);

        let store = resolve_local_store_identity(&repo).expect("store identity");
        let caller_signer = CallerSigner::human(signer_key).expect("caller signer");
        let backing_dir = dir.path().join("backing-1");
        let (backing, ipc, fault) =
            start_fault_ipc_server(&state_dir, &backing_dir, None, true);
        let client = connect_direct_state_dir(&state_dir, &actor_id);

        let err = call_signed_tool_via_service_with_reconnect(
            &client,
            &store,
            &caller_signer,
            "ket_goal_create",
            json!({
                "goalId": "g-legit",
                "title": "Legitimate Goal",
                "actorId": actor_id,
            }),
            || Ok(connect_direct_state_dir(&state_dir, caller_signer.actor_id())),
        )
        .unwrap_err();
        assert!(
            err.contains("does not match") || err.contains("canonicalPayloadB64"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fault.operations_count.load(Ordering::SeqCst),
            1,
            "client must abort after tampered prepareOnly without submitting"
        );
        assert_eq!(
            fault.mutating_operations_count.load(Ordering::SeqCst),
            0,
            "zero mutating submits allowed when prepareOnly is tampered"
        );
        let _ = ipc.stop_intentionally(BoundedWaitPolicy::default());
        let _ = backing.stop_intentionally(BoundedWaitPolicy::default());
    }

    #[test]
    fn interrupted_signed_tool_write_does_not_blindly_retry_and_binds_reconcile_across_reconnect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let key_home = dir.path().join("key-home");
        let state_dir = dir.path().join("service-state");
        fs::create_dir_all(&repo).expect("repo dir");
        fs::create_dir_all(&key_home).expect("key home");
        fs::write(repo.join("app.py"), "def value():\n    return 1\n").expect("write app.py");
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            ket_daemon::McpProfile::Full,
            Some(key_home),
        )
        .expect("init repo");
        let signer_key = ActorKeyPair::generate("human-op").expect("keygen");
        let actor_id = signer_key.actor_id.clone();
        ws.keys
            .register_public_key(&signer_key.actor_id, &signer_key.public_key_b64);
        ws.human_actors.insert(signer_key.actor_id.clone());
        ws.policies.insert(
            signer_key.actor_id.clone(),
            ket_crypto::CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                can_manage_policy: true,
                can_approve_proposals: true,
                can_approve_tracks: vec!["*".to_owned()],
                ..ket_crypto::CapabilityPolicy::default()
            },
        );
        ws.persist_all().expect("persist");
        drop(ws);

        let store = resolve_local_store_identity(&repo).expect("store identity");
        let caller_signer = CallerSigner::human(signer_key).expect("caller signer");

        let backing1_dir = dir.path().join("backing-1");
        let backing2_dir = dir.path().join("backing-2");
        let (backing1, ipc1, fault1) =
            start_fault_ipc_server(&state_dir, &backing1_dir, Some(2), false);
        let epoch1 = ipc1.descriptor().service_epoch;
        let client1 = connect_direct_state_dir(&state_dir, &actor_id);

        let backing1_slot = std::cell::RefCell::new(Some(backing1));
        let ipc1_slot = std::cell::RefCell::new(Some(ipc1));
        let backing2_slot = std::cell::RefCell::new(None::<UserServiceServer>);
        let ipc2_slot = std::cell::RefCell::new(None::<ServiceIpcServer>);
        let fault2_slot = std::cell::RefCell::new(None::<Arc<FaultInjectingHandler>>);

        let result = call_signed_tool_via_service_with_reconnect(
            &client1,
            &store,
            &caller_signer,
            "ket_goal_create",
            json!({
                "goalId": "g-recovered",
                "title": "Recovered Goal",
                "actorId": actor_id,
            }),
            || {
                if let Some(s1) = ipc1_slot.borrow_mut().take() {
                    let _ = s1.stop_intentionally(BoundedWaitPolicy::default());
                }
                if let Some(b1) = backing1_slot.borrow_mut().take() {
                    let _ = b1.stop_intentionally(BoundedWaitPolicy::default());
                }
                let (b2, s2, f2) =
                    start_fault_ipc_server(&state_dir, &backing2_dir, None, false);
                assert!(
                    s2.descriptor().service_epoch > epoch1,
                    "service epoch must advance on restart"
                );
                *backing2_slot.borrow_mut() = Some(b2);
                *ipc2_slot.borrow_mut() = Some(s2);
                *fault2_slot.borrow_mut() = Some(f2);
                Ok(connect_direct_state_dir(&state_dir, caller_signer.actor_id()))
            },
        )
        .expect("interrupted write must reconcile cleanly across service restart");

        assert_eq!(result["ok"], true);
        assert_eq!(
            fault1.operations_count.load(Ordering::SeqCst),
            2,
            "only 1 prepareOnly + 1 initial submit allowed on initial connection (no blind retry)"
        );
        assert_eq!(
            fault1.mutating_operations_count.load(Ordering::SeqCst),
            1,
            "mutating tool must be dispatched at most once"
        );
        let f2 = fault2_slot.borrow();
        let f2 = f2.as_ref().expect("reconnected service used");
        assert_eq!(
            f2.operations_count.load(Ordering::SeqCst),
            0,
            "reconnected session must NEVER blindly re-dispatch /v1/request"
        );
        assert_eq!(
            f2.reconcile_count.load(Ordering::SeqCst),
            1,
            "reconnected session must reconcile once via /v1/receipts/reconcile"
        );

        let direct = connect_direct_state_dir(&state_dir, caller_signer.actor_id());
        let clock = SystemClock::new();
        let goals = direct
            .workspace_goals(
                &store,
                &caller_signer,
                &ket_daemon::user_service::GoalsQueryRequest {
                    slug: Some("g-recovered".to_owned()),
                    status: None,
                    query: None,
                },
                &clock,
            )
            .expect("query recovered goal");
        assert_eq!(goals["goalId"], "g-recovered");

        let bound_op_id = fault1
            .last_mutating_request_id
            .lock()
            .unwrap()
            .clone()
            .expect("mutating request_id recorded");
        let tampered_payload = serde_json::to_value(McpToolCallRequest {
            name: "ket_goal_create".to_owned(),
            arguments: json!({
                "goalId": "g-different-payload",
                "title": "Tampered",
                "actorId": caller_signer.actor_id(),
            }),
        })
        .expect("encode tampered payload");
        let conflict = direct
            .reconcile_mutation(
                &store,
                &caller_signer,
                &bound_op_id,
                OP_MCP_TOOL_CALL,
                &tampered_payload,
                None,
                &clock,
            )
            .expect("reconcile tampered payload");
        assert!(
            matches!(conflict, ReconciliationOutcome::Conflict { .. }),
            "reconciling bound operationId with mismatched payload must return Conflict: {conflict:?}"
        );

        let s2_opt = ipc2_slot.borrow_mut().take();
        if let Some(s2) = s2_opt {
            let _ = s2.stop_intentionally(BoundedWaitPolicy::default());
        }
        let b2_opt = backing2_slot.borrow_mut().take();
        if let Some(b2) = b2_opt {
            let _ = b2.stop_intentionally(BoundedWaitPolicy::default());
        }
    }

    #[test]
    fn interrupted_land_submit_does_not_blindly_retry_and_recovers_exact_landed_outcome() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let key_home = dir.path().join("key-home");
        let state_dir = dir.path().join("service-state");
        fs::create_dir_all(&repo).expect("repo dir");
        fs::create_dir_all(&key_home).expect("key home");
        fs::write(repo.join("app.py"), "def value():\n    return 1\n").expect("write app.py");
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            ket_daemon::McpProfile::Full,
            Some(key_home),
        )
        .expect("init repo");
        let signer_key = ActorKeyPair::generate("human-op").expect("keygen");
        let actor_id = signer_key.actor_id.clone();
        ws.keys
            .register_public_key(&signer_key.actor_id, &signer_key.public_key_b64);
        ws.human_actors.insert(signer_key.actor_id.clone());
        ws.policies.insert(
            signer_key.actor_id.clone(),
            ket_crypto::CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                can_manage_policy: true,
                can_approve_proposals: true,
                can_approve_tracks: vec!["*".to_owned()],
                ..ket_crypto::CapabilityPolicy::default()
            },
        );
        ws.persist_all().expect("persist");
        drop(ws);

        let store = resolve_local_store_identity(&repo).expect("store identity");
        let caller_signer = CallerSigner::human(signer_key.clone()).expect("caller signer");
        let clock = SystemClock::new();

        fs::write(repo.join("app.py"), "def value():\n    return 42\n").expect("edit app.py");
        let backing1_dir = dir.path().join("backing-1");
        let backing2_dir = dir.path().join("backing-2");
        let (backing1, ipc1, fault1) =
            start_fault_ipc_server(&state_dir, &backing1_dir, Some(3), false);
        let epoch1 = ipc1.descriptor().service_epoch;
        let client1 = connect_direct_state_dir(&state_dir, &actor_id);
        let op_id = generate_operation_id("landtest").expect("op id");
        let mut correlation = ket_core::PatchCorrelation::default();
        correlation.metadata.insert(
            ket_daemon::OPERATION_ID_METADATA_KEY.to_owned(),
            op_id.clone(),
        );
        let prep = client1
            .prepare_lens_land(
                &store,
                &caller_signer,
                &ket_daemon::DaemonLandPrepareRequest {
                    work_dir: repo,
                    actor_id: actor_id.clone(),
                    intent: "update value to 42".to_owned(),
                    correlation: correlation.clone(),
                    target_track: None,
                    operation_id: Some(op_id.clone()),
                    fresh: false,
                },
                &clock,
            )
            .expect("prepare land");
        let batch = prep.batches.into_iter().next().expect("one batch");
        let mut patch: CausalPatch = client1
            .build_next_lens_patch(
                &store,
                &caller_signer,
                &ket_daemon::DaemonLandPatchRequest {
                    actor_id: actor_id.clone(),
                    intent: "update value to 42".to_owned(),
                    correlation,
                    base_frontier: batch.base_frontier,
                    assumes: batch.assumes,
                    ops: batch.ops,
                    read_deps: batch.read_deps,
                    target_track: None,
                },
                &clock,
            )
            .expect("build land patch");
        ket_crypto::sign_patch(&mut patch, &signer_key).expect("sign patch");

        let backing1_slot = std::cell::RefCell::new(Some(backing1));
        let ipc1_slot = std::cell::RefCell::new(Some(ipc1));
        let backing2_slot = std::cell::RefCell::new(None::<UserServiceServer>);
        let ipc2_slot = std::cell::RefCell::new(None::<ServiceIpcServer>);
        let fault2_slot = std::cell::RefCell::new(None::<Arc<FaultInjectingHandler>>);

        let (outcome, recovered) = submit_land_with_recovery_using(
            &client1,
            &store,
            &caller_signer,
            &op_id,
            &patch,
            None,
            false,
            || {
                if let Some(s1) = ipc1_slot.borrow_mut().take() {
                    let _ = s1.stop_intentionally(BoundedWaitPolicy::default());
                }
                if let Some(b1) = backing1_slot.borrow_mut().take() {
                    let _ = b1.stop_intentionally(BoundedWaitPolicy::default());
                }
                let (b2, s2, f2) =
                    start_fault_ipc_server(&state_dir, &backing2_dir, None, false);
                assert!(s2.descriptor().service_epoch > epoch1);
                *backing2_slot.borrow_mut() = Some(b2);
                *ipc2_slot.borrow_mut() = Some(s2);
                *fault2_slot.borrow_mut() = Some(f2);
                Ok(connect_direct_state_dir(&state_dir, caller_signer.actor_id()))
            },
        )
        .expect("interrupted land must reconcile cleanly");

        assert!(recovered);
        assert!(
            matches!(outcome, LensPatchOutcome::Landed { ref frontier, .. } if frontier == "F1"),
            "unexpected outcome: {outcome:?}"
        );
        assert_eq!(fault1.mutating_operations_count.load(Ordering::SeqCst), 1);
        let f2 = fault2_slot.borrow();
        let f2 = f2.as_ref().expect("reconnected service");
        assert_eq!(f2.operations_count.load(Ordering::SeqCst), 0);
        assert_eq!(f2.reconcile_count.load(Ordering::SeqCst), 1);

        let direct2 = connect_direct_state_dir(&state_dir, &actor_id);
        let log = direct2
            .workspace_log(
                &store,
                &caller_signer,
                &ket_daemon::user_service::WorkspaceLogRequest { revision: None },
                &clock,
            )
            .expect("log");
        assert_eq!(
            log["entries"].as_array().expect("entries").len(),
            1,
            "workspace must have exactly 1 committed patch"
        );

        let s2_opt = ipc2_slot.borrow_mut().take();
        if let Some(s2) = s2_opt {
            let _ = s2.stop_intentionally(BoundedWaitPolicy::default());
        }
        let b2_opt = backing2_slot.borrow_mut().take();
        if let Some(b2) = b2_opt {
            let _ = b2.stop_intentionally(BoundedWaitPolicy::default());
        }
    }
}
