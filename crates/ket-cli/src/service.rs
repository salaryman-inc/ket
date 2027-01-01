//! CLI commands (`ket service ...`), native per-user OS service lifecycle management (`#409`),
//! and explicit default-disabled backend selection with fail-closed enabled mode (`#408`).

use crate::{cli_contract, daily, find_ket_workspace_root};
use ket_core::{
    resolve_config_strict, set_scoped_config_with, ConfigPaths, ConfigScope, ConfigValue,
};
use ket_crypto::persistence::WorkspaceLock;
use ket_daemon::server::LifecycleClock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, DescriptorDiscovery, DrainReason, NegotiationOffer,
    OwnershipCoordinator, OwnershipFenceRecord, OwnershipPhase, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, default_user_service_state_dir, ensure_private_state_dir,
    evaluate_registration_health, probe_daemon_binary, process_rss_bytes, redact_service_log_text,
    refuse_symlink, resolve_bundled_daemon_binary, resolve_local_store_identity,
    transition_legacy_daemon, verify_daemon_compatibility, CallerSigner, DaemonBinaryMetadata,
    DiscoveryTrigger, DisposableRegistry, HostEvictionPolicy, LocalOpenOptions,
    NativeManagerState, NativeServiceAdapter, PreviousVersionSnapshot, RegistrationHealth,
    ServiceLaunchSpec, ServiceRegistrationRecord, ServiceStatusReport, UserServiceBackend,
    UserServiceClient, UserServiceConfig, UserServiceServer, SERVICE_CONTROL_FILE,
    SERVICE_LIFECYCLE_LOCK_FILE, SERVICE_LOG_FILE, SERVICE_REGISTRY_FILE,
};
use ket_daemon::{
    resolve_local_signer, validate_external_key_path, LocalLensManifest, SystemClock,
    WorkspaceError,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LIFECYCLE_LOCK_TIMEOUT_SECS: u64 = 20;
const SERVICE_STOP_WAIT_SECS: u64 = 15;
const DEFAULT_NATIVE_READINESS_SECS: u64 = 15;
const CONTROL_CALLER_ID: &str = "ket-service-ctl";

/// Explicit optional per-user persistent service management (`ket service`).
///
/// Disabled by default: installing Ket leaves standalone mode active with no registered
/// service, no listener, and no background processes. Once installed and enabled, the
/// per-user `ket-daemon` exclusively handles local workspace operations with zero silent
/// fallback.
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
    /// Explicit path to a bundled `ket-daemon` executable (defaults to sibling `ket-daemon` or `KET_DAEMON_BIN`)
    #[arg(long, hide = true)]
    daemon_bin: Option<PathBuf>,
    /// Maximum seconds to wait for authenticated daemon readiness before failing closed
    #[arg(long, hide = true)]
    readiness_timeout_secs: Option<u64>,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Register one per-user OS service, enable startup at sign-in, start it now, and verify readiness
    Install {
        #[command(flatten)]
        launch: Box<LaunchFlags>,
        /// Register the OS service without enabling startup or launching the daemon (keeps standalone mode)
        #[arg(long)]
        disabled: bool,
    },
    /// Enable automatic startup, start the registered per-user service, and verify readiness
    Enable(Box<LaunchFlags>),
    /// Drain work, safely release ownership, disable automatic startup, and restore standalone execution (keeps registration)
    Disable {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Start an enabled per-user service without changing its startup policy (or run in-process with --foreground)
    Start {
        #[command(flatten)]
        launch: Box<LaunchFlags>,
        /// Run in the foreground attached to this terminal without invoking the OS service manager
        #[arg(long)]
        foreground: bool,
    },
    /// Temporarily stop the per-user service without disabling it or transferring ownership to standalone CLI
    Stop {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Safely drain, restart (or upgrade/rollback), and verify authenticated readiness
    Restart {
        #[command(flatten)]
        launch: Box<LaunchFlags>,
        /// Restore the previously registered `ket-daemon` binary snapshot saved before an upgrade
        #[arg(long)]
        rollback: bool,
    },
    /// Show registration, enabled state, running state, health, version, and resource use (works offline)
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Show diagnostic logs with secrets redacted
    Logs {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Limit output to the last N log lines
        #[arg(short = 'n', long)]
        lines: Option<usize>,
    },
    /// List managed workspaces and residency without warming cold stores
    #[command(visible_alias = "stores")]
    Workspaces {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Drain, stop, disable startup, unregister the OS service, and restore standalone operation
    Uninstall {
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

/// Structured offline-capable diagnostic snapshot shared by `ket service status` and `ket doctor`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceDiagnosticsSnapshot {
    pub(crate) execution_mode: String,
    pub(crate) mode: ServiceModePolicy,
    pub(crate) state_dir: PathBuf,
    pub(crate) platform: String,
    pub(crate) platform_display: String,
    pub(crate) service_name: String,
    pub(crate) artifact_path: PathBuf,
    pub(crate) registered: bool,
    pub(crate) registration_health: RegistrationHealth,
    pub(crate) enabled_at_login: bool,
    pub(crate) native_manager_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_manager_error: Option<String>,
    pub(crate) running: bool,
    pub(crate) owner_lock_held: bool,
    pub(crate) health: String,
    pub(crate) intentionally_stopped: bool,
    pub(crate) crash_detected: bool,
    pub(crate) client_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) daemon_version: Option<String>,
    pub(crate) version_compatible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) compatibility_error: Option<String>,
    pub(crate) fence: OwnershipFenceRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<ServiceStatusReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) registration: Option<ServiceRegistrationRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource_use: Option<ServiceResourceUse>,
    pub(crate) next_steps: Vec<String>,
}

/// Resource usage summary reported when the per-user service is live (or partially known).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceResourceUse {
    pub(crate) registered_workspaces: usize,
    pub(crate) resident_workspaces: usize,
    pub(crate) cold_workspaces: usize,
    pub(crate) attributed_live_bytes: u64,
    pub(crate) scoped_cache_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) aggregate_cache_limit_bytes: Option<u64>,
    pub(crate) active_leases: usize,
    pub(crate) active_sessions: usize,
    pub(crate) connected_agents: usize,
    pub(crate) retired_workers: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process_rss_bytes: Option<u64>,
}

impl Options {
    pub(super) const fn is_logs(&self) -> bool {
        matches!(self.action, Action::Logs { .. })
    }

    pub(super) fn run(self) -> Result<(), String> {
        match self.action {
            Action::Install { launch, disabled } => run_install(&launch, disabled),
            Action::Enable(flags) => run_enable(&flags),
            Action::Disable { state_dir } => run_disable(state_dir.as_deref()),
            Action::Start { launch, foreground } => run_start(&launch, foreground),
            Action::Stop { state_dir } => run_stop(state_dir.as_deref()),
            Action::Restart { launch, rollback } => run_restart(&launch, rollback),
            Action::Status { state_dir } => run_status(state_dir.as_deref()),
            Action::Logs { state_dir, lines } => run_logs(state_dir.as_deref(), lines),
            Action::Workspaces { state_dir } => run_workspaces(state_dir.as_deref()),
            Action::Uninstall { state_dir } => run_uninstall(state_dir.as_deref()),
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

fn acquire_lifecycle_lock(state_dir: &Path) -> Result<WorkspaceLock, String> {
    ensure_private_state_dir(state_dir).map_err(cli_contract::map_workspace_err)?;
    let lock_path = state_dir.join(SERVICE_LIFECYCLE_LOCK_FILE);
    refuse_symlink(&lock_path).map_err(cli_contract::map_workspace_err)?;
    WorkspaceLock::acquire_file(&lock_path, Duration::from_secs(LIFECYCLE_LOCK_TIMEOUT_SECS))
        .map_err(|msg| {
            cli_contract::map_workspace_err(
                WorkspaceError::conflict(format!(
                    "Another `ket service` lifecycle operation is in progress: {msg}"
                ))
                .with_next_step("Wait for the active lifecycle command to complete and check `ket service status`."),
            )
        })
}

fn cli_client_id() -> String {
    format!("ket-cli-{}", std::process::id())
}

fn readiness_timeout(flags: &LaunchFlags) -> Duration {
    let secs = flags
        .readiness_timeout_secs
        .or_else(|| {
            std::env::var("KET_SERVICE_READINESS_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(DEFAULT_NATIVE_READINESS_SECS)
        .clamp(1, 60);
    Duration::from_secs(secs)
}

fn configured_ket_home() -> Option<PathBuf> {
    std::env::var("KET_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn configured_aggregate_cache_limit_bytes() -> Option<u64> {
    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    let resolved = resolve_config_strict(&cfg_paths, &[]).ok()?;
    resolved
        .value("service.aggregateCacheBytes")
        .and_then(ConfigValue::as_u64)
        .filter(|&v| v > 0)
}

fn build_launch_spec(
    state_dir: &Path,
    daemon_binary: PathBuf,
    flags: &LaunchFlags,
    prior: Option<&ServiceLaunchSpec>,
) -> ServiceLaunchSpec {
    let default_port = prior.map_or(0, |p| p.port);
    let port = if flags.port != 0 {
        flags.port
    } else {
        default_port
    };
    ServiceLaunchSpec {
        daemon_binary,
        state_dir: state_dir.to_path_buf(),
        ket_home: configured_ket_home().or_else(|| prior.and_then(|p| p.ket_home.clone())),
        log_file: state_dir.join(SERVICE_LOG_FILE),
        port,
        workspace_unload_secs: flags
            .workspace_unload_secs
            .or_else(|| prior.and_then(|p| p.workspace_unload_secs)),
        pressure_idle_secs: flags
            .pressure_idle_secs
            .or_else(|| prior.and_then(|p| p.pressure_idle_secs)),
        pressure_live_bytes: flags
            .pressure_live_bytes
            .clone()
            .or_else(|| prior.and_then(|p| p.pressure_live_bytes.clone())),
        max_resident: flags
            .max_resident
            .or_else(|| prior.and_then(|p| p.max_resident)),
        no_auto_stop_legacy: flags.no_auto_stop_legacy
            || prior.is_some_and(|p| p.no_auto_stop_legacy),
        unsafe_unsandboxed_witnesses: flags.unsafe_unsandboxed_witnesses
            || prior.is_some_and(|p| p.unsafe_unsandboxed_witnesses),
    }
}

fn resolve_and_verify_daemon(
    explicit_daemon_bin: Option<&Path>,
) -> Result<(PathBuf, DaemonBinaryMetadata), String> {
    let cli_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let daemon_bin = resolve_bundled_daemon_binary(&cli_exe, explicit_daemon_bin)
        .map_err(cli_contract::map_workspace_err)?;
    let meta = probe_daemon_binary(&daemon_bin).map_err(cli_contract::map_workspace_err)?;
    let client_offer = NegotiationOffer::default_v1();
    let _ = verify_daemon_compatibility(&meta, &client_offer)
        .map_err(cli_contract::map_workspace_err)?;
    Ok((daemon_bin, meta))
}

fn set_user_service_mode(value: &str) -> Result<(), String> {
    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    let _ = set_scoped_config_with(
        &cfg_paths,
        ConfigScope::User,
        "service.mode",
        value,
        |k| std::env::var(k).ok(),
    )?;
    Ok(())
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
    let parsed: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("Parse {}: {e}", config_path.display()))?;
    let key_id = parsed
        .get("keyId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut public_keys = BTreeMap::new();
    if let Some(map) = parsed.get("publicKeys").and_then(Value::as_object) {
        for (actor, pk) in map {
            if let Some(pk_str) = pk.as_str() {
                public_keys.insert(actor.clone(), pk_str.to_owned());
            }
        }
    }
    let mut enrolled_actors = BTreeSet::new();
    if let Some(map) = parsed.get("policies").and_then(Value::as_object) {
        for actor in map.keys() {
            enrolled_actors.insert(actor.clone());
        }
    }
    let mut revoked_actors = BTreeSet::new();
    if let Some(map) = parsed
        .pointer("/access/revokedActors")
        .and_then(Value::as_object)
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

fn try_connect_live_control(state_dir: &Path) -> Option<UserServiceClient> {
    let clock = SystemClock::new();
    let quick_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 400,
        poll_interval_ms: 25,
        max_attempts: 3,
        ..BoundedWaitPolicy::default()
    };
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        &cli_client_id(),
        CONTROL_CALLER_ID,
        &NegotiationOffer::default_v1(),
        &clock,
        quick_wait,
        false,
    ) {
        Ok(UserServiceBackend::Service(client)) => Some(*client),
        _ => None,
    }
}

fn wait_for_authenticated_readiness(
    state_dir: &Path,
    timeout: Duration,
    previous_version: Option<&PreviousVersionSnapshot>,
    min_epoch: Option<u64>,
) -> Result<(UserServiceClient, ServiceStatusReport), String> {
    let clock = SystemClock::new();
    let deadline = Instant::now() + timeout;
    let probe_wait = BoundedWaitPolicy {
        readiness_timeout_ms: 300,
        poll_interval_ms: 25,
        max_attempts: 2,
        ..BoundedWaitPolicy::default()
    };
    let mut last_error: Option<WorkspaceError> = None;

    loop {
        match connect_or_select_user_service(
            state_dir,
            ServiceModePolicy::Enabled,
            &cli_client_id(),
            CONTROL_CALLER_ID,
            &NegotiationOffer::default_v1(),
            &clock,
            probe_wait,
            false,
        ) {
            Ok(UserServiceBackend::Service(client)) => {
                if let Some(min_ep) = min_epoch {
                    if client.service_epoch() <= min_ep {
                        last_error = Some(WorkspaceError::service_unavailable(format!(
                            "Waiting for fresh service epoch > {min_ep} (observed {})",
                            client.service_epoch()
                        )));
                    } else if let Ok(status) = client.status() {
                        if !status.draining {
                            return Ok((*client, status));
                        }
                        last_error = Some(WorkspaceError::service_unavailable(
                            "Service is still draining",
                        ));
                    }
                } else if let Ok(status) = client.status() {
                    if !status.draining {
                        return Ok((*client, status));
                    }
                    last_error = Some(WorkspaceError::service_unavailable(
                        "Service is still draining",
                    ));
                }
            }
            Ok(UserServiceBackend::Embedded) => {
                last_error = Some(WorkspaceError::service_unavailable(
                    "Embedded backend returned while waiting for per-user service readiness",
                ));
            }
            Err(err) => {
                let kind = err
                    .details
                    .as_ref()
                    .and_then(|d| d.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if matches!(
                    kind,
                    "incompatible_version_range"
                        | "missing_required_capabilities"
                        | "protocol_version_mismatch"
                        | "capability_mismatch"
                        | "spoofed_service_identity"
                        | "spoofed_service_hmac"
                        | "spoofed_service_signature"
                        | "client_auth_denied"
                ) {
                    return Err(cli_contract::map_workspace_err(err));
                }
                last_error = Some(err);
            }
        }

        if Instant::now() >= deadline {
            let reason = last_error.map_or_else(
                || "service did not become ready before timeout".to_owned(),
                WorkspaceError::into_message,
            );
            let mut err = WorkspaceError::service_unavailable(format!(
                "Per-user service failed authenticated readiness check within {}s: {reason}",
                timeout.as_secs()
            ))
            .with_next_step("Inspect `ket service status` and `ket service logs` for startup errors.")
            .with_next_step("Run `ket service restart` to retry, or `ket service disable` to safely return to standalone mode.");
            let mut details = json!({
                "kind": if previous_version.is_some() { "upgrade_startup_failed" } else { "readiness_failed" },
                "timeoutSecs": timeout.as_secs(),
                "reason": reason,
            });
            if let Some(prev) = previous_version {
                err = err.with_next_step(format!(
                    "To roll back to ket-daemon {}, run `ket service restart --rollback` (previous binary: {}).",
                    prev.daemon_version,
                    prev.daemon_binary.display()
                ));
                details["rollbackVersion"] = json!(prev.daemon_version);
                details["rollbackBinary"] = json!(prev.daemon_binary);
            }
            return Err(cli_contract::map_workspace_err(err.with_details(details)));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn wait_for_owner_lock_release(state_dir: &Path) -> Result<(), String> {
    let coordinator = OwnershipCoordinator::new(state_dir);
    let clock = SystemClock::new();
    let deadline = Instant::now() + Duration::from_secs(SERVICE_STOP_WAIT_SECS);
    loop {
        let last_err = match coordinator.inspect(&clock) {
            Ok(diag) if !diag.owner_lock_held => return Ok(()),
            Ok(_) => None,
            Err(err) => Some(err),
        };
        if Instant::now() >= deadline {
            let detail = last_err.map_or_else(
                || "Timed out waiting for per-user service to release owner.lock".to_owned(),
                |err| {
                    format!(
                        "Timed out waiting for per-user service to release owner.lock: {}",
                        err.into_message()
                    )
                },
            );
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::service_unavailable(detail)
                    .with_next_step("Inspect `ket service status` and `ket service logs`."),
            ));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn drain_and_stop_live_service(
    state_dir: &Path,
    adapter: NativeServiceAdapter,
    reason: DrainReason,
    disable_release: bool,
) -> Result<(bool, Option<u64>), String> {
    let mut was_running = false;
    let mut previous_epoch = None;
    if let Some(client) = try_connect_live_control(state_dir) {
        was_running = true;
        previous_epoch = Some(client.service_epoch());
        if disable_release {
            client.disable().map_err(cli_contract::map_workspace_err)?;
        } else {
            let _ = client
                .drain(reason, BoundedWaitPolicy::default().handoff_drain_timeout_ms)
                .map_err(cli_contract::map_workspace_err)?;
            client.stop().map_err(cli_contract::map_workspace_err)?;
        }
        wait_for_owner_lock_release(state_dir)?;
    } else if state_dir.join("owner.lock").exists() {
        let coordinator = OwnershipCoordinator::new(state_dir);
        let clock = SystemClock::new();
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        if diag.owner_lock_held {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::conflict(
                    "Per-user service holds owner.lock but could not be contacted for graceful shutdown",
                )
                .with_next_step("Inspect `ket service status` and `ket service logs`."),
            ));
        }
        previous_epoch = Some(diag.fence.epoch);
    }
    let _ = adapter.stop(state_dir);
    wait_for_owner_lock_release(state_dir)?;
    Ok((was_running, previous_epoch))
}

fn start_and_verify_via_native(
    state_dir: &Path,
    adapter: NativeServiceAdapter,
    spec: &ServiceLaunchSpec,
    timeout: Duration,
    previous_version: Option<&PreviousVersionSnapshot>,
    min_epoch: Option<u64>,
) -> Result<ServiceStatusReport, String> {
    let clock = SystemClock::new();
    let coordinator = OwnershipCoordinator::new(state_dir);
    let diag = coordinator
        .inspect(&clock)
        .map_err(cli_contract::map_workspace_err)?;
    if matches!(diag.fence.phase, OwnershipPhase::Standalone) && !diag.owner_lock_held {
        let _ = coordinator.begin_enable_handoff(BoundedWaitPolicy::default(), &clock);
    }

    adapter
        .start(spec)
        .map_err(cli_contract::map_workspace_err)?;

    let (_client, status) =
        wait_for_authenticated_readiness(state_dir, timeout, previous_version, min_epoch)?;
    Ok(status)
}

fn run_install(flags: &LaunchFlags, disabled: bool) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();
    let now_unix = clock.now_unix_secs();

    let (daemon_bin, meta) = resolve_and_verify_daemon(flags.daemon_bin.as_deref())?;
    let prior_record =
        ServiceRegistrationRecord::load_optional(&state_dir).map_err(cli_contract::map_workspace_err)?;
    let prior_spec = prior_record.as_ref().map(|r| &r.launch_spec);
    let spec = build_launch_spec(&state_dir, daemon_bin.clone(), flags, prior_spec);

    let is_upgrade = prior_record.as_ref().is_some_and(|rec| {
        rec.daemon_version != meta.software_version || rec.daemon_binary != daemon_bin
    });
    let previous_version = if is_upgrade {
        prior_record.as_ref().map(|rec| PreviousVersionSnapshot {
            daemon_binary: rec.daemon_binary.clone(),
            daemon_version: rec.daemon_version.clone(),
            protocol_range: rec.protocol_range,
            storage_schema_version: rec.storage_schema_version,
            replaced_at_unix: now_unix,
        })
    } else {
        prior_record
            .as_ref()
            .and_then(|rec| rec.previous_version.clone())
    };

    if disabled {
        let current_mode = effective_service_mode(None, None)?;
        let native_state = adapter.query_state(&state_dir).ok();
        let owner_diag = if state_dir.exists() {
            Some(
                OwnershipCoordinator::new(&state_dir)
                    .inspect(&clock)
                    .map_err(cli_contract::map_workspace_err)?,
            )
        } else {
            None
        };
        let service_active = current_mode == ServiceModePolicy::Enabled
            || prior_record.as_ref().is_some_and(|r| r.enabled_at_login)
            || native_state
                .as_ref()
                .is_some_and(|st| st.enabled_at_login || st.running)
            || owner_diag
                .as_ref()
                .is_some_and(|d| d.owner_lock_held || !d.fence.permits_standalone());

        if service_active {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::conflict(
                    "Refusing `ket service install --disabled` while the per-user service is already enabled or active; no registration or runtime state was modified",
                )
                .with_next_step(
                    "Run `ket service disable` first to drain work, release ownership, and disable automatic startup while keeping registration.",
                )
                .with_next_step(
                    "Or run `ket service status` to inspect the active service, or `ket service install` (without `--disabled`) to update the enabled service.",
                )
                .with_details(json!({
                    "kind": "service_already_enabled",
                    "executionMode": if current_mode == ServiceModePolicy::Enabled { "service" } else { "standalone" },
                    "enabledAtLogin": native_state
                        .as_ref()
                        .map_or_else(|| prior_record.as_ref().is_some_and(|r| r.enabled_at_login), |st| st.enabled_at_login),
                    "running": owner_diag.as_ref().is_some_and(|d| d.owner_lock_held)
                        || native_state.as_ref().is_some_and(|st| st.running),
                })),
            ));
        }

        let artifact_path = adapter
            .register_disabled(&spec)
            .map_err(cli_contract::map_workspace_err)?;
        let record = ServiceRegistrationRecord {
            schema_version: ket_daemon::user_service::SERVICE_REGISTRATION_SCHEMA_VERSION,
            platform: adapter.platform(),
            service_name: adapter.service_name(),
            artifact_path: artifact_path.clone(),
            daemon_binary: daemon_bin,
            daemon_version: meta.software_version.clone(),
            protocol_range: meta.protocol_range,
            storage_schema_version: meta.storage_schema_version,
            state_dir: state_dir.clone(),
            log_path: spec.log_file.clone(),
            launch_spec: spec,
            enabled_at_login: false,
            registered_at_unix: prior_record
                .as_ref()
                .map_or(now_unix, |r| r.registered_at_unix),
            updated_at_unix: now_unix,
            previous_version,
        };
        record
            .save(&state_dir)
            .map_err(cli_contract::map_workspace_err)?;

        if cli_contract::is_json() {
            cli_contract::emit_json_value(&json!({
                "ok": true,
                "installed": true,
                "disabled": true,
                "enabled": false,
                "running": false,
                "executionMode": "standalone",
                "platform": adapter.platform().as_str(),
                "serviceName": record.service_name,
                "artifactPath": artifact_path,
                "daemonVersion": meta.software_version,
                "stateDir": state_dir,
                "nextSteps": [
                    "Run `ket service status` to inspect registration state.",
                    "Run `ket service enable` when ready to activate automatic startup and switch to service mode.",
                ],
            }))?;
        } else if !cli_contract::is_quiet() {
            println!(
                "Registered per-user service ({}, {}) at {} in disabled state (ket-daemon {}).",
                adapter.platform().display_name(),
                record.service_name,
                artifact_path.display(),
                meta.software_version
            );
            println!("Standalone execution remains active and no background daemon was started.");
            println!("Next: run `ket service status` to inspect, or `ket service enable` to activate.");
        }
        return Ok(());
    }

    let mut min_epoch = None;
    let live_client = try_connect_live_control(&state_dir);
    let needs_restart_for_upgrade = match &live_client {
        Some(client) => client
            .status()
            .ok()
            .is_none_or(|st| st.software_version != meta.software_version || is_upgrade),
        None => true,
    };

    if live_client.is_some() && needs_restart_for_upgrade {
        let (_, prev_epoch) = drain_and_stop_live_service(
            &state_dir,
            adapter,
            DrainReason::Upgrade {
                target_software_version: meta.software_version.clone(),
            },
            false,
        )?;
        min_epoch = prev_epoch;
    }

    let artifact_path = adapter
        .register_and_enable(&spec)
        .map_err(cli_contract::map_workspace_err)?;
    let record = ServiceRegistrationRecord {
        schema_version: ket_daemon::user_service::SERVICE_REGISTRATION_SCHEMA_VERSION,
        platform: adapter.platform(),
        service_name: adapter.service_name(),
        artifact_path: artifact_path.clone(),
        daemon_binary: daemon_bin,
        daemon_version: meta.software_version.clone(),
        protocol_range: meta.protocol_range,
        storage_schema_version: meta.storage_schema_version,
        state_dir: state_dir.clone(),
        log_path: spec.log_file.clone(),
        launch_spec: spec.clone(),
        enabled_at_login: true,
        registered_at_unix: prior_record
            .as_ref()
            .map_or(now_unix, |r| r.registered_at_unix),
        updated_at_unix: now_unix,
        previous_version: previous_version.clone(),
    };
    record
        .save(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;

    set_user_service_mode("service")?;

    if let Some(repo_root) = find_ket_workspace_root(Path::new(".")) {
        let _ = transition_legacy_daemon(&repo_root, !flags.no_auto_stop_legacy, None)
            .map_err(cli_contract::map_workspace_err)?;
    }

    let status = if let Some(client) = live_client.filter(|_| !needs_restart_for_upgrade) {
        client.status().map_err(cli_contract::map_workspace_err)?
    } else {
        start_and_verify_via_native(
            &state_dir,
            adapter,
            &spec,
            readiness_timeout(flags),
            previous_version.as_ref(),
            min_epoch,
        )?
    };

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "installed": true,
            "enabled": true,
            "running": true,
            "upgraded": is_upgrade,
            "executionMode": "service",
            "platform": adapter.platform().as_str(),
            "serviceName": record.service_name,
            "artifactPath": artifact_path,
            "daemonVersion": status.software_version,
            "stateDir": state_dir,
            "status": status,
            "nextSteps": [
                "Run `ket service status` to inspect health, version, and resource use.",
            ],
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Installed and started per-user service ({}, {}) at {}.",
            adapter.platform().display_name(),
            record.service_name,
            artifact_path.display()
        );
        println!(
            "Automatic startup at sign-in is enabled, local execution mode is now `service`, and authenticated readiness was verified at {} (ket-daemon {}, epoch {}).",
            status.addr, status.software_version, status.service_epoch
        );
        println!("Repositories remain unchanged and remote sync stays opt-in. Run `ket service status` to inspect health.");
    }
    Ok(())
}

fn run_enable(flags: &LaunchFlags) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();
    let now_unix = clock.now_unix_secs();

    let prior_record =
        ServiceRegistrationRecord::load_optional(&state_dir).map_err(cli_contract::map_workspace_err)?;
    let native_state = adapter
        .query_state(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;
    let reg_health = evaluate_registration_health(prior_record.as_ref(), &native_state);

    if matches!(reg_health, RegistrationHealth::Unregistered) {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Per-user service is not installed for this user",
            )
            .with_next_step("Run `ket service install` to register, enable, and start the per-user service.")
            .with_next_step("Or run `ket service install --disabled` to provision without starting.")
            .with_details(json!({
                "kind": "service_not_installed",
                "platform": adapter.platform().as_str(),
            })),
        ));
    }

    let (daemon_bin, meta) = resolve_and_verify_daemon(flags.daemon_bin.as_deref())?;
    let prior_spec = prior_record.as_ref().map(|r| &r.launch_spec);
    let spec = build_launch_spec(&state_dir, daemon_bin.clone(), flags, prior_spec);

    let is_upgrade = prior_record.as_ref().is_some_and(|rec| {
        rec.daemon_version != meta.software_version || rec.daemon_binary != daemon_bin
    });
    let previous_version = if is_upgrade {
        prior_record.as_ref().map(|rec| PreviousVersionSnapshot {
            daemon_binary: rec.daemon_binary.clone(),
            daemon_version: rec.daemon_version.clone(),
            protocol_range: rec.protocol_range,
            storage_schema_version: rec.storage_schema_version,
            replaced_at_unix: now_unix,
        })
    } else {
        prior_record
            .as_ref()
            .and_then(|rec| rec.previous_version.clone())
    };

    let mut min_epoch = None;
    let live_client = try_connect_live_control(&state_dir);
    let needs_restart = match &live_client {
        Some(client) => client
            .status()
            .ok()
            .is_none_or(|st| st.software_version != meta.software_version || is_upgrade),
        None => true,
    };

    if live_client.is_some() && needs_restart {
        let (_, prev_epoch) = drain_and_stop_live_service(
            &state_dir,
            adapter,
            DrainReason::Upgrade {
                target_software_version: meta.software_version.clone(),
            },
            false,
        )?;
        min_epoch = prev_epoch;
    }

    let artifact_path = adapter
        .register_and_enable(&spec)
        .map_err(cli_contract::map_workspace_err)?;
    let record = ServiceRegistrationRecord {
        schema_version: ket_daemon::user_service::SERVICE_REGISTRATION_SCHEMA_VERSION,
        platform: adapter.platform(),
        service_name: adapter.service_name(),
        artifact_path: artifact_path.clone(),
        daemon_binary: daemon_bin,
        daemon_version: meta.software_version.clone(),
        protocol_range: meta.protocol_range,
        storage_schema_version: meta.storage_schema_version,
        state_dir: state_dir.clone(),
        log_path: spec.log_file.clone(),
        launch_spec: spec.clone(),
        enabled_at_login: true,
        registered_at_unix: prior_record
            .as_ref()
            .map_or(now_unix, |r| r.registered_at_unix),
        updated_at_unix: now_unix,
        previous_version: previous_version.clone(),
    };
    record
        .save(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;
    set_user_service_mode("service")?;

    if let Some(repo_root) = find_ket_workspace_root(Path::new(".")) {
        let _ = transition_legacy_daemon(&repo_root, !flags.no_auto_stop_legacy, None)
            .map_err(cli_contract::map_workspace_err)?;
    }

    let status = if let Some(client) = live_client.filter(|_| !needs_restart) {
        client.status().map_err(cli_contract::map_workspace_err)?
    } else {
        start_and_verify_via_native(
            &state_dir,
            adapter,
            &spec,
            readiness_timeout(flags),
            previous_version.as_ref(),
            min_epoch,
        )?
    };

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "enabled": true,
            "running": true,
            "repaired": matches!(reg_health, RegistrationHealth::Partial { .. }),
            "platform": adapter.platform().as_str(),
            "serviceName": record.service_name,
            "artifactPath": artifact_path,
            "stateDir": state_dir,
            "status": status,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Enabled per-user service at {} (ket-daemon {}, epoch {}). Run `ket service status` to inspect health.",
            status.addr, status.software_version, status.service_epoch
        );
    }
    Ok(())
}

fn run_disable(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();
    let now_unix = clock.now_unix_secs();

    let (was_running, _) =
        drain_and_stop_live_service(&state_dir, adapter, DrainReason::Disable, true)?;

    if state_dir.join("ownership.json").exists() || state_dir.join("owner.lock").exists() {
        let coordinator = OwnershipCoordinator::new(&state_dir);
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        if diag.owner_lock_held {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::conflict(
                    "Per-user service still holds owner.lock after disable attempt",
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

    let mut prior_record =
        ServiceRegistrationRecord::load_optional(&state_dir).map_err(cli_contract::map_workspace_err)?;
    if let Some(ref mut rec) = prior_record {
        adapter
            .disable(&rec.launch_spec)
            .map_err(cli_contract::map_workspace_err)?;
        rec.enabled_at_login = false;
        rec.updated_at_unix = now_unix;
        rec.save(&state_dir)
            .map_err(cli_contract::map_workspace_err)?;
    } else if let Ok(native_state) = adapter.query_state(&state_dir) {
        if native_state.registered {
            let fallback_bin = std::env::current_exe()
                .ok()
                .and_then(|exe| resolve_bundled_daemon_binary(&exe, None).ok())
                .unwrap_or_else(|| PathBuf::from("ket-daemon"));
            let spec = build_launch_spec(&state_dir, fallback_bin, &LaunchFlags::default(), None);
            let _ = adapter.disable(&spec);
        }
    }

    set_user_service_mode("embedded")?;

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "enabled": false,
            "registered": prior_record.is_some(),
            "wasRunning": was_running,
            "executionMode": "standalone",
            "stateDir": state_dir,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!("Disabled per-user service and automatic sign-in startup; standalone execution restored (registration preserved).");
    }
    Ok(())
}

fn run_start(flags: &LaunchFlags, foreground: bool) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    if foreground {
        return run_foreground_server(state_dir, flags);
    }

    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let mode = effective_service_mode(None, None)?;
    let prior_record =
        ServiceRegistrationRecord::load_optional(&state_dir).map_err(cli_contract::map_workspace_err)?;
    let native_state = adapter
        .query_state(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;

    if prior_record.is_none() && !native_state.registered {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Per-user service is not installed; refusing to start unregistered service",
            )
            .with_next_step("Run `ket service install` to register, enable, and start the service.")
            .with_details(json!({ "kind": "service_not_installed" })),
        ));
    }

    if mode != ServiceModePolicy::Enabled {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Per-user service is disabled; `ket service start` only starts an enabled service without changing startup policy",
            )
            .with_next_step("Run `ket service enable` to enable automatic startup and start the service.")
            .with_details(json!({ "kind": "service_disabled" })),
        ));
    }

    if let Some(client) = try_connect_live_control(&state_dir) {
        if let Ok(status) = client.status() {
            if !status.draining {
                if cli_contract::is_json() {
                    cli_contract::emit_json_value(&json!({
                        "ok": true,
                        "running": true,
                        "alreadyRunning": true,
                        "stateDir": state_dir,
                        "status": status,
                    }))?;
                } else if !cli_contract::is_quiet() {
                    println!(
                        "Per-user service is already running at {} (ket-daemon {}, epoch {})",
                        status.addr, status.software_version, status.service_epoch
                    );
                }
                return Ok(());
            }
        }
    }

    let spec = if let Some(ref rec) = prior_record {
        let meta = probe_daemon_binary(&rec.daemon_binary).map_err(cli_contract::map_workspace_err)?;
        let _ = verify_daemon_compatibility(&meta, &NegotiationOffer::default_v1())
            .map_err(cli_contract::map_workspace_err)?;
        rec.launch_spec.clone()
    } else {
        let (daemon_bin, _) = resolve_and_verify_daemon(flags.daemon_bin.as_deref())?;
        build_launch_spec(&state_dir, daemon_bin, flags, None)
    };

    let status = start_and_verify_via_native(
        &state_dir,
        adapter,
        &spec,
        readiness_timeout(flags),
        prior_record
            .as_ref()
            .and_then(|r| r.previous_version.as_ref()),
        None,
    )?;

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "running": true,
            "alreadyRunning": false,
            "stateDir": state_dir,
            "status": status,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Started per-user service at {} (ket-daemon {}, epoch {})",
            status.addr, status.software_version, status.service_epoch
        );
    }
    Ok(())
}

fn run_foreground_server(state_dir: PathBuf, flags: &LaunchFlags) -> Result<(), String> {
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

fn run_stop(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();

    let (was_running, _) =
        drain_and_stop_live_service(&state_dir, adapter, DrainReason::Restart, false)?;

    if !was_running && (state_dir.join("ownership.json").exists() || state_dir.join("owner.lock").exists()) {
        let coordinator = OwnershipCoordinator::new(&state_dir);
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        if !diag.owner_lock_held
            && matches!(
                diag.fence.phase,
                OwnershipPhase::ServiceOwned { .. } | OwnershipPhase::DrainingForRestart { .. }
            )
        {
            let (lease, _) = coordinator
                .acquire_service_owner_lease(
                    format!("stop-recovery-{}", std::process::id()),
                    std::process::id(),
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            coordinator
                .record_intentional_stop(lease, &clock)
                .map_err(cli_contract::map_workspace_err)?;
        }
    }

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "stopped": true,
            "intentionallyStopped": true,
            "wasRunning": was_running,
            "stateDir": state_dir,
            "nextSteps": [
                "Run `ket service start` to resume the service.",
                "Or run `ket service disable` to explicitly return to standalone execution.",
            ],
        }))?;
    } else if !cli_contract::is_quiet() {
        println!("Stopped per-user service (service mode remains enabled; workspace commands will fail closed until resumed).");
        println!("Next: run `ket service start` to resume, or `ket service disable` to return to standalone mode.");
    }
    Ok(())
}

fn run_restart(flags: &LaunchFlags, rollback: bool) -> Result<(), String> {
    let state_dir = resolve_state_dir(flags.state_dir.as_deref())?;
    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();
    let now_unix = clock.now_unix_secs();

    let mode = effective_service_mode(None, None)?;
    let prior_record =
        ServiceRegistrationRecord::load_optional(&state_dir).map_err(cli_contract::map_workspace_err)?;
    let native_state = adapter
        .query_state(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;

    if prior_record.is_none() && !native_state.registered {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable("Per-user service is not installed")
                .with_next_step("Run `ket service install` to register and start the service.")
                .with_details(json!({ "kind": "service_not_installed" })),
        ));
    }

    if mode != ServiceModePolicy::Enabled {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Per-user service is disabled; refusing restart without enabling",
            )
            .with_next_step("Run `ket service enable` to enable and start the service.")
            .with_details(json!({ "kind": "service_disabled" })),
        ));
    }

    let (target_bin, target_meta, is_upgrade, rollback_snapshot) = if rollback {
        let prev = prior_record
            .as_ref()
            .and_then(|r| r.previous_version.clone())
            .ok_or_else(|| {
                cli_contract::map_workspace_err(
                    WorkspaceError::invalid_invocation(
                        "No previous ket-daemon version snapshot is recorded for rollback",
                    )
                    .with_next_step("Run `ket service status` to inspect current registration, or `ket service disable` to return to standalone mode."),
                )
            })?;
        let (bin, meta) = resolve_and_verify_daemon(Some(&prev.daemon_binary))?;
        (bin, meta, true, None)
    } else {
        let (bin, meta) = resolve_and_verify_daemon(flags.daemon_bin.as_deref())?;
        let upgraded = prior_record.as_ref().is_some_and(|rec| {
            rec.daemon_version != meta.software_version || rec.daemon_binary != bin
        });
        let snapshot = if upgraded {
            prior_record.as_ref().map(|rec| PreviousVersionSnapshot {
                daemon_binary: rec.daemon_binary.clone(),
                daemon_version: rec.daemon_version.clone(),
                protocol_range: rec.protocol_range,
                storage_schema_version: rec.storage_schema_version,
                replaced_at_unix: now_unix,
            })
        } else {
            prior_record
                .as_ref()
                .and_then(|rec| rec.previous_version.clone())
        };
        (bin, meta, upgraded, snapshot)
    };

    let drain_reason = if is_upgrade {
        DrainReason::Upgrade {
            target_software_version: target_meta.software_version.clone(),
        }
    } else {
        DrainReason::Restart
    };

    let (_, previous_epoch) =
        drain_and_stop_live_service(&state_dir, adapter, drain_reason, false)?;

    let prior_spec = prior_record.as_ref().map(|r| &r.launch_spec);
    let spec = build_launch_spec(&state_dir, target_bin.clone(), flags, prior_spec);

    let artifact_path = if is_upgrade
        || prior_record.is_none()
        || !native_state.artifact_exists
        || flags.port != 0
        || flags.workspace_unload_secs.is_some()
        || flags.pressure_idle_secs.is_some()
        || flags.pressure_live_bytes.is_some()
        || flags.max_resident.is_some()
    {
        adapter
            .register_and_enable(&spec)
            .map_err(cli_contract::map_workspace_err)?
    } else {
        native_state.artifact_path
    };

    let record = ServiceRegistrationRecord {
        schema_version: ket_daemon::user_service::SERVICE_REGISTRATION_SCHEMA_VERSION,
        platform: adapter.platform(),
        service_name: adapter.service_name(),
        artifact_path: artifact_path.clone(),
        daemon_binary: target_bin,
        daemon_version: target_meta.software_version.clone(),
        protocol_range: target_meta.protocol_range,
        storage_schema_version: target_meta.storage_schema_version,
        state_dir: state_dir.clone(),
        log_path: spec.log_file.clone(),
        launch_spec: spec.clone(),
        enabled_at_login: true,
        registered_at_unix: prior_record
            .as_ref()
            .map_or(now_unix, |r| r.registered_at_unix),
        updated_at_unix: now_unix,
        previous_version: rollback_snapshot.clone(),
    };
    record
        .save(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;

    let status = start_and_verify_via_native(
        &state_dir,
        adapter,
        &spec,
        readiness_timeout(flags),
        rollback_snapshot.as_ref(),
        previous_epoch,
    )?;

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "restarted": true,
            "upgraded": is_upgrade && !rollback,
            "rolledBack": rollback,
            "stateDir": state_dir,
            "artifactPath": artifact_path,
            "status": status,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Restarted per-user service at {} (ket-daemon {}, epoch {})",
            status.addr, status.software_version, status.service_epoch
        );
    }
    Ok(())
}

fn run_uninstall(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let _lock = acquire_lifecycle_lock(&state_dir)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();

    let (was_running, _) =
        drain_and_stop_live_service(&state_dir, adapter, DrainReason::Uninstall, true)?;

    if state_dir.join("ownership.json").exists() || state_dir.join("owner.lock").exists() {
        let coordinator = OwnershipCoordinator::new(&state_dir);
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        if diag.owner_lock_held {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::conflict(
                    "Cannot uninstall while an unreachable process still holds owner.lock",
                )
                .with_next_step("Inspect `ket service status` and `ket service logs`."),
            ));
        }
        if !diag.fence.permits_standalone() {
            let (lease, _) = coordinator
                .acquire_service_owner_lease(
                    format!("uninstall-recovery-{}", std::process::id()),
                    std::process::id(),
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            coordinator
                .complete_disable_handoff(lease, &clock)
                .map_err(cli_contract::map_workspace_err)?;
        }
    }

    adapter
        .unregister(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;

    ServiceRegistrationRecord::remove_if_exists(&state_dir)
        .map_err(cli_contract::map_workspace_err)?;
    for runtime_file in [
        "service.json",
        SERVICE_CONTROL_FILE,
        "ownership.json",
        SERVICE_REGISTRY_FILE,
    ] {
        let p = state_dir.join(runtime_file);
        if refuse_symlink(&p).is_ok() {
            let _ = fs::remove_file(&p);
        }
    }

    set_user_service_mode("embedded")?;

    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "uninstalled": true,
            "wasRunning": was_running,
            "executionMode": "standalone",
            "platform": adapter.platform().as_str(),
            "stateDir": state_dir,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Uninstalled per-user service ({}) and restored standalone execution. Repositories, lenses, user configuration, and credentials were preserved.",
            adapter.platform().display_name()
        );
    }
    Ok(())
}

/// Inspect per-user service registration, ownership fencing, version compatibility, and live
/// telemetry read-only without starting the daemon or waking cold stores.
pub(crate) fn inspect_service_diagnostics(
    state_dir_override: Option<&Path>,
) -> Result<ServiceDiagnosticsSnapshot, String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let mode = effective_service_mode(None, None)?;
    let adapter = NativeServiceAdapter::detect();
    let clock = SystemClock::new();

    let registration = if state_dir.exists() {
        ServiceRegistrationRecord::load_optional(&state_dir)
            .map_err(cli_contract::map_workspace_err)?
    } else {
        None
    };

    let native_state = adapter.query_state(&state_dir).unwrap_or_else(|err| {
        NativeManagerState {
            platform: adapter.platform(),
            service_name: adapter.service_name(),
            artifact_path: adapter
                .artifact_path(&state_dir)
                .unwrap_or_else(|_| state_dir.join("service")),
            artifact_exists: false,
            manager_available: false,
            manager_error: Some(err.into_message()),
            registered: false,
            enabled_at_login: registration.as_ref().is_some_and(|r| r.enabled_at_login),
            running: false,
            pid: None,
            last_exit_code: None,
            raw_status: None,
        }
    });
    let registration_health = evaluate_registration_health(registration.as_ref(), &native_state);
    let registered = !matches!(registration_health, RegistrationHealth::Unregistered);
    let enabled_at_login = if native_state.manager_available && native_state.registered {
        native_state.enabled_at_login
    } else {
        registration.as_ref().is_some_and(|r| r.enabled_at_login)
    };

    let (fence, owner_lock_held, descriptor) = if state_dir.exists() {
        let coordinator = OwnershipCoordinator::new(&state_dir);
        let diag = coordinator
            .inspect(&clock)
            .map_err(cli_contract::map_workspace_err)?;
        (diag.fence, diag.owner_lock_held, diag.descriptor)
    } else {
        (
            OwnershipFenceRecord::initial_standalone(clock.now_unix_secs()),
            false,
            DescriptorDiscovery::Absent,
        )
    };

    let client_offer = NegotiationOffer::default_v1();
    let client_version = client_offer.software_version.clone();
    let mut live_status: Option<ServiceStatusReport> = None;
    let mut version_compatible = true;
    let mut compatibility_error: Option<String> = None;

    if owner_lock_held {
        let quick_wait = BoundedWaitPolicy {
            readiness_timeout_ms: 500,
            poll_interval_ms: 25,
            max_attempts: 2,
            ..BoundedWaitPolicy::default()
        };
        match connect_or_select_user_service(
            &state_dir,
            ServiceModePolicy::Enabled,
            &cli_client_id(),
            CONTROL_CALLER_ID,
            &client_offer,
            &clock,
            quick_wait,
            false,
        ) {
            Ok(UserServiceBackend::Service(c)) => {
                live_status = c.status().ok();
            }
            Ok(UserServiceBackend::Embedded) => {}
            Err(err) => {
                let kind = err
                    .details
                    .as_ref()
                    .and_then(|d| d.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if matches!(
                    kind,
                    "incompatible_version_range"
                        | "missing_required_capabilities"
                        | "protocol_version_mismatch"
                        | "capability_mismatch"
                        | "incompatible_storage_schema"
                ) {
                    version_compatible = false;
                    compatibility_error = Some(err.into_message());
                }
            }
        }
    }

    let daemon_version = live_status
        .as_ref()
        .map(|s| s.software_version.clone())
        .or_else(|| match &descriptor {
            DescriptorDiscovery::Live(d) => Some(d.software_version.clone()),
            _ => None,
        })
        .or_else(|| registration.as_ref().map(|r| r.daemon_version.clone()));

    if version_compatible {
        if let Some(ref rec) = registration {
            if rec.storage_schema_version != ket_daemon::user_service::WORKSPACE_STORAGE_SCHEMA_VERSION
            {
                version_compatible = false;
                compatibility_error = Some(format!(
                    "Registered ket-daemon {} uses storage schema v{} (CLI expects v{})",
                    rec.daemon_version,
                    rec.storage_schema_version,
                    ket_daemon::user_service::WORKSPACE_STORAGE_SCHEMA_VERSION
                ));
            } else if client_offer
                .protocol_range
                .intersect_highest(rec.protocol_range)
                .is_none()
            {
                version_compatible = false;
                compatibility_error = Some(format!(
                    "Registered ket-daemon {} protocol {} does not overlap CLI protocol {}",
                    rec.daemon_version, rec.protocol_range, client_offer.protocol_range
                ));
            }
        }
    }

    let intentionally_stopped = matches!(fence.phase, OwnershipPhase::IntentionallyStopped { .. });
    let crash_detected =
        matches!(fence.phase, OwnershipPhase::ServiceOwned { .. }) && !owner_lock_held;
    let running = live_status.is_some();

    let mut next_steps = Vec::new();
    let health = if !version_compatible {
        next_steps.push("Run `ket service restart` after upgrading Ket so `ket` and `ket-daemon` versions match.".to_owned());
        next_steps.push("Or run `ket service disable` to return to standalone mode.".to_owned());
        "incompatible_version".to_owned()
    } else if let Some(ref st) = live_status {
        if st.draining {
            "draining".to_owned()
        } else {
            "healthy".to_owned()
        }
    } else if crash_detected {
        next_steps.push("Service appears to have crashed unexpectedly without releasing ownership. Run `ket service restart` to recover and reconcile in-flight mutations.".to_owned());
        next_steps.push("Inspect `ket service logs`, or run `ket service disable` to return to standalone mode.".to_owned());
        "crashed".to_owned()
    } else if intentionally_stopped {
        next_steps.push("Service was intentionally stopped while service mode remains enabled. Run `ket service start` to resume.".to_owned());
        next_steps.push("Or run `ket service disable` to return to standalone mode.".to_owned());
        "intentionally_stopped".to_owned()
    } else if matches!(fence.phase, OwnershipPhase::HandoffToService { .. }) {
        next_steps.push("Service enable handoff is in progress. Run `ket service status` again or inspect `ket service logs`.".to_owned());
        "starting".to_owned()
    } else if owner_lock_held {
        next_steps.push("Service holds owner.lock but failed health check. Inspect `ket service logs` and run `ket service restart`.".to_owned());
        "unhealthy".to_owned()
    } else if mode == ServiceModePolicy::Enabled {
        next_steps.push("Service mode is enabled but daemon is not running. Run `ket service start` or `ket service restart`.".to_owned());
        next_steps.push("Or run `ket service disable` to return to standalone mode.".to_owned());
        "stopped".to_owned()
    } else if registered {
        next_steps.push("Service is registered in disabled/standalone mode. Run `ket service enable` to activate.".to_owned());
        "standalone".to_owned()
    } else {
        "standalone".to_owned()
    };

    if let RegistrationHealth::Partial { ref reason } = registration_health {
        next_steps.push(format!(
            "Partial registration detected ({reason}). Run `ket service install` to repair or `ket service uninstall` to clean up."
        ));
    }

    let resource_use = live_status.as_ref().map(|st| ServiceResourceUse {
        registered_workspaces: st.host.registered_count,
        resident_workspaces: st.host.resident_count,
        cold_workspaces: st.host.cold_count,
        attributed_live_bytes: st.host.total_attributed_live_bytes,
        scoped_cache_bytes: st.host.total_scoped_cache_bytes,
        aggregate_cache_limit_bytes: configured_aggregate_cache_limit_bytes(),
        active_leases: st.host.total_active_leases,
        active_sessions: st.active_sessions,
        connected_agents: st.connected_agents,
        retired_workers: st.host.total_retired_workers,
        process_rss_bytes: st.process_rss_bytes.or_else(|| process_rss_bytes(st.pid)),
    });

    Ok(ServiceDiagnosticsSnapshot {
        execution_mode: if mode == ServiceModePolicy::Enabled {
            "service".to_owned()
        } else {
            "standalone".to_owned()
        },
        mode,
        state_dir,
        platform: adapter.platform().as_str().to_owned(),
        platform_display: adapter.platform().display_name().to_owned(),
        service_name: native_state.service_name,
        artifact_path: native_state.artifact_path,
        registered,
        registration_health,
        enabled_at_login,
        native_manager_available: native_state.manager_available,
        native_manager_error: native_state.manager_error,
        running,
        owner_lock_held,
        health,
        intentionally_stopped,
        crash_detected,
        client_version,
        daemon_version,
        version_compatible,
        compatibility_error,
        fence,
        status: live_status,
        registration,
        resource_use,
        next_steps,
    })
}

fn run_status(state_dir_override: Option<&Path>) -> Result<(), String> {
    let diag = inspect_service_diagnostics(state_dir_override)?;
    if cli_contract::is_json() {
        let mut val = serde_json::to_value(&diag).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ok".to_owned(), json!(true));
        }
        cli_contract::emit_json_value(&val)?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Execution mode: {}  Health: {}  Running: {}",
            diag.execution_mode, diag.health, diag.running
        );
        println!(
            "Registration: {:?} ({}, {}, enabled_at_login={})",
            diag.registration_health, diag.platform_display, diag.service_name, diag.enabled_at_login
        );
        println!(
            "Version: ket {} / ket-daemon {} (compatible={})",
            diag.client_version,
            diag.daemon_version.as_deref().unwrap_or("<not installed>"),
            diag.version_compatible
        );
        if let Some(ref st) = diag.status {
            println!(
                "Endpoint: {} (pid={}, epoch={}, draining={}, in_flight={})",
                st.addr, st.pid, st.service_epoch, st.draining, st.in_flight_mutations
            );
        } else {
            println!(
                "Ownership: phase={:?}, epoch={}, owner_lock_held={}",
                diag.fence.phase, diag.fence.epoch, diag.owner_lock_held
            );
        }
        if let Some(ref res) = diag.resource_use {
            println!(
                "Workspaces: registered={}, resident={}, cold={}  Connected agents: {}  Attributed bytes: {}  Cache bytes: {}  RSS bytes: {}",
                res.registered_workspaces,
                res.resident_workspaces,
                res.cold_workspaces,
                res.connected_agents,
                res.attributed_live_bytes,
                res.scoped_cache_bytes,
                res.process_rss_bytes
                    .map_or_else(|| "unavailable".to_owned(), |b| b.to_string())
            );
        }
        if let Some(ref compat_err) = diag.compatibility_error {
            println!("Compatibility error: {compat_err}");
        }
        for step in &diag.next_steps {
            println!("Next: {step}");
        }
    }
    Ok(())
}

fn run_workspaces(state_dir_override: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    if let Some(client) = try_connect_live_control(&state_dir) {
        let status = client.status().map_err(cli_contract::map_workspace_err)?;
        if cli_contract::is_json() {
            cli_contract::emit_json_value(&json!({
                "ok": true,
                "live": true,
                "registeredCount": status.host.registered_count,
                "residentCount": status.host.resident_count,
                "coldCount": status.host.cold_count,
                "workspaces": status.host.slots,
                "stores": status.host.slots,
            }))?;
        } else if !cli_contract::is_quiet() {
            if status.host.slots.is_empty() {
                println!("No managed workspaces registered (lazy registration on clone or first access)");
            } else {
                for slot in &status.host.slots {
                    println!(
                        "{}  residency={:?}  workspaceId={}",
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
            "residentCount": 0,
            "coldCount": entries.len(),
            "workspaces": entries,
            "stores": entries,
        }))?;
    } else if !cli_contract::is_quiet() {
        if entries.is_empty() {
            println!("No managed workspaces registered");
        } else {
            for entry in &entries {
                println!(
                    "{}  residency=cold  workspaceId={}",
                    entry.store_id.as_key(),
                    entry.workspace_id.as_deref().unwrap_or("<unknown>")
                );
            }
        }
    }
    Ok(())
}

fn run_logs(state_dir_override: Option<&Path>, max_lines: Option<usize>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir_override)?;
    let log_path = state_dir.join(SERVICE_LOG_FILE);
    refuse_symlink(&log_path).map_err(cli_contract::map_workspace_err)?;
    let raw = match fs::read_to_string(&log_path) {
        Ok(content) => content,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!(
                "Read per-user service log {}: {e}",
                log_path.display()
            ));
        }
    };
    let redacted = cli_contract::redact_cli_text(&redact_service_log_text(&raw, Some(&state_dir)));
    let all_lines: Vec<&str> = redacted.lines().collect();
    let selected: &[&str] = match max_lines {
        Some(limit) if limit < all_lines.len() => &all_lines[all_lines.len() - limit..],
        _ => &all_lines,
    };

    if cli_contract::is_jsonl() {
        for (idx, line) in selected.iter().enumerate() {
            cli_contract::emit_jsonl_value(&json!({
                "type": "log",
                "lineNumber": idx + 1,
                "line": line,
            }))?;
        }
    } else if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "redacted": true,
            "logPath": log_path,
            "lines": selected,
        }))?;
    } else if !selected.is_empty() {
        for line in selected {
            println!("{line}");
        }
    } else if !cli_contract::is_quiet() {
        println!("No per-user service logs recorded yet at {}", log_path.display());
    }
    Ok(())
}
