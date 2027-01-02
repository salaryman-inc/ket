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
    evaluate_registration_health, load_background_sync_state, load_speculative_warmup_state,
    probe_daemon_binary, process_rss_bytes, redact_diagnostic_text, redact_service_log_text,
    refuse_symlink, resolve_bundled_daemon_binary, resolve_local_store_identity,
    transition_legacy_daemon, verify_daemon_compatibility, BackgroundSyncCredentialSource,
    BackgroundSyncDisableRequest, BackgroundSyncEnrollRequest, BackgroundSyncPolicy,
    BackgroundSyncStatusEntry, BackgroundSyncStatusRequest, BackgroundSyncTriggerRequest,
    CallerSigner, DaemonBinaryMetadata, DiscoveryTrigger, DisposableRegistry, HostEvictionPolicy,
    LandChangeSetOutcomeResponse, LandChangeSetSubmitRequest, LandSubmitRequest, LocalOpenOptions,
    McpToolCallRequest, NativeManagerState, NativeServiceAdapter, PreviousVersionSnapshot,
    RegistrationHealth, ServiceLaunchSpec, ServiceRegistrationRecord, ServiceStatusReport,
    SpeculativeWarmupPolicy, SpeculativeWarmupSummary, UserServiceBackend, UserServiceClient,
    UserServiceConfig, UserServiceServer, WarmupDisableRequest, WarmupEnableRequest,
    WarmupNotifyChangeRequest, WarmupTriggerRequest, WarmupWorkspaceStatusEntry,
    OP_LENS_LAND_SUBMIT, OP_LENS_LAND_SUBMIT_CHANGE_SET, OP_MCP_TOOL_CALL, SERVICE_CONTROL_FILE,
    SERVICE_LIFECYCLE_LOCK_FILE, SERVICE_LOG_FILE, SERVICE_REGISTRY_FILE,
};
use ket_daemon::service_ipc::{MutationReceiptStatus, ReconciliationOutcome};
use ket_daemon::SystemClock;
use ket_workspace::{
    generate_operation_id,
    resolve_local_signer,
    validate_external_key_path,
    LensPatchOutcome,
    LensPatchSubmission,
    LocalLensManifest,
    WorkspaceError,
    WorkspaceErrorCode,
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
    /// Manage explicitly enrolled background `KetKeep` synchronization (`#416`)
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
    /// Manage opt-in speculative verification and workspace cache warming (`#414`)
    Warmup {
        #[command(subcommand)]
        action: WarmupAction,
    },
    /// Drain, stop, disable startup, unregister the OS service, and restore standalone operation
    Uninstall {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct SyncEnrollArgs {
    /// Configured HTTP(S) remote name (for example `origin`)
    remote: String,
    /// Explicit opt-in to automatic submission of queued signed proposals (default off)
    #[arg(long)]
    auto_publish: bool,
    /// Explicit opt-in to updating untouched working files in `--lens-dir` after clean pulls (default off)
    #[arg(long)]
    update_working_files: bool,
    /// Lens working directory updated only when `--update-working-files` is set
    #[arg(long)]
    lens_dir: Option<PathBuf>,
    /// Resolve bearer token from named environment variable (for example `KET_REMOTE_TOKEN`)
    #[arg(long)]
    token_env: Option<String>,
    /// Resolve bearer token (or JSON with `expiresAtUnix`) from a private `0600` file
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Resolve short-lived ML-DSA-87 certificate JSON file for remote authentication
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Resolve ML-DSA-87 subject key JSON file paired with `--cert`
    #[arg(long)]
    key: Option<PathBuf>,
    /// Optional delegation certificate chain JSON array file paired with `--cert`
    #[arg(long)]
    cert_chain: Option<PathBuf>,
    /// Use no remote credentials (anonymous local/test endpoint only)
    #[arg(long)]
    no_auth: bool,
    /// Maximum consecutive retry attempts before entering bounded pause
    #[arg(long)]
    max_retries: Option<u32>,
    /// Initial exponential retry backoff in milliseconds
    #[arg(long)]
    initial_backoff_ms: Option<u64>,
    /// Maximum exponential retry backoff in milliseconds
    #[arg(long)]
    max_backoff_ms: Option<u64>,
    /// Periodic freshness reconciliation interval in milliseconds
    #[arg(long)]
    poll_interval_ms: Option<u64>,
    /// Disable SSE `/events` subscription and rely only on periodic `/sync/refs` reconciliation
    #[arg(long)]
    no_sse: bool,
    /// Allow plaintext `http://` for non-loopback remotes (dev/test only)
    #[arg(long)]
    allow_insecure_http: bool,
}

#[derive(clap::Subcommand)]
enum SyncAction {
    /// Explicitly enroll one repository and `KetKeep` remote pair for background synchronization
    Enroll(Box<SyncEnrollArgs>),
    /// Disable background synchronization for a repository remote and stop active connections
    Disable {
        /// Configured remote name to unenroll/disable
        remote: String,
        /// Also reset the persisted durable event cursor and freshness history
        #[arg(long)]
        clear_cursor: bool,
    },
    /// Show visible background synchronization status, durable cursors, and freshness for this repository
    Status {
        /// Optional remote name filter
        #[arg(long)]
        remote: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// List all enrolled background sync pairs across the per-user service without waking cold stores
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Trigger one immediate bounded reconciliation pass for an enrolled remote
    Trigger {
        /// Enrolled remote name
        remote: String,
        /// Reset an exhausted retry budget before attempting reconciliation
        #[arg(long)]
        reset_retries: bool,
    },
    /// Pause or resume all enrolled background `KetKeep` synchronization globally (`on` / `off`)
    Offline {
        /// Set offline mode `on` or `off`
        mode: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct WarmupEnableArgs {
    /// Disable non-authoritative workspace search/metadata cache warming
    #[arg(long)]
    no_cache_warm: bool,
    /// Disable detached speculative verification (warm workspace caches only)
    #[arg(long)]
    no_speculative_verify: bool,
    /// Explicitly permit executing configured project test runners when `KET_TRUST_PROJECT_RUNNERS=1`
    #[arg(long)]
    allow_project_runners: bool,
    /// Explicit allowlist of trusted configured runner names (repeatable, e.g. `pytest`, `vitest`)
    #[arg(long = "trusted-runner")]
    trusted_runners: Vec<String>,
    /// Explicitly watched local lens directory for speculative dry-check warmup (repeatable)
    #[arg(long = "lens-dir")]
    lens_dirs: Vec<PathBuf>,
    /// Check local lens files only instead of reconciling against the live Frontier
    #[arg(long)]
    local_only: bool,
    /// Debounce interval in milliseconds for coalescing edit bursts
    #[arg(long)]
    debounce_ms: Option<u64>,
    /// Quiet window in milliseconds after foreground activity before resuming warmup
    #[arg(long)]
    foreground_cooldown_ms: Option<u64>,
    /// Maximum wall-clock milliseconds allowed per speculative warmup job
    #[arg(long)]
    max_wall_ms: Option<u64>,
}

#[derive(clap::Subcommand)]
enum WarmupAction {
    /// Explicitly opt this workspace into speculative verification and/or cache warming
    Enable(Box<WarmupEnableArgs>),
    /// Disable speculative verification and cache warming for this workspace
    Disable {
        /// Also reset accumulated per-workspace telemetry counters
        #[arg(long)]
        clear_telemetry: bool,
    },
    /// Show speculative warmup status and hit/waste/cost counters for this workspace
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// List all workspaces with speculative warmup preferences without waking cold stores
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Trigger speculative warmup for this opted-in workspace
    Trigger {
        /// Optional local lens directory to warm instead of the committed Frontier
        #[arg(long)]
        lens_dir: Option<PathBuf>,
        /// Skip the debounce delay and schedule immediately
        #[arg(long)]
        immediate: bool,
    },
    /// Notify speculative warmup of relevant local filesystem edits in an opted-in lens
    Notify {
        /// Local lens directory where files changed
        #[arg(long)]
        lens_dir: PathBuf,
        /// Changed relative or absolute file paths (repeatable)
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
    },
    /// Pause all speculative warmup globally across the per-user service
    Pause {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Resume global speculative warmup (and clear pressure shutdown once headroom returns)
    Resume {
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
    pub(crate) leased_resident_bytes: u64,
    pub(crate) evictable_resident_bytes: u64,
    pub(crate) in_flight_reserved_bytes: u64,
    pub(crate) worker_pool_bytes: u64,
    pub(crate) total_committed_bytes: u64,
    pub(crate) pressure_level: String,
    pub(crate) active_ops: usize,
    pub(crate) queued_ops: usize,
    pub(crate) live_workers: usize,
    pub(crate) idle_workers: usize,
    pub(crate) event_driven_wait_mode: bool,
    pub(crate) idle_sweep_wakeups_total: u64,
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
            Action::Sync { action } => run_sync_action(action),
            Action::Warmup { action } => run_warmup_action(action),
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

/// Fail closed when a CLI command that still opens [`ket_workspace::KetWorkspaceServer`] directly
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
/// opening a [`ket_workspace::KetWorkspaceServer`], and resolve the caller's client-side ML-DSA-87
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
    ket_workspace::workspace::use_genesis_worker_process()?;
    ket_workspace::workspace::set_genesis_worker_unsafe_unsandboxed(
        cfg.open_options.unsafe_unsandboxed_witnesses,
    );
    let server = UserServiceServer::start(cfg).map_err(cli_contract::map_workspace_err)?;
    println!(
        "ket per-user service listening at {} (epoch {})",
        server.descriptor().addr,
        server.descriptor().service_epoch
    );
    let _ = server
        .serve_until_shutdown(cli_contract::is_cancelled)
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
    let mut aggregate_cache_override = None;
    if let Some(agg_bytes) = resolved_cfg
        .value("service.aggregateCacheBytes")
        .and_then(ConfigValue::as_u64)
    {
        if agg_bytes > 0 {
            host_policy.max_total_attributed_bytes = Some(agg_bytes);
            aggregate_cache_override = Some(agg_bytes);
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

    let mut open_options = LocalOpenOptions::default().with_profile(ket_workspace::McpProfile::Full);
    open_options.unsafe_unsandboxed_witnesses = effective_unsandboxed;

    let mut cfg = UserServiceConfig::new(state_dir);
    cfg.port = flags.port;
    cfg.host_policy = host_policy;
    if let Some(agg_bytes) = aggregate_cache_override {
        cfg.aggregate_budget = cfg.aggregate_budget.with_aggregate_cache_bytes(agg_bytes);
    }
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
        leased_resident_bytes: st.host.total_leased_resident_bytes,
        evictable_resident_bytes: st.host.total_evictable_resident_bytes,
        in_flight_reserved_bytes: st.host.aggregate_memory.in_flight_reserved_bytes,
        worker_pool_bytes: st.host.aggregate_memory.worker_pool_bytes,
        total_committed_bytes: st.host.aggregate_memory.total_committed_bytes,
        pressure_level: st.host.aggregate_memory.pressure_level.as_str().to_owned(),
        active_ops: st.host.scheduler.active_ops,
        queued_ops: st.host.scheduler.queued_ops,
        live_workers: st.worker_pool.live_workers,
        idle_workers: st.worker_pool.idle_workers,
        event_driven_wait_mode: st.event_driven_wait_mode,
        idle_sweep_wakeups_total: st.idle_sweep_wakeups_total,
        aggregate_cache_limit_bytes: configured_aggregate_cache_limit_bytes()
            .or(Some(st.host.aggregate_memory.aggregate_cache_budget_bytes)),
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
                "Workspaces: registered={}, resident={}, cold={}  Connected agents: {}  Pressure: {}  Active/Queued ops: {}/{}",
                res.registered_workspaces,
                res.resident_workspaces,
                res.cold_workspaces,
                res.connected_agents,
                res.pressure_level,
                res.active_ops,
                res.queued_ops
            );
            println!(
                "Memory: leased={} B, evictable={} B, in_flight={} B, workers={} B (live={}, idle={}), rss={}",
                res.leased_resident_bytes,
                res.evictable_resident_bytes,
                res.in_flight_reserved_bytes,
                res.worker_pool_bytes,
                res.live_workers,
                res.idle_workers,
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

fn require_per_user_service_for_sync(
    store_root: &Path,
) -> Result<(Box<UserServiceClient>, CanonicalStoreIdentity, CallerSigner), String> {
    match select_backend_for_store(store_root, None, None, None, None)? {
        SelectedStoreBackend::PerUserService {
            client,
            store,
            signer,
        } => Ok((client, store, signer)),
        SelectedStoreBackend::Embedded => Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Background KetKeep synchronization requires the optional per-user service; standalone mode never maintains ongoing remote connections",
            )
            .with_next_step(
                "Enable the per-user service first with `ket service install` or `ket service enable`, then enroll the remote explicitly.",
            ),
        )),
    }
}

fn run_sync_action(action: SyncAction) -> Result<(), String> {
    match action {
        SyncAction::Enroll(args) => {
            let SyncEnrollArgs {
                remote,
                auto_publish,
                update_working_files,
                lens_dir,
                token_env,
                token_file,
                cert,
                key,
                cert_chain,
                no_auth,
                max_retries,
                initial_backoff_ms,
                max_backoff_ms,
                poll_interval_ms,
                no_sse,
                allow_insecure_http,
            } = *args;
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) = require_per_user_service_for_sync(store_root)?;
            let mut policy = BackgroundSyncPolicy {
                auto_publish,
                update_working_files,
                target_lens_dir: lens_dir,
                use_sse: !no_sse,
                allow_insecure_http,
                ..BackgroundSyncPolicy::default()
            };
            if let Some(n) = max_retries {
                policy.max_consecutive_retries = n;
            }
            if let Some(ms) = initial_backoff_ms {
                policy.initial_backoff_ms = ms;
            }
            if let Some(ms) = max_backoff_ms {
                policy.max_backoff_ms = ms;
            }
            if let Some(ms) = poll_interval_ms {
                policy.poll_interval_ms = ms;
            }
            let credential_source = if no_auth {
                BackgroundSyncCredentialSource::None
            } else if let Some(var) = token_env {
                BackgroundSyncCredentialSource::EnvBearer { env_var: var }
            } else if let Some(path) = token_file {
                let abs = if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir()
                        .map_err(|e| e.to_string())?
                        .join(path)
                };
                BackgroundSyncCredentialSource::TokenFile { path: abs }
            } else if let (Some(cert_path), Some(key_path)) = (cert, key) {
                let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
                let abs = |p: PathBuf| if p.is_absolute() { p } else { cwd.join(p) };
                BackgroundSyncCredentialSource::CertFiles {
                    cert_path: abs(cert_path),
                    subject_key_path: abs(key_path),
                    cert_chain_path: cert_chain.map(abs),
                }
            } else {
                BackgroundSyncCredentialSource::KetLoginSession { ket_home: None }
            };
            let req = BackgroundSyncEnrollRequest {
                remote,
                policy,
                credential_source,
            };
            let entry = client
                .background_sync_enroll(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "enrollment": entry,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Enrolled background sync for remote '{}' (state={:?}, autoPublish={}, updateWorkingFiles={})",
                    entry.remote_name,
                    entry.state,
                    entry.auto_publish,
                    entry.update_working_files
                );
            }
            Ok(())
        }
        SyncAction::Disable {
            remote,
            clear_cursor,
        } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) = require_per_user_service_for_sync(store_root)?;
            let req = BackgroundSyncDisableRequest {
                remote,
                clear_cursor,
            };
            let entry = client
                .background_sync_disable(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "enrollment": entry,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Disabled background sync for remote '{}' (state={:?})",
                    entry.remote_name, entry.state
                );
            }
            Ok(())
        }
        SyncAction::Status { remote, state_dir } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            if let SelectedStoreBackend::PerUserService {
                client,
                store: canonical_store,
                signer,
            } = select_backend_for_store(store_root, None, None, None, None)?
            {
                let resp = client
                    .background_sync_status(
                        &canonical_store,
                        &signer,
                        &BackgroundSyncStatusRequest { remote },
                        &SystemClock::new(),
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                return emit_sync_status_list(true, resp.offline, &resp.enrollments);
            }
            let resolved_state_dir = resolve_state_dir(state_dir.as_deref())?;
            let persisted = load_background_sync_state(&resolved_state_dir)
                .map_err(cli_contract::map_workspace_err)?;
            let canon = fs::canonicalize(store_root).unwrap_or_else(|_| store_root.to_path_buf());
            let entries: Vec<BackgroundSyncStatusEntry> = persisted
                .enrollments
                .values()
                .filter(|r| r.store_root == canon)
                .filter(|r| remote.as_deref().is_none_or(|name| r.remote_name == name))
                .map(BackgroundSyncStatusEntry::from_record)
                .collect();
            emit_sync_status_list(false, persisted.offline, &entries)
        }
        SyncAction::List { state_dir } => {
            let resolved_state_dir = resolve_state_dir(state_dir.as_deref())?;
            if let Some(client) = try_connect_live_control(&resolved_state_dir) {
                let resp = client
                    .control_background_sync_status()
                    .map_err(cli_contract::map_workspace_err)?;
                return emit_sync_status_list(true, resp.offline, &resp.enrollments);
            }
            let persisted = load_background_sync_state(&resolved_state_dir)
                .map_err(cli_contract::map_workspace_err)?;
            let entries: Vec<BackgroundSyncStatusEntry> = persisted
                .enrollments
                .values()
                .map(BackgroundSyncStatusEntry::from_record)
                .collect();
            emit_sync_status_list(false, persisted.offline, &entries)
        }
        SyncAction::Trigger {
            remote,
            reset_retries,
        } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) = require_per_user_service_for_sync(store_root)?;
            let req = BackgroundSyncTriggerRequest {
                remote,
                reset_retry_budget: reset_retries,
            };
            let entry = client
                .background_sync_trigger(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "enrollment": entry,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Background sync '{}' state={:?} freshness={:?} remoteFrontier={} cursorSeq={}",
                    entry.remote_name,
                    entry.state,
                    entry.cursor.freshness_state,
                    entry.cursor.remote_frontier.as_deref().unwrap_or("-"),
                    entry
                        .cursor
                        .last_event_seq
                        .map_or_else(|| "-".to_owned(), |s| s.to_string())
                );
            }
            Ok(())
        }
        SyncAction::Offline { mode, state_dir } => {
            let offline = match mode.trim().to_ascii_lowercase().as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                other => {
                    return Err(cli_contract::map_workspace_err(
                        WorkspaceError::invalid_invocation(format!(
                            "Expected `on` or `off`, got '{other}'"
                        )),
                    ));
                }
            };
            let resolved_state_dir = resolve_state_dir(state_dir.as_deref())?;
            let client = try_connect_live_control(&resolved_state_dir).ok_or_else(|| {
                cli_contract::map_workspace_err(
                    WorkspaceError::service_unavailable(
                        "Per-user service is not running; start it with `ket service start` before toggling live offline mode",
                    ),
                )
            })?;
            let summary = client
                .control_set_background_sync_offline(offline)
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "offline": summary.offline,
                    "summary": summary,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Background sync offline mode: {}",
                    if summary.offline { "on" } else { "off" }
                );
            }
            Ok(())
        }
    }
}

fn emit_sync_status_list(
    live: bool,
    offline: bool,
    entries: &[BackgroundSyncStatusEntry],
) -> Result<(), String> {
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "live": live,
            "offline": offline,
            "enrolledCount": entries.iter().filter(|e| e.enabled).count(),
            "enrollments": entries,
        }))?;
    } else if !cli_contract::is_quiet() {
        if entries.is_empty() {
            println!("No background KetKeep sync pairs enrolled (explicit opt-in required)");
        } else {
            for e in entries {
                println!(
                    "{}  remote={}  enabled={}  state={:?}  freshness={:?}  remoteFrontier={}  cursorSeq={}  retries={}",
                    e.workspace_id,
                    e.remote_name,
                    e.enabled,
                    e.state,
                    e.cursor.freshness_state,
                    e.cursor.remote_frontier.as_deref().unwrap_or("-"),
                    e.cursor
                        .last_event_seq
                        .map_or_else(|| "-".to_owned(), |s| s.to_string()),
                    e.cursor.consecutive_failures
                );
            }
        }
    }
    Ok(())
}

fn require_per_user_service_for_warmup(
    store_root: &Path,
) -> Result<(Box<UserServiceClient>, CanonicalStoreIdentity, CallerSigner), String> {
    match select_backend_for_store(store_root, None, None, None, None)? {
        SelectedStoreBackend::PerUserService {
            client,
            store,
            signer,
        } => Ok((client, store, signer)),
        SelectedStoreBackend::Embedded => Err(cli_contract::map_workspace_err(
            WorkspaceError::service_unavailable(
                "Speculative verification and cache warming require the optional per-user service; standalone mode never runs background warmup",
            )
            .with_next_step(
                "Enable the per-user service first with `ket service install` or `ket service enable`, then opt in with `ket service warmup enable`.",
            ),
        )),
    }
}

fn run_warmup_action(action: WarmupAction) -> Result<(), String> {
    match action {
        WarmupAction::Enable(args) => {
            let WarmupEnableArgs {
                no_cache_warm,
                no_speculative_verify,
                allow_project_runners,
                trusted_runners,
                lens_dirs,
                local_only,
                debounce_ms,
                foreground_cooldown_ms,
                max_wall_ms,
            } = *args;
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) =
                require_per_user_service_for_warmup(store_root)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let watched_lens_dirs: BTreeSet<PathBuf> = lens_dirs
                .into_iter()
                .map(|p| if p.is_absolute() { p } else { cwd.join(p) })
                .collect();
            let mut policy = SpeculativeWarmupPolicy {
                warm_caches: !no_cache_warm,
                speculative_verify: !no_speculative_verify,
                allow_project_runners,
                trusted_runners: trusted_runners.into_iter().collect(),
                watched_lens_dirs,
                against_frontier: !local_only,
                ..SpeculativeWarmupPolicy::default()
            };
            if let Some(ms) = debounce_ms {
                policy.debounce_ms = ms;
            }
            if let Some(ms) = foreground_cooldown_ms {
                policy.foreground_cooldown_ms = ms;
            }
            if let Some(ms) = max_wall_ms {
                policy.max_wall_ms_per_job = ms;
            }
            let req = WarmupEnableRequest { policy };
            let entry = client
                .warmup_enable(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "workspace": entry,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Enabled speculative warmup for workspace '{}' (state={:?}, warmCaches={}, speculativeVerify={}, allowProjectRunners={})",
                    entry.workspace_id,
                    entry.state,
                    entry.policy.warm_caches,
                    entry.policy.speculative_verify,
                    entry.policy.allow_project_runners
                );
            }
            Ok(())
        }
        WarmupAction::Disable { clear_telemetry } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) =
                require_per_user_service_for_warmup(store_root)?;
            let req = WarmupDisableRequest { clear_telemetry };
            let entry = client
                .warmup_disable(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "workspace": entry,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Disabled speculative warmup for workspace '{}' (state={:?})",
                    entry.workspace_id, entry.state
                );
            }
            Ok(())
        }
        WarmupAction::Status { state_dir } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            if let SelectedStoreBackend::PerUserService {
                client,
                store: canonical_store,
                signer,
            } = select_backend_for_store(store_root, None, None, None, None)?
            {
                let entry = client
                    .warmup_status(&canonical_store, &signer, &SystemClock::new())
                    .map_err(cli_contract::map_workspace_err)?;
                return emit_warmup_status_single(true, &entry);
            }
            let resolved_state_dir = resolve_state_dir(state_dir.as_deref())?;
            let persisted = load_speculative_warmup_state(&resolved_state_dir)
                .map_err(cli_contract::map_workspace_err)?;
            let canon = fs::canonicalize(store_root).unwrap_or_else(|_| store_root.to_path_buf());
            let entry = persisted
                .enrollments
                .values()
                .find(|r| r.store_root == canon)
                .map(WarmupWorkspaceStatusEntry::from_record);
            if let Some(entry) = entry {
                emit_warmup_status_single(false, &entry)
            } else if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "live": false,
                    "enabled": false,
                    "state": "disabled",
                }))
            } else {
                if !cli_contract::is_quiet() {
                    println!(
                        "Speculative warmup: disabled (explicit opt-in required via `ket service warmup enable`)"
                    );
                }
                Ok(())
            }
        }
        WarmupAction::List { state_dir } => {
            let resolved_state_dir = resolve_state_dir(state_dir.as_deref())?;
            if let Some(client) = try_connect_live_control(&resolved_state_dir) {
                let resp = client
                    .control_warmup_status()
                    .map_err(cli_contract::map_workspace_err)?;
                return emit_warmup_status_list(true, &resp.summary, &resp.workspaces);
            }
            let persisted = load_speculative_warmup_state(&resolved_state_dir)
                .map_err(cli_contract::map_workspace_err)?;
            let workspaces: Vec<WarmupWorkspaceStatusEntry> = persisted
                .enrollments
                .values()
                .map(WarmupWorkspaceStatusEntry::from_record)
                .collect();
            let summary = SpeculativeWarmupSummary {
                paused: persisted.limits.paused,
                enrolled_workspaces: workspaces.iter().filter(|w| w.enabled).count(),
                limits: persisted.limits,
                ..SpeculativeWarmupSummary::default()
            };
            emit_warmup_status_list(false, &summary, &workspaces)
        }
        WarmupAction::Trigger {
            lens_dir,
            immediate,
        } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) =
                require_per_user_service_for_warmup(store_root)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let abs_lens = lens_dir.map(|p| if p.is_absolute() { p } else { cwd.join(p) });
            let req = WarmupTriggerRequest {
                lens_dir: abs_lens,
                immediate,
            };
            let entry = client
                .warmup_trigger(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            emit_warmup_status_single(true, &entry)
        }
        WarmupAction::Notify { lens_dir, paths } => {
            let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
            let store_root = store.as_deref().unwrap_or(&src);
            let (client, canonical_store, signer) =
                require_per_user_service_for_warmup(store_root)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let abs_lens = if lens_dir.is_absolute() {
                lens_dir
            } else {
                cwd.join(lens_dir)
            };
            let req = WarmupNotifyChangeRequest {
                lens_dir: abs_lens,
                changed_paths: paths,
            };
            let resp = client
                .warmup_notify_change(&canonical_store, &signer, &req, &SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "scheduled": resp.scheduled,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Warmup change notification: {}",
                    if resp.scheduled {
                        "scheduled"
                    } else {
                        "ignored"
                    }
                );
            }
            Ok(())
        }
        WarmupAction::Pause { state_dir } => set_warmup_paused(state_dir.as_deref(), true),
        WarmupAction::Resume { state_dir } => set_warmup_paused(state_dir.as_deref(), false),
    }
}

fn set_warmup_paused(state_dir: Option<&Path>, paused: bool) -> Result<(), String> {
    let resolved_state_dir = resolve_state_dir(state_dir)?;
    let client = try_connect_live_control(&resolved_state_dir).ok_or_else(|| {
        cli_contract::map_workspace_err(WorkspaceError::service_unavailable(
            "Per-user service is not running; start it with `ket service start` before toggling live warmup pause state",
        ))
    })?;
    let current = client
        .control_warmup_status()
        .map_err(cli_contract::map_workspace_err)?;
    let mut limits = current.summary.limits;
    limits.paused = paused;
    let summary = client
        .control_set_warmup_policy(limits)
        .map_err(cli_contract::map_workspace_err)?;
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "paused": summary.paused,
            "summary": summary,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "Speculative warmup: {}",
            if summary.paused { "paused" } else { "active" }
        );
    }
    Ok(())
}

fn emit_warmup_status_single(live: bool, entry: &WarmupWorkspaceStatusEntry) -> Result<(), String> {
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "live": live,
            "workspace": entry,
        }))?;
    } else if !cli_contract::is_quiet() {
        println!(
            "{}  enabled={}  state={:?}  hits={}  mismatches={}  wasted={}  runs={}  durationMs={}  cpuMs={}",
            entry.workspace_id,
            entry.enabled,
            entry.state,
            entry.telemetry.speculative_reuse_hits_total,
            entry.telemetry.exact_input_mismatches_total,
            entry.telemetry.wasted_jobs_total,
            entry.telemetry.runs_completed_total,
            entry.telemetry.total_duration_ms,
            entry.telemetry.total_cpu_ms,
        );
    }
    Ok(())
}

fn emit_warmup_status_list(
    live: bool,
    summary: &SpeculativeWarmupSummary,
    workspaces: &[WarmupWorkspaceStatusEntry],
) -> Result<(), String> {
    if cli_contract::is_json() {
        cli_contract::emit_json_value(&json!({
            "ok": true,
            "live": live,
            "summary": summary,
            "workspaces": workspaces,
        }))?;
    } else if !cli_contract::is_quiet() {
        if workspaces.is_empty() {
            println!("No workspaces opted into speculative warmup (explicit opt-in required)");
        } else {
            for w in workspaces {
                println!(
                    "{}  enabled={}  state={:?}  hits={}  mismatches={}  wasted={}  runs={}  durationMs={}",
                    w.workspace_id,
                    w.enabled,
                    w.state,
                    w.telemetry.speculative_reuse_hits_total,
                    w.telemetry.exact_input_mismatches_total,
                    w.telemetry.wasted_jobs_total,
                    w.telemetry.runs_completed_total,
                    w.telemetry.total_duration_ms,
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
            let dry_run = args["dryRun"] == true;
            let mut target = if dry_run {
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
            let parse_sorted = |key: &str| -> Result<Vec<String>, String> {
                let Some(val) = args.get(key) else {
                    return Ok(Vec::new());
                };
                if val.is_null() {
                    return Ok(Vec::new());
                }
                let arr = val
                    .as_array()
                    .ok_or_else(|| format!("Invalid {key} array in ket_excise_actor request"))?;
                let mut set = std::collections::BTreeSet::new();
                for item in arr {
                    let s = item
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| format!("Invalid {key} entry in ket_excise_actor request"))?;
                    set.insert(s.to_string());
                }
                Ok(set.into_iter().collect())
            };
            let patch_ids = parse_sorted("patchIds")?;
            let change_set_ids = parse_sorted("changeSetIds")?;
            let additional_patch_ids = parse_sorted("additionalPatchIds")?;
            let quarantined_dependent_ids = parse_sorted("quarantinedDependentIds")?;
            let reason = args
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let unsafe_policy = args
                .get("unsafeDependentPolicy")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let plan_id = args
                .get("planId")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let has_selected = !patch_ids.is_empty() || !change_set_ids.is_empty();
            let is_extended = has_selected
                || reason.is_some()
                || !additional_patch_ids.is_empty()
                || !quarantined_dependent_ids.is_empty()
                || unsafe_policy.is_some()
                || plan_id.is_some();
            if is_extended {
                if has_selected {
                    let scope = if !change_set_ids.is_empty() && patch_ids.is_empty() {
                        "change_sets"
                    } else {
                        "selected_patches"
                    };
                    target["scope"] = json!(scope);
                }
                if let Some(r) = reason {
                    target["reason"] = json!(r);
                }
                if !patch_ids.is_empty() {
                    target["patchIds"] = json!(patch_ids);
                }
                if !change_set_ids.is_empty() {
                    target["changeSetIds"] = json!(change_set_ids);
                }
                if !additional_patch_ids.is_empty() {
                    target["additionalPatchIds"] = json!(additional_patch_ids);
                }
                if !dry_run {
                    let mut validated_digests = serde_json::Map::new();
                    if let Some(digests_val) = args.get("excisedPatchDigests") {
                        if !digests_val.is_null() {
                            let map = digests_val.as_object().ok_or(
                                "Client ket_excise_actor excisedPatchDigests must be an object",
                            )?;
                            for (pid, dval) in map {
                                let pid_trimmed = pid.trim();
                                if pid_trimmed.is_empty() {
                                    return Err(
                                        "Client ket_excise_actor excisedPatchDigests contains empty patch ID"
                                            .into(),
                                    );
                                }
                                let d = dval
                                    .as_str()
                                    .filter(|s| is_sha512_hex(s))
                                    .ok_or("Client ket_excise_actor patch digest is not valid SHA-512 hex")?;
                                validated_digests
                                    .insert(pid_trimmed.to_string(), json!(d.to_ascii_lowercase()));
                            }
                        }
                    }
                    let requires_digests = has_selected
                        || !additional_patch_ids.is_empty()
                        || !quarantined_dependent_ids.is_empty();
                    if requires_digests && validated_digests.is_empty() {
                        return Err(
                            "Client ket_excise_actor request missing required preview excisedPatchDigests"
                                .into(),
                        );
                    }
                    for required_pid in patch_ids
                        .iter()
                        .chain(additional_patch_ids.iter())
                        .chain(quarantined_dependent_ids.iter())
                    {
                        if !validated_digests.contains_key(required_pid) {
                            return Err(format!(
                                "Client ket_excise_actor excisedPatchDigests missing digest for '{required_pid}'"
                            ));
                        }
                    }
                    if !validated_digests.is_empty() {
                        target["excisedPatchDigests"] = serde_json::Value::Object(validated_digests);
                    }
                    if !quarantined_dependent_ids.is_empty() {
                        if unsafe_policy != Some("quarantine") {
                            return Err(
                                "Client ket_excise_actor quarantinedDependentIds requires unsafeDependentPolicy='quarantine'"
                                    .into(),
                            );
                        }
                        target["quarantinedDependentIds"] = json!(quarantined_dependent_ids);
                    }
                }
                if let Some(pol) = unsafe_policy {
                    target["unsafeDependentPolicy"] = json!(pol);
                }
                if let Some(pid) = plan_id {
                    target["planId"] = json!(pid);
                }
                let audit_tip = args
                    .get("auditTipHash")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Client ket_excise_actor request missing expected auditTipHash")?;
                target["auditTipHash"] = json!(audit_tip);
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
        let mut expected_target = json!({
            "slug": slug,
            "targetTrack": target_track,
            "baseFrontier": base_frontier,
            "patchIdsDigest": patch_ids_digest,
            "certId": expected_cert_id,
        });
        let version = match prepared.get("approvalVersion") {
            None => 2,
            Some(v) => {
                let version = v.as_u64().filter(|v| matches!(v, 2 | 3))
                    .ok_or("Unsupported proposal approval version")?;
                let revision = prepared_target["revision"].as_u64().filter(|r| *r > 0)
                    .ok_or("Invalid proposal revision")?;
                let context = &prepared["integrationContext"];
                let digest = ket_core::tracks::proposal_integration_context_digest(context)?;
                if context["targetTrack"] != target_track || prepared["integrationContextDigestSha512"] != digest {
                    return Err("Prepared approval integration context mismatch".into());
                }
                expected_target["approvalVersion"] = json!(version);
                expected_target["revision"] = json!(revision);
                expected_target["integrationContextDigestSha512"] = json!(digest);
                version
            }
        };
        if args.get("expectedRevision").is_some_and(|r| r != &prepared_target["revision"])
            || args.get("expectedIntegrationContextDigestSha512").is_some_and(|d| d != &prepared_target["integrationContextDigestSha512"])
            || args["approvalVersion"].as_u64().is_some_and(|v| v != version)
            || (version == 2 && (prepared.get("approvalPayload").is_some() || prepared.get("proposalSelection").is_some()))
        {
            return Err("Prepared proposal approval version mismatch".into());
        }
        if *prepared_target != expected_target {
            return Err(
                "Prepared ket_proposal_approve target does not match requested approval".into(),
            );
        }
        if version == 3 {
            use ket_crypto::change_set::{
                proposal_approval_v3_signing_payload, proposal_selection_digest,
                ProposalApprovalV3Payload, ProposalSelection, PROPOSAL_APPROVAL_V3_VERSION,
            };
            let selection: ProposalSelection = serde_json::from_value(prepared["proposalSelection"].clone())
                .map_err(|e| format!("Invalid proposal selection: {e}"))?;
            let ids: Vec<_> = selection.members.iter().map(|m| m.patch_id.clone()).collect();
            let digest = proposal_selection_digest(&selection).map_err(|e| e.to_string())?;
            if prepared["selectionDigestSha512"] != digest
                || ket_core::proposal_patch_ids_digest(&ids) != patch_ids_digest
                || selection.members.iter().any(|m| !is_sha512_hex(&m.patch_digest_sha512))
            {
                return Err("Prepared proposal selection mismatch".into());
            }
            let payload = ProposalApprovalV3Payload {
                approver_cert_digest_sha256: caller_cert(caller_signer).as_ref().map(ket_crypto::cert_digest_sha256),
                approver_cert_id: expected_cert_id,
                approver_id: expected_actor.to_owned(),
                base_frontier: base_frontier.to_owned(),
                genesis_merkle_root_sha512: expected_workspace_id.strip_prefix("ket-ws-v1:")
                    .filter(|root| is_sha512_hex(root)).ok_or("Invalid genesis workspace ID")?.to_owned(),
                nonce: nonce.to_owned(),
                protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
                revision: prepared_target["revision"].as_u64().ok_or("Missing proposal revision")?,
                selection_digest_sha512: digest,
                slug: slug.to_owned(),
                target_track,
                timestamp,
                workspace_id: expected_workspace_id.to_owned(),
            };
            if json!(payload) != prepared["approvalPayload"] {
                return Err("Prepared proposal approval payload mismatch".into());
            }
            proposal_approval_v3_signing_payload(&payload).map_err(|e| e.to_string())?
        } else {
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
        }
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

#[cfg(test)]
pub(crate) fn interpret_land_reconciliation_outcome(
    expected_request_id: &str,
    outcome: ReconciliationOutcome,
    original_err: &WorkspaceError,
) -> Result<(LensPatchOutcome, bool), String> {
    interpret_land_reconciliation_submission(expected_request_id, outcome, original_err)
        .map(|(submission, reconciled)| (submission.outcome, reconciled))
}

pub(crate) fn interpret_land_reconciliation_submission(
    expected_request_id: &str,
    outcome: ReconciliationOutcome,
    original_err: &WorkspaceError,
) -> Result<(LensPatchSubmission, bool), String> {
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
                if let Ok(parsed) = serde_json::from_value::<LensPatchSubmission>(val.clone()) {
                    return Ok((
                        LensPatchSubmission::new(parsed.outcome, parsed.evidence),
                        true,
                    ));
                }
            }
            match receipt.status {
                MutationReceiptStatus::Committed {
                    patch_id: Some(pid),
                    frontier,
                    ..
                } => Ok((
                    LensPatchSubmission::without_evidence(LensPatchOutcome::Landed {
                        patch_id: pid,
                        frontier,
                    }),
                    true,
                )),
                MutationReceiptStatus::Superposition {
                    patch_id, frontier, ..
                } => Ok((
                    LensPatchSubmission::without_evidence(LensPatchOutcome::Superposition {
                        patch_id,
                        frontier,
                        superpositions: Vec::new(),
                    }),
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
                    LensPatchSubmission::without_evidence(LensPatchOutcome::VerificationFailed {
                        patch_id,
                        frontier,
                        type_errors: Vec::new(),
                        witness_results: Vec::new(),
                        detail: Some(reason),
                    }),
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
    if name == "ket_proposal_approve" && prepared.get("approvalVersion").is_some() {
        args["approvalVersion"] = prepared["approvalVersion"].clone();
        args["expectedRevision"] = prepared["target"]["revision"].clone();
        args["expectedIntegrationContextDigestSha512"] = prepared["integrationContextDigestSha512"].clone();
    }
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
/// `#405` commit journal instead of blindly resubmitting, preserving any actual verification
/// evidence summary returned by the service.
pub(crate) fn submit_land_with_evidence_recovery(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    request_id: &str,
    patch: &ket_core::CausalPatch,
    cert: Option<&ket_crypto::ShortLivedCert>,
    fresh: bool,
) -> Result<(LensPatchSubmission, bool), String> {
    submit_land_with_evidence_recovery_using(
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
fn submit_land_with_evidence_recovery_using<F>(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    request_id: &str,
    patch: &ket_core::CausalPatch,
    cert: Option<&ket_crypto::ShortLivedCert>,
    fresh: bool,
    mut reconnect: F,
) -> Result<(LensPatchSubmission, bool), String>
where
    F: FnMut() -> Result<UserServiceClient, String>,
{
    let clock = SystemClock::new();
    match client.land_with_evidence(
        store,
        caller_signer,
        request_id.to_owned(),
        patch,
        cert,
        fresh,
        &clock,
    ) {
        Ok(submission) => Ok((submission, false)),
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
                diagnostic_options: ket_core::DiagnosticOptions::default(),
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
            interpret_land_reconciliation_submission(request_id, outcome, &err)
        }
        Err(err) => Err(cli_contract::map_workspace_err(err)),
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn submit_land_with_recovery_using<F>(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    request_id: &str,
    patch: &ket_core::CausalPatch,
    cert: Option<&ket_crypto::ShortLivedCert>,
    fresh: bool,
    reconnect: F,
) -> Result<(LensPatchOutcome, bool), String>
where
    F: FnMut() -> Result<UserServiceClient, String>,
{
    submit_land_with_evidence_recovery_using(
        client,
        store,
        caller_signer,
        request_id,
        patch,
        cert,
        fresh,
        reconnect,
    )
    .map(|(submission, reconciled)| (submission.outcome, reconciled))
}

/// Submit a client-signed `ket-change-set-v1` lens change set through the per-user service
/// using a durable `operationId`, reconciling via `/v1/receipts/reconcile` on interrupted
/// transport instead of blindly resubmitting (`#391`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn submit_change_set_land_with_recovery(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller_signer: &CallerSigner,
    request_id: &str,
    req: &LandChangeSetSubmitRequest,
) -> Result<(LandChangeSetOutcomeResponse, bool), String> {
    let clock = SystemClock::new();
    match client.land_change_set_with_options(
        store,
        caller_signer,
        request_id.to_owned(),
        req,
        &clock,
    ) {
        Ok(resp) => Ok((resp, false)),
        Err(err)
            if matches!(
                err.code,
                WorkspaceErrorCode::ServiceUnavailable | WorkspaceErrorCode::StaleState
            ) =>
        {
            let reconnected = match connect_service_for_signer(caller_signer, None) {
                Ok(c) => c,
                Err(rec_err) => {
                    return Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT_CHANGE_SET,
                        request_id,
                        &format!("failed to reconnect for receipt reconciliation: {rec_err}"),
                        &err,
                    ));
                }
            };
            let payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
            let expected_digest = Some(req.signed_change_set.envelope.change_set_id.clone());
            let outcome = match reconnected.reconcile_mutation(
                store,
                caller_signer,
                request_id,
                OP_LENS_LAND_SUBMIT_CHANGE_SET,
                &payload,
                expected_digest,
                &clock,
            ) {
                Ok(outcome) => outcome,
                Err(rec_err) => {
                    return Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT_CHANGE_SET,
                        request_id,
                        &format!("receipt reconciliation failed: {}", rec_err.message),
                        &err,
                    ));
                }
            };
            match outcome {
                ReconciliationOutcome::AlreadyCompleted { receipt, .. } => {
                    if receipt.request_id != request_id {
                        return Err(uncertain_operation_error(
                            OP_LENS_LAND_SUBMIT_CHANGE_SET,
                            request_id,
                            "reconciled receipt requestId does not match bound operationId",
                            &err,
                        ));
                    }
                    if let Some(ref val) = receipt.outcome_json {
                        if let Ok(mut parsed) =
                            serde_json::from_value::<LandChangeSetOutcomeResponse>(val.clone())
                        {
                            parsed.reconciled = true;
                            return Ok((parsed, true));
                        }
                    }
                    Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT_CHANGE_SET,
                        request_id,
                        "reconciled receipt lacks a decoded change-set outcome",
                        &err,
                    ))
                }
                ReconciliationOutcome::StillInFlight { .. } => Err(uncertain_operation_error(
                    OP_LENS_LAND_SUBMIT_CHANGE_SET,
                    request_id,
                    "change-set landing mutation is still in flight in the active service epoch",
                    &err,
                )),
                ReconciliationOutcome::SafeToRetry { reason, .. } => {
                    Err(uncertain_operation_error(
                        OP_LENS_LAND_SUBMIT_CHANGE_SET,
                        request_id,
                        &format!(
                            "reconciliation confirmed change-set landing did not commit ({reason}); safe to retry explicitly with the same operationId"
                        ),
                        &err,
                    ))
                }
                ReconciliationOutcome::Conflict {
                    existing_patch_id,
                    reason,
                    ..
                } => Err(cli_contract::map_workspace_err(
                    WorkspaceError::conflict(format!(
                        "Reconciliation conflict for lens.land.submit_change_set (operationId={request_id}): {reason}"
                    ))
                    .with_details(json!({
                        "operation": OP_LENS_LAND_SUBMIT_CHANGE_SET,
                        "operationId": request_id,
                        "existingPatchId": existing_patch_id,
                    })),
                )),
            }
        }
        Err(err) => Err(cli_contract::map_workspace_err(err)),
    }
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
    let redacted = cli_contract::redact_cli_text(&redact_service_log_text(&redact_diagnostic_text(&raw), Some(&state_dir)));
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
    use ket_workspace::{KetWorkspaceServer, WorkspaceResult};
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
    fn service_approval_binds_revision_selection_and_context_before_signing() {
        use ket_crypto::change_set::{
            proposal_approval_v3_signing_payload, proposal_selection_digest,
            ProposalApprovalV3Payload, ProposalSelection, ProposalSelectionMember,
            PROPOSAL_APPROVAL_V3_VERSION, PROTOCOL_VERSION,
        };
        let signer = CallerSigner::human(ActorKeyPair::generate("alice").unwrap()).unwrap();
        let ws_id = sample_workspace_id();
        let context = json!({"targetTrack": "main", "protected": true});
        let context_digest = ket_core::tracks::proposal_integration_context_digest(&context).unwrap();
        let selection = ProposalSelection {
            members: vec![ProposalSelectionMember {
                change_set_id: "cs-1".into(),
                member_index: 0,
                patch_digest_sha512: sample_sha512(),
                patch_id: "patch-1".into(),
            }],
            protocol_version: PROTOCOL_VERSION,
        };
        let payload = ProposalApprovalV3Payload {
            approver_cert_digest_sha256: None,
            approver_cert_id: None,
            approver_id: "alice".into(),
            base_frontier: "F1".into(),
            genesis_merkle_root_sha512: "a".repeat(128),
            nonce: "nonce-123".into(),
            protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
            revision: 2,
            selection_digest_sha512: proposal_selection_digest(&selection).unwrap(),
            slug: "prop-1".into(),
            target_track: "main".into(),
            timestamp: 1_798_000_000,
            workspace_id: ws_id.clone(),
        };
        let bytes = proposal_approval_v3_signing_payload(&payload).unwrap();
        let args = json!({"slug": "prop-1", "targetTrack": "main", "expectedRevision": 2});
        let prepared = json!({
            "ok": true, "action": "ket_proposal_approve", "actorId": "alice",
            "workspaceId": ws_id, "frontier": "F2", "nonce": payload.nonce,
            "timestamp": payload.timestamp, "approvalVersion": 3,
            "target": {
                "slug": "prop-1", "targetTrack": "main", "baseFrontier": "F1",
                "patchIdsDigest": ket_core::proposal_patch_ids_digest(&["patch-1".into()]),
                "revision": 2, "certId": null, "approvalVersion": 3,
                "integrationContextDigestSha512": context_digest,
            },
            "integrationContext": context, "integrationContextDigestSha512": context_digest,
            "proposalSelection": selection, "selectionDigestSha512": payload.selection_digest_sha512,
            "approvalPayload": payload, "canonicalPayloadB64": B64.encode(&bytes),
        });
        let validate = |response: &serde_json::Value| validate_and_reconstruct_prepared_action_payload(
            "ket_proposal_approve", &ws_id, &signer, &args, response,
        );
        assert_eq!(validate(&prepared).unwrap().0, bytes);
        for pointer in [
            "/target/revision", "/integrationContext/protected", "/approvalVersion",
            "/proposalSelection/members/0/patchId", "/approvalPayload/approverId",
            "/approvalPayload/genesisMerkleRootSha512",
        ] {
            let mut changed = prepared.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("tampered");
            assert!(validate(&changed).is_err(), "{pointer}");
        }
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

        let mut recorded_ev = ket_core::VerificationEvidenceSummary::default();
        recorded_ev.record(ket_core::EvidenceDecision {
            check_id: "typecheck:rs".to_owned(),
            class: ket_core::CheckDeterminismClass::EnvironmentDependent,
            outcome: ket_core::EvidenceOutcome::Reused,
            reason: ket_core::EvidenceReason::CacheHitFull,
            actual_executed: false,
            detail: None,
        });
        let stored_sub = LensPatchSubmission::new(
            LensPatchOutcome::Landed {
                patch_id: "p_ev".to_owned(),
                frontier: "F4".to_owned(),
            },
            Some(recorded_ev.clone()),
        );
        let (reconciled_with_ev, reconciled_flag) = interpret_land_reconciliation_submission(
            "land_op_ev",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "land_op_ev",
                    MutationReceiptStatus::Committed {
                        patch_id: Some("p_ev".to_owned()),
                        frontier: "F4".to_owned(),
                        log_index: Some(4),
                        patch_digest_sha512: Some(sample_sha512()),
                    },
                    Some(serde_json::to_value(&stored_sub).unwrap()),
                ),
                from_commit_journal: false,
            },
            &transport_err,
        )
        .expect("reconciled submission preserves stored evidence");
        assert!(reconciled_flag);
        assert_eq!(reconciled_with_ev.evidence, Some(recorded_ev));

        let (reconciled_no_ev, reconciled_flag) = interpret_land_reconciliation_submission(
            "land_op_no_ev",
            ReconciliationOutcome::AlreadyCompleted {
                receipt: sample_receipt(
                    "land_op_no_ev",
                    MutationReceiptStatus::Committed {
                        patch_id: Some("p_no_ev".to_owned()),
                        frontier: "F5".to_owned(),
                        log_index: Some(5),
                        patch_digest_sha512: Some(sample_sha512()),
                    },
                    None,
                ),
                from_commit_journal: true,
            },
            &transport_err,
        )
        .expect("reconciled submission without outcome_json keeps missing evidence honest");
        assert!(reconciled_flag);
        assert!(reconciled_no_ev.evidence.is_none());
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
            ket_workspace::McpProfile::Full,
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
            ket_workspace::McpProfile::Full,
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
            ket_workspace::McpProfile::Full,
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
            ket_workspace::OPERATION_ID_METADATA_KEY.to_owned(),
            op_id.clone(),
        );
        let prep = client1
            .prepare_lens_land(
                &store,
                &caller_signer,
                &ket_workspace::DaemonLandPrepareRequest {
                    work_dir: repo,
                    actor_id: actor_id.clone(),
                    intent: "update value to 42".to_owned(),
                    correlation: correlation.clone(),
                    target_track: None,
                    operation_id: Some(op_id.clone()),
                    fresh: false,
                    cert: None,
                },
                &clock,
            )
            .expect("prepare land");
        let batch = prep.batches.into_iter().next().expect("one batch");
        let mut patch: CausalPatch = client1
            .build_next_lens_patch(
                &store,
                &caller_signer,
                &ket_workspace::DaemonLandPatchRequest {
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

    #[test]
    fn thin_client_excision_rejects_tampered_service_quarantine_digests_and_tip_before_signing() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let op_kp = ket_crypto::ActorKeyPair::generate("operator").unwrap();
        let signer = CallerSigner::human(op_kp).unwrap();
        let ws_id = format!("ket-ws-v1:{}", "ab".repeat(64));
        let tip = "cd".repeat(64);
        let digest_bad = "11".repeat(64);
        let digest_mig = "22".repeat(64);
        let digest_unrelated = "33".repeat(64);
        let plan_id = "plan:0123456789abcdef01234567";
        let nonce = "nonce-excise-check-1";
        let timestamp = 1_767_225_800u64;

        let make_prepared = |target: serde_json::Value| -> serde_json::Value {
            let payload = ket_crypto::canonical_rpc_action_payload(
                "ket_excise_actor",
                &ws_id,
                "F2",
                "operator",
                &target,
                nonce,
                timestamp,
            )
            .unwrap();
            json!({
                "ok": true,
                "action": "ket_excise_actor",
                "workspaceId": ws_id,
                "frontier": "F2",
                "actorId": "operator",
                "nonce": nonce,
                "timestamp": timestamp,
                "target": target,
                "canonicalPayloadB64": B64.encode(payload),
            })
        };

        let client_args = json!({
            "actorId": "@selected",
            "requesterId": "operator",
            "dryRun": false,
            "patchIds": ["p_bad"],
            "reason": "Quarantine coupled invariant partner",
            "unsafeDependentPolicy": "quarantine",
            "planId": plan_id,
            "auditTipHash": tip,
            "excisedPatchDigests": {
                "p_bad": digest_bad,
                "p_mig": digest_mig,
            },
            "quarantinedDependentIds": ["p_mig"],
        });

        let valid_target = json!({
            "actorId": "@selected",
            "scope": "selected_patches",
            "reason": "Quarantine coupled invariant partner",
            "patchIds": ["p_bad"],
            "excisedPatchDigests": {
                "p_bad": digest_bad,
                "p_mig": digest_mig,
            },
            "unsafeDependentPolicy": "quarantine",
            "quarantinedDependentIds": ["p_mig"],
            "planId": plan_id,
            "auditTipHash": tip,
        });
        let valid_prepared = make_prepared(valid_target.clone());
        let (reconstructed, sig_field) = validate_and_reconstruct_prepared_action_payload(
            "ket_excise_actor",
            &ws_id,
            &signer,
            &client_args,
            &valid_prepared,
        )
        .expect("matching preview-bound target must pass");
        assert_eq!(sig_field, "requesterSignature");
        assert!(!reconstructed.is_empty());

        let mut smuggled_q_target = valid_target.clone();
        smuggled_q_target["quarantinedDependentIds"] = json!(["p_mig", "p_unrelated"]);
        smuggled_q_target["excisedPatchDigests"]["p_unrelated"] = json!(digest_unrelated);
        let smuggled_q_prepared = make_prepared(smuggled_q_target);
        let err_q = validate_and_reconstruct_prepared_action_payload(
            "ket_excise_actor",
            &ws_id,
            &signer,
            &client_args,
            &smuggled_q_prepared,
        )
        .unwrap_err();
        assert!(err_q.contains("does not match requested client arguments"), "{err_q}");

        let no_q_args = json!({
            "actorId": "@selected",
            "requesterId": "operator",
            "dryRun": false,
            "patchIds": ["p_bad"],
            "reason": "Excise only p_bad",
            "unsafeDependentPolicy": "quarantine",
            "planId": plan_id,
            "auditTipHash": tip,
            "excisedPatchDigests": {
                "p_bad": digest_bad,
            },
        });
        let unexpected_q_target = json!({
            "actorId": "@selected",
            "scope": "selected_patches",
            "reason": "Excise only p_bad",
            "patchIds": ["p_bad"],
            "excisedPatchDigests": {
                "p_bad": digest_bad,
                "p_unrelated": digest_unrelated,
            },
            "unsafeDependentPolicy": "quarantine",
            "quarantinedDependentIds": ["p_unrelated"],
            "planId": plan_id,
            "auditTipHash": tip,
        });
        let err_unexp_q = validate_and_reconstruct_prepared_action_payload(
            "ket_excise_actor",
            &ws_id,
            &signer,
            &no_q_args,
            &make_prepared(unexpected_q_target),
        )
        .unwrap_err();
        assert!(
            err_unexp_q.contains("does not match requested client arguments"),
            "{err_unexp_q}"
        );

        let mut tampered_digest_target = valid_target.clone();
        tampered_digest_target["excisedPatchDigests"]["p_bad"] = json!("ff".repeat(64));
        let err_digest = validate_and_reconstruct_prepared_action_payload(
            "ket_excise_actor",
            &ws_id,
            &signer,
            &client_args,
            &make_prepared(tampered_digest_target),
        )
        .unwrap_err();
        assert!(
            err_digest.contains("does not match requested client arguments"),
            "{err_digest}"
        );

        let mut tampered_tip_target = valid_target;
        tampered_tip_target["auditTipHash"] = json!("ee".repeat(64));
        let err_tip = validate_and_reconstruct_prepared_action_payload(
            "ket_excise_actor",
            &ws_id,
            &signer,
            &client_args,
            &make_prepared(tampered_tip_target),
        )
        .unwrap_err();
        assert!(
            err_tip.contains("does not match requested client arguments"),
            "{err_tip}"
        );

        let missing_digests_args = json!({
            "actorId": "@selected",
            "requesterId": "operator",
            "dryRun": false,
            "patchIds": ["p_bad"],
            "reason": "Missing digests",
            "planId": plan_id,
            "auditTipHash": tip,
        });
        let err_missing = validate_and_reconstruct_prepared_action_payload(
            "ket_excise_actor",
            &ws_id,
            &signer,
            &missing_digests_args,
            &valid_prepared,
        )
        .unwrap_err();
        assert!(
            err_missing.contains("missing required preview excisedPatchDigests"),
            "{err_missing}"
        );
    }
}
