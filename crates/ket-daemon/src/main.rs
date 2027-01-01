//! Separate bundled per-user Ket service executable (`ket-daemon`).
//!
//! Shipped and versioned alongside `ket` and bundled language workers in a single Ket
//! distribution. Invoked by native per-user OS service managers (systemd user unit,
//! macOS `LaunchAgent`, Windows user-context scheduled task) or foreground diagnostics.

use clap::{Args, Parser, Subcommand};
use ket_core::{parse_byte_size_str, resolve_config_strict, ConfigPaths, ConfigValue};
use ket_daemon::service_ipc::NegotiationOffer;
use ket_daemon::user_service::{
    default_user_service_state_dir, ensure_private_state_dir, notify_all_services_cancelled,
    redact_service_log_text, refuse_symlink, HostEvictionPolicy, LocalOpenOptions,
    ServiceShutdownReason, UserServiceConfig, UserServiceServer, SERVICE_LOG_FILE,
    WORKSPACE_STORAGE_SCHEMA_VERSION,
};
use ket_daemon::{McpProfile, SystemClock};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

static DAEMON_CANCELLED: AtomicBool = AtomicBool::new(false);

#[derive(Parser)]
#[command(
    name = "ket-daemon",
    version = env!("CARGO_PKG_VERSION"),
    about = "Ket per-user persistent workspace service executable"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the per-user persistent Ket workspace service in the foreground
    Run(Box<RunArgs>),
    /// Emit machine-readable version, IPC protocol, and storage schema metadata
    Metadata,
    #[command(hide = true)]
    ProbeWorker { source: PathBuf, store: PathBuf },
    #[command(hide = true)]
    GenesisWorker { source: PathBuf, store: PathBuf },
}

#[derive(Args, Clone, Default)]
struct RunArgs {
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
    /// Optional diagnostic log file path (defaults to `<state_dir>/service.log` when running headless)
    #[arg(long)]
    log_file: Option<PathBuf>,
    /// Start in offline mode (pauses any enrolled background `KetKeep` sync without dialing remotes)
    #[arg(long)]
    offline: bool,
}

fn install_signal_handler() {
    let _ = ctrlc::set_handler(|| {
        DAEMON_CANCELLED.store(true, Ordering::SeqCst);
        ket_lang::request_cancel();
        notify_all_services_cancelled();
    });
}

fn is_cancelled() -> bool {
    DAEMON_CANCELLED.load(Ordering::SeqCst) || ket_lang::is_cancelled()
}

fn append_redacted_log(log_path: Option<&Path>, state_dir: &Path, line: &str) {
    let redacted = redact_service_log_text(line, Some(state_dir));
    if let Some(path) = log_path {
        if refuse_symlink(path).is_ok() {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut file) = opts.open(path) {
                let _ = writeln!(file, "{redacted}");
                return;
            }
        }
    }
    println!("{redacted}");
}

fn resolve_state_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if !dir.is_absolute() {
            return Err("--state-dir must be an absolute path".to_owned());
        }
        return Ok(dir.to_path_buf());
    }
    default_user_service_state_dir().map_err(ket_daemon::WorkspaceError::into_message)
}

fn build_server_config(state_dir: PathBuf, args: &RunArgs) -> Result<UserServiceConfig, String> {
    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    let resolved_cfg = resolve_config_strict(&cfg_paths, &[])?;
    let mut host_policy = HostEvictionPolicy::default();
    if let Some(secs) = args.workspace_unload_secs.or_else(|| {
        resolved_cfg
            .value("daemon.workspaceUnloadSecs")
            .and_then(ConfigValue::as_u64)
    }) {
        host_policy.workspace.idle_unload_after = Duration::from_secs(secs);
    }
    if let Some(secs) = args.pressure_idle_secs.or_else(|| {
        resolved_cfg
            .value("daemon.pressureIdleSecs")
            .and_then(ConfigValue::as_u64)
    }) {
        host_policy.workspace.pressure_unload_after = Duration::from_secs(secs);
    }
    if let Some(ref raw_limit) = args.pressure_live_bytes {
        let trimmed = raw_limit.trim();
        host_policy.workspace.pressure_live_bytes_threshold =
            if trimmed == "0" || trimmed.is_empty() {
                None
            } else {
                Some(parse_byte_size_str(trimmed).ok_or_else(|| {
                    format!("Invalid --pressure-live-bytes value '{raw_limit}'")
                })?)
            };
    } else if let Some(val) = resolved_cfg.value("daemon.pressureLiveBytes") {
        host_policy.workspace.pressure_live_bytes_threshold = val.as_u64();
    }
    if let Some(max_res) = args.max_resident {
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

    let effective_unsandboxed = args.unsafe_unsandboxed_witnesses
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

    let mut open_options = LocalOpenOptions::default().with_profile(McpProfile::Full);
    open_options.unsafe_unsandboxed_witnesses = effective_unsandboxed;

    let mut cfg = UserServiceConfig::new(state_dir);
    cfg.port = args.port;
    cfg.host_policy = host_policy;
    if let Some(agg_bytes) = aggregate_cache_override {
        cfg.aggregate_budget = cfg.aggregate_budget.with_aggregate_cache_bytes(agg_bytes);
    }
    cfg.open_options = open_options;
    cfg.clock = Arc::new(SystemClock::new());
    cfg.event_replay_capacity = event_replay_capacity;
    cfg.auto_stop_legacy_daemons = !args.no_auto_stop_legacy;
    if args.offline
        || resolved_cfg
            .value("plugins.offline")
            .and_then(ConfigValue::as_bool)
            .unwrap_or(false)
    {
        cfg.offline = Some(true);
    }
    Ok(cfg)
}

fn emit_metadata() -> Result<(), String> {
    let offer = NegotiationOffer::default_v1();
    let executable = std::env::current_exe().ok();
    let payload = json!({
        "softwareVersion": offer.software_version,
        "protocolRange": offer.protocol_range,
        "requiredCapabilities": offer.required_capabilities,
        "optionalCapabilities": offer.optional_capabilities,
        "storageSchemaVersion": WORKSPACE_STORAGE_SCHEMA_VERSION,
        "executable": executable,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run_service(args: &RunArgs) -> Result<(), String> {
    install_signal_handler();
    let state_dir = resolve_state_dir(args.state_dir.as_deref())?;
    ensure_private_state_dir(&state_dir).map_err(ket_daemon::WorkspaceError::into_message)?;
    let log_path = args
        .log_file
        .clone()
        .or_else(|| Some(state_dir.join(SERVICE_LOG_FILE)));
    let cfg = build_server_config(state_dir.clone(), args)?;
    ket_daemon::workspace::use_genesis_worker_process()?;
    ket_daemon::workspace::set_genesis_worker_unsafe_unsandboxed(
        cfg.open_options.unsafe_unsandboxed_witnesses,
    );
    let server = UserServiceServer::start(cfg).map_err(|e| {
        let msg = e.into_message();
        append_redacted_log(
            log_path.as_deref(),
            &state_dir,
            &format!("ket-daemon startup failed: {msg}"),
        );
        msg
    })?;
    append_redacted_log(
        log_path.as_deref(),
        &state_dir,
        &format!(
            "ket-daemon {} listening at {} (epoch={}, pid={})",
            server.descriptor().software_version,
            server.descriptor().addr,
            server.descriptor().service_epoch,
            std::process::id()
        ),
    );
    let reason = server
        .serve_until_shutdown(is_cancelled)
        .map_err(|e| {
            let msg = e.into_message();
            append_redacted_log(
                log_path.as_deref(),
                &state_dir,
                &format!("ket-daemon runtime error: {msg}"),
            );
            msg
        })?;
    let reason_label = match reason {
        ServiceShutdownReason::IntentionalStop => "intentional_stop",
        ServiceShutdownReason::DisableRelease => "disable_release",
        ServiceShutdownReason::Cancelled => "signal_cancelled",
    };
    append_redacted_log(
        log_path.as_deref(),
        &state_dir,
        &format!("ket-daemon exited cleanly (reason={reason_label})"),
    );
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run(args) => run_service(&args),
        Command::Metadata => emit_metadata(),
        Command::ProbeWorker { source, store } => {
            ket_daemon::workspace::run_probe_worker(&source, &store)
        }
        Command::GenesisWorker { source, store } => {
            ket_daemon::workspace::run_genesis_worker_for_exit(&source, &store)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ket-daemon error: {}", redact_service_log_text(&msg, None));
            ExitCode::FAILURE
        }
    }
}
