use crate::{bridge, cli_contract, daily, parse_profile, DaemonClient, KetHttpDaemon, KetWorkspaceServer};
use ket_workspace::WorkspaceError;
use std::fmt::Write;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
#[cfg(windows)]
use win_custody::Launch as Command;

const OWNER_TRANSITION_GRACE: Duration = Duration::from_millis(250);

/// Ordinary CLI commands run standalone by default and respect an active daemon
/// when one is already running. Start a daemon explicitly for shared HTTP/MCP
/// access, live SSE updates, or the local Web Review UI.
#[derive(clap::Args)]
pub(super) struct Options {
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Explicitly start a detached loopback daemon, or serve in this terminal
    Start(Box<Start>),
    /// Stop the registered daemon
    Stop,
    /// Show the listening address without credentials
    Status,
    /// Start the local daemon if needed and print a private authenticated Web Review link
    Ui,
    /// Print the most recent background daemon log
    Logs,
}

#[derive(clap::Args)]
struct Start {
    src_dir: Option<PathBuf>,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long)]
    foreground: bool,
    #[arg(long, hide = true)]
    managed: bool,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long, value_parser = ["agent", "full"])]
    profile: Option<String>,
    #[arg(long)]
    offline: bool,
    /// Idle lifetime in seconds before managed daemon process exit (default 1200, 0 disables)
    #[arg(long)]
    idle_timeout_secs: Option<u64>,
    /// Idle seconds before unloading inactive managed workspace state (default 60, 0 disables)
    #[arg(long)]
    workspace_unload_secs: Option<u64>,
    /// Idle grace seconds before unloading under #349 memory pressure (default 10, 0 disables)
    #[arg(long)]
    pressure_idle_secs: Option<u64>,
    /// Optional attributed live-byte ceiling that marks the workspace under pressure (e.g. `32MiB`)
    #[arg(long)]
    pressure_live_bytes: Option<String>,
    /// Optional total evictable workspace cache byte budget (e.g. `16MiB` or `4194304`)
    #[arg(long)]
    cache_budget_bytes: Option<String>,
    #[arg(long)]
    webhook_url: Option<String>,
    #[arg(long)]
    webhook_secret: Option<String>,
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
}

fn context() -> Result<(PathBuf, PathBuf), String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    if cwd.join(".ket/daemon.lock").is_file() {
        return Ok((cwd.clone(), cwd));
    }
    let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
    let root = store.unwrap_or_else(|| src.clone());
    Ok((src, root))
}

fn wait_for_start_lock(dir: &Path) -> Result<(), String> {
    let start_lock = dir.join("daemon.start.lock");
    if !start_lock.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let file = match File::open(&start_lock) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Inspect daemon startup lock: {e}")),
    };
    let deadline = Instant::now() + OWNER_TRANSITION_GRACE;
    loop {
        match file.try_lock_shared() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(cli_contract::map_workspace_err(
                        WorkspaceError::service_unavailable(
                            "Workspace daemon is starting up; wait for startup to finish or run `ket daemon status` and retry.",
                        ),
                    ));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(cli_contract::map_workspace_err(
                    WorkspaceError::from_io_error("Check daemon startup lock", &e),
                ));
            }
        }
    }
}

/// Discover an active workspace daemon without implicitly starting one.
///
/// Returns `Ok(None)` when no daemon owns the store, `Ok(Some(client))` when
/// an active owner holds `.ket/daemon.lock` and passes health checks, and an
/// actionable error when a daemon is mid-startup, shutting down, or unhealthy.
pub(super) fn active_owner(root: &Path) -> Result<Option<DaemonClient>, String> {
    let _owner_guard = ket_core::startup_profile_guard("daemon.active_owner", String::new);
    let dir = root.join(".ket");
    if !dir.is_dir() {
        return Ok(None);
    }
    wait_for_start_lock(&dir)?;
    let Some(client) = DaemonClient::discover_typed(root).map_err(|err| {
        let message = format!(
            "Active workspace daemon registration is unavailable or transitioning ({err}); wait for the transition to complete or run `ket daemon status` and retry."
        );
        cli_contract::map_workspace_err(err.with_message(message))
    })?
    else {
        return Ok(None);
    };
    client.ping_typed().map_err(|err| {
        let message = format!(
            "Active workspace daemon at {} is unavailable or transitioning ({err}); wait for the transition to complete or run `ket daemon status` and retry.",
            client.addr()
        );
        cli_contract::map_workspace_err(err.with_message(message))
    })?;
    Ok(Some(client))
}

/// Windows must inherit only the log and null handles. Inheriting the caller's
/// capture pipes keeps CLI clients waiting for EOF until the daemon exits.
fn background(src: &Path, root: &Path, options: Option<&Start>) -> Result<DaemonClient, String> {
    let dir = root.join(".ket");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("daemon.start.lock"))
        .map_err(|e| e.to_string())?;
    if ket_core::startup_profile_enabled() {
        let lock_start = Instant::now();
        let contended = match lock.try_lock() {
            Ok(()) => 0,
            Err(std::fs::TryLockError::WouldBlock) => {
                lock.lock().map_err(|e| e.to_string())?;
                1
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e.to_string()),
        };
        ket_core::startup_profile_span(
            "daemon.lock_wait",
            lock_start,
            &format!("contended={contended} file=daemon.start.lock"),
        );
    } else {
        lock.lock().map_err(|e| e.to_string())?;
    }
    if let Some(client) = DaemonClient::discover_typed(root).map_err(cli_contract::map_workspace_err)? {
        client.ping_typed().map_err(cli_contract::map_workspace_err)?;
        if options.is_some() {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::service_unavailable(
                    "Daemon already running. Stop it before changing options",
                ),
            ));
        }
        return Ok(client);
    }
    let _spawn_guard = ket_core::startup_profile_guard("daemon.spawn", String::new);
    let log = dir.join("daemon.log");
    ket_crypto::persistence::write_private(&log, &[], true)?;
    let out = File::options()
        .append(true)
        .open(&log)
        .map_err(|e| e.to_string())?;
    let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    cmd.args(["daemon", "start", "--managed"])
        .arg(src)
        .arg("--store")
        .arg(root);
    #[cfg(not(windows))]
    cmd.stdin(Stdio::null())
        .stdout(out.try_clone().map_err(|e| e.to_string())?)
        .stderr(out);
    if let Some(opts) = options {
        cmd.arg("--port").arg(opts.port.to_string());
        if let Some(ref profile) = opts.profile {
            cmd.arg("--profile").arg(profile);
        }
        if let Some(timeout) = opts.idle_timeout_secs {
            cmd.arg("--idle-timeout-secs").arg(timeout.to_string());
        }
        if let Some(unload) = opts.workspace_unload_secs {
            cmd.arg("--workspace-unload-secs").arg(unload.to_string());
        }
        if let Some(pressure) = opts.pressure_idle_secs {
            cmd.arg("--pressure-idle-secs").arg(pressure.to_string());
        }
        if let Some(limit) = &opts.pressure_live_bytes {
            cmd.arg("--pressure-live-bytes").arg(limit);
        }
        if let Some(budget) = &opts.cache_budget_bytes {
            cmd.arg("--cache-budget-bytes").arg(budget);
        }
        if opts.offline {
            cmd.arg("--offline");
        }
        if opts.unsafe_unsandboxed_witnesses {
            cmd.arg("--unsafe-unsandboxed-witnesses");
        }
        if let Some(url) = &opts.webhook_url {
            cmd.arg("--webhook-url").arg(url);
        }
        if let Some(secret) = &opts.webhook_secret {
            cmd.env("KET_WEBHOOK_SECRET", secret);
        }
    }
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
    let child = cmd.spawn().map_err(|e| format!("Spawn daemon: {e}"))?;
    #[cfg(not(windows))]
    let mut child = child;
    #[cfg(windows)]
    let child_pid = child.pid().map_err(|e| format!("Read daemon PID: {e}"))?;
    #[cfg(not(windows))]
    let child_pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        #[cfg(windows)]
        let status = child.exit_code();
        #[cfg(not(windows))]
        let status = child.try_wait();
        if status.map_err(|e| e.to_string())?.is_some() {
            return Err(cli_contract::map_workspace_err(
                WorkspaceError::service_unavailable("Daemon startup failed. See ket daemon logs"),
            ));
        }
        if let Some(client) = DaemonClient::discover_spawned(root, child_pid) {
            if client.ping_typed().is_ok() {
                #[cfg(not(windows))]
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return Ok(client);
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
                    "Timed out waiting for daemon. See ket daemon logs",
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

impl Options {
    pub(super) const fn is_logs(&self) -> bool {
        matches!(self.action, Action::Logs)
    }

    pub(super) fn run(self) -> Result<(), String> {
        if let Action::Start(opts) = self.action {
            return opts.run();
        }
        let (src, root) = context()?;
        match self.action {
            Action::Start(_) => unreachable!(),
            Action::Logs => {
                let contents = fs::read_to_string(root.join(".ket/daemon.log"))
                    .map_err(|e| format!("Read daemon log: {e}"))?;
                if crate::cli_contract::is_jsonl() {
                    for (idx, line) in contents.lines().enumerate() {
                        crate::cli_contract::emit_jsonl_value(&serde_json::json!({
                            "type": "log",
                            "lineNumber": idx + 1,
                            "line": line,
                        }))?;
                    }
                } else if crate::cli_contract::is_json() {
                    let lines: Vec<&str> = contents.lines().collect();
                    crate::cli_contract::emit_json_value(&serde_json::json!({
                        "ok": true,
                        "lines": lines,
                    }))?;
                } else {
                    print!("{contents}");
                }
            }
            Action::Ui => {
                let client = background(&src, &root, None)?;
                let token = client.token_for(client.addr()).unwrap();
                let mut encoded = String::new();
                for b in token.bytes() {
                    if b.is_ascii_alphanumeric() {
                        encoded.push(char::from(b));
                    } else {
                        write!(encoded, "%{b:02X}").unwrap();
                    }
                }
                let url = format!("{}/#token={encoded}", client.addr());
                if crate::cli_contract::is_json() {
                    crate::cli_contract::emit_json_value(&serde_json::json!({
                        "ok": true,
                        "url": url,
                    }))?;
                } else {
                    println!("{url}");
                }
            }
            Action::Status => match DaemonClient::discover_typed(&root)
                .map_err(cli_contract::map_workspace_err)?
            {
                Some(client) => {
                    client.ping_typed().map_err(cli_contract::map_workspace_err)?;
                    if crate::cli_contract::is_json() {
                        crate::cli_contract::emit_json_value(&serde_json::json!({
                            "ok": true,
                            "running": true,
                            "addr": client.addr(),
                        }))?;
                    } else if !crate::cli_contract::is_quiet() {
                        println!("Running at {}", client.addr());
                    }
                }
                None => {
                    if crate::cli_contract::is_json() {
                        crate::cli_contract::emit_json_value(&serde_json::json!({
                            "ok": true,
                            "running": false,
                            "addr": null,
                        }))?;
                    } else if !crate::cli_contract::is_quiet() {
                        println!("Stopped");
                    }
                }
            },
            Action::Stop => {
                let mut was_running = false;
                if let Some(client) = DaemonClient::discover_typed(&root)
                    .map_err(cli_contract::map_workspace_err)?
                {
                    was_running = true;
                    client
                        .shutdown_typed()
                        .map_err(cli_contract::map_workspace_err)?;
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let lock = File::options()
                        .read(true)
                        .write(true)
                        .open(root.join(".ket/daemon.lock"))
                        .map_err(|e| format!("Open daemon.lock: {e}"))?;
                    loop {
                        match lock.try_lock() {
                            Ok(()) => break,
                            Err(std::fs::TryLockError::WouldBlock) => {}
                            Err(e) => return Err(format!("Check daemon shutdown: {e}")),
                        }
                        if Instant::now() >= deadline {
                            return Err(cli_contract::map_workspace_err(
                                WorkspaceError::service_unavailable("Daemon shutdown timed out"),
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(40));
                    }
                }
                if crate::cli_contract::is_json() {
                    crate::cli_contract::emit_json_value(&serde_json::json!({
                        "ok": true,
                        "stopped": true,
                        "wasRunning": was_running,
                    }))?;
                } else if !crate::cli_contract::is_quiet() {
                    println!("Stopped");
                }
            }
        }
        Ok(())
    }
}

impl Start {
    fn run(self) -> Result<(), String> {
        let (src, store, _, _) =
            daily::resolve_workspace_context(self.src_dir.clone(), self.store.clone())?;
        let root = store.as_deref().unwrap_or(&src);
        crate::service::ensure_legacy_daemon_allowed(root)?;
        if !self.foreground && !self.managed {
            let addr = background(&src, root, Some(&self))?.addr().to_owned();
            if crate::cli_contract::is_json() {
                crate::cli_contract::emit_json_value(&serde_json::json!({
                    "ok": true,
                    "running": true,
                    "addr": addr,
                }))?;
            } else if !crate::cli_contract::is_quiet() {
                println!("Running at {addr}");
            }
            return Ok(());
        }
        let mut flag_overrides = Vec::new();
        if let Some(ref profile) = self.profile {
            flag_overrides.push((
                "mcp.profile".to_string(),
                "--profile".to_string(),
                ket_core::ConfigValue::String(profile.clone()),
            ));
        }
        if let Some(seconds) = self.idle_timeout_secs {
            flag_overrides.push((
                "daemon.idleTimeoutSecs".to_string(),
                "--idle-timeout-secs".to_string(),
                ket_core::ConfigValue::U64(seconds),
            ));
        }
        if let Some(seconds) = self.workspace_unload_secs {
            flag_overrides.push((
                "daemon.workspaceUnloadSecs".to_string(),
                "--workspace-unload-secs".to_string(),
                ket_core::ConfigValue::U64(seconds),
            ));
        }
        if let Some(seconds) = self.pressure_idle_secs {
            flag_overrides.push((
                "daemon.pressureIdleSecs".to_string(),
                "--pressure-idle-secs".to_string(),
                ket_core::ConfigValue::U64(seconds),
            ));
        }
        if let Some(ref raw_limit) = self.pressure_live_bytes {
            let trimmed = raw_limit.trim();
            let val = if trimmed == "0" || trimmed.is_empty() {
                ket_core::ConfigValue::Null
            } else {
                let bytes = ket_core::parse_byte_size_str(trimmed).ok_or_else(|| {
                    format!("Invalid --pressure-live-bytes value '{raw_limit}'")
                })?;
                ket_core::ConfigValue::U64(bytes)
            };
            flag_overrides.push((
                "daemon.pressureLiveBytes".to_string(),
                "--pressure-live-bytes".to_string(),
                val,
            ));
        }
        if let Some(ref raw_budget) = self.cache_budget_bytes {
            let bytes = ket_core::parse_byte_size_str(raw_budget)
                .ok_or_else(|| format!("Invalid --cache-budget-bytes value '{raw_budget}'"))?;
            flag_overrides.push((
                "cache.totalBudgetBytes".to_string(),
                "--cache-budget-bytes".to_string(),
                ket_core::ConfigValue::U64(bytes),
            ));
        }
        if self.offline {
            flag_overrides.push((
                "plugins.offline".to_string(),
                "--offline".to_string(),
                ket_core::ConfigValue::Bool(true),
            ));
        }
        if self.unsafe_unsandboxed_witnesses {
            flag_overrides.push((
                "sandbox.allowUnsandboxed".to_string(),
                "--unsafe-unsandboxed-witnesses".to_string(),
                ket_core::ConfigValue::Bool(true),
            ));
        }
        let cfg_paths =
            ket_core::ConfigPaths::discover(Some(root), None, |k| std::env::var(k).ok());
        let resolved_cfg = ket_core::resolve_config_strict(&cfg_paths, &flag_overrides)?;
        let policy = ket_daemon::lifecycle_policy_from_report(&resolved_cfg, self.foreground)?;
        let effective_profile = resolved_cfg
            .value("mcp.profile")
            .and_then(ket_core::ConfigValue::as_str)
            .unwrap_or("full");
        let effective_unsandboxed = resolved_cfg
            .value("sandbox.allowUnsandboxed")
            .and_then(ket_core::ConfigValue::as_bool)
            .unwrap_or(false);
        ket_workspace::workspace::use_genesis_worker_process()?;
        ket_workspace::workspace::set_genesis_worker_unsafe_unsandboxed(effective_unsandboxed);
        let mut ws =
            KetWorkspaceServer::open_hosted(&src, store.clone(), parse_profile(effective_profile))?
                .with_unsafe_unsandboxed_witnesses(effective_unsandboxed);
        ws.set_config_flag_overrides(flag_overrides);
        if let Some(setting) = resolved_cfg.get("cache.totalBudgetBytes") {
            if setting.effective_scope != ket_core::ConfigScope::Default {
                if let Some(bytes) = setting
                    .effective_value
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                {
                    let mut cache_cfg = ket_core::WorkspaceCacheBudgets::from_env_resolved();
                    cache_cfg.apply_total_budget_bytes(bytes);
                    ws.set_cache_policy(cache_cfg);
                }
            }
        }
        if let Some(url) = self.webhook_url {
            if let Some(secret) = self
                .webhook_secret
                .or_else(|| std::env::var("KET_WEBHOOK_SECRET").ok())
            {
                ws.add_proposal_webhook_with_secret(url, secret);
            } else {
                ws.add_proposal_webhook(url);
            }
        }
        let effective_offline = resolved_cfg
            .value("plugins.offline")
            .and_then(ket_core::ConfigValue::as_bool)
            .unwrap_or(self.offline);
        let origin = ws
            .remotes
            .get("origin")
            .filter(|r| !effective_offline && ket_workspace::remote::is_http_remote(&r.url))
            .cloned();
        let event_replay_capacity = resolved_cfg
            .value("daemon.eventReplayCapacity")
            .and_then(ket_core::ConfigValue::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&c| c > 0)
            .unwrap_or(ket_core::DEFAULT_EVENT_REPLAY_CAPACITY);
        let idle_exit_after = policy.idle_exit_after;
        let daemon = KetHttpDaemon::start_with_lifecycle(
            Arc::new(Mutex::new(ws)),
            self.port,
            std::env::var("KET_DAEMON_TOKEN").ok(),
            event_replay_capacity,
            policy,
            Arc::new(ket_daemon::SystemClock::new()),
        )?;
        if let Some(remote) = origin {
            daemon.subscribe_origin_with(remote.url, |url| {
                bridge::RemoteAuthArgs::default().resolve_for(url)
            })?;
        }
        println!("ket Rust daemon listening at {}", daemon.addr);
        while !daemon.should_stop(idle_exit_after)
            && !crate::cli_contract::is_cancelled()
            && root.join(".ket/daemon.lock").exists()
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }
}
