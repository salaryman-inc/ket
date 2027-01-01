//! Linux unprivileged `systemd --user` service adapter (`ket-daemon.service`).

use super::{
    override_unit_dir, platform_unsupported_hint, run_manager_command, NativeManagerState,
    NativePlatform, ServiceLaunchSpec,
};
use crate::user_service::paths::refuse_symlink;
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::{ensure_directory, write_private};
use serde_json::json;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

/// Canonical per-user systemd service unit name.
pub const SERVICE_UNIT_NAME: &str = "ket-daemon.service";

/// Resolve the unprivileged systemd user unit path (`$XDG_CONFIG_HOME/systemd/user/ket-daemon.service`
/// or `$HOME/.config/systemd/user/ket-daemon.service`, or `$KET_SERVICE_UNIT_DIR/ket-daemon.service`).
pub fn unit_file_path() -> WorkspaceResult<PathBuf> {
    if let Some(dir) = override_unit_dir()? {
        return Ok(dir.join(SERVICE_UNIT_NAME));
    }
    if let Some(xdg) = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Ok(p.join("systemd").join("user").join(SERVICE_UNIT_NAME));
        }
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            WorkspaceError::invalid_invocation(
                "Cannot determine systemd user unit directory; set HOME or XDG_CONFIG_HOME to an absolute path",
            )
        })?;
    Ok(home
        .join(".config")
        .join("systemd")
        .join("user")
        .join(SERVICE_UNIT_NAME))
}

fn systemctl_bin() -> String {
    std::env::var("KET_SYSTEMCTL_BIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "systemctl".to_owned())
}

/// Escape an argument or environment assignment for a systemd unit `ExecStart=` / `Environment=` directive.
pub fn escape_systemd_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Render a deterministic, unprivileged `systemd --user` unit file for `ket-daemon`.
pub fn render_unit_file(spec: &ServiceLaunchSpec) -> String {
    let mut exec_parts = Vec::new();
    exec_parts.push(escape_systemd_arg(&spec.daemon_binary.display().to_string()));
    for arg in spec.daemon_args() {
        exec_parts.push(escape_systemd_arg(&arg));
    }

    let mut out = String::new();
    let _ = writeln!(out, "[Unit]");
    let _ = writeln!(out, "Description=Ket Per-User Workspace Service");
    let _ = writeln!(out, "After=default.target");
    let _ = writeln!(out);
    let _ = writeln!(out, "[Service]");
    let _ = writeln!(out, "Type=simple");
    let _ = writeln!(out, "ExecStart={}", exec_parts.join(" "));
    let _ = writeln!(
        out,
        "Environment={}",
        escape_systemd_arg(&format!("KET_SERVICE_STATE_DIR={}", spec.state_dir.display()))
    );
    if let Some(ref ket_home) = spec.ket_home {
        let _ = writeln!(
            out,
            "Environment={}",
            escape_systemd_arg(&format!("KET_HOME={}", ket_home.display()))
        );
    }
    let _ = writeln!(out, "Restart=on-failure");
    let _ = writeln!(out, "RestartSec=2");
    let _ = writeln!(out, "TimeoutStopSec=15");
    let _ = writeln!(out, "StandardOutput=append:{}", spec.log_file.display());
    let _ = writeln!(out, "StandardError=append:{}", spec.log_file.display());
    let _ = writeln!(out, "UMask=0077");
    let _ = writeln!(out, "NoNewPrivileges=yes");
    let _ = writeln!(out);
    let _ = writeln!(out, "[Install]");
    let _ = writeln!(out, "WantedBy=default.target");
    out
}

fn is_systemd_bus_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("failed to connect to bus")
        || lower.contains("failed to connect to user scope bus")
        || lower.contains("system has not been booted with systemd")
        || lower.contains("no medium found")
        || lower.contains("connection refused")
        || lower.contains("dbus")
}

fn map_systemctl_error(action: &str, stderr: &str, exit_code: Option<i32>) -> WorkspaceError {
    let trimmed = stderr.trim();
    if is_systemd_bus_unavailable(trimmed) {
        return WorkspaceError::service_unavailable(format!(
            "systemd user manager is unavailable during `{action}`: {trimmed}"
        ))
        .with_next_step(platform_unsupported_hint(NativePlatform::LinuxSystemd))
        .with_next_step("Ket remains fully functional in default standalone mode.")
        .with_details(json!({
            "kind": "native_manager_unavailable",
            "platform": NativePlatform::LinuxSystemd.as_str(),
            "action": action,
            "exitCode": exit_code,
        }));
    }
    WorkspaceError::service_unavailable(format!(
        "`systemctl --user {action}` failed (exit {exit_code:?}): {trimmed}"
    ))
    .with_next_step("Inspect `systemctl --user status ket-daemon.service` and `ket service logs`.")
    .with_details(json!({
        "kind": "native_manager_error",
        "platform": NativePlatform::LinuxSystemd.as_str(),
        "action": action,
        "exitCode": exit_code,
    }))
}

fn run_systemctl(args: &[&str], action: &str) -> WorkspaceResult<String> {
    let bin = systemctl_bin();
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("--user");
    full_args.extend_from_slice(args);
    let out = run_manager_command(&bin, &full_args, NativePlatform::LinuxSystemd)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(map_systemctl_error(action, &stderr, out.status.code()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Write the unprivileged unit file and reload `systemd --user`; optionally enable sign-in startup.
pub fn register(spec: &ServiceLaunchSpec, enable_at_login: bool) -> WorkspaceResult<PathBuf> {
    let path = unit_file_path()?;
    let parent = path.parent().ok_or_else(|| {
        WorkspaceError::invalid_invocation("Invalid systemd user unit path")
    })?;
    refuse_symlink(parent)?;
    refuse_symlink(&path)?;
    ensure_directory(parent).map_err(WorkspaceError::from_legacy_message)?;
    let unit_content = render_unit_file(spec);
    write_private(&path, unit_content.as_bytes(), true)
        .map_err(WorkspaceError::from_legacy_message)?;
    run_systemctl(&["daemon-reload"], "daemon-reload")?;
    if enable_at_login {
        run_systemctl(&["enable", SERVICE_UNIT_NAME], "enable")?;
    }
    Ok(path)
}

/// Start the registered `systemd --user` unit without altering its enabled state.
pub fn start() -> WorkspaceResult<()> {
    let _ = run_systemctl(&["start", SERVICE_UNIT_NAME], "start")?;
    Ok(())
}

/// Stop the running `systemd --user` unit without disabling sign-in startup.
pub fn stop() -> WorkspaceResult<()> {
    let bin = systemctl_bin();
    let out = run_manager_command(
        &bin,
        &["--user", "stop", SERVICE_UNIT_NAME],
        NativePlatform::LinuxSystemd,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lower = stderr.to_ascii_lowercase();
        if !lower.contains("not loaded") && !lower.contains("not found") {
            return Err(map_systemctl_error("stop", &stderr, out.status.code()));
        }
    }
    Ok(())
}

/// Disable sign-in startup while keeping the unit file on disk.
pub fn disable() -> WorkspaceResult<()> {
    let bin = systemctl_bin();
    let out = run_manager_command(
        &bin,
        &["--user", "disable", SERVICE_UNIT_NAME],
        NativePlatform::LinuxSystemd,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lower = stderr.to_ascii_lowercase();
        if !lower.contains("not loaded")
            && !lower.contains("no such file")
            && !lower.contains("does not exist")
        {
            return Err(map_systemctl_error("disable", &stderr, out.status.code()));
        }
    }
    Ok(())
}

/// Stop, disable, delete the unit file, and reload `systemd --user`.
pub fn unregister() -> WorkspaceResult<()> {
    let path = unit_file_path()?;
    refuse_symlink(&path)?;
    let _ = stop();
    let _ = disable();
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(WorkspaceError::from_io_error("Remove systemd unit file", &e)),
    }
    let _ = run_systemctl(&["daemon-reload"], "daemon-reload");
    Ok(())
}

/// Query unit file existence, login enablement, and active runtime state from `systemd --user`.
pub fn query_state() -> WorkspaceResult<NativeManagerState> {
    let path = unit_file_path()?;
    refuse_symlink(&path)?;
    let artifact_exists = path.is_file();
    let bin = systemctl_bin();

    let show_out = match run_manager_command(
        &bin,
        &[
            "--user",
            "show",
            SERVICE_UNIT_NAME,
            "--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,ExecMainStatus",
        ],
        NativePlatform::LinuxSystemd,
    ) {
        Ok(out) => out,
        Err(err) => {
            return Ok(NativeManagerState {
                platform: NativePlatform::LinuxSystemd,
                service_name: SERVICE_UNIT_NAME.to_owned(),
                artifact_path: path,
                artifact_exists,
                manager_available: false,
                manager_error: Some(err.into_message()),
                registered: artifact_exists,
                enabled_at_login: false,
                running: false,
                pid: None,
                last_exit_code: None,
                raw_status: None,
            });
        }
    };

    let stderr = String::from_utf8_lossy(&show_out.stderr);
    if !show_out.status.success() && is_systemd_bus_unavailable(&stderr) {
        return Ok(NativeManagerState {
            platform: NativePlatform::LinuxSystemd,
            service_name: SERVICE_UNIT_NAME.to_owned(),
            artifact_path: path,
            artifact_exists,
            manager_available: false,
            manager_error: Some(stderr.trim().to_owned()),
            registered: artifact_exists,
            enabled_at_login: false,
            running: false,
            pid: None,
            last_exit_code: None,
            raw_status: None,
        });
    }

    let stdout = String::from_utf8_lossy(&show_out.stdout);
    let props = parse_systemd_show_properties(&stdout);
    let load_state = props.get("LoadState").map_or("", String::as_str);
    let unit_file_state = props.get("UnitFileState").map_or("", String::as_str);
    let active_state = props.get("ActiveState").map_or("", String::as_str);
    let sub_state = props.get("SubState").map_or("", String::as_str);
    let pid = props
        .get("MainPID")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&p| p > 0);
    let last_exit_code = props
        .get("ExecMainStatus")
        .and_then(|v| v.parse::<i32>().ok());

    let mut enabled_at_login = matches!(unit_file_state, "enabled" | "enabled-runtime");
    if !enabled_at_login && artifact_exists {
        if let Ok(en_out) = run_manager_command(
            &bin,
            &["--user", "is-enabled", SERVICE_UNIT_NAME],
            NativePlatform::LinuxSystemd,
        ) {
            let en_text = String::from_utf8_lossy(&en_out.stdout).trim().to_owned();
            enabled_at_login = en_out.status.success()
                || matches!(en_text.as_str(), "enabled" | "enabled-runtime");
        }
    }

    let registered = artifact_exists || load_state == "loaded";
    let running = active_state == "active" || sub_state == "running";
    let raw_status = if active_state.is_empty() {
        None
    } else if sub_state.is_empty() {
        Some(active_state.to_owned())
    } else {
        Some(format!("{active_state} ({sub_state})"))
    };

    Ok(NativeManagerState {
        platform: NativePlatform::LinuxSystemd,
        service_name: SERVICE_UNIT_NAME.to_owned(),
        artifact_path: path,
        artifact_exists,
        manager_available: true,
        manager_error: None,
        registered,
        enabled_at_login,
        running,
        pid,
        last_exit_code,
        raw_status,
    })
}

/// Parse `key=value` output lines from `systemctl --user show`.
pub fn parse_systemd_show_properties(stdout: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}
