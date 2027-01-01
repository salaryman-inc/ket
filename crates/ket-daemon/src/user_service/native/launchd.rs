//! macOS unprivileged `launchd` `LaunchAgent` adapter (`inc.salaryman.ket.daemon`).

use super::{
    override_unit_dir, platform_unsupported_hint, run_manager_command, xml_escape,
    NativeManagerState, NativePlatform, ServiceLaunchSpec,
};
use crate::user_service::paths::refuse_symlink;
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::{ensure_directory, write_private};
use serde_json::json;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;

/// Canonical macOS `LaunchAgent` label.
pub const LAUNCH_AGENT_LABEL: &str = "inc.salaryman.ket.daemon";

/// Canonical macOS `LaunchAgent` plist filename.
pub const LAUNCH_AGENT_PLIST_FILE: &str = "inc.salaryman.ket.daemon.plist";

/// Resolve the unprivileged `LaunchAgent` plist path (`~/Library/LaunchAgents/inc.salaryman.ket.daemon.plist`
/// or `$KET_SERVICE_UNIT_DIR/inc.salaryman.ket.daemon.plist`).
pub fn plist_file_path() -> WorkspaceResult<PathBuf> {
    if let Some(dir) = override_unit_dir()? {
        return Ok(dir.join(LAUNCH_AGENT_PLIST_FILE));
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            WorkspaceError::invalid_invocation(
                "Cannot determine macOS LaunchAgents directory; set HOME to an absolute path",
            )
        })?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(LAUNCH_AGENT_PLIST_FILE))
}

fn launchctl_bin() -> String {
    std::env::var("KET_LAUNCHCTL_BIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            if PathBuf::from("/bin/launchctl").is_file() {
                "/bin/launchctl".to_owned()
            } else {
                "launchctl".to_owned()
            }
        })
}

/// Resolve the target launchd GUI domain (`gui/<uid>` or `KET_LAUNCHCTL_DOMAIN`).
pub fn resolve_gui_domain() -> WorkspaceResult<String> {
    if let Some(domain) = std::env::var("KET_LAUNCHCTL_DOMAIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        return Ok(domain);
    }
    let out = Command::new("id").arg("-u").output().map_err(|e| {
        WorkspaceError::service_unavailable(format!("Determine current user UID via `id -u`: {e}"))
    })?;
    if !out.status.success() {
        return Err(WorkspaceError::service_unavailable(
            "Failed to determine current user UID for launchd domain",
        ));
    }
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WorkspaceError::service_unavailable(format!(
            "Invalid numeric UID '{uid}' returned by `id -u`"
        )));
    }
    Ok(format!("gui/{uid}"))
}

fn service_target(domain: &str) -> String {
    format!("{domain}/{LAUNCH_AGENT_LABEL}")
}

/// Render an Apple `PropertyList` 1.0 `LaunchAgent` plist for `ket-daemon`.
pub fn render_launch_agent_plist(spec: &ServiceLaunchSpec, enable_at_login: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#
    );
    let _ = writeln!(out, r#"<plist version="1.0">"#);
    let _ = writeln!(out, "<dict>");
    let _ = writeln!(out, "  <key>Label</key>");
    let _ = writeln!(out, "  <string>{}</string>", xml_escape(LAUNCH_AGENT_LABEL));
    let _ = writeln!(out, "  <key>ProgramArguments</key>");
    let _ = writeln!(out, "  <array>");
    let _ = writeln!(
        out,
        "    <string>{}</string>",
        xml_escape(&spec.daemon_binary.display().to_string())
    );
    for arg in spec.daemon_args() {
        let _ = writeln!(out, "    <string>{}</string>", xml_escape(&arg));
    }
    let _ = writeln!(out, "  </array>");
    let _ = writeln!(out, "  <key>EnvironmentVariables</key>");
    let _ = writeln!(out, "  <dict>");
    let _ = writeln!(out, "    <key>KET_SERVICE_STATE_DIR</key>");
    let _ = writeln!(
        out,
        "    <string>{}</string>",
        xml_escape(&spec.state_dir.display().to_string())
    );
    if let Some(ref ket_home) = spec.ket_home {
        let _ = writeln!(out, "    <key>KET_HOME</key>");
        let _ = writeln!(
            out,
            "    <string>{}</string>",
            xml_escape(&ket_home.display().to_string())
        );
    }
    let _ = writeln!(out, "  </dict>");
    let _ = writeln!(out, "  <key>RunAtLoad</key>");
    let _ = writeln!(
        out,
        "  {}",
        if enable_at_login { "<true/>" } else { "<false/>" }
    );
    let _ = writeln!(out, "  <key>KeepAlive</key>");
    if enable_at_login {
        let _ = writeln!(out, "  <dict>");
        let _ = writeln!(out, "    <key>SuccessfulExit</key>");
        let _ = writeln!(out, "    <false/>");
        let _ = writeln!(out, "  </dict>");
    } else {
        let _ = writeln!(out, "  <false/>");
    }
    let _ = writeln!(out, "  <key>StandardOutPath</key>");
    let _ = writeln!(
        out,
        "  <string>{}</string>",
        xml_escape(&spec.log_file.display().to_string())
    );
    let _ = writeln!(out, "  <key>StandardErrorPath</key>");
    let _ = writeln!(
        out,
        "  <string>{}</string>",
        xml_escape(&spec.log_file.display().to_string())
    );
    let _ = writeln!(out, "  <key>ProcessType</key>");
    let _ = writeln!(out, "  <string>Background</string>");
    let _ = writeln!(out, "  <key>Umask</key>");
    let _ = writeln!(out, "  <integer>63</integer>");
    let _ = writeln!(out, "  <key>ExitTimeOut</key>");
    let _ = writeln!(out, "  <integer>15</integer>");
    let _ = writeln!(out, "</dict>");
    let _ = writeln!(out, "</plist>");
    out
}

fn is_launchd_session_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("could not find domain")
        || lower.contains("domain does not support")
        || lower.contains("bootstrap failed: 5")
        || lower.contains("input/output error")
        || lower.contains("not privileged to")
}

fn map_launchctl_error(action: &str, stderr: &str, exit_code: Option<i32>) -> WorkspaceError {
    let trimmed = stderr.trim();
    if is_launchd_session_unavailable(trimmed) {
        return WorkspaceError::service_unavailable(format!(
            "macOS launchd GUI session is unavailable during `{action}`: {trimmed}"
        ))
        .with_next_step(platform_unsupported_hint(NativePlatform::MacosLaunchd))
        .with_next_step("Ket remains fully functional in default standalone mode.")
        .with_details(json!({
            "kind": "native_manager_unavailable",
            "platform": NativePlatform::MacosLaunchd.as_str(),
            "action": action,
            "exitCode": exit_code,
        }));
    }
    WorkspaceError::service_unavailable(format!(
        "`launchctl {action}` failed (exit {exit_code:?}): {trimmed}"
    ))
    .with_next_step("Inspect `ket service status` and `ket service logs`.")
    .with_details(json!({
        "kind": "native_manager_error",
        "platform": NativePlatform::MacosLaunchd.as_str(),
        "action": action,
        "exitCode": exit_code,
    }))
}

fn write_plist(spec: &ServiceLaunchSpec, enable_at_login: bool) -> WorkspaceResult<PathBuf> {
    let path = plist_file_path()?;
    let parent = path
        .parent()
        .ok_or_else(|| WorkspaceError::invalid_invocation("Invalid LaunchAgent plist path"))?;
    refuse_symlink(parent)?;
    refuse_symlink(&path)?;
    ensure_directory(parent).map_err(WorkspaceError::from_legacy_message)?;
    let xml = render_launch_agent_plist(spec, enable_at_login);
    write_private(&path, xml.as_bytes(), true).map_err(WorkspaceError::from_legacy_message)?;
    Ok(path)
}

/// Write the unprivileged `LaunchAgent` plist and optionally enable it in `gui/<uid>`.
pub fn register(spec: &ServiceLaunchSpec, enable_at_login: bool) -> WorkspaceResult<PathBuf> {
    let domain = resolve_gui_domain()?;
    let target = service_target(&domain);
    let bin = launchctl_bin();
    let path = write_plist(spec, enable_at_login)?;
    if enable_at_login {
        let out = run_manager_command(&bin, &["enable", &target], NativePlatform::MacosLaunchd)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(map_launchctl_error("enable", &stderr, out.status.code()));
        }
    } else {
        let out = run_manager_command(&bin, &["disable", &target], NativePlatform::MacosLaunchd)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if is_launchd_session_unavailable(&stderr) {
                return Err(map_launchctl_error("disable", &stderr, out.status.code()));
            }
        }
    }
    Ok(path)
}

/// Bootstrap (if unloaded) and kickstart the registered `LaunchAgent`.
pub fn start(spec: &ServiceLaunchSpec) -> WorkspaceResult<()> {
    let domain = resolve_gui_domain()?;
    let target = service_target(&domain);
    let path = plist_file_path()?;
    if !path.is_file() {
        let _ = write_plist(spec, true)?;
    }
    let path_str = path.display().to_string();
    let bin = launchctl_bin();

    let print_out = run_manager_command(&bin, &["print", &target], NativePlatform::MacosLaunchd)?;
    if !print_out.status.success() {
        let boot_out = run_manager_command(
            &bin,
            &["bootstrap", &domain, &path_str],
            NativePlatform::MacosLaunchd,
        )?;
        if !boot_out.status.success() {
            let stderr = String::from_utf8_lossy(&boot_out.stderr);
            let lower = stderr.to_ascii_lowercase();
            if !lower.contains("already loaded") && !lower.contains("service already loaded") {
                return Err(map_launchctl_error("bootstrap", &stderr, boot_out.status.code()));
            }
        }
    }
    let kick_out =
        run_manager_command(&bin, &["kickstart", &target], NativePlatform::MacosLaunchd)?;
    if !kick_out.status.success() {
        let stderr = String::from_utf8_lossy(&kick_out.stderr);
        return Err(map_launchctl_error("kickstart", &stderr, kick_out.status.code()));
    }
    Ok(())
}

/// Bootout the running `LaunchAgent` from `gui/<uid>` without disabling login startup or removing the plist.
pub fn stop() -> WorkspaceResult<()> {
    let domain = resolve_gui_domain()?;
    let target = service_target(&domain);
    let bin = launchctl_bin();
    let out = run_manager_command(&bin, &["bootout", &target], NativePlatform::MacosLaunchd)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lower = stderr.to_ascii_lowercase();
        if !lower.contains("could not find service")
            && !lower.contains("no such process")
            && !lower.contains("not loaded")
        {
            return Err(map_launchctl_error("bootout", &stderr, out.status.code()));
        }
    }
    Ok(())
}

/// Disable login startup in launchd and rewrite the plist with `RunAtLoad = false`, keeping registration on disk.
pub fn disable(spec: &ServiceLaunchSpec) -> WorkspaceResult<()> {
    let _ = stop();
    let domain = resolve_gui_domain()?;
    let target = service_target(&domain);
    let bin = launchctl_bin();
    let _ = write_plist(spec, false)?;
    let out = run_manager_command(&bin, &["disable", &target], NativePlatform::MacosLaunchd)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if is_launchd_session_unavailable(&stderr) {
            return Err(map_launchctl_error("disable", &stderr, out.status.code()));
        }
    }
    Ok(())
}

/// Bootout, disable, and delete the `LaunchAgent` plist file.
pub fn unregister() -> WorkspaceResult<()> {
    let path = plist_file_path()?;
    refuse_symlink(&path)?;
    let _ = stop();
    if let Ok(domain) = resolve_gui_domain() {
        let target = service_target(&domain);
        let bin = launchctl_bin();
        let _ = run_manager_command(&bin, &["disable", &target], NativePlatform::MacosLaunchd);
    }
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WorkspaceError::from_io_error("Remove LaunchAgent plist", &e)),
    }
}

/// Inspect `LaunchAgent` plist presence, `RunAtLoad` policy, and live `launchctl print` status.
pub fn query_state() -> WorkspaceResult<NativeManagerState> {
    let path = plist_file_path()?;
    refuse_symlink(&path)?;
    let artifact_exists = path.is_file();
    let plist_run_at_load = artifact_exists
        && fs::read_to_string(&path).is_ok_and(|raw| plist_has_run_at_load_true(&raw));

    let domain = match resolve_gui_domain() {
        Ok(d) => d,
        Err(err) => {
            return Ok(NativeManagerState {
                platform: NativePlatform::MacosLaunchd,
                service_name: LAUNCH_AGENT_LABEL.to_owned(),
                artifact_path: path,
                artifact_exists,
                manager_available: false,
                manager_error: Some(err.into_message()),
                registered: artifact_exists,
                enabled_at_login: plist_run_at_load,
                running: false,
                pid: None,
                last_exit_code: None,
                raw_status: None,
            });
        }
    };
    let target = service_target(&domain);
    let bin = launchctl_bin();
    let print_out = match run_manager_command(&bin, &["print", &target], NativePlatform::MacosLaunchd)
    {
        Ok(o) => o,
        Err(err) => {
            return Ok(NativeManagerState {
                platform: NativePlatform::MacosLaunchd,
                service_name: LAUNCH_AGENT_LABEL.to_owned(),
                artifact_path: path,
                artifact_exists,
                manager_available: false,
                manager_error: Some(err.into_message()),
                registered: artifact_exists,
                enabled_at_login: plist_run_at_load,
                running: false,
                pid: None,
                last_exit_code: None,
                raw_status: None,
            });
        }
    };

    let stderr = String::from_utf8_lossy(&print_out.stderr);
    if !print_out.status.success() && is_launchd_session_unavailable(&stderr) {
        return Ok(NativeManagerState {
            platform: NativePlatform::MacosLaunchd,
            service_name: LAUNCH_AGENT_LABEL.to_owned(),
            artifact_path: path,
            artifact_exists,
            manager_available: false,
            manager_error: Some(stderr.trim().to_owned()),
            registered: artifact_exists,
            enabled_at_login: plist_run_at_load,
            running: false,
            pid: None,
            last_exit_code: None,
            raw_status: None,
        });
    }

    let stdout = String::from_utf8_lossy(&print_out.stdout);
    let parsed = parse_launchctl_print(&stdout);
    let running = print_out.status.success()
        && (parsed.state.as_deref() == Some("running") || parsed.pid.is_some());

    Ok(NativeManagerState {
        platform: NativePlatform::MacosLaunchd,
        service_name: LAUNCH_AGENT_LABEL.to_owned(),
        artifact_path: path,
        artifact_exists,
        manager_available: true,
        manager_error: None,
        registered: artifact_exists || print_out.status.success(),
        enabled_at_login: plist_run_at_load,
        running,
        pid: parsed.pid,
        last_exit_code: parsed.last_exit_code,
        raw_status: parsed.state,
    })
}

/// Parsed fields from `launchctl print gui/<uid>/<label>`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LaunchctlPrintInfo {
    /// Service state string (for example `"running"` or `"not running"`).
    pub state: Option<String>,
    /// Live PID when running.
    pub pid: Option<u32>,
    /// Last exit status reported by launchd.
    pub last_exit_code: Option<i32>,
}

/// Extract state, PID, and last exit status from `launchctl print` output.
pub fn parse_launchctl_print(stdout: &str) -> LaunchctlPrintInfo {
    let mut info = LaunchctlPrintInfo::default();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "state" => info.state = Some(val.to_owned()),
                "pid" => info.pid = val.parse::<u32>().ok().filter(|&p| p > 0),
                "last exit code" => {
                    let num = val.split_whitespace().next().unwrap_or(val);
                    info.last_exit_code = num.parse::<i32>().ok();
                }
                _ => {}
            }
        }
    }
    info
}

/// Return `true` when the plist XML sets `<key>RunAtLoad</key>` to `<true/>`.
pub fn plist_has_run_at_load_true(xml: &str) -> bool {
    let mut saw_key = false;
    for line in xml.lines() {
        let trimmed = line.trim();
        if saw_key {
            return trimmed == "<true/>";
        }
        if trimmed == "<key>RunAtLoad</key>" {
            saw_key = true;
        }
    }
    false
}
