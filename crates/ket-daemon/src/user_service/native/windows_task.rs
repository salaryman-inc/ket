//! Windows unprivileged user-context Scheduled Task adapter (`KetPerUserService`).

use super::{
    override_unit_dir, platform_unsupported_hint, run_manager_command, xml_escape,
    NativeManagerState, NativePlatform, ServiceLaunchSpec,
};
use crate::user_service::paths::{ensure_private_state_dir, refuse_symlink};
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::{ensure_directory, write_private};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Default unprivileged Windows Scheduled Task name.
pub const DEFAULT_WINDOWS_TASK_NAME: &str = "KetPerUserService";

/// Persisted Task Scheduler 1.2 XML definition filename.
pub const WINDOWS_TASK_XML_FILE: &str = "ket-daemon-task.xml";

/// Resolve the configured Windows Scheduled Task name (`KET_WINDOWS_TASK_NAME` or `KetPerUserService`).
pub fn resolve_task_name() -> String {
    std::env::var("KET_WINDOWS_TASK_NAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_WINDOWS_TASK_NAME.to_owned())
}

/// Resolve the persisted Task Scheduler XML artifact path.
pub fn task_xml_path(state_dir: &Path) -> PathBuf {
    if let Ok(Some(dir)) = override_unit_dir() {
        return dir.join(WINDOWS_TASK_XML_FILE);
    }
    state_dir.join(WINDOWS_TASK_XML_FILE)
}

fn schtasks_bin() -> String {
    if let Ok(override_bin) = std::env::var("KET_SCHTASKS_BIN") {
        if !override_bin.trim().is_empty() {
            return override_bin;
        }
    }
    if let Some(sys_root) = std::env::var_os("SystemRoot") {
        let cand = PathBuf::from(sys_root)
            .join("System32")
            .join("schtasks.exe");
        if cand.is_file() {
            return cand.display().to_string();
        }
    }
    "schtasks.exe".to_owned()
}

/// Quote a single Windows command-line argument according to `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..=(backslashes * 2) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Render a Windows Task Scheduler 1.2 XML definition for unprivileged user logon startup.
///
/// Uses `<LogonType>InteractiveToken</LogonType>` and `<RunLevel>LeastPrivilege</RunLevel>`
/// so installation never requests administrator elevation or stores user passwords.
pub fn render_task_xml(spec: &ServiceLaunchSpec, enable_at_login: bool) -> String {
    let args_joined = spec
        .daemon_args()
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let enabled_str = if enable_at_login { "true" } else { "false" };
    let work_dir = spec
        .daemon_binary
        .parent()
        .map_or_else(|| spec.state_dir.display().to_string(), |p| p.display().to_string());

    let mut out = String::new();
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">"#
    );
    let _ = writeln!(out, "  <RegistrationInfo>");
    let _ = writeln!(out, "    <Description>Ket Per-User Workspace Service</Description>");
    let _ = writeln!(out, "  </RegistrationInfo>");
    let _ = writeln!(out, "  <Triggers>");
    let _ = writeln!(out, "    <LogonTrigger>");
    let _ = writeln!(out, "      <Enabled>{enabled_str}</Enabled>");
    let _ = writeln!(out, "    </LogonTrigger>");
    let _ = writeln!(out, "  </Triggers>");
    let _ = writeln!(out, "  <Principals>");
    let _ = writeln!(out, r#"    <Principal id="Author">"#);
    let _ = writeln!(out, "      <LogonType>InteractiveToken</LogonType>");
    let _ = writeln!(out, "      <RunLevel>LeastPrivilege</RunLevel>");
    let _ = writeln!(out, "    </Principal>");
    let _ = writeln!(out, "  </Principals>");
    let _ = writeln!(out, "  <Settings>");
    let _ = writeln!(out, "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
    let _ = writeln!(out, "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
    let _ = writeln!(out, "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
    let _ = writeln!(out, "    <AllowHardTerminate>true</AllowHardTerminate>");
    let _ = writeln!(out, "    <StartWhenAvailable>true</StartWhenAvailable>");
    let _ = writeln!(out, "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>");
    let _ = writeln!(out, "    <AllowStartOnDemand>true</AllowStartOnDemand>");
    let _ = writeln!(out, "    <Enabled>{enabled_str}</Enabled>");
    let _ = writeln!(out, "    <Hidden>true</Hidden>");
    let _ = writeln!(out, "    <RunOnlyIfIdle>false</RunOnlyIfIdle>");
    let _ = writeln!(out, "    <WakeToRun>false</WakeToRun>");
    let _ = writeln!(out, "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
    let _ = writeln!(out, "    <Priority>7</Priority>");
    let _ = writeln!(out, "    <RestartOnFailure>");
    let _ = writeln!(out, "      <Interval>PT1M</Interval>");
    let _ = writeln!(out, "      <Count>3</Count>");
    let _ = writeln!(out, "    </RestartOnFailure>");
    let _ = writeln!(out, "  </Settings>");
    let _ = writeln!(out, r#"  <Actions Context="Author">"#);
    let _ = writeln!(out, "    <Exec>");
    let _ = writeln!(
        out,
        "      <Command>{}</Command>",
        xml_escape(&spec.daemon_binary.display().to_string())
    );
    let _ = writeln!(out, "      <Arguments>{}</Arguments>", xml_escape(&args_joined));
    let _ = writeln!(
        out,
        "      <WorkingDirectory>{}</WorkingDirectory>",
        xml_escape(&work_dir)
    );
    let _ = writeln!(out, "    </Exec>");
    let _ = writeln!(out, "  </Actions>");
    let _ = writeln!(out, "</Task>");
    out
}

fn is_schtasks_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("task scheduler service is not running")
        || lower.contains("access is denied")
        || lower.contains("rpc server is unavailable")
}

fn map_schtasks_error(action: &str, stderr: &str, stdout: &str, exit_code: Option<i32>) -> WorkspaceError {
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    if is_schtasks_unavailable(detail) {
        return WorkspaceError::service_unavailable(format!(
            "Windows Task Scheduler is unavailable during `{action}`: {detail}"
        ))
        .with_next_step(platform_unsupported_hint(NativePlatform::WindowsTask))
        .with_next_step("Ket remains fully functional in default standalone mode.")
        .with_details(json!({
            "kind": "native_manager_unavailable",
            "platform": NativePlatform::WindowsTask.as_str(),
            "action": action,
            "exitCode": exit_code,
        }));
    }
    WorkspaceError::service_unavailable(format!(
        "`schtasks {action}` failed (exit {exit_code:?}): {detail}"
    ))
    .with_next_step("Inspect `ket service status` and `ket service logs`.")
    .with_details(json!({
        "kind": "native_manager_error",
        "platform": NativePlatform::WindowsTask.as_str(),
        "action": action,
        "exitCode": exit_code,
    }))
}

fn write_task_xml(spec: &ServiceLaunchSpec, enable_at_login: bool) -> WorkspaceResult<PathBuf> {
    ensure_private_state_dir(&spec.state_dir)?;
    let path = task_xml_path(&spec.state_dir);
    if let Some(parent) = path.parent() {
        refuse_symlink(parent)?;
        ensure_directory(parent).map_err(WorkspaceError::from_legacy_message)?;
    }
    refuse_symlink(&path)?;
    let xml = render_task_xml(spec, enable_at_login);
    write_private(&path, xml.as_bytes(), true).map_err(WorkspaceError::from_legacy_message)?;
    Ok(path)
}

/// Register the unprivileged Windows Scheduled Task from rendered XML (enabled or disabled).
pub fn register(spec: &ServiceLaunchSpec, enable_at_login: bool) -> WorkspaceResult<PathBuf> {
    let xml_path = write_task_xml(spec, enable_at_login)?;
    let task_name = resolve_task_name();
    let xml_str = xml_path.display().to_string();
    let bin = schtasks_bin();
    let out = run_manager_command(
        &bin,
        &["/Create", "/TN", &task_name, "/XML", &xml_str, "/F"],
        NativePlatform::WindowsTask,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(map_schtasks_error(
            "/Create",
            &stderr,
            &stdout,
            out.status.code(),
        ));
    }
    Ok(xml_path)
}

/// Trigger immediate execution of the registered scheduled task without changing startup policy.
pub fn start() -> WorkspaceResult<()> {
    let task_name = resolve_task_name();
    let bin = schtasks_bin();
    let out = run_manager_command(
        &bin,
        &["/Run", "/TN", &task_name],
        NativePlatform::WindowsTask,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(map_schtasks_error(
            "/Run",
            &stderr,
            &stdout,
            out.status.code(),
        ));
    }
    Ok(())
}

/// End any running instance of the scheduled task without disabling logon startup.
pub fn stop() -> WorkspaceResult<()> {
    let task_name = resolve_task_name();
    let bin = schtasks_bin();
    let out = run_manager_command(
        &bin,
        &["/End", "/TN", &task_name],
        NativePlatform::WindowsTask,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let combined = format!("{stderr} {stdout}").to_ascii_lowercase();
        if !combined.contains("not currently running")
            && !combined.contains("cannot find the file")
            && !combined.contains("does not exist")
        {
            return Err(map_schtasks_error(
                "/End",
                &stderr,
                &stdout,
                out.status.code(),
            ));
        }
    }
    Ok(())
}

/// Disable logon startup on the scheduled task while keeping its registration intact.
pub fn disable(spec: &ServiceLaunchSpec) -> WorkspaceResult<()> {
    let _ = stop();
    let _ = register(spec, false)?;
    let task_name = resolve_task_name();
    let bin = schtasks_bin();
    let out = run_manager_command(
        &bin,
        &["/Change", "/TN", &task_name, "/DISABLE"],
        NativePlatform::WindowsTask,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if is_schtasks_unavailable(&format!("{stderr} {stdout}")) {
            return Err(map_schtasks_error(
                "/Change /DISABLE",
                &stderr,
                &stdout,
                out.status.code(),
            ));
        }
    }
    Ok(())
}

/// Stop, delete the scheduled task, and remove the persisted task XML file.
pub fn unregister(state_dir: &Path) -> WorkspaceResult<()> {
    let xml_path = task_xml_path(state_dir);
    refuse_symlink(&xml_path)?;
    let _ = stop();
    let task_name = resolve_task_name();
    let bin = schtasks_bin();
    let _ = run_manager_command(
        &bin,
        &["/Delete", "/TN", &task_name, "/F"],
        NativePlatform::WindowsTask,
    );
    match fs::remove_file(&xml_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WorkspaceError::from_io_error("Remove Windows task XML", &e)),
    }
}

/// Query Windows Task Scheduler registration, enabled state, and running status.
pub fn query_state(state_dir: &Path) -> WorkspaceResult<NativeManagerState> {
    let xml_path = task_xml_path(state_dir);
    refuse_symlink(&xml_path)?;
    let artifact_exists = xml_path.is_file();
    let task_name = resolve_task_name();
    let bin = schtasks_bin();

    let query_out = match run_manager_command(
        &bin,
        &["/Query", "/TN", &task_name, "/FO", "LIST", "/V"],
        NativePlatform::WindowsTask,
    ) {
        Ok(o) => o,
        Err(err) => {
            return Ok(NativeManagerState {
                platform: NativePlatform::WindowsTask,
                service_name: task_name,
                artifact_path: xml_path,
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

    let stderr = String::from_utf8_lossy(&query_out.stderr);
    let stdout = String::from_utf8_lossy(&query_out.stdout);
    let combined = format!("{stderr} {stdout}");
    if !query_out.status.success() {
        if is_schtasks_unavailable(&combined) {
            return Ok(NativeManagerState {
                platform: NativePlatform::WindowsTask,
                service_name: task_name,
                artifact_path: xml_path,
                artifact_exists,
                manager_available: false,
                manager_error: Some(combined.trim().to_owned()),
                registered: artifact_exists,
                enabled_at_login: false,
                running: false,
                pid: None,
                last_exit_code: None,
                raw_status: None,
            });
        }
        return Ok(NativeManagerState {
            platform: NativePlatform::WindowsTask,
            service_name: task_name,
            artifact_path: xml_path,
            artifact_exists,
            manager_available: true,
            manager_error: None,
            registered: false,
            enabled_at_login: false,
            running: false,
            pid: None,
            last_exit_code: None,
            raw_status: None,
        });
    }

    let fields = parse_schtasks_list(&stdout);
    let status = fields.get("Status").map_or("", String::as_str);
    let state_field = fields
        .get("Scheduled Task State")
        .map_or("", String::as_str);
    let running = status.eq_ignore_ascii_case("Running");
    let enabled_at_login = if state_field.is_empty() {
        !status.eq_ignore_ascii_case("Disabled")
    } else {
        state_field.eq_ignore_ascii_case("Enabled")
    };
    let last_exit_code = fields
        .get("Last Result")
        .and_then(|v| v.parse::<i32>().ok());

    Ok(NativeManagerState {
        platform: NativePlatform::WindowsTask,
        service_name: task_name,
        artifact_path: xml_path,
        artifact_exists,
        manager_available: true,
        manager_error: None,
        registered: true,
        enabled_at_login,
        running,
        pid: None,
        last_exit_code,
        raw_status: (!status.is_empty()).then(|| status.to_owned()),
    })
}

/// Parse `Key: Value` rows emitted by `schtasks /Query /FO LIST /V`.
pub fn parse_schtasks_list(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if !key.is_empty() {
                map.entry(key.to_owned())
                    .or_insert_with(|| v.trim().to_owned());
            }
        }
    }
    map
}
