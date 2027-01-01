use crate::cli_contract::{self, OutputMode};
use crate::service::inspect_service_diagnostics;
use ket_crypto::schema;
use ket_daemon::service_ipc::ServiceModePolicy;
use ket_daemon::user_service::RegistrationHealth;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File, TryLockError};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) fn run(root: &Path) -> Result<(), String> {
    let mode = cli_contract::output_mode();
    let mut checks: Vec<Value> = Vec::new();

    for (name, package) in [
        ("tsc", "TypeScript"),
        ("cargo", "Rust via rustup"),
        ("python3", "Python 3"),
        ("git", "Git"),
    ] {
        if let Some(path) = tool(root, name) {
            if mode == OutputMode::Human {
                println!("OK {name} found at {}", path.display());
            }
            push_check(mode, &mut checks, name, "ok", &format!("found at {}", path.display()), None)?;
        } else {
            if mode == OutputMode::Human {
                println!("WARN {name} missing. Install {package} and add it to PATH.");
            }
            push_check(
                mode,
                &mut checks,
                name,
                "warn",
                &format!("missing. Install {package} and add it to PATH."),
                None,
            )?;
        }
    }
    let caps = ket_lang::probe_sandbox_capabilities_uncached();
    if mode == OutputMode::Human {
        isolation(&caps);
    }
    push_check(
        mode,
        &mut checks,
        "sandbox",
        if caps.full_isolation() { "ok" } else { "warn" },
        &format!(
            "backend={} os={} full_isolation={}",
            caps.backend,
            caps.os,
            caps.full_isolation()
        ),
        None,
    )?;
    let dir = root.join(".ket");
    emit_service_and_execution_checks(mode, &dir, &caps, &mut checks)?;
    if !dir.is_dir() {
        if mode == OutputMode::Human {
            println!("No .ket store. Run ket init at the project root.");
        }
        push_check(
            mode,
            &mut checks,
            "workspace",
            "warn",
            "No .ket store. Run ket init at the project root.",
            None,
        )?;
        return finalize_doctor(mode, &checks);
    }
    let lock_msg = lock_status(&dir.join("lock"));
    if mode == OutputMode::Human {
        println!("Workspace lock: {lock_msg}");
    }
    push_check(
        mode,
        &mut checks,
        "workspace_lock",
        if lock_msg.starts_with("WARN") { "warn" } else { "ok" },
        &lock_msg,
        None,
    )?;
    if dir.join("keyring.json").is_file() {
        match super::maintenance::fsck(root, false, None) {
            Ok(_) => {
                if mode == OutputMode::Human {
                    println!("OK offline store and keyring verification");
                }
                push_check(
                    mode,
                    &mut checks,
                    "store_integrity",
                    "ok",
                    "offline store and keyring verification passed",
                    None,
                )?;
            }
            Err(err) => {
                if mode == OutputMode::Human {
                    println!("WARN offline store or keyring verification failed: {err}");
                }
                push_check(mode, &mut checks, "store_integrity", "warn", &err, None)?;
            }
        }
    }
    for name in ["signer-key.json", "lms-release-key.json"] {
        let path = key_path(root, name);
        let (st, msg) = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let perms = key_permissions(&path, &meta);
                (if perms.starts_with("WARN") { "warn" } else { "ok" }, perms)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                "info",
                "no local key. Check your signing key configuration before signing.".into(),
            ),
            _ => (
                "warn",
                "WARN cannot inspect regular file. Check access and remove any symlink.".into(),
            ),
        };
        if mode == OutputMode::Human {
            if msg.starts_with("WARN") {
                println!("WARN {name}: {}", msg.trim_start_matches("WARN "));
            } else {
                println!("{name}: {msg}");
            }
        }
        push_check(mode, &mut checks, name, st, &msg, None)?;
    }
    if dir.join("config.json").is_file() {
        match super::maintenance::inspect_workspace_trust(root, None) {
            Ok(report) if report.requires_reapproval => {
                let msg = format!(
                    "status={} remotes={} externalPlugins={}; run `ket trust inspect` then `ket trust reanchor` before opening the live workspace.",
                    report.trust_anchor_status.as_str(),
                    report.remotes.len(),
                    report.external_plugins.len(),
                );
                if mode == OutputMode::Human {
                    println!("WARN trust_anchor: {msg}");
                }
                push_check(mode, &mut checks, "trust_anchor", "warn", &msg, None)?;
            }
            Ok(report) => {
                let msg = format!(
                    "status={} remotes={} externalPlugins={}",
                    report.trust_anchor_status.as_str(),
                    report.remotes.len(),
                    report.external_plugins.len(),
                );
                if mode == OutputMode::Human {
                    println!("OK trust_anchor: {msg}");
                }
                push_check(mode, &mut checks, "trust_anchor", "ok", &msg, None)?;
            }
            Err(err) => {
                if mode == OutputMode::Human {
                    println!("WARN trust_anchor: {err}");
                }
                push_check(mode, &mut checks, "trust_anchor", "warn", &err, None)?;
            }
        }
    }
    match daemon(&dir.join("daemon.json")) {
        Ok(message) => {
            if mode == OutputMode::Human {
                println!("Daemon: {message}");
            }
            push_check(mode, &mut checks, "daemon", "ok", &message, None)?;
        }
        Err(e) => {
            let msg = format!(
                "{e}. Check ket daemon status and refresh stale daemon metadata."
            );
            if mode == OutputMode::Human {
                println!("WARN daemon: {msg}");
            }
            push_check(mode, &mut checks, "daemon", "warn", &msg, None)?;
        }
    }
    finalize_doctor(mode, &checks)
}

fn push_check(
    mode: OutputMode,
    checks: &mut Vec<Value>,
    name: &str,
    status: &str,
    detail: &str,
    extra: Option<Value>,
) -> Result<(), String> {
    let mut entry = json!({
        "type": "check",
        "name": name,
        "status": status,
        "detail": detail,
    });
    if let (Some(obj), Some(extra_val)) = (entry.as_object_mut(), extra) {
        obj.insert("details".to_owned(), extra_val);
    }
    match mode {
        OutputMode::Jsonl => cli_contract::emit_jsonl_value(&entry)?,
        OutputMode::Json => checks.push(entry),
        OutputMode::Quiet => {
            if status == "warn" {
                println!("WARN {name}: {detail}");
            }
        }
        OutputMode::Human => {}
    }
    Ok(())
}

fn emit_service_and_execution_checks(
    mode: OutputMode,
    ket_dir: &Path,
    caps: &ket_lang::SandboxCapabilities,
    checks: &mut Vec<Value>,
) -> Result<(), String> {
    let mut push = |name: &str, status: &str, detail: &str, extra: Option<Value>| -> Result<(), String> {
        push_check(mode, checks, name, status, detail, extra)
    };

    let service_diag = inspect_service_diagnostics(None);
    match service_diag {
        Ok(diag) => {
            let mode_detail = format!(
                "mode={} (required landing verification is synchronous)",
                diag.execution_mode
            );
            if mode == OutputMode::Human {
                println!("Execution mode: {mode_detail}");
            }
            push(
                "execution_mode",
                "ok",
                &mode_detail,
                Some(json!({
                    "executionMode": diag.execution_mode,
                    "serviceEnabled": diag.mode == ServiceModePolicy::Enabled,
                })),
            )?;

            let service_warn = !diag.version_compatible
                || matches!(diag.registration_health, RegistrationHealth::Partial { .. })
                || (diag.mode == ServiceModePolicy::Enabled
                    && (!diag.running || diag.crash_detected || diag.intentionally_stopped));
            let service_status = if service_warn { "warn" } else { "ok" };
            let mut service_detail = format!(
                "registered={} enabled_at_login={} running={} health={} platform={} ket={} ket-daemon={}",
                diag.registered,
                diag.enabled_at_login,
                diag.running,
                diag.health,
                diag.platform,
                diag.client_version,
                diag.daemon_version.as_deref().unwrap_or("none")
            );
            if let Some(ref compat_err) = diag.compatibility_error {
                let _ = write!(service_detail, " ({compat_err})");
            }
            if mode == OutputMode::Human {
                if service_warn {
                    println!("WARN service_state: {service_detail}");
                    for step in &diag.next_steps {
                        println!("  next: {step}");
                    }
                } else {
                    println!("Service state: {service_detail}");
                }
            }
            push(
                "service_state",
                service_status,
                &service_detail,
                Some(json!({
                    "registered": diag.registered,
                    "registrationHealth": diag.registration_health,
                    "enabledAtLogin": diag.enabled_at_login,
                    "running": diag.running,
                    "health": diag.health,
                    "intentionallyStopped": diag.intentionally_stopped,
                    "crashDetected": diag.crash_detected,
                    "platform": diag.platform,
                    "serviceName": diag.service_name,
                    "clientVersion": diag.client_version,
                    "daemonVersion": diag.daemon_version,
                    "versionCompatible": diag.version_compatible,
                    "nextSteps": diag.next_steps,
                })),
            )?;

            if let Some(ref res) = diag.resource_use {
                let cache_state = match res.aggregate_cache_limit_bytes {
                    Some(limit) => format!(
                        "shared_cache={}/{}B",
                        res.scoped_cache_bytes, limit
                    ),
                    None => format!("shared_cache={}B (unbounded)", res.scoped_cache_bytes),
                };
                let mem_detail = res.process_rss_bytes.map_or_else(
                    || format!("attributed_live_bytes={}", res.attributed_live_bytes),
                    |rss| {
                        format!(
                            "attributed_live_bytes={} process_rss_bytes={rss}",
                            res.attributed_live_bytes
                        )
                    },
                );
                let res_detail = format!(
                    "{cache_state} active_workspaces={} (registered={}, cold={}) connected_agents={} {mem_detail}",
                    res.resident_workspaces,
                    res.registered_workspaces,
                    res.cold_workspaces,
                    res.connected_agents,
                );
                if mode == OutputMode::Human {
                    println!("Service resources: {res_detail}");
                }
                push(
                    "service_resources",
                    "ok",
                    &res_detail,
                    Some(json!({
                        "sharedCacheState": {
                            "scopedCacheBytes": res.scoped_cache_bytes,
                            "aggregateCacheLimitBytes": res.aggregate_cache_limit_bytes,
                        },
                        "activeWorkspaceCount": res.resident_workspaces,
                        "registeredWorkspaceCount": res.registered_workspaces,
                        "coldWorkspaceCount": res.cold_workspaces,
                        "connectedAgents": res.connected_agents,
                        "activeSessions": res.active_sessions,
                        "memoryUse": {
                            "attributedLiveBytes": res.attributed_live_bytes,
                            "processRssBytes": res.process_rss_bytes,
                        },
                    })),
                )?;
            }
        }
        Err(err) => {
            if mode == OutputMode::Human {
                println!("WARN service_state: {err}");
            }
            push("service_state", "warn", &err, None)?;
        }
    }

    let verif_detail = format!(
        "synchronous (required landing verification is synchronous in standalone and service modes; sandbox_full_isolation={})",
        caps.full_isolation()
    );
    if mode == OutputMode::Human {
        println!("Verification mode: {verif_detail}");
    }
    push(
        "verification_mode",
        "ok",
        &verif_detail,
        Some(json!({
            "landingVerification": "synchronous",
            "sandboxFullIsolation": caps.full_isolation(),
        })),
    )?;

    let configured_remotes = count_configured_remotes(ket_dir);
    let (bg_offline, enrolled_for_repo) = load_repo_background_sync_enrollments(ket_dir);
    let enabled_enrollments: Vec<_> = enrolled_for_repo
        .iter()
        .filter(|e| e.enabled)
        .collect();
    let bg_enabled = !enabled_enrollments.is_empty();
    let sync_detail = if bg_enabled {
        let remotes_summary: Vec<String> = enabled_enrollments
            .iter()
            .map(|e| format!("{}({:?})", e.remote_name, e.state))
            .collect();
        format!(
            "enabled (opt-in enrolled_remotes=[{}]; offline={bg_offline}; configured_remotes={configured_remotes})",
            remotes_summary.join(", ")
        )
    } else {
        format!(
            "disabled (explicit opt-in per repository; service installation does not opt repositories into remote sync; configured_remotes={configured_remotes})"
        )
    };
    if mode == OutputMode::Human {
        println!("Background sync: {sync_detail}");
    }
    push(
        "background_sync",
        "ok",
        &sync_detail,
        Some(json!({
            "backgroundSyncEnabled": bg_enabled,
            "optInPerRepository": true,
            "offline": bg_offline,
            "configuredRemotes": configured_remotes,
            "enrolledCount": enabled_enrollments.len(),
            "enrollments": enrolled_for_repo,
        })),
    )?;

    let (warmup_paused, warmup_entry) = load_repo_speculative_warmup_entry(ket_dir);
    let warmup_enabled = warmup_entry.as_ref().is_some_and(|e| e.enabled);
    let warmup_detail = if let Some(entry) = warmup_entry.as_ref().filter(|e| e.enabled) {
        format!(
            "enabled (state={:?}; paused={warmup_paused}; warm_caches={}; speculative_verify={}; allow_project_runners={})",
            entry.state,
            entry.policy.warm_caches,
            entry.policy.speculative_verify,
            entry.policy.allow_project_runners
        )
    } else {
        "disabled (explicit opt-in per workspace; lazy discovery never enables warmup)".to_string()
    };
    if mode == OutputMode::Human {
        println!("Speculative warmup: {warmup_detail}");
    }
    push(
        "speculative_warmup",
        "ok",
        &warmup_detail,
        Some(json!({
            "speculativeWarmupEnabled": warmup_enabled,
            "optInPerWorkspace": true,
            "paused": warmup_paused,
            "workspace": warmup_entry,
        })),
    )?;
    Ok(())
}

fn load_repo_speculative_warmup_entry(
    ket_dir: &Path,
) -> (
    bool,
    Option<ket_daemon::user_service::WarmupWorkspaceStatusEntry>,
) {
    let Ok(state_dir) = ket_daemon::user_service::default_user_service_state_dir() else {
        return (false, None);
    };
    let Ok(persisted) = ket_daemon::user_service::load_speculative_warmup_state(&state_dir) else {
        return (false, None);
    };
    let repo_root = ket_dir
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .or_else(|| ket_dir.parent().map(Path::to_path_buf));
    let Some(repo_root) = repo_root else {
        return (persisted.limits.paused, None);
    };
    let entry = persisted
        .enrollments
        .values()
        .find(|rec| rec.store_root == repo_root)
        .map(ket_daemon::user_service::WarmupWorkspaceStatusEntry::from_record);
    (persisted.limits.paused, entry)
}

fn load_repo_background_sync_enrollments(
    ket_dir: &Path,
) -> (bool, Vec<ket_daemon::user_service::BackgroundSyncStatusEntry>) {
    let Ok(state_dir) = ket_daemon::user_service::default_user_service_state_dir() else {
        return (false, Vec::new());
    };
    let Ok(persisted) = ket_daemon::user_service::load_background_sync_state(&state_dir) else {
        return (false, Vec::new());
    };
    let repo_root = ket_dir
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .or_else(|| ket_dir.parent().map(Path::to_path_buf));
    let Some(repo_root) = repo_root else {
        return (persisted.offline, Vec::new());
    };
    let entries = persisted
        .enrollments
        .values()
        .filter(|rec| rec.store_root == repo_root)
        .map(ket_daemon::user_service::BackgroundSyncStatusEntry::from_record)
        .collect();
    (persisted.offline, entries)
}

fn count_configured_remotes(ket_dir: &Path) -> usize {
    let config_path = ket_dir.join("config.json");
    let Ok(raw) = fs::read(&config_path) else {
        return 0;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return 0;
    };
    val.get("remotes")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len)
}

fn finalize_doctor(mode: OutputMode, checks: &[Value]) -> Result<(), String> {
    let warnings = checks
        .iter()
        .filter(|c| c["status"].as_str() == Some("warn"))
        .count();
    let diag_opts = cli_contract::diagnostic_options();
    let (exp, diag) = if diag_opts.is_disabled() {
        (None, None)
    } else {
        cli_contract::build_doctor_explanation_and_diagnostics(warnings, checks.len(), 0.0)
    };
    match mode {
        OutputMode::Json => {
            let mut doc = json!({
                "ok": warnings == 0,
                "warnings": warnings,
                "checks": checks,
            });
            cli_contract::attach_json_diagnostics_and_explanation(
                &mut doc,
                exp.as_ref(),
                diag.as_ref(),
            );
            cli_contract::emit_json_value(&doc)
        }
        OutputMode::Jsonl => {
            cli_contract::emit_jsonl_value(&json!({
                "type": "summary",
                "ok": warnings == 0,
                "warnings": warnings,
            }))?;
            if let Some(ref e) = exp {
                cli_contract::emit_jsonl_explanation(e)?;
            }
            if let Some(ref d) = diag {
                cli_contract::emit_jsonl_diagnostics(d)?;
            }
            Ok(())
        }
        OutputMode::Human | OutputMode::Quiet => {
            if let Some(ref e) = exp {
                cli_contract::emit_human_explanation(e, false);
            }
            if let Some(ref d) = diag {
                cli_contract::emit_human_diagnostics(d);
            }
            Ok(())
        }
    }
}

fn configured_key_id(root: &Path) -> Option<String> {
    let raw = fs::read(root.join(".ket/config.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let id = value.get("keyId")?.as_str()?;
    ((16..=64).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| id.to_string())
}

fn key_path(root: &Path, name: &str) -> PathBuf {
    if name == "signer-key.json" {
        if let Some(path) = std::env::var_os("KET_SIGNING_KEY") {
            return path.into();
        }
    }
    let candidates: &[&str] = if name == "signer-key.json" {
        &["signer-key.json", "human-key.json"]
    } else {
        &[name]
    };
    let home = std::env::var_os("KET_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|p| p.join(".ket")));
    if let (Some(home), Ok(path)) = (home, root.canonicalize()) {
        let id = configured_key_id(root)
            .unwrap_or_else(|| hex::encode(Sha256::digest(path.as_os_str().as_encoded_bytes())));
        for cand in candidates {
            let key = home.join("keys").join(&id).join(cand);
            if key.exists() {
                return key;
            }
        }
    }
    for cand in candidates {
        let key = root.join(".ket").join(cand);
        if key.exists() {
            return key;
        }
    }
    root.join(".ket").join(name)
}

fn tool(root: &Path, name: &str) -> Option<PathBuf> {
    let setting = match name {
        "tsc" => "KET_TSC_CMD",
        "python3" => "KET_PYTHON_CMD",
        _ => return executable(name),
    };
    if let Ok(command) = std::env::var(setting) {
        let command = command.trim();
        if !command.is_empty() {
            let path = Path::new(command);
            return if path.components().count() > 1 {
                path.is_file().then(|| path.to_owned())
            } else {
                executable(command)
            };
        }
    }
    if name == "tsc" {
        let compiler = root.join("node_modules/typescript/bin/tsc");
        if compiler.is_file() && executable("node").is_some() {
            return Some(compiler);
        }
    } else {
        for rel in [
            ".venv/Scripts/python.exe",
            ".venv/bin/python",
            ".venv/bin/python3",
        ] {
            let interpreter = root.join(rel);
            if interpreter.is_file() {
                return Some(interpreter);
            }
        }
    }
    #[cfg(windows)]
    if name == "python3" {
        return executable(name).or_else(|| executable("python"));
    }
    executable(name)
}

fn executable(name: &str) -> Option<PathBuf> {
    let extensions: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&std::env::var_os("PATH")?) {
        for ext in extensions {
            let path = dir.join(format!("{name}{ext}"));
            if let Ok(metadata) = path.metadata() {
                #[cfg(windows)]
                if metadata.len() == 0 && dir.ends_with("Microsoft/WindowsApps") {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
                if metadata.is_file() {
                    return Some(path);
                }
            }
        }
    }
    None
}

fn isolation(caps: &ket_lang::SandboxCapabilities) {
    let status = |ok: bool| if ok { "available" } else { "unavailable" };
    println!(
        "Witness sandbox backend: {} (os={}, full_isolation={})",
        caps.backend,
        caps.os,
        caps.full_isolation()
    );
    println!(
        "  sandbox primitives: network={}, filesystem={}, resource_limits={}, kill_on_close={}",
        status(caps.network_isolation),
        status(caps.filesystem_isolation),
        status(caps.resource_limits),
        status(caps.kill_on_close),
    );
    for detail in &caps.details {
        println!("  sandbox detail: {detail}");
    }
    if !caps.full_isolation() {
        println!(
            "WARN OS witness sandbox is incomplete and will fail closed by default. \
             Enable OS isolation primitives or explicitly pass --unsafe-unsandboxed-witnesses \
             (or {}=1).",
            ket_lang::UNSAFE_UNSANDBOXED_ENV
        );
    }
}

fn lock_status(path: &Path) -> String {
    if path.is_symlink() {
        return "WARN symlink. Check the workspace path.".into();
    }
    let file = match File::options().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) && File::open(path).is_ok() =>
        {
            return "read-only (inspection mode)".into();
        }
        Err(e) => return format!("WARN {e}. Check .ket/lock and workspace permissions."),
    };
    match file.try_lock() {
        Ok(()) => "available (the persistent lock file is normal)".into(),
        Err(TryLockError::WouldBlock) => {
            "busy. Wait for the active writer. Do not delete .ket/lock.".into()
        }
        Err(TryLockError::Error(e)) => format!("WARN {e}. Check filesystem lock support."),
    }
}

#[cfg(unix)]
fn key_permissions(path: &Path, meta: &fs::Metadata) -> String {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        format!(
            "WARN mode {mode:o} allows group/other access. Run chmod 600 on {}",
            path.display()
        )
    } else {
        format!("owner only (mode {mode:o})")
    }
}

#[cfg(windows)]
fn key_permissions(path: &Path, _meta: &fs::Metadata) -> String {
    let Some(system) = std::env::var_os("SystemRoot") else {
        return "WARN inspect ACL manually".into();
    };
    let ps = Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = r"
        $ErrorActionPreference='Stop'
        $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl=Get-Acl -LiteralPath $env:KET_DOCTOR_KEY_PATH
        $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
        foreach ($r in $rules) {
            if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin @($me,'S-1-5-18','S-1-5-32-544')) {exit 2}
        }
        exit 0";
    match std::process::Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("KET_DOCTOR_KEY_PATH", path)
        .output()
        .ok()
        .and_then(|o| o.status.code())
    {
        Some(0) => "ACL restricted to current user, administrators and SYSTEM".into(),
        Some(2) => "WARN broad ACL. Restrict key access in Properties > Security.".into(),
        _ => "WARN unable to inspect ACL. Check Properties > Security.".into(),
    }
}

fn daemon(path: &Path) -> Result<String, String> {
    let advertised = path.try_exists().map_err(|e| e.to_string())?;
    let lock = path.with_file_name("daemon.lock");
    if lock.try_exists().map_err(|e| e.to_string())? {
        let file = File::options()
            .read(true)
            .write(true)
            .open(lock)
            .map_err(|e| e.to_string())?;
        match file.try_lock() {
            Ok(()) if advertised => {
                return Err("stale daemon registration, daemon.lock is free".into())
            }
            Ok(()) => return Ok("no active registration. Run ket daemon start if needed.".into()),
            Err(TryLockError::WouldBlock) if !advertised => {
                return Err("daemon.lock is busy but daemon.json is missing".into())
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(e.to_string()),
        }
    }
    let addr = if advertised {
        let info: serde_json::Value = schema::read(path)?;
        let url = ["addr", "url", "address", "baseUrl"]
            .iter()
            .find_map(|k| info[*k].as_str());
        if let Some(url) = url {
            url.trim_start_matches("http://")
                .trim_end_matches('/')
                .parse::<SocketAddr>()
                .map_err(|_| "invalid daemon address")?
        } else {
            let port = info["port"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("missing daemon address")?;
            SocketAddr::from(([127, 0, 0, 1], port))
        }
    } else {
        return Ok("no active registration. Run ket daemon start if needed.".into());
    };
    if !addr.ip().is_loopback() {
        return Err("refusing non-loopback address".into());
    }
    let limit = Duration::from_millis(500);
    let mut stream =
        match TcpStream::connect_timeout(&addr, limit) {
            Ok(stream) => stream,
            Err(e) => {
                return Err(format!(
                    "stale registration or unreachable listener at {addr}: {e}"
                ))
            }
        };
    stream
        .set_read_timeout(Some(limit))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(limit))
        .map_err(|e| e.to_string())?;
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    write!(stream,"POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).map_err(|e|e.to_string())?;
    let mut response = String::new();
    stream
        .take(16384)
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    if response.contains("\"ket-rust\"") {
        Ok(format!("Ket responding at {addr}"))
    } else if response.starts_with("HTTP/1.1 401") || response.starts_with("HTTP/1.1 403") {
        Ok(format!(
            "listener at {addr} requires authentication. Check daemon credentials."
        ))
    } else {
        Err(format!("unrecognized response at {addr}"))
    }
}
