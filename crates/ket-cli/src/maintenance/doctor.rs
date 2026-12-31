use crate::cli_contract::{self, OutputMode};
use ket_crypto::schema;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, TryLockError};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) fn run(root: &Path) -> Result<(), String> {
    let mode = cli_contract::output_mode();
    let mut checks: Vec<Value> = Vec::new();
    let mut emit_check = |name: &str, status: &str, detail: String| -> Result<(), String> {
        let entry = json!({
            "type": "check",
            "name": name,
            "status": status,
            "detail": detail,
        });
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
    };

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
            emit_check(name, "ok", format!("found at {}", path.display()))?;
        } else {
            if mode == OutputMode::Human {
                println!("WARN {name} missing. Install {package} and add it to PATH.");
            }
            emit_check(
                name,
                "warn",
                format!("missing. Install {package} and add it to PATH."),
            )?;
        }
    }
    let caps = ket_lang::probe_sandbox_capabilities_uncached();
    if mode == OutputMode::Human {
        isolation(&caps);
    }
    emit_check(
        "sandbox",
        if caps.full_isolation() { "ok" } else { "warn" },
        format!(
            "backend={} os={} full_isolation={}",
            caps.backend,
            caps.os,
            caps.full_isolation()
        ),
    )?;
    let dir = root.join(".ket");
    if !dir.is_dir() {
        if mode == OutputMode::Human {
            println!("No .ket store. Run ket init at the project root.");
        }
        emit_check(
            "workspace",
            "warn",
            "No .ket store. Run ket init at the project root.".into(),
        )?;
        return finalize_doctor(mode, &checks);
    }
    let lock_msg = lock_status(&dir.join("lock"));
    if mode == OutputMode::Human {
        println!("Workspace lock: {lock_msg}");
    }
    emit_check(
        "workspace_lock",
        if lock_msg.starts_with("WARN") { "warn" } else { "ok" },
        lock_msg,
    )?;
    if dir.join("keyring.json").is_file() {
        match super::maintenance::fsck(root, false, None) {
            Ok(_) => {
                if mode == OutputMode::Human {
                    println!("OK offline store and keyring verification");
                }
                emit_check(
                    "store_integrity",
                    "ok",
                    "offline store and keyring verification passed".into(),
                )?;
            }
            Err(err) => {
                if mode == OutputMode::Human {
                    println!("WARN offline store or keyring verification failed: {err}");
                }
                emit_check("store_integrity", "warn", err)?;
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
        emit_check(name, st, msg)?;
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
                emit_check("trust_anchor", "warn", msg)?;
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
                emit_check("trust_anchor", "ok", msg)?;
            }
            Err(err) => {
                if mode == OutputMode::Human {
                    println!("WARN trust_anchor: {err}");
                }
                emit_check("trust_anchor", "warn", err)?;
            }
        }
    }
    match daemon(&dir.join("daemon.json")) {
        Ok(message) => {
            if mode == OutputMode::Human {
                println!("Daemon: {message}");
            }
            emit_check("daemon", "ok", message)?;
        }
        Err(e) => {
            let msg = format!(
                "{e}. Check ket daemon status and refresh stale daemon metadata."
            );
            if mode == OutputMode::Human {
                println!("WARN daemon: {msg}");
            }
            emit_check("daemon", "warn", msg)?;
        }
    }
    finalize_doctor(mode, &checks)
}

fn finalize_doctor(mode: OutputMode, checks: &[Value]) -> Result<(), String> {
    let warnings = checks
        .iter()
        .filter(|c| c["status"].as_str() == Some("warn"))
        .count();
    match mode {
        OutputMode::Json => cli_contract::emit_json_value(&json!({
            "ok": warnings == 0,
            "warnings": warnings,
            "checks": checks,
        })),
        OutputMode::Jsonl => cli_contract::emit_jsonl_value(&json!({
            "type": "summary",
            "ok": warnings == 0,
            "warnings": warnings,
        })),
        OutputMode::Human | OutputMode::Quiet => Ok(()),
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
