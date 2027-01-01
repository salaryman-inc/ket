//! Per-user isolated service state directory resolution and filesystem guards.

use crate::{WorkspaceError, WorkspaceResult};
use ket_core::{RedactionRegistry, REDACTED_SECRET_MARKER};
use ket_crypto::persistence::ensure_directory;
use ket_workspace_host::is_ket_store_dir;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Current Ket workspace `.ket/config.json` storage schema version supported by this build.
pub const WORKSPACE_STORAGE_SCHEMA_VERSION: u32 = 1;

/// Disposable non-authoritative store routing cache stored inside the per-user state dir.
pub const SERVICE_REGISTRY_FILE: &str = "registry.json";

/// Authenticated per-user control endpoint descriptor (`0600`).
pub const SERVICE_CONTROL_FILE: &str = "control.json";

/// Persisted native OS service registration metadata (`0600`).
pub const SERVICE_REGISTRATION_FILE: &str = "registration.json";

/// Level 2 OS advisory lock serializing simultaneous service launches for the same user.
pub const SERVICE_START_LOCK_FILE: &str = "service.start.lock";

/// Level 2 OS advisory lock serializing concurrent lifecycle commands (`install`/`enable`/`disable`/`stop`/`restart`/`uninstall`).
pub const SERVICE_LIFECYCLE_LOCK_FILE: &str = "lifecycle.lock";

/// Private background service log file (`0600`).
pub const SERVICE_LOG_FILE: &str = "service.log";

/// Persisted explicit background `KetKeep` synchronization enrollments and cursors (`0600`).
pub const SERVICE_BACKGROUND_SYNC_FILE: &str = "background-sync.json";
/// Persisted explicit opt-in speculative verification and cache warming preferences (`0600`).
pub const SERVICE_SPECULATIVE_WARMUP_FILE: &str = "speculative-warmup.json";
/// Persisted structural verification job leases (`0600`) for crash/restart recovery (`#413`).
pub const SERVICE_VERIFICATION_LEASES_FILE: &str = "verification-leases.json";

/// Resolve the per-user service state directory from environment overrides or user home.
///
/// Priority:
/// 1. `KET_SERVICE_STATE_DIR` (explicit absolute path for multi-user isolation or testing)
/// 2. `KET_HOME/service` (when `KET_HOME` is an absolute path)
/// 3. `$HOME/.ket/service` (or `$USERPROFILE/.ket/service` on Windows)
pub fn resolve_user_service_state_dir(
    env_get: impl Fn(&str) -> Option<String>,
) -> WorkspaceResult<PathBuf> {
    if let Some(explicit) = env_get("KET_SERVICE_STATE_DIR").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(explicit);
        if !p.is_absolute() {
            return Err(WorkspaceError::invalid_invocation(
                "KET_SERVICE_STATE_DIR must be an absolute path",
            ));
        }
        return Ok(p);
    }
    if let Some(ket_home) = env_get("KET_HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(ket_home);
        if !p.is_absolute() {
            return Err(WorkspaceError::invalid_invocation(
                "KET_HOME must be an absolute path",
            ));
        }
        return Ok(p.join("service"));
    }
    let home = env_get("HOME")
        .or_else(|| env_get("USERPROFILE"))
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            WorkspaceError::invalid_invocation(
                "Cannot determine per-user service state directory; set KET_SERVICE_STATE_DIR, KET_HOME, or HOME to an absolute path",
            )
        })?;
    Ok(home.join(".ket").join("service"))
}

/// Resolve the per-user service state directory from the current process environment.
pub fn default_user_service_state_dir() -> WorkspaceResult<PathBuf> {
    resolve_user_service_state_dir(|k| std::env::var(k).ok())
}

/// Refuse symlinks at `path` (missing paths are allowed).
pub fn refuse_symlink(path: &Path) -> WorkspaceResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(WorkspaceError::integrity_error(format!(
            "Refusing to access symlinked service path {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WorkspaceError::from_io_error("Stat service path", &e)),
    }
}

/// Create and verify `state_dir` as a user-private (`0700` on Unix), non-symlink directory
/// strictly outside any initialized `.ket/` repository store.
pub fn ensure_private_state_dir(state_dir: &Path) -> WorkspaceResult<()> {
    if !state_dir.is_absolute() {
        return Err(WorkspaceError::invalid_invocation(
            "Per-user service state directory must be an absolute path",
        ));
    }
    refuse_symlink(state_dir)?;
    for ancestor in state_dir.ancestors() {
        if is_ket_store_dir(ancestor) {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Per-user service state directory {} must not reside inside Ket repository {}",
                state_dir.display(),
                ancestor.display()
            )));
        }
    }
    ensure_directory(state_dir).map_err(WorkspaceError::from_legacy_message)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            WorkspaceError::from_io_error("Restrict service state dir permissions", &e)
        })?;
    }
    Ok(())
}

/// Verify that a private state file on Unix is not group- or world-accessible and not a symlink.
pub fn verify_private_file(path: &Path) -> WorkspaceResult<()> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| WorkspaceError::from_io_error("Inspect private service file", &e))?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(WorkspaceError::integrity_error(format!(
            "Refusing non-regular or symlinked service file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(WorkspaceError::permission_denied(format!(
                "Service state file {} has overly permissive mode; expected 0600",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Inspect the current process resident set size in bytes when supported by the OS.
pub fn current_process_rss_bytes() -> Option<u64> {
    process_rss_bytes(std::process::id())
}

/// Inspect resident set size in bytes for `pid` without using unsafe code.
#[allow(clippy::missing_const_for_fn)]
pub fn process_rss_bytes(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return Some(kb.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let kb = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .ok()?;
        Some(kb.saturating_mul(1024))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

const SERVICE_LOG_SECRET_KEYS: &[&str] = &[
    "controlsecrethex",
    "sharedsecrethex",
    "privatekeyb64",
    "private_key_b64",
    "x-ket-control-mac",
    "x-ket-ipc-client-mac",
    "x-ket-ipc-server-mac",
    "authorization",
    "bearer",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "session_key",
];

const SERVICE_SENSITIVE_ENV_VARS: &[&str] = &[
    "KET_SERVER_ADMIN_TOKEN",
    "KET_REMOTE_TOKEN",
    "KET_OIDC_TOKEN",
    "KET_DAEMON_TOKEN",
    "KET_WEBHOOK_SECRET",
    "KET_RELEASE_SIGNING_TOKEN",
];

/// Redact credentials, service IPC/control secrets, private keys, and sensitive environment
/// tokens from service diagnostic logs.
pub fn redact_service_log_text(raw: &str, state_dir: Option<&Path>) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut registry = RedactionRegistry::new();
    for var in SERVICE_SENSITIVE_ENV_VARS {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.len() >= 4 {
                registry.register_secret_str(trimmed);
            }
        }
    }
    if let Some(dir) = state_dir {
        for (file, field) in [
            ("service.json", "sharedSecretHex"),
            (SERVICE_CONTROL_FILE, "controlSecretHex"),
        ] {
            if let Ok(bytes) = fs::read(dir.join(file)) {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if let Some(secret) = val.get(field).and_then(serde_json::Value::as_str) {
                        if secret.len() >= 8 {
                            registry.register_secret_str(secret);
                        }
                    }
                }
            }
        }
    }
    let pass1 = registry.redact_text(raw);
    let mut out = String::with_capacity(pass1.len());
    for (idx, line) in pass1.split_inclusive('\n').enumerate() {
        let _ = idx;
        let (body, newline) = match line.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (line, ""),
        };
        out.push_str(&redact_service_log_line(body));
        out.push_str(newline);
    }
    out
}

fn redact_service_log_line(line: &str) -> String {
    let mut result = line.to_owned();
    let lower = result.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return REDACTED_SECRET_MARKER.to_owned();
    }
    result = redact_auth_scheme(&result, "bearer");
    result = redact_auth_scheme(&result, "basic");
    for key in SERVICE_LOG_SECRET_KEYS {
        result = redact_json_field(&result, key);
        result = redact_kv_field(&result, key);
    }
    result
}

fn redact_auth_scheme(input: &str, scheme_lower: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(scheme_lower) {
        let start = cursor + rel;
        let boundary_before = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        let after = start + scheme_lower.len();
        if !boundary_before || after >= bytes.len() || !matches!(bytes[after], b' ' | b'\t') {
            out.push_str(&input[cursor..after]);
            cursor = after;
            continue;
        }
        out.push_str(&input[cursor..after]);
        let rest = &input[after..];
        let ws_len = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        out.push_str(&rest[..ws_len]);
        let val_slice = &rest[ws_len..];
        if val_slice.is_empty() || val_slice.starts_with(REDACTED_SECRET_MARKER) {
            cursor = after + ws_len;
            continue;
        }
        let token_len = val_slice
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | ']' | '}'))
            .unwrap_or(val_slice.len());
        if token_len == 0 {
            cursor = after + ws_len;
            continue;
        }
        out.push_str(REDACTED_SECRET_MARKER);
        cursor = after + ws_len + token_len;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_json_field(input: &str, key_lower: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let needle = format!("\"{key_lower}\"");
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&needle) {
        let start = cursor + rel;
        let after_key = start + needle.len();
        out.push_str(&input[cursor..after_key]);
        let rest = &input[after_key..];
        let trimmed_ws = rest.trim_start_matches([' ', '\t']);
        let ws_len = rest.len() - trimmed_ws.len();
        if let Some(after_colon) = trimmed_ws.strip_prefix(':') {
            let after_colon_ws = after_colon.trim_start_matches([' ', '\t']);
            let colon_ws_len = after_colon.len() - after_colon_ws.len();
            if let Some(val_rest) = after_colon_ws.strip_prefix('"') {
                if let Some(end_quote) = find_unescaped_quote(val_rest) {
                    out.push_str(&rest[..ws_len + 1 + colon_ws_len]);
                    out.push('"');
                    out.push_str(REDACTED_SECRET_MARKER);
                    out.push('"');
                    cursor = after_key + ws_len + 1 + colon_ws_len + 1 + end_quote + 1;
                    continue;
                }
            }
        }
        cursor = after_key;
    }
    out.push_str(&input[cursor..]);
    out
}

fn find_unescaped_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some(idx);
        }
    }
    None
}

fn redact_kv_field(input: &str, key_lower: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(key_lower) {
        let start = cursor + rel;
        let boundary_before = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'
            );
        let after_key = start + key_lower.len();
        if !boundary_before || after_key >= bytes.len() {
            out.push_str(&input[cursor..after_key]);
            cursor = after_key;
            continue;
        }
        let sep = bytes[after_key];
        if sep != b'=' && sep != b':' {
            out.push_str(&input[cursor..after_key]);
            cursor = after_key;
            continue;
        }
        out.push_str(&input[cursor..=after_key]);
        let rest = &input[after_key + 1..];
        let leading_ws = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        out.push_str(&rest[..leading_ws]);
        let val_slice = &rest[leading_ws..];
        if val_slice.is_empty() || val_slice.starts_with(REDACTED_SECRET_MARKER) {
            cursor = after_key + 1 + leading_ws;
            continue;
        }
        if let Some(quoted) = val_slice.strip_prefix('"') {
            if let Some(end_q) = find_unescaped_quote(quoted) {
                out.push('"');
                out.push_str(REDACTED_SECRET_MARKER);
                out.push('"');
                cursor = after_key + 1 + leading_ws + 1 + end_q + 1;
                continue;
            }
        }
        let token_len = val_slice
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '&' | ')' | ']' | '}'))
            .unwrap_or(val_slice.len());
        if token_len == 0 {
            cursor = after_key + 1 + leading_ws;
            continue;
        }
        out.push_str(REDACTED_SECRET_MARKER);
        cursor = after_key + 1 + leading_ws + token_len;
    }
    out.push_str(&input[cursor..]);
    out
}

/// Redact private keys, IPC/control shared secrets, and bearer tokens from diagnostic text
/// such as `ket service logs` output before presenting it to users or tools.
pub fn redact_diagnostic_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_pem_private_key = false;
    for (idx, line) in raw.split_inclusive('\n').enumerate() {
        let _ = idx;
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            in_pem_private_key = true;
            out.push_str("[REDACTED PRIVATE KEY]\n");
            continue;
        }
        if in_pem_private_key {
            if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                in_pem_private_key = false;
            }
            continue;
        }
        let redacted_line = redact_line_secrets(line);
        out.push_str(&redacted_line);
    }
    out
}

fn redact_line_secrets(line: &str) -> String {
    const JSON_SECRET_KEYS: &[&str] = &[
        "privateKeyB64",
        "private_key_b64",
        "sharedSecretHex",
        "shared_secret_hex",
        "controlSecretHex",
        "control_secret_hex",
        "sessionMac",
        "bearerToken",
        "bearer_token",
        "clientSecret",
        "client_secret",
        "password",
    ];
    let mut current = line.to_owned();
    for key in JSON_SECRET_KEYS {
        current = redact_json_key_values(&current, key);
    }
    redact_bearer_tokens(&current)
}

fn redact_json_key_values(input: &str, key: &str) -> String {
    let needle = format!("\"{key}\"");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(&needle) {
        let after_key_end = pos + needle.len();
        out.push_str(&rest[..after_key_end]);
        let tail = &rest[after_key_end..];
        let trimmed_ws = tail.trim_start_matches([' ', '\t']);
        if let Some(after_colon) = trimmed_ws.strip_prefix(':') {
            let ws_before_colon = &tail[..tail.len() - trimmed_ws.len()];
            out.push_str(ws_before_colon);
            out.push(':');
            let after_colon_trim = after_colon.trim_start_matches([' ', '\t']);
            let ws_after_colon = &after_colon[..after_colon.len() - after_colon_trim.len()];
            out.push_str(ws_after_colon);
            if let Some(quoted) = after_colon_trim.strip_prefix('"') {
                let mut escaped = false;
                let mut end_idx = None;
                for (i, ch) in quoted.char_indices() {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        end_idx = Some(i);
                        break;
                    }
                }
                if let Some(end) = end_idx {
                    out.push_str("\"<redacted>\"");
                    rest = &quoted[end + 1..];
                    continue;
                }
            }
            rest = after_colon_trim;
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("Bearer ") {
        out.push_str(&rest[..pos + 7]);
        let tail = &rest[pos + 7..];
        let token_len = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']'))
            .unwrap_or(tail.len());
        if token_len > 0 {
            out.push_str("<redacted>");
            rest = &tail[token_len..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}
