//! Per-user isolated service state directory resolution and filesystem guards.

use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::ensure_directory;
use ket_workspace_host::is_ket_store_dir;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Disposable non-authoritative store routing cache stored inside the per-user state dir.
pub const SERVICE_REGISTRY_FILE: &str = "registry.json";

/// Authenticated per-user control endpoint descriptor (`0600`).
pub const SERVICE_CONTROL_FILE: &str = "control.json";

/// Level 2 OS advisory lock serializing simultaneous service launches for the same user.
pub const SERVICE_START_LOCK_FILE: &str = "service.start.lock";

/// Private background service log file (`0600`).
pub const SERVICE_LOG_FILE: &str = "service.log";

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
