//! Cross-platform `file://` URI and filesystem path normalization helpers.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let safe =
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~' | b':');
        if safe {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn strip_verbatim_prefix(raw: &str) -> &str {
    raw.strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(raw)
}

const fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Convert a `file://` URI into a platform `PathBuf`, handling both Windows (`file:///C:/...`)
/// and Unix (`file:///tmp/...`) forms as well as percent-encoding.
pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    let decoded = percent_decode(rest);
    if let Some(after_slash) = decoded.strip_prefix('/') {
        if has_windows_drive_prefix(after_slash) {
            let normalized = if cfg!(windows) {
                after_slash.replace('/', "\\")
            } else {
                after_slash.to_string()
            };
            return Some(PathBuf::from(normalized));
        }
    }
    if decoded.starts_with('/') {
        return Some(PathBuf::from(decoded));
    }
    if has_windows_drive_prefix(&decoded) {
        let normalized = if cfg!(windows) {
            decoded.replace('/', "\\")
        } else {
            decoded
        };
        return Some(PathBuf::from(normalized));
    }
    Some(PathBuf::from(format!("//{decoded}")))
}

/// Convert a filesystem `Path` into a RFC 8089 `file://` URI suitable for LSP notifications.
pub fn path_to_uri(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let cleaned = strip_verbatim_prefix(&raw).replace('\\', "/");
    let encoded = percent_encode_path(&cleaned);
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

/// Produce a canonical comparison key for matching paths across OS conventions
/// (Windows drive-letter casing, verbatim `\\?\` prefixes, and macOS `/var` symlinks).
pub fn normalize_path_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                return canon_parent.join(name);
            }
        }
        path.to_path_buf()
    });
    let raw = resolved.to_string_lossy();
    let cleaned = strip_verbatim_prefix(&raw).replace('\\', "/");
    if cfg!(windows) || has_windows_drive_prefix(&cleaned) {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_unix_and_windows_file_uris() {
        let unix = uri_to_path("file:///tmp/my%20repo/src/pricing.ts").unwrap();
        assert_eq!(unix, PathBuf::from("/tmp/my repo/src/pricing.ts"));

        let win = uri_to_path("file:///C:/Users/dev/project/m.ts").unwrap();
        let win_str = win.to_string_lossy().replace('\\', "/");
        assert_eq!(win_str, "C:/Users/dev/project/m.ts");

        let win_encoded = uri_to_path("file:///c%3A/Users/dev/my%20app/m.ts").unwrap();
        let win_enc_str = win_encoded.to_string_lossy().replace('\\', "/");
        assert_eq!(win_enc_str, "c:/Users/dev/my app/m.ts");
    }

    #[test]
    fn converts_paths_to_file_uris() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pricing.ts");
        fs::write(&file, "export const x = 1;\n").unwrap();
        let uri = path_to_uri(&file);
        assert!(uri.starts_with("file:///"), "{uri}");
        let roundtrip = uri_to_path(&uri).unwrap();
        assert_eq!(normalize_path_key(&roundtrip), normalize_path_key(&file));
    }
}
