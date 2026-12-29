//! Cross-platform relative path validation.
//!
//! Blocks Windows NTFS trailing dots/spaces, Alternate Data Streams (ADS),
//! 8.3 short-name aliases, reserved device names, and protected metadata paths.

use crate::types::{GraphOp, NodeKind, SemanticNode};
use crate::SemanticGraph;

const PROTECTED_DIRS: &[&str] = &[".git", ".ket", ".ket-lens"];

const PROTECTED_SHORT_STEMS: &[&str] = &["GIT", "KET", "KET-LENS", "KETLENS", "KET_LENS"];

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Returns `true` if `component` matches a Windows reserved device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), with or without
/// extensions or trailing dots/spaces, case-insensitively.
pub fn is_windows_reserved_device_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches([' ', '.']);
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ');
    WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
}

/// Returns `true` if `component` matches `.git`, `.ket`, or `.ket-lens`
/// case-insensitively after stripping trailing ASCII spaces and dots.
pub fn is_protected_dir_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches([' ', '.']);
    PROTECTED_DIRS
        .iter()
        .any(|protected| trimmed.eq_ignore_ascii_case(protected))
}

/// Returns `true` if `component` is a Windows 8.3 short-name (`~N`) alias
/// whose prefix matches a protected directory stem (`.git`, `.ket`, `.ket-lens`).
pub fn is_protected_short_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches([' ', '.']);
    let without_leading_dots = trimmed.trim_start_matches('.');
    let stem = without_leading_dots
        .split('.')
        .next()
        .unwrap_or(without_leading_dots)
        .trim_end_matches(' ');
    let Some((prefix, digits)) = stem.rsplit_once('~') else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let upper = prefix.to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    if PROTECTED_SHORT_STEMS.iter().any(|protected| {
        upper == *protected
            || (upper.len() >= 3 && (protected.starts_with(&upper) || upper.starts_with(protected)))
    }) {
        return true;
    }
    upper.len() == 6
        && upper.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
        && (upper.starts_with("GI") || upper.starts_with("KE"))
}

/// Validate a single relative path component against cross-platform and Windows NTFS bypasses.
pub fn validate_path_component(component: &str) -> Result<(), String> {
    if component.is_empty() || matches!(component, "." | "..") {
        return Err(format!("invalid path component '{component}'"));
    }
    if component.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("control character in path component '{component}'"));
    }
    if component.contains(['\\', ':', '/']) {
        return Err(format!(
            "prohibited path character in component '{component}'"
        ));
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(format!(
            "trailing dot or space in path component '{component}'"
        ));
    }
    if is_protected_dir_name(component) {
        return Err(format!("protected metadata path component '{component}'"));
    }
    if is_windows_reserved_device_name(component) {
        return Err(format!(
            "Windows reserved device name in path component '{component}'"
        ));
    }
    if is_protected_short_name(component) {
        return Err(format!(
            "protected Windows 8.3 short-name component '{component}'"
        ));
    }
    Ok(())
}

/// Validate a canonical forward-slash relative path across Linux, macOS, and Windows NTFS.
pub fn validate_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("empty relative path".into());
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("control character in path '{path}'"));
    }
    if path.contains(['\\', ':']) {
        return Err(format!("prohibited path separator or colon in '{path}'"));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(format!("leading or trailing slash in path '{path}'"));
    }
    for part in path.split('/') {
        validate_path_component(part)?;
    }
    Ok(())
}

/// Validate all filesystem-facing path fields on a [`SemanticNode`].
pub fn validate_node_paths(node: &SemanticNode) -> Result<(), String> {
    if let Some(ref fp) = node.file_path {
        validate_relative_path(fp)?;
    }
    if node.kind == NodeKind::Asset {
        validate_relative_path(&node.name)?;
    } else if !node.kind.is_polyglot_resource() && !node.kind.is_secret() {
        let module = if node.kind.is_resource_semantic() {
            node.module
                .strip_prefix("__res_markdown__::")
                .or_else(|| node.module.strip_prefix("__res_structured__::"))
                .filter(|path| Some(*path) == node.file_path.as_deref())
                .unwrap_or(&node.module)
        } else {
            &node.module
        };
        validate_relative_path(module)?;
    }
    Ok(())
}

/// Validate all filesystem-facing path fields introduced or modified by a [`GraphOp`].
pub fn validate_graph_op_paths(
    op: &GraphOp,
    graph: Option<&SemanticGraph>,
) -> Result<(), String> {
    match op {
        GraphOp::AddNode { node } => validate_node_paths(node),
        GraphOp::MoveNode {
            target_module,
            target_file_path,
            ..
        } => {
            validate_relative_path(target_module)?;
            if let Some(ref fp) = target_file_path {
                validate_relative_path(fp)?;
            }
            Ok(())
        }
        GraphOp::SetProjection { projection, .. } => {
            if let Some(ref fp) = projection.file_path {
                validate_relative_path(fp)?;
            }
            Ok(())
        }
        GraphOp::RenameSymbol { node_id, new_name } => {
            if graph
                .and_then(|g| g.get_node(node_id))
                .is_some_and(|n| n.kind == NodeKind::Asset)
            {
                validate_relative_path(new_name)?;
            }
            Ok(())
        }
        GraphOp::RemoveNode { .. }
        | GraphOp::MutateBody { .. }
        | GraphOp::ChangeContract { .. }
        | GraphOp::ResolveSuperposition { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ntfs_trailing_dots_spaces_ads_devices_short_names_and_controls() {
        let unsafe_paths = [
            "",
            ".",
            "..",
            "/etc/passwd",
            "src/",
            "src//lib.ts",
            "../outside.ts",
            "src/../outside.ts",
            "./src/lib.ts",
            ".ket/config.json",
            ".KET/config.json",
            ".ket./config.json",
            ".ket /config.json",
            ".ket. /config.json",
            ".git/hooks/post-checkout",
            ".GIT/hooks/post-checkout",
            ".git./hooks/post-checkout",
            ".git /hooks/post-checkout",
            ".ket-lens/manifest.json",
            ".ket-lens./manifest.json",
            ".ket-lens /manifest.json",
            "src/file.",
            "src/file ",
            "foo::$DATA",
            "src/bar:stream",
            "C:foo.ts",
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "NUL.txt",
            "nul.tar.gz",
            "COM1",
            "com9.ts",
            "LPT1",
            "lpt9.rs",
            "src/AUX .json",
            "KET~1/config.json",
            "ket~1/config.json",
            "GIT~1/hooks/post-checkout",
            "git~2/config",
            "KET-LE~1/manifest.json",
            "KETLE~1/manifest.json",
            "KET_LE~1/manifest.json",
            ".GIT~1/config",
            ".KET~1/state.json",
            "GI1A2B~1/hooks/post-checkout",
            "KE9F0C~1/config.json",
            "src\\lib.ts",
            ".ket\\config.json",
            "src/bad\0file.ts",
            "src/bad\nfile.ts",
            "src/bad\rfile.ts",
            "src/bad\x1ffile.ts",
            "src/bad\x7ffile.ts",
        ];
        for path in unsafe_paths {
            assert!(
                validate_relative_path(path).is_err(),
                "expected '{path}' to be rejected"
            );
        }
    }

    #[test]
    fn allows_valid_cross_platform_project_paths() {
        let valid_paths = [
            "src/lib.ts",
            "src/app/orders/[id]/page.tsx",
            ".gitignore",
            ".ketignore",
            ".github/workflows/ci.yml",
            ".env.example",
            "console.ts",
            "config.json",
            "null.ts",
            "git.ts",
            "ket.rs",
            "Cargo.lock",
            "main.test.ts",
            "types.d.ts",
            "foo~1.txt",
            "backup~",
            "~temp",
            "__assets__",
        ];
        for path in valid_paths {
            assert!(
                validate_relative_path(path).is_ok(),
                "expected '{path}' to be allowed: {:?}",
                validate_relative_path(path)
            );
        }
    }
}
