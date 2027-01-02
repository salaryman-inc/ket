use crate::registry::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};

use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, WitnessExecOutput, DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES,
    DEFAULT_COMPILER_TIMEOUT,
};
use ket_core::{
    resolve_template, ModuleName, ProjectedModule, SandboxTelemetry, SemanticGraph,
    VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
pub fn extract_rust_signature(item_text: &str) -> String {
    let bytes = item_text.as_bytes();
    let mut depth_paren = 0usize;
    let mut depth_angle = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'@' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel) = item_text[i + 2..].find('}') {
                i = i + 2 + rel + 1;
                continue;
            }
        }
        if ch == b'(' {
            depth_paren += 1;
        } else if ch == b')' {
            depth_paren = depth_paren.saturating_sub(1);
        } else if ch == b'<' {
            depth_angle += 1;
        } else if ch == b'>' && (i == 0 || bytes[i - 1] != b'-') {
            depth_angle = depth_angle.saturating_sub(1);
        } else if (ch == b'{' || ch == b';') && depth_paren == 0 && depth_angle == 0 {
            return item_text[..i]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
        }
        i += 1;
    }
    item_text
        .lines()
        .next()
        .unwrap_or(item_text)
        .trim()
        .to_string()
}

#[derive(Debug, Default)]
pub struct RustLanguageAdapter;

const MAX_TEST_MOD_DEPTH: usize = 64;

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i);
            continue;
        }
        break;
    }
    i
}

const fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start + 2;
    let mut depth = 1usize;
    while i + 1 < len && depth > 0 {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    if depth > 0 {
        len
    } else {
        i
    }
}

const fn skip_quoted_string(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if bytes[i] == b'\\' {
            if i + 2 < len {
                i += 2;
            } else {
                return len;
            }
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    len
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start > 0 && is_ident_continue(bytes[start - 1]) {
        return None;
    }
    let r_pos = match bytes.get(start).copied() {
        Some(b'r') => start,
        Some(b'b' | b'c') if bytes.get(start + 1) == Some(&b'r') => start + 1,
        _ => return None,
    };
    let mut p = r_pos + 1;
    let mut hashes = 0usize;
    while p < len && bytes[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if p >= len || bytes[p] != b'"' {
        return None;
    }
    p += 1;
    while p < len {
        if bytes[p] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && p + 1 + matched < len && bytes[p + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(p + 1 + hashes);
            }
        }
        p += 1;
    }
    Some(len)
}

fn try_skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let quote_pos = if bytes.get(start) == Some(&b'\'') {
        start
    } else if bytes.get(start) == Some(&b'b')
        && (start == 0 || !is_ident_continue(bytes[start - 1]))
        && bytes.get(start + 1) == Some(&b'\'')
    {
        start + 1
    } else {
        return None;
    };
    let after = quote_pos + 1;
    if after >= len {
        return None;
    }
    if bytes[after] == b'\\' {
        let mut p = (after + 2).min(len);
        while p < len && bytes[p] != b'\'' && bytes[p] != b'\n' {
            p += 1;
        }
        return (p < len && bytes[p] == b'\'').then_some(p + 1);
    }
    if bytes[after] == b'\'' || bytes[after] == b'\n' {
        return None;
    }
    let ch_len = match bytes[after] {
        0..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => return None,
    };
    let close = after + ch_len;
    (close < len && bytes[close] == b'\'').then_some(close + 1)
}

fn skip_token_step(bytes: &[u8], i: usize) -> usize {
    let len = bytes.len();
    if i >= len {
        return len;
    }
    if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
        let mut p = i + 2;
        while p < len && bytes[p] != b'\n' {
            p += 1;
        }
        return p;
    }
    if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
        return skip_block_comment(bytes, i);
    }
    if let Some(next) = try_skip_raw_string(bytes, i) {
        return next;
    }
    if bytes[i] == b'"' {
        return skip_quoted_string(bytes, i);
    }
    if matches!(bytes[i], b'b' | b'c')
        && (i == 0 || !is_ident_continue(bytes[i - 1]))
        && bytes.get(i + 1) == Some(&b'"')
    {
        return skip_quoted_string(bytes, i + 1);
    }
    if let Some(next) = try_skip_char_literal(bytes, i) {
        return next;
    }
    i + 1
}

fn skip_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let len = bytes.len();
    let mut i = start;
    let mut depth = 0usize;
    while i < len {
        let next = skip_token_step(bytes, i);
        if next > i + 1 {
            i = next;
            continue;
        }
        let b = bytes[i];
        i += 1;
        if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i;
            }
        }
    }
    len
}

fn read_rust_ident(source: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    if start >= len {
        return None;
    }
    let ident_start = if bytes[start] == b'r'
        && start + 2 < len
        && bytes[start + 1] == b'#'
        && is_ident_start(bytes[start + 2])
    {
        start + 2
    } else if is_ident_start(bytes[start]) {
        start
    } else {
        return None;
    };
    let mut end = ident_start + 1;
    while end < len && is_ident_continue(bytes[end]) {
        end += 1;
    }
    Some((&source[ident_start..end], end))
}

fn is_test_attribute_inner(inner: &str) -> bool {
    let bytes = inner.as_bytes();
    let start = skip_ws_and_comments(bytes, 0);
    let Some((ident, after_ident)) = read_rust_ident(inner, start) else {
        return false;
    };
    ident == "test" && skip_ws_and_comments(bytes, after_ident) == bytes.len()
}

/// Return `true` when `trivia` contains a real outer `#[test]` attribute outside comments and literals.
pub fn has_test_attribute(trivia: &str) -> bool {
    if !trivia.contains("test") {
        return false;
    }
    let bytes = trivia.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        i = skip_ws_and_comments(bytes, i);
        if i >= len {
            break;
        }
        if bytes[i] == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let end = skip_balanced(bytes, i + 1, b'[', b']');
            if end >= i + 3 && bytes[end - 1] == b']' && is_test_attribute_inner(&trivia[i + 2..end - 1])
            {
                return true;
            }
            i = end;
            continue;
        }
        if bytes[i] == b'#' && i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
            i = skip_balanced(bytes, i + 2, b'[', b']');
            continue;
        }
        i = skip_token_step(bytes, i);
    }
    false
}

fn consume_visibility(source: &str, i: usize) -> usize {
    let bytes = source.as_bytes();
    if let Some(("pub", after_pub)) = read_rust_ident(source, i) {
        let next = skip_ws_and_comments(bytes, after_pub);
        if next < bytes.len() && bytes[next] == b'(' {
            return skip_ws_and_comments(bytes, skip_balanced(bytes, next, b'(', b')'));
        }
        return next;
    }
    i
}

fn peek_keyword(source: &str, i: usize) -> Option<(&str, usize)> {
    let bytes = source.as_bytes();
    let pos = skip_ws_and_comments(bytes, i);
    read_rust_ident(source, pos)
}

fn scan_fn_end(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut seen_params = false;
    while i < len {
        let next = skip_token_step(bytes, i);
        if next > i + 1 {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                if paren_depth > 0 {
                    paren_depth -= 1;
                    if paren_depth == 0 && bracket_depth == 0 {
                        seen_params = true;
                    }
                }
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                i += 1;
            }
            b';' if paren_depth == 0 && bracket_depth == 0 => {
                return i + 1;
            }
            b'{' if paren_depth == 0 && bracket_depth == 0 => {
                let after = skip_balanced(bytes, i, b'{', b'}');
                if !seen_params {
                    i = after;
                    continue;
                }
                let look = skip_ws_and_comments(bytes, after);
                if look < len && matches!(bytes[look], b'>' | b',') {
                    i = after;
                    continue;
                }
                return after;
            }
            _ => {
                i += 1;
            }
        }
    }
    len
}

fn skip_statement_until_semicolon(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    while i < len {
        let next = skip_token_step(bytes, i);
        if next > i + 1 {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b';' if paren == 0 && bracket == 0 && brace == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    len
}

fn skip_other_item(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    while i < len {
        let next = skip_token_step(bytes, i);
        if next > i + 1 {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                paren = paren.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                bracket = bracket.saturating_sub(1);
                i += 1;
            }
            b';' if paren == 0 && bracket == 0 => return i + 1,
            b'{' if paren == 0 && bracket == 0 => {
                return skip_balanced(bytes, i, b'{', b'}');
            }
            _ => {
                i += 1;
            }
        }
    }
    len
}

fn extract_test_cases_in_source(source: &str, depth: usize, out: &mut Vec<(String, String)>) {
    if depth >= MAX_TEST_MOD_DEPTH || !source.contains("test") {
        return;
    }
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut has_test_attr = false;

    while i < len {
        i = skip_ws_and_comments(bytes, i);
        if i >= len {
            break;
        }
        let prev_i = i;
        if bytes[i] == b';' {
            has_test_attr = false;
            i += 1;
            continue;
        }
        if bytes[i] == b'#' && i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
            i = skip_balanced(bytes, i + 2, b'[', b']');
            continue;
        }
        if bytes[i] == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let end = skip_balanced(bytes, i + 1, b'[', b']');
            if end >= i + 3 && bytes[end - 1] == b']' && is_test_attribute_inner(&source[i + 2..end - 1])
            {
                has_test_attr = true;
            }
            i = end;
            continue;
        }

        let item_start = i;
        let mut cursor = consume_visibility(source, item_start);
        while let Some((kw, after_kw)) = peek_keyword(source, cursor) {
            match kw {
                "default" | "async" => {
                    if let Some((next_kw, _)) = peek_keyword(source, after_kw) {
                        if matches!(next_kw, "fn" | "unsafe" | "async" | "const" | "extern") {
                            cursor = skip_ws_and_comments(bytes, after_kw);
                            continue;
                        }
                    }
                    break;
                }
                "const" => {
                    if let Some((next_kw, _)) = peek_keyword(source, after_kw) {
                        if matches!(next_kw, "fn" | "unsafe" | "async" | "extern") {
                            cursor = skip_ws_and_comments(bytes, after_kw);
                            continue;
                        }
                    }
                    break;
                }
                "unsafe" => {
                    if let Some((next_kw, _)) = peek_keyword(source, after_kw) {
                        if matches!(next_kw, "fn" | "extern" | "mod") {
                            cursor = skip_ws_and_comments(bytes, after_kw);
                            continue;
                        }
                    }
                    break;
                }
                "extern" => {
                    let mut after_abi = skip_ws_and_comments(bytes, after_kw);
                    if after_abi < len && bytes[after_abi] == b'"' {
                        after_abi = skip_ws_and_comments(bytes, skip_quoted_string(bytes, after_abi));
                    }
                    if let Some(("fn", _)) = peek_keyword(source, after_abi) {
                        cursor = after_abi;
                        continue;
                    }
                    break;
                }
                _ => break,
            }
        }

        if let Some((kw, after_kw)) = peek_keyword(source, cursor) {
            if kw == "fn" {
                let name_pos = skip_ws_and_comments(bytes, after_kw);
                if let Some((name, after_name)) = read_rust_ident(source, name_pos) {
                    let item_end = scan_fn_end(bytes, after_name);
                    if has_test_attr {
                        out.push((
                            name.to_string(),
                            source[item_start..item_end].trim().to_string(),
                        ));
                    }
                    has_test_attr = false;
                    i = item_end;
                    continue;
                }
            } else if kw == "mod" {
                let name_pos = skip_ws_and_comments(bytes, after_kw);
                if let Some((mod_name, after_name)) = read_rust_ident(source, name_pos) {
                    let body_pos = skip_ws_and_comments(bytes, after_name);
                    if body_pos < len && bytes[body_pos] == b'{' {
                        let after_brace = skip_balanced(bytes, body_pos, b'{', b'}');
                        if after_brace > body_pos + 1 && bytes[after_brace - 1] == b'}' {
                            let inner = &source[body_pos + 1..after_brace - 1];
                            let mut nested = Vec::new();
                            extract_test_cases_in_source(inner, depth + 1, &mut nested);
                            for (sub_name, sub_code) in nested {
                                out.push((format!("{mod_name}::{sub_name}"), sub_code));
                            }
                        }
                        has_test_attr = false;
                        i = after_brace;
                        continue;
                    }
                    if body_pos < len && bytes[body_pos] == b';' {
                        has_test_attr = false;
                        i = body_pos + 1;
                        continue;
                    }
                }
            } else if matches!(kw, "use" | "const" | "static" | "type") {
                has_test_attr = false;
                i = skip_statement_until_semicolon(bytes, after_kw);
                continue;
            }
        }

        has_test_attr = false;
        i = skip_other_item(bytes, item_start);
        if i <= prev_i {
            i = prev_i + 1;
        }
    }
}

/// Extract Rust `#[test]` functions (including nested inline `mod` blocks) in-process
/// without spawning an external language worker.
pub(crate) fn test_cases(source: &str) -> Vec<(String, String)> {
    let mut tests = Vec::new();
    extract_test_cases_in_source(source, 0, &mut tests);
    tests
}

pub(crate) fn assign_standalone_rust_mod_names<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> BTreeMap<(String, String), String> {
    let mut grouped: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
    for (module_name, rel) in entries {
        if module_name == "lib" || module_name == "main" {
            continue;
        }
        grouped.entry(module_name).or_default().push(rel);
    }
    let mut used: BTreeSet<String> = grouped.keys().map(|k| (*k).to_owned()).collect();
    let mut assigned = BTreeMap::new();
    for (module_name, mut paths) in grouped {
        paths.sort_unstable();
        paths.dedup();
        let canonical = format!("src/{module_name}.rs");
        let primary_idx = paths
            .iter()
            .position(|p| *p == canonical.as_str())
            .unwrap_or(0);
        let mut dup_idx = 1usize;
        for (idx, rel) in paths.into_iter().enumerate() {
            let mod_ident = if idx == primary_idx {
                module_name.to_owned()
            } else {
                loop {
                    let candidate = format!("{module_name}__ket_path_{dup_idx}");
                    dup_idx += 1;
                    if used.insert(candidate.clone()) {
                        break candidate;
                    }
                }
            };
            assigned.insert((module_name.to_owned(), rel.to_owned()), mod_ident);
        }
    }
    assigned
}

impl LanguageAdapter for RustLanguageAdapter {
    crate::official::proxy!("rs");
    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for m in self.project(graph)? {
            let dest = crate::files::write_output_file(
                out_dir,
                m.file_path.as_deref().unwrap_or(&m.file_name),
                &m.code,
            )?;
            written.push(dest.to_string_lossy().to_string());
        }
        Ok(written)
    }

    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(graph, witnesses, &SandboxPolicy::default())
    }

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        if projected.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: 0.0,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: 0.0,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }

        let workspace = crate::verification::Workspace::new(graph, &["Cargo.toml", "Cargo.lock"])?;
        let files = workspace.write(&projected)?;
        let manifests = workspace.configs(&files, "Cargo.toml");
        if !manifests.is_empty() {
            return verify_cargo(graph, witnesses, &workspace, &files, &manifests, t0, policy);
        }

        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;

        let standalone_names = assign_standalone_rust_mod_names(projected.iter().map(|m| {
            (
                m.module_name.as_str(),
                m.file_path.as_deref().unwrap_or(m.file_name.as_str()),
            )
        }));
        let mut mod_decls = Vec::new();
        let mut standalone_mods = Vec::new();
        for m in &projected {
            let rel = m.file_path.as_deref().unwrap_or(m.file_name.as_str());
            let Some(mod_ident) = standalone_names.get(&(m.module_name.clone(), rel.to_owned()))
            else {
                continue;
            };
            let standalone: String = m
                .code
                .lines()
                .filter(|line| !line.trim().starts_with("#[tauri::command"))
                .collect::<Vec<_>>()
                .join("\n");
            fs::write(src_dir.join(format!("{mod_ident}.rs")), standalone)
                .map_err(|e| e.to_string())?;
            mod_decls.push(format!("pub mod {mod_ident};"));
            standalone_mods.push(mod_ident.clone());
        }

        let lib_path = src_dir.join("lib.rs");
        let lib_header = format!(
            "#![allow(dead_code, unused_imports)]\n{}\n",
            mod_decls.join("\n")
        );
        fs::write(&lib_path, &lib_header).map_err(|e| e.to_string())?;

        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let rmeta_path = tmp.path().join("libket_verify.rmeta");
        let rmeta_str = rmeta_path.to_string_lossy().into_owned();
        let lib_str = lib_path.to_string_lossy().into_owned();
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let output = run_sandboxed_witness_with_policy(
            "rustc",
            &[
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "--emit=metadata",
                "-o",
                &rmeta_str,
                &lib_str,
            ],
            tmp.path(),
            &compiler_policy,
        )
        .map_err(|e| format!("Failed to invoke rustc: {e}"))?;

        let mut compiler_telemetry = Some(output.telemetry.clone());
        let mut type_errors = Vec::new();
        if !output.success {
            let err = output.stderr.trim();
            type_errors.push(if err.is_empty() {
                output.status_desc
            } else {
                err.to_string()
            });
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let mut witness_results = Vec::new();
        let rs_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "rs"))
            })
            .collect();

        if type_errors.is_empty() && !rs_witnesses.is_empty() {
            let mod_uses: String = standalone_mods
                .iter()
                .map(|m| format!("  use crate::{m}::*;"))
                .collect::<Vec<_>>()
                .join("\n");
            let mut test_fns = Vec::new();
            for (idx, w) in rs_witnesses.iter().enumerate() {
                let code = resolve_template(&w.code, graph, None)?;
                let safe: String =
                    w.id.chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                test_fns.push(format!(
                    "  #[test]\n  fn ket_witness_{idx}_{safe}() {{\n{code}\n  }}"
                ));
            }
            fs::write(
                &lib_path,
                format!(
                    "{lib_header}\n#[cfg(test)]\nmod __ket_witnesses__ {{\n{mod_uses}\n{}\n}}\n",
                    test_fns.join("\n\n")
                ),
            )
            .map_err(|e| e.to_string())?;

            let test_bin = tmp.path().join(if cfg!(windows) {
                "ket_test.exe"
            } else {
                "ket_test"
            });
            let test_bin_str = test_bin.to_string_lossy().into_owned();
            let compile_out = run_sandboxed_witness_with_policy(
                "rustc",
                &["--test", "--edition", "2021", "-o", &test_bin_str, &lib_str],
                tmp.path(),
                &compiler_policy,
            )
            .map_err(|e| e.to_string())?;
            compiler_telemetry =
                merge_sandbox_telemetry(compiler_telemetry, Some(compile_out.telemetry.clone()));

            if compile_out.success {
                let run_out = run_sandboxed_witness_with_policy(
                    &test_bin_str,
                    &["--nocapture"],
                    tmp.path(),
                    policy,
                )
                .map_err(|e| e.to_string())?;
                let combined = format!("{}\n{}", run_out.stdout, run_out.stderr);
                let all_ok = run_out.success && combined.contains("test result: ok");
                let err_msg = if run_out.timed_out {
                    run_out.status_desc
                } else {
                    combined
                };
                for w in rs_witnesses {
                    witness_results.push(WitnessResult {
                        witness_id: w.id.clone(),
                        description: w.description.clone(),
                        passed: all_ok,
                        error: if all_ok { None } else { Some(err_msg.clone()) },
                        sandbox: Some(run_out.telemetry.clone()),
                        counterexample: None,
                    });
                }
            } else {
                let err = compile_out.stderr.trim();
                let detail = if err.is_empty() {
                    compile_out.status_desc
                } else {
                    err.to_string()
                };
                for w in rs_witnesses {
                    witness_results.push(WitnessResult {
                        witness_id: w.id.clone(),
                        description: w.description.clone(),
                        passed: false,
                        error: Some(format!("Rust witness compile failed: {detail}")),
                        sandbox: Some(compile_out.telemetry.clone()),
                        counterexample: None,
                    });
                }
            }
        }

        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sandbox = merge_sandbox_telemetry(
            compiler_telemetry,
            aggregate_sandbox_telemetry(&witness_results),
        );

        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn cargo_toml_has_workspace_section(manifest: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(manifest) else {
        return false;
    };
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed == "[workspace]" || trimmed.starts_with("[workspace.") {
            return true;
        }
    }
    false
}

/// Inspect a `Cargo.toml` manifest for untrusted compile-time code execution vectors
/// (`[package] build = ...` other than `false`, or `[lib] proc-macro = true`).
fn inspect_cargo_manifest_risks(manifest: &Path) -> Result<(bool, Option<String>), String> {
    let raw = fs::read_to_string(manifest)
        .map_err(|e| format!("Failed to read {}: {e}", manifest.display()))?;
    let mut section = String::new();
    let mut build_explicitly_disabled = false;
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if section == "package" && key == "build" {
            if val == "false" {
                build_explicitly_disabled = true;
            } else {
                return Ok((
                    false,
                    Some(format!(
                        "Untrusted Cargo build script configured in {} (`build = {val}`); review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                        manifest.display()
                    )),
                ));
            }
        }
        if section == "lib" && matches!(key, "proc-macro" | "proc_macro") && val == "true" {
            return Ok((
                false,
                Some(format!(
                    "Untrusted proc-macro crate configured in {} (`{key} = true`); review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                    manifest.display()
                )),
            ));
        }
    }
    Ok((build_explicitly_disabled, None))
}

/// Refuse untrusted Cargo build scripts, proc-macro crates, `.cargo/**` config overrides,
/// and `rust-toolchain*` files unless `KET_TRUST_PROJECT_RUNNERS=1` is explicitly enabled.
pub(crate) fn validate_cargo_workspace_safety(
    overlay_root: &Path,
    roots: &BTreeSet<PathBuf>,
) -> Result<(), String> {
    if std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() == Some(OsStr::new("1")) {
        return Ok(());
    }
    let mut scan_dirs = BTreeSet::new();
    scan_dirs.insert(overlay_root.to_path_buf());
    for root in roots {
        scan_dirs.insert(root.clone());
    }
    let mut stack: Vec<PathBuf> = scan_dirs.into_iter().collect();
    let mut visited = BTreeSet::new();
    while let Some(dir) = stack.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let name = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
            if name.eq_ignore_ascii_case("target") || name.eq_ignore_ascii_case(".git") {
                continue;
            }
            if name.eq_ignore_ascii_case(".cargo") {
                return Err(format!(
                    "Untrusted Cargo configuration directory '{}' detected; review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                    path.display()
                ));
            }
            if name.eq_ignore_ascii_case("rust-toolchain")
                || name.eq_ignore_ascii_case("rust-toolchain.toml")
            {
                return Err(format!(
                    "Untrusted Rust toolchain override '{}' detected; review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                    path.display()
                ));
            }
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if name.eq_ignore_ascii_case("Cargo.toml") {
                let (build_disabled, risk) = inspect_cargo_manifest_risks(&path)?;
                if let Some(reason) = risk {
                    return Err(reason);
                }
                if !build_disabled && dir.join("build.rs").exists() {
                    return Err(format!(
                        "Untrusted Cargo build script '{}' detected; review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                        dir.join("build.rs").display()
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn run_sandboxed_cargo(
    action: &str,
    root: &Path,
    extra_args: &[&str],
    policy: &SandboxPolicy,
) -> std::io::Result<WitnessExecOutput> {
    let target_dir = root.join("target");
    let target_dir_str = target_dir.to_string_lossy().into_owned();
    let mut args = vec![
        action,
        "--workspace",
        "--offline",
        "-j",
        "3",
        "--target-dir",
        &target_dir_str,
    ];
    if root.join("Cargo.lock").is_file() {
        args.push("--locked");
    }
    args.extend_from_slice(extra_args);
    let compiler_policy = policy.for_compiler(DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
    run_sandboxed_witness_with_policy("cargo", &args, root, &compiler_policy)
}

/// Resolve Cargo workspace roots purely from manifest files inside `overlay_root`
/// without invoking `cargo locate-project` (which would read untrusted `.cargo/config.toml`
/// or `rust-toolchain.toml` overrides).
pub(crate) fn locate_cargo_roots(
    overlay_root: &Path,
    manifests: &BTreeSet<PathBuf>,
) -> Result<BTreeSet<PathBuf>, String> {
    let mut roots = BTreeSet::new();
    for manifest in manifests {
        let dir = manifest.parent().ok_or("Missing Cargo manifest parent")?;
        let mut chosen = dir.to_path_buf();
        for ancestor in crate::verification::ancestors_in(overlay_root, manifest) {
            let candidate = ancestor.join("Cargo.toml");
            if candidate.is_file() && cargo_toml_has_workspace_section(&candidate) {
                chosen = ancestor.to_path_buf();
            }
        }
        roots.insert(chosen);
    }
    Ok(roots)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_cargo_witnesses(
    graph: &SemanticGraph,
    witnesses: &[Witness],
    root_dir: &Path,
    sources_dir: &Path,
    files: &[PathBuf],
    roots: &BTreeSet<PathBuf>,
    type_errors: &mut Vec<String>,
    policy: &SandboxPolicy,
) -> Result<(Vec<WitnessResult>, Option<SandboxTelemetry>), String> {
    let mut witness_results = vec![];
    let mut compile_telemetry: Option<SandboxTelemetry> = None;
    let mut tests = vec![];
    let mut originals: BTreeMap<PathBuf, String> = BTreeMap::new();
    let run_result: Result<(), String> = (|| {
        for (idx, witness) in witnesses.iter().enumerate() {
            let target = witness
                .target_nodes
                .iter()
                .filter_map(|id| graph.get_node(id))
                .find(|n| n.language == "rs");
            if target.is_none() && !witness.target_nodes.is_empty() {
                continue;
            }
            let file = target
                .and_then(|n| n.file_path.as_ref())
                .map_or_else(|| files[0].clone(), |rel| sources_dir.join(rel));
            let name = format!("__ket_project_witness_{idx}");
            let code = resolve_template(&witness.code, graph, None)?;
            let mut src = fs::read_to_string(&file).map_err(|e| e.to_string())?;
            originals.entry(file.clone()).or_insert_with(|| src.clone());
            let _ = writeln!(src, "\n#[cfg(test)]\n#[test]\nfn {name}() {{\n{code}\n}}");
            fs::write(&file, src).map_err(|e| e.to_string())?;
            tests.push((name, witness));
        }
        if !tests.is_empty() {
            if let Err(reason) = validate_cargo_workspace_safety(root_dir, roots) {
                type_errors.push(reason);
                return Ok(());
            }
            let mut executables = vec![];
            for root in roots {
                let out = run_sandboxed_cargo(
                    "test",
                    root,
                    &["--no-run", "--message-format=json-render-diagnostics"],
                    policy,
                )
                .map_err(|e| e.to_string())?;
                compile_telemetry =
                    merge_sandbox_telemetry(compile_telemetry.take(), Some(out.telemetry.clone()));
                if !out.success {
                    let detail = if out.stderr.trim().is_empty() {
                        out.status_desc
                    } else {
                        out.stderr
                    };
                    type_errors.push(format!("Cargo witness compilation failed: {detail}"));
                    break;
                }
                for line in out.stdout.lines() {
                    if let Ok(event) = serde_json::from_str::<serde_json::Value>(line) {
                        if event["profile"]["test"] == true {
                            if let Some(exe) = event["executable"].as_str() {
                                executables.push(exe.to_owned());
                            }
                        }
                    }
                }
            }
            if !type_errors.is_empty() {
                return Ok(());
            }
            for (name, w) in tests {
                let mut failure = Some(format!("Cargo did not run {name}"));
                let mut last_telemetry = None;
                for exe in &executables {
                    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
                    let mut run_policy = policy.clone();
                    if let Some(exe_dir) = Path::new(exe).parent() {
                        run_policy = run_policy.with_extra_read_path(exe_dir);
                    }
                    let run = run_sandboxed_witness_with_policy(
                        exe,
                        &[&name, "--nocapture"],
                        scratch.path(),
                        &run_policy,
                    )
                    .map_err(|e| e.to_string())?;
                    last_telemetry = Some(run.telemetry);
                    if !run.success {
                        failure =
                            Some(format!("{}: {}{}", run.status_desc, run.stdout, run.stderr));
                        break;
                    }
                    if run.stdout.contains(&name) && run.stdout.contains("test result: ok") {
                        failure = None;
                        break;
                    }
                }
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: failure.is_none(),
                    error: failure,
                    sandbox: last_telemetry,
                    counterexample: None,
                });
            }
        }
        Ok(())
    })();
    for (file, orig) in originals {
        let _ = fs::write(&file, orig);
    }
    run_result?;
    Ok((witness_results, compile_telemetry))
}

fn verify_cargo(
    graph: &SemanticGraph,
    witnesses: &[Witness],
    workspace: &crate::verification::Workspace,
    files: &[PathBuf],
    manifests: &BTreeSet<PathBuf>,
    start: Instant,
    policy: &SandboxPolicy,
) -> Result<VerificationResult, String> {
    let roots = locate_cargo_roots(&workspace.root, manifests)?;
    let projection_ms = start.elapsed().as_secs_f64() * 1000.0;
    let t_type = Instant::now();
    let mut type_errors = vec![];
    let mut compiler_telemetry: Option<SandboxTelemetry> = None;
    if let Err(reason) = validate_cargo_workspace_safety(&workspace.root, &roots) {
        type_errors.push(reason);
    } else {
        for root in &roots {
            let out = run_sandboxed_cargo("check", root, &[], policy)
                .map_err(|e| format!("Failed to invoke cargo check: {e}"))?;
            compiler_telemetry =
                merge_sandbox_telemetry(compiler_telemetry, Some(out.telemetry.clone()));
            if !out.success {
                let detail = if out.stderr.trim().is_empty() && out.stdout.trim().is_empty() {
                    out.status_desc
                } else {
                    format!("{}{}", out.stderr, out.stdout)
                };
                type_errors.push(format!("cargo check failed: {detail}"));
            }
        }
    }
    let typecheck_ms = t_type.elapsed().as_secs_f64() * 1000.0;
    let t_wit = Instant::now();
    let (witness_results, wit_compile_telemetry) = if type_errors.is_empty() {
        run_cargo_witnesses(
            graph,
            witnesses,
            &workspace.root,
            &workspace.sources,
            files,
            &roots,
            &mut type_errors,
            policy,
        )?
    } else {
        (vec![], None)
    };
    let sandbox = merge_sandbox_telemetry(
        merge_sandbox_telemetry(compiler_telemetry, wit_compile_telemetry),
        aggregate_sandbox_telemetry(&witness_results),
    );
    Ok(VerificationResult {
        ok: type_errors.is_empty() && witness_results.iter().all(|w| w.passed),
        type_errors,
        witness_results,
        timings: VerificationTimings {
            projection_ms,
            typecheck_ms,
            witnesses_ms: t_wit.elapsed().as_secs_f64() * 1000.0,
            total_ms: start.elapsed().as_secs_f64() * 1000.0,
            ..VerificationTimings::default()
        },
        sandbox,
    })
}

#[cfg(test)]
mod tests {
    use super::{has_test_attribute, test_cases};

    #[test]
    fn has_test_attribute_distinguishes_real_attrs_from_comments_and_other_attrs() {
        assert!(has_test_attribute("#[test]"));
        assert!(has_test_attribute("/// doc\n#[cfg(test)]\n#[ test ]\n#[should_panic]"));
        assert!(!has_test_attribute("/// Allows `#[test]` functions"));
        assert!(!has_test_attribute("/* /* #[test] */ #[test] */"));
        assert!(!has_test_attribute("#[test_case]\n#[cfg(test)]\n#[tokio::test]"));
        assert!(!has_test_attribute("#![test]"));
    }

    #[test]
    fn in_process_rust_test_cases_handles_nested_mods_and_ignores_false_positives() {
        let source = r##"
#![allow(unused)]

/// Allows `#[test]` functions where return type implements Termination.
pub fn doc_only_mention() -> &'static str {
    "#[test]\nfn inside_string() {}"
}

/* nested /* #[test] fn commented_out() {} */ #[test] */
pub const RAW_SAMPLE: &str = r#"#[test]
fn inside_raw_string() {}"#;

macro_rules! gen_tests {
    ($name:ident) => {
        #[test]
        fn $name() {}
    };
}

#[test]
fn top_level_basic() {
    let ch = '\'';
    assert_eq!(ch, '\'');
}

#[cfg(test)]
#[should_panic(expected = "boom #[test]")]
#[ test ]
pub async unsafe extern "C" fn qualified_test<'a>(_x: &'a [u8; { 1 }]) -> Result<(), ()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper() {}

    #[test]
    fn nested_one() {
        helper();
    }

    pub mod inner {
        #[test]
        fn deeply_nested() {
            assert_eq!(1, 1);
        }
    }
}
"##;

        let cases = test_cases(source);
        let names: Vec<&str> = cases.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "top_level_basic",
                "qualified_test",
                "tests::nested_one",
                "tests::inner::deeply_nested",
            ]
        );
        assert!(cases[0].1.starts_with("fn top_level_basic()"));
        assert!(cases[1].1.starts_with("pub async unsafe extern \"C\" fn qualified_test"));
        assert!(cases[2].1.starts_with("fn nested_one()"));
        assert!(cases[3].1.starts_with("fn deeply_nested()"));
    }
}
