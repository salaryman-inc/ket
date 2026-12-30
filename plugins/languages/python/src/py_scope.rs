//! Scope-aware Python tokenizer, lossless span-indexed binder, and capture-avoiding
//! alpha-renaming projector (supporting decorators, comprehensions, dynamic `global`/`nonlocal`
//! scopes, lambdas, f-strings, and relative package re-exports).

use ket_lang::registry::BoundSymbol;
use ket_core::{
    normalize_ws_with_spans, render_span_indexed, resolve_template, Contract, Edge, EdgeKind,
    ExternalImport, ModuleName, NodeId, NodeKind, SemanticGraph, SemanticNode, SpanBindingMode,
    SymbolRefTarget, SymbolSpanKind, SymbolSpanRef,
};
use std::collections::{BTreeMap, BTreeSet};

const PY_KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "case", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if",
    "import", "in", "is", "lambda", "match", "nonlocal", "not", "or", "pass", "raise", "return",
    "try", "while", "with", "yield", "self", "cls",
];

#[derive(Debug, Clone)]
pub(crate) struct ParsedPyItem {
    pub kind: NodeKind,
    pub name: String,
    pub body: String,
    pub leading_trivia: Option<String>,
    pub order_rank: i64,
    pub allow_self_bind: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedPyImport {
    pub specifier: String,
    pub local_name: String,
    pub imported_name: String,
    pub is_bare_import: bool,
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) const fn skip_py_string(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let triple = start + 2 < bytes.len() && bytes[start + 1] == quote && bytes[start + 2] == quote;
    let mut i = if triple { start + 3 } else { start + 1 };
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return i + 3;
            }
        } else if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn is_string_prefix(ident: &str) -> bool {
    matches!(
        ident,
        "r" | "b" | "u" | "f" | "rb" | "br" | "rf" | "fr" | "R" | "B" | "U" | "F" | "RB" | "BR"
            | "RF" | "FR" | "rB" | "Rb" | "bR" | "Br" | "rF" | "Rf" | "fR" | "Fr"
    )
}

fn is_fstring_prefix(ident: &str) -> bool {
    ident.bytes().any(|b| b == b'f' || b == b'F')
}

/// Resolve a Python import specifier (absolute or relative `.` / `..`) to a Ket module name.
pub(crate) fn resolve_py_import_module(
    current_rel_path: &str,
    specifier: &str,
) -> String {
    let dots = specifier.bytes().take_while(|&b| b == b'.').count();
    let suffix = &specifier[dots..];
    if dots == 0 {
        return specifier.replace('.', "__");
    }
    let clean_rel = current_rel_path.trim_start_matches("./");
    let parts: Vec<&str> = clean_rel.split('/').collect();
    let pkg_parts: Vec<&str> = if parts.len() > 1 {
        parts[..parts.len() - 1].to_vec()
    } else {
        Vec::new()
    };
    let pops = dots.saturating_sub(1);
    let keep = pkg_parts.len().saturating_sub(pops);
    let mut resolved: Vec<&str> = pkg_parts[..keep].to_vec();
    if !suffix.is_empty() {
        for seg in suffix.split('.') {
            if !seg.is_empty() {
                resolved.push(seg);
            }
        }
    }
    resolved.join("__")
}

/// Parse Python imports (`from ... import ...` and `import ...`), handling multiline parentheses
/// and relative specifiers while ignoring triple-quoted string literals.
pub(crate) fn parse_py_imports_detailed(
    source: &str,
) -> (Vec<ParsedPyImport>, Vec<ExternalImport>) {
    let mut parsed_imports = Vec::new();
    let mut raw_imports = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;
    let mut triple_quote = None;

    while i < lines.len() {
        if triple_quote.is_some() {
            let _ = scan_py_line_state(lines[i], &mut triple_quote);
            i += 1;
            continue;
        }
        let trimmed = lines[i].trim_end();
        if let Some(rest) = trimmed.strip_prefix("from ") {
            let mut stmt = rest.to_string();
            while stmt.contains('(') && !stmt.contains(')') && i + 1 < lines.len() {
                i += 1;
                stmt.push(' ');
                stmt.push_str(lines[i].trim());
            }
            if let Some((spec_raw, names_raw)) = stmt.split_once(" import ") {
                let spec = spec_raw.trim().to_string();
                let clause_no_comment = names_raw
                    .split('#')
                    .next()
                    .unwrap_or(names_raw)
                    .trim()
                    .to_string();
                let inner = clause_no_comment
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .trim();
                for part in inner.split(',') {
                    let p = part.trim();
                    if p.is_empty() || p == "*" {
                        continue;
                    }
                    if let Some((orig, alias)) = p.split_once(" as ") {
                        parsed_imports.push(ParsedPyImport {
                            specifier: spec.clone(),
                            local_name: alias.trim().to_string(),
                            imported_name: orig.trim().to_string(),
                            is_bare_import: false,
                        });
                    } else {
                        parsed_imports.push(ParsedPyImport {
                            specifier: spec.clone(),
                            local_name: p.to_string(),
                            imported_name: p.to_string(),
                            is_bare_import: false,
                        });
                    }
                }
                raw_imports.push(ExternalImport {
                    specifier: ket_core::SharedStr::from(spec),
                    clause: ket_core::SharedStr::from(clause_no_comment),
                    is_type_only: false,
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            let clause = rest.split('#').next().unwrap_or(rest).trim();
            for part in clause.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                if let Some((orig, alias)) = p.split_once(" as ") {
                    parsed_imports.push(ParsedPyImport {
                        specifier: orig.trim().to_string(),
                        local_name: alias.trim().to_string(),
                        imported_name: orig.trim().to_string(),
                        is_bare_import: true,
                    });
                } else {
                    parsed_imports.push(ParsedPyImport {
                        specifier: p.to_string(),
                        local_name: p.to_string(),
                        imported_name: p.to_string(),
                        is_bare_import: true,
                    });
                }
            }
            raw_imports.push(ExternalImport {
                specifier: ket_core::SharedStr::new(clause),
                clause: ket_core::SharedStr::default(),
                is_type_only: false,
            });
        } else {
            let _ = scan_py_line_state(lines[i], &mut triple_quote);
        }
        i += 1;
    }

    (parsed_imports, raw_imports)
}

const fn count_brackets_outside_strings(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut delta = 0i32;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            break;
        }
        if b == b'\'' || b == b'"' {
            i = skip_py_string(bytes, i);
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => delta += 1,
            b')' | b']' | b'}' => delta -= 1,
            _ => {}
        }
        i += 1;
    }
    delta
}

const fn scan_py_line_state(line: &str, triple_quote: &mut Option<u8>) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut delta = 0i32;
    while i < bytes.len() {
        if let Some(q) = *triple_quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                *triple_quote = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if b == b'#' {
            break;
        }
        if b == b'\'' || b == b'"' {
            if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                *triple_quote = Some(b);
                i += 3;
                continue;
            }
            i = skip_py_string(bytes, i);
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => delta += 1,
            b')' | b']' | b'}' => delta -= 1,
            _ => {}
        }
        i += 1;
    }
    delta
}

fn line_has_top_level_colon_state(
    line: &str,
    depth: &mut i32,
    triple_quote: &mut Option<u8>,
) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut closed = false;
    while i < bytes.len() {
        if let Some(q) = *triple_quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q {
                *triple_quote = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if b == b'#' {
            break;
        }
        if b == b'\'' || b == b'"' {
            if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                *triple_quote = Some(b);
                i += 3;
                continue;
            }
            i = skip_py_string(bytes, i);
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => *depth += 1,
            b')' | b']' | b'}' => *depth = (*depth - 1).max(0),
            b':' if *depth == 0 => closed = true,
            _ => {}
        }
        i += 1;
    }
    closed
}

fn line_ends_with_backslash(line: &str, triple_quote: Option<u8>) -> bool {
    if triple_quote.is_some() {
        return false;
    }
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut code_end = bytes.len();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            code_end = i;
            break;
        }
        if b == b'\'' || b == b'"' {
            i = skip_py_string(bytes, i);
            continue;
        }
        i += 1;
    }
    line[..code_end].trim_end().ends_with('\\')
}

fn is_match_statement(lines: &[&str], start: usize) -> bool {
    let mut depth = 0i32;
    let mut triple_quote = None;
    let mut idx = start;
    while idx < lines.len() {
        if line_has_top_level_colon_state(lines[idx], &mut depth, &mut triple_quote) {
            return true;
        }
        if depth <= 0 && triple_quote.is_none() && !line_ends_with_backslash(lines[idx], None) {
            return false;
        }
        idx += 1;
    }
    false
}

fn leading_compound_keyword(lines: &[&str], idx: usize) -> Option<&'static str> {
    let line = lines[idx];
    if line.starts_with(' ') || line.starts_with('\t') {
        return None;
    }
    if let Some(rest) = line.strip_prefix("async ") {
        let rest_trimmed = rest.trim_start();
        for kw in ["for", "with"] {
            if let Some(after) = rest_trimmed.strip_prefix(kw) {
                if after.starts_with(|c: char| c.is_ascii_whitespace() || c == '(') {
                    return Some(if kw == "for" { "for" } else { "with" });
                }
            }
        }
        return None;
    }
    let bytes = line.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    let word = &line[..end];
    let after = &line[end..];
    match word {
        "if" | "for" | "while" | "with" => {
            if after.starts_with(|c: char| c.is_ascii_whitespace() || c == '(') {
                Some(match word {
                    "if" => "if",
                    "for" => "for",
                    "while" => "while",
                    _ => "with",
                })
            } else {
                None
            }
        }
        "match" => {
            if after.starts_with(|c: char| c.is_ascii_whitespace() || c == '(')
                && !after.trim_start().starts_with('=')
                && is_match_statement(lines, idx)
            {
                Some("match")
            } else {
                None
            }
        }
        "try" => after.trim_start().starts_with(':').then_some("try"),
        _ => None,
    }
}

fn is_continuation_clause(starter: &str, line: &str) -> bool {
    if line.starts_with(' ') || line.starts_with('\t') {
        return false;
    }
    let bytes = line.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    let word = &line[..end];
    let after = &line[end..];
    match starter {
        "if" => {
            (word == "elif" && after.starts_with(|c: char| c.is_ascii_whitespace() || c == '('))
                || (word == "else" && after.trim_start().starts_with(':'))
        }
        "try" => {
            (word == "except"
                && (after.trim_start().starts_with(':')
                    || after.starts_with('*')
                    || after.starts_with(|c: char| c.is_ascii_whitespace() || c == '(')))
                || ((word == "else" || word == "finally") && after.trim_start().starts_with(':'))
        }
        "for" | "while" => word == "else" && after.trim_start().starts_with(':'),
        _ => false,
    }
}

fn parse_top_level_assignment_name(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    if bytes.is_empty() || !is_ident_start(bytes[0]) {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && is_ident_cont(bytes[i]) {
        i += 1;
    }
    let name = &line[..i];
    if PY_KEYWORDS.contains(&name) {
        return None;
    }
    let rest = line[i..].trim_start();
    if (rest.starts_with('=') && !rest.starts_with("=="))
        || (rest.starts_with(':') && !rest.starts_with(":="))
    {
        Some(name)
    } else {
        None
    }
}

/// Losslessly parse top-level Python definitions (`def`, `async def`, `class`, decorated blocks,
/// module-level constant assignments) AND unmodeled top-level executable statements (calls,
/// `if __name__ == "__main__":`, `try`/`except`, init blocks, docstrings, etc.) as ordered
/// `NodeKind::Statement` nodes while preserving decorators inside `body` so decorator references
/// participate in span-indexed renaming.
pub(crate) fn parse_py_items(source: &str) -> Vec<ParsedPyItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut items = Vec::new();
    let mut seen_decl_names = BTreeSet::new();
    let mut i = 0usize;
    let mut seq = 0i64;
    let mut pending_comments: Vec<&str> = Vec::new();
    let mut pending_decorators: Vec<usize> = Vec::new();

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            if pending_decorators.is_empty() {
                pending_comments.clear();
            }
            i += 1;
            continue;
        }

        if trimmed.starts_with('#') {
            if pending_decorators.is_empty() {
                pending_comments.push(line);
            }
            i += 1;
            continue;
        }

        if line.starts_with('@') {
            pending_decorators.push(i);
            let mut triple_quote = None;
            let mut depth = scan_py_line_state(line, &mut triple_quote);
            i += 1;
            while (depth > 0 || triple_quote.is_some()) && i < lines.len() {
                depth += scan_py_line_state(lines[i], &mut triple_quote);
                i += 1;
            }
            continue;
        }

        if line.starts_with("from ") || line.starts_with("import ") {
            pending_comments.clear();
            pending_decorators.clear();
            let mut depth = count_brackets_outside_strings(line);
            i += 1;
            while depth > 0 && i < lines.len() {
                depth += count_brackets_outside_strings(lines[i]);
                i += 1;
            }
            continue;
        }

        if line.starts_with("def ")
            || line.starts_with("async def ")
            || line.starts_with("class ")
        {
            let kind = if line.starts_with("class ") {
                NodeKind::Class
            } else {
                NodeKind::Function
            };
            let rest = line
                .strip_prefix("async def ")
                .or_else(|| line.strip_prefix("def "))
                .or_else(|| line.strip_prefix("class "))
                .unwrap_or("");
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let start = pending_decorators.first().copied().unwrap_or(i);
            pending_decorators.clear();
            let mut depth = 0i32;
            let mut triple_quote = None;
            let mut header_closed =
                line_has_top_level_colon_state(line, &mut depth, &mut triple_quote);
            i += 1;
            while i < lines.len() {
                let l = lines[i];
                if !header_closed {
                    if line_has_top_level_colon_state(l, &mut depth, &mut triple_quote) {
                        header_closed = true;
                    }
                    i += 1;
                    continue;
                }
                if triple_quote.is_some() {
                    let _ = scan_py_line_state(l, &mut triple_quote);
                    i += 1;
                    continue;
                }
                if l.trim().is_empty() || l.starts_with(' ') || l.starts_with('\t') {
                    let _ = scan_py_line_state(l, &mut triple_quote);
                    i += 1;
                } else {
                    break;
                }
            }
            let body = lines[start..i].join("\n").trim_end().to_string();
            let leading_trivia = (!pending_comments.is_empty()).then(|| pending_comments.join("\n"));
            pending_comments.clear();
            if !name.is_empty() {
                seq += 1;
                seen_decl_names.insert(name.clone());
                items.push(ParsedPyItem {
                    kind,
                    name,
                    body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                });
            }
            continue;
        }

        if let Some(const_name) = parse_top_level_assignment_name(line) {
            let start = i;
            let mut triple_quote = None;
            let mut depth = scan_py_line_state(line, &mut triple_quote);
            let mut cont_backslash = line_ends_with_backslash(line, triple_quote);
            i += 1;
            while (depth > 0 || triple_quote.is_some() || cont_backslash) && i < lines.len() {
                depth += scan_py_line_state(lines[i], &mut triple_quote);
                cont_backslash = line_ends_with_backslash(lines[i], triple_quote);
                i += 1;
            }
            let body = lines[start..i].join("\n").trim_end().to_string();
            let leading_trivia = (!pending_comments.is_empty()).then(|| pending_comments.join("\n"));
            pending_comments.clear();
            pending_decorators.clear();
            seq += 1;
            let is_dunder_all = const_name == "__all__";
            if !is_dunder_all && seen_decl_names.insert(const_name.to_string()) {
                items.push(ParsedPyItem {
                    kind: NodeKind::Const,
                    name: const_name.to_string(),
                    body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                });
            } else {
                let name = if is_dunder_all && seen_decl_names.insert(const_name.to_string()) {
                    const_name.to_string()
                } else {
                    format!("__stmt_{seq}__")
                };
                items.push(ParsedPyItem {
                    kind: NodeKind::Statement,
                    name,
                    body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: false,
                });
            }
            continue;
        }

        if let Some(starter) = leading_compound_keyword(&lines, i) {
            let start = i;
            let mut triple_quote = None;
            loop {
                let mut depth = 0i32;
                let mut header_closed =
                    line_has_top_level_colon_state(lines[i], &mut depth, &mut triple_quote);
                i += 1;
                while i < lines.len() {
                    let l = lines[i];
                    if !header_closed {
                        if line_has_top_level_colon_state(l, &mut depth, &mut triple_quote) {
                            header_closed = true;
                        }
                        i += 1;
                        continue;
                    }
                    if triple_quote.is_some() {
                        let _ = scan_py_line_state(l, &mut triple_quote);
                        i += 1;
                        continue;
                    }
                    if l.trim().is_empty() || l.starts_with(' ') || l.starts_with('\t') {
                        let _ = scan_py_line_state(l, &mut triple_quote);
                        i += 1;
                    } else {
                        break;
                    }
                }
                let mut peek = i;
                while peek < lines.len() {
                    let t = lines[peek].trim();
                    if t.is_empty() || t.starts_with('#') {
                        peek += 1;
                    } else {
                        break;
                    }
                }
                if peek < lines.len() && is_continuation_clause(starter, lines[peek]) {
                    i = peek;
                    continue;
                }
                break;
            }
            let body = lines[start..i].join("\n").trim_end().to_string();
            let leading_trivia = (!pending_comments.is_empty()).then(|| pending_comments.join("\n"));
            pending_comments.clear();
            pending_decorators.clear();
            seq += 1;
            items.push(ParsedPyItem {
                kind: NodeKind::Statement,
                name: format!("__stmt_{seq}__"),
                body,
                leading_trivia,
                order_rank: seq * 100,
                allow_self_bind: false,
            });
            continue;
        }

        let start = i;
        let mut triple_quote = None;
        let mut depth = scan_py_line_state(line, &mut triple_quote);
        let mut cont_backslash = line_ends_with_backslash(line, triple_quote);
        i += 1;
        while (depth > 0 || triple_quote.is_some() || cont_backslash) && i < lines.len() {
            depth += scan_py_line_state(lines[i], &mut triple_quote);
            cont_backslash = line_ends_with_backslash(lines[i], triple_quote);
            i += 1;
        }
        let body = lines[start..i].join("\n").trim_end().to_string();
        let leading_trivia = (!pending_comments.is_empty()).then(|| pending_comments.join("\n"));
        pending_comments.clear();
        pending_decorators.clear();
        seq += 1;
        items.push(ParsedPyItem {
            kind: NodeKind::Statement,
            name: format!("__stmt_{seq}__"),
            body,
            leading_trivia,
            order_rank: seq * 100,
            allow_self_bind: false,
        });
    }

    items
}

/// Find the byte offset of the `def`/`async def`/`class` keyword (skipping leading `@decorator` lines).
fn find_def_line_start(body: &str) -> usize {
    let mut offset = 0usize;
    let mut depth = 0i32;
    let mut in_decorator = false;
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim();
        if in_decorator {
            depth += count_brackets_outside_strings(line);
            if depth <= 0 {
                in_decorator = false;
                depth = 0;
            }
            offset += line.len();
            continue;
        }
        if line.starts_with('@') {
            depth = count_brackets_outside_strings(line);
            if depth > 0 {
                in_decorator = true;
            }
            offset += line.len();
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            offset += line.len();
            continue;
        }
        return offset;
    }
    0
}

pub(crate) const fn find_header_colon(src: &str) -> usize {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            i = skip_py_string(bytes, i);
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    src.len()
}

pub(crate) fn extract_py_contract(
    kind: &NodeKind,
    body: &str,
    body_spans: &[SymbolSpanRef],
    behavior_tags: Vec<String>,
) -> Contract {
    let sig_end = if matches!(kind, NodeKind::Const | NodeKind::Statement) {
        body.len()
    } else {
        let def_start = find_def_line_start(body);
        let rel_colon = find_header_colon(&body[def_start..]);
        let colon_abs = def_start + rel_colon;
        if colon_abs < body.len() {
            colon_abs + 1
        } else {
            body.len()
        }
    };
    let prefix_spans: Vec<SymbolSpanRef> = body_spans
        .iter()
        .filter(|s| s.end <= sig_end)
        .cloned()
        .collect();
    let (signature, signature_spans) = normalize_ws_with_spans(&body[..sig_end], &prefix_spans);
    Contract {
        signature,
        behavior_tags,
        signature_spans,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident,
    StringLit { is_fstring: bool },
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Colon,
    Comma,
    Dot,
    Eq,
    Walrus,
    Newline,
    Other,
}

#[derive(Debug, Clone)]
struct PyToken {
    kind: TokKind,
    start: usize,
    end: usize,
}

fn tokenize_py(src: &str) -> Vec<PyToken> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            tokens.push(PyToken {
                kind: TokKind::Newline,
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            let end = skip_py_string(bytes, i);
            tokens.push(PyToken {
                kind: TokKind::StringLit { is_fstring: false },
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let ident = &src[start..i];
            if is_string_prefix(ident) && i < len && (bytes[i] == b'\'' || bytes[i] == b'"') {
                let end = skip_py_string(bytes, i);
                tokens.push(PyToken {
                    kind: TokKind::StringLit {
                        is_fstring: is_fstring_prefix(ident),
                    },
                    start,
                    end,
                });
                i = end;
                continue;
            }
            tokens.push(PyToken {
                kind: TokKind::Ident,
                start,
                end: i,
            });
            continue;
        }
        if b == b':' && i + 1 < len && bytes[i + 1] == b'=' {
            tokens.push(PyToken {
                kind: TokKind::Walrus,
                start: i,
                end: i + 2,
            });
            i += 2;
            continue;
        }
        if b == b'=' && i + 1 < len && bytes[i + 1] == b'=' {
            tokens.push(PyToken {
                kind: TokKind::Other,
                start: i,
                end: i + 2,
            });
            i += 2;
            continue;
        }
        if matches!(b, b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^')
            && i + 1 < len
            && bytes[i + 1] == b'='
        {
            tokens.push(PyToken {
                kind: TokKind::Other,
                start: i,
                end: i + 2,
            });
            i += 2;
            continue;
        }
        let kind = match b {
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b'[' => TokKind::LBracket,
            b']' => TokKind::RBracket,
            b'{' => TokKind::LBrace,
            b'}' => TokKind::RBrace,
            b':' => TokKind::Colon,
            b',' => TokKind::Comma,
            b'.' => TokKind::Dot,
            b'=' => TokKind::Eq,
            _ => TokKind::Other,
        };
        tokens.push(PyToken {
            kind,
            start: i,
            end: i + 1,
        });
        i += 1;
    }
    tokens
}

#[derive(Debug, Clone)]
struct PyScopeFrame {
    range_start: usize,
    range_end: usize,
    locals: BTreeMap<String, Vec<(usize, usize)>>,
    globals: BTreeSet<String>,
    nonlocals: BTreeSet<String>,
}

fn find_matching_close(tokens: &[PyToken], open_idx: usize) -> usize {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokKind::LParen | TokKind::LBracket | TokKind::LBrace => depth += 1,
            TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx;
                }
            }
            _ => {}
        }
    }
    tokens.len().saturating_sub(1)
}

fn collect_target_idents(
    src: &str,
    tokens: &[PyToken],
    from: usize,
    to: usize,
    out: &mut Vec<(String, usize, usize)>,
) {
    let mut idx = from;
    while idx < to {
        if tokens[idx].kind == TokKind::Ident {
            let prev_is_dot = idx > from && tokens[idx - 1].kind == TokKind::Dot;
            let next_is_dot_or_lbracket = idx + 1 < to
                && matches!(tokens[idx + 1].kind, TokKind::Dot | TokKind::LBracket);
            if !prev_is_dot && !next_is_dot_or_lbracket {
                let name = &src[tokens[idx].start..tokens[idx].end];
                if !PY_KEYWORDS.contains(&name) {
                    out.push((name.to_string(), tokens[idx].start, tokens[idx].end));
                }
            }
        }
        idx += 1;
    }
}

/// Analyze lexical scopes inside a Python item body:
/// - Function/method parameter & local scopes (respecting `global` and `nonlocal`!)
/// - Comprehension scopes (`[expr for x in iter if cond]`, `{k: v for k, v in pairs}`, `(x for x in seq)`)
/// - `lambda` parameter scopes
fn analyze_py_scopes(src: &str, tokens: &[PyToken], self_name: &str) -> (Vec<PyScopeFrame>, Option<(usize, usize)>) {
    let mut scopes: Vec<PyScopeFrame> = Vec::new();
    let def_start = find_def_line_start(src);
    let def_tok_idx = tokens
        .iter()
        .position(|t| t.start >= def_start)
        .unwrap_or(0);

    let mut self_decl_span: Option<(usize, usize)> = None;

    if def_tok_idx < tokens.len() && tokens[def_tok_idx].kind == TokKind::Ident {
        let first_kw = &src[tokens[def_tok_idx].start..tokens[def_tok_idx].end];
        let name_tok_idx = if first_kw == "async"
            && def_tok_idx + 2 < tokens.len()
            && &src[tokens[def_tok_idx + 1].start..tokens[def_tok_idx + 1].end] == "def"
        {
            Some(def_tok_idx + 2)
        } else if first_kw == "def" || first_kw == "class" {
            (def_tok_idx + 1 < tokens.len()).then_some(def_tok_idx + 1)
        } else {
            let is_const_decl = tokens[def_tok_idx].start == def_start
                && src[tokens[def_tok_idx].start..tokens[def_tok_idx].end] == *self_name
                && def_tok_idx + 1 < tokens.len()
                && matches!(tokens[def_tok_idx + 1].kind, TokKind::Eq | TokKind::Colon);
            if is_const_decl {
                self_decl_span = Some((tokens[def_tok_idx].start, tokens[def_tok_idx].end));
            }
            None
        };

        if let Some(ni) = name_tok_idx {
            if tokens[ni].kind == TokKind::Ident {
                self_decl_span = Some((tokens[ni].start, tokens[ni].end));
            }
            if first_kw != "class" {
                let colon_byte = def_start + find_header_colon(&src[def_start..]);
                let mut fn_scope = PyScopeFrame {
                    range_start: colon_byte,
                    range_end: src.len(),
                    locals: BTreeMap::new(),
                    globals: BTreeSet::new(),
                    nonlocals: BTreeSet::new(),
                };

                if let Some(lp) = tokens.iter().position(|t| t.start >= tokens[ni].end && t.start < colon_byte && t.kind == TokKind::LParen) {
                    let rp = find_matching_close(tokens, lp);
                    let mut depth = 0usize;
                    let mut in_ann_or_default = false;
                    for ti in (lp + 1)..rp {
                        match tokens[ti].kind {
                            TokKind::LParen | TokKind::LBracket | TokKind::LBrace => depth += 1,
                            TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                                depth = depth.saturating_sub(1);
                            }
                            TokKind::Colon | TokKind::Eq if depth == 0 => in_ann_or_default = true,
                            TokKind::Comma if depth == 0 => in_ann_or_default = false,
                            TokKind::Ident if depth == 0 && !in_ann_or_default => {
                                let name = &src[tokens[ti].start..tokens[ti].end];
                                if !PY_KEYWORDS.contains(&name) {
                                    fn_scope
                                        .locals
                                        .entry(name.to_string())
                                        .or_default()
                                        .push((tokens[ti].start, tokens[ti].end));
                                }
                            }
                            _ => {}
                        }
                    }
                }

                let body_start_tok = tokens
                    .iter()
                    .position(|t| t.start > colon_byte)
                    .unwrap_or(tokens.len());
                collect_block_locals(src, tokens, body_start_tok, tokens.len(), &mut fn_scope);
                for g in &fn_scope.globals {
                    fn_scope.locals.remove(g);
                }
                scopes.push(fn_scope);
            }
        }
    }

    collect_comprehension_and_lambda_scopes(src, tokens, &mut scopes);

    (scopes, self_decl_span)
}

fn collect_block_locals(
    src: &str,
    tokens: &[PyToken],
    from: usize,
    to: usize,
    scope: &mut PyScopeFrame,
) {
    let mut i = from;
    let mut depth = 0usize;
    let mut line_start = from;

    while i < to {
        let tok = &tokens[i];
        match tok.kind {
            TokKind::LParen | TokKind::LBracket | TokKind::LBrace => {
                depth += 1;
                i += 1;
                continue;
            }
            TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            TokKind::Newline if depth == 0 => {
                line_start = i + 1;
                i += 1;
                continue;
            }
            TokKind::Walrus => {
                if i > from && tokens[i - 1].kind == TokKind::Ident {
                    let prev = &tokens[i - 1];
                    let name = &src[prev.start..prev.end];
                    if !PY_KEYWORDS.contains(&name) {
                        scope
                            .locals
                            .entry(name.to_string())
                            .or_default()
                            .push((prev.start, prev.end));
                    }
                }
                i += 1;
                continue;
            }
            _ => {}
        }

        if depth == 0 && i == line_start && tok.kind == TokKind::Ident {
            let word = &src[tok.start..tok.end];
            if word == "global" || word == "nonlocal" {
                let mut j = i + 1;
                while j < to && tokens[j].kind != TokKind::Newline {
                    if tokens[j].kind == TokKind::Ident {
                        let nm = src[tokens[j].start..tokens[j].end].to_string();
                        if word == "global" {
                            scope.globals.insert(nm);
                        } else {
                            scope.nonlocals.insert(nm);
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
            if word == "for" {
                let mut j = i + 1;
                let mut d = 0usize;
                while j < to {
                    match tokens[j].kind {
                        TokKind::LParen | TokKind::LBracket | TokKind::LBrace => d += 1,
                        TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                            d = d.saturating_sub(1);
                        }
                        TokKind::Ident
                            if d == 0 && &src[tokens[j].start..tokens[j].end] == "in" =>
                        {
                            break;
                        }
                        TokKind::Newline if d == 0 => break,
                        _ => {}
                    }
                    j += 1;
                }
                let mut targets = Vec::new();
                collect_target_idents(src, tokens, i + 1, j, &mut targets);
                for (name, s, e) in targets {
                    scope.locals.entry(name).or_default().push((s, e));
                }
                i = j;
                continue;
            }
            if word == "with" || word == "except" {
                let mut j = i + 1;
                while j < to && tokens[j].kind != TokKind::Newline {
                    if tokens[j].kind == TokKind::Ident
                        && &src[tokens[j].start..tokens[j].end] == "as"
                        && j + 1 < to
                        && tokens[j + 1].kind == TokKind::Ident
                    {
                        let t = &tokens[j + 1];
                        let name = &src[t.start..t.end];
                        if !PY_KEYWORDS.contains(&name) {
                            scope
                                .locals
                                .entry(name.to_string())
                                .or_default()
                                .push((t.start, t.end));
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
            if (word == "def" || word == "class")
                && i + 1 < to
                && tokens[i + 1].kind == TokKind::Ident
            {
                let t = &tokens[i + 1];
                let name = &src[t.start..t.end];
                if !PY_KEYWORDS.contains(&name) {
                    scope
                        .locals
                        .entry(name.to_string())
                        .or_default()
                        .push((t.start, t.end));
                }
            }
        }

        if depth == 0 && tok.kind == TokKind::Eq {
            let mut targets = Vec::new();
            let mut end_lhs = i;
            for (k, candidate) in tokens.iter().enumerate().take(i).skip(line_start) {
                if candidate.kind == TokKind::Colon {
                    end_lhs = k;
                    break;
                }
            }
            let has_keyword_head = line_start < to
                && tokens[line_start].kind == TokKind::Ident
                && PY_KEYWORDS.contains(&&src[tokens[line_start].start..tokens[line_start].end]);
            if !has_keyword_head {
                collect_target_idents(src, tokens, line_start, end_lhs, &mut targets);
                for (name, s, e) in targets {
                    scope.locals.entry(name).or_default().push((s, e));
                }
            }
        }

        i += 1;
    }
}

fn collect_comprehension_and_lambda_scopes(
    src: &str,
    tokens: &[PyToken],
    scopes: &mut Vec<PyScopeFrame>,
) {
    let len = tokens.len();
    for i in 0..len {
        if matches!(
            tokens[i].kind,
            TokKind::LBracket | TokKind::LBrace | TokKind::LParen
        ) {
            let close = find_matching_close(tokens, i);
            let mut depth = 0usize;
            let mut first_for: Option<usize> = None;
            let mut comp_locals: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
            let mut j = i + 1;
            while j < close {
                match tokens[j].kind {
                    TokKind::LParen | TokKind::LBracket | TokKind::LBrace => depth += 1,
                    TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                        depth = depth.saturating_sub(1);
                    }
                    TokKind::Ident
                        if depth == 0 && &src[tokens[j].start..tokens[j].end] == "for" =>
                    {
                        if first_for.is_none() {
                            first_for = Some(j);
                        }
                        let mut k = j + 1;
                        let mut d = 0usize;
                        while k < close {
                            match tokens[k].kind {
                                TokKind::LParen | TokKind::LBracket | TokKind::LBrace => d += 1,
                                TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                                    d = d.saturating_sub(1);
                                }
                                TokKind::Ident
                                    if d == 0 && &src[tokens[k].start..tokens[k].end] == "in" =>
                                {
                                    break;
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                        let mut targets = Vec::new();
                        collect_target_idents(src, tokens, j + 1, k, &mut targets);
                        for (name, s, e) in targets {
                            comp_locals.entry(name).or_default().push((s, e));
                        }
                        j = k;
                    }
                    _ => {}
                }
                j += 1;
            }
            if let Some(ff) = first_for {
                if !comp_locals.is_empty() {
                    let mut in_idx = ff + 1;
                    let mut d = 0usize;
                    while in_idx < close {
                        match tokens[in_idx].kind {
                            TokKind::LParen | TokKind::LBracket | TokKind::LBrace => d += 1,
                            TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                                d = d.saturating_sub(1);
                            }
                            TokKind::Ident
                                if d == 0 && &src[tokens[in_idx].start..tokens[in_idx].end] == "in" =>
                            {
                                break;
                            }
                            _ => {}
                        }
                        in_idx += 1;
                    }
                    let mut iter_end_tok = close;
                    let mut d2 = 0usize;
                    for m in (in_idx + 1)..close {
                        match tokens[m].kind {
                            TokKind::LParen | TokKind::LBracket | TokKind::LBrace => d2 += 1,
                            TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                                d2 = d2.saturating_sub(1);
                            }
                            TokKind::Ident
                                if d2 == 0
                                    && matches!(
                                        &src[tokens[m].start..tokens[m].end],
                                        "if" | "for"
                                    ) =>
                            {
                                iter_end_tok = m;
                                break;
                            }
                            _ => {}
                        }
                    }
                    scopes.push(PyScopeFrame {
                        range_start: tokens[i].start,
                        range_end: tokens[in_idx.min(close)].start,
                        locals: comp_locals.clone(),
                        globals: BTreeSet::new(),
                        nonlocals: BTreeSet::new(),
                    });
                    if iter_end_tok < close {
                        scopes.push(PyScopeFrame {
                            range_start: tokens[iter_end_tok].start,
                            range_end: tokens[close].end,
                            locals: comp_locals,
                            globals: BTreeSet::new(),
                            nonlocals: BTreeSet::new(),
                        });
                    }
                }
            }
        } else if tokens[i].kind == TokKind::Ident && &src[tokens[i].start..tokens[i].end] == "lambda" {
            let mut colon_idx = None;
            let mut d = 0usize;
            for (k, tok) in tokens.iter().enumerate().skip(i + 1) {
                match tok.kind {
                    TokKind::LParen | TokKind::LBracket | TokKind::LBrace => d += 1,
                    TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                        if d == 0 {
                            break;
                        }
                        d -= 1;
                    }
                    TokKind::Colon if d == 0 => {
                        colon_idx = Some(k);
                        break;
                    }
                    TokKind::Newline if d == 0 => break,
                    _ => {}
                }
            }
            if let Some(ci) = colon_idx {
                let mut lam_locals: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
                let mut in_def = false;
                let mut pd = 0usize;
                for tok in &tokens[(i + 1)..ci] {
                    match tok.kind {
                        TokKind::LParen | TokKind::LBracket | TokKind::LBrace => pd += 1,
                        TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                            pd = pd.saturating_sub(1);
                        }
                        TokKind::Eq if pd == 0 => in_def = true,
                        TokKind::Comma if pd == 0 => in_def = false,
                        TokKind::Ident if pd == 0 && !in_def => {
                            let name = &src[tok.start..tok.end];
                            if !PY_KEYWORDS.contains(&name) {
                                lam_locals
                                    .entry(name.to_string())
                                    .or_default()
                                    .push((tok.start, tok.end));
                            }
                        }
                        _ => {}
                    }
                }
                let mut end_byte = src.len();
                let mut bd = 0usize;
                for tok in tokens.iter().skip(ci + 1) {
                    match tok.kind {
                        TokKind::LParen | TokKind::LBracket | TokKind::LBrace => bd += 1,
                        TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                            if bd == 0 {
                                end_byte = tok.start;
                                break;
                            }
                            bd -= 1;
                        }
                        TokKind::Comma | TokKind::Newline if bd == 0 => {
                            end_byte = tok.start;
                            break;
                        }
                        _ => {}
                    }
                }
                if !lam_locals.is_empty() {
                    scopes.push(PyScopeFrame {
                        range_start: tokens[ci].end,
                        range_end: end_byte,
                        locals: lam_locals,
                        globals: BTreeSet::new(),
                        nonlocals: BTreeSet::new(),
                    });
                }
            }
        }
    }
}

fn is_shadowed_at(scopes: &[PyScopeFrame], pos: usize, name: &str) -> bool {
    let mut shadowed = false;
    for sc in scopes {
        if pos >= sc.range_start && pos < sc.range_end {
            if sc.globals.contains(name) {
                shadowed = false;
            } else if sc.locals.contains_key(name) || sc.nonlocals.contains(name) {
                shadowed = true;
            }
        }
    }
    shadowed
}

#[allow(clippy::too_many_arguments)]
fn record_py_fstring_expr_spans<F>(
    src: &str,
    str_start: usize,
    str_end: usize,
    scopes: &[PyScopeFrame],
    self_id: &str,
    self_name: &str,
    allow_self_bind: bool,
    resolve: &F,
    spans: &mut Vec<SymbolSpanRef>,
    edges: &mut Vec<Edge>,
    edge_seen: &mut BTreeSet<String>,
    bound: &mut Vec<BoundSymbol>,
    bound_seen: &mut BTreeSet<String>,
) where
    F: Fn(&str) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    let bytes = src.as_bytes();
    let mut q = str_start;
    while q < str_end && bytes[q] != b'\'' && bytes[q] != b'"' {
        q += 1;
    }
    if q >= str_end {
        return;
    }
    let quote = bytes[q];
    let triple = q + 2 < str_end && bytes[q + 1] == quote && bytes[q + 2] == quote;
    let content_start = if triple { q + 3 } else { q + 1 };
    let content_end = if triple {
        str_end.saturating_sub(3)
    } else {
        str_end.saturating_sub(1)
    };

    let mut i = content_start;
    while i < content_end {
        if bytes[i] == b'{' {
            if i + 1 < content_end && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let expr_start = i + 1;
            let mut depth = 1usize;
            let mut p = expr_start;
            let mut expr_end = content_end;
            while p < content_end && depth > 0 {
                if bytes[p] == b'{' {
                    depth += 1;
                } else if bytes[p] == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        expr_end = p;
                        break;
                    }
                } else if bytes[p] == b':' && depth == 1 {
                    expr_end = p;
                    while p < content_end && bytes[p] != b'}' {
                        p += 1;
                    }
                    break;
                }
                p += 1;
            }
            let sub_tokens = tokenize_py(&src[expr_start..expr_end]);
            for (ti, tok) in sub_tokens.iter().enumerate() {
                if tok.kind != TokKind::Ident {
                    continue;
                }
                let abs_start = expr_start + tok.start;
                let abs_end = expr_start + tok.end;
                let ident = &src[abs_start..abs_end];
                if PY_KEYWORDS.contains(&ident) {
                    continue;
                }
                if ti > 0 && sub_tokens[ti - 1].kind == TokKind::Dot {
                    continue;
                }
                if is_shadowed_at(scopes, abs_start, ident) {
                    continue;
                }
                let next_is_call = sub_tokens
                    .get(ti + 1)
                    .is_some_and(|nt| nt.kind == TokKind::LParen);
                if allow_self_bind && ident == self_name {
                    spans.push(SymbolSpanRef {
                        start: abs_start,
                        end: abs_end,
                        target: SymbolRefTarget::SelfDecl,
                        kind: SymbolSpanKind::Reference,
                        binding_mode: SpanBindingMode::Direct,
                    });
                } else if let Some((target_id, target_mod, _)) = resolve(ident) {
                    if target_id != self_id {
                        let shared_tid = ket_core::SharedStr::new(&target_id);
                        spans.push(SymbolSpanRef {
                            start: abs_start,
                            end: abs_end,
                            target: SymbolRefTarget::Node {
                                node_id: shared_tid.clone(),
                            },
                            kind: SymbolSpanKind::Reference,
                            binding_mode: SpanBindingMode::Direct,
                        });
                        let edge_kind = if next_is_call {
                            EdgeKind::Calls
                        } else {
                            EdgeKind::Reads
                        };
                        if edge_seen.insert(format!("{target_id}:{edge_kind:?}")) {
                            edges.push(Edge {
                                to: shared_tid,
                                kind: edge_kind.clone(),
                            });
                        }
                        if bound_seen.insert(format!("{ident}:{target_id}")) {
                            bound.push(BoundSymbol {
                                identifier: ident.to_string(),
                                resolved_node_id: target_id,
                                resolved_module: target_mod,
                                edge_kind,
                            });
                        }
                    }
                }
            }
            i = (p + 1).min(content_end);
            continue;
        }
        i += 1;
    }
}

/// Bind a Python item body using lossless scope-aware analysis, returning exact `SymbolSpanRef`s
/// without mutating source text or escaping `@{...}`.
pub(crate) fn bind_py_body_scoped<F>(
    body: &str,
    self_id: &str,
    self_name: &str,
    allow_self_bind: bool,
    resolve: F,
) -> (Vec<SymbolSpanRef>, Vec<Edge>, Vec<BoundSymbol>)
where
    F: Fn(&str) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    let tokens = tokenize_py(body);
    let (scopes, self_decl_span) = analyze_py_scopes(body, &tokens, self_name);

    let mut spans: Vec<SymbolSpanRef> = Vec::new();
    let mut edges: Vec<Edge> = Vec::new();
    let mut edge_seen: BTreeSet<String> = BTreeSet::new();
    let mut bound: Vec<BoundSymbol> = Vec::new();
    let mut bound_seen: BTreeSet<String> = BTreeSet::new();

    if allow_self_bind {
        if let Some((s, e)) = self_decl_span {
            spans.push(SymbolSpanRef {
                start: s,
                end: e,
                target: SymbolRefTarget::SelfDecl,
                kind: SymbolSpanKind::Declaration,
                binding_mode: SpanBindingMode::Direct,
            });
        }
    }

    let def_start = find_def_line_start(body);
    let header_colon = def_start + find_header_colon(&body[def_start..]);
    let mut decl_param_spans: BTreeSet<(usize, usize)> = BTreeSet::new();
    for sc in &scopes {
        for occs in sc.locals.values() {
            for &(s, e) in occs {
                if s < sc.range_start || (s >= def_start && e <= header_colon) {
                    decl_param_spans.insert((s, e));
                }
            }
        }
    }

    for (ti, tok) in tokens.iter().enumerate() {
        if tok.kind == (TokKind::StringLit { is_fstring: true }) {
            record_py_fstring_expr_spans(
                body,
                tok.start,
                tok.end,
                &scopes,
                self_id,
                self_name,
                allow_self_bind,
                &resolve,
                &mut spans,
                &mut edges,
                &mut edge_seen,
                &mut bound,
                &mut bound_seen,
            );
            continue;
        }
        if tok.kind != TokKind::Ident {
            continue;
        }
        if self_decl_span == Some((tok.start, tok.end)) {
            continue;
        }
        if decl_param_spans.contains(&(tok.start, tok.end)) {
            continue;
        }
        let ident = &body[tok.start..tok.end];
        if PY_KEYWORDS.contains(&ident) {
            continue;
        }
        if ti > 0 && tokens[ti - 1].kind == TokKind::Dot {
            continue;
        }
        let is_kwarg = ti + 1 < tokens.len()
            && tokens[ti + 1].kind == TokKind::Eq
            && (ti == 0 || matches!(tokens[ti - 1].kind, TokKind::LParen | TokKind::Comma));
        if is_kwarg {
            continue;
        }

        let after_slice = &body[tok.end..];
        let next_is_call = tokens
            .get(ti + 1)
            .is_some_and(|nt| nt.kind == TokKind::LParen);

        if is_shadowed_at(&scopes, tok.start, ident) {
            if matches!(ident, "cursor" | "conn" | "db")
                && (after_slice.starts_with(".execute(")
                    || after_slice.starts_with(".executemany("))
            {
                let target = format!("effect:db:{ident}.execute");
                if edge_seen.insert(format!("{target}:EffectDb")) {
                    edges.push(Edge {
                        to: ket_core::SharedStr::from(target),
                        kind: EdgeKind::EffectDb,
                    });
                }
            }
            continue;
        }

        if allow_self_bind && ident == self_name {
            spans.push(SymbolSpanRef {
                start: tok.start,
                end: tok.end,
                target: SymbolRefTarget::SelfDecl,
                kind: SymbolSpanKind::Reference,
                binding_mode: SpanBindingMode::Direct,
            });
            continue;
        }

        if matches!(
            ident,
            "requests" | "httpx" | "urllib" | "urlopen" | "aiohttp" | "socket"
        ) {
            let target = format!("effect:net:{ident}");
            if edge_seen.insert(format!("{target}:EffectNet")) {
                edges.push(Edge {
                    to: ket_core::SharedStr::from(target),
                    kind: EdgeKind::EffectNet,
                });
            }
        } else if matches!(
            ident,
            "sqlite3"
                | "psycopg"
                | "psycopg2"
                | "pymysql"
                | "sqlalchemy"
                | "pymongo"
                | "redis"
                | "asyncpg"
                | "aiomysql"
        ) || (matches!(ident, "cursor" | "conn" | "db")
            && (after_slice.starts_with(".execute(") || after_slice.starts_with(".executemany(")))
        {
            let target = format!("effect:db:{ident}");
            if edge_seen.insert(format!("{target}:EffectDb")) {
                edges.push(Edge {
                    to: ket_core::SharedStr::from(target),
                    kind: EdgeKind::EffectDb,
                });
            }
        }

        if let Some((target_id, target_mod, target_kind)) = resolve(ident) {
            if target_id != self_id {
                let in_decorator = tok.start < def_start;
                let span_kind = if target_kind == NodeKind::Class && !next_is_call && !in_decorator {
                    SymbolSpanKind::TypeReference
                } else {
                    SymbolSpanKind::Reference
                };
                let shared_tid = ket_core::SharedStr::new(&target_id);
                spans.push(SymbolSpanRef {
                    start: tok.start,
                    end: tok.end,
                    target: SymbolRefTarget::Node {
                        node_id: shared_tid.clone(),
                    },
                    kind: span_kind,
                    binding_mode: SpanBindingMode::Direct,
                });
                let edge_kind = if next_is_call || in_decorator {
                    EdgeKind::Calls
                } else {
                    EdgeKind::Reads
                };
                if edge_seen.insert(format!("{target_id}:{edge_kind:?}")) {
                    edges.push(Edge {
                        to: shared_tid,
                        kind: edge_kind.clone(),
                    });
                }
                if bound_seen.insert(format!("{ident}:{target_id}")) {
                    bound.push(BoundSymbol {
                        identifier: ident.to_string(),
                        resolved_node_id: target_id,
                        resolved_module: target_mod,
                        edge_kind,
                    });
                }
            }
        }
    }

    spans.sort_by_key(|s| (s.start, s.end));
    (spans, edges, bound)
}

/// Project a Python `SemanticNode` using lossless `SymbolSpanRef` projection with
/// capture-avoiding alpha-renaming across function params, locals, comprehensions, and lambdas.
pub(crate) fn render_py_node_capture_safe(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if !node.is_span_indexed() {
        return resolve_template(&node.body, graph, Some(node));
    }
    if node.symbol_spans.is_empty() {
        return Ok(node.body.clone());
    }

    let code = &node.body;
    let mut ordered: Vec<&SymbolSpanRef> = node.symbol_spans.iter().collect();
    ordered.sort_by_key(|s| (s.start, s.end));

    let mut any_external_renamed = false;
    let mut external_renames: Vec<(usize, usize, String)> = Vec::new();
    for span in &ordered {
        if span.start > span.end
            || span.end > code.len()
            || !code.is_char_boundary(span.start)
            || !code.is_char_boundary(span.end)
        {
            return Err(format!(
                "Invalid symbol span {}..{} for Python node {}",
                span.start, span.end, node.id
            ));
        }
        if let SymbolRefTarget::Node { node_id } = &span.target {
            let target = graph.get_node(node_id).ok_or_else(|| {
                format!("Dangling symbol reference {node_id} during projection")
            })?;
            if &code[span.start..span.end] != target.name.as_str() {
                any_external_renamed = true;
                external_renames.push((span.start, span.end, target.name.clone()));
            }
        }
    }

    if !any_external_renamed {
        return render_span_indexed(code, &node.symbol_spans, graph, Some(&node.name));
    }

    let tokens = tokenize_py(code);
    let (scopes, _) = analyze_py_scopes(code, &tokens, &node.name);
    let mut all_idents: BTreeSet<String> = tokens
        .iter()
        .filter(|t| t.kind == TokKind::Ident)
        .map(|t| code[t.start..t.end].to_string())
        .collect();
    all_idents.insert(node.name.clone());
    for (_, _, target_name) in &external_renames {
        all_idents.insert(target_name.clone());
    }

    let mut captured: BTreeSet<(usize, String)> = BTreeSet::new();
    for (s_start, _, new_name) in &external_renames {
        for (sc_idx, sc) in scopes.iter().enumerate() {
            if *s_start >= sc.range_start
                && *s_start < sc.range_end
                && !sc.globals.contains(new_name)
                && sc.locals.contains_key(new_name)
            {
                captured.insert((sc_idx, new_name.clone()));
            }
        }
    }

    if captured.is_empty() {
        return render_span_indexed(code, &node.symbol_spans, graph, Some(&node.name));
    }

    let external_span_starts: BTreeSet<usize> = ordered.iter().map(|s| s.start).collect();
    let mut edits: Vec<(usize, usize, String)> = Vec::new();

    for span in &ordered {
        let rep = match &span.target {
            SymbolRefTarget::SelfDecl => node.name.clone(),
            SymbolRefTarget::Node { node_id } => graph
                .get_node(node_id)
                .ok_or_else(|| format!("Dangling symbol reference {node_id} during projection"))?
                .name
                .clone(),
        };
        edits.push((span.start, span.end, rep));
    }

    let mut renamed_spans: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (sc_idx, local_name) in captured {
        let sc = &scopes[sc_idx];
        let mut suffix = 1usize;
        let fresh = loop {
            let cand = format!("{local_name}_{suffix}");
            if !all_idents.contains(&cand) {
                all_idents.insert(cand.clone());
                break cand;
            }
            suffix += 1;
        };

        if let Some(decl_occs) = sc.locals.get(&local_name) {
            for &(s, e) in decl_occs {
                if !external_span_starts.contains(&s) && renamed_spans.insert((s, e)) {
                    edits.push((s, e, fresh.clone()));
                }
            }
        }

        for (ti, tok) in tokens.iter().enumerate() {
            if tok.kind != TokKind::Ident {
                continue;
            }
            if tok.start < sc.range_start || tok.start >= sc.range_end {
                continue;
            }
            if external_span_starts.contains(&tok.start) {
                continue;
            }
            if code[tok.start..tok.end] != local_name {
                continue;
            }
            if ti > 0 && tokens[ti - 1].kind == TokKind::Dot {
                continue;
            }
            let is_kwarg = ti + 1 < tokens.len()
                && tokens[ti + 1].kind == TokKind::Eq
                && (ti == 0 || matches!(tokens[ti - 1].kind, TokKind::LParen | TokKind::Comma));
            if is_kwarg {
                continue;
            }
            if renamed_spans.insert((tok.start, tok.end)) {
                edits.push((tok.start, tok.end, fresh.clone()));
            }
        }
    }

    edits.sort_by_key(|(s, e, _)| (*s, *e));
    let mut out = String::with_capacity(code.len() + 32);
    let mut cursor = 0usize;
    for (s, e, rep) in edits {
        if s < cursor || e > code.len() {
            continue;
        }
        out.push_str(&code[cursor..s]);
        out.push_str(&rep);
        cursor = e;
    }
    out.push_str(&code[cursor..]);
    Ok(out)
}
