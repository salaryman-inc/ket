use crate::incremental::{
    advance_past_line_ending, attach_ts_source_layouts, try_project_incremental_ts_module,
    ResolvedTsImport, TsLookupEntry,
};
use crate::ts_scope::{bind_ts_body_scoped, render_ts_node_capture_safe};
use ket_core::{
    normalize_ws_with_spans, render_contract_signature_normalized, render_span_indexed,
    resolve_template, Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId,
    NodeKind, ProjectedModule, SemanticGraph, SemanticNode, SharedStr, SymbolSpanRef,
};
use ket_lang::registry::{
    BoundSymbol, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use ket_lang::tauri_bridge::extract_tauri_invoke_calls;
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPatternKind, Declaration, ExportDefaultDeclarationKind, ImportDeclarationSpecifier,
    Statement, TSModuleDeclarationName,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::thread;

const PARALLEL_FILE_THRESHOLD: usize = 16;
const MAX_PARALLEL_WORKERS: usize = 8;
const PARSE_WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ParsedTsDecl {
    pub kind: NodeKind,
    pub name: String,
    pub exported: bool,
    pub is_default_export: bool,
    pub text: String,
    pub leading_trivia: Option<String>,
    pub order_rank: i64,
    pub start_offset: usize,
    pub end_offset: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ParsedTsImport {
    pub specifier: String,
    pub local_name: String,
    pub imported_name: String,
    pub clause: String,
    pub is_type_only: bool,
}

#[derive(Debug, Default)]
pub struct ParsedTsFile {
    pub directive: Option<String>,
    pub imports: Vec<ParsedTsImport>,
    pub decls: Vec<ParsedTsDecl>,
    pub header_end_floor: usize,
}

fn rel_posix(root: &Path, abs: &Path) -> String {
    abs.strip_prefix(root)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn file_to_ts_module(root: &Path, abs: &Path) -> ModuleName {
    let rel = rel_posix(root, abs);
    let no_ext = rel
        .strip_suffix(".tsx")
        .or_else(|| rel.strip_suffix(".cjs"))
        .or_else(|| rel.strip_suffix(".mjs"))
        .or_else(|| rel.strip_suffix(".jsx"))
        .or_else(|| rel.strip_suffix(".js"))
        .or_else(|| rel.strip_suffix(".ts"))
        .unwrap_or(&rel);
    no_ext
        .replace('/', "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn load_tsconfig_paths_from_text(raw: &str) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(raw) {
        let base_url = json
            .get("compilerOptions")
            .and_then(|c| c.get("baseUrl"))
            .and_then(|b| b.as_str())
            .unwrap_or(".");
        let base_dir = Path::new(base_url);
        if let Some(paths) = json
            .get("compilerOptions")
            .and_then(|c| c.get("paths"))
            .and_then(|p| p.as_object())
        {
            for (alias, targets) in paths {
                if let Some(first) = targets
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                {
                    let alias_prefix = alias.trim_end_matches('*').to_string();
                    let target_prefix = first.trim_end_matches('*');
                    out.push((alias_prefix, base_dir.join(target_prefix)));
                }
            }
        }
    }
    out
}

fn load_tsconfig_paths(sources: &crate::Sources<'_>) -> Vec<(String, PathBuf)> {
    sources
        .get(Path::new("tsconfig.json"))
        .map_or_else(Vec::new, |raw| load_tsconfig_paths_from_text(raw))
}

fn package_path(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => result.push(name),
            Component::CurDir => {}
            Component::ParentDir if result.pop() => {}
            _ => return None,
        }
    }
    Some(result)
}

fn resolve_import_target_module(
    source_dir: &Path,
    from_file: &Path,
    specifier: &str,
    tsconfig_paths: &[(String, PathBuf)],
    known_files: &HashMap<PathBuf, SharedStr>,
) -> Option<SharedStr> {
    let mut candidates = Vec::new();
    if specifier.starts_with('.') {
        let base = from_file.parent().unwrap_or(source_dir).join(specifier);
        candidates.push(base);
    } else {
        for (prefix, target_base) in tsconfig_paths {
            if let Some(rest) = specifier.strip_prefix(prefix.as_str()) {
                candidates.push(target_base.join(rest));
            }
        }
    }

    for cand in candidates {
        let mut tries = vec![cand.clone()];
        let s = cand.to_string_lossy().to_string();
        if let Some(stem) = s.strip_suffix(".js").or_else(|| s.strip_suffix(".JS")) {
            tries.push(PathBuf::from(format!("{stem}.ts")));
            tries.push(PathBuf::from(format!("{stem}.tsx")));
        }
        tries.push(PathBuf::from(format!("{s}.ts")));
        tries.push(PathBuf::from(format!("{s}.tsx")));
        tries.push(cand.join("index.ts"));
        tries.push(cand.join("index.tsx"));
        for ext in ["js", "jsx", "mjs", "cjs"] {
            tries.push(PathBuf::from(format!("{s}.{ext}")));
            tries.push(cand.join(format!("index.{ext}")));
        }

        for t in tries {
            if let Some(canon) = package_path(&t) {
                if let Some(m) = known_files.get(&canon) {
                    return Some(m.clone());
                }
            }
        }
    }
    None
}

fn decl_info(decl: &Declaration<'_>) -> Option<(NodeKind, String)> {
    match decl {
        Declaration::FunctionDeclaration(f) => {
            f.id.as_ref()
                .map(|id| (NodeKind::Function, id.name.as_str().to_string()))
        }
        Declaration::ClassDeclaration(c) => {
            c.id.as_ref()
                .map(|id| (NodeKind::Class, id.name.as_str().to_string()))
        }
        Declaration::TSTypeAliasDeclaration(t) => {
            Some((NodeKind::Type, t.id.name.as_str().to_string()))
        }
        Declaration::TSInterfaceDeclaration(i) => {
            Some((NodeKind::Type, i.id.name.as_str().to_string()))
        }
        Declaration::TSEnumDeclaration(e) => Some((NodeKind::Type, e.id.name.as_str().to_string())),
        Declaration::TSModuleDeclaration(ns) => match &ns.id {
            TSModuleDeclarationName::Identifier(id) => {
                Some((NodeKind::Const, id.name.as_str().to_string()))
            }
            TSModuleDeclarationName::StringLiteral(_) => None,
        },
        Declaration::VariableDeclaration(v) => v.declarations.first().and_then(|d| {
            if let BindingPatternKind::BindingIdentifier(ref id) = d.id.kind {
                Some((NodeKind::Const, id.name.as_str().to_string()))
            } else {
                None
            }
        }),
        Declaration::TSImportEqualsDeclaration(_) => None,
    }
}

const fn merged_decl_kind(existing: &NodeKind, incoming: &NodeKind) -> NodeKind {
    match (existing, incoming) {
        (NodeKind::Function, _) | (_, NodeKind::Function) => NodeKind::Function,
        (NodeKind::Class, _) | (_, NodeKind::Class) => NodeKind::Class,
        (NodeKind::Const, _) | (_, NodeKind::Const) => NodeKind::Const,
        _ => NodeKind::Type,
    }
}

/// Fast import-only `oxc_parser` pass matching `parse_ts_with_oxc(...).imports` exactly.
pub fn parse_ts_imports_with_oxc(file_name: &str, source: &str) -> Vec<ParsedTsImport> {
    if !source.contains("import") {
        return Vec::new();
    }
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_name).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, source, source_type).parse();
    let mut imports = Vec::new();
    for stmt in &ret.program.body {
        if let Statement::ImportDeclaration(imp) = stmt {
            let Some(ref specs) = imp.specifiers else {
                continue;
            };
            if specs.is_empty() {
                continue;
            }
            let spec = imp.source.value.as_str().to_string();
            let is_type_only = imp.import_kind.is_type();
            for sp_item in specs {
                match sp_item {
                    ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                        let local = d.local.name.as_str().to_string();
                        imports.push(ParsedTsImport {
                            specifier: spec.clone(),
                            local_name: local.clone(),
                            imported_name: "default".to_string(),
                            clause: local,
                            is_type_only,
                        });
                    }
                    ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                        let local = ns.local.name.as_str().to_string();
                        imports.push(ParsedTsImport {
                            specifier: spec.clone(),
                            local_name: local.clone(),
                            imported_name: "*".to_string(),
                            clause: format!("* as {local}"),
                            is_type_only,
                        });
                    }
                    ImportDeclarationSpecifier::ImportSpecifier(named) => {
                        let imported = named.imported.name().as_str().to_string();
                        let local = named.local.name.as_str().to_string();
                        let clause = if imported == local {
                            format!("{{ {local} }}")
                        } else {
                            format!("{{ {imported} as {local} }}")
                        };
                        imports.push(ParsedTsImport {
                            specifier: spec.clone(),
                            local_name: local,
                            imported_name: imported,
                            clause,
                            is_type_only: is_type_only || named.import_kind.is_type(),
                        });
                    }
                }
            }
        }
    }
    imports
}

/// Extract imports for a batch of `(path, source)` files, preserving input order.
pub fn parse_ts_imports_batch(files: &[(String, String)]) -> Result<Vec<Vec<ParsedTsImport>>, String> {
    if files.len() < PARALLEL_FILE_THRESHOLD {
        return Ok(files
            .iter()
            .map(|(path, source)| parse_ts_imports_with_oxc(path, source))
            .collect());
    }
    let worker_count = thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 8)
        .min(files.len());
    if worker_count <= 1 {
        return Ok(files
            .iter()
            .map(|(path, source)| parse_ts_imports_with_oxc(path, source))
            .collect());
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let worker_results: Vec<Vec<(usize, Vec<ParsedTsImport>)>> = thread::scope(|scope| {
        let next_ref = &next_idx;
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let handle = thread::Builder::new()
                .stack_size(PARSE_WORKER_STACK_BYTES)
                .spawn_scoped(scope, move || {
                    let mut part = Vec::new();
                    loop {
                        let start = next_ref.fetch_add(8, std::sync::atomic::Ordering::Relaxed);
                        if start >= files.len() {
                            break;
                        }
                        let end = (start + 8).min(files.len());
                        for (offset, (path, source)) in files[start..end].iter().enumerate() {
                            part.push((start + offset, parse_ts_imports_with_oxc(path, source)));
                        }
                    }
                    part
                })
                .map_err(|e| format!("Failed to spawn TS import parser worker: {e}"))?;
            handles.push(handle);
        }
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(
                handle
                    .join()
                    .map_err(|_| "TS import parser worker panicked".to_string())?,
            );
        }
        Ok::<_, String>(out)
    })?;
    let mut results: Vec<Vec<ParsedTsImport>> = vec![Vec::new(); files.len()];
    for part in worker_results {
        for (idx, imps) in part {
            results[idx] = imps;
        }
    }
    Ok(results)
}

/// Real `oxc_parser` AST extraction for TypeScript & TSX source!
pub fn parse_ts_with_oxc(file_name: &str, source: &str) -> ParsedTsFile {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_name).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, source, source_type).parse();
    let program = &ret.program;

    let mut out = ParsedTsFile::default();
    if let Some(dir) = program.directives.first() {
        out.directive = Some(dir.expression.value.as_str().to_string());
    }

    let comments: Vec<(usize, usize)> = program
        .comments
        .iter()
        .map(|c| (c.span.start as usize, c.span.end as usize))
        .collect();

    let mut prev_stmt_end = program.directives.last().map_or(0, |d| d.span.end as usize);
    if prev_stmt_end > 0 {
        out.header_end_floor = advance_past_line_ending(source, prev_stmt_end);
    }
    let mut pending_trivia: Vec<&str> = Vec::new();
    let mut seq = 0i64;

    for stmt in &program.body {
        let sp = stmt.span();
        let s_start = sp.start as usize;
        let s_end = sp.end as usize;

        for &(cs, ce) in &comments {
            if cs >= prev_stmt_end && ce <= s_start {
                pending_trivia.push(&source[cs..ce]);
            }
        }

        if let Statement::ImportDeclaration(imp) = stmt {
            let spec = imp.source.value.as_str().to_string();
            let is_type_only = imp.import_kind.is_type();
            if let Some(ref specs) = imp.specifiers {
                if !specs.is_empty() {
                    if out.decls.is_empty() {
                        out.header_end_floor = advance_past_line_ending(source, s_end);
                    }
                    for sp_item in specs {
                        match sp_item {
                            ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                                let local = d.local.name.as_str().to_string();
                                out.imports.push(ParsedTsImport {
                                    specifier: spec.clone(),
                                    local_name: local.clone(),
                                    imported_name: "default".to_string(),
                                    clause: local,
                                    is_type_only,
                                });
                            }
                            ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                                let local = ns.local.name.as_str().to_string();
                                out.imports.push(ParsedTsImport {
                                    specifier: spec.clone(),
                                    local_name: local.clone(),
                                    imported_name: "*".to_string(),
                                    clause: format!("* as {local}"),
                                    is_type_only,
                                });
                            }
                            ImportDeclarationSpecifier::ImportSpecifier(named) => {
                                let imported = named.imported.name().as_str().to_string();
                                let local = named.local.name.as_str().to_string();
                                let clause = if imported == local {
                                    format!("{{ {local} }}")
                                } else {
                                    format!("{{ {imported} as {local} }}")
                                };
                                out.imports.push(ParsedTsImport {
                                    specifier: spec.clone(),
                                    local_name: local,
                                    imported_name: imported,
                                    clause,
                                    is_type_only: is_type_only || named.import_kind.is_type(),
                                });
                            }
                        }
                    }
                    prev_stmt_end = s_end;
                    continue;
                }
            }
        }

        let extracted = match stmt {
            Statement::ExportNamedDeclaration(exp) => exp
                .declaration
                .as_ref()
                .and_then(decl_info)
                .map(|(k, n)| (k, n, true, false)),
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => Some((
                    NodeKind::Function,
                    f.id.as_ref()
                        .map_or_else(|| "default".to_string(), |i| i.name.as_str().to_string()),
                    true,
                    true,
                )),
                ExportDefaultDeclarationKind::ClassDeclaration(c) => Some((
                    NodeKind::Class,
                    c.id.as_ref()
                        .map_or_else(|| "default".to_string(), |i| i.name.as_str().to_string()),
                    true,
                    true,
                )),
                _ => None,
            },
            Statement::FunctionDeclaration(f) => f.id.as_ref().map(|i| {
                (
                    NodeKind::Function,
                    i.name.as_str().to_string(),
                    false,
                    false,
                )
            }),
            Statement::ClassDeclaration(c) => {
                c.id.as_ref()
                    .map(|i| (NodeKind::Class, i.name.as_str().to_string(), false, false))
            }
            Statement::TSTypeAliasDeclaration(t) => {
                Some((NodeKind::Type, t.id.name.as_str().to_string(), false, false))
            }
            Statement::TSInterfaceDeclaration(i) => {
                Some((NodeKind::Type, i.id.name.as_str().to_string(), false, false))
            }
            Statement::TSEnumDeclaration(e) => {
                Some((NodeKind::Type, e.id.name.as_str().to_string(), false, false))
            }
            Statement::TSModuleDeclaration(ns) => match &ns.id {
                TSModuleDeclarationName::Identifier(id) => {
                    Some((NodeKind::Const, id.name.as_str().to_string(), false, false))
                }
                TSModuleDeclarationName::StringLiteral(_) => None,
            },
            Statement::VariableDeclaration(v) => v.declarations.first().and_then(|d| {
                if let BindingPatternKind::BindingIdentifier(ref id) = d.id.kind {
                    Some((NodeKind::Const, id.name.as_str().to_string(), false, false))
                } else {
                    None
                }
            }),
            _ => None,
        };

        seq += 1;
        let leading_trivia = if pending_trivia.is_empty() {
            None
        } else {
            let joined = pending_trivia.join("\n");
            pending_trivia.clear();
            Some(joined)
        };
        let (kind, name, exported, is_default_export) = extracted.unwrap_or_else(|| {
            let is_exp = matches!(
                stmt,
                Statement::ExportNamedDeclaration(_)
                    | Statement::ExportAllDeclaration(_)
                    | Statement::ExportDefaultDeclaration(_)
            );
            (
                NodeKind::Statement,
                format!("__stmt_{seq}__"),
                is_exp,
                false,
            )
        });

        let can_merge = kind != NodeKind::Statement && !name.starts_with("__stmt_");
        if can_merge {
            if let Some(prev_idx) = out
                .decls
                .iter()
                .position(|d| d.kind != NodeKind::Statement && d.name == name)
            {
                let is_contiguous = prev_idx + 1 == out.decls.len()
                    && out.decls[prev_idx].end_offset == prev_stmt_end;
                if is_contiguous {
                    let prev = &mut out.decls[prev_idx];
                    prev.kind = merged_decl_kind(&prev.kind, &kind);
                    prev.exported = prev.exported || exported;
                    prev.is_default_export = prev.is_default_export || is_default_export;
                    prev.end_offset = s_end;
                    prev.text = source[prev.start_offset..s_end].to_string();
                    prev_stmt_end = s_end;
                    continue;
                }
            }
        }

        out.decls.push(ParsedTsDecl {
            kind,
            name,
            exported,
            is_default_export,
            text: source[s_start..s_end].to_string(),
            leading_trivia,
            order_rank: seq * 100,
            start_offset: s_start,
            end_offset: s_end,
        });
        prev_stmt_end = s_end;
    }

    out
}

pub(crate) fn ts_signature_byte_end(kind: &NodeKind, body: &str) -> usize {
    if matches!(kind, NodeKind::Type) {
        return body.len();
    }
    let bytes = body.as_bytes();
    let mut depth_paren = 0usize;
    let mut depth_angle = 0usize;
    let mut depth_bracket = 0usize;
    let mut i = 0usize;
    let mut last_semi = None;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if ch == b'"' || ch == b'\'' || ch == b'`' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == ch {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == b'(' {
            depth_paren += 1;
        } else if ch == b')' {
            depth_paren = depth_paren.saturating_sub(1);
        } else if ch == b'[' {
            depth_bracket += 1;
        } else if ch == b']' {
            depth_bracket = depth_bracket.saturating_sub(1);
        } else if ch == b'<' {
            depth_angle += 1;
        } else if ch == b'>' && (i == 0 || bytes[i - 1] != b'=') {
            depth_angle = depth_angle.saturating_sub(1);
        } else if ch == b'{' && depth_paren == 0 && depth_angle == 0 && depth_bracket == 0 {
            return i;
        } else if ch == b';' && depth_paren == 0 && depth_angle == 0 && depth_bracket == 0 {
            if matches!(kind, NodeKind::Function) {
                last_semi = Some(i);
            } else {
                return i;
            }
        }
        i += 1;
    }
    last_semi.unwrap_or(body.len())
}

pub fn extract_ts_contract(
    kind: &NodeKind,
    body: &str,
    body_spans: &[SymbolSpanRef],
    behavior_tags: Vec<String>,
) -> Contract {
    let end = ts_signature_byte_end(kind, body);
    let prefix_spans: Vec<SymbolSpanRef> = body_spans
        .iter()
        .filter(|s| s.end <= end)
        .cloned()
        .collect();
    let (signature, signature_spans) = normalize_ws_with_spans(&body[..end], &prefix_spans);
    Contract {
        signature,
        behavior_tags,
        signature_spans,
    }
}

pub fn bind_ts_body<F>(
    body: &str,
    self_id: &str,
    self_name: &str,
    resolve_sym: F,
) -> (Vec<SymbolSpanRef>, Vec<Edge>, Vec<BoundSymbol>)
where
    F: Fn(&str) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    bind_ts_body_scoped(body, self_id, self_name, resolve_sym)
}

pub(crate) fn relative_import_specifier(from_file_path: &str, to_file_path: &str) -> String {
    let from_parts: Vec<&str> = from_file_path.split('/').collect();
    let to_parts: Vec<&str> = to_file_path.split('/').collect();
    let from_dir = &from_parts[..from_parts.len().saturating_sub(1)];
    let to_dir = &to_parts[..to_parts.len().saturating_sub(1)];
    let to_file = to_parts.last().copied().unwrap_or(to_file_path);

    let mut common = 0;
    while common < from_dir.len() && common < to_dir.len() && from_dir[common] == to_dir[common] {
        common += 1;
    }
    let ups = from_dir.len() - common;
    let mut rel = Vec::new();
    if ups == 0 {
        rel.push(".");
    } else {
        rel.resize(ups, "..");
    }
    for seg in &to_dir[common..] {
        rel.push(seg);
    }
    rel.push(to_file);
    rel.join("/")
}

const fn ts_decl_prefix(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Type => "ty",
        NodeKind::Const => "const",
        NodeKind::Class => "cls",
        NodeKind::Statement => "stmt",
        _ => "fn",
    }
}

fn format_ts_node_id(
    kind: &NodeKind,
    module: &str,
    name: &str,
    id_suffix: Option<NonZeroU32>,
) -> NodeId {
    let prefix = ts_decl_prefix(kind);
    let suffix_extra = if id_suffix.is_some() { 12 } else { 0 };
    let mut id = String::with_capacity(2 + prefix.len() + module.len() + name.len() + suffix_extra);
    id.push_str(prefix);
    id.push('_');
    id.push_str(module);
    id.push('_');
    id.push_str(name);
    if let Some(suffix) = id_suffix {
        let _ = write!(id, "__{suffix}");
    }
    id
}

fn allocate_ts_id_suffix(
    used_ids: &mut HashSet<Box<str>>,
    kind: &NodeKind,
    module: &str,
    name: &str,
) -> Option<NonZeroU32> {
    let base_id = format_ts_node_id(kind, module, name, None);
    if used_ids.insert(base_id.into_boxed_str()) {
        return None;
    }
    let mut suffix = 2u32;
    loop {
        let nz = NonZeroU32::new(suffix).expect("collision suffix >= 2");
        let candidate = format_ts_node_id(kind, module, name, Some(nz));
        if used_ids.insert(candidate.into_boxed_str()) {
            return Some(nz);
        }
        suffix = suffix
            .checked_add(1)
            .expect("node ID collision suffix overflowed u32");
    }
}

#[derive(Debug, Clone)]
struct CompactTsSymbol {
    file_path: SharedStr,
    id_suffix: Option<NonZeroU32>,
    kind: NodeKind,
}

#[derive(Debug, Default)]
struct TsModuleSymbols {
    entries: Vec<(Box<str>, CompactTsSymbol)>,
    sorted: bool,
}

impl TsModuleSymbols {
    fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }

    fn push(&mut self, name: Box<str>, symbol: CompactTsSymbol) {
        self.entries.push((name, symbol));
        self.sorted = false;
    }

    fn finalize(&mut self) {
        if self.sorted {
            return;
        }
        if self.entries.len() > 1 {
            // Stable sort preserves insertion order for duplicate names so keeping the last
            // entry of each equal-name run matches HashMap::insert overwrite semantics.
            self.entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut write = 0usize;
            for read in 0..self.entries.len() {
                let is_last_of_run = read + 1 == self.entries.len()
                    || self.entries[read].0 != self.entries[read + 1].0;
                if is_last_of_run {
                    if write != read {
                        self.entries.swap(write, read);
                    }
                    write += 1;
                }
            }
            self.entries.truncate(write);
        }
        self.entries.shrink_to_fit();
        self.sorted = true;
    }

    fn get(&self, ident: &str) -> Option<(&str, &CompactTsSymbol)> {
        if self.sorted {
            let idx = self
                .entries
                .binary_search_by(|(name, _)| name.as_ref().cmp(ident))
                .ok()?;
            let (name, sym) = &self.entries[idx];
            Some((name.as_ref(), sym))
        } else {
            self.entries
                .iter()
                .rev()
                .find(|(name, _)| name.as_ref() == ident)
                .map(|(name, sym)| (name.as_ref(), sym))
        }
    }
}

type ParsedTsEntry<'a> = (PathBuf, String, ModuleName, &'a str, ParsedTsFile);

fn parse_ts_batch<'a>(
    source_dir: &Path,
    ts_files: &[PathBuf],
    sources: &crate::Sources<'a>,
) -> Result<Vec<ParsedTsEntry<'a>>, String> {
    let parse_one = |abs: &Path| -> Result<ParsedTsEntry<'a>, String> {
            let rel = rel_posix(source_dir, abs);
            let module = file_to_ts_module(source_dir, abs);
            let src = *sources.get(abs).ok_or("Missing source")?;
            let parsed = parse_ts_with_oxc(&rel, src);
            Ok((abs.to_path_buf(), rel, module, src, parsed))
        };

    if ts_files.len() >= PARALLEL_FILE_THRESHOLD {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_PARALLEL_WORKERS)
            .min(ts_files.len());
        let chunk_size = ts_files.len().div_ceil(workers);
        let chunk_results: Vec<Result<Vec<_>, String>> = thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in ts_files.chunks(chunk_size) {
                let handle = thread::Builder::new()
                    .name("ket-ts-parse".into())
                    .stack_size(PARSE_WORKER_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        chunk
                            .iter()
                            .map(|p| parse_one(p))
                            .collect::<Result<Vec<_>, String>>()
                    })
                    .map_err(|e| format!("Failed to spawn ts parse worker: {e}"))?;
                handles.push(handle);
            }
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(
                    handle
                        .join()
                        .map_err(|_| "ts parse worker panicked".to_string())?,
                );
            }
            Ok::<_, String>(out)
        })?;
        let mut combined = Vec::with_capacity(ts_files.len());
        for res in chunk_results {
            combined.extend(res?);
        }
        Ok(combined)
    } else {
        ts_files.iter().map(|p| parse_one(p)).collect()
    }
}

fn parse_ts_for_index(file_name: &str, source: &str) -> Vec<(NodeKind, String)> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_name).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, source, source_type).parse();
    let program = &ret.program;

    let mut decls: Vec<(NodeKind, String, usize)> = Vec::new();
    let mut prev_stmt_end = program.directives.last().map_or(0, |d| d.span.end as usize);
    let mut seq = 0i64;

    for stmt in &program.body {
        let sp = stmt.span();
        let s_end = sp.end as usize;

        if let Statement::ImportDeclaration(imp) = stmt {
            if let Some(ref specs) = imp.specifiers {
                if !specs.is_empty() {
                    prev_stmt_end = s_end;
                    continue;
                }
            }
        }

        let extracted = match stmt {
            Statement::ExportNamedDeclaration(exp) => exp.declaration.as_ref().and_then(decl_info),
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => Some((
                    NodeKind::Function,
                    f.id.as_ref()
                        .map_or_else(|| "default".to_string(), |i| i.name.as_str().to_string()),
                )),
                ExportDefaultDeclarationKind::ClassDeclaration(c) => Some((
                    NodeKind::Class,
                    c.id.as_ref()
                        .map_or_else(|| "default".to_string(), |i| i.name.as_str().to_string()),
                )),
                _ => None,
            },
            Statement::FunctionDeclaration(f) => {
                f.id.as_ref()
                    .map(|i| (NodeKind::Function, i.name.as_str().to_string()))
            }
            Statement::ClassDeclaration(c) => {
                c.id.as_ref()
                    .map(|i| (NodeKind::Class, i.name.as_str().to_string()))
            }
            Statement::TSTypeAliasDeclaration(t) => {
                Some((NodeKind::Type, t.id.name.as_str().to_string()))
            }
            Statement::TSInterfaceDeclaration(i) => {
                Some((NodeKind::Type, i.id.name.as_str().to_string()))
            }
            Statement::TSEnumDeclaration(e) => {
                Some((NodeKind::Type, e.id.name.as_str().to_string()))
            }
            Statement::TSModuleDeclaration(ns) => match &ns.id {
                TSModuleDeclarationName::Identifier(id) => {
                    Some((NodeKind::Const, id.name.as_str().to_string()))
                }
                TSModuleDeclarationName::StringLiteral(_) => None,
            },
            Statement::VariableDeclaration(v) => v.declarations.first().and_then(|d| {
                if let BindingPatternKind::BindingIdentifier(ref id) = d.id.kind {
                    Some((NodeKind::Const, id.name.as_str().to_string()))
                } else {
                    None
                }
            }),
            _ => None,
        };

        seq += 1;
        let (kind, name) = extracted.unwrap_or_else(|| (NodeKind::Statement, format!("__stmt_{seq}__")));

        let can_merge = kind != NodeKind::Statement && !name.starts_with("__stmt_");
        if can_merge {
            if let Some(prev_idx) = decls
                .iter()
                .position(|(k, n, _)| *k != NodeKind::Statement && *n == name)
            {
                let is_contiguous =
                    prev_idx + 1 == decls.len() && decls[prev_idx].2 == prev_stmt_end;
                if is_contiguous {
                    let prev = &mut decls[prev_idx];
                    prev.0 = merged_decl_kind(&prev.0, &kind);
                    prev.2 = s_end;
                    prev_stmt_end = s_end;
                    continue;
                }
            }
        }

        decls.push((kind, name, s_end));
        prev_stmt_end = s_end;
    }

    decls.into_iter().map(|(k, n, _)| (k, n)).collect()
}

type IndexedTsEntry = (PathBuf, String, ModuleName, Vec<(NodeKind, String)>);

fn index_ts_batch(
    source_dir: &Path,
    ts_files: &[PathBuf],
    sources: &crate::Sources<'_>,
) -> Result<Vec<IndexedTsEntry>, String> {
    let index_one = |abs: &Path| -> Result<IndexedTsEntry, String> {
        let rel = rel_posix(source_dir, abs);
        let module = file_to_ts_module(source_dir, abs);
        let src = *sources.get(abs).ok_or("Missing source")?;
        let decls = parse_ts_for_index(&rel, src);
        Ok((abs.to_path_buf(), rel, module, decls))
    };

    if ts_files.len() >= PARALLEL_FILE_THRESHOLD {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_PARALLEL_WORKERS)
            .min(ts_files.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let worker_results: Vec<Result<Vec<(usize, IndexedTsEntry)>, String>> =
            thread::scope(|scope| {
                let next_ref = &next_idx;
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let handle = thread::Builder::new()
                        .name("ket-ts-index".into())
                        .stack_size(PARSE_WORKER_STACK_BYTES)
                        .spawn_scoped(scope, move || {
                            let mut part = Vec::new();
                            loop {
                                let start = next_ref
                                    .fetch_add(4, std::sync::atomic::Ordering::Relaxed);
                                if start >= ts_files.len() {
                                    break;
                                }
                                let end = (start + 4).min(ts_files.len());
                                for (offset, abs) in ts_files[start..end].iter().enumerate() {
                                    part.push((start + offset, index_one(abs)?));
                                }
                            }
                            Ok::<_, String>(part)
                        })
                        .map_err(|e| format!("Failed to spawn ts index worker: {e}"))?;
                    handles.push(handle);
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| "ts index worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?;
        let mut ordered: Vec<Option<IndexedTsEntry>> = vec![None; ts_files.len()];
        for res in worker_results {
            for (idx, item) in res? {
                ordered[idx] = Some(item);
            }
        }
        Ok(ordered.into_iter().flatten().collect())
    } else {
        ts_files.iter().map(|p| index_one(p)).collect()
    }
}

struct TsStagedParse {
    root: PathBuf,
    tsconfig_paths: Vec<(String, PathBuf)>,
    known_files: HashMap<PathBuf, SharedStr>,
    mod_lookup: HashMap<SharedStr, TsModuleSymbols>,
    used_ids: HashSet<Box<str>>,
    override_ids: HashMap<(SharedStr, usize), NonZeroU32>,
    indexing_finished: bool,
    max_workers: Option<usize>,
}

impl TsStagedParse {
    fn new(root: PathBuf, tsconfig_paths: Vec<(String, PathBuf)>) -> Self {
        Self {
            root,
            tsconfig_paths,
            known_files: HashMap::new(),
            mod_lookup: HashMap::new(),
            used_ids: HashSet::new(),
            override_ids: HashMap::new(),
            indexing_finished: false,
            max_workers: None,
        }
    }

    fn effective_workers(&self, count: usize) -> usize {
        let cap = self
            .max_workers
            .map_or(MAX_PARALLEL_WORKERS, |v| v.clamp(1, MAX_PARALLEL_WORKERS));
        thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(cap)
            .min(count)
            .max(1)
    }

    fn finish_indexing(&mut self) {
        if self.indexing_finished {
            return;
        }
        self.indexing_finished = true;
        self.used_ids = HashSet::new();
        for symbols in self.mod_lookup.values_mut() {
            symbols.finalize();
        }
        self.mod_lookup.shrink_to_fit();
        self.override_ids.shrink_to_fit();
        self.known_files.shrink_to_fit();
    }

    fn lookup_mod_sym(&self, module: &str, ident: &str) -> Option<TsLookupEntry> {
        let (mod_key, symbols) = self.mod_lookup.get_key_value(module)?;
        let (sym_name, entry) = symbols.get(ident)?;
        Some(TsLookupEntry {
            id: SharedStr::from(format_ts_node_id(
                &entry.kind,
                mod_key.as_str(),
                sym_name,
                entry.id_suffix,
            )),
            module: mod_key.clone(),
            kind: entry.kind.clone(),
            file_path: entry.file_path.clone(),
            name: sym_name.to_owned(),
        })
    }

    fn index_decl_summaries(&mut self, entries: Vec<IndexedTsEntry>) {
        for (abs, rel, module, decls) in entries {
            let shared_module = self
                .mod_lookup
                .get_key_value(module.as_str())
                .map_or_else(|| SharedStr::from(module.as_str()), |(k, _)| k.clone());
            self.known_files.insert(abs, shared_module.clone());
            if decls.is_empty() {
                continue;
            }
            let shared_rel = SharedStr::from(rel);
            let mod_entry = self.mod_lookup.entry(shared_module).or_default();
            mod_entry.reserve(decls.len());
            for (idx, (kind, name)) in decls.into_iter().enumerate() {
                let id_suffix = allocate_ts_id_suffix(&mut self.used_ids, &kind, &module, &name);
                if let Some(suffix) = id_suffix {
                    self.override_ids.insert((shared_rel.clone(), idx), suffix);
                }
                mod_entry.push(
                    name.into_boxed_str(),
                    CompactTsSymbol {
                        file_path: shared_rel.clone(),
                        id_suffix,
                        kind,
                    },
                );
            }
        }
    }

    fn index_parsed(&mut self, parsed_files: &[(PathBuf, String, ModuleName, &str, ParsedTsFile)]) {
        for (abs, rel, module, _, parsed) in parsed_files {
            let shared_module = self
                .mod_lookup
                .get_key_value(module.as_str())
                .map_or_else(|| SharedStr::new(module), |(k, _)| k.clone());
            self.known_files.insert(abs.clone(), shared_module.clone());
            if parsed.decls.is_empty() {
                continue;
            }
            let shared_rel = SharedStr::new(rel);
            let mod_entry = self.mod_lookup.entry(shared_module).or_default();
            mod_entry.reserve(parsed.decls.len());
            for (idx, d) in parsed.decls.iter().enumerate() {
                let id_suffix =
                    allocate_ts_id_suffix(&mut self.used_ids, &d.kind, module, &d.name);
                if let Some(suffix) = id_suffix {
                    self.override_ids.insert((shared_rel.clone(), idx), suffix);
                }
                mod_entry.push(
                    d.name.clone().into_boxed_str(),
                    CompactTsSymbol {
                        file_path: shared_rel.clone(),
                        id_suffix,
                        kind: d.kind.clone(),
                    },
                );
            }
        }
    }

    fn bind_parsed_file(
        &self,
        abs: &Path,
        rel: &str,
        module: &str,
        source: &str,
        parsed: ParsedTsFile,
    ) -> Vec<SemanticNode> {
        let mut imported_symbols: BTreeMap<String, TsLookupEntry> = BTreeMap::new();
        let mut resolved_targets: BTreeMap<SharedStr, TsLookupEntry> = BTreeMap::new();
        let mut resolved_imports: Vec<ResolvedTsImport> = Vec::new();
        let mut external_imports = Vec::new();

        for imp in &parsed.imports {
            if let Some(target_mod) = resolve_import_target_module(
                &self.root,
                abs,
                &imp.specifier,
                &self.tsconfig_paths,
                &self.known_files,
            ) {
                if let Some(entry) = self.lookup_mod_sym(target_mod.as_str(), &imp.imported_name) {
                    imported_symbols.insert(imp.local_name.clone(), entry.clone());
                    resolved_targets.insert(entry.id.clone(), entry.clone());
                    resolved_imports.push(ResolvedTsImport {
                        specifier: imp.specifier.clone(),
                        local_name: imp.local_name.clone(),
                        imported_name: imp.imported_name.clone(),
                        is_type_only: imp.is_type_only,
                        is_default: imp.imported_name == "default",
                        target: entry,
                    });
                    continue;
                }
            }
            external_imports.push(ExternalImport {
                specifier: SharedStr::new(&imp.specifier),
                clause: SharedStr::new(&imp.clause),
                is_type_only: imp.is_type_only,
            });
        }

        let shared_module = SharedStr::new(module);
        let shared_lang = SharedStr::new("ts");
        let shared_rel = SharedStr::new(rel);
        let shared_file_path = Some(shared_rel.clone());
        let shared_directive = parsed.directive.as_deref().map(SharedStr::new);
        let shared_ext_imports = ket_core::SharedExternalImports::from(external_imports);
        let header_end_floor = parsed.header_end_floor;
        let local_map = self.mod_lookup.get(module);
        let mut nodes = Vec::with_capacity(parsed.decls.len());
        let mut offsets = Vec::with_capacity(parsed.decls.len());
        for (idx, d) in parsed.decls.into_iter().enumerate() {
            let id_suffix = if self.override_ids.is_empty() {
                None
            } else {
                self.override_ids.get(&(shared_rel.clone(), idx)).copied()
            };
            let self_id = format_ts_node_id(&d.kind, module, &d.name, id_suffix);

            let (symbol_spans, edges, _) = bind_ts_body(&d.text, &self_id, &d.name, |ident| {
                if let Some((sym_name, sym)) = local_map.and_then(|m| m.get(ident)) {
                    return Some((
                        format_ts_node_id(&sym.kind, module, sym_name, sym.id_suffix),
                        module.to_owned(),
                        sym.kind.clone(),
                    ));
                }
                imported_symbols
                    .get(ident)
                    .map(|v| (v.id.to_string(), v.module.to_string(), v.kind.clone()))
            });

            let contract = extract_ts_contract(&d.kind, &d.text, &symbol_spans, vec![]);
            offsets.push((d.start_offset, d.end_offset));
            nodes.push(SemanticNode {
                id: self_id,
                module: shared_module.clone(),
                kind: d.kind,
                name: d.name,
                language: shared_lang.clone(),
                file_path: shared_file_path.clone(),
                directive: shared_directive.clone(),
                order_rank: Some(d.order_rank),
                leading_trivia: d.leading_trivia,
                previous_names: vec![],
                exported: d.exported,
                is_default_export: d.is_default_export,
                contract,
                body: d.text,
                edges,
                external_imports: shared_ext_imports.clone(),
                symbol_spans,
                span_indexed: true,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            });
        }

        attach_ts_source_layouts(
            source,
            module,
            rel,
            header_end_floor,
            &offsets,
            &mut nodes,
            &resolved_targets,
            &resolved_imports,
        );
        nodes
    }

    fn bind_parsed_batch(
        &self,
        parsed_files: Vec<(PathBuf, String, ModuleName, &str, ParsedTsFile)>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        if parsed_files.len() >= PARALLEL_FILE_THRESHOLD {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(MAX_PARALLEL_WORKERS)
                .min(parsed_files.len());
            let chunk_size = parsed_files.len().div_ceil(workers);
            let mut iter = parsed_files.into_iter();
            let mut buckets = Vec::new();
            loop {
                let bucket: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if bucket.is_empty() {
                    break;
                }
                buckets.push(bucket);
            }
            let chunk_results: Vec<Vec<Vec<SemanticNode>>> = thread::scope(|scope| {
                let mut handles = Vec::new();
                for bucket in buckets {
                    let handle = thread::Builder::new()
                        .name("ket-ts-bind".into())
                        .stack_size(PARSE_WORKER_STACK_BYTES)
                        .spawn_scoped(scope, move || {
                            bucket
                                .into_iter()
                                .map(|(abs, rel, module, src, parsed)| {
                                    self.bind_parsed_file(&abs, &rel, &module, src, parsed)
                                })
                                .collect::<Vec<_>>()
                        })
                        .map_err(|e| format!("Failed to spawn ts bind worker: {e}"))?;
                    handles.push(handle);
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| "ts bind worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?;
            let mut combined = Vec::new();
            for chunk in chunk_results {
                combined.extend(chunk);
            }
            Ok(combined)
        } else {
            Ok(parsed_files
                .into_iter()
                .map(|(abs, rel, module, src, parsed)| {
                    self.bind_parsed_file(&abs, &rel, &module, src, parsed)
                })
                .collect())
        }
    }
}

type EmitNodePart = Vec<(usize, Vec<SemanticNode>)>;
type EmitJsonPart = Vec<(usize, Vec<String>)>;

impl crate::StagedParse for TsStagedParse {
    fn set_max_workers(&mut self, max_workers: usize) {
        self.max_workers = Some(max_workers.max(1));
    }

    fn index_files(&mut self, files: &[PathBuf], sources: &crate::Sources<'_>) -> Result<(), String> {
        if self.indexing_finished {
            return Err("Cannot index TypeScript files after emit has begun".into());
        }
        let indexed = index_ts_batch(&self.root, files, sources)?;
        self.index_decl_summaries(indexed);
        Ok(())
    }

    fn finish_indexing(&mut self) {
        Self::finish_indexing(self);
    }

    fn index_files_owned(&mut self, files: &[(PathBuf, String)]) -> Result<(), String> {
        if self.indexing_finished {
            return Err("Cannot index TypeScript files after emit has begun".into());
        }
        let index_one = |abs: &Path, src: &str| -> IndexedTsEntry {
            let rel = rel_posix(&self.root, abs);
            let module = file_to_ts_module(&self.root, abs);
            let decls = parse_ts_for_index(&rel, src);
            (abs.to_path_buf(), rel, module, decls)
        };
        let workers = self.effective_workers(files.len());
        let indexed = if files.len() >= PARALLEL_FILE_THRESHOLD && workers > 1 {
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let root = self.root.as_path();
            let worker_results: Vec<Vec<(usize, IndexedTsEntry)>> = thread::scope(|scope| {
                let next_ref = &next_idx;
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let handle = thread::Builder::new()
                        .name("ket-ts-index".into())
                        .stack_size(PARSE_WORKER_STACK_BYTES)
                        .spawn_scoped(scope, move || {
                            let mut part = Vec::new();
                            loop {
                                let start = next_ref
                                    .fetch_add(4, std::sync::atomic::Ordering::Relaxed);
                                if start >= files.len() {
                                    break;
                                }
                                let end = (start + 4).min(files.len());
                                for (offset, (abs, src)) in files[start..end].iter().enumerate() {
                                    let rel = rel_posix(root, abs);
                                    let module = file_to_ts_module(root, abs);
                                    let decls = parse_ts_for_index(&rel, src);
                                    part.push((
                                        start + offset,
                                        (abs.clone(), rel, module, decls),
                                    ));
                                }
                            }
                            part
                        })
                        .map_err(|e| format!("Failed to spawn ts index worker: {e}"))?;
                    handles.push(handle);
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| "ts index worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?;
            let mut ordered: Vec<Option<IndexedTsEntry>> = vec![None; files.len()];
            for res in worker_results {
                for (idx, item) in res {
                    ordered[idx] = Some(item);
                }
            }
            ordered.into_iter().flatten().collect()
        } else {
            files
                .iter()
                .map(|(abs, src)| index_one(abs, src))
                .collect()
        };
        self.index_decl_summaries(indexed);
        Ok(())
    }

    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        self.finish_indexing();
        let emit_one = |abs: &Path| -> Result<Vec<SemanticNode>, String> {
            let rel = rel_posix(&self.root, abs);
            let module = file_to_ts_module(&self.root, abs);
            let src = *sources.get(abs).ok_or("Missing source")?;
            let parsed = parse_ts_with_oxc(&rel, src);
            Ok(self.bind_parsed_file(abs, &rel, &module, src, parsed))
        };
        let workers = self.effective_workers(files.len());
        if files.len() >= PARALLEL_FILE_THRESHOLD && workers > 1 {
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let worker_results: Vec<Result<EmitNodePart, String>> =
                thread::scope(|scope| {
                    let next_ref = &next_idx;
                    let this = &*self;
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let handle = thread::Builder::new()
                            .name("ket-ts-emit".into())
                            .stack_size(PARSE_WORKER_STACK_BYTES)
                            .spawn_scoped(scope, move || {
                                let mut part = Vec::new();
                                loop {
                                    let start = next_ref
                                        .fetch_add(4, std::sync::atomic::Ordering::Relaxed);
                                    if start >= files.len() {
                                        break;
                                    }
                                    let end = (start + 4).min(files.len());
                                    for (offset, abs) in files[start..end].iter().enumerate() {
                                        let rel = rel_posix(&this.root, abs);
                                        let module = file_to_ts_module(&this.root, abs);
                                        let src = *sources.get(abs).ok_or("Missing source")?;
                                        let parsed = parse_ts_with_oxc(&rel, src);
                                        part.push((
                                            start + offset,
                                            this.bind_parsed_file(abs, &rel, &module, src, parsed),
                                        ));
                                    }
                                }
                                Ok::<_, String>(part)
                            })
                            .map_err(|e| format!("Failed to spawn ts emit worker: {e}"))?;
                        handles.push(handle);
                    }
                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        out.push(
                            handle
                                .join()
                                .map_err(|_| "ts emit worker panicked".to_string())?,
                        );
                    }
                    Ok::<_, String>(out)
                })?;
            let mut ordered: Vec<Vec<SemanticNode>> = vec![Vec::new(); files.len()];
            for res in worker_results {
                for (idx, nodes) in res? {
                    ordered[idx] = nodes;
                }
            }
            Ok(ordered)
        } else {
            files.iter().map(|p| emit_one(p)).collect()
        }
    }

    fn emit_files_serialized(
        &mut self,
        files: &[(PathBuf, String)],
    ) -> Result<Vec<Vec<String>>, String> {
        self.finish_indexing();
        let emit_one = |this: &Self, abs: &Path, src: &str| -> Result<Vec<String>, String> {
            let rel = rel_posix(&this.root, abs);
            let module = file_to_ts_module(&this.root, abs);
            let parsed = parse_ts_with_oxc(&rel, src);
            let nodes = this.bind_parsed_file(abs, &rel, &module, src, parsed);
            let mut encoded = Vec::with_capacity(nodes.len());
            for node in &nodes {
                encoded.push(serde_json::to_string(node).map_err(|e| e.to_string())?);
            }
            Ok(encoded)
        };
        let workers = self.effective_workers(files.len());
        if files.len() >= PARALLEL_FILE_THRESHOLD && workers > 1 {
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let worker_results: Vec<Result<EmitJsonPart, String>> =
                thread::scope(|scope| {
                    let next_ref = &next_idx;
                    let this = &*self;
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let handle = thread::Builder::new()
                            .name("ket-ts-emit".into())
                            .stack_size(PARSE_WORKER_STACK_BYTES)
                            .spawn_scoped(scope, move || {
                                let mut part = Vec::new();
                                loop {
                                    let start = next_ref
                                        .fetch_add(4, std::sync::atomic::Ordering::Relaxed);
                                    if start >= files.len() {
                                        break;
                                    }
                                    let end = (start + 4).min(files.len());
                                    for (offset, (abs, src)) in
                                        files[start..end].iter().enumerate()
                                    {
                                        part.push((start + offset, emit_one(this, abs, src)?));
                                    }
                                }
                                Ok::<_, String>(part)
                            })
                            .map_err(|e| format!("Failed to spawn ts emit worker: {e}"))?;
                        handles.push(handle);
                    }
                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        out.push(
                            handle
                                .join()
                                .map_err(|_| "ts emit worker panicked".to_string())?,
                        );
                    }
                    Ok::<_, String>(out)
                })?;
            let mut ordered: Vec<Vec<String>> = vec![Vec::new(); files.len()];
            for res in worker_results {
                for (idx, nodes) in res? {
                    ordered[idx] = nodes;
                }
            }
            Ok(ordered)
        } else {
            files
                .iter()
                .map(|(abs, src)| emit_one(self, abs, src))
                .collect()
        }
    }
}

#[derive(Debug, Default)]
pub struct TypeScriptLanguageAdapter;

impl crate::Adapter for TypeScriptLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<ket_lang::source_merge::Units, String> {
        merge_script_units(source)
    }

    fn analyze_ts_imports_batch(
        &self,
        files: &[(String, String)],
    ) -> Result<Option<String>, String> {
        let parsed = parse_ts_imports_batch(files)?;
        serde_json::to_string(&parsed)
            .map(Some)
            .map_err(|e| e.to_string())
    }
    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "ts"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
    }

    fn begin_parse(
        &self,
        root: PathBuf,
        config: Option<String>,
    ) -> Result<Box<dyn crate::StagedParse>, String> {
        let tsconfig_paths = config
            .as_deref()
            .map_or_else(Vec::new, load_tsconfig_paths_from_text);
        Ok(Box::new(TsStagedParse::new(root, tsconfig_paths)))
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        ts_files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<LanguageIngestOutput, String> {
        let tsconfig_paths = load_tsconfig_paths(sources);
        let parsed_files = parse_ts_batch(source_dir, ts_files, sources)?;
        let mut staged = TsStagedParse::new(source_dir.to_path_buf(), tsconfig_paths);
        staged.index_parsed(&parsed_files);
        staged.finish_indexing();
        let per_file = staged.bind_parsed_batch(parsed_files)?;

        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = BTreeSet::new();
        for file_nodes in per_file {
            for node in file_nodes {
                modules.insert(node.module.clone());
                total_edges += node.edges.len();
                nodes.push(node);
            }
        }

        let graph = SemanticGraph::new(nodes).with_project_root(source_dir);
        Ok(LanguageIngestOutput {
            nodes_extracted: graph.nodes.len(),
            graph,
            files_ingested: ts_files.len(),
            assets_ingested: 0,
            edges_resolved: total_edges,
            modules: modules.into_iter().map(|m| m.to_string()).collect(),
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
        file_path: Option<&str>,
    ) -> Result<LanguageBindResult, String> {
        let parsed = parse_ts_with_oxc("__edit__.tsx", &input.code);
        let mut ops = Vec::new();
        let mut assumes = Vec::new();
        let mut bound_symbols = Vec::new();

        for d in parsed.decls {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    ket_lang::find_bind_target(graph, "ts", &input.module, &d.name, file_path)
                });

            let node_id = if let Some(ex) = existing {
                ex.id.clone()
            } else {
                let prefix = match d.kind {
                    NodeKind::Type => "ty",
                    NodeKind::Const => "const",
                    NodeKind::Class => "cls",
                    _ => "fn",
                };
                graph.allocate_deterministic_id(prefix, &input.module, &d.name)
            };

            let (symbol_spans, mut edges, bound) =
                bind_ts_body(&d.text, &node_id, &d.name, |ident| {
                    if existing.is_some_and(|node| {
                        node.external_imports.iter().any(|imp| {
                            imp.clause
                                .trim_end_matches('}')
                                .split_whitespace()
                                .next_back()
                                == Some(ident)
                        })
                    }) {
                        return None;
                    }
                    let candidates = graph.find_by_name(ident);
                    let chosen = file_path
                        .and_then(|fp| {
                            candidates.iter().copied().find(|n| {
                                n.language == "ts"
                                    && n.kind != NodeKind::Asset
                                    && n.module == input.module
                                    && n.file_path.as_deref() == Some(fp)
                            })
                        })
                        .or_else(|| {
                            candidates.iter().copied().find(|n| {
                                n.language == "ts"
                                    && n.kind != NodeKind::Asset
                                    && n.module == input.module
                            })
                        })
                        .or_else(|| {
                            candidates
                                .into_iter()
                                .find(|n| n.language == "ts" && n.kind != NodeKind::Asset)
                        });
                    chosen.map(|t| (t.id.clone(), t.module.to_string(), t.kind.clone()))
                });

            for b in bound {
                if let Ok(a) = graph.assume_contract(&b.resolved_node_id) {
                    assumes.push(a);
                }
                bound_symbols.push(b);
            }

            for cmd in extract_tauri_invoke_calls(&d.text) {
                if let Some(tauri_node) = graph
                    .find_by_name(&cmd)
                    .into_iter()
                    .find(|n| n.kind == NodeKind::TauriCommand)
                {
                    if !edges
                        .iter()
                        .any(|e| e.to == tauri_node.id && e.kind == EdgeKind::UsesResource)
                    {
                        edges.push(Edge {
                            to: ket_core::SharedStr::new(&tauri_node.id),
                            kind: EdgeKind::UsesResource,
                        });
                    }
                    if let Ok(a) = graph.assume_contract(&tauri_node.id) {
                        if !assumes.contains(&a) {
                            assumes.push(a);
                        }
                    }
                    bound_symbols.push(BoundSymbol {
                        identifier: format!("invoke(\"{cmd}\")"),
                        resolved_node_id: tauri_node.id.clone(),
                        resolved_module: tauri_node.module.to_string(),
                        edge_kind: EdgeKind::UsesResource,
                    });
                }
            }

            let (poly_edges, poly_assumes, poly_bound) =
                ket_lang::contracts::bind_polyglot_resource_refs(
                    graph,
                    &d.name,
                    &d.text,
                    d.leading_trivia.as_deref(),
                );
            for pe in poly_edges {
                if !edges.iter().any(|e| e.to == pe.to && e.kind == pe.kind) {
                    edges.push(pe);
                }
            }
            for pa in poly_assumes {
                if !assumes.contains(&pa) {
                    assumes.push(pa);
                }
            }
            bound_symbols.extend(poly_bound);

            let new_contract = extract_ts_contract(
                &d.kind,
                &d.text,
                &symbol_spans,
                if let Some(ex) = existing {
                    if input.behavior_tags.is_empty() {
                        ex.contract.behavior_tags.clone()
                    } else {
                        input.behavior_tags.clone()
                    }
                } else {
                    input.behavior_tags.clone()
                },
            );

            if let Some(ex) = existing {
                let renamed = ex.name != d.name;
                if renamed {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: d.name.clone(),
                    });
                }
                let old_sig = render_contract_signature_normalized(
                    &ex.contract,
                    graph,
                    "__ket_self__",
                    ex.is_span_indexed(),
                )
                .unwrap_or_else(|_| ex.contract.signature.clone());
                let new_sig = render_contract_signature_normalized(
                    &new_contract,
                    graph,
                    "__ket_self__",
                    true,
                )
                .unwrap_or_else(|_| new_contract.signature.clone());
                let behavior_tags_changed = !input.behavior_tags.is_empty()
                    && ex.contract.behavior_tags != input.behavior_tags;
                let sig_semantically_same = !behavior_tags_changed
                    && (old_sig == new_sig || {
                        let old_sem = crate::semantic_key::derive_for_parts(
                            &ex.kind,
                            ex.file_path.as_deref(),
                            &ex.body,
                            ex.leading_trivia.as_deref(),
                            &ex.symbol_spans,
                            ex.is_span_indexed(),
                        );
                        let new_sem = crate::semantic_key::derive_for_parts(
                            &d.kind,
                            ex.file_path.as_deref(),
                            &d.text,
                            d.leading_trivia.as_deref(),
                            &symbol_spans,
                            true,
                        );
                        old_sem
                            .key()
                            .zip(new_sem.key())
                            .is_some_and(|(a, b)| a.signature_matches(b))
                    });
                let sig_changed = !sig_semantically_same;

                let old_body_norm = if ex.is_span_indexed() {
                    render_span_indexed(&ex.body, &ex.symbol_spans, graph, Some("__ket_self__"))
                        .unwrap_or_else(|_| ex.body.clone())
                } else {
                    let mut norm = ex.clone();
                    norm.name = "__ket_self__".to_string();
                    resolve_template(&ex.body, graph, Some(&norm))
                        .unwrap_or_else(|_| ex.body.clone())
                };
                let new_body_norm =
                    render_span_indexed(&d.text, &symbol_spans, graph, Some("__ket_self__"))
                        .unwrap_or_else(|_| d.text.clone());
                let body_changed = old_body_norm != new_body_norm || ex.edges != edges;

                if sig_changed {
                    ops.push(GraphOp::ChangeContract {
                        node_id,
                        new_contract,
                        new_body: d.text,
                        new_edges: edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                } else if body_changed || !renamed {
                    ops.push(GraphOp::MutateBody {
                        node_id,
                        new_body: d.text,
                        new_edges: edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                }
            } else {
                let sibling = file_path
                    .and_then(|fp| {
                        graph
                            .get_nodes_by_module(&input.module)
                            .into_iter()
                            .find(|n| n.language == "ts" && n.file_path.as_deref() == Some(fp))
                    })
                    .or_else(|| {
                        graph
                            .get_nodes_by_module(&input.module)
                            .into_iter()
                            .find(|n| n.language == "ts")
                    });
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: ket_core::SharedStr::new(&input.module),
                        kind: d.kind,
                        name: d.name,
                        language: ket_core::SharedStr::new("ts"),
                        file_path: file_path
                            .map(ket_core::SharedStr::new)
                            .or_else(|| sibling.and_then(|s| s.file_path.clone()))
                            .or_else(|| Some(ket_core::SharedStr::from(format!("{}.ts", input.module)))),
                        directive: sibling.and_then(|s| s.directive.clone()),
                        order_rank: None,
                        leading_trivia: d.leading_trivia,
                        previous_names: vec![],
                        exported: d.exported,
                        is_default_export: d.is_default_export,
                        contract: new_contract,
                        body: d.text,
                        edges,
                        external_imports: ket_core::SharedExternalImports::default(),
                        symbol_spans,
                        span_indexed: true,
                        assumptions: vec![],
                        blob_ref: None,
                        secret_metadata: None,
                        confidentiality: None,
                        source_layout: None,
                    },
                });
            }
        }

        Ok(LanguageBindResult {
            ops,
            assumes,
            bound_symbols,
        })
    }

    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
    ) -> Result<Vec<ProjectedModule>, String> {
        let mut out = Vec::new();
        for module in modules {
            let raw_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "ts" && n.kind != NodeKind::Asset && !n.is_opaque_scope())
                .collect();
            if raw_nodes.is_empty() {
                continue;
            }
            let canonical_path = format!("{}.ts", module.replace("__", "/"));
            for (exact_path, file_nodes) in
                ket_lang::group_module_nodes_by_path(&raw_nodes, || canonical_path.clone())
            {
                if file_nodes.iter().all(|n| n.is_body_only()) {
                    if let Some(stub_mod) =
                        ket_lang::stubs::project_contract_stub_module_for_nodes(
                            graph,
                            module,
                            "ts",
                            &exact_path,
                            &file_nodes,
                        )?
                    {
                        out.push(stub_mod);
                    }
                    continue;
                }
                if let Some(preserved_code) =
                    try_project_incremental_ts_module(graph, module, &exact_path, &file_nodes)?
                {
                    out.push(ProjectedModule {
                        module_name: module.clone(),
                        file_name: format!("{module}.ts"),
                        file_path: Some(exact_path),
                        generated_imports: Vec::new(),
                        code: preserved_code,
                    });
                    continue;
                }
                let ordered = graph.order_module_nodes(&file_nodes);
                let directive = ordered.iter().find_map(|n| n.directive.clone());

                let mut imports_by_target: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> =
                    BTreeMap::new();
                for n in &ordered {
                    for e in &n.edges {
                        if let Some(target) = graph.get_node(&e.to) {
                            if target.language == "ts"
                                && target.module != *module
                                && !target.is_opaque_scope()
                            {
                                let target_fp = target
                                    .file_path
                                    .as_deref()
                                    .map_or_else(|| format!("{}.ts", target.module), str::to_owned);
                                let target_mod_all_body_only = graph
                                    .get_nodes_by_module(&target.module)
                                    .into_iter()
                                    .filter(|m| {
                                        m.language == "ts"
                                            && m.kind != NodeKind::Asset
                                            && !m.is_opaque_scope()
                                            && m.file_path == target.file_path
                                    })
                                    .all(SemanticNode::is_body_only);
                                let raw_spec = relative_import_specifier(&exact_path, &target_fp);
                                let spec = if target_mod_all_body_only {
                                    ket_lang::stubs::stub_ts_import_specifier(&raw_spec)
                                } else {
                                    raw_spec
                                };
                                let entry = imports_by_target.entry(spec).or_default();
                                if target.kind == NodeKind::Type {
                                    entry.1.insert(target.name.clone());
                                } else {
                                    entry.0.insert(target.name.clone());
                                }
                            }
                        }
                    }
                }

                let mut generated_imports = Vec::new();
                for (spec, (values, types)) in imports_by_target {
                    if !values.is_empty() {
                        let list: Vec<String> = values.into_iter().collect();
                        generated_imports
                            .push(format!("import {{ {} }} from \"{spec}\";", list.join(", ")));
                    }
                    if !types.is_empty() {
                        let list: Vec<String> = types.into_iter().collect();
                        generated_imports.push(format!(
                            "import type {{ {} }} from \"{spec}\";",
                            list.join(", ")
                        ));
                    }
                }

                let mut ext_seen = BTreeSet::new();
                for n in &ordered {
                    for ei in &n.external_imports {
                        let line = if ei.is_type_only {
                            format!("import type {} from \"{}\";", ei.clause, ei.specifier)
                        } else {
                            format!("import {} from \"{}\";", ei.clause, ei.specifier)
                        };
                        if ext_seen.insert(line.clone()) {
                            generated_imports.push(line);
                        }
                    }
                }

                let mut sections = Vec::new();
                if let Some(dir) = directive {
                    sections.push(format!("\"{dir}\";"));
                }
                if !generated_imports.is_empty() {
                    sections.push(generated_imports.join("\n"));
                }
                for n in &ordered {
                    let rendered = if n.is_body_only() {
                        ket_lang::stubs::render_node_contract_stub(n, graph)?
                    } else {
                        render_ts_node_capture_safe(n, graph)?
                    };
                    if rendered.trim().is_empty() {
                        continue;
                    }
                    if let Some(trivia) = n
                        .leading_trivia
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        sections.push(format!("{trivia}\n{}", rendered.trim()));
                    } else {
                        sections.push(rendered.trim().to_string());
                    }
                }

                out.push(ProjectedModule {
                    module_name: module.clone(),
                    file_name: format!("{module}.ts"),
                    file_path: Some(exact_path),
                    generated_imports,
                    code: format!("{}\n", sections.join("\n\n")),
                });
            }
        }
        Ok(out)
    }

    fn supports_canonical_format(&self) -> bool {
        true
    }

    fn format_files(&self, params: &serde_json::Value) -> Result<serde_json::Value, String> {
        crate::canonical_format::format_files_request(params)
    }
}

pub fn check_projected_ts_syntax(projected: &[ProjectedModule]) -> Vec<String> {
    let mut errors = Vec::new();
    for m in projected {
        let fname = m.file_path.as_deref().unwrap_or(&m.file_name);
        let allocator = Allocator::default();
        let source_type = SourceType::from_path(fname).unwrap_or_else(|_| SourceType::ts());
        let parsed = Parser::new(&allocator, &m.code, source_type).parse();
        for err in parsed.errors {
            errors.push(format!("{fname}: {err}"));
        }
    }
    errors
}

pub fn merge_script_units(source: &str) -> Result<ket_lang::source_merge::Units, String> {
    use ket_lang::source_merge::Units;
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::tsx()).parse();
    let [statement] = parsed.program.body.as_slice() else {
        return Err("Expected one declaration".into());
    };
    if !parsed.errors.is_empty() || !parsed.program.directives.is_empty() {
        return Err("Invalid TypeScript declaration".into());
    }
    let span = |s: oxc_span::Span| s.start as usize..s.end as usize;
    let function = |f: &oxc_ast::ast::Function<'_>| {
        f.body.as_ref().map_or(Units::Lines, |body| {
            Units::Structural(body.statements.iter().map(|s| span(s.span())).collect())
        })
    };
    let class = |c: &oxc_ast::ast::Class<'_>| {
        Units::Structural(c.body.body.iter().map(|s| span(s.span())).collect())
    };
    Ok(match statement {
        Statement::FunctionDeclaration(f) => function(f),
        Statement::ClassDeclaration(c) => class(c),
        Statement::ExportNamedDeclaration(e) => match &e.declaration {
            Some(Declaration::FunctionDeclaration(f)) => function(f),
            Some(Declaration::ClassDeclaration(c)) => class(c),
            _ => Units::Lines,
        },
        Statement::ExportDefaultDeclaration(e) => match &e.declaration {
            ExportDefaultDeclarationKind::FunctionDeclaration(f) => function(f),
            ExportDefaultDeclarationKind::ClassDeclaration(c) => class(c),
            _ => Units::Lines,
        },
        _ => Units::Lines,
    })
}

#[test]
fn resolves_only_in_memory_package_imports() {
    let config = crate::Sources::from([(
        PathBuf::from("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
    )]);
    let aliases = load_tsconfig_paths(&config);
    let known = HashMap::from([(PathBuf::from("src/lib/index.ts"), SharedStr::new("lib"))]);
    let resolve = |specifier| {
        resolve_import_target_module(
            Path::new("src"),
            Path::new("src/pages/home.ts"),
            specifier,
            &aliases,
            &known,
        )
    };
    for path in ["@/lib", "../lib", "../lib/index.js"] {
        assert_eq!(resolve(path).as_deref(), Some("lib"));
    }
    assert_eq!(resolve("../../../src/lib"), None);
    assert_eq!(resolve("@/missing"), None);
}

#[test]
fn staged_parse_interns_shared_paths_and_releases_used_ids_on_emit() {
    use crate::{Adapter as _, StagedParse as _};

    let root = PathBuf::new();
    let tsconfig = r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#;
    let aliases = load_tsconfig_paths_from_text(tsconfig);
    let chunk0: Vec<(PathBuf, String)> = vec![
        (
            PathBuf::from("src/a_b.ts"),
            "import { main } from '@/dup_mod';\nexport function c(): number { return main(); }\nexport function helper(): number { return 1; }\n"
                .to_string(),
        ),
        (
            PathBuf::from("src/dup.mod.ts"),
            "export function main(): number { return 10; }\nexport function extra(): number { return 11; }\n"
                .to_string(),
        ),
        (
            PathBuf::from("src/empty.ts"),
            "// comment-only file\n".to_string(),
        ),
    ];
    let chunk1: Vec<(PathBuf, String)> = vec![
        (
            PathBuf::from("src/a.ts"),
            "export function b_c(): number { return 42; }\n".to_string(),
        ),
        (
            PathBuf::from("src/dup_mod.ts"),
            "export function main(): number { return 20; }\n".to_string(),
        ),
        (
            PathBuf::from("src/dups.ts"),
            "export function dup(): number { return 1; }\nexport const sep = 0;\nexport function dup(): number { return 2; }\nexport function dup__2(): number { return 3; }\n"
                .to_string(),
        ),
    ];

    let mut staged = TsStagedParse::new(root.clone(), aliases);
    staged.index_files_owned(&chunk0).unwrap();
    staged.index_files_owned(&chunk1).unwrap();

    assert!(
        !staged.used_ids.is_empty(),
        "Pass-1 collision set should be populated after indexing"
    );

    // `known_files` and `mod_lookup` must share the exact same `SharedStr` module allocation.
    let (mod_key, mod_syms) = staged.mod_lookup.get_key_value("src__dup_mod").unwrap();
    let known_dot = staged
        .known_files
        .get(Path::new("src/dup.mod.ts"))
        .unwrap();
    let known_under = staged
        .known_files
        .get(Path::new("src/dup_mod.ts"))
        .unwrap();
    assert!(
        mod_key.ptr_eq(known_dot) && mod_key.ptr_eq(known_under),
        "known_files and mod_lookup must share interned SharedStr module names"
    );

    // Multiple symbols in the same file must share a single `SharedStr` file_path.
    let (_, extra_sym) = mod_syms
        .entries
        .iter()
        .find(|(n, _)| n.as_ref() == "extra")
        .unwrap();
    let (_, first_main) = mod_syms
        .entries
        .iter()
        .find(|(n, s)| n.as_ref() == "main" && s.id_suffix.is_none())
        .unwrap();
    assert!(
        extra_sym.file_path.ptr_eq(&first_main.file_path),
        "symbols in the same TS file must share a single SharedStr file_path"
    );

    // Colliding items in `override_ids` must reuse the file's `SharedStr` path.
    let dup_override_key = staged
        .override_ids
        .keys()
        .find(|(fp, _)| fp.as_str() == "src/dup_mod.ts")
        .unwrap();
    let (_, second_main) = mod_syms
        .entries
        .iter()
        .find(|(n, s)| n.as_ref() == "main" && s.id_suffix.is_some())
        .unwrap();
    assert!(
        dup_override_key.0.ptr_eq(&second_main.file_path),
        "override_ids must reuse the file's SharedStr path"
    );

    let (paths0, sources0) = crate::borrow_owned_batch(&chunk0);
    let (paths1, sources1) = crate::borrow_owned_batch(&chunk1);
    let emitted0 = staged.emit_files(&paths0, &sources0).unwrap();

    assert!(
        staged.used_ids.is_empty() && staged.used_ids.capacity() == 0,
        "Pass-1 collision set must be completely released once emit begins"
    );
    assert!(
        staged.index_files_owned(&chunk1).is_err(),
        "indexing after emit has begun must fail closed"
    );

    let emitted1 = staged.emit_files(&paths1, &sources1).unwrap();
    let staged_nodes: Vec<SemanticNode> = emitted0
        .into_iter()
        .chain(emitted1)
        .flatten()
        .collect();
    let staged_graph = SemanticGraph::new(staged_nodes).with_project_root(&root);

    let all_owned: Vec<(PathBuf, String)> = chunk0.iter().chain(chunk1.iter()).cloned().collect();
    let (all_paths, mut all_sources) = crate::borrow_owned_batch(&all_owned);
    all_sources.insert(PathBuf::from("tsconfig.json"), tsconfig);
    let single_pass = TypeScriptLanguageAdapter
        .ingest_files(&root, &all_paths, &all_sources)
        .unwrap()
        .graph;

    assert_eq!(
        staged_graph, single_pass,
        "staged multi-chunk TS emit must match single-pass ingest identically"
    );

    assert!(staged_graph.get_node("fn_src__a_b_c").is_some());
    assert!(staged_graph.get_node("fn_src__a_b_c__2").is_some());
    assert!(staged_graph.get_node("fn_src__dup_mod_main").is_some());
    assert!(staged_graph.get_node("fn_src__dup_mod_main__2").is_some());
    assert!(staged_graph.get_node("fn_src__dups_dup").is_some());
    assert!(staged_graph.get_node("fn_src__dups_dup__2").is_some());
    assert!(staged_graph.get_node("fn_src__dups_dup__2__2").is_some());

    let c_node = staged_graph.get_node("fn_src__a_b_c").unwrap();
    assert!(
        c_node
            .edges
            .iter()
            .any(|e| e.to == "fn_src__dup_mod_main__2"),
        "cross-chunk TS tsconfig alias import must resolve deterministically"
    );
}
