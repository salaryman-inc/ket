use crate::ts_scope::{bind_ts_body_scoped, render_ts_node_capture_safe};
use ket_core::{
    compute_module_projection_digest, normalize_ws_with_spans, render_contract_signature_normalized,
    render_span_indexed, resolve_template, Contract, Edge, EdgeKind, ExternalImport, GraphOp,
    ModuleName, NodeId, NodeKind, ProjectedModule, SemanticGraph, SemanticNode, SourceImportDep,
    SourceLayout, SymbolRefTarget, SymbolSpanRef,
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
use std::collections::{BTreeMap, BTreeSet};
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
    known_files: &BTreeMap<PathBuf, ModuleName>,
) -> Option<ModuleName> {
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

fn ts_signature_byte_end(kind: &NodeKind, body: &str) -> usize {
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

fn normalize_ts_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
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

fn relative_import_specifier(from_file_path: &str, to_file_path: &str) -> String {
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

type TsLookupEntry = (NodeId, ModuleName, NodeKind, String, String);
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

struct TsStagedParse {
    root: PathBuf,
    tsconfig_paths: Vec<(String, PathBuf)>,
    known_files: BTreeMap<PathBuf, ModuleName>,
    mod_lookup: BTreeMap<String, BTreeMap<String, TsLookupEntry>>,
    used_ids: BTreeSet<NodeId>,
    override_ids: BTreeMap<(String, usize), NodeId>,
}

impl TsStagedParse {
    const fn new(root: PathBuf, tsconfig_paths: Vec<(String, PathBuf)>) -> Self {
        Self {
            root,
            tsconfig_paths,
            known_files: BTreeMap::new(),
            mod_lookup: BTreeMap::new(),
            used_ids: BTreeSet::new(),
            override_ids: BTreeMap::new(),
        }
    }

    fn index_parsed(&mut self, parsed_files: &[(PathBuf, String, ModuleName, &str, ParsedTsFile)]) {
        for (abs, rel, module, _, parsed) in parsed_files {
            self.known_files.insert(abs.clone(), module.clone());
            for (idx, d) in parsed.decls.iter().enumerate() {
                let prefix = ts_decl_prefix(&d.kind);
                let base_id = format!("{prefix}_{module}_{}", d.name);
                let id = if self.used_ids.insert(base_id.clone()) {
                    base_id
                } else {
                    let mut suffix = 2usize;
                    loop {
                        let candidate = format!("{base_id}__{suffix}");
                        if self.used_ids.insert(candidate.clone()) {
                            self.override_ids
                                .insert((rel.clone(), idx), candidate.clone());
                            break candidate;
                        }
                        suffix += 1;
                    }
                };
                self.mod_lookup.entry(module.clone()).or_default().insert(
                    d.name.clone(),
                    (id, module.clone(), d.kind.clone(), rel.clone(), d.name.clone()),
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
        let mut resolved_targets: BTreeMap<NodeId, TsLookupEntry> = BTreeMap::new();
        let mut external_imports = Vec::new();

        for imp in &parsed.imports {
            if let Some(target_mod) = resolve_import_target_module(
                &self.root,
                abs,
                &imp.specifier,
                &self.tsconfig_paths,
                &self.known_files,
            ) {
                if let Some(tmap) = self.mod_lookup.get(&target_mod) {
                    if let Some(entry) = tmap.get(&imp.imported_name) {
                        imported_symbols.insert(imp.local_name.clone(), entry.clone());
                        resolved_targets.insert(entry.0.clone(), entry.clone());
                        continue;
                    }
                }
            }
            external_imports.push(ExternalImport {
                specifier: imp.specifier.clone(),
                clause: imp.clause.clone(),
                is_type_only: imp.is_type_only,
            });
        }

        let local_map = self.mod_lookup.get(module);
        let mut nodes = Vec::with_capacity(parsed.decls.len());
        let mut offsets = Vec::with_capacity(parsed.decls.len());
        for (idx, d) in parsed.decls.into_iter().enumerate() {
            let self_id = self
                .override_ids
                .get(&(rel.to_owned(), idx))
                .cloned()
                .unwrap_or_else(|| {
                    let prefix = ts_decl_prefix(&d.kind);
                    format!("{prefix}_{module}_{}", d.name)
                });

            let (symbol_spans, edges, _) = bind_ts_body(&d.text, &self_id, &d.name, |ident| {
                if let Some(v) = local_map.and_then(|m| m.get(ident)) {
                    return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                }
                imported_symbols
                    .get(ident)
                    .map(|v| (v.0.clone(), v.1.clone(), v.2.clone()))
            });

            let contract = extract_ts_contract(&d.kind, &d.text, &symbol_spans, vec![]);
            offsets.push((d.start_offset, d.end_offset));
            nodes.push(SemanticNode {
                id: self_id,
                module: module.to_owned(),
                kind: d.kind,
                name: d.name,
                language: "ts".to_string(),
                file_path: Some(rel.to_owned()),
                directive: parsed.directive.clone(),
                order_rank: Some(d.order_rank),
                leading_trivia: d.leading_trivia,
                previous_names: vec![],
                exported: d.exported,
                is_default_export: d.is_default_export,
                contract,
                body: d.text,
                edges,
                external_imports: external_imports.clone(),
                symbol_spans,
                span_indexed: true,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            });
        }

        let layout_valid = !nodes.is_empty() && {
            let mut cursor = 0usize;
            nodes.iter().zip(offsets.iter()).all(|(n, &(s, e))| {
                let ok = s >= cursor
                    && s <= e
                    && e <= source.len()
                    && source.is_char_boundary(s)
                    && source.is_char_boundary(e)
                    && source[s..e] == n.body;
                cursor = e;
                ok
            })
        };
        if layout_valid {
            let mut used_ids = BTreeSet::new();
            let mut dep_set = BTreeSet::new();
            for n in &nodes {
                for e in &n.edges {
                    if let Some((id, target_mod, kind, fp, sym_name)) = resolved_targets.get(&e.to) {
                        if target_mod != module {
                            used_ids.insert(id.clone());
                            dep_set.insert(SourceImportDep {
                                node_id: id.clone(),
                                module: target_mod.clone(),
                                file_path: Some(fp.clone()),
                                name: sym_name.clone(),
                                kind: kind.clone(),
                                used: true,
                                target_is_body_only: false,
                            });
                        }
                    }
                }
                for span in &n.symbol_spans {
                    if let Some(target_id) = span.target_node_id() {
                        if let Some((id, target_mod, kind, fp, sym_name)) =
                            resolved_targets.get(target_id)
                        {
                            if target_mod != module {
                                used_ids.insert(id.clone());
                                dep_set.insert(SourceImportDep {
                                    node_id: id.clone(),
                                    module: target_mod.clone(),
                                    file_path: Some(fp.clone()),
                                    name: sym_name.clone(),
                                    kind: kind.clone(),
                                    used: true,
                                    target_is_body_only: false,
                                });
                            }
                        }
                    }
                }
            }
            for (id, target_mod, kind, fp, sym_name) in resolved_targets.values() {
                if !used_ids.contains(id) {
                    dep_set.insert(SourceImportDep {
                        node_id: id.clone(),
                        module: target_mod.clone(),
                        file_path: Some(fp.clone()),
                        name: sym_name.clone(),
                        kind: kind.clone(),
                        used: false,
                        target_is_body_only: false,
                    });
                }
            }
            let import_deps: Vec<SourceImportDep> = dep_set.into_iter().collect();
            let trivially_canonical = nodes.len() == 1
                && offsets[0].0 == 0
                && &source[offsets[0].1..] == "\n"
                && nodes[0].directive.is_none()
                && nodes[0].leading_trivia.is_none()
                && nodes[0].external_imports.is_empty()
                && nodes[0].edges.is_empty()
                && import_deps.is_empty()
                && !nodes[0].body.is_empty()
                && nodes[0].body.trim() == nodes[0].body;
            if !trivially_canonical {
                let module_node_ids: Vec<NodeId> = nodes.iter().map(|n| n.id.clone()).collect();
                let node_refs: Vec<&SemanticNode> = nodes.iter().collect();
                let projection_digest = compute_module_projection_digest(&node_refs);
                let total = nodes.len();
                let mut cursor = 0usize;
                for (idx, (node, &(s, e))) in nodes.iter_mut().zip(offsets.iter()).enumerate() {
                    let prefix = source[cursor..s].to_string();
                    let suffix = if idx + 1 == total {
                        source[e..].to_string()
                    } else {
                        String::new()
                    };
                    cursor = e;
                    node.source_layout = Some(if idx == 0 {
                        SourceLayout {
                            prefix,
                            suffix,
                            module: Some(module.to_owned()),
                            file_path: Some(rel.to_owned()),
                            module_node_ids: module_node_ids.clone(),
                            import_deps: import_deps.clone(),
                            projection_digest: Some(projection_digest.clone()),
                        }
                    } else {
                        SourceLayout {
                            prefix,
                            suffix,
                            module: None,
                            file_path: None,
                            module_node_ids: Vec::new(),
                            import_deps: Vec::new(),
                            projection_digest: None,
                        }
                    });
                }
            }
        }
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

impl crate::StagedParse for TsStagedParse {
    fn index_files(&mut self, files: &[PathBuf], sources: &crate::Sources<'_>) -> Result<(), String> {
        let parsed = parse_ts_batch(&self.root, files, sources)?;
        self.index_parsed(&parsed);
        Ok(())
    }

    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        let parsed = parse_ts_batch(&self.root, files, sources)?;
        self.bind_parsed_batch(parsed)
    }
}

#[derive(Debug, Default)]
pub struct TypeScriptLanguageAdapter;

impl crate::Adapter for TypeScriptLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<ket_lang::source_merge::Units, String> {
        merge_script_units(source)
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
            modules: modules.into_iter().collect(),
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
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
                    graph
                        .find_by_module_and_name(&input.module, &d.name)
                        .filter(|n| n.language == "ts")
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
                    let chosen = candidates
                        .iter()
                        .copied()
                        .find(|n| {
                            n.language == "ts"
                                && n.kind != NodeKind::Asset
                                && n.module == input.module
                        })
                        .or_else(|| {
                            candidates
                                .into_iter()
                                .find(|n| n.language == "ts" && n.kind != NodeKind::Asset)
                        });
                    chosen.map(|t| (t.id.clone(), t.module.clone(), t.kind.clone()))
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
                            to: tauri_node.id.clone(),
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
                        resolved_module: tauri_node.module.clone(),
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
                let sig_changed = normalize_ts_ws(&old_sig) != normalize_ts_ws(&new_sig)
                    || (!input.behavior_tags.is_empty()
                        && ex.contract.behavior_tags != input.behavior_tags);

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
                let body_changed = normalize_ts_ws(&old_body_norm)
                    != normalize_ts_ws(&new_body_norm)
                    || ex.edges != edges;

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
                let sibling = graph
                    .get_nodes_by_module(&input.module)
                    .into_iter()
                    .find(|n| n.language == "ts");
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: input.module.clone(),
                        kind: d.kind,
                        name: d.name,
                        language: "ts".to_string(),
                        file_path: sibling
                            .and_then(|s| s.file_path.clone())
                            .or_else(|| Some(format!("{}.ts", input.module))),
                        directive: sibling.and_then(|s| s.directive.clone()),
                        order_rank: None,
                        leading_trivia: d.leading_trivia,
                        previous_names: vec![],
                        exported: d.exported,
                        is_default_export: d.is_default_export,
                        contract: new_contract,
                        body: d.text,
                        edges,
                        external_imports: vec![],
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
            if raw_nodes.iter().all(|n| n.is_body_only()) {
                if let Some(stub_mod) =
                    ket_lang::stubs::project_contract_stub_module(graph, module, "ts")?
                {
                    out.push(stub_mod);
                }
                continue;
            }
            let canonical_path = format!("{}.ts", module.replace("__", "/"));
            let exact_path = raw_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| canonical_path.clone());
            if let Some(preserved_code) =
                try_project_preserved_ts_module(graph, module, &exact_path, &raw_nodes)?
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
            let ordered = graph.order_module_nodes(&raw_nodes);
            let exact_path = ordered
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| canonical_path.clone());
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
                                .clone()
                                .unwrap_or_else(|| format!("{}.ts", target.module));
                            let target_mod_all_body_only = graph
                                .get_nodes_by_module(&target.module)
                                .into_iter()
                                .filter(|m| {
                                    m.language == "ts"
                                        && m.kind != NodeKind::Asset
                                        && !m.is_opaque_scope()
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
        Ok(out)
    }
}

fn render_ts_node_with_valid_layout(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if !node.is_span_indexed() || node.symbol_spans.is_empty() {
        return render_ts_node_capture_safe(node, graph);
    }
    let has_cross_module_alias = node.symbol_spans.iter().any(|span| {
        if let SymbolRefTarget::Node { node_id } = &span.target {
            if let Some(target) = graph.get_node(node_id) {
                return target.module != node.module
                    && span.end <= node.body.len()
                    && node.body.is_char_boundary(span.start)
                    && node.body.is_char_boundary(span.end)
                    && &node.body[span.start..span.end] != target.name.as_str();
            }
        }
        false
    });
    if !has_cross_module_alias {
        return render_ts_node_capture_safe(node, graph);
    }
    let mut adjusted = node.clone();
    adjusted.symbol_spans.retain(|span| {
        if let SymbolRefTarget::Node { node_id } = &span.target {
            if let Some(target) = graph.get_node(node_id) {
                if target.module != node.module
                    && span.end <= node.body.len()
                    && node.body.is_char_boundary(span.start)
                    && node.body.is_char_boundary(span.end)
                    && &node.body[span.start..span.end] != target.name.as_str()
                {
                    return false;
                }
            }
        }
        true
    });
    render_ts_node_capture_safe(&adjusted, graph)
}

fn try_project_preserved_ts_module(
    graph: &SemanticGraph,
    module: &str,
    exact_path: &str,
    raw_nodes: &[&SemanticNode],
) -> Result<Option<String>, String> {
    if raw_nodes.is_empty()
        || raw_nodes
            .iter()
            .any(|n| n.is_body_only() || n.is_opaque_scope() || n.source_layout.is_none())
    {
        return Ok(None);
    }
    let by_id: BTreeMap<&str, &SemanticNode> =
        raw_nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
    let Some(head_layout) = raw_nodes
        .iter()
        .filter_map(|n| n.source_layout.as_ref())
        .find(|l| {
            !l.module_node_ids.is_empty()
                && l.module.as_deref() == Some(module)
                && l.file_path.as_deref() == Some(exact_path)
        })
    else {
        return Ok(None);
    };
    if head_layout.module_node_ids.len() != raw_nodes.len() {
        return Ok(None);
    }
    let mut ordered_nodes = Vec::with_capacity(raw_nodes.len());
    let mut seen_ids = BTreeSet::new();
    for id in &head_layout.module_node_ids {
        let Some(&node) = by_id.get(id.as_str()) else {
            return Ok(None);
        };
        if !seen_ids.insert(id.as_str()) || node.file_path.as_deref() != Some(exact_path) {
            return Ok(None);
        }
        ordered_nodes.push(node);
    }
    if head_layout.projection_digest.as_deref()
        != Some(compute_module_projection_digest(&ordered_nodes).as_str())
    {
        return Ok(None);
    }

    let mut current_used_deps = BTreeSet::new();
    for n in &ordered_nodes {
        for e in &n.edges {
            if e.to.starts_with("effect:") {
                continue;
            }
            let Some(target) = graph.get_node(&e.to) else {
                return Ok(None);
            };
            if target.is_opaque_scope() {
                return Ok(None);
            }
            if target.language == "ts"
                && target.kind != NodeKind::Asset
                && !target.kind.is_polyglot_resource()
                && !target.kind.is_secret()
                && target.module != module
            {
                current_used_deps.insert(SourceImportDep {
                    node_id: target.id.clone(),
                    module: target.module.clone(),
                    file_path: target.file_path.clone(),
                    name: target.name.clone(),
                    kind: target.kind.clone(),
                    used: true,
                    target_is_body_only: target.is_body_only(),
                });
            }
        }
        for span in &n.symbol_spans {
            if let Some(target_id) = span.target_node_id() {
                let Some(target) = graph.get_node(target_id) else {
                    return Ok(None);
                };
                if target.is_opaque_scope() {
                    return Ok(None);
                }
                if target.language == "ts"
                    && target.kind != NodeKind::Asset
                    && !target.kind.is_polyglot_resource()
                    && !target.kind.is_secret()
                    && target.module != module
                {
                    current_used_deps.insert(SourceImportDep {
                        node_id: target.id.clone(),
                        module: target.module.clone(),
                        file_path: target.file_path.clone(),
                        name: target.name.clone(),
                        kind: target.kind.clone(),
                        used: true,
                        target_is_body_only: target.is_body_only(),
                    });
                }
            }
        }
    }

    let mut recorded_used_deps = BTreeSet::new();
    for dep in &head_layout.import_deps {
        if dep.used {
            recorded_used_deps.insert(dep.clone());
        } else {
            let Some(target) = graph.get_node(&dep.node_id) else {
                return Ok(None);
            };
            if target.is_opaque_scope()
                || target.language != "ts"
                || target.module != dep.module
                || target.file_path != dep.file_path
                || target.name != dep.name
                || target.kind != dep.kind
                || target.is_body_only() != dep.target_is_body_only
            {
                return Ok(None);
            }
        }
    }
    if current_used_deps != recorded_used_deps {
        return Ok(None);
    }

    let mut code = String::new();
    let total = ordered_nodes.len();
    for (idx, node) in ordered_nodes.into_iter().enumerate() {
        let layout = node
            .source_layout
            .as_ref()
            .ok_or_else(|| "Missing source layout".to_string())?;
        code.push_str(&layout.prefix);
        code.push_str(&render_ts_node_with_valid_layout(node, graph)?);
        if idx + 1 == total {
            code.push_str(&layout.suffix);
        }
    }
    Ok(Some(code))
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
    let known = BTreeMap::from([(PathBuf::from("src/lib/index.ts"), String::from("lib"))]);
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
