use crate::registry::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, DEFAULT_COMPILER_MEMORY_BYTES, DEFAULT_COMPILER_TIMEOUT,
};
use crate::tauri_bridge::extract_tauri_invoke_calls;
use crate::ts_scope::{bind_ts_body_scoped, render_ts_node_capture_safe};
use ket_core::{
    normalize_ws_with_spans, render_contract_signature_normalized, render_span_indexed,
    resolve_template, Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId,
    NodeKind, ProjectedAsset, ProjectedModule, SandboxTelemetry, SemanticGraph, SemanticNode,
    SymbolSpanRef, VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPatternKind, Declaration, ExportDefaultDeclarationKind, ImportDeclarationSpecifier,
    Statement, TSModuleDeclarationName,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

const PARALLEL_FILE_THRESHOLD: usize = 16;

#[derive(Debug, Clone)]
pub(crate) struct ParsedTsDecl {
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

#[derive(Debug, Clone)]
pub(crate) struct ParsedTsImport {
    pub specifier: String,
    pub local_name: String,
    pub imported_name: String,
    pub clause: String,
    pub is_type_only: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedTsFile {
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

pub(super) fn file_to_ts_module(root: &Path, abs: &Path) -> ModuleName {
    let rel = rel_posix(root, abs);
    let no_ext = rel
        .strip_suffix(".tsx")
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

fn load_tsconfig_paths(source_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut cur = Some(source_dir);
    for _ in 0..4 {
        let Some(dir) = cur else { break };
        let cfg = dir.join("tsconfig.json");
        if cfg.exists() {
            if let Ok(raw) = fs::read_to_string(&cfg) {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let base_url = json
                        .get("compilerOptions")
                        .and_then(|c| c.get("baseUrl"))
                        .and_then(|b| b.as_str())
                        .unwrap_or(".");
                    let base_dir = dir.join(base_url);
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
            }
            break;
        }
        cur = dir.parent();
    }
    out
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

        for t in tries {
            if let Ok(canon) = fs::canonicalize(&t) {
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
        Declaration::TSEnumDeclaration(e) => {
            Some((NodeKind::Type, e.id.name.as_str().to_string()))
        }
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
pub(crate) fn parse_ts_with_oxc(file_name: &str, source: &str) -> ParsedTsFile {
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

    let mut prev_stmt_end = program
        .directives
        .last()
        .map_or(0, |d| d.span.end as usize);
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
            Statement::FunctionDeclaration(f) => f
                .id
                .as_ref()
                .map(|i| (NodeKind::Function, i.name.as_str().to_string(), false, false)),
            Statement::ClassDeclaration(c) => c
                .id
                .as_ref()
                .map(|i| (NodeKind::Class, i.name.as_str().to_string(), false, false)),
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
            (NodeKind::Statement, format!("__stmt_{seq}__"), is_exp, false)
        });

        let can_merge = kind != NodeKind::Statement && !name.starts_with("__stmt_");
        if can_merge {
            if let Some(prev_idx) = out
                .decls
                .iter()
                .position(|d| d.kind != NodeKind::Statement && d.name == name)
            {
                let is_contiguous = prev_idx + 1 == out.decls.len();
                let prev = &mut out.decls[prev_idx];
                prev.kind = merged_decl_kind(&prev.kind, &kind);
                prev.exported = prev.exported || exported;
                prev.is_default_export = prev.is_default_export || is_default_export;
                if is_contiguous {
                    prev.end_offset = s_end;
                    prev.text = source[prev.start_offset..s_end].to_string();
                } else {
                    prev.text.push_str("\n\n");
                    if let Some(trivia) = leading_trivia.as_deref() {
                        prev.text.push_str(trivia);
                        prev.text.push('\n');
                    }
                    prev.text.push_str(&source[s_start..s_end]);
                    prev.end_offset = s_end;
                }
                prev_stmt_end = s_end;
                continue;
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

pub(crate) fn extract_ts_contract(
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

pub(crate) fn bind_ts_body<F>(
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

pub fn project_asset_nodes(graph: &SemanticGraph) -> Vec<ProjectedAsset> {
    graph
        .nodes
        .values()
        .filter(|n| n.kind == NodeKind::Asset && crate::binary_asset_digest(n).is_none())
        .map(|n| ProjectedAsset {
            node_id: n.id.clone(),
            file_path: n.file_path.clone().unwrap_or_else(|| n.name.clone()),
            content: if n.is_span_indexed() {
                n.body.clone()
            } else {
                n.body.replace("@@{", "@{")
            },
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct TypeScriptLanguageAdapter;

impl LanguageAdapter for TypeScriptLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<crate::source_merge::Units, String> {
        use crate::source_merge::Units;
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

    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "ts"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".ts", ".tsx"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        crate::registry::ingest_adapter(self, source_dir)
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        ts_files: &[PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        let tsconfig_paths = load_tsconfig_paths(source_dir);
        let mut known_files = BTreeMap::new();
        for f in ts_files {
            if let Ok(c) = fs::canonicalize(f) {
                known_files.insert(c, file_to_ts_module(source_dir, f));
            }
        }

        let parse_one = |abs: &Path| -> Result<(PathBuf, String, ModuleName, ParsedTsFile), String> {
            let rel = rel_posix(source_dir, abs);
            let module = file_to_ts_module(source_dir, abs);
            let src = fs::read_to_string(abs).map_err(|e| e.to_string())?;
            let parsed = parse_ts_with_oxc(&rel, &src);
            Ok((abs.to_path_buf(), rel, module, parsed))
        };

        let parsed_files: Vec<(PathBuf, String, ModuleName, ParsedTsFile)> =
            if ts_files.len() >= PARALLEL_FILE_THRESHOLD {
                let workers = thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .min(ts_files.len());
                let chunk_size = ts_files.len().div_ceil(workers);
                let chunk_results: Vec<Result<Vec<_>, String>> = thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for chunk in ts_files.chunks(chunk_size) {
                        handles.push(scope.spawn(move || {
                            chunk
                                .iter()
                                .map(|p| parse_one(p))
                                .collect::<Result<Vec<_>, String>>()
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("ts parse worker"))
                        .collect()
                });
                let mut combined = Vec::with_capacity(ts_files.len());
                for res in chunk_results {
                    combined.extend(res?);
                }
                combined
            } else {
                ts_files
                    .iter()
                    .map(|p| parse_one(p))
                    .collect::<Result<Vec<_>, String>>()?
            };

        let mut mod_lookup: BTreeMap<String, BTreeMap<String, (NodeId, ModuleName, NodeKind)>> =
            BTreeMap::new();
        for (_, _, module, parsed) in &parsed_files {
            for d in &parsed.decls {
                let prefix = match d.kind {
                    NodeKind::Type => "ty",
                    NodeKind::Const => "const",
                    NodeKind::Class => "cls",
                    NodeKind::Statement => "stmt",
                    _ => "fn",
                };
                let id = format!("{prefix}_{module}_{}", d.name);
                mod_lookup
                    .entry(module.clone())
                    .or_default()
                    .insert(d.name.clone(), (id, module.clone(), d.kind.clone()));
            }
        }

        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = BTreeSet::new();

        for (abs, rel, module, parsed) in parsed_files {
            modules.insert(module.clone());
            let mut imported_symbols: BTreeMap<String, (NodeId, ModuleName, NodeKind)> =
                BTreeMap::new();
            let mut external_imports = Vec::new();

            for imp in &parsed.imports {
                if let Some(target_mod) = resolve_import_target_module(
                    source_dir,
                    &abs,
                    &imp.specifier,
                    &tsconfig_paths,
                    &known_files,
                ) {
                    if let Some(tmap) = mod_lookup.get(&target_mod) {
                        if let Some(entry) = tmap.get(&imp.imported_name) {
                            imported_symbols.insert(imp.local_name.clone(), entry.clone());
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

            let local_map = mod_lookup.get(&module);
            for d in parsed.decls {
                let self_id = local_map.and_then(|m| m.get(&d.name)).map_or_else(
                    || format!("fn_{module}_{}", d.name),
                    |(id, _, _)| id.clone(),
                );

                let (symbol_spans, edges, _) = bind_ts_body(&d.text, &self_id, &d.name, |ident| {
                    if let Some(v) = local_map.and_then(|m| m.get(ident)) {
                        return Some(v.clone());
                    }
                    imported_symbols.get(ident).cloned()
                });
                total_edges += edges.len();

                let contract = extract_ts_contract(&d.kind, &d.text, &symbol_spans, vec![]);
                nodes.push(SemanticNode {
                    id: self_id,
                    module: module.clone(),
                    kind: d.kind,
                    name: d.name,
                    language: "ts".to_string(),
                    file_path: Some(rel.clone()),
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
                });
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
                crate::contracts::bind_polyglot_resource_refs(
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
                let body_changed = normalize_ts_ws(&old_body_norm) != normalize_ts_ws(&new_body_norm)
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

    fn project(&self, graph: &SemanticGraph) -> Result<Vec<ProjectedModule>, String> {
        let modules: BTreeSet<ModuleName> = graph.get_modules().into_iter().collect();
        self.project_modules(graph, &modules)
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
                if let Some(stub_mod) = crate::stubs::project_contract_stub_module(graph, module, "ts")? {
                    out.push(stub_mod);
                }
                continue;
            }
            let ordered = graph.order_module_nodes(&raw_nodes);
            let canonical_path = format!("{}.ts", module.replace("__", "/"));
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
                                crate::stubs::stub_ts_import_specifier(&raw_spec)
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
                    generated_imports.push(format!("import {{ {} }} from \"{spec}\";", list.join(", ")));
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
                    crate::stubs::render_node_contract_stub(n, graph)?
                } else {
                    render_ts_node_capture_safe(n, graph)?
                };
                if rendered.trim().is_empty() {
                    continue;
                }
                if let Some(trivia) = n.leading_trivia.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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

    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut planned: BTreeMap<PathBuf, (String, Vec<u8>)> = BTreeMap::new();
        for m in self.project(graph)? {
            let rel = m.file_path.as_deref().unwrap_or(&m.file_name).to_string();
            let dest = crate::files::output_path(out_dir, &rel)?;
            if let Some((other_mod, _)) = planned.get(&dest) {
                return Err(format!(
                    "Export path collision at {rel}: both module {other_mod} and module {} map to the same file",
                    m.module_name
                ));
            }
            planned.insert(dest, (m.module_name, m.code.into_bytes()));
        }
        let mut blob_assets: Vec<(&ket_core::SemanticNode, std::path::PathBuf)> = Vec::new();
        for asset in graph.nodes.values().filter(|n| n.kind == NodeKind::Asset) {
            let rel = asset.file_path.as_deref().unwrap_or(&asset.name);
            let dest = crate::files::output_path(out_dir, rel)?;
            if let Some((other_mod, _)) = planned.get(&dest) {
                return Err(format!(
                    "Export path collision at {rel}: conflicts with module {other_mod}"
                ));
            }
            if asset.blob_ref.is_some() {
                blob_assets.push((asset, dest));
            } else {
                planned.insert(dest, ("__assets__".to_string(), crate::asset_bytes(asset)?));
            }
        }
        let mut written = Vec::with_capacity(planned.len() + blob_assets.len());
        for (dest, (_, code)) in planned {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            crate::files::verify_canonical_parent_within_root(out_dir, &dest)?;
            fs::write(&dest, code).map_err(|e| e.to_string())?;
            written.push(dest.to_string_lossy().to_string());
        }
        for (asset, _) in blob_assets {
            if let Some(path) = crate::assets::write_asset_for_graph(out_dir, graph, asset, false)?
            {
                written.push(path);
            }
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
        let workspace = ts_workspace(graph, &projected)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let mut type_errors = check_projected_ts_syntax(&projected);
        let compiler_telemetry = if projected.is_empty() {
            None
        } else {
            let (errs, tel) = check_typescript(graph, &workspace, &projected, false, policy)?;
            type_errors.extend(errs);
            tel
        };
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let wit_policy = workspace.policy_with_deps(policy);
        let witness_results = if type_errors.is_empty() {
            run_ts_witnesses(
                graph,
                &workspace.sources,
                &projected,
                witnesses,
                "ts",
                &wit_policy,
            )?
        } else {
            vec![]
        };
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));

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

pub(crate) fn ts_workspace(
    graph: &SemanticGraph,
    projected: &[ProjectedModule],
) -> Result<crate::verification::Workspace, String> {
    let mut workspace = crate::verification::Workspace::new(
        graph,
        &["tsconfig.json", "package.json", "node_modules"],
    )?;
    let files = workspace.write(projected)?;
    workspace.link_dependencies(&files)?;
    Ok(workspace)
}

pub(crate) fn resolve_tsc_cmd_js_entrypoint(cmd_path: &str) -> Option<PathBuf> {
    let p = Path::new(cmd_path);
    let is_batch = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    if !is_batch {
        return None;
    }
    let parent = p.parent()?;
    [
        parent.join("../typescript/bin/tsc"),
        parent.join("node_modules/typescript/bin/tsc"),
        parent.join("../node_modules/typescript/bin/tsc"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

pub(crate) fn extra_read_paths_for_tsc_cmd(cmd_path: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let p = Path::new(cmd_path);
    if let Some(parent) = p.parent() {
        if parent.is_dir() {
            paths.push(parent.canonicalize().unwrap_or_else(|_| parent.to_path_buf()));
        }
        for candidate in [
            parent.join("../typescript"),
            parent.join("node_modules/typescript"),
            parent.join("../node_modules/typescript"),
            parent.join("../lib"),
        ] {
            if candidate.is_dir() {
                paths.push(candidate.canonicalize().unwrap_or(candidate));
            }
        }
    }
    paths
}

pub(crate) fn ensure_ts_configs(
    graph: &SemanticGraph,
    root: &Path,
    files: &[PathBuf],
    svelte: bool,
) -> Result<BTreeSet<PathBuf>, String> {
    let mut configs = crate::verification::configs_in(root, files, "tsconfig.json");
    if configs.is_empty() {
        let standalone =
            !root.join("package.json").exists() && !root.join("node_modules").exists();
        if standalone {
            let mut shims = String::new();
            if svelte {
                shims.push_str("declare module \"@tauri-apps/api/core\" {\n  export function invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;\n}\n");
            }
            let builtins: BTreeSet<_> = graph
                .nodes
                .values()
                .flat_map(|n| &n.external_imports)
                .filter(|imp| imp.specifier.starts_with("node:"))
                .map(|imp| &imp.specifier)
                .collect();
            for spec in builtins {
                let _ = writeln!(shims, "declare module \"{spec}\";");
            }
            let shim_path = root.join("__ket_shims__.d.ts");
            if !shims.is_empty() {
                if fs::read_to_string(&shim_path).ok().as_deref() != Some(shims.as_str()) {
                    fs::write(&shim_path, shims).map_err(|e| e.to_string())?;
                }
            } else if shim_path.exists() {
                let _ = fs::remove_file(&shim_path);
            }
        }
        let config = root.join("tsconfig.json");
        let default_cfg = r#"{"compilerOptions":{"target":"ES2023","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"noEmit":true,"allowImportingTsExtensions":true,"skipLibCheck":true,"jsx":"preserve"}}"#;
        if fs::read_to_string(&config).ok().as_deref() != Some(default_cfg) {
            fs::write(&config, default_cfg).map_err(|e| e.to_string())?;
        }
        configs.insert(config);
    }
    Ok(configs)
}

pub(crate) fn check_typescript(
    graph: &SemanticGraph,
    workspace: &crate::verification::Workspace,
    projected: &[ProjectedModule],
    svelte: bool,
    policy: &SandboxPolicy,
) -> Result<(Vec<String>, Option<SandboxTelemetry>), String> {
    let files: Vec<_> = projected
        .iter()
        .map(|m| {
            workspace
                .sources
                .join(m.file_path.as_deref().unwrap_or(&m.file_name))
        })
        .collect();
    let configs = ensure_ts_configs(graph, &workspace.root, &files, svelte)?;

    let mut errors = Vec::new();
    let mut telemetry: Option<SandboxTelemetry> = None;
    for config in configs {
        let dir = config.parent().ok_or("No project directory")?;
        let config_str = config.to_string_lossy().into_owned();
        let local = workspace
            .ancestors(&config)
            .map(|base| base.join("node_modules/typescript/bin/tsc"))
            .find(|file| file.is_file());
        let custom = std::env::var("KET_TSC_CMD")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let mut compiler_policy = workspace
            .policy_with_deps(policy)
            .for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        if dir != workspace.root {
            compiler_policy = compiler_policy.with_extra_read_path(&workspace.root);
        }

        let result = if let Some(ref path) = custom {
            let trimmed = path.trim();
            compiler_policy =
                compiler_policy.with_extra_read_paths(extra_read_paths_for_tsc_cmd(trimmed));
            if let Some(js_entry) = resolve_tsc_cmd_js_entrypoint(trimmed) {
                let js_str = js_entry.to_string_lossy().into_owned();
                run_sandboxed_witness_with_policy(
                    "node",
                    &[
                        &js_str,
                        "--noEmit",
                        "--allowImportingTsExtensions",
                        "-p",
                        &config_str,
                    ],
                    dir,
                    &compiler_policy,
                )
            } else {
                run_sandboxed_witness_with_policy(
                    trimmed,
                    &["--noEmit", "--allowImportingTsExtensions", "-p", &config_str],
                    dir,
                    &compiler_policy,
                )
            }
        } else if let Some(ref tsc) = local {
            let tsc_str = tsc.to_string_lossy().into_owned();
            run_sandboxed_witness_with_policy(
                "node",
                &[
                    &tsc_str,
                    "--noEmit",
                    "--allowImportingTsExtensions",
                    "-p",
                    &config_str,
                ],
                dir,
                &compiler_policy,
            )
        } else if let Some(global_tsc) = crate::warm::global_tsc_js() {
            if let Some(pkg_root) = global_tsc.parent().and_then(Path::parent) {
                if pkg_root.is_dir() {
                    compiler_policy = compiler_policy.with_extra_read_path(pkg_root);
                }
            }
            let tsc_str = global_tsc.to_string_lossy().into_owned();
            run_sandboxed_witness_with_policy(
                "node",
                &[
                    &tsc_str,
                    "--noEmit",
                    "--allowImportingTsExtensions",
                    "-p",
                    &config_str,
                ],
                dir,
                &compiler_policy,
            )
        } else {
            let tsc_bin = if cfg!(windows) { "tsc.cmd" } else { "tsc" };
            run_sandboxed_witness_with_policy(
                tsc_bin,
                &["--noEmit", "--allowImportingTsExtensions", "-p", &config_str],
                dir,
                &compiler_policy,
            )
            .or_else(|e| {
                if std::env::var("KET_TSC_CMD").is_ok() || e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e);
                }
                let npx_bin = if cfg!(windows) { "npx.cmd" } else { "npx" };
                run_sandboxed_witness_with_policy(
                    npx_bin,
                    &[
                        "--no-install",
                        "tsc",
                        "--noEmit",
                        "--allowImportingTsExtensions",
                        "-p",
                        &config_str,
                    ],
                    dir,
                    &compiler_policy,
                )
            })
        };
        match result {
            Ok(out) => {
                telemetry = merge_sandbox_telemetry(telemetry, Some(out.telemetry));
                if !out.success {
                    let combined = format!("{}{}", out.stdout, out.stderr);
                    let detail = if out.timed_out || combined.trim().is_empty() {
                        out.status_desc
                    } else {
                        format!(
                            "TypeScript compiler exited with {}:\n{}",
                            out.status_desc, combined
                        )
                    };
                    errors.push(detail);
                }
            }
            Err(e) => errors.push(format!(
                "TypeScript compiler unavailable (fail-closed): {e}"
            )),
        }
    }
    Ok((errors, telemetry))
}

pub(crate) fn check_projected_ts_syntax(projected: &[ProjectedModule]) -> Vec<String> {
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

/// Fast in-process TypeScript syntax verification via `oxc_parser` plus Node.js witness execution.
pub fn verify_ts_syntax_and_witnesses(
    graph: &SemanticGraph,
    witnesses: &[Witness],
) -> Result<VerificationResult, String> {
    verify_ts_syntax_and_witnesses_with_sandbox(graph, witnesses, &SandboxPolicy::default())
}

/// Fast in-process TypeScript syntax verification plus Node.js witness execution under `policy`.
pub fn verify_ts_syntax_and_witnesses_with_sandbox(
    graph: &SemanticGraph,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
) -> Result<VerificationResult, String> {
    let t0 = Instant::now();
    let adapter = TypeScriptLanguageAdapter;
    let projected = adapter.project(graph)?;
    let workspace = ts_workspace(graph, &projected)?;
    let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t_type = Instant::now();
    let type_errors = check_projected_ts_syntax(&projected);
    let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;
    let t_wit = Instant::now();
    let wit_policy = workspace.policy_with_deps(policy);
    let witness_results = if type_errors.is_empty() {
        run_ts_witnesses(
            graph,
            &workspace.sources,
            &projected,
            witnesses,
            "ts",
            &wit_policy,
        )?
    } else {
        vec![]
    };
    let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
    let sandbox = aggregate_sandbox_telemetry(&witness_results);
    Ok(VerificationResult {
        ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
        type_errors,
        witness_results,
        timings: VerificationTimings {
            projection_ms: proj_ms,
            typecheck_ms: type_ms,
            witnesses_ms: wit_ms,
            total_ms: t0.elapsed().as_secs_f64() * 1000.0,
            ..VerificationTimings::default()
        },
        sandbox,
    })
}

pub(crate) fn run_ts_witnesses(
    graph: &SemanticGraph,
    tmp_dir: &Path,
    projected: &[ProjectedModule],
    witnesses: &[Witness],
    lang: &str,
    policy: &SandboxPolicy,
) -> Result<Vec<WitnessResult>, String> {
    let module_files: Vec<(ModuleName, String)> = projected
        .iter()
        .map(|m| {
            (
                m.module_name.clone(),
                m.file_path.as_deref().unwrap_or(&m.file_name).to_string(),
            )
        })
        .collect();
    run_ts_witnesses_for_files(graph, tmp_dir, &module_files, witnesses, lang, policy)
}

pub(crate) fn run_ts_witnesses_for_files(
    graph: &SemanticGraph,
    tmp_dir: &Path,
    module_files: &[(ModuleName, String)],
    witnesses: &[Witness],
    lang: &str,
    policy: &SandboxPolicy,
) -> Result<Vec<WitnessResult>, String> {
    let matching: Vec<&Witness> = witnesses
        .iter()
        .filter(|w| {
            w.target_nodes.is_empty()
                || w.target_nodes
                    .iter()
                    .any(|id| graph.get_node(id).is_some_and(|n| n.language == lang))
        })
        .collect();
    if matching.is_empty() {
        return Ok(vec![]);
    }

    let mut import_lines = Vec::new();
    let mut imported_names = BTreeSet::new();
    for (module_name, rel) in module_files {
        let rel_path = format!("./{rel}");
        let mut names = Vec::new();
        for node in graph.get_nodes_by_module(module_name) {
            if node.language == lang
                && node.exported
                && !node.is_default_export
                && matches!(
                    node.kind,
                    NodeKind::Function | NodeKind::Const | NodeKind::Class
                )
                && imported_names.insert(node.name.clone())
            {
                names.push(node.name.clone());
            }
        }
        if !names.is_empty() {
            import_lines.push(format!(
                "import {{ {} }} from \"{}\";",
                names.join(", "),
                rel_path
            ));
        }
    }

    let imports_header = import_lines.join("\n");
    let mut results = Vec::with_capacity(matching.len());
    for (idx, w) in matching.iter().enumerate() {
        let code = resolve_template(&w.code, graph, None)?;
        let harness = tmp_dir.join(format!("__ket_witness_{idx}.mts"));
        fs::write(&harness, format!("{imports_header}\n{code}\n")).map_err(|e| e.to_string())?;
        let harness_str = harness.to_string_lossy().to_string();
        let run = run_sandboxed_witness_with_policy("node", &[&harness_str], tmp_dir, policy);
        let _ = fs::remove_file(&harness);
        match run {
            Ok(out) => {
                let passed = out.success;
                let err = if passed {
                    None
                } else {
                    let combined = format!("{}\n{}", out.stdout, out.stderr)
                        .trim()
                        .to_string();
                    Some(if out.timed_out || combined.is_empty() {
                        out.status_desc
                    } else {
                        combined
                    })
                };
                results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed,
                    error: err,
                    sandbox: Some(out.telemetry),
                    counterexample: None,
                });
            }
            Err(e) => {
                results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: false,
                    error: Some(format!("Node.js runtime unavailable (fail-closed): {e}")),
                    sandbox: None,
                    counterexample: None,
                });
            }
        }
    }
    Ok(results)
}
