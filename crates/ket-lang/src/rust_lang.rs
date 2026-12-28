use crate::registry::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::rust_scope::{
    bind_rust_body_scoped, extract_rust_contract, parse_rust_source_syn,
    render_rust_node_capture_safe, ParsedRustFile, ParsedRustItem,
};
use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, WitnessExecOutput, DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES,
    DEFAULT_COMPILER_TIMEOUT,
};
use ket_core::{
    render_contract_signature_normalized, render_span_indexed, resolve_template, Contract, Edge,
    EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule,
    SandboxTelemetry, SemanticGraph, SemanticNode, VerificationResult, VerificationTimings,
    Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

const PARALLEL_FILE_THRESHOLD: usize = 16;

fn rel_posix(root: &Path, abs: &Path) -> String {
    abs.strip_prefix(root)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

fn file_to_rust_mod(root: &Path, abs: &Path) -> ModuleName {
    let rel = rel_posix(root, abs);
    let cleaned = rel
        .strip_prefix("src-tauri/src/")
        .or_else(|| rel.strip_prefix("src/"))
        .unwrap_or(&rel)
        .strip_suffix(".rs")
        .unwrap_or(&rel);
    if cleaned == "lib" || cleaned == "main" {
        return cleaned.to_string();
    }
    cleaned
        .replace('/', "__")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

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

fn strip_pub_prefix(s: &str) -> (bool, &str) {
    let trimmed = s.trim_start();
    if let Some(after_pub) = trimmed.strip_prefix("pub") {
        let bytes = after_pub.as_bytes();
        if bytes.first().is_some_and(u8::is_ascii_whitespace) {
            return (true, after_pub.trim_start());
        }
        if bytes.first() == Some(&b'(') {
            if let Some(end) = after_pub.find(')') {
                return (true, after_pub[end + 1..].trim_start());
            }
        }
    }
    (false, trimmed)
}

fn read_ident(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    Some(&s[..i])
}

fn parse_rust_item_header(item_text: &str) -> Option<(NodeKind, String, bool)> {
    let (exported, mut rest) = strip_pub_prefix(item_text);
    while let Some(r) = rest
        .strip_prefix("async ")
        .or_else(|| rest.strip_prefix("unsafe "))
        .or_else(|| rest.strip_prefix("const "))
    {
        if rest.starts_with("const ") && !r.trim_start().starts_with("fn ") {
            break;
        }
        rest = r.trim_start();
    }

    if let Some(r) = rest.strip_prefix("fn ") {
        let name = read_ident(r.trim_start())?;
        return Some((NodeKind::Function, name.to_string(), exported));
    }
    for kw in ["struct ", "enum ", "trait ", "type "] {
        if let Some(r) = rest.strip_prefix(kw) {
            let name = read_ident(r.trim_start())?;
            return Some((NodeKind::Type, name.to_string(), exported));
        }
    }
    for kw in ["const ", "static "] {
        if let Some(r) = rest.strip_prefix(kw) {
            let r2 = r.trim_start().strip_prefix("mut ").unwrap_or(r).trim_start();
            let name = read_ident(r2)?;
            return Some((NodeKind::Const, name.to_string(), exported));
        }
    }
    if let Some(module) = rest.strip_prefix("mod ") {
        if module.contains("#[test]") {
            return Some((
                NodeKind::Statement,
                read_ident(module.trim_start())?.into(),
                exported,
            ));
        }
    }
    if let Some(r) = rest.strip_prefix("impl") {
        let after = r.trim_start();
        let after = if after.starts_with('<') {
            after
                .find('>')
                .map_or(after, |idx| after[idx + 1..].trim_start())
        } else {
            after
        };
        let target = if let Some(idx) = after.find(" for ") {
            after[idx + 5..].trim_start()
        } else {
            after
        };
        let name = read_ident(target).unwrap_or("block");
        return Some((NodeKind::Statement, format!("impl_{name}"), false));
    }
    None
}

const fn read_string_literal(bytes: &[u8], start: usize) -> usize {
    let mut p = start + 1;
    while p < bytes.len() {
        if bytes[p] == b'\\' {
            p += 2;
            continue;
        }
        if bytes[p] == b'"' {
            return p + 1;
        }
        p += 1;
    }
    bytes.len()
}

const fn read_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut p = start + 2;
    let mut depth = 1usize;
    while p + 1 < bytes.len() && depth > 0 {
        if bytes[p] == b'/' && bytes[p + 1] == b'*' {
            depth += 1;
            p += 2;
        } else if bytes[p] == b'*' && bytes[p + 1] == b'/' {
            depth -= 1;
            p += 2;
        } else {
            p += 1;
        }
    }
    p
}

const fn read_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut p = start;
    let mut depth = 0usize;
    while p < bytes.len() {
        if bytes[p] == b'/' && p + 1 < bytes.len() && bytes[p + 1] == b'/' {
            while p < bytes.len() && bytes[p] != b'\n' {
                p += 1;
            }
            continue;
        }
        if bytes[p] == b'/' && p + 1 < bytes.len() && bytes[p + 1] == b'*' {
            p = read_block_comment(bytes, p);
            continue;
        }
        if bytes[p] == b'"' {
            p = read_string_literal(bytes, p);
            continue;
        }
        if bytes[p] == open {
            depth += 1;
        } else if bytes[p] == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return p + 1;
            }
        }
        p += 1;
    }
    bytes.len()
}

fn parse_rust_source(source: &str) -> ParsedRustFile {
    if let Ok(parsed) = parse_rust_source_syn(source) {
        return parsed;
    }
    parse_rust_source_fallback(source)
}

fn parse_rust_source_fallback(source: &str) -> ParsedRustFile {
    let mut out = ParsedRustFile::default();
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut pending_trivia: Vec<String> = Vec::new();
    let mut seq = 0i64;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }

        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let line = source[start..i].trim_end();
            if line.starts_with("///") {
                pending_trivia.push(line.to_string());
            }
            continue;
        }

        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i = read_block_comment(bytes, i);
            continue;
        }

        if bytes[i] == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            let end = read_balanced(bytes, i + 1, b'[', b']');
            pending_trivia.push(source[i..end].to_string());
            i = end;
            continue;
        }

        if bytes[i] == b'#' && i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
            i = read_balanced(bytes, i + 2, b'[', b']');
            continue;
        }

        let item_start = i;
        let mut p = i;
        let mut paren_depth = 0usize;
        let mut item_end = len;

        while p < len {
            if bytes[p] == b'/' && p + 1 < len && bytes[p + 1] == b'/' {
                while p < len && bytes[p] != b'\n' {
                    p += 1;
                }
                continue;
            }
            if bytes[p] == b'/' && p + 1 < len && bytes[p + 1] == b'*' {
                p = read_block_comment(bytes, p);
                continue;
            }
            if bytes[p] == b'"' {
                p = read_string_literal(bytes, p);
                continue;
            }
            if bytes[p] == b'(' {
                paren_depth += 1;
                p += 1;
                continue;
            }
            if bytes[p] == b')' {
                paren_depth = paren_depth.saturating_sub(1);
                p += 1;
                continue;
            }
            if bytes[p] == b'{' && paren_depth == 0 {
                let header_so_far = source[item_start..p].trim_start();
                let block_end = read_balanced(bytes, p, b'{', b'}');
                if header_so_far.starts_with("use ") || header_so_far.starts_with("pub use ") {
                    p = block_end;
                    continue;
                }
                item_end = block_end;
                break;
            }
            if bytes[p] == b';' && paren_depth == 0 {
                item_end = p + 1;
                break;
            }
            p += 1;
        }

        let raw_item = source[item_start..item_end].trim();
        i = item_end;
        if raw_item.is_empty() {
            continue;
        }

        let (_, after_pub) = strip_pub_prefix(raw_item);
        if let Some(use_rest) = after_pub.strip_prefix("use ") {
            pending_trivia.clear();
            let use_body = use_rest.trim().trim_end_matches(';').trim();
            if let Some(crate_rest) = use_body.strip_prefix("crate::") {
                if let Some(brace_idx) = crate_rest.find("::{") {
                    let mod_path = crate_rest[..brace_idx].replace("::", "__");
                    let inner = crate_rest[brace_idx + 3..]
                        .trim_end_matches('}')
                        .trim();
                    for part in inner.split(',') {
                        let sym = part.trim().split(" as ").next().unwrap_or("").trim();
                        if !sym.is_empty() && sym != "*" {
                            out.internal_imports
                                .insert(sym.to_string(), (mod_path.clone(), sym.to_string()));
                        }
                    }
                } else {
                    let parts: Vec<&str> = crate_rest.split("::").collect();
                    if parts.len() >= 2 {
                        let sym = parts[parts.len() - 1]
                            .split(" as ")
                            .next()
                            .unwrap_or("")
                            .trim();
                        let mod_path = parts[..parts.len() - 1].join("__");
                        if !sym.is_empty() && sym != "*" {
                            out.internal_imports
                                .insert(sym.to_string(), (mod_path, sym.to_string()));
                        }
                    }
                }
            } else {
                let root_crate = use_body.split("::").next().unwrap_or(use_body).trim();
                out.external_imports.push(ExternalImport {
                    specifier: root_crate.to_string(),
                    clause: raw_item.to_string(),
                    is_type_only: false,
                });
            }
            continue;
        }

        if after_pub.starts_with("mod ") && raw_item.ends_with(';') {
            pending_trivia.push(raw_item.to_owned());
            out.external_imports.push(ExternalImport {
                specifier: "mod".to_owned(),
                clause: pending_trivia.join("\n"),
                is_type_only: false,
            });
            pending_trivia.clear();
            continue;
        }

        if let Some((kind, name, exported)) = parse_rust_item_header(raw_item) {
            seq += 1;
            let allow_self_bind = kind != NodeKind::Statement;
            out.items.push(ParsedRustItem {
                kind,
                name,
                exported,
                body: raw_item.to_string(),
                leading_trivia: if pending_trivia.is_empty() {
                    None
                } else {
                    Some(pending_trivia.join("\n"))
                },
                order_rank: seq * 100,
                allow_self_bind,
            });
        }
        pending_trivia.clear();
    }

    out
}

pub(super) fn test_cases(source: &str) -> Vec<(String, String)> {
    let mut tests = vec![];
    for item in parse_rust_source(source).items {
        if item.kind == NodeKind::Function
            && item
                .leading_trivia
                .as_ref()
                .is_some_and(|s| s.contains("#[test]"))
        {
            tests.push((item.name, item.body));
        } else if item.kind == NodeKind::Statement && item.body.contains("#[test]") {
            if let Some((_, body)) = item.body.split_once('{') {
                for (name, code) in test_cases(body) {
                    tests.push((format!("{}::{name}", item.name), code));
                }
            }
        }
    }
    tests
}

#[derive(Debug, Default)]
pub struct RustLanguageAdapter;

impl LanguageAdapter for RustLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<crate::source_merge::Units, String> {
        syn::parse_str::<syn::Item>(source).map_err(|e| e.to_string())?;
        Ok(crate::source_merge::Units::Lines)
    }

    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "rs"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".rs"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        crate::registry::ingest_adapter(self, source_dir)
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        let parse_one = |abs: &Path| -> Result<(String, ModuleName, ParsedRustFile), String> {
            let rel = rel_posix(source_dir, abs);
            let module = file_to_rust_mod(source_dir, abs);
            let src = fs::read_to_string(abs).map_err(|e| e.to_string())?;
            let parsed = parse_rust_source(&src);
            Ok((rel, module, parsed))
        };

        let parsed_files: Vec<(String, ModuleName, ParsedRustFile)> =
            if files.len() >= PARALLEL_FILE_THRESHOLD {
                let workers = thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .min(files.len());
                let chunk_size = files.len().div_ceil(workers);
                let chunk_results: Vec<Result<Vec<_>, String>> = thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for chunk in files.chunks(chunk_size) {
                        handles.push(scope.spawn(move || {
                            chunk
                                .iter()
                                .map(|p| parse_one(p))
                                .collect::<Result<Vec<_>, String>>()
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("rust parse worker"))
                        .collect()
                });
                let mut combined = Vec::with_capacity(files.len());
                for res in chunk_results {
                    combined.extend(res?);
                }
                combined
            } else {
                files
                    .iter()
                    .map(|p| parse_one(p))
                    .collect::<Result<Vec<_>, String>>()?
            };

        let mut global_lookup: BTreeMap<String, (NodeId, ModuleName, NodeKind)> = BTreeMap::new();
        let mut mod_lookup: BTreeMap<String, BTreeMap<String, (NodeId, ModuleName, NodeKind)>> =
            BTreeMap::new();

        for (_, module, parsed) in &parsed_files {
            for item in &parsed.items {
                let prefix = match item.kind {
                    NodeKind::Type => "ty",
                    NodeKind::Const => "const",
                    NodeKind::Statement => "impl",
                    _ => "fn",
                };
                let id = format!("rs_{prefix}_{module}_{}", item.name);
                let entry = (id, module.clone(), item.kind.clone());
                mod_lookup
                    .entry(module.clone())
                    .or_default()
                    .insert(item.name.clone(), entry.clone());
                global_lookup.insert(format!("{module}::{}", item.name), entry);
            }
        }

        let mut nodes = Vec::new();
        let mut total_edges = 0;
        let mut modules = BTreeSet::new();

        for (rel, module, parsed) in parsed_files {
            if parsed.items.is_empty() {
                continue;
            }
            modules.insert(module.clone());
            let local_map = &mod_lookup[&module];
            let prefix = module
                .rsplit_once("__src__")
                .map_or_else(String::new, |(dir, _)| format!("{dir}__src__"));

            for item in parsed.items {
                let (self_id, _, _) = local_map[&item.name].clone();
                let (symbol_spans, edges, _) = bind_rust_body_scoped(
                    &item.body,
                    &self_id,
                    &item.name,
                    item.allow_self_bind,
                    |ident, mod_hint| {
                        if let Some(mh) = mod_hint {
                            if let Some(v) = global_lookup.get(&format!("{prefix}{mh}::{ident}")) {
                                return Some(v.clone());
                            }
                            if let Some(v) = global_lookup.get(&format!("{mh}::{ident}")) {
                                return Some(v.clone());
                            }
                            return None;
                        }
                        if let Some(v) = local_map.get(ident) {
                            return Some(v.clone());
                        }
                        if let Some((im, isym)) = parsed.internal_imports.get(ident) {
                            return global_lookup.get(&format!("{prefix}{im}::{isym}")).cloned();
                        }
                        None
                    },
                );
                total_edges += edges.len();
                let is_tauri_cmd = item
                    .leading_trivia
                    .as_deref()
                    .is_some_and(|t| t.contains("tauri::command"));
                let behavior_tags = if is_tauri_cmd {
                    vec!["tauri_command".to_string()]
                } else {
                    vec![]
                };
                let contract = extract_rust_contract(&item.body, &symbol_spans, behavior_tags);

                nodes.push(SemanticNode {
                    id: self_id,
                    module: module.clone(),
                    kind: item.kind,
                    name: item.name,
                    language: "rs".to_string(),
                    file_path: Some(rel.clone()),
                    directive: None,
                    order_rank: Some(item.order_rank),
                    leading_trivia: item.leading_trivia,
                    previous_names: vec![],
                    exported: item.exported,
                    is_default_export: false,
                    contract,
                    body: item.body,
                    edges,
                    external_imports: parsed.external_imports.clone(),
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
            files_ingested: files.len(),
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
        let parsed = parse_rust_source(&input.code);
        let mut ops = Vec::new();
        let mut assumes = Vec::new();
        let mut bound_symbols = Vec::new();

        for item in parsed.items {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    graph
                        .find_by_module_and_name(&input.module, &item.name)
                        .filter(|n| n.language == "rs")
                });

            let node_id = if let Some(ex) = existing {
                ex.id.clone()
            } else {
                let prefix = match item.kind {
                    NodeKind::Type => "rs_ty",
                    NodeKind::Const => "rs_const",
                    NodeKind::Statement => "rs_impl",
                    _ => "rs_fn",
                };
                graph.allocate_deterministic_id(prefix, &input.module, &item.name)
            };

            let (symbol_spans, mut edges, bound) = bind_rust_body_scoped(
                &item.body,
                &node_id,
                &item.name,
                item.allow_self_bind,
                |ident, mod_hint| {
                    let candidates = graph.find_by_name(ident);
                    if let Some(mh) = mod_hint {
                        let matched = candidates.into_iter().find(|n| {
                            n.language == "rs"
                                && (n.module == mh || n.module.ends_with(&format!("__src__{mh}")))
                        });
                        return matched.map(|t| (t.id.clone(), t.module.clone(), t.kind.clone()));
                    }
                    let chosen = candidates
                        .iter()
                        .copied()
                        .find(|n| n.language == "rs" && n.module == input.module)
                        .or_else(|| candidates.into_iter().find(|n| n.language == "rs"));
                    chosen.map(|t| (t.id.clone(), t.module.clone(), t.kind.clone()))
                },
            );

            for b in bound {
                if let Ok(a) = graph.assume_contract(&b.resolved_node_id) {
                    if !assumes.contains(&a) {
                        assumes.push(a);
                    }
                }
                bound_symbols.push(b);
            }

            let (poly_edges, poly_assumes, poly_bound) =
                crate::contracts::bind_polyglot_resource_refs(
                    graph,
                    &item.name,
                    &item.body,
                    item.leading_trivia.as_deref(),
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

            let new_contract = extract_rust_contract(
                &item.body,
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
                let preserved_res: Vec<Edge> = ex
                    .edges
                    .iter()
                    .filter(|e| {
                        matches!(e.kind, EdgeKind::Implements | EdgeKind::UsesResource)
                            && !graph.get_node(&e.to).is_some_and(|n| {
                                matches!(
                                    n.kind,
                                    NodeKind::HttpRoute
                                        | NodeKind::DbTable
                                        | NodeKind::DbColumn
                                        | NodeKind::GraphQlType
                                        | NodeKind::GraphQlOperation
                                )
                            })
                    })
                    .cloned()
                    .collect();
                let mut merged_edges = edges;
                for pe in &preserved_res {
                    if !merged_edges
                        .iter()
                        .any(|e| e.to == pe.to && e.kind == pe.kind)
                    {
                        merged_edges.push(pe.clone());
                    }
                }

                let renamed = ex.name != item.name;
                if renamed {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: item.name.clone(),
                    });
                }

                let old_resolved = render_contract_signature_normalized(
                    &ex.contract,
                    graph,
                    "__ket_self__",
                    ex.is_span_indexed(),
                )
                .unwrap_or_else(|_| ex.contract.signature.clone());
                let new_resolved_norm = render_contract_signature_normalized(
                    &new_contract,
                    graph,
                    "__ket_self__",
                    true,
                )
                .unwrap_or_else(|_| new_contract.signature.clone());
                let sig_changed = old_resolved != new_resolved_norm;
                let new_resolved = render_span_indexed(
                    &new_contract.signature,
                    &new_contract.signature_spans,
                    graph,
                    Some(&item.name),
                )
                .unwrap_or_else(|_| new_contract.signature.clone());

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
                    render_span_indexed(&item.body, &symbol_spans, graph, Some("__ket_self__"))
                        .unwrap_or_else(|_| item.body.clone());
                let body_changed = old_body_norm != new_body_norm || ex.edges != merged_edges;

                if sig_changed {
                    ops.push(GraphOp::ChangeContract {
                        node_id,
                        new_contract,
                        new_body: item.body,
                        new_edges: merged_edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                } else if body_changed || !renamed {
                    ops.push(GraphOp::MutateBody {
                        node_id,
                        new_body: item.body,
                        new_edges: merged_edges,
                        new_symbol_spans: Some(symbol_spans),
                        new_blob_ref: None,
                    });
                }

                if sig_changed || renamed {
                    for edge in &preserved_res {
                        if edge.kind != EdgeKind::Implements {
                            continue;
                        }
                        if let Some(tauri_node) = graph.get_node(&edge.to) {
                            if tauri_node.kind != NodeKind::TauriCommand {
                                continue;
                            }
                            if renamed {
                                ops.push(GraphOp::RenameSymbol {
                                    node_id: tauri_node.id.clone(),
                                    new_name: item.name.clone(),
                                });
                            }
                            let mut tags = tauri_node.contract.behavior_tags.clone();
                            if !tags.iter().any(|t| t == "tauri_ipc") {
                                tags.push("tauri_ipc".to_string());
                            }
                            ops.push(GraphOp::ChangeContract {
                                node_id: tauri_node.id.clone(),
                                new_contract: Contract {
                                    signature: format!("tauri::command {new_resolved}"),
                                    behavior_tags: tags,
                                    signature_spans: vec![],
                                },
                                new_body: format!("// Tauri IPC Command Contract\n// {new_resolved}"),
                                new_edges: tauri_node.edges.clone(),
                                new_symbol_spans: Some(vec![]),
                                new_blob_ref: None,
                            });
                        }
                    }
                }
            } else {
                let sibling_fp = graph
                    .get_nodes_by_module(&input.module)
                    .into_iter()
                    .find(|n| n.language == "rs")
                    .and_then(|n| n.file_path.clone())
                    .unwrap_or_else(|| format!("src/{}.rs", input.module));
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: input.module.clone(),
                        kind: item.kind,
                        name: item.name,
                        language: "rs".to_string(),
                        file_path: Some(sibling_fp),
                        directive: None,
                        order_rank: None,
                        leading_trivia: item.leading_trivia,
                        previous_names: vec![],
                        exported: item.exported,
                        is_default_export: false,
                        contract: new_contract,
                        body: item.body,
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
            let mut rs_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "rs" && !n.is_opaque_scope())
                .collect();
            if rs_nodes.is_empty() {
                continue;
            }
            rs_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));

            let exact_path = rs_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("src/{module}.rs"));

            let mut generated_imports = Vec::new();
            let mut seen = BTreeSet::new();
            for n in &rs_nodes {
                for e in &n.edges {
                    if let Some(target) = graph.get_node(&e.to) {
                        if target.language == "rs"
                            && target.module != *module
                            && !target.is_opaque_scope()
                        {
                            let rust_mod = target
                                .module
                                .rsplit_once("__src__")
                                .map_or(target.module.as_str(), |(_, name)| name)
                                .replace("__", "::");
                            let line = format!("use crate::{rust_mod}::{};", target.name);
                            if seen.insert(line.clone()) {
                                generated_imports.push(line);
                            }
                        }
                    }
                }
            }
            for n in &rs_nodes {
                for ei in &n.external_imports {
                    if seen.insert(ei.clause.clone()) {
                        generated_imports.push(ei.clause.clone());
                    }
                }
            }

            let mut blocks = Vec::new();
            if !generated_imports.is_empty() {
                blocks.push(generated_imports.join("\n"));
            }
            for n in &rs_nodes {
                let rendered = if n.is_body_only() {
                    crate::stubs::render_node_contract_stub(n, graph)?
                } else {
                    render_rust_node_capture_safe(n, graph)?
                };
                if rendered.trim().is_empty() {
                    continue;
                }
                if let Some(trivia) = n.leading_trivia.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    blocks.push(format!("{trivia}\n{}", rendered.trim()));
                } else {
                    blocks.push(rendered.trim().to_string());
                }
            }

            out.push(ProjectedModule {
                module_name: module.clone(),
                file_name: format!("{module}.rs"),
                file_path: Some(exact_path),
                generated_imports,
                code: format!("{}\n", blocks.join("\n\n")),
            });
        }
        Ok(out)
    }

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

        let mut mod_decls = Vec::new();
        for m in &projected {
            if m.module_name == "lib" || m.module_name == "main" {
                continue;
            }
            let standalone: String = m
                .code
                .lines()
                .filter(|line| !line.trim().starts_with("#[tauri::command"))
                .collect::<Vec<_>>()
                .join("\n");
            fs::write(src_dir.join(format!("{}.rs", m.module_name)), standalone)
                .map_err(|e| e.to_string())?;
            mod_decls.push(format!("pub mod {};", m.module_name));
        }

        let lib_path = src_dir.join("lib.rs");
        let lib_header = format!("#![allow(dead_code, unused_imports)]\n{}\n", mod_decls.join("\n"));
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
            let mod_uses: String = projected
                .iter()
                .filter(|m| m.module_name != "lib" && m.module_name != "main")
                .map(|m| format!("  use crate::{}::*;", m.module_name))
                .collect::<Vec<_>>()
                .join("\n");
            let mut test_fns = Vec::new();
            for (idx, w) in rs_witnesses.iter().enumerate() {
                let code = resolve_template(&w.code, graph, None)?;
                let safe: String = w
                    .id
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                    .collect();
                test_fns.push(format!("  #[test]\n  fn ket_witness_{idx}_{safe}() {{\n{code}\n  }}"));
            }
            fs::write(
                &lib_path,
                format!(
                    "{lib_header}\n#[cfg(test)]\nmod __ket_witnesses__ {{\n{mod_uses}\n{}\n}}\n",
                    test_fns.join("\n\n")
                ),
            )
            .map_err(|e| e.to_string())?;

            let test_bin = tmp
                .path()
                .join(if cfg!(windows) { "ket_test.exe" } else { "ket_test" });
            let test_bin_str = test_bin.to_string_lossy().into_owned();
            let compile_out = run_sandboxed_witness_with_policy(
                "rustc",
                &[
                    "--test",
                    "--edition",
                    "2021",
                    "-o",
                    &test_bin_str,
                    &lib_str,
                ],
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
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .unwrap_or_default();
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
    let compiler_policy =
        policy.for_compiler(DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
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
