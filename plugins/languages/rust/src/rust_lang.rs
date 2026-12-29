use crate::rust_scope::{
    bind_rust_body_scoped, extract_rust_contract, parse_rust_source_syn,
    render_rust_node_capture_safe, ParsedRustFile, ParsedRustItem,
};
use ket_core::{
    compute_module_projection_digest, render_contract_signature_normalized, render_span_indexed,
    resolve_template, Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId,
    NodeKind, ProjectedModule, SemanticGraph, SemanticNode, SourceImportDep, SourceLayout,
    SymbolRefTarget,
};
use ket_lang::registry::{LanguageBindRequest, LanguageBindResult, LanguageIngestOutput};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::thread;

const PARALLEL_FILE_THRESHOLD: usize = 16;
const MAX_PARALLEL_WORKERS: usize = 8;
const PARSE_WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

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
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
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
            let r2 = r
                .trim_start()
                .strip_prefix("mut ")
                .unwrap_or(r)
                .trim_start();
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

        let item_slice = &source[item_start..item_end];
        let lead_trim = item_slice.len() - item_slice.trim_start().len();
        let raw_item = item_slice.trim();
        let trim_start = item_start + lead_trim;
        let trim_end = trim_start + raw_item.len();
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
                    let inner = crate_rest[brace_idx + 3..].trim_end_matches('}').trim();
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
                start_offset: trim_start,
                end_offset: trim_end,
            });
        }
        pending_trivia.clear();
    }

    out
}

pub(crate) fn test_cases(source: &str) -> Vec<(String, String)> {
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

const fn rust_item_prefix(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::Type => "ty",
        NodeKind::Const => "const",
        NodeKind::Statement => "impl",
        _ => "fn",
    }
}

type RustLookupEntry = (NodeId, ModuleName, NodeKind, String, String);

fn parse_rust_batch<'a>(
    source_dir: &Path,
    files: &[PathBuf],
    sources: &crate::Sources<'a>,
) -> Result<Vec<(String, ModuleName, &'a str, ParsedRustFile)>, String> {
    let parse_one = |abs: &Path| -> Result<(String, ModuleName, &'a str, ParsedRustFile), String> {
        let rel = rel_posix(source_dir, abs);
        let module = file_to_rust_mod(source_dir, abs);
        let src = *sources.get(abs).ok_or("Missing source")?;
        let parsed = parse_rust_source(src);
        Ok((rel, module, src, parsed))
    };

    if files.len() >= PARALLEL_FILE_THRESHOLD {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_PARALLEL_WORKERS)
            .min(files.len());
        let chunk_size = files.len().div_ceil(workers);
        let chunk_results: Vec<Result<Vec<_>, String>> = thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in files.chunks(chunk_size) {
                let handle = thread::Builder::new()
                    .name("ket-rs-parse".into())
                    .stack_size(PARSE_WORKER_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        chunk
                            .iter()
                            .map(|p| parse_one(p))
                            .collect::<Result<Vec<_>, String>>()
                    })
                    .map_err(|e| format!("Failed to spawn rust parse worker: {e}"))?;
                handles.push(handle);
            }
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(
                    handle
                        .join()
                        .map_err(|_| "rust parse worker panicked".to_string())?,
                );
            }
            Ok::<_, String>(out)
        })?;
        let mut combined = Vec::with_capacity(files.len());
        for res in chunk_results {
            combined.extend(res?);
        }
        Ok(combined)
    } else {
        files.iter().map(|p| parse_one(p)).collect()
    }
}

struct RustStagedParse {
    root: PathBuf,
    global_lookup: BTreeMap<String, RustLookupEntry>,
    mod_lookup: BTreeMap<String, BTreeMap<String, RustLookupEntry>>,
    used_ids: BTreeSet<NodeId>,
    override_ids: BTreeMap<(String, usize), NodeId>,
}

impl RustStagedParse {
    const fn new(root: PathBuf) -> Self {
        Self {
            root,
            global_lookup: BTreeMap::new(),
            mod_lookup: BTreeMap::new(),
            used_ids: BTreeSet::new(),
            override_ids: BTreeMap::new(),
        }
    }

    fn index_parsed(&mut self, parsed_files: &[(String, ModuleName, &str, ParsedRustFile)]) {
        for (rel, module, _, parsed) in parsed_files {
            for (idx, item) in parsed.items.iter().enumerate() {
                let prefix = rust_item_prefix(&item.kind);
                let base_id = format!("rs_{prefix}_{module}_{}", item.name);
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
                let entry = (
                    id,
                    module.clone(),
                    item.kind.clone(),
                    rel.clone(),
                    item.name.clone(),
                );
                self.mod_lookup
                    .entry(module.clone())
                    .or_default()
                    .insert(item.name.clone(), entry.clone());
                self.global_lookup
                    .insert(format!("{module}::{}", item.name), entry);
            }
        }
    }

    fn bind_parsed_file(
        &self,
        rel: &str,
        module: &str,
        source: &str,
        parsed: ParsedRustFile,
    ) -> Vec<SemanticNode> {
        if parsed.items.is_empty() {
            return Vec::new();
        }
        let local_map = self.mod_lookup.get(module);
        let prefix = module
            .rsplit_once("__src__")
            .map_or_else(String::new, |(dir, _)| format!("{dir}__src__"));
        let mut resolved_targets: BTreeMap<NodeId, RustLookupEntry> = BTreeMap::new();
        let mut imported_targets: BTreeMap<NodeId, RustLookupEntry> = BTreeMap::new();
        for (im, isym) in parsed.internal_imports.values() {
            if let Some(entry) = self.global_lookup.get(&format!("{prefix}{im}::{isym}")) {
                imported_targets.insert(entry.0.clone(), entry.clone());
                resolved_targets.insert(entry.0.clone(), entry.clone());
            }
        }
        let mut nodes = Vec::with_capacity(parsed.items.len());
        let mut offsets = Vec::with_capacity(parsed.items.len());
        for (idx, item) in parsed.items.into_iter().enumerate() {
            let self_id = self
                .override_ids
                .get(&(rel.to_owned(), idx))
                .cloned()
                .unwrap_or_else(|| {
                    let pfx = rust_item_prefix(&item.kind);
                    format!("rs_{pfx}_{module}_{}", item.name)
                });
            let item_resolved = std::cell::RefCell::new(Vec::<RustLookupEntry>::new());
            let (symbol_spans, edges, _) = bind_rust_body_scoped(
                &item.body,
                &self_id,
                &item.name,
                item.allow_self_bind,
                |ident, mod_hint| {
                    if let Some(mh) = mod_hint {
                        if let Some(v) = self.global_lookup.get(&format!("{prefix}{mh}::{ident}")) {
                            item_resolved.borrow_mut().push(v.clone());
                            return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                        }
                        if let Some(v) = self.global_lookup.get(&format!("{mh}::{ident}")) {
                            item_resolved.borrow_mut().push(v.clone());
                            return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                        }
                        return None;
                    }
                    if let Some(v) = local_map.and_then(|m| m.get(ident)) {
                        return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                    }
                    if let Some((im, isym)) = parsed.internal_imports.get(ident) {
                        return self
                            .global_lookup
                            .get(&format!("{prefix}{im}::{isym}"))
                            .map(|v| {
                                item_resolved.borrow_mut().push(v.clone());
                                (v.0.clone(), v.1.clone(), v.2.clone())
                            });
                    }
                    None
                },
            );
            for entry in item_resolved.into_inner() {
                resolved_targets.insert(entry.0.clone(), entry);
            }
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
            offsets.push((item.start_offset, item.end_offset));

            nodes.push(SemanticNode {
                id: self_id,
                module: module.to_owned(),
                kind: item.kind,
                name: item.name,
                language: "rs".to_string(),
                file_path: Some(rel.to_owned()),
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
            for (id, target_mod, kind, fp, sym_name) in imported_targets.values() {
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
        parsed_files: Vec<(String, ModuleName, &str, ParsedRustFile)>,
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
                        .name("ket-rs-bind".into())
                        .stack_size(PARSE_WORKER_STACK_BYTES)
                        .spawn_scoped(scope, move || {
                            bucket
                                .into_iter()
                                .map(|(rel, module, src, parsed)| {
                                    self.bind_parsed_file(&rel, &module, src, parsed)
                                })
                                .collect::<Vec<_>>()
                        })
                        .map_err(|e| format!("Failed to spawn rust bind worker: {e}"))?;
                    handles.push(handle);
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| "rust bind worker panicked".to_string())?,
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
                .map(|(rel, module, src, parsed)| self.bind_parsed_file(&rel, &module, src, parsed))
                .collect())
        }
    }
}

impl crate::StagedParse for RustStagedParse {
    fn index_files(&mut self, files: &[PathBuf], sources: &crate::Sources<'_>) -> Result<(), String> {
        let parsed = parse_rust_batch(&self.root, files, sources)?;
        self.index_parsed(&parsed);
        Ok(())
    }

    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        let parsed = parse_rust_batch(&self.root, files, sources)?;
        self.bind_parsed_batch(parsed)
    }
}

#[derive(Debug, Default)]
pub(crate) struct RustLanguageAdapter;

impl crate::Adapter for RustLanguageAdapter {
    fn merge_units(&self, source: &str) -> Result<ket_lang::source_merge::Units, String> {
        syn::parse_str::<syn::Item>(source).map_err(|e| e.to_string())?;
        Ok(ket_lang::source_merge::Units::Lines)
    }

    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "rs"
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".rs"]
    }

    fn begin_parse(
        &self,
        root: PathBuf,
        _config: Option<String>,
    ) -> Result<Box<dyn crate::StagedParse>, String> {
        Ok(Box::new(RustStagedParse::new(root)))
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<LanguageIngestOutput, String> {
        let parsed_files = parse_rust_batch(source_dir, files, sources)?;
        let mut staged = RustStagedParse::new(source_dir.to_path_buf());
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
                ket_lang::contracts::bind_polyglot_resource_refs(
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
                                new_body: format!(
                                    "// Tauri IPC Command Contract\n// {new_resolved}"
                                ),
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
            let mut rs_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "rs" && !n.is_opaque_scope())
                .collect();
            if rs_nodes.is_empty() {
                continue;
            }
            let exact_path = rs_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("src/{module}.rs"));
            if let Some(preserved_code) =
                try_project_preserved_rust_module(graph, module, &exact_path, &rs_nodes)?
            {
                out.push(ProjectedModule {
                    module_name: module.clone(),
                    file_name: format!("{module}.rs"),
                    file_path: Some(exact_path),
                    generated_imports: Vec::new(),
                    code: preserved_code,
                });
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
                    ket_lang::stubs::render_node_contract_stub(n, graph)?
                } else {
                    render_rust_node_capture_safe(n, graph)?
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
}

fn render_rust_node_with_valid_layout(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if !node.is_span_indexed() || node.symbol_spans.is_empty() {
        return render_rust_node_capture_safe(node, graph);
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
        return render_rust_node_capture_safe(node, graph);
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
    render_rust_node_capture_safe(&adjusted, graph)
}

fn try_project_preserved_rust_module(
    graph: &SemanticGraph,
    module: &str,
    exact_path: &str,
    rs_nodes: &[&SemanticNode],
) -> Result<Option<String>, String> {
    if rs_nodes.is_empty()
        || rs_nodes
            .iter()
            .any(|n| n.is_body_only() || n.is_opaque_scope() || n.source_layout.is_none())
    {
        return Ok(None);
    }
    let by_id: BTreeMap<&str, &SemanticNode> =
        rs_nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
    let Some(head_layout) = rs_nodes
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
    if head_layout.module_node_ids.len() != rs_nodes.len() {
        return Ok(None);
    }
    let mut ordered_nodes = Vec::with_capacity(rs_nodes.len());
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
            if target.language == "rs"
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
                if target.language == "rs"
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
                || target.language != "rs"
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
        code.push_str(&render_rust_node_with_valid_layout(node, graph)?);
        if idx + 1 == total {
            code.push_str(&layout.suffix);
        }
    }
    Ok(Some(code))
}
