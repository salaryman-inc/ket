use crate::incremental::{attach_rust_source_layouts, try_project_incremental_rust_module};
use crate::rust_scope::{
    bind_rust_body_scoped, extract_rust_contract, parse_rust_source_syn,
    parse_rust_source_syn_index_only, render_rust_node_capture_safe, ParsedRustFile,
    ParsedRustItem,
};
use ket_core::{
    render_contract_signature_normalized, render_span_indexed, resolve_template, Contract, Edge,
    EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule,
    SemanticGraph, SemanticNode,
};
use ket_lang::registry::{LanguageBindRequest, LanguageBindResult, LanguageIngestOutput};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::thread;

const PARALLEL_FILE_THRESHOLD: usize = 16;
const MAX_PARALLEL_WORKERS: usize = 16;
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
                    specifier: ket_core::SharedStr::new(root_crate),
                    clause: ket_core::SharedStr::new(raw_item),
                    is_type_only: false,
                });
            }
            continue;
        }

        if after_pub.starts_with("mod ") && raw_item.ends_with(';') {
            pending_trivia.push(raw_item.to_owned());
            out.external_imports.push(ExternalImport {
                specifier: ket_core::SharedStr::new("mod"),
                clause: ket_core::SharedStr::from(pending_trivia.join("\n")),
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
                full_start: trim_start,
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

fn parse_rust_source_index_only(source: &str) -> Vec<(NodeKind, String)> {
    if let Ok(items) = parse_rust_source_syn_index_only(source) {
        return items;
    }
    parse_rust_source_fallback(source)
        .items
        .into_iter()
        .map(|item| (item.kind, item.name))
        .collect()
}

type IndexedRustEntry = (String, ModuleName, Vec<(NodeKind, String)>);

fn index_rust_batch(
    source_dir: &Path,
    files: &[PathBuf],
    sources: &crate::Sources<'_>,
) -> Result<Vec<IndexedRustEntry>, String> {
    let index_one = |abs: &Path| -> Result<IndexedRustEntry, String> {
        let rel = rel_posix(source_dir, abs);
        let module = file_to_rust_mod(source_dir, abs);
        let src = *sources.get(abs).ok_or("Missing source")?;
        let items = parse_rust_source_index_only(src);
        Ok((rel, module, items))
    };

    if files.len() >= PARALLEL_FILE_THRESHOLD {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_PARALLEL_WORKERS)
            .min(files.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let worker_results: Vec<Result<Vec<(usize, IndexedRustEntry)>, String>> =
            thread::scope(|scope| {
                let next_ref = &next_idx;
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let handle = thread::Builder::new()
                        .name("ket-rs-index".into())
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
                                    part.push((start + offset, index_one(abs)?));
                                }
                            }
                            Ok::<_, String>(part)
                        })
                        .map_err(|e| format!("Failed to spawn rust index worker: {e}"))?;
                    handles.push(handle);
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| "rust index worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?;
        let mut ordered: Vec<Option<IndexedRustEntry>> = vec![None; files.len()];
        for res in worker_results {
            for (idx, item) in res? {
                ordered[idx] = Some(item);
            }
        }
        Ok(ordered.into_iter().flatten().collect())
    } else {
        files.iter().map(|p| index_one(p)).collect()
    }
}

struct RustStagedParse {
    root: PathBuf,
    mod_lookup: HashMap<String, HashMap<String, RustLookupEntry>>,
    used_ids: HashSet<NodeId>,
    override_ids: HashMap<(String, usize), NodeId>,
}

impl RustStagedParse {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            mod_lookup: HashMap::new(),
            used_ids: HashSet::new(),
            override_ids: HashMap::new(),
        }
    }

    fn lookup_mod_sym(&self, module: &str, ident: &str) -> Option<&RustLookupEntry> {
        self.mod_lookup.get(module).and_then(|m| m.get(ident))
    }

    fn lookup_prefixed_mod_sym(
        &self,
        prefix: &str,
        module: &str,
        ident: &str,
    ) -> Option<&RustLookupEntry> {
        if prefix.is_empty() {
            return self.lookup_mod_sym(module, ident);
        }
        let mut key = String::with_capacity(prefix.len() + module.len());
        key.push_str(prefix);
        key.push_str(module);
        self.lookup_mod_sym(&key, ident)
    }

    fn index_item_summaries(&mut self, entries: Vec<IndexedRustEntry>) {
        for (rel, module, items) in entries {
            let mod_entry = self.mod_lookup.entry(module.clone()).or_default();
            for (idx, (kind, name)) in items.into_iter().enumerate() {
                let prefix = rust_item_prefix(&kind);
                let base_id = format!("rs_{prefix}_{module}_{name}");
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
                mod_entry.insert(name.clone(), (id, module.clone(), kind, rel.clone(), name));
            }
        }
    }

    fn index_parsed(&mut self, parsed_files: &[(String, ModuleName, &str, ParsedRustFile)]) {
        for (rel, module, _, parsed) in parsed_files {
            let mod_entry = self.mod_lookup.entry(module.clone()).or_default();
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
                mod_entry.insert(item.name.clone(), entry);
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
        let mut imported_bindings: Vec<(String, String, RustLookupEntry)> = Vec::new();
        for (local_name, (im, isym)) in &parsed.internal_imports {
            if let Some(entry) = self.lookup_prefixed_mod_sym(&prefix, im, isym) {
                imported_bindings.push((local_name.clone(), im.clone(), entry.clone()));
                resolved_targets.insert(entry.0.clone(), entry.clone());
            }
        }
        let header_end_floor = parsed.header_end_floor;
        let shared_module = ket_core::SharedStr::new(module);
        let shared_lang = ket_core::SharedStr::new("rs");
        let shared_file_path = Some(ket_core::SharedStr::new(rel));
        let shared_ext_imports = ket_core::SharedExternalImports::from(parsed.external_imports);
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
                        if let Some(v) = self.lookup_prefixed_mod_sym(&prefix, mh, ident) {
                            item_resolved.borrow_mut().push(v.clone());
                            return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                        }
                        if !prefix.is_empty() {
                            if let Some(v) = self.lookup_mod_sym(mh, ident) {
                                item_resolved.borrow_mut().push(v.clone());
                                return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                            }
                        }
                        return None;
                    }
                    if let Some(v) = local_map.and_then(|m| m.get(ident)) {
                        return Some((v.0.clone(), v.1.clone(), v.2.clone()));
                    }
                    if let Some((im, isym)) = parsed.internal_imports.get(ident) {
                        return self.lookup_prefixed_mod_sym(&prefix, im, isym).map(|v| {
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
            offsets.push((item.full_start, item.start_offset, item.end_offset));

            nodes.push(SemanticNode {
                id: self_id,
                module: shared_module.clone(),
                kind: item.kind,
                name: item.name,
                language: shared_lang.clone(),
                file_path: shared_file_path.clone(),
                directive: None,
                order_rank: Some(item.order_rank),
                leading_trivia: item.leading_trivia,
                previous_names: vec![],
                exported: item.exported,
                is_default_export: false,
                contract,
                body: item.body,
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

        attach_rust_source_layouts(
            source,
            module,
            rel,
            header_end_floor,
            &offsets,
            &mut nodes,
            &resolved_targets,
            &imported_bindings,
        );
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

type EmitNodePart = Vec<(usize, Vec<SemanticNode>)>;
type EmitJsonPart = Vec<(usize, Vec<String>)>;

impl crate::StagedParse for RustStagedParse {
    fn index_files(&mut self, files: &[PathBuf], sources: &crate::Sources<'_>) -> Result<(), String> {
        let indexed = index_rust_batch(&self.root, files, sources)?;
        self.index_item_summaries(indexed);
        Ok(())
    }

    fn index_files_owned(&mut self, files: &[(PathBuf, String)]) -> Result<(), String> {
        let index_one = |root: &Path, abs: &Path, src: &str| -> IndexedRustEntry {
            let rel = rel_posix(root, abs);
            let module = file_to_rust_mod(root, abs);
            let items = parse_rust_source_index_only(src);
            (rel, module, items)
        };
        let indexed = if files.len() >= PARALLEL_FILE_THRESHOLD {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(MAX_PARALLEL_WORKERS)
                .min(files.len());
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let root = self.root.as_path();
            let worker_results: Vec<Vec<(usize, IndexedRustEntry)>> = thread::scope(|scope| {
                let next_ref = &next_idx;
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let handle = thread::Builder::new()
                        .name("ket-rs-index".into())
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
                                    part.push((start + offset, index_one(root, abs, src)));
                                }
                            }
                            part
                        })
                        .map_err(|e| format!("Failed to spawn rust index worker: {e}"))?;
                    handles.push(handle);
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    out.push(
                        handle
                            .join()
                            .map_err(|_| "rust index worker panicked".to_string())?,
                    );
                }
                Ok::<_, String>(out)
            })?;
            let mut ordered: Vec<Option<IndexedRustEntry>> = vec![None; files.len()];
            for res in worker_results {
                for (idx, item) in res {
                    ordered[idx] = Some(item);
                }
            }
            ordered.into_iter().flatten().collect()
        } else {
            files
                .iter()
                .map(|(abs, src)| index_one(&self.root, abs, src))
                .collect()
        };
        self.index_item_summaries(indexed);
        Ok(())
    }

    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &crate::Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String> {
        let emit_one = |abs: &Path| -> Result<Vec<SemanticNode>, String> {
            let rel = rel_posix(&self.root, abs);
            let module = file_to_rust_mod(&self.root, abs);
            let src = *sources.get(abs).ok_or("Missing source")?;
            let parsed = parse_rust_source(src);
            Ok(self.bind_parsed_file(&rel, &module, src, parsed))
        };
        if files.len() >= PARALLEL_FILE_THRESHOLD {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(MAX_PARALLEL_WORKERS)
                .min(files.len());
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let worker_results: Vec<Result<EmitNodePart, String>> =
                thread::scope(|scope| {
                    let next_ref = &next_idx;
                    let this = &*self;
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let handle = thread::Builder::new()
                            .name("ket-rs-emit".into())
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
                                        let module = file_to_rust_mod(&this.root, abs);
                                        let src = *sources.get(abs).ok_or("Missing source")?;
                                        let parsed = parse_rust_source(src);
                                        part.push((
                                            start + offset,
                                            this.bind_parsed_file(&rel, &module, src, parsed),
                                        ));
                                    }
                                }
                                Ok::<_, String>(part)
                            })
                            .map_err(|e| format!("Failed to spawn rust emit worker: {e}"))?;
                        handles.push(handle);
                    }
                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        out.push(
                            handle
                                .join()
                                .map_err(|_| "rust emit worker panicked".to_string())?,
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
        let emit_one = |this: &Self, abs: &Path, src: &str| -> Result<Vec<String>, String> {
            let rel = rel_posix(&this.root, abs);
            let module = file_to_rust_mod(&this.root, abs);
            let parsed = parse_rust_source(src);
            let nodes = this.bind_parsed_file(&rel, &module, src, parsed);
            let mut encoded = Vec::with_capacity(nodes.len());
            for node in &nodes {
                encoded.push(serde_json::to_string(node).map_err(|e| e.to_string())?);
            }
            Ok(encoded)
        };
        if files.len() >= PARALLEL_FILE_THRESHOLD {
            let workers = thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(MAX_PARALLEL_WORKERS)
                .min(files.len());
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let worker_results: Vec<Result<EmitJsonPart, String>> =
                thread::scope(|scope| {
                    let next_ref = &next_idx;
                    let this = &*self;
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let handle = thread::Builder::new()
                            .name("ket-rs-emit".into())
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
                            .map_err(|e| format!("Failed to spawn rust emit worker: {e}"))?;
                        handles.push(handle);
                    }
                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        out.push(
                            handle
                                .join()
                                .map_err(|_| "rust emit worker panicked".to_string())?,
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
            modules: modules.into_iter().map(|m| m.to_string()).collect(),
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
                        return matched
                            .map(|t| (t.id.clone(), t.module.to_string(), t.kind.clone()));
                    }
                    let chosen = candidates
                        .iter()
                        .copied()
                        .find(|n| n.language == "rs" && n.module == input.module)
                        .or_else(|| candidates.into_iter().find(|n| n.language == "rs"));
                    chosen.map(|t| (t.id.clone(), t.module.to_string(), t.kind.clone()))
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
                    .unwrap_or_else(|| ket_core::SharedStr::from(format!("src/{}.rs", input.module)));
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: ket_core::SharedStr::new(&input.module),
                        kind: item.kind,
                        name: item.name,
                        language: ket_core::SharedStr::new("rs"),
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
                .find_map(|n| n.file_path.as_deref().map(str::to_owned))
                .unwrap_or_else(|| format!("src/{module}.rs"));
            if let Some(preserved_code) =
                try_project_incremental_rust_module(graph, module, &exact_path, &rs_nodes)?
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
                .find_map(|n| n.file_path.as_deref().map(str::to_owned))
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
                    if seen.insert(ei.clause.to_string()) {
                        generated_imports.push(ei.clause.to_string());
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
