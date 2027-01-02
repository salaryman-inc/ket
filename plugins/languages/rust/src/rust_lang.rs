use crate::incremental::{
    attach_rust_source_layouts, try_project_incremental_rust_module, RustLookupEntry,
};
use crate::rust_scope::{
    bind_rust_body_scoped, extract_rust_contract, parse_rust_source_syn,
    parse_rust_source_syn_index_only, render_rust_node_capture_safe, ParsedRustFile,
    ParsedRustItem,
};
use ket_core::{
    render_contract_signature_normalized, render_span_indexed, resolve_template, Contract, Edge,
    EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId, NodeKind, ProjectedModule,
    SemanticGraph, SemanticNode, SharedStr,
};
use ket_lang::registry::{LanguageBindRequest, LanguageBindResult, LanguageIngestOutput};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::thread;

const PARALLEL_FILE_THRESHOLD: usize = 16;
const MAX_PARALLEL_WORKERS: usize = 6;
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
    if let Ok((parsed, _)) = parse_rust_source_syn(source) {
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

fn format_rust_node_id(
    kind: &NodeKind,
    module: &str,
    name: &str,
    id_suffix: Option<NonZeroU32>,
) -> NodeId {
    let prefix = rust_item_prefix(kind);
    let suffix_extra = if id_suffix.is_some() { 12 } else { 0 };
    let mut id = String::with_capacity(5 + prefix.len() + module.len() + name.len() + suffix_extra);
    id.push_str("rs_");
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

fn allocate_rust_id_suffix(
    used_ids: &mut HashSet<Box<str>>,
    kind: &NodeKind,
    module: &str,
    name: &str,
) -> Option<NonZeroU32> {
    let base_id = format_rust_node_id(kind, module, name, None);
    if used_ids.insert(base_id.into_boxed_str()) {
        return None;
    }
    let mut suffix = 2u32;
    loop {
        let nz = NonZeroU32::new(suffix).expect("collision suffix >= 2");
        let candidate = format_rust_node_id(kind, module, name, Some(nz));
        if used_ids.insert(candidate.into_boxed_str()) {
            return Some(nz);
        }
        suffix = suffix
            .checked_add(1)
            .expect("node ID collision suffix overflowed u32");
    }
}

#[derive(Debug, Clone)]
struct CompactRustSymbol {
    file_path: SharedStr,
    id_suffix: Option<NonZeroU32>,
    kind: NodeKind,
}

#[derive(Debug, Default)]
struct RustModuleSymbols {
    entries: Vec<(Box<str>, CompactRustSymbol)>,
    sorted: bool,
}

impl RustModuleSymbols {
    fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }

    fn push(&mut self, name: Box<str>, symbol: CompactRustSymbol) {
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

    fn get(&self, ident: &str) -> Option<(&str, &CompactRustSymbol)> {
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
    mod_lookup: HashMap<SharedStr, RustModuleSymbols>,
    used_ids: HashSet<Box<str>>,
    override_ids: HashMap<(SharedStr, usize), NonZeroU32>,
    indexing_finished: bool,
    max_workers: Option<usize>,
}

impl RustStagedParse {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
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
    }

    fn lookup_mod_sym(&self, module: &str, ident: &str) -> Option<RustLookupEntry> {
        let (mod_key, symbols) = self.mod_lookup.get_key_value(module)?;
        let (sym_name, entry) = symbols.get(ident)?;
        Some(RustLookupEntry {
            id: SharedStr::from(format_rust_node_id(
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

    fn lookup_prefixed_mod_sym(
        &self,
        prefix: &str,
        module: &str,
        ident: &str,
    ) -> Option<RustLookupEntry> {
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
            if items.is_empty() {
                continue;
            }
            let shared_rel = SharedStr::from(rel);
            let mod_entry = if self.mod_lookup.contains_key(module.as_str()) {
                self.mod_lookup
                    .get_mut(module.as_str())
                    .expect("module exists")
            } else {
                self.mod_lookup
                    .entry(SharedStr::from(module.as_str()))
                    .or_default()
            };
            mod_entry.reserve(items.len());
            for (idx, (kind, name)) in items.into_iter().enumerate() {
                let id_suffix = allocate_rust_id_suffix(&mut self.used_ids, &kind, &module, &name);
                if let Some(suffix) = id_suffix {
                    self.override_ids.insert((shared_rel.clone(), idx), suffix);
                }
                mod_entry.push(
                    name.into_boxed_str(),
                    CompactRustSymbol {
                        file_path: shared_rel.clone(),
                        id_suffix,
                        kind,
                    },
                );
            }
        }
    }

    fn index_parsed(&mut self, parsed_files: &[(String, ModuleName, &str, ParsedRustFile)]) {
        for (rel, module, _, parsed) in parsed_files {
            if parsed.items.is_empty() {
                continue;
            }
            let shared_rel = SharedStr::new(rel);
            let mod_entry = if self.mod_lookup.contains_key(module.as_str()) {
                self.mod_lookup
                    .get_mut(module.as_str())
                    .expect("module exists")
            } else {
                self.mod_lookup
                    .entry(SharedStr::new(module))
                    .or_default()
            };
            mod_entry.reserve(parsed.items.len());
            for (idx, item) in parsed.items.iter().enumerate() {
                let id_suffix =
                    allocate_rust_id_suffix(&mut self.used_ids, &item.kind, module, &item.name);
                if let Some(suffix) = id_suffix {
                    self.override_ids.insert((shared_rel.clone(), idx), suffix);
                }
                mod_entry.push(
                    item.name.clone().into_boxed_str(),
                    CompactRustSymbol {
                        file_path: shared_rel.clone(),
                        id_suffix,
                        kind: item.kind.clone(),
                    },
                );
            }
        }
    }

    /// Keep syntax local to the emitting thread. Only entire, untrimmed items
    /// can reuse file-relative spans. Other items use the standalone parser.
    fn parse_and_bind_file(&self, rel: &str, module: &str, src: &str) -> Vec<SemanticNode> {
        match parse_rust_source_syn(src) {
            Ok((parsed, syntax)) => self.bind_parsed_file(rel, module, src, parsed, &syntax),
            Err(_) => self.bind_parsed_file(rel, module, src, parse_rust_source_fallback(src), &[]),
        }
    }

    fn bind_parsed_file(
        &self,
        rel: &str,
        module: &str,
        source: &str,
        parsed: ParsedRustFile,
        syntax: &[Option<syn::Item>],
    ) -> Vec<SemanticNode> {
        if parsed.items.is_empty() {
            return Vec::new();
        }
        let local_map = self.mod_lookup.get(module);
        let prefix = module
            .rsplit_once("__src__")
            .map_or_else(String::new, |(dir, _)| format!("{dir}__src__"));
        let mut resolved_targets: BTreeMap<SharedStr, RustLookupEntry> = BTreeMap::new();
        let mut imported_bindings: Vec<(String, String, RustLookupEntry)> = Vec::new();
        for (local_name, (im, isym)) in &parsed.internal_imports {
            if let Some(entry) = self.lookup_prefixed_mod_sym(&prefix, im, isym) {
                resolved_targets.insert(entry.id.clone(), entry.clone());
                imported_bindings.push((local_name.clone(), im.clone(), entry));
            }
        }
        let header_end_floor = parsed.header_end_floor;
        let shared_module = SharedStr::new(module);
        let shared_lang = SharedStr::new("rs");
        let shared_rel = SharedStr::new(rel);
        let shared_file_path = Some(shared_rel.clone());
        let shared_ext_imports = ket_core::SharedExternalImports::from(parsed.external_imports);
        let mut nodes = Vec::with_capacity(parsed.items.len());
        let mut offsets = Vec::with_capacity(parsed.items.len());
        for (idx, item) in parsed.items.into_iter().enumerate() {
            let id_suffix = if self.override_ids.is_empty() {
                None
            } else {
                self.override_ids.get(&(shared_rel.clone(), idx)).copied()
            };
            let self_id = format_rust_node_id(&item.kind, module, &item.name, id_suffix);
            let item_resolved = std::cell::RefCell::new(Vec::<RustLookupEntry>::new());
            let (symbol_spans, edges, _) = bind_rust_body_scoped(
                &item.body,
                syntax.get(idx).and_then(Option::as_ref).map(|ast| (ast, item.start_offset)),
                &self_id,
                &item.name,
                item.allow_self_bind,
                |ident, mod_hint| {
                    if let Some(mh) = mod_hint {
                        if let Some(v) = self.lookup_prefixed_mod_sym(&prefix, mh, ident) {
                            let resolved =
                                (v.id.to_string(), v.module.to_string(), v.kind.clone());
                            item_resolved.borrow_mut().push(v);
                            return Some(resolved);
                        }
                        if !prefix.is_empty() {
                            if let Some(v) = self.lookup_mod_sym(mh, ident) {
                                let resolved =
                                    (v.id.to_string(), v.module.to_string(), v.kind.clone());
                                item_resolved.borrow_mut().push(v);
                                return Some(resolved);
                            }
                        }
                        return None;
                    }
                    if let Some((sym_name, sym)) = local_map.and_then(|m| m.get(ident)) {
                        return Some((
                            format_rust_node_id(&sym.kind, module, sym_name, sym.id_suffix),
                            module.to_owned(),
                            sym.kind.clone(),
                        ));
                    }
                    if let Some((im, isym)) = parsed.internal_imports.get(ident) {
                        return self.lookup_prefixed_mod_sym(&prefix, im, isym).map(|v| {
                            let resolved =
                                (v.id.to_string(), v.module.to_string(), v.kind.clone());
                            item_resolved.borrow_mut().push(v);
                            resolved
                        });
                    }
                    None
                },
            );
            for entry in item_resolved.into_inner() {
                resolved_targets.insert(entry.id.clone(), entry);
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
                                    self.bind_parsed_file(&rel, &module, src, parsed, &[])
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
                .map(|(rel, module, src, parsed)| self.bind_parsed_file(&rel, &module, src, parsed, &[]))
                .collect())
        }
    }
}

type EmitNodePart = Vec<(usize, Vec<SemanticNode>)>;
type EmitJsonPart = Vec<(usize, Vec<String>)>;

impl crate::StagedParse for RustStagedParse {
    fn set_max_workers(&mut self, max_workers: usize) {
        self.max_workers = Some(max_workers.max(1));
    }

    fn index_files(&mut self, files: &[PathBuf], sources: &crate::Sources<'_>) -> Result<(), String> {
        if self.indexing_finished {
            return Err("Cannot index Rust files after emit has begun".into());
        }
        let indexed = index_rust_batch(&self.root, files, sources)?;
        self.index_item_summaries(indexed);
        Ok(())
    }

    fn finish_indexing(&mut self) {
        Self::finish_indexing(self);
    }

    fn index_files_owned(&mut self, files: &[(PathBuf, String)]) -> Result<(), String> {
        if self.indexing_finished {
            return Err("Cannot index Rust files after emit has begun".into());
        }
        let index_one = |root: &Path, abs: &Path, src: &str| -> IndexedRustEntry {
            let rel = rel_posix(root, abs);
            let module = file_to_rust_mod(root, abs);
            let items = parse_rust_source_index_only(src);
            (rel, module, items)
        };
        let workers = self.effective_workers(files.len());
        let indexed = if files.len() >= PARALLEL_FILE_THRESHOLD && workers > 1 {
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
        self.finish_indexing();
        let emit_one = |abs: &Path| -> Result<Vec<SemanticNode>, String> {
            let rel = rel_posix(&self.root, abs);
            let module = file_to_rust_mod(&self.root, abs);
            let src = *sources.get(abs).ok_or("Missing source")?;
            Ok(self.parse_and_bind_file(&rel, &module, src))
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
                                        part.push((
                                            start + offset,
                                            this.parse_and_bind_file(&rel, &module, src),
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
        self.finish_indexing();
        let emit_one = |this: &Self, abs: &Path, src: &str| -> Result<Vec<String>, String> {
            let rel = rel_posix(&this.root, abs);
            let module = file_to_rust_mod(&this.root, abs);
            let nodes = this.parse_and_bind_file(&rel, &module, src);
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
        file_path: Option<&str>,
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
                    ket_lang::find_bind_target(graph, "rs", &input.module, &item.name, file_path)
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
                None,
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
                    let chosen = file_path
                        .and_then(|fp| {
                            candidates.iter().copied().find(|n| {
                                n.language == "rs"
                                    && n.module == input.module
                                    && n.file_path.as_deref() == Some(fp)
                            })
                        })
                        .or_else(|| {
                            candidates
                                .iter()
                                .copied()
                                .find(|n| n.language == "rs" && n.module == input.module)
                        })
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
                let behavior_tags_changed = !input.behavior_tags.is_empty()
                    && ex.contract.behavior_tags != input.behavior_tags;
                let sig_semantically_same = !behavior_tags_changed
                    && (old_resolved == new_resolved_norm || {
                        let old_sem = crate::semantic_key::derive_for_parts(
                            &ex.kind,
                            ex.file_path.as_deref(),
                            &ex.body,
                            ex.leading_trivia.as_deref(),
                            &ex.symbol_spans,
                            ex.is_span_indexed(),
                        );
                        let new_sem = crate::semantic_key::derive_for_parts(
                            &item.kind,
                            ex.file_path.as_deref(),
                            &item.body,
                            item.leading_trivia.as_deref(),
                            &symbol_spans,
                            true,
                        );
                        old_sem
                            .key()
                            .zip(new_sem.key())
                            .is_some_and(|(a, b)| a.signature_matches(b))
                    });
                let sig_changed = !sig_semantically_same;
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
                let sibling_fp = file_path
                    .map(ket_core::SharedStr::new)
                    .or_else(|| {
                        graph
                            .get_nodes_by_module(&input.module)
                            .into_iter()
                            .find(|n| n.language == "rs")
                            .and_then(|n| n.file_path.clone())
                    })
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
            let rs_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "rs" && !n.is_opaque_scope())
                .collect();
            if rs_nodes.is_empty() {
                continue;
            }
            for (exact_path, mut file_nodes) in
                ket_lang::group_module_nodes_by_path(&rs_nodes, || format!("src/{module}.rs"))
            {
                if let Some(preserved_code) =
                    try_project_incremental_rust_module(graph, module, &exact_path, &file_nodes)?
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
                file_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));

                let mut generated_imports = Vec::new();
                let mut seen = BTreeSet::new();
                for n in &file_nodes {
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
                for n in &file_nodes {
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
                for n in &file_nodes {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Adapter as _, StagedParse as _};

    #[test]
    fn staged_file_spans_match_standalone_binding() {
        let path = PathBuf::from("src/sample.rs");
        let src = concat!(
            "use std::fmt;\r\n",
            "pub fn café() -> usize { 1 }\r\n",
            "#[inline] pub fn decorated() -> usize { café() }\r\n",
            "pub fn caller() -> usize { dbg!(café()) + decorated() }\r\n",
        );
        let root = PathBuf::new();
        let mut staged = RustStagedParse::new(root.clone());
        staged.index_files_owned(&[(path.clone(), src.into())]).unwrap();
        let encoded = staged.emit_files_serialized(&[(path.clone(), src.into())]).unwrap();
        let expected = staged.bind_parsed_file(
            "src/sample.rs",
            &file_to_rust_mod(&root, &path),
            src,
            parse_rust_source(src),
            &[],
        );
        assert_eq!(expected.len(), 3);
        assert!(!expected[2].edges.is_empty());
        assert_eq!(encoded[0].len(), expected.len());
        for (node, wire) in expected.iter().zip(&encoded[0]) {
            assert_eq!(&serde_json::to_string(node).unwrap(), wire);
        }
    }

    #[test]
    fn adjusted_and_synthetic_spans_use_standalone_binding() {
        for src in [
            "#!/usr/bin/env rust-script\nfn main() {}",
            "\u{feff}pub fn main() {}",
            "pub fn helper() {}\nfn second<T, 'a>() { helper() }",
        ] {
            let (parsed, syntax) = parse_rust_source_syn(src).unwrap();
            assert!(!parsed.items.is_empty());
            assert!(syntax.last().unwrap().is_none());
        }
    }

    #[test]
    fn staged_parse_interns_shared_paths_and_releases_used_ids_on_emit() {
        let root = PathBuf::new();
        let chunk0: Vec<(PathBuf, String)> = vec![
            (
                PathBuf::from("src/a_b.rs"),
                "use crate::dup_mod::main;\npub fn c() -> usize { main() }\npub fn helper() -> usize { 1 }\n"
                    .to_string(),
            ),
            (
                PathBuf::from("src/dup-mod.rs"),
                "pub fn main() -> usize { 10 }\npub fn extra() -> usize { 11 }\n".to_string(),
            ),
            (
                PathBuf::from("src/dups.rs"),
                "pub struct Item;\nimpl Item { pub fn a(&self) -> usize { 1 } }\nimpl Item { pub fn b(&self) -> usize { 2 } }\npub fn dup() -> usize { 1 }\npub fn dup() -> usize { 2 }\npub fn dup__2() -> usize { 3 }\n"
                    .to_string(),
            ),
        ];
        let chunk1: Vec<(PathBuf, String)> = vec![
            (
                PathBuf::from("src/a.rs"),
                "pub fn b_c() -> usize { 42 }\n".to_string(),
            ),
            (
                PathBuf::from("src/dup_mod.rs"),
                "pub fn main() -> usize { 20 }\n".to_string(),
            ),
        ];

        let mut staged = RustStagedParse::new(root.clone());
        staged.index_files_owned(&chunk0).unwrap();
        staged.index_files_owned(&chunk1).unwrap();

        assert!(
            !staged.used_ids.is_empty(),
            "Pass-1 collision set should be populated after indexing"
        );

        // Multiple symbols from the same file must share the exact same `SharedStr` file_path.
        let dup_mod_syms = staged.mod_lookup.get("dup_mod").unwrap();
        let (_, main_from_dash) = dup_mod_syms
            .entries
            .iter()
            .find(|(n, _)| n.as_ref() == "extra")
            .unwrap();
        let (_, first_main) = dup_mod_syms
            .entries
            .iter()
            .find(|(n, s)| n.as_ref() == "main" && s.id_suffix.is_none())
            .unwrap();
        assert!(
            main_from_dash.file_path.ptr_eq(&first_main.file_path),
            "symbols in the same Rust file must share a single SharedStr file_path"
        );

        // Colliding items in `override_ids` must share `SharedStr` with the indexed symbol's file_path.
        let dup_mod_override_key = staged
            .override_ids
            .keys()
            .find(|(fp, _)| fp.as_str() == "src/dup_mod.rs")
            .unwrap();
        let (_, second_main) = dup_mod_syms
            .entries
            .iter()
            .find(|(n, s)| n.as_ref() == "main" && s.id_suffix.is_some())
            .unwrap();
        assert!(
            dup_mod_override_key.0.ptr_eq(&second_main.file_path),
            "override_ids must reuse the file's SharedStr path"
        );

        let all_owned: Vec<(PathBuf, String)> =
            chunk0.iter().chain(chunk1.iter()).cloned().collect();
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

        let (all_paths, all_sources) = crate::borrow_owned_batch(&all_owned);
        let single_pass = RustLanguageAdapter
            .ingest_files(&root, &all_paths, &all_sources)
            .unwrap()
            .graph;

        assert_eq!(
            staged_graph, single_pass,
            "staged multi-chunk Rust emit must match single-pass ingest identically"
        );

        // Verify deterministic collision IDs: cross-module underscore collision, colliding module names,
        // and explicit `__2` suffix collision.
        assert!(staged_graph.get_node("rs_fn_a_b_c").is_some());
        assert!(staged_graph.get_node("rs_fn_a_b_c__2").is_some());
        assert!(staged_graph.get_node("rs_fn_dup_mod_main").is_some());
        assert!(staged_graph.get_node("rs_fn_dup_mod_main__2").is_some());
        assert!(staged_graph.get_node("rs_fn_dups_dup").is_some());
        assert!(staged_graph.get_node("rs_fn_dups_dup__2").is_some());
        assert!(staged_graph.get_node("rs_fn_dups_dup__2__2").is_some());

        // Cross-chunk `use crate::dup_mod::main;` resolves to the last-write-wins entry (`__2`).
        let c_node = staged_graph.get_node("rs_fn_a_b_c").unwrap();
        assert!(
            c_node.edges.iter().any(|e| e.to == "rs_fn_dup_mod_main__2"),
            "cross-chunk Rust lookup must preserve deterministic last-write-wins resolution"
        );
    }
}
