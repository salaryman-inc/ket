use ket_core::{ProjectedModule, SemanticGraph, SemanticNode};
use ket_lang::{
    source_merge::Units, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};

type Sources<'a> = BTreeMap<PathBuf, &'a str>;

const DEFAULT_PAGE_BUDGET: usize = 2 * 1024 * 1024;
const SERVE_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHED_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SERIALIZE_WORKERS: usize = 6;
const SERIALIZE_WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;

trait StagedParse {
    fn set_max_workers(&mut self, _max_workers: usize) {}
    fn index_files(&mut self, files: &[PathBuf], sources: &Sources<'_>) -> Result<(), String>;
    fn finish_indexing(&mut self) {}
    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String>;

    fn index_files_owned(&mut self, files: &[(PathBuf, String)]) -> Result<(), String> {
        let (paths, sources) = borrow_owned_batch(files);
        self.index_files(&paths, &sources)
    }

    fn emit_files_serialized(
        &mut self,
        files: &[(PathBuf, String)],
    ) -> Result<Vec<Vec<String>>, String> {
        let (paths, sources) = borrow_owned_batch(files);
        let per_file = self.emit_files(&paths, &sources)?;
        serialize_file_nodes_parallel(per_file, MAX_SERIALIZE_WORKERS)
    }
}

trait Adapter: Sync {
    fn id(&self) -> &str;
    fn extensions(&self) -> Vec<&str>;
    fn ingest_files(
        &self,
        root: &Path,
        files: &[PathBuf],
        sources: &Sources<'_>,
    ) -> Result<LanguageIngestOutput, String>;
    fn begin_parse(
        &self,
        root: PathBuf,
        config: Option<String>,
    ) -> Result<Box<dyn StagedParse>, String>;
    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
        file_path: Option<&str>,
    ) -> Result<LanguageBindResult, String>;
    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<String>,
    ) -> Result<Vec<ProjectedModule>, String>;
    fn merge_units(&self, source: &str) -> Result<Units, String>;
    fn analyze_ts_imports_batch(
        &self,
        _files: &[(String, String)],
    ) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn supports_canonical_format(&self) -> bool {
        false
    }
    fn format_files(&self, _params: &Value) -> Result<Value, String> {
        Err(format!(
            "Language plugin '{}' does not support canonical formatting",
            self.id()
        ))
    }
}

fn decode<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn effective_page_budget(max_output_bytes: Option<usize>) -> usize {
    let limit = max_output_bytes.unwrap_or(2 * 1024 * 1024);
    let headroom = (limit / 8).clamp(256, 4096);
    limit
        .saturating_sub(headroom)
        .clamp(512, DEFAULT_PAGE_BUDGET)
}

struct ActiveNodeChunk {
    file_index: usize,
    raw_json: Vec<u8>,
    offset: usize,
}

struct PendingParse {
    page_budget: usize,
    files: VecDeque<(usize, VecDeque<String>)>,
    active_chunk: Option<ActiveNodeChunk>,
}

impl Default for PendingParse {
    fn default() -> Self {
        Self {
            page_budget: DEFAULT_PAGE_BUDGET,
            files: VecDeque::new(),
            active_chunk: None,
        }
    }
}

type EncodedNodePart = Vec<(usize, Vec<String>)>;

fn serialize_file_nodes_parallel(
    file_nodes: Vec<Vec<SemanticNode>>,
    max_workers: usize,
) -> Result<Vec<Vec<String>>, String> {
    let total_nodes: usize = file_nodes.iter().map(Vec::len).sum();
    let worker_cap = max_workers.clamp(1, MAX_SERIALIZE_WORKERS);
    if total_nodes >= 64 && file_nodes.len() >= 8 && worker_cap > 1 {
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(worker_cap)
            .min(file_nodes.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let slice = file_nodes.as_slice();
        let parts: Vec<Result<EncodedNodePart, String>> = std::thread::scope(|scope| {
            let next_ref = &next_idx;
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let handle = std::thread::Builder::new()
                    .name("ket-json-ser".into())
                    .stack_size(SERIALIZE_WORKER_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        let mut out = Vec::new();
                        loop {
                            let start =
                                next_ref.fetch_add(8, std::sync::atomic::Ordering::Relaxed);
                            if start >= slice.len() {
                                break;
                            }
                            let end = (start + 8).min(slice.len());
                            for (rel_idx, nodes) in slice[start..end].iter().enumerate() {
                                let mut encoded = Vec::with_capacity(nodes.len());
                                for node in nodes {
                                    encoded.push(
                                        serde_json::to_string(node).map_err(|e| e.to_string())?,
                                    );
                                }
                                out.push((start + rel_idx, encoded));
                            }
                        }
                        Ok::<_, String>(out)
                    })
                    .map_err(|e| format!("Failed to spawn serializer worker: {e}"))?;
                handles.push(handle);
            }
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(
                    handle
                        .join()
                        .map_err(|_| "worker json serializer panicked".to_string())?,
                );
            }
            Ok::<_, String>(out)
        })?;
        let mut ordered: Vec<Vec<String>> = vec![Vec::new(); file_nodes.len()];
        for part in parts {
            for (idx, encoded) in part? {
                ordered[idx] = encoded;
            }
        }
        Ok(ordered)
    } else {
        let mut ordered = Vec::with_capacity(file_nodes.len());
        for nodes in file_nodes {
            let mut encoded = Vec::with_capacity(nodes.len());
            for node in &nodes {
                encoded.push(serde_json::to_string(node).map_err(|e| e.to_string())?);
            }
            ordered.push(encoded);
        }
        Ok(ordered)
    }
}

impl PendingParse {
    fn reset(
        &mut self,
        page_budget: usize,
        file_nodes: Vec<Vec<SemanticNode>>,
    ) -> Result<(), String> {
        let serialized_files = serialize_file_nodes_parallel(file_nodes, MAX_SERIALIZE_WORKERS)?;
        self.reset_serialized(page_budget, serialized_files);
        Ok(())
    }

    fn reset_serialized(&mut self, page_budget: usize, serialized_files: Vec<Vec<String>>) {
        self.page_budget = page_budget;
        self.files = serialized_files
            .into_iter()
            .enumerate()
            .map(|(idx, nodes)| (idx, VecDeque::from(nodes)))
            .collect();
        self.active_chunk = None;
    }

    const fn is_empty(&self) -> bool {
        self.active_chunk.is_none() && self.files.is_empty()
    }

    fn next_chunk_page_raw(&mut self) -> String {
        let max_b64 = self.page_budget.saturating_sub(256).max(4);
        let raw_chunk_len = ((max_b64 / 4) * 3).max(3);
        let (file_index, data, done) = {
            let chunk = self.active_chunk.as_mut().expect("active chunk exists");
            let end = chunk.offset.saturating_add(raw_chunk_len).min(chunk.raw_json.len());
            let b64 = encode_base64(&chunk.raw_json[chunk.offset..end]);
            chunk.offset = end;
            (chunk.file_index, b64, chunk.offset >= chunk.raw_json.len())
        };
        let mut file_complete = false;
        if done {
            self.active_chunk = None;
            if self
                .files
                .front()
                .is_some_and(|(idx, nodes)| *idx == file_index && nodes.is_empty())
            {
                self.files.pop_front();
                file_complete = true;
            }
        }
        let more = !self.is_empty();
        format!(
            "{{\"nodeChunk\":{{\"fileIndex\":{file_index},\"encoding\":\"base64\",\"data\":\"{data}\",\"done\":{done},\"fileComplete\":{file_complete}}},\"more\":{more}}}"
        )
    }

    fn next_page_raw(&mut self) -> String {
        if self.active_chunk.is_some() {
            return self.next_chunk_page_raw();
        }
        if self.files.is_empty() {
            return "{\"files\":[],\"more\":false}".to_string();
        }

        let mut out = String::with_capacity(self.page_budget);
        out.push_str("{\"files\":[");
        let mut page_file_count = 0usize;
        let tail_reserve = 32usize;

        while let Some((file_idx, _)) = self.files.front() {
            let file_idx = *file_idx;
            if self.files.front().is_some_and(|(_, nodes)| nodes.is_empty()) {
                let entry_cost = 48usize;
                if page_file_count > 0
                    && out.len().saturating_add(entry_cost + tail_reserve) > self.page_budget
                {
                    break;
                }
                if page_file_count > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"fileIndex\":{file_idx},\"nodes\":[],\"complete\":true}}"
                );
                page_file_count += 1;
                self.files.pop_front();
                continue;
            }

            let entry_overhead = 56usize;
            let mut file_node_count = 0usize;
            let mut hit_budget = false;

            while self
                .files
                .front()
                .is_some_and(|(_, nodes)| !nodes.is_empty())
            {
                let node_len = self
                    .files
                    .front()
                    .and_then(|(_, nodes)| nodes.front())
                    .expect("front node exists")
                    .len()
                    + 1;
                let needed = if file_node_count == 0 {
                    entry_overhead + node_len + tail_reserve
                } else {
                    node_len + tail_reserve + 18
                };

                if out.len().saturating_add(needed) <= self.page_budget {
                    let raw = self
                        .files
                        .front_mut()
                        .expect("front file exists")
                        .1
                        .pop_front()
                        .expect("front node exists");
                    if file_node_count == 0 {
                        if page_file_count > 0 {
                            out.push(',');
                        }
                        let _ = write!(out, "{{\"fileIndex\":{file_idx},\"nodes\":[");
                    } else {
                        out.push(',');
                    }
                    out.push_str(&raw);
                    file_node_count += 1;
                    continue;
                }

                if file_node_count > 0 || page_file_count > 0 {
                    hit_budget = true;
                    break;
                }

                let raw = self
                    .files
                    .front_mut()
                    .expect("front file exists")
                    .1
                    .pop_front()
                    .expect("front node exists");
                self.active_chunk = Some(ActiveNodeChunk {
                    file_index: file_idx,
                    raw_json: raw.into_bytes(),
                    offset: 0,
                });
                return self.next_chunk_page_raw();
            }

            let file_done = self.files.front().is_some_and(|(_, nodes)| nodes.is_empty());
            if file_node_count > 0 {
                let _ = write!(out, "],\"complete\":{file_done}}}");
                page_file_count += 1;
            } else if file_done {
                if page_file_count > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"fileIndex\":{file_idx},\"nodes\":[],\"complete\":true}}"
                );
                page_file_count += 1;
            }
            if file_done {
                self.files.pop_front();
            }
            if hit_budget {
                break;
            }
        }

        let more = !self.is_empty();
        let _ = write!(out, "],\"more\":{more}}}");
        out
    }
}

struct ActiveProjectChunk {
    raw_json: Vec<u8>,
    offset: usize,
}

#[derive(Default)]
struct PendingProject {
    page_budget: usize,
    files: VecDeque<ProjectedModule>,
    next_serialized: Option<String>,
    active_chunk: Option<ActiveProjectChunk>,
}

impl PendingProject {
    fn reset(&mut self, page_budget: usize, files: Vec<ProjectedModule>) {
        self.page_budget = page_budget;
        self.files = VecDeque::from(files);
        self.next_serialized = None;
        self.active_chunk = None;
    }

    const fn is_empty(&self) -> bool {
        self.active_chunk.is_none() && self.next_serialized.is_none() && self.files.is_empty()
    }

    fn next_chunk_page_raw(&mut self) -> String {
        let max_b64 = self.page_budget.saturating_sub(256).max(4);
        let raw_chunk_len = ((max_b64 / 4) * 3).max(3);
        let (data, done) = {
            let chunk = self.active_chunk.as_mut().expect("active chunk exists");
            let end = chunk
                .offset
                .saturating_add(raw_chunk_len)
                .min(chunk.raw_json.len());
            let b64 = encode_base64(&chunk.raw_json[chunk.offset..end]);
            chunk.offset = end;
            (b64, chunk.offset >= chunk.raw_json.len())
        };
        if done {
            self.active_chunk = None;
        }
        let more = !self.is_empty();
        format!(
            "{{\"fileChunk\":{{\"encoding\":\"base64\",\"data\":\"{data}\",\"done\":{done}}},\"more\":{more}}}"
        )
    }

    fn next_page_raw(&mut self) -> Result<String, String> {
        if self.active_chunk.is_some() {
            return Ok(self.next_chunk_page_raw());
        }
        if self.files.is_empty() && self.next_serialized.is_none() {
            return Ok("{\"files\":[],\"more\":false}".to_string());
        }

        let mut out = String::with_capacity(self.page_budget.min(64 * 1024));
        out.push_str("{\"files\":[");
        let mut page_file_count = 0usize;
        let tail_reserve = 32usize;

        loop {
            if self.next_serialized.is_none() {
                let Some(module) = self.files.pop_front() else {
                    break;
                };
                self.next_serialized =
                    Some(serde_json::to_string(&module).map_err(|e| e.to_string())?);
            }

            let raw_len = self
                .next_serialized
                .as_ref()
                .expect("serialized module ready")
                .len();
            let needed = raw_len + usize::from(page_file_count > 0) + tail_reserve;

            if out.len().saturating_add(needed) <= self.page_budget {
                let raw = self
                    .next_serialized
                    .take()
                    .expect("serialized module ready");
                if page_file_count > 0 {
                    out.push(',');
                }
                out.push_str(&raw);
                page_file_count += 1;
                continue;
            }

            if page_file_count > 0 {
                break;
            }

            let raw = self
                .next_serialized
                .take()
                .expect("serialized module ready");
            self.active_chunk = Some(ActiveProjectChunk {
                raw_json: raw.into_bytes(),
                offset: 0,
            });
            return Ok(self.next_chunk_page_raw());
        }

        let more = !self.is_empty();
        let _ = write!(out, "],\"more\":{more}}}");
        Ok(out)
    }
}

struct ActiveStaged {
    root: PathBuf,
    page_budget: usize,
    max_cached_source_bytes: usize,
    session: Box<dyn StagedParse>,
    cached_chunks: Vec<Option<Vec<(PathBuf, String)>>>,
    cached_bytes: usize,
    indexing_finished: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypedBatchFile {
    file_path: String,
    source: String,
}

#[derive(Deserialize)]
struct TypedBatchParams {
    files: Vec<TypedBatchFile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypedEmitParams {
    #[serde(default)]
    files: Option<Vec<TypedBatchFile>>,
    #[serde(default)]
    cached_chunk: Option<usize>,
}

#[derive(Deserialize)]
struct TypedImportsBatchParams {
    files: Vec<(String, String)>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypedProjectParams {
    nodes: Vec<SemanticNode>,
    modules: BTreeSet<String>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

enum IncomingParams {
    Batch(TypedBatchParams),
    Emit(TypedEmitParams),
    Project(TypedProjectParams),
    TsImportsBatch(TypedImportsBatchParams),
    Value(Value),
}

struct IncomingRpc {
    id: Value,
    method: String,
    params: IncomingParams,
}

impl<'de> Deserialize<'de> for IncomingRpc {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RpcVisitor;

        impl<'de> serde::de::Visitor<'de> for RpcVisitor {
            type Value = IncomingRpc;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON-RPC request object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut id = Value::Null;
                let mut method = String::new();
                let mut params: Option<IncomingParams> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "id" => {
                            id = map.next_value()?;
                        }
                        "method" => {
                            method = map.next_value()?;
                        }
                        "params" => match method.as_str() {
                            "plugin/parse_index" => {
                                let batch: TypedBatchParams = map.next_value()?;
                                params = Some(IncomingParams::Batch(batch));
                            }
                            "plugin/parse_emit" => {
                                let emit: TypedEmitParams = map.next_value()?;
                                params = Some(IncomingParams::Emit(emit));
                            }
                            "plugin/project_files" => {
                                let proj: TypedProjectParams = map.next_value()?;
                                params = Some(IncomingParams::Project(proj));
                            }
                            "plugin/analyze_ts_imports" => {
                                let batch: TypedImportsBatchParams = map.next_value()?;
                                params = Some(IncomingParams::TsImportsBatch(batch));
                            }
                            _ => {
                                let val: Value = map.next_value()?;
                                params = Some(IncomingParams::Value(val));
                            }
                        },
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(IncomingRpc {
                    id,
                    method,
                    params: params.unwrap_or(IncomingParams::Value(Value::Null)),
                })
            }
        }

        deserializer.deserialize_map(RpcVisitor)
    }
}

fn borrow_owned_batch(files: &[(PathBuf, String)]) -> (Vec<PathBuf>, Sources<'_>) {
    let mut sources = Sources::new();
    let mut paths = Vec::with_capacity(files.len());
    for (path, src) in files {
        sources.insert(path.clone(), src.as_str());
        paths.push(path.clone());
    }
    (paths, sources)
}

fn decode_owned_batch(
    files: Vec<TypedBatchFile>,
    root: &Path,
) -> Result<Vec<(PathBuf, String)>, String> {
    let mut seen = std::collections::HashSet::with_capacity(files.len());
    let mut out = Vec::with_capacity(files.len());
    for f in files {
        ket_core::validate_relative_path(&f.file_path)?;
        let path = root.join(&f.file_path);
        if !seen.insert(path.clone()) {
            return Err(format!("Duplicate source path: {}", f.file_path));
        }
        out.push((path, f.source));
    }
    Ok(out)
}

fn decode_file_batch<'a>(
    files: &'a [Value],
    root: &Path,
) -> Result<(Vec<PathBuf>, Sources<'a>), String> {
    let mut sources = Sources::new();
    let mut paths = Vec::with_capacity(files.len());
    for f in files {
        let name = f["filePath"].as_str().ok_or("Missing path")?;
        ket_core::validate_relative_path(name)?;
        let path = root.join(name);
        let source = f["source"].as_str().ok_or("Missing source")?;
        if sources.insert(path.clone(), source).is_some() {
            return Err(format!("Duplicate source path: {name}"));
        }
        paths.push(path);
    }
    Ok((paths, sources))
}

fn parse_config_root(config: &Value) -> Result<(PathBuf, Option<String>), String> {
    let mut root = PathBuf::new();
    let text = if let Some(text) = config["text"].as_str() {
        if let Some(prefix) = config["root"].as_str().filter(|s| !s.is_empty()) {
            ket_core::validate_relative_path(prefix)?;
            root.push(prefix);
        }
        Some(text.to_owned())
    } else {
        None
    };
    Ok((root, text))
}

enum DispatchResult {
    Value(Value),
    RawJson(String),
}

fn dispatch(
    adapter: &dyn Adapter,
    method: &str,
    params: IncomingParams,
    context: &mut Option<SemanticGraph>,
    pending: &mut PendingParse,
    pending_project: &mut PendingProject,
    staged: &mut Option<ActiveStaged>,
) -> Result<DispatchResult, String> {
    match (method, params) {
        ("plugin/parse_next", _) if !pending.is_empty() => {
            Ok(DispatchResult::RawJson(pending.next_page_raw()))
        }
        ("plugin/project_next", _) => {
            if pending_project.is_empty() {
                Err("No pending projection pages".into())
            } else {
                Ok(DispatchResult::RawJson(pending_project.next_page_raw()?))
            }
        }
        ("plugin/project_files", IncomingParams::Project(proj)) => {
            *pending_project = PendingProject::default();
            let g = SemanticGraph::new(proj.nodes);
            let page_budget = effective_page_budget(proj.max_output_bytes);
            let files = adapter.project_modules(&g, &proj.modules)?;
            pending_project.reset(page_budget, files);
            Ok(DispatchResult::RawJson(pending_project.next_page_raw()?))
        }
        ("plugin/parse_index", IncomingParams::Batch(batch)) => {
            let active = staged.as_mut().ok_or("No active staged parse session")?;
            if active.indexing_finished {
                return Err("Cannot call plugin/parse_index after plugin/parse_emit has begun".into());
            }
            let file_count = batch.files.len();
            let owned = decode_owned_batch(batch.files, &active.root)?;
            active.session.index_files_owned(&owned)?;
            let chunk_bytes: usize = owned.iter().map(|(_, s)| s.len()).sum();
            let single_chunk_cache_cap = (active.max_cached_source_bytes / 4).max(64 * 1024);
            let cached_id = if active.max_cached_source_bytes > 0
                && chunk_bytes <= single_chunk_cache_cap
                && active.cached_bytes.saturating_add(chunk_bytes)
                    <= active.max_cached_source_bytes
            {
                let cid = active.cached_chunks.len();
                active.cached_chunks.push(Some(owned));
                active.cached_bytes = active.cached_bytes.saturating_add(chunk_bytes);
                Some(cid)
            } else {
                active.cached_chunks.push(None);
                None
            };
            Ok(DispatchResult::RawJson(match cached_id {
                Some(cid) => format!("{{\"indexed\":{file_count},\"cachedChunk\":{cid}}}"),
                None => format!("{{\"indexed\":{file_count}}}"),
            }))
        }
        ("plugin/parse_emit", IncomingParams::Emit(emit)) => {
            let active = staged.as_mut().ok_or("No active staged parse session")?;
            if !active.indexing_finished {
                active.session.finish_indexing();
                active.indexing_finished = true;
            }
            let owned = if let Some(cid) = emit.cached_chunk {
                let slot = active
                    .cached_chunks
                    .get_mut(cid)
                    .ok_or("Invalid cachedChunk index")?;
                let chunk = slot.take().ok_or("Cached parse chunk already consumed")?;
                let bytes: usize = chunk.iter().map(|(_, s)| s.len()).sum();
                active.cached_bytes = active.cached_bytes.saturating_sub(bytes);
                chunk
            } else if let Some(files) = emit.files {
                decode_owned_batch(files, &active.root)?
            } else {
                return Err("Missing files or cachedChunk in plugin/parse_emit".into());
            };
            let expected_len = owned.len();
            let per_file = active.session.emit_files_serialized(&owned)?;
            drop(owned);
            if per_file.len() != expected_len {
                return Err("Internal worker mismatch in emitted file count".into());
            }
            pending.reset_serialized(active.page_budget, per_file);
            Ok(DispatchResult::RawJson(pending.next_page_raw()))
        }
        ("plugin/analyze_ts_imports", IncomingParams::TsImportsBatch(batch)) => {
            match adapter.analyze_ts_imports_batch(&batch.files)? {
                Some(raw) => Ok(DispatchResult::RawJson(raw)),
                None => Err("Unknown method plugin/analyze_ts_imports".into()),
            }
        }
        (_, IncomingParams::Value(p)) => {
            dispatch_value(adapter, method, &p, context, pending, pending_project, staged)
        }
        _ => Err(format!("Unexpected typed payload for {method}")),
    }
}

fn dispatch_value(
    adapter: &dyn Adapter,
    method: &str,
    p: &Value,
    context: &mut Option<SemanticGraph>,
    pending: &mut PendingParse,
    pending_project: &mut PendingProject,
    staged: &mut Option<ActiveStaged>,
) -> Result<DispatchResult, String> {

    match method {
        "plugin/capabilities" => Ok(DispatchResult::Value(json!({
            "fixture": include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixture")),
            "protocol": "ket.plugin/v2",
            "id": adapter.id(),
            "extensions": adapter.extensions(),
            "spanIndexed": true,
            "verifierExecutable": if adapter.id()=="blood" {Some("blood")} else {None},
            "packageContext": true,
            "boundedParse": true,
            "sourceModel": "ket.source/v1",
            "structuralMerge": "ket.merge/v1",
            "pluginVersion": env!("CARGO_PKG_VERSION"),
            "canonicalFormat": if adapter.supports_canonical_format() {
                Some(ket_core::CANONICAL_FORMAT_PROTOCOL)
            } else {
                None
            }
        }))),
        "plugin/format_files" => adapter.format_files(p).map(DispatchResult::Value),
        "plugin/analyze" => analyze(p).map(DispatchResult::Value),
        "plugin/discover_tests" if p["kind"] == "cases" => analyze(p).map(DispatchResult::Value),
        "plugin/merge" if p["protocol"] == "ket.merge/v1" => {
            let writers: Vec<String> = decode(&p["variants"])?;
            let refs = writers.iter().map(String::as_str).collect::<Vec<_>>();
            Ok(DispatchResult::Value(json!(ket_lang::source_merge::propose(
                p["base"].as_str().ok_or("Missing base")?,
                &refs,
                |source| adapter.merge_units(source)
            )?)))
        }
        "plugin/parse_begin" => {
            *pending = PendingParse::default();
            let (root, config_text) = parse_config_root(&p["config"])?;
            let max_output = p["maxOutputBytes"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok());
            let max_cached_source_bytes = p["maxCachedSourceBytes"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .map_or(MAX_CACHED_SOURCE_BYTES, |v| v.min(MAX_CACHED_SOURCE_BYTES));
            let max_parallel_workers = p["maxParallelWorkers"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .map(|v| v.max(1));
            let page_budget = effective_page_budget(max_output);
            let mut session = adapter.begin_parse(root.clone(), config_text)?;
            if let Some(workers) = max_parallel_workers {
                session.set_max_workers(workers);
            }
            *staged = Some(ActiveStaged {
                root,
                page_budget,
                max_cached_source_bytes,
                session,
                cached_chunks: Vec::new(),
                cached_bytes: 0,
                indexing_finished: false,
            });
            Ok(DispatchResult::Value(json!({"ok": true})))
        }
        "plugin/parse_index" => {
            let active = staged.as_mut().ok_or("No active staged parse session")?;
            if active.indexing_finished {
                return Err("Cannot call plugin/parse_index after plugin/parse_emit has begun".into());
            }
            let files = p["files"].as_array().ok_or("Missing files")?;
            let (paths, sources) = decode_file_batch(files, &active.root)?;
            active.session.index_files(&paths, &sources)?;
            Ok(DispatchResult::RawJson(format!(
                "{{\"indexed\":{}}}",
                files.len()
            )))
        }
        "plugin/parse_emit" => {
            let active = staged.as_mut().ok_or("No active staged parse session")?;
            if !active.indexing_finished {
                active.session.finish_indexing();
                active.indexing_finished = true;
            }
            let files = p["files"].as_array().ok_or("Missing files")?;
            let (paths, sources) = decode_file_batch(files, &active.root)?;
            let per_file = active.session.emit_files(&paths, &sources)?;
            if per_file.len() != files.len() {
                return Err("Internal worker mismatch in emitted file count".into());
            }
            pending.reset(active.page_budget, per_file)?;
            Ok(DispatchResult::RawJson(pending.next_page_raw()))
        }
        "plugin/parse_finish" => {
            *staged = None;
            *pending = PendingParse::default();
            Ok(DispatchResult::Value(json!({"ok": true})))
        }
        "plugin/parse_files" => {
            *staged = None;
            let files = p["files"].as_array().ok_or("Missing files")?;
            let (root, config_text) = parse_config_root(&p["config"])?;
            let (paths, mut sources) = decode_file_batch(files, &root)?;
            if let Some(ref text) = config_text {
                sources.insert(PathBuf::from("tsconfig.json"), text.as_str());
            }
            let max_output = p["maxOutputBytes"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok());
            let page_budget = effective_page_budget(max_output);
            let result = adapter.ingest_files(&root, &paths, &sources)?;
            let mut by_file: BTreeMap<String, Vec<SemanticNode>> = BTreeMap::new();
            for n in result.graph.nodes.values() {
                let fp = n
                    .file_path
                    .as_deref()
                    .map(str::to_owned)
                    .ok_or("Missing source path")?;
                by_file.entry(fp).or_default().push(n.clone());
            }
            let per_file: Vec<Vec<SemanticNode>> = files
                .iter()
                .map(|file| {
                    let path = file["filePath"].as_str().unwrap_or_default();
                    by_file.remove(path).unwrap_or_default()
                })
                .collect();
            pending.reset(page_budget, per_file)?;
            Ok(DispatchResult::RawJson(pending.next_page_raw()))
        }
        "plugin/bind_edit" => {
            if p["nodes"].is_array() {
                let mut g = SemanticGraph::new(decode::<Vec<SemanticNode>>(&p["nodes"])?);
                if p["tombstones"].is_array() {
                    for id in decode::<Vec<String>>(&p["tombstones"])? {
                        g.mark_tombstone(&id);
                    }
                }
                *context = Some(g);
            } else {
                let g = context.as_mut().ok_or("Missing initial bind snapshot")?;
                for id in decode::<Vec<String>>(&p["remove"])? {
                    g.evict_node(&id);
                }
                for node in decode::<Vec<SemanticNode>>(&p["upsert"])? {
                    g.upsert_node(node);
                }
                if p["removeTombstones"].is_array() {
                    for id in decode::<Vec<String>>(&p["removeTombstones"])? {
                        g.clear_tombstone(&id);
                    }
                }
                if p["addTombstones"].is_array() {
                    for id in decode::<Vec<String>>(&p["addTombstones"])? {
                        g.mark_tombstone(&id);
                    }
                }
            }
            let file_path = p
                .get("filePath")
                .and_then(|v| serde_json::from_value::<Option<String>>(v.clone()).ok())
                .flatten();
            let r = adapter.bind_edit(
                context.as_ref().ok_or("Missing graph")?,
                &LanguageBindRequest {
                    module: decode(&p["module"])?,
                    code: decode(&p["code"])?,
                    target_node_id: decode(&p["targetNodeId"])?,
                    behavior_tags: decode(&p["behaviorTags"])?,
                },
                file_path.as_deref(),
            )?;
            Ok(DispatchResult::Value(
                json!({"ops":r.ops,"assumes":r.assumes,"boundSymbols":r.bound_symbols}),
            ))
        }
        "plugin/project_files" => {
            *pending_project = PendingProject::default();
            let g = SemanticGraph::new(decode::<Vec<SemanticNode>>(&p["nodes"])?);
            let modules = decode(&p["modules"])?;
            let max_output = p["maxOutputBytes"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok());
            let page_budget = effective_page_budget(max_output);
            let files = adapter.project_modules(&g, &modules)?;
            pending_project.reset(page_budget, files);
            Ok(DispatchResult::RawJson(pending_project.next_page_raw()?))
        }
        _ => Err(format!("Unknown method {method}")),
    }
}

fn serve_loop(adapter: &dyn Adapter) {
    let mut context = None;
    let mut pending = PendingParse::default();
    let mut pending_project = PendingProject::default();
    let mut staged = None;
    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(256 * 1024, stdout.lock());
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let Ok(req) = serde_json::from_str::<IncomingRpc>(&line) else {
            break;
        };
        let write_res = match dispatch(
            adapter,
            &req.method,
            req.params,
            &mut context,
            &mut pending,
            &mut pending_project,
            &mut staged,
        ) {
            Ok(DispatchResult::RawJson(raw)) => {
                writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{raw}}}", req.id)
            }
            Ok(DispatchResult::Value(v)) => {
                let reply = json!({"jsonrpc":"2.0","id":req.id,"result":v});
                writeln!(out, "{reply}")
            }
            Err(message) => {
                let reply = json!({"jsonrpc":"2.0","id":req.id,"error":{"code":-32602,"message":message}});
                writeln!(out, "{reply}")
            }
        };
        if write_res.and_then(|()| out.flush()).is_err() {
            break;
        }
    }
}

fn serve(adapter: &dyn Adapter) {
    let ran = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("ket-lang-worker".into())
            .stack_size(SERVE_THREAD_STACK_BYTES)
            .spawn_scoped(scope, || serve_loop(adapter))
            .map(std::thread::ScopedJoinHandle::join)
    });
    if ran.is_err() {
        serve_loop(adapter);
    }
}
