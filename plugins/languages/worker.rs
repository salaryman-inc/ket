use ket_core::{ProjectedModule, SemanticGraph, SemanticNode};
use ket_lang::{
    source_merge::Units, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

type Sources<'a> = BTreeMap<PathBuf, &'a str>;

const DEFAULT_PAGE_BUDGET: usize = 1024 * 1024;
const SERVE_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;

trait StagedParse {
    fn index_files(&mut self, files: &[PathBuf], sources: &Sources<'_>) -> Result<(), String>;
    fn emit_files(
        &mut self,
        files: &[PathBuf],
        sources: &Sources<'_>,
    ) -> Result<Vec<Vec<SemanticNode>>, String>;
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
    ) -> Result<LanguageBindResult, String>;
    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<String>,
    ) -> Result<Vec<ProjectedModule>, String>;
    fn merge_units(&self, source: &str) -> Result<Units, String>;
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
    files: VecDeque<(usize, VecDeque<SemanticNode>)>,
    peeked_node: Option<(String, Value)>,
    active_chunk: Option<ActiveNodeChunk>,
}

impl Default for PendingParse {
    fn default() -> Self {
        Self {
            page_budget: DEFAULT_PAGE_BUDGET,
            files: VecDeque::new(),
            peeked_node: None,
            active_chunk: None,
        }
    }
}

impl PendingParse {
    fn reset(&mut self, page_budget: usize, file_nodes: Vec<Vec<SemanticNode>>) {
        self.page_budget = page_budget;
        self.files = file_nodes
            .into_iter()
            .enumerate()
            .map(|(idx, nodes)| (idx, VecDeque::from(nodes)))
            .collect();
        self.peeked_node = None;
        self.active_chunk = None;
    }

    const fn is_empty(&self) -> bool {
        self.active_chunk.is_none() && self.files.is_empty()
    }

    fn next_chunk_page(&mut self) -> Value {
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
        json!({
            "nodeChunk": {
                "fileIndex": file_index,
                "encoding": "base64",
                "data": data,
                "done": done,
                "fileComplete": file_complete,
            },
            "more": !self.is_empty(),
        })
    }

    fn next_page(&mut self) -> Result<Value, String> {
        if self.active_chunk.is_some() {
            return Ok(self.next_chunk_page());
        }
        if self.files.is_empty() {
            return Ok(json!({"files": [], "more": false}));
        }

        let mut page_files: Vec<Value> = Vec::new();
        let mut bytes = 128usize;

        while let Some((file_idx, _)) = self.files.front() {
            let file_idx = *file_idx;
            if self.files.front().is_some_and(|(_, nodes)| nodes.is_empty()) {
                let entry_cost = 64usize;
                if !page_files.is_empty() && bytes.saturating_add(entry_cost) > self.page_budget {
                    break;
                }
                bytes = bytes.saturating_add(entry_cost);
                page_files.push(json!({"fileIndex": file_idx, "nodes": [], "complete": true}));
                self.files.pop_front();
                continue;
            }

            let mut file_nodes: Vec<Value> = Vec::new();
            let entry_overhead = 64usize;
            let mut hit_budget = false;

            while self
                .files
                .front()
                .is_some_and(|(_, nodes)| !nodes.is_empty())
            {
                if self.peeked_node.is_none() {
                    let node = self
                        .files
                        .front()
                        .and_then(|(_, nodes)| nodes.front())
                        .expect("front node exists");
                    let val = serde_json::to_value(node).map_err(|e| e.to_string())?;
                    let raw = val.to_string();
                    self.peeked_node = Some((raw, val));
                }
                let node_len = self.peeked_node.as_ref().expect("peeked").0.len() + 1;
                let needed = if file_nodes.is_empty() {
                    entry_overhead + node_len
                } else {
                    node_len
                };

                if bytes.saturating_add(needed) <= self.page_budget {
                    let (_, val) = self.peeked_node.take().expect("peeked");
                    let _ = self
                        .files
                        .front_mut()
                        .expect("front file exists")
                        .1
                        .pop_front();
                    bytes = bytes.saturating_add(needed);
                    file_nodes.push(val);
                    continue;
                }

                if !file_nodes.is_empty() || !page_files.is_empty() {
                    hit_budget = true;
                    break;
                }

                let (raw, _) = self.peeked_node.take().expect("peeked");
                let _ = self
                    .files
                    .front_mut()
                    .expect("front file exists")
                    .1
                    .pop_front();
                self.active_chunk = Some(ActiveNodeChunk {
                    file_index: file_idx,
                    raw_json: raw.into_bytes(),
                    offset: 0,
                });
                return Ok(self.next_chunk_page());
            }

            let file_done = self.files.front().is_some_and(|(_, nodes)| nodes.is_empty());
            if !file_nodes.is_empty() || file_done {
                page_files.push(json!({
                    "fileIndex": file_idx,
                    "nodes": file_nodes,
                    "complete": file_done,
                }));
            }
            if file_done {
                self.files.pop_front();
            }
            if hit_budget {
                break;
            }
        }

        Ok(json!({
            "files": page_files,
            "more": !self.is_empty(),
        }))
    }
}

struct ActiveStaged {
    root: PathBuf,
    page_budget: usize,
    session: Box<dyn StagedParse>,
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

fn dispatch(
    adapter: &dyn Adapter,
    method: &str,
    p: &Value,
    context: &mut Option<SemanticGraph>,
    pending: &mut PendingParse,
    staged: &mut Option<ActiveStaged>,
) -> Result<Value, String> {
    match method {
        "plugin/capabilities" => Ok(json!({
            "fixture": include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixture")),
            "protocol": "ket.plugin/v2",
            "id": adapter.id(),
            "extensions": adapter.extensions(),
            "spanIndexed": true,
            "packageContext": true,
            "boundedParse": true,
            "sourceModel": "ket.source/v1",
            "structuralMerge": "ket.merge/v1"
        })),
        "plugin/analyze" => analyze(p),
        "plugin/discover_tests" if p["kind"] == "cases" => analyze(p),
        "plugin/merge" if p["protocol"] == "ket.merge/v1" => {
            let writers: Vec<String> = decode(&p["variants"])?;
            let refs = writers.iter().map(String::as_str).collect::<Vec<_>>();
            Ok(json!(ket_lang::source_merge::propose(
                p["base"].as_str().ok_or("Missing base")?,
                &refs,
                |source| adapter.merge_units(source)
            )?))
        }
        "plugin/parse_next" if !pending.is_empty() => pending.next_page(),
        "plugin/parse_begin" => {
            *pending = PendingParse::default();
            let (root, config_text) = parse_config_root(&p["config"])?;
            let max_output = p["maxOutputBytes"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok());
            let page_budget = effective_page_budget(max_output);
            let session = adapter.begin_parse(root.clone(), config_text)?;
            *staged = Some(ActiveStaged {
                root,
                page_budget,
                session,
            });
            Ok(json!({"ok": true}))
        }
        "plugin/parse_index" => {
            let active = staged.as_mut().ok_or("No active staged parse session")?;
            let files = p["files"].as_array().ok_or("Missing files")?;
            let (paths, sources) = decode_file_batch(files, &active.root)?;
            active.session.index_files(&paths, &sources)?;
            Ok(json!({"indexed": files.len()}))
        }
        "plugin/parse_emit" => {
            let active = staged.as_mut().ok_or("No active staged parse session")?;
            let files = p["files"].as_array().ok_or("Missing files")?;
            let (paths, sources) = decode_file_batch(files, &active.root)?;
            let per_file = active.session.emit_files(&paths, &sources)?;
            if per_file.len() != files.len() {
                return Err("Internal worker mismatch in emitted file count".into());
            }
            pending.reset(active.page_budget, per_file);
            pending.next_page()
        }
        "plugin/parse_finish" => {
            *staged = None;
            *pending = PendingParse::default();
            Ok(json!({"ok": true}))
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
                let fp = n.file_path.clone().ok_or("Missing source path")?;
                by_file.entry(fp).or_default().push(n.clone());
            }
            let per_file: Vec<Vec<SemanticNode>> = files
                .iter()
                .map(|file| {
                    let path = file["filePath"].as_str().unwrap_or_default();
                    by_file.remove(path).unwrap_or_default()
                })
                .collect();
            pending.reset(page_budget, per_file);
            pending.next_page()
        }
        "plugin/bind_edit" => {
            if p["nodes"].is_array() {
                *context = Some(SemanticGraph::new(decode::<Vec<SemanticNode>>(
                    &p["nodes"],
                )?));
            } else {
                let g = context.as_mut().ok_or("Missing initial bind snapshot")?;
                for id in decode::<Vec<String>>(&p["remove"])? {
                    g.remove_node(&id);
                }
                for node in decode::<Vec<SemanticNode>>(&p["upsert"])? {
                    g.upsert_node(node);
                }
            }
            let r = adapter.bind_edit(
                context.as_ref().ok_or("Missing graph")?,
                &LanguageBindRequest {
                    module: decode(&p["module"])?,
                    code: decode(&p["code"])?,
                    target_node_id: decode(&p["targetNodeId"])?,
                    behavior_tags: decode(&p["behaviorTags"])?,
                },
            )?;
            Ok(json!({"ops":r.ops,"assumes":r.assumes,"boundSymbols":r.bound_symbols}))
        }
        "plugin/project_files" => {
            let g = SemanticGraph::new(decode::<Vec<SemanticNode>>(&p["nodes"])?);
            let modules = decode(&p["modules"])?;
            Ok(json!({"files":adapter.project_modules(&g,&modules)?}))
        }
        _ => Err(format!("Unknown method {method}")),
    }
}

fn serve_loop(adapter: &dyn Adapter) {
    let mut context = None;
    let mut pending = PendingParse::default();
    let mut staged = None;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        let mut reply = json!({"jsonrpc":"2.0","id":req["id"]});
        match dispatch(
            adapter,
            req["method"].as_str().unwrap_or_default(),
            &req["params"],
            &mut context,
            &mut pending,
            &mut staged,
        ) {
            Ok(v) => reply["result"] = v,
            Err(message) => reply["error"] = json!({"code":-32602,"message":message}),
        }
        if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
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
