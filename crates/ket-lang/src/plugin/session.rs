use super::{ExternalPluginAdapter, SandboxPolicy, SandboxTelemetry};
use crate::sandbox::{spawn_sandboxed_interactive, SandboxBackend, SandboxedChild};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use ket_core::SemanticNode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const DEFAULT_IDLE_SECS: u64 = 10;

fn idle_timeout() -> Duration {
    std::env::var("KET_WORKER_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or_else(
            || Duration::from_secs(DEFAULT_IDLE_SECS),
            Duration::from_secs,
        )
}

/// Hard ceiling for reassembling a single chunked declaration so a misbehaving plugin
/// cannot exhaust host memory across `plugin/parse_next` pages.
pub(crate) const MAX_STREAMED_NODE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StagedFilePayload<'a> {
    pub(super) file_path: &'a str,
    pub(super) module: &'a str,
    pub(super) source: &'a str,
}

#[derive(Serialize)]
struct ParseFilesParams<'a> {
    files: &'a [StagedFilePayload<'a>],
}

#[derive(Deserialize)]
struct RpcErrorPayload {
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: serde::Deserialize<'de>"))]
struct RpcTypedEnvelope<T> {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    error: Option<RpcErrorPayload>,
    #[serde(default)]
    result: Option<T>,
}

#[derive(Deserialize)]
struct ParseIndexResult {
    indexed: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeChunkPayload {
    file_index: Option<u64>,
    encoding: Option<String>,
    data: Option<String>,
    done: Option<bool>,
    file_complete: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParsePageFile {
    #[serde(default)]
    file_index: Option<u64>,
    #[serde(default)]
    complete: Option<bool>,
    #[serde(default)]
    nodes: Option<Vec<SemanticNode>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParsePageResult {
    #[serde(default)]
    files: Option<Vec<ParsePageFile>>,
    #[serde(default)]
    node_chunk: Option<NodeChunkPayload>,
    #[serde(default)]
    more: bool,
}

pub(super) fn serialize_staged_chunk_params(
    entries: &[(String, String)],
    sources: &[String],
) -> Result<String, String> {
    let mut payloads = Vec::with_capacity(entries.len());
    for ((rel, module), source) in entries.iter().zip(sources.iter()) {
        payloads.push(StagedFilePayload {
            file_path: rel.as_str(),
            module: module.as_str(),
            source: source.as_str(),
        });
    }
    serde_json::to_string(&ParseFilesParams { files: &payloads }).map_err(|e| e.to_string())
}

thread_local! {
    static LAUNCHER: Arc<()> = Arc::new(());
}

/// Bubblewrap's --die-with-parent follows the launching Linux thread, even
/// when the process-wide adapter survives a daemon runtime shutdown.
#[derive(Debug)]
struct Launcher(Option<std::sync::Weak<()>>);

impl Launcher {
    fn capture(backend: &str) -> Self {
        Self(
            (backend == SandboxBackend::LinuxBubblewrap.as_str())
                .then(|| LAUNCHER.with(Arc::downgrade)),
        )
    }

    fn alive(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(|owner| owner.strong_count() != 0)
    }
}

#[derive(Debug)]
struct Worker {
    launcher: Launcher,
    child: SandboxedChild,
    _scratch: tempfile::TempDir,
    policy: SandboxPolicy,
    last: Instant,
    sequence: u64,
    bind_graph: Option<ket_core::SemanticGraph>,
}

#[derive(Debug, Default)]
pub(super) struct Session(Arc<Mutex<Option<Worker>>>, OnceLock<()>);

impl Session {
    pub(super) fn retire_if_idle(&self) -> bool {
        let Ok(mut guard) = self.0.try_lock() else {
            return false;
        };
        guard.take().is_some()
    }

    pub(super) fn has_live_worker(&self) -> bool {
        self.0
            .try_lock()
            .map_or(true, |guard| guard.is_some())
    }

    fn take_or_spawn(
        &self,
        guard: &mut Option<Worker>,
        adapter: &ExternalPluginAdapter,
        policy: &SandboxPolicy,
    ) -> Result<Worker, String> {
        let idle = idle_timeout();
        if let Some(old) = guard
            .take()
            .filter(|w| &w.policy == policy && w.last.elapsed() < idle && w.launcher.alive())
        {
            return Ok(old);
        }
        let (scratch, program, args) = adapter.stage()?;
        let child = spawn_sandboxed_interactive(
            &program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            scratch.path(),
            policy,
        )
        .map_err(|e| e.to_string())?;
        self.1.get_or_init(|| {
            let weak = Arc::downgrade(&self.0);
            std::thread::spawn(move || {
                let mut wait = idle_timeout().max(Duration::from_millis(250));
                loop {
                    std::thread::sleep(wait);
                    let Some(slot) = weak.upgrade() else { break };
                    let Ok(mut guard) = slot.lock() else { break };
                    let idle = idle_timeout();
                    let Some(worker) = guard.as_ref() else {
                        wait = idle.max(Duration::from_millis(250));
                        continue;
                    };
                    wait = idle.saturating_sub(worker.last.elapsed());
                    if wait.is_zero() {
                        guard.take();
                        wait = idle.max(Duration::from_millis(250));
                    }
                }
            });
        });
        Ok(Worker {
            launcher: Launcher::capture(&child.telemetry().backend),
            child,
            _scratch: scratch,
            policy: policy.clone(),
            last: Instant::now(),
            sequence: 0,
            bind_graph: None,
        })
    }

    pub(super) fn invoke(
        &self,
        adapter: &ExternalPluginAdapter,
        method: &str,
        params: &Value,
        policy: &SandboxPolicy,
    ) -> Result<(Value, SandboxTelemetry), String> {
        self.exchange(adapter, method, params, policy, None)
    }

    pub(super) fn exchange(
        &self,
        adapter: &ExternalPluginAdapter,
        method: &str,
        params: &Value,
        policy: &SandboxPolicy,
        graph: Option<&ket_core::SemanticGraph>,
    ) -> Result<(Value, SandboxTelemetry), String> {
        let mut guard = self.0.lock().map_err(|e| e.to_string())?;
        let mut worker = self.take_or_spawn(&mut guard, adapter, policy)?;
        worker.sequence += 1;
        let mut request =
            json!({"jsonrpc":"2.0","id":worker.sequence,"method":method,"params":params});
        if let Some(graph) = graph {
            let context = &mut request["params"];
            let visible = |n: &ket_core::SemanticNode| {
                (n.language == adapter.pin.id || n.kind.is_polyglot_resource())
                    && !n.kind.is_secret()
                    && !n.is_opaque_scope()
            };
            if let Some(prev) = &worker.bind_graph {
                let changed = prev.diff_node_ids(graph);
                let mut updated = Vec::new();
                let mut removed = Vec::new();
                for id in changed {
                    if let Some(n) = graph.get_node(&id).filter(|n| visible(n)) {
                        updated.push(n);
                    } else if prev.get_node(&id).is_some_and(visible) {
                        removed.push(id);
                    }
                }
                context["upsert"] = json!(updated);
                context["remove"] = json!(removed);
            } else {
                context["nodes"] = json!(graph
                    .nodes
                    .values()
                    .filter(|n| visible(n))
                    .collect::<Vec<_>>());
            }
            worker.bind_graph = Some(graph.clone());
        }
        let start = Instant::now();
        let file_paths = (method == "plugin/parse_files").then(|| {
            params["files"].as_array().map_or_default(|arr| {
                arr.iter()
                    .map(|f| f["filePath"].as_str().unwrap_or("<unknown>").to_owned())
                    .collect::<Vec<_>>()
            })
        });
        let mut result = worker.reply(&request, policy, start).map_err(|err| {
            if let Some(paths) = file_paths.as_deref() {
                annotate_file_error(err, paths)
            } else {
                err
            }
        })?;
        if method == "plugin/parse_files" && needs_parse_reassembly(&result) {
            let paths = file_paths.as_deref().ok_or("Missing input files")?;
            let files = collect_parse_pages(&mut worker, result, paths, policy)?;
            result = json!({"files": files});
        }
        worker.last = Instant::now();
        let telemetry = worker.child.telemetry().clone();
        if !idle_timeout().is_zero() && !policy.bypass_verification_cache && !policy.has_redactions()
        {
            *guard = Some(worker);
        }
        Ok((result, telemetry))
    }

    pub(super) fn parse_staged<FLoad, FOut>(
        &self,
        adapter: &ExternalPluginAdapter,
        config: &Value,
        policy: &SandboxPolicy,
        chunk_count: usize,
        load_chunk: FLoad,
        mut on_chunk_result: FOut,
    ) -> Result<SandboxTelemetry, String>
    where
        FLoad: Fn(usize) -> Result<(Vec<String>, String), String> + Sync,
        FOut: FnMut(usize, Vec<Vec<SemanticNode>>) -> Result<(), String>,
    {
        let mut guard = self.0.lock().map_err(|e| e.to_string())?;
        let mut worker = self.take_or_spawn(&mut guard, adapter, policy)?;

        worker.sequence += 1;
        let begin = json!({
            "jsonrpc": "2.0",
            "id": worker.sequence,
            "method": "plugin/parse_begin",
            "params": {
                "config": config,
                "maxOutputBytes": policy.max_output_bytes,
            }
        });
        let _ = worker.reply(&begin, policy, Instant::now())?;
        worker.last = Instant::now();

        let load_ref = &load_chunk;
        std::thread::scope(|scope| -> Result<(), String> {
            let (tx, rx) = mpsc::sync_channel::<Result<(Vec<String>, String), String>>(2);
            scope.spawn(move || {
                for idx in 0..chunk_count {
                    let res = load_ref(idx);
                    let is_err = res.is_err();
                    if tx.send(res).is_err() || is_err {
                        break;
                    }
                }
            });
            for _ in 0..chunk_count {
                let (paths, params_json) = rx
                    .recv()
                    .map_err(|_| "Staged parse index loader terminated unexpectedly".to_string())??;
                worker.sequence += 1;
                let line = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"plugin/parse_index\",\"params\":{params_json}}}",
                    worker.sequence
                );
                let reply: ParseIndexResult = worker
                    .reply_typed_raw(line, "plugin/parse_index", policy, Instant::now())
                    .map_err(|err| annotate_file_error(err, &paths))?;
                if reply.indexed != Some(paths.len() as u64) {
                    return Err(annotate_file_error(
                        "Invalid plugin/parse_index response length".into(),
                        &paths,
                    ));
                }
                worker.last = Instant::now();
            }
            Ok(())
        })?;

        std::thread::scope(|scope| -> Result<(), String> {
            let (tx, rx) = mpsc::sync_channel::<Result<(usize, Vec<String>, String), String>>(2);
            scope.spawn(move || {
                for idx in 0..chunk_count {
                    let res = load_ref(idx).map(|(paths, params_json)| (idx, paths, params_json));
                    let is_err = res.is_err();
                    if tx.send(res).is_err() || is_err {
                        break;
                    }
                }
            });
            for _ in 0..chunk_count {
                let (idx, paths, params_json) = rx
                    .recv()
                    .map_err(|_| "Staged parse emit loader terminated unexpectedly".to_string())??;
                worker.sequence += 1;
                let line = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"plugin/parse_emit\",\"params\":{params_json}}}",
                    worker.sequence
                );
                let first: ParsePageResult = worker
                    .reply_typed_raw(line, "plugin/parse_emit", policy, Instant::now())
                    .map_err(|err| annotate_file_error(err, &paths))?;
                let parsed = collect_parse_pages_typed(&mut worker, first, &paths, policy)?;
                worker.last = Instant::now();
                on_chunk_result(idx, parsed)?;
            }
            Ok(())
        })?;

        worker.sequence += 1;
        let finish = json!({
            "jsonrpc": "2.0",
            "id": worker.sequence,
            "method": "plugin/parse_finish",
            "params": {}
        });
        let _ = worker.reply(&finish, policy, Instant::now())?;
        worker.last = Instant::now();

        let telemetry = worker.child.telemetry().clone();
        drop(worker);
        Ok(telemetry)
    }
}

fn annotate_file_error(err: String, paths: &[String]) -> String {
    match paths {
        [only] if !err.contains(only.as_str()) => format!("{err} (file '{only}')"),
        [first, .., last] if !err.contains(first.as_str()) => {
            format!("{err} (batch of {} files: '{first}' .. '{last}')", paths.len())
        }
        _ => err,
    }
}

fn needs_parse_reassembly(result: &Value) -> bool {
    result["more"] == true
        || result.get("nodeChunk").is_some_and(|v| !v.is_null())
        || result["files"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|entry| entry.get("fileIndex"))
            .is_some()
}

fn is_indexed_page(result: &Value) -> bool {
    result.get("nodeChunk").is_some_and(|v| !v.is_null())
        || result["files"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|entry| entry.get("fileIndex"))
            .is_some()
}

fn collect_parse_pages(
    worker: &mut Worker,
    mut result: Value,
    file_paths: &[String],
    policy: &SandboxPolicy,
) -> Result<Vec<Value>, String> {
    let expected = file_paths.len();
    if is_indexed_page(&result) {
        let mut assembled: Vec<Vec<Value>> = vec![Vec::new(); expected];
        let mut completed: Vec<bool> = vec![false; expected];
        let mut cursor = 0usize;
        let mut active_node: Option<(usize, Vec<u8>)> = None;

        loop {
            let more = result["more"] == true;
            if let Some(chunk) = result.get("nodeChunk").filter(|v| !v.is_null()) {
                if result
                    .get("files")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| !arr.is_empty())
                {
                    return Err("Invalid parse page: mixed nodeChunk and files".into());
                }
                let file_idx = chunk["fileIndex"]
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or("Invalid parse page: missing nodeChunk fileIndex")?;
                if file_idx >= expected || file_idx < cursor || completed[file_idx] {
                    return Err("Invalid parse page: out-of-order nodeChunk fileIndex".into());
                }
                if chunk["encoding"].as_str() != Some("base64") {
                    return Err(format!(
                        "Invalid parse page: unsupported nodeChunk encoding for '{}'",
                        file_paths[file_idx]
                    ));
                }
                let data = chunk["data"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "Invalid parse page: empty nodeChunk for '{}'",
                            file_paths[file_idx]
                        )
                    })?;
                let done = chunk["done"]
                    .as_bool()
                    .ok_or("Invalid parse page: missing nodeChunk done flag")?;
                let file_complete = chunk["fileComplete"]
                    .as_bool()
                    .ok_or("Invalid parse page: missing nodeChunk fileComplete flag")?;
                let decoded = BASE64_STANDARD.decode(data).map_err(|e| {
                    format!(
                        "Invalid parse page: malformed base64 nodeChunk for '{}': {e}",
                        file_paths[file_idx]
                    )
                })?;
                let buf = if let Some((active_idx, buf)) = active_node.as_mut() {
                    if *active_idx != file_idx {
                        return Err("Invalid parse page: mismatched nodeChunk fileIndex".into());
                    }
                    buf
                } else {
                    active_node = Some((file_idx, Vec::new()));
                    &mut active_node.as_mut().expect("active node initialized").1
                };
                if buf.len().saturating_add(decoded.len()) > MAX_STREAMED_NODE_BYTES {
                    return Err(format!(
                        "Oversized plugin response: declaration in '{}' exceeded {MAX_STREAMED_NODE_BYTES}-byte streamed limit",
                        file_paths[file_idx]
                    ));
                }
                buf.extend_from_slice(&decoded);
                if done {
                    let (_, raw) = active_node.take().expect("active node present");
                    let node: Value = serde_json::from_slice(&raw).map_err(|e| {
                        format!(
                            "Invalid parse page: malformed streamed declaration JSON for '{}': {e}",
                            file_paths[file_idx]
                        )
                    })?;
                    assembled[file_idx].push(node);
                    if file_complete {
                        completed[file_idx] = true;
                        cursor = file_idx + 1;
                    } else {
                        if !more {
                            return Err(format!(
                                "Invalid parse page: incomplete file '{}' after streamed declaration",
                                file_paths[file_idx]
                            ));
                        }
                        cursor = file_idx;
                    }
                } else {
                    if file_complete || !more {
                        return Err(format!(
                            "Invalid parse page: truncated streamed declaration for '{}'",
                            file_paths[file_idx]
                        ));
                    }
                    cursor = file_idx;
                }
            } else {
                if active_node.is_some() {
                    return Err("Invalid parse page: expected nodeChunk continuation".into());
                }
                let entries = result["files"]
                    .as_array_mut()
                    .ok_or("Invalid parse page")?;
                if entries.is_empty() {
                    if expected == 0 && !more {
                        break;
                    }
                    return Err("Invalid parse page length".into());
                }
                let last_pos = entries.len() - 1;
                let mut made_progress = false;
                for (pos, entry) in entries.iter_mut().enumerate() {
                    let file_idx = entry["fileIndex"]
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or("Invalid parse page: missing fileIndex")?;
                    if file_idx >= expected || file_idx < cursor || completed[file_idx] {
                        return Err("Invalid parse page: out-of-order fileIndex".into());
                    }
                    let complete = entry["complete"]
                        .as_bool()
                        .ok_or("Invalid parse page: missing complete flag")?;
                    let page_nodes = entry["nodes"]
                        .as_array_mut()
                        .ok_or("Invalid parse page: missing nodes array")?;
                    if !page_nodes.is_empty() || complete {
                        made_progress = true;
                    }
                    assembled[file_idx].append(page_nodes);
                    if complete {
                        completed[file_idx] = true;
                        cursor = file_idx + 1;
                    } else {
                        if pos != last_pos || !more {
                            return Err(format!(
                                "Invalid parse page: incomplete file '{}' not at page boundary",
                                file_paths[file_idx]
                            ));
                        }
                        cursor = file_idx;
                    }
                }
                if !made_progress {
                    return Err("Invalid parse page: no forward progress".into());
                }
            }
            if !more {
                break;
            }
            worker.sequence += 1;
            let next = json!({"jsonrpc":"2.0","id":worker.sequence,"method":"plugin/parse_next","params":{}});
            result = worker
                .reply(&next, policy, Instant::now())
                .map_err(|err| annotate_file_error(err, file_paths))?;
        }

        if active_node.is_some() {
            return Err("Invalid parse page: truncated streamed declaration".into());
        }
        if let Some(missing) = completed.iter().position(|done| !*done) {
            return Err(format!(
                "Incomplete parse response: missing file '{}'",
                file_paths[missing]
            ));
        }
        return Ok(assembled
            .into_iter()
            .map(|nodes| json!({"nodes": nodes}))
            .collect());
    }

    let mut files = Vec::new();
    loop {
        let page = result["files"].as_array_mut().ok_or("Invalid parse page")?;
        if page.is_empty() || page.len() > expected.saturating_sub(files.len()) {
            return Err("Invalid parse page length".into());
        }
        files.append(page);
        if result["more"] != true {
            break;
        }
        worker.sequence += 1;
        let next = json!({"jsonrpc":"2.0","id":worker.sequence,"method":"plugin/parse_next","params":{}});
        result = worker
            .reply(&next, policy, Instant::now())
            .map_err(|err| annotate_file_error(err, file_paths))?;
    }
    if files.len() != expected {
        return Err("Invalid parse page length".into());
    }
    Ok(files)
}

fn is_indexed_page_typed(result: &ParsePageResult) -> bool {
    result.node_chunk.is_some()
        || result
            .files
            .as_ref()
            .and_then(|arr| arr.first())
            .and_then(|entry| entry.file_index)
            .is_some()
}

fn collect_parse_pages_typed(
    worker: &mut Worker,
    mut result: ParsePageResult,
    file_paths: &[String],
    policy: &SandboxPolicy,
) -> Result<Vec<Vec<SemanticNode>>, String> {
    let expected = file_paths.len();
    if is_indexed_page_typed(&result) {
        let mut assembled: Vec<Vec<SemanticNode>> = vec![Vec::new(); expected];
        let mut completed: Vec<bool> = vec![false; expected];
        let mut cursor = 0usize;
        let mut active_node: Option<(usize, Vec<u8>)> = None;

        loop {
            let more = result.more;
            if let Some(chunk) = result.node_chunk {
                if result
                    .files
                    .as_ref()
                    .is_some_and(|arr| !arr.is_empty())
                {
                    return Err("Invalid parse page: mixed nodeChunk and files".into());
                }
                let file_idx = chunk
                    .file_index
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or("Invalid parse page: missing nodeChunk fileIndex")?;
                if file_idx >= expected || file_idx < cursor || completed[file_idx] {
                    return Err("Invalid parse page: out-of-order nodeChunk fileIndex".into());
                }
                if chunk.encoding.as_deref() != Some("base64") {
                    return Err(format!(
                        "Invalid parse page: unsupported nodeChunk encoding for '{}'",
                        file_paths[file_idx]
                    ));
                }
                let data = chunk
                    .data
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "Invalid parse page: empty nodeChunk for '{}'",
                            file_paths[file_idx]
                        )
                    })?;
                let done = chunk
                    .done
                    .ok_or("Invalid parse page: missing nodeChunk done flag")?;
                let file_complete = chunk
                    .file_complete
                    .ok_or("Invalid parse page: missing nodeChunk fileComplete flag")?;
                let decoded = BASE64_STANDARD.decode(data).map_err(|e| {
                    format!(
                        "Invalid parse page: malformed base64 nodeChunk for '{}': {e}",
                        file_paths[file_idx]
                    )
                })?;
                let buf = if let Some((active_idx, buf)) = active_node.as_mut() {
                    if *active_idx != file_idx {
                        return Err("Invalid parse page: mismatched nodeChunk fileIndex".into());
                    }
                    buf
                } else {
                    active_node = Some((file_idx, Vec::new()));
                    &mut active_node.as_mut().expect("active node initialized").1
                };
                if buf.len().saturating_add(decoded.len()) > MAX_STREAMED_NODE_BYTES {
                    return Err(format!(
                        "Oversized plugin response: declaration in '{}' exceeded {MAX_STREAMED_NODE_BYTES}-byte streamed limit",
                        file_paths[file_idx]
                    ));
                }
                buf.extend_from_slice(&decoded);
                if done {
                    let (_, raw) = active_node.take().expect("active node present");
                    let node: SemanticNode = serde_json::from_slice(&raw).map_err(|e| {
                        format!(
                            "Invalid parse page: malformed streamed declaration JSON for '{}': {e}",
                            file_paths[file_idx]
                        )
                    })?;
                    assembled[file_idx].push(node);
                    if file_complete {
                        completed[file_idx] = true;
                        cursor = file_idx + 1;
                    } else {
                        if !more {
                            return Err(format!(
                                "Invalid parse page: incomplete file '{}' after streamed declaration",
                                file_paths[file_idx]
                            ));
                        }
                        cursor = file_idx;
                    }
                } else {
                    if file_complete || !more {
                        return Err(format!(
                            "Invalid parse page: truncated streamed declaration for '{}'",
                            file_paths[file_idx]
                        ));
                    }
                    cursor = file_idx;
                }
            } else {
                if active_node.is_some() {
                    return Err("Invalid parse page: expected nodeChunk continuation".into());
                }
                let entries = result.files.ok_or("Invalid parse page")?;
                if entries.is_empty() {
                    if expected == 0 && !more {
                        break;
                    }
                    return Err("Invalid parse page length".into());
                }
                let last_pos = entries.len() - 1;
                let mut made_progress = false;
                for (pos, entry) in entries.into_iter().enumerate() {
                    let file_idx = entry
                        .file_index
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or("Invalid parse page: missing fileIndex")?;
                    if file_idx >= expected || file_idx < cursor || completed[file_idx] {
                        return Err("Invalid parse page: out-of-order fileIndex".into());
                    }
                    let complete = entry
                        .complete
                        .ok_or("Invalid parse page: missing complete flag")?;
                    let mut page_nodes = entry
                        .nodes
                        .ok_or("Invalid parse page: missing nodes array")?;
                    if !page_nodes.is_empty() || complete {
                        made_progress = true;
                    }
                    if assembled[file_idx].is_empty() {
                        assembled[file_idx] = page_nodes;
                    } else {
                        assembled[file_idx].append(&mut page_nodes);
                    }
                    if complete {
                        completed[file_idx] = true;
                        cursor = file_idx + 1;
                    } else {
                        if pos != last_pos || !more {
                            return Err(format!(
                                "Invalid parse page: incomplete file '{}' not at page boundary",
                                file_paths[file_idx]
                            ));
                        }
                        cursor = file_idx;
                    }
                }
                if !made_progress {
                    return Err("Invalid parse page: no forward progress".into());
                }
            }
            if !more {
                break;
            }
            worker.sequence += 1;
            let next = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"plugin/parse_next\",\"params\":{{}}}}",
                worker.sequence
            );
            result = worker
                .reply_typed_raw(next, "plugin/parse_next", policy, Instant::now())
                .map_err(|err| annotate_file_error(err, file_paths))?;
        }

        if active_node.is_some() {
            return Err("Invalid parse page: truncated streamed declaration".into());
        }
        if let Some(missing) = completed.iter().position(|done| !*done) {
            return Err(format!(
                "Incomplete parse response: missing file '{}'",
                file_paths[missing]
            ));
        }
        return Ok(assembled);
    }

    let mut files: Vec<Vec<SemanticNode>> = Vec::with_capacity(expected);
    loop {
        let page = result.files.ok_or("Invalid parse page")?;
        if page.is_empty() || page.len() > expected.saturating_sub(files.len()) {
            return Err("Invalid parse page length".into());
        }
        for entry in page {
            let nodes = entry
                .nodes
                .ok_or("Invalid parse page: missing nodes array")?;
            files.push(nodes);
        }
        if !result.more {
            break;
        }
        worker.sequence += 1;
        let next = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"plugin/parse_next\",\"params\":{{}}}}",
            worker.sequence
        );
        result = worker
            .reply_typed_raw(next, "plugin/parse_next", policy, Instant::now())
            .map_err(|err| annotate_file_error(err, file_paths))?;
    }
    if files.len() != expected {
        return Err("Invalid parse page length".into());
    }
    Ok(files)
}

impl Worker {
    fn reply_typed_raw<T: DeserializeOwned>(
        &mut self,
        line: String,
        method: &str,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<T, String> {
        let response = self
            .child
            .exchange(line, policy.timeout.saturating_sub(start.elapsed()))
            .map_err(|err| {
                if policy.has_redactions() {
                    policy.redaction_registry().redact_text(&err)
                } else {
                    err
                }
            })?;
        if response.len() > policy.max_output_bytes {
            return Err(format!(
                "Oversized plugin response ({} bytes > {} byte limit)",
                response.len(),
                policy.max_output_bytes
            ));
        }
        let envelope: RpcTypedEnvelope<T> =
            serde_json::from_str(&response).map_err(|e| e.to_string())?;
        if envelope.jsonrpc != "2.0"
            || envelope.id != Some(self.sequence)
            || envelope.error.is_some()
        {
            let detail: String = envelope
                .error
                .as_ref()
                .and_then(|err| err.message.as_deref())
                .unwrap_or("invalid envelope")
                .chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect();
            let detail = if policy.has_redactions() {
                policy.redaction_registry().redact_text(&detail)
            } else {
                detail
            };
            return Err(format!(
                "Invalid or rejected plugin response for \"{method}\": {detail}"
            ));
        }
        envelope.result.ok_or_else(|| "Missing plugin result".into())
    }

    fn reply(
        &mut self,
        request: &Value,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<Value, String> {
        let line = request.to_string();
        let response = self
            .child
            .exchange(line, policy.timeout.saturating_sub(start.elapsed()))
            .map_err(|err| {
                if policy.has_redactions() {
                    policy.redaction_registry().redact_text(&err)
                } else {
                    err
                }
            })?;
        if response.len() > policy.max_output_bytes {
            return Err(format!(
                "Oversized plugin response ({} bytes > {} byte limit)",
                response.len(),
                policy.max_output_bytes
            ));
        }
        let mut envelope: Value = serde_json::from_str(&response).map_err(|e| e.to_string())?;
        if envelope["jsonrpc"] != "2.0"
            || envelope["id"] != self.sequence
            || !envelope["error"].is_null()
        {
            let method = &request["method"];
            let detail: String = envelope["error"]["message"]
                .as_str()
                .unwrap_or("invalid envelope")
                .chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect();
            let detail = if policy.has_redactions() {
                policy.redaction_registry().redact_text(&detail)
            } else {
                detail
            };
            return Err(format!(
                "Invalid or rejected plugin response for {method}: {detail}"
            ));
        }
        envelope
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| "Missing plugin result".into())
    }
}

#[cfg(test)]
mod tests {
    use super::{Launcher, SandboxBackend};

    #[test]
    fn bubblewrap_session_expires_with_its_launching_thread() {
        let (bound, independent) = std::thread::spawn(|| {
            let bound = Launcher::capture(SandboxBackend::LinuxBubblewrap.as_str());
            assert!(bound.alive());
            (bound, Launcher::capture("other"))
        })
        .join()
        .unwrap();
        assert!(!bound.alive());
        assert!(independent.alive());
    }
}
