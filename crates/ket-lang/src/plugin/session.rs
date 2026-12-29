use super::{ExternalPluginAdapter, SandboxPolicy, SandboxTelemetry};
use crate::sandbox::{spawn_sandboxed_interactive, SandboxBackend, SandboxedChild};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(60);

/// Hard ceiling for reassembling a single chunked declaration so a misbehaving plugin
/// cannot exhaust host memory across `plugin/parse_next` pages.
pub(crate) const MAX_STREAMED_NODE_BYTES: usize = 32 * 1024 * 1024;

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
    fn take_or_spawn(
        &self,
        guard: &mut Option<Worker>,
        adapter: &ExternalPluginAdapter,
        policy: &SandboxPolicy,
    ) -> Result<Worker, String> {
        if let Some(old) = guard
            .take()
            .filter(|w| &w.policy == policy && w.last.elapsed() < IDLE && w.launcher.alive())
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
                let mut wait = IDLE;
                loop {
                    std::thread::sleep(wait);
                    let Some(slot) = weak.upgrade() else { break };
                    let Ok(mut guard) = slot.lock() else { break };
                    let Some(worker) = guard.as_ref() else {
                        wait = IDLE;
                        continue;
                    };
                    wait = IDLE.saturating_sub(worker.last.elapsed());
                    if wait.is_zero() {
                        guard.take();
                        wait = IDLE;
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
        if !policy.bypass_verification_cache && !policy.has_redactions() {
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
        mut load_chunk: FLoad,
        mut on_chunk_result: FOut,
    ) -> Result<SandboxTelemetry, String>
    where
        FLoad: FnMut(usize) -> Result<(Vec<String>, Vec<Value>), String>,
        FOut: FnMut(usize, Vec<Value>) -> Result<(), String>,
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

        for idx in 0..chunk_count {
            let (paths, files) = load_chunk(idx)?;
            worker.sequence += 1;
            let req = json!({
                "jsonrpc": "2.0",
                "id": worker.sequence,
                "method": "plugin/parse_index",
                "params": {"files": files}
            });
            let reply = worker
                .reply(&req, policy, Instant::now())
                .map_err(|err| annotate_file_error(err, &paths))?;
            if reply["indexed"].as_u64() != Some(paths.len() as u64) {
                return Err(annotate_file_error(
                    "Invalid plugin/parse_index response length".into(),
                    &paths,
                ));
            }
            worker.last = Instant::now();
        }

        for idx in 0..chunk_count {
            let (paths, files) = load_chunk(idx)?;
            worker.sequence += 1;
            let req = json!({
                "jsonrpc": "2.0",
                "id": worker.sequence,
                "method": "plugin/parse_emit",
                "params": {"files": files}
            });
            let first = worker
                .reply(&req, policy, Instant::now())
                .map_err(|err| annotate_file_error(err, &paths))?;
            let parsed = collect_parse_pages(&mut worker, first, &paths, policy)?;
            worker.last = Instant::now();
            on_chunk_result(idx, parsed)?;
        }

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
        if !policy.bypass_verification_cache && !policy.has_redactions() {
            *guard = Some(worker);
        }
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

impl Worker {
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
