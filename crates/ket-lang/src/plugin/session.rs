use super::{ExternalPluginAdapter, SandboxPolicy, SandboxTelemetry};
use crate::sandbox::{spawn_sandboxed_interactive, SandboxedChild};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use ket_core::SemanticNode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write as _;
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

/// Hard ceiling for reassembling streamed projection pages so a misbehaving plugin
/// cannot exhaust host memory across `plugin/project_next` pages.
pub(crate) const MAX_STREAMED_PROJECTED_BYTES: usize = 32 * 1024 * 1024;

const MAX_STREAMED_PROJECT_PAGES: usize = 4096;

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

struct RawEmitChunk {
    idx: usize,
    paths: Vec<String>,
    pages: Vec<(u64, &'static str, String, Option<ParsePageResult>)>,
}

enum EmitInput {
    Cached {
        idx: usize,
        paths: Vec<String>,
        chunk_id: usize,
    },
    Inline {
        idx: usize,
        paths: Vec<String>,
        params_json: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParseIndexResult {
    indexed: Option<u64>,
    #[serde(default)]
    cached_chunk: Option<usize>,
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

/// Bubblewrap's --die-with-parent follows the launching Linux thread. Keep
/// that thread alive across request handoffs until the child has been dropped.
fn launch_owned<T: Send + 'static>(
    launch: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<(T, mpsc::Sender<()>), String> {
    let (ready, result) = mpsc::sync_channel(0);
    let (owner, released) = mpsc::channel();
    std::thread::Builder::new()
        .name("ket-worker-parent".into())
        .spawn(move || {
            if ready.send(launch()).is_ok() {
                let _ = released.recv();
            }
        })
        .map_err(|e| e.to_string())?;
    let child = result.recv().map_err(|e| e.to_string())??;
    Ok((child, owner))
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct StagedLaunch {
    staged_entry: std::path::PathBuf,
    program: String,
    args: Vec<String>,
}

fn spawn_interactive_child(
    cwd: &std::path::Path,
    program: &str,
    args: &[String],
    policy: &SandboxPolicy,
) -> Result<(SandboxedChild, Option<mpsc::Sender<()>>), String> {
    let cwd = cwd.to_owned();
    let program = program.to_owned();
    let args = args.to_vec();
    let launch_policy = policy.clone();
    let launch = move || {
        spawn_sandboxed_interactive(
            &program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            &cwd,
            &launch_policy,
        )
        .map_err(|e| e.to_string())
    };
    if cfg!(target_os = "linux") {
        let (child, owner) = launch_owned(launch)?;
        Ok((child, Some(owner)))
    } else {
        Ok((launch()?, None))
    }
}

#[derive(Debug)]
struct Worker {
    child: SandboxedChild,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    launcher: Option<mpsc::Sender<()>>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    scratch: tempfile::TempDir,
    #[cfg(target_os = "linux")]
    staged_launch: Option<StagedLaunch>,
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
            .filter(|w| &w.policy == policy && w.last.elapsed() < idle)
        {
            return Ok(old);
        }
        let t_spawn = Instant::now();
        let (scratch, staged_entry, program, args) = adapter.stage()?;
        let (child, launcher) = spawn_interactive_child(scratch.path(), &program, &args, policy)?;
        ket_core::startup_profile_span(
            "worker.spawn",
            t_spawn,
            &format!("lang={}", adapter.pin.id),
        );
        #[cfg(target_os = "linux")]
        let staged_launch = (std::path::Path::new(&program) == staged_entry.as_path()).then_some(
            StagedLaunch {
                staged_entry,
                program,
                args,
            },
        );
        #[cfg(not(target_os = "linux"))]
        let _ = staged_entry;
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
            launcher,
            child,
            scratch,
            #[cfg(target_os = "linux")]
            staged_launch,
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

    pub(super) fn invoke_typed<P: Serialize, T: DeserializeOwned>(
        &self,
        adapter: &ExternalPluginAdapter,
        method: &str,
        params: &P,
        policy: &SandboxPolicy,
    ) -> Result<(T, SandboxTelemetry), String> {
        let mut guard = self.0.lock().map_err(|e| e.to_string())?;
        let mut worker = self.take_or_spawn(&mut guard, adapter, policy)?;
        worker.sequence += 1;
        let mut buf = Vec::with_capacity(128);
        let _ = write!(
            buf,
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"{method}\",\"params\":",
            worker.sequence
        );
        serde_json::to_writer(&mut buf, params).map_err(|e| e.to_string())?;
        buf.push(b'}');
        let line = String::from_utf8(buf).map_err(|e| e.to_string())?;
        let result: T = worker.reply_typed_raw(line, method, policy, Instant::now())?;
        worker.last = Instant::now();
        let telemetry = worker.child.telemetry().clone();
        if !idle_timeout().is_zero()
            && !policy.bypass_verification_cache
            && !policy.has_redactions()
        {
            *guard = Some(worker);
        }
        Ok((result, telemetry))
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
            let tombstone_visible = |id: &str| {
                let Some((prefix, suffix)) = id.rsplit_once('_') else {
                    return false;
                };
                !prefix.is_empty()
                    && !id.starts_with("secret_")
                    && suffix.len() == 12
                    && suffix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
                let (mut added_tombstones, mut removed_tombstones) = prev.diff_tombstones(graph);
                added_tombstones.retain(|id| tombstone_visible(id));
                removed_tombstones.retain(|id| tombstone_visible(id));
                if !added_tombstones.is_empty() {
                    context["addTombstones"] = json!(added_tombstones);
                }
                if !removed_tombstones.is_empty() {
                    context["removeTombstones"] = json!(removed_tombstones);
                }
            } else {
                context["nodes"] = json!(graph
                    .nodes
                    .values()
                    .filter(|n| visible(n))
                    .collect::<Vec<_>>());
                if graph.has_tombstones() {
                    let tombstones: Vec<String> = graph
                        .tombstone_ids()
                        .into_iter()
                        .filter(|id| tombstone_visible(id))
                        .collect();
                    if !tombstones.is_empty() {
                        context["tombstones"] = json!(tombstones);
                    }
                }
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
        let project_targets = (method == "plugin/project_files").then(|| {
            if let Some(arr) = params["modules"].as_array() {
                arr.iter()
                    .map(|m| m.as_str().unwrap_or("<unknown>").to_owned())
                    .collect::<Vec<_>>()
            } else if let Some(arr) = params["files"].as_array() {
                arr.iter()
                    .map(|f| {
                        f["filePath"]
                            .as_str()
                            .or_else(|| f["module"].as_str())
                            .unwrap_or("<unknown>")
                            .to_owned()
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            }
        });
        let (mut result, first_len) =
            worker.reply_with_len(&request, policy, start).map_err(|err| {
                if let Some(paths) = file_paths.as_deref() {
                    annotate_file_error(err, paths)
                } else if let Some(targets) = project_targets.as_deref() {
                    annotate_project_error(err, targets)
                } else {
                    err
                }
            })?;
        if method == "plugin/parse_files" && needs_parse_reassembly(&result) {
            let paths = file_paths.as_deref().ok_or("Missing input files")?;
            let files = collect_parse_pages(&mut worker, result, paths, policy)?;
            result = json!({"files": files});
        } else if method == "plugin/project_files" && needs_project_reassembly(&result) {
            let targets = project_targets.as_deref().unwrap_or(&[]);
            let files =
                collect_project_pages(&mut worker, result, first_len, targets, policy, start)?;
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
        let t_spawn = Instant::now();
        let mut worker = self.take_or_spawn(&mut guard, adapter, policy)?;
        ket_core::startup_profile_span(
            &format!("worker.{}.spawn", adapter.pin.id),
            t_spawn,
            &format!("chunks={chunk_count}"),
        );

        let t_begin = Instant::now();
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
        ket_core::startup_profile_span(&format!("worker.{}.parse_begin", adapter.pin.id), t_begin, "");

        let t_index = Instant::now();
        let load_ref = &load_chunk;
        let mut cached_chunks: Vec<Option<(Vec<String>, usize)>> = vec![None; chunk_count];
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
                    .map_err(|_| "Staged parse index loader terminated unexpectedly".to_string())??;
                if paths.is_empty() {
                    cached_chunks[idx] = Some((Vec::new(), usize::MAX));
                    continue;
                }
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
                if let Some(cid) = reply.cached_chunk {
                    cached_chunks[idx] = Some((paths, cid));
                }
                worker.last = Instant::now();
            }
            Ok(())
        })?;
        ket_core::startup_profile_span(
            &format!("worker.{}.parse_index", adapter.pin.id),
            t_index,
            &format!("chunks={chunk_count}"),
        );

        let t_emit = Instant::now();
        std::thread::scope(|scope| -> Result<(), String> {
            let (load_tx, load_rx) = mpsc::sync_channel::<Result<EmitInput, String>>(4);
            let (raw_tx, raw_rx) = mpsc::sync_channel::<Result<RawEmitChunk, String>>(4);
            scope.spawn(move || {
                for (idx, cached) in cached_chunks.into_iter().enumerate() {
                    let res = match cached {
                        Some((paths, chunk_id)) => Ok(EmitInput::Cached {
                            idx,
                            paths,
                            chunk_id,
                        }),
                        None => load_ref(idx).map(|(paths, params_json)| EmitInput::Inline {
                            idx,
                            paths,
                            params_json,
                        }),
                    };
                    let is_err = res.is_err();
                    if load_tx.send(res).is_err() || is_err {
                        break;
                    }
                }
            });
            let worker_ref = &mut worker;
            scope.spawn(move || {
                for _ in 0..chunk_count {
                    let loaded = match load_rx.recv() {
                        Ok(Ok(v)) => v,
                        Ok(Err(e)) => {
                            let _ = raw_tx.send(Err(e));
                            return;
                        }
                        Err(_) => {
                            let _ = raw_tx.send(Err(
                                "Staged parse emit loader terminated unexpectedly".to_string(),
                            ));
                            return;
                        }
                    };
                    let (idx, paths, line_body) = match loaded {
                        EmitInput::Cached {
                            idx,
                            paths,
                            chunk_id,
                        } => {
                            if paths.is_empty() {
                                if raw_tx
                                    .send(Ok(RawEmitChunk {
                                        idx,
                                        paths,
                                        pages: Vec::new(),
                                    }))
                                    .is_err()
                                {
                                    return;
                                }
                                continue;
                            }
                            (idx, paths, format!("{{\"cachedChunk\":{chunk_id}}}"))
                        }
                        EmitInput::Inline {
                            idx,
                            paths,
                            params_json,
                        } => {
                            if paths.is_empty() {
                                if raw_tx
                                    .send(Ok(RawEmitChunk {
                                        idx,
                                        paths,
                                        pages: Vec::new(),
                                    }))
                                    .is_err()
                                {
                                    return;
                                }
                                continue;
                            }
                            (idx, paths, params_json)
                        }
                    };
                    let mut pages: Vec<(u64, &'static str, String, Option<ParsePageResult>)> =
                        Vec::new();
                    worker_ref.sequence += 1;
                    let mut seq = worker_ref.sequence;
                    let mut method: &'static str = "plugin/parse_emit";
                    let line = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{seq},\"method\":\"plugin/parse_emit\",\"params\":{line_body}}}"
                    );
                    let mut raw_res = worker_ref
                        .exchange_raw_line(line, policy, Instant::now())
                        .map_err(|err| annotate_file_error(err, &paths));
                    loop {
                        let raw = match raw_res {
                            Ok(r) => r,
                            Err(e) => {
                                let _ = raw_tx.send(Err(e));
                                return;
                            }
                        };
                        let trimmed = raw.trim_end();
                        let more = if trimmed.ends_with(",\"more\":true}}") {
                            pages.push((seq, method, raw, None));
                            true
                        } else if trimmed.ends_with(",\"more\":false}}") {
                            pages.push((seq, method, raw, None));
                            false
                        } else {
                            match decode_typed_envelope::<ParsePageResult>(
                                &raw, seq, method, policy,
                            )
                            .map_err(|err| annotate_file_error(err, &paths))
                            {
                                Ok(parsed) => {
                                    let has_more = parsed.more;
                                    pages.push((seq, method, String::new(), Some(parsed)));
                                    has_more
                                }
                                Err(e) => {
                                    let _ = raw_tx.send(Err(e));
                                    return;
                                }
                            }
                        };
                        worker_ref.last = Instant::now();
                        if !more {
                            break;
                        }
                        worker_ref.sequence += 1;
                        seq = worker_ref.sequence;
                        method = "plugin/parse_next";
                        let next = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{seq},\"method\":\"plugin/parse_next\",\"params\":{{}}}}"
                        );
                        raw_res = worker_ref
                            .exchange_raw_line(next, policy, Instant::now())
                            .map_err(|err| annotate_file_error(err, &paths));
                    }
                    if raw_tx.send(Ok(RawEmitChunk { idx, paths, pages })).is_err() {
                        return;
                    }
                }
            });

            for _ in 0..chunk_count {
                let raw_chunk = raw_rx
                    .recv()
                    .map_err(|_| "Staged parse emit I/O thread terminated unexpectedly".to_string())??;
                if raw_chunk.paths.is_empty() {
                    on_chunk_result(raw_chunk.idx, Vec::new())?;
                    continue;
                }
                let decoded_pages: Vec<ParsePageResult> = if raw_chunk.pages.len() >= 2 {
                    let decode_workers = std::thread::available_parallelism()
                        .map_or(1, std::num::NonZeroUsize::get)
                        .min(8)
                        .min(raw_chunk.pages.len());
                    let pages_slice = raw_chunk.pages.as_slice();
                    let paths_ref = raw_chunk.paths.as_slice();
                    let next_page = std::sync::atomic::AtomicUsize::new(0);
                    let worker_parts: Vec<Result<Vec<(usize, ParsePageResult)>, String>> =
                        std::thread::scope(|dscope| {
                            let next_ref = &next_page;
                            let mut handles = Vec::with_capacity(decode_workers);
                            for _ in 0..decode_workers {
                                handles.push(dscope.spawn(move || {
                                    let mut part = Vec::new();
                                    loop {
                                        let p_idx = next_ref
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        if p_idx >= pages_slice.len() {
                                            break;
                                        }
                                        let (seq, method, ref raw, ref pre) = pages_slice[p_idx];
                                        let decoded = if pre.is_some() {
                                            continue;
                                        } else {
                                            decode_typed_envelope::<ParsePageResult>(
                                                raw, seq, method, policy,
                                            )
                                            .map_err(|err| annotate_file_error(err, paths_ref))?
                                        };
                                        part.push((p_idx, decoded));
                                    }
                                    Ok::<_, String>(part)
                                }));
                            }
                            handles
                                .into_iter()
                                .map(|h| h.join().expect("parse page decoder panicked"))
                                .collect()
                        });
                    let mut ordered: Vec<Option<ParsePageResult>> = raw_chunk
                        .pages
                        .into_iter()
                        .map(|(_, _, _, pre)| pre)
                        .collect();
                    for part in worker_parts {
                        for (p_idx, page) in part? {
                            ordered[p_idx] = Some(page);
                        }
                    }
                    ordered.into_iter().flatten().collect()
                } else {
                    let mut out = Vec::with_capacity(raw_chunk.pages.len());
                    for (seq, method, raw, pre) in raw_chunk.pages {
                        let page = match pre {
                            Some(p) => p,
                            None => decode_typed_envelope::<ParsePageResult>(
                                &raw, seq, method, policy,
                            )
                            .map_err(|err| annotate_file_error(err, &raw_chunk.paths))?,
                        };
                        out.push(page);
                    }
                    out
                };
                let parsed = assemble_decoded_parse_pages(decoded_pages, &raw_chunk.paths)?;
                on_chunk_result(raw_chunk.idx, parsed)?;
            }
            Ok(())
        })?;
        ket_core::startup_profile_span(
            &format!("worker.{}.parse_emit", adapter.pin.id),
            t_emit,
            &format!("chunks={chunk_count}"),
        );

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

fn annotate_project_error(err: String, targets: &[String]) -> String {
    match targets {
        [only] if !err.contains(only.as_str()) => format!("{err} (module '{only}')"),
        [first, .., last] if !err.contains(first.as_str()) => format!(
            "{err} (batch of {} modules: '{first}' .. '{last}')",
            targets.len()
        ),
        _ => err,
    }
}

fn needs_project_reassembly(result: &Value) -> bool {
    result.get("fileChunk").is_some_and(|v| !v.is_null())
        || result
            .get("more")
            .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false))
}

fn collect_project_pages(
    worker: &mut Worker,
    mut result: Value,
    mut page_raw_len: usize,
    targets: &[String],
    policy: &SandboxPolicy,
    start: Instant,
) -> Result<Vec<Value>, String> {
    let max_files = targets.len();
    let mut files = Vec::new();
    let mut active_file: Option<Vec<u8>> = None;
    let mut total_streamed_bytes = 0usize;
    let mut pages = 0usize;

    loop {
        pages += 1;
        if pages > MAX_STREAMED_PROJECT_PAGES {
            return Err(annotate_project_error(
                format!(
                    "Oversized plugin response: projection exceeded {MAX_STREAMED_PROJECT_PAGES} continuation pages"
                ),
                targets,
            ));
        }
        let more = match result.get("more") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => {
                return Err(annotate_project_error(
                    "Invalid projection page: non-boolean more flag".into(),
                    targets,
                ));
            }
        };

        if let Some(chunk) = result.get("fileChunk").filter(|v| !v.is_null()) {
            if result
                .get("files")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
            {
                return Err(annotate_project_error(
                    "Invalid projection page: mixed fileChunk and files".into(),
                    targets,
                ));
            }
            if files.len() >= max_files {
                return Err(annotate_project_error(
                    "Invalid projection page: too many projected files".into(),
                    targets,
                ));
            }
            if chunk["encoding"].as_str() != Some("base64") {
                return Err(annotate_project_error(
                    "Invalid projection page: unsupported fileChunk encoding".into(),
                    targets,
                ));
            }
            let data = chunk["data"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    annotate_project_error("Invalid projection page: empty fileChunk".into(), targets)
                })?;
            let done = chunk["done"].as_bool().ok_or_else(|| {
                annotate_project_error(
                    "Invalid projection page: missing fileChunk done flag".into(),
                    targets,
                )
            })?;
            let decoded = BASE64_STANDARD.decode(data).map_err(|e| {
                annotate_project_error(
                    format!("Invalid projection page: malformed base64 fileChunk: {e}"),
                    targets,
                )
            })?;
            if decoded.is_empty() {
                return Err(annotate_project_error(
                    "Invalid projection page: empty decoded fileChunk".into(),
                    targets,
                ));
            }
            total_streamed_bytes = total_streamed_bytes.saturating_add(decoded.len());
            if total_streamed_bytes > MAX_STREAMED_PROJECTED_BYTES {
                return Err(annotate_project_error(
                    format!(
                        "Oversized plugin response: projected output exceeded {MAX_STREAMED_PROJECTED_BYTES}-byte streamed limit"
                    ),
                    targets,
                ));
            }
            let buf = active_file.get_or_insert_with(Vec::new);
            buf.extend_from_slice(&decoded);
            if done {
                let raw = active_file.take().expect("active file present");
                let file: Value = serde_json::from_slice(&raw).map_err(|e| {
                    annotate_project_error(
                        format!("Invalid projection page: malformed streamed projection JSON: {e}"),
                        targets,
                    )
                })?;
                if !file.is_object() {
                    return Err(annotate_project_error(
                        "Invalid projection page: streamed projection entry must be an object"
                            .into(),
                        targets,
                    ));
                }
                files.push(file);
            } else if !more {
                return Err(annotate_project_error(
                    "Invalid projection page: truncated streamed projection".into(),
                    targets,
                ));
            }
        } else {
            if active_file.is_some() {
                return Err(annotate_project_error(
                    "Invalid projection page: expected fileChunk continuation".into(),
                    targets,
                ));
            }
            let page = result["files"].as_array_mut().ok_or_else(|| {
                annotate_project_error("Invalid projection page".into(), targets)
            })?;
            if page.is_empty() {
                if files.is_empty() && !more {
                    break;
                }
                return Err(annotate_project_error(
                    "Invalid projection page: no forward progress".into(),
                    targets,
                ));
            }
            if files.len().saturating_add(page.len()) > max_files {
                return Err(annotate_project_error(
                    "Invalid projection page: too many projected files".into(),
                    targets,
                ));
            }
            total_streamed_bytes = total_streamed_bytes.saturating_add(page_raw_len);
            if total_streamed_bytes > MAX_STREAMED_PROJECTED_BYTES {
                return Err(annotate_project_error(
                    format!(
                        "Oversized plugin response: projected output exceeded {MAX_STREAMED_PROJECTED_BYTES}-byte streamed limit"
                    ),
                    targets,
                ));
            }
            files.append(page);
        }

        if !more {
            break;
        }
        worker.sequence += 1;
        let next = json!({
            "jsonrpc": "2.0",
            "id": worker.sequence,
            "method": "plugin/project_next",
            "params": {}
        });
        let (next_val, next_len) = worker
            .reply_with_len(&next, policy, start)
            .map_err(|err| annotate_project_error(err, targets))?;
        result = next_val;
        page_raw_len = next_len;
    }

    if active_file.is_some() {
        return Err(annotate_project_error(
            "Invalid projection page: truncated streamed projection".into(),
            targets,
        ));
    }
    Ok(files)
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

fn decode_typed_envelope<T: DeserializeOwned>(
    response: &str,
    expected_seq: u64,
    method: &str,
    policy: &SandboxPolicy,
) -> Result<T, String> {
    let envelope: RpcTypedEnvelope<T> =
        serde_json::from_str(response).map_err(|e| e.to_string())?;
    if envelope.jsonrpc != "2.0"
        || envelope.id != Some(expected_seq)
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

fn assemble_decoded_parse_pages(
    pages: Vec<ParsePageResult>,
    file_paths: &[String],
) -> Result<Vec<Vec<SemanticNode>>, String> {
    let expected = file_paths.len();
    let Some(first) = pages.first() else {
        return Err("Invalid parse page: empty page sequence".into());
    };
    let indexed = first.node_chunk.is_some()
        || first
            .files
            .as_ref()
            .and_then(|arr| arr.first())
            .and_then(|entry| entry.file_index)
            .is_some();

    if indexed {
        let mut assembled: Vec<Vec<SemanticNode>> = vec![Vec::new(); expected];
        let mut completed: Vec<bool> = vec![false; expected];
        let mut cursor = 0usize;
        let mut active_node: Option<(usize, Vec<u8>)> = None;
        let page_count = pages.len();

        for (page_idx, result) in pages.into_iter().enumerate() {
            let more = result.more;
            let is_last_page = page_idx + 1 == page_count;
            if more == is_last_page {
                return Err("Invalid parse page: mismatched pagination continuation flag".into());
            }
            if let Some(chunk) = result.node_chunk {
                if result.files.as_ref().is_some_and(|arr| !arr.is_empty()) {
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
    let page_count = pages.len();
    for (page_idx, result) in pages.into_iter().enumerate() {
        let is_last_page = page_idx + 1 == page_count;
        if result.more == is_last_page {
            return Err("Invalid parse page: mismatched pagination continuation flag".into());
        }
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
    }
    if files.len() != expected {
        return Err("Invalid parse page length".into());
    }
    Ok(files)
}

impl Worker {
    fn exchange_raw_line(
        &mut self,
        line: String,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<String, String> {
        let redact = |err: String| {
            if policy.has_redactions() {
                policy.redaction_registry().redact_text(&err)
            } else {
                err
            }
        };
        #[cfg(target_os = "linux")]
        let response = if self.sequence == 1 && self.staged_launch.is_some() {
            let mut retry_idx = 0usize;
            loop {
                let remaining = policy.timeout.saturating_sub(start.elapsed());
                match self.child.exchange(line.clone(), remaining) {
                    Ok(response) => {
                        self.staged_launch = None;
                        break response;
                    }
                    Err(err) => {
                        let should_retry = self.staged_launch.as_ref().is_some_and(|launch| {
                            self.child.exited_with_linux_etxtbsy(&launch.staged_entry)
                        });
                        if !should_retry {
                            self.staged_launch = None;
                            return Err(redact(err));
                        }
                        let Some(&delay_ms) =
                            crate::sandbox::LINUX_ETXTBSY_BACKOFFS_MS.get(retry_idx)
                        else {
                            self.staged_launch = None;
                            return Err(redact(err));
                        };
                        retry_idx += 1;
                        let remaining = policy.timeout.saturating_sub(start.elapsed());
                        if remaining.is_zero() {
                            self.staged_launch = None;
                            return Err(redact(err));
                        }
                        std::thread::sleep(Duration::from_millis(delay_ms).min(remaining));
                        let remaining = policy.timeout.saturating_sub(start.elapsed());
                        if remaining.is_zero() {
                            self.staged_launch = None;
                            return Err(redact(err));
                        }
                        let Some(launch) = self.staged_launch.as_ref() else {
                            return Err(redact(err));
                        };
                        let respawn_policy = SandboxPolicy {
                            timeout: remaining,
                            ..policy.clone()
                        };
                        self.child.kill();
                        self.launcher = None;
                        let (child, launcher) = spawn_interactive_child(
                            self.scratch.path(),
                            &launch.program,
                            &launch.args,
                            &respawn_policy,
                        )
                        .map_err(redact)?;
                        self.child = child;
                        self.launcher = launcher;
                    }
                }
            }
        } else {
            self.staged_launch = None;
            self.child
                .exchange(line, policy.timeout.saturating_sub(start.elapsed()))
                .map_err(redact)?
        };
        #[cfg(not(target_os = "linux"))]
        let response = self
            .child
            .exchange(line, policy.timeout.saturating_sub(start.elapsed()))
            .map_err(redact)?;
        if response.len() > policy.max_output_bytes {
            return Err(format!(
                "Oversized plugin response ({} bytes > {} byte limit)",
                response.len(),
                policy.max_output_bytes
            ));
        }
        Ok(response)
    }

    fn reply_typed_raw<T: DeserializeOwned>(
        &mut self,
        line: String,
        method: &str,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<T, String> {
        let response = self.exchange_raw_line(line, policy, start)?;
        decode_typed_envelope(&response, self.sequence, method, policy)
    }

    fn reply(
        &mut self,
        request: &Value,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<Value, String> {
        self.reply_with_len(request, policy, start)
            .map(|(value, _)| value)
    }

    fn reply_with_len(
        &mut self,
        request: &Value,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<(Value, usize), String> {
        let line = request.to_string();
        let response = self.exchange_raw_line(line, policy, start)?;
        let response_len = response.len();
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
        let result = envelope
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| "Missing plugin result".to_string())?;
        Ok((result, response_len))
    }
}

#[cfg(test)]
mod tests {
    use super::{launch_owned, mpsc, Duration};

    #[test]
    fn worker_parent_survives_request_handoff_until_retirement() {
        let (exit, exited) = mpsc::channel();
        let owner = std::thread::spawn(move || {
            thread_local! {
                static EXIT: std::cell::OnceCell<mpsc::Sender<()>> = const { std::cell::OnceCell::new() };
            }
            let ((), owner) = launch_owned(move || {
                EXIT.with(|slot| slot.set(exit).unwrap());
                Ok(())
            })
            .unwrap();
            owner
        })
        .join()
        .unwrap();
        assert_eq!(exited.try_recv(), Err(mpsc::TryRecvError::Empty));
        drop(owner);
        assert_eq!(
            exited.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_interactive_worker_recovers_from_transient_etxtbsy_once_before_execution() {
        use super::{spawn_interactive_child, StagedLaunch, Worker};
        use crate::sandbox::{write_staged_executable, SandboxPolicy};
        use std::fs::OpenOptions;
        use std::time::Instant;

        let echo_script = b"#!/bin/sh\nwhile IFS= read -r line; do printf '%s\\n' \"$line\"; done\n";
        let scratch = tempfile::tempdir().unwrap();
        let staged = scratch.path().join("ket-lang-echo");
        write_staged_executable(&staged, echo_script, 0o700).unwrap();
        let program = staged.to_string_lossy().into_owned();
        let policy = SandboxPolicy::for_timeout(Duration::from_secs(5));

        let transient_writer = OpenOptions::new().write(true).open(&staged).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            drop(transient_writer);
        });
        let (child, launcher) =
            spawn_interactive_child(scratch.path(), &program, &[], &policy).unwrap();
        let mut worker = Worker {
            child,
            launcher,
            scratch,
            staged_launch: Some(StagedLaunch {
                staged_entry: staged,
                program,
                args: Vec::new(),
            }),
            policy: policy.clone(),
            last: Instant::now(),
            sequence: 1,
            bind_graph: None,
        };
        let reply = worker
            .exchange_raw_line(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}".into(),
                &policy,
                Instant::now(),
            )
            .expect("fresh interactive worker should recover from transient launcher ETXTBSY");
        releaser.join().unwrap();
        assert_eq!(
            reply.trim(),
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}"
        );
        assert!(
            worker.staged_launch.is_none(),
            "staged launch retry state must clear as soon as the worker responds"
        );
    }
}
