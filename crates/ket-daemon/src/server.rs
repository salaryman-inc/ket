pub(crate) mod changes;
mod descriptor;
mod drafts;
mod freshness;
mod http;
mod lifecycle;
mod mcp;
mod prompts;
mod resource_review;
pub(crate) mod resources;
mod state;
mod stdio;
mod ui;
mod upstream;

pub(crate) use state::{EventHub, EventRecord, EventScopeMetadata, Snapshot};

pub use descriptor::{
    DaemonClient, DaemonLensSpawnRequest, DaemonLensSpawnResponse, DaemonRemoteAuth,
    DaemonRemoteSyncRequest, DaemonRemoteSyncResponse, DaemonSignerCallback,
    DaemonSyncWorktreeRequest, DaemonSyncWorktreeResponse, DaemonWorkspaceContext,
    RemoteSignRequest, RemoteSignResponse,
};
pub use drafts::{
    list_stored_drafts, remove_stored_draft, sanitize_draft_arguments, McpDraftRecord,
    McpDraftStatus, McpDraftView, MCP_DRAFTS_SCHEMA_VERSION,
};
pub use http::KetHttpDaemon;
pub use lifecycle::{
    LifecycleClock, LifecycleEvaluation, ManualClock, MemoryPressureSignal, SystemClock,
    WorkspaceLifecyclePolicy, WorkspaceLifecycleReport, WorkspaceResidencyState, WorkspaceWakeHook,
    DEFAULT_MANAGED_IDLE_EXIT_SECS, DEFAULT_MANAGED_PRESSURE_IDLE_SECS,
    DEFAULT_MANAGED_WORKSPACE_UNLOAD_SECS, DEFAULT_MAX_UNLOAD_BACKOFF_SECS,
    DEFAULT_MCP_SESSION_GRACE_SECS, DEFAULT_MIN_RESIDENCY_SECS,
    DEFAULT_PRESSURE_UTILIZATION_THRESHOLD, DEFAULT_THRASH_WINDOW_SECS,
};
pub use stdio::ForegroundMcpSession;
pub(crate) use state::CallbackRemoteSyncSigner;

/// Toggle opt-in `x-ket-phase-timings` response header emission for in-process benchmarks.
pub fn set_bench_timings_enabled(enabled: bool) {
    mcp::set_bench_timings_enabled(enabled);
}

use crate::workspace::KetWorkspaceServer;
use crate::{HostedWorkspaceEngine, WorkspaceError};
use freshness::{
    attach_frontier_notice, format_frontier_notice, is_prepare_only_tool_call,
    response_allows_notice, SessionWatermark,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub(crate) fn handle_json_rpc(
    req: &Value,
    tools: &[Value],
    call: impl FnOnce(&str, &Value) -> Result<Value, String>,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "ping" => json!({"jsonrpc":"2.0","id":id,"result":{}}),
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": params["protocolVersion"].as_str().filter(|v| VERSIONS.contains(v)).unwrap_or(VERSIONS[0]),
                "serverInfo": { "name": "ket-rust", "version": "0.2.0" },
                "capabilities": {
                    "tools": {},
                    "resources": {"subscribe": true},
                    "prompts": {"listChanged": false},
                    "experimental": {
                        "ketCertRef": true,
                        "ketReconcile": true
                    }
                }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tools }
        }),
        "prompts/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": prompts::list()
        }),
        "prompts/get" => match prompts::get(&params) {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }),
            Err((code, message)) => {
                let typed = WorkspaceError::invalid_invocation(message);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": typed.to_json_rpc_error(i64::from(code))
                })
            }
        },
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call(name, &args) {
                Ok(val) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string(&val).unwrap_or_default() }],
                        "isError": val.get("ok").and_then(Value::as_bool) == Some(false)
                    }
                }),
                Err(err) => {
                    let typed = WorkspaceError::from_legacy_message(err);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": typed.to_json_rpc_error(-32000)
                    })
                }
            }
        }
        _ => {
            let typed = WorkspaceError::invalid_invocation(format!("Method not found: {method}"));
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": typed.to_json_rpc_error(-32601)
            })
        }
    }
}

/// Line-delimited JSON-RPC 2.0 MCP server over stdin/stdout running in hosted mode.
///
/// Enforces hosted workspace isolation on entry so caller private signing keys are never
/// retained or read by the stdio server.
pub fn serve_stdio(server: &mut KetWorkspaceServer) -> Result<(), String> {
    server.enter_hosted_mode();
    if server.has_caller_signing_keys() {
        return Err("Hosted stdio MCP server must not hold caller signing keys".into());
    }
    let (sender, receiver) = mpsc::sync_channel(16);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let stdout = io::stdout().lock();
    serve_stdio_with_channel(server, &receiver, stdout)
}

/// Run the line-delimited JSON-RPC 2.0 MCP stdio server backed by a [`HostedWorkspaceEngine`].
pub fn serve_stdio_hosted(engine: &mut HostedWorkspaceEngine) -> Result<(), String> {
    serve_stdio(engine.workspace_mut())
}

pub(crate) fn serve_stdio_with_channel<W: Write>(
    server: &mut KetWorkspaceServer,
    receiver: &mpsc::Receiver<io::Result<String>>,
    mut stdout: W,
) -> Result<(), String> {
    server.enter_hosted_mode();
    if server.has_caller_signing_keys() {
        return Err("Hosted stdio MCP server must not hold caller signing keys".into());
    }
    let mut subscriptions = resources::Subscriptions::new();
    let events = state::EventHub::new("local", ket_core::DEFAULT_EVENT_REPLAY_CAPACITY);
    let mut changes = events.subscribe_live();
    let mut previous = None;
    let mut last_watermark = SessionWatermark::from_workspace(server);
    let mut saw_tool_call = false;
    let timings_log = std::env::var_os("KET_BENCH_STDIO_TIMINGS_LOG").map(PathBuf::from);
    let mut emit = |value: &Value| {
        writeln!(stdout, "{value}")
            .and_then(|()| stdout.flush())
            .map_err(|e| e.to_string())
    };
    loop {
        match receiver.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                let line = line.map_err(|e| e.to_string())?;
                if line.trim().is_empty() {
                    continue;
                }
                let parse_start = Instant::now();
                let Ok(req) = serde_json::from_str::<Value>(&line) else {
                    emit(
                        &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
                    )?;
                    continue;
                };
                let parse_us = parse_start.elapsed().as_secs_f64() * 1e6;
                if req.get("id").is_none() {
                    continue;
                }
                let req_id = req.get("id").cloned().unwrap_or(Value::Null);
                let method = req["method"].as_str().unwrap_or_default();
                let mut req_timings = ket_core::PhaseTimings::default();
                req_timings.serialization_us += parse_us;
                let result = if method.starts_with("resources/") {
                    let lock_start = Instant::now();
                    let _lock = server.lock_current()?;
                    req_timings.queue_us += ket_core::PhaseTimings::elapsed_us(lock_start);
                    let snap_start = Instant::now();
                    let view = Snapshot::capture(server)?;
                    let snap_us = snap_start.elapsed().as_secs_f64() * 1e6;
                    req_timings.snapshot_publish_us += snap_us;
                    req_timings.storage_us += snap_us;
                    let before_io = view.graph.read_telemetry();
                    let result = resources::rpc(&view, Some(&events), &req, &mut subscriptions);
                    req_timings
                        .node_io
                        .add_assign(&view.graph.read_telemetry().delta_since(&before_io));
                    if previous.is_none() && !subscriptions.is_empty() {
                        previous = Some(view);
                    }
                    result
                } else if method == "tools/call"
                    && req["params"]["name"].as_str() == Some("ket_changes")
                {
                    let lock_start = Instant::now();
                    let _lock = server.lock_current()?;
                    req_timings.queue_us += ket_core::PhaseTimings::elapsed_us(lock_start);
                    let snap_start = Instant::now();
                    let view = Snapshot::capture(server)?;
                    let snap_us = snap_start.elapsed().as_secs_f64() * 1e6;
                    req_timings.snapshot_publish_us += snap_us;
                    req_timings.storage_us += snap_us;
                    if let Some(prev) = &previous {
                        if prev.revision != view.revision {
                            view.changes(prev, &events);
                        }
                    }
                    let before_io = view.graph.read_telemetry();
                    let resp = handle_json_rpc(&req, &server.get_tool_definitions(), |_, args| {
                        changes::execute_changes(&view, &events, args)
                    });
                    req_timings
                        .node_io
                        .add_assign(&view.graph.read_telemetry().delta_since(&before_io));
                    previous = Some(view);
                    resp
                } else if method == "initialize" {
                    if !saw_tool_call {
                        let _lock = server.lock_current()?;
                        last_watermark = SessionWatermark::from_workspace(server);
                    }
                    handle_json_rpc(&req, &server.get_tool_definitions(), |name, args| {
                        server.call_tool(name, args)
                    })
                } else if method == "tools/call" {
                    let prepare_only = is_prepare_only_tool_call(&req);
                    let pre_notice = if prepare_only {
                        None
                    } else {
                        saw_tool_call = true;
                        let lock_start = Instant::now();
                        let _lock = server.lock_current()?;
                        req_timings.queue_us += ket_core::PhaseTimings::elapsed_us(lock_start);
                        let pre_watermark = SessionWatermark::from_workspace(server);
                        if pre_watermark == last_watermark {
                            None
                        } else {
                            let req_args = &req["params"]["arguments"];
                            let policy_opt = if let Some(actor_id) = req_args["actorId"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                server
                                    .resolve_actor_authority_from_args(actor_id, req_args)
                                    .ok()
                                    .map(|(_, eff, _)| Some(eff.policy))
                            } else {
                                Some(None)
                            };
                            policy_opt.and_then(|pol| {
                                format_frontier_notice(
                                    &last_watermark,
                                    &pre_watermark,
                                    &server.repo.graph,
                                    &server.repo.active_superpositions,
                                    pol.as_ref(),
                                )
                            })
                        }
                    };
                    let mut resp =
                        handle_json_rpc(&req, &server.get_tool_definitions(), |name, args| {
                            server.call_tool(name, args)
                        });
                    req_timings.add_assign(&server.last_phase_timings);
                    if !prepare_only && response_allows_notice(&resp) {
                        last_watermark = SessionWatermark::from_workspace(server);
                        if let Some(notice) = pre_notice {
                            attach_frontier_notice(&mut resp, &notice);
                        }
                    }
                    resp
                } else {
                    handle_json_rpc(&req, &server.get_tool_definitions(), |name, args| {
                        server.call_tool(name, args)
                    })
                };
                let ser_start = Instant::now();
                emit(&result)?;
                req_timings.serialization_us += ket_core::PhaseTimings::elapsed_us(ser_start);
                if let Some(ref path) = timings_log {
                    if let Ok(mut file) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                    {
                        let _ = writeln!(file, "{}", json!({"id": req_id, "timings": req_timings}));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
        if subscriptions.is_empty() {
            previous = None;
            continue;
        }
        if let Some(view) = &mut previous {
            {
                let _lock = server.lock_current()?;
                if view.revision != server.revision_id()? {
                    let next = Snapshot::capture(server)?;
                    next.changes(view, &events);
                    *view = next;
                }
            }
            let mut pending = std::collections::BTreeSet::new();
            while let Ok(record) = changes.try_recv() {
                pending.extend(
                    subscriptions
                        .iter()
                        .filter(|uri| resources::affected_record(uri, &record, view)),
                );
            }
            for uri in pending {
                emit(&resources::updated(uri))?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{init_ket_workspace_in, sign_read_args, McpProfile};
    use ket_core::CausalPatch;
    use ket_crypto::{sign_patch, ActorKeyPair};
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn serve_stdio_enforces_hosted_mode_and_isolates_signing_keys() {
        let repo = tempfile::tempdir().unwrap();
        let key_home = tempfile::tempdir().unwrap();
        fs::write(
            repo.path().join("m.ts"),
            "export function add(x: number): number { return x + 1; }\n",
        )
        .unwrap();

        let (_, key_path, owner_key) =
            init_ket_workspace_in(repo.path(), "owner", Some(key_home.path())).unwrap();
        let leaked_ca = ActorKeyPair::generate("stdio-ca").unwrap();

        let mut ws = KetWorkspaceServer::new_with_key_home(
            repo.path(),
            None,
            McpProfile::Full,
            Some(key_home.path().to_path_buf()),
        )
        .unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let (enc_path, _) = ws.ensure_local_encryption_key(&owner_key).unwrap();
        ws.keys.keys.insert("owner".into(), owner_key.clone());
        ws.trusted_cas
            .insert(leaked_ca.actor_id.clone(), leaked_ca);
        assert!(!ws.is_hosted_mode());
        assert!(ws.has_caller_signing_keys());
        assert!(ws.local_signer().is_ok());

        let (tx, rx) = mpsc::sync_channel(16);
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        });
        let unsigned_land = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "actorId": "owner",
                    "symbol": "m::add",
                    "code": "export function add(x: number): number { return x + 2; }"
                }
            }
        });
        let prepare_land = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "actorId": "owner",
                    "symbol": "m::add",
                    "code": "export function add(x: number): number { return x + 3; }",
                    "prepareOnly": true
                }
            }
        });
        tx.send(Ok(init_req.to_string())).unwrap();
        tx.send(Ok(unsigned_land.to_string())).unwrap();
        tx.send(Ok(prepare_land.to_string())).unwrap();
        drop(tx);

        let mut output = Vec::new();
        serve_stdio_with_channel(&mut ws, &rx, &mut output).unwrap();

        assert!(ws.is_hosted_mode());
        assert!(!ws.has_caller_signing_keys());
        assert!(ws
            .local_signer()
            .unwrap_err()
            .contains("hosted workspace mode"));
        assert!(ws
            .signer_at(&key_path)
            .unwrap_err()
            .contains("hosted workspace mode"));
        assert!(ws
            .local_encryption_key()
            .unwrap_err()
            .contains("hosted workspace mode"));
        assert!(ws
            .encryption_key_at(&enc_path)
            .unwrap_err()
            .contains("hosted workspace mode"));

        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(responses.len(), 3, "{responses:?}");
        assert_eq!(responses[0]["id"], 1);
        let unsigned_payload: Value =
            serde_json::from_str(responses[1]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(unsigned_payload["ok"], false, "{unsigned_payload}");

        let prep_payload: Value =
            serde_json::from_str(responses[2]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(prep_payload["ok"], true, "{prep_payload}");
        let mut patch: CausalPatch =
            serde_json::from_value(prep_payload["unsignedPatch"].clone()).unwrap();
        let sig = sign_patch(&mut patch, &owner_key).unwrap();

        let (tx2, rx2) = mpsc::sync_channel(16);
        let signed_land = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "actorId": "owner",
                    "symbol": "m::add",
                    "code": "export function add(x: number): number { return x + 3; }",
                    "prepareOnly": false,
                    "clientSignature": sig
                }
            }
        });
        let signed_read = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "ket_read",
                "arguments": sign_read_args(&owner_key, json!({ "symbol": "m::add" }), None).unwrap()
            }
        });
        tx2.send(Ok(signed_land.to_string())).unwrap();
        tx2.send(Ok(signed_read.to_string())).unwrap();
        drop(tx2);

        let mut output2 = Vec::new();
        serve_stdio_with_channel(&mut ws, &rx2, &mut output2).unwrap();
        let responses2: Vec<Value> = String::from_utf8(output2)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(responses2.len(), 2, "{responses2:?}");
        let land_payload: Value =
            serde_json::from_str(responses2[0]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(land_payload["ok"], true, "{land_payload}");
        let read_payload: Value =
            serde_json::from_str(responses2[1]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(read_payload["ok"], true, "{read_payload}");
        assert!(read_payload["code"].as_str().unwrap().contains("x + 3"));
    }
}
