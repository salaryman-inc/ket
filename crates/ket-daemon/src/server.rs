mod descriptor;
mod http;
mod mcp;
mod resources;
mod state;
mod ui;

pub use descriptor::DaemonClient;
pub use http::KetHttpDaemon;

use crate::workspace::KetWorkspaceServer;
use serde_json::{json, Value};
use state::Snapshot;
use std::io::{self, BufRead, Write};
use std::sync::mpsc;
use std::time::Duration;

const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

fn tool_schema(mut tool: Value) -> Value {
    let mut schema = json!({"type":"object","properties":{}});
    if matches!(
        tool["name"].as_str(),
        Some(
            "ket_read"
                | "ket_check"
                | "ket_edit"
                | "ket_land"
                | "ket_resolve"
                | "ket_resolve_superposition"
        )
    ) {
        schema["properties"] = json!({
            "nodeId":{"type":"string"}, "symbol":{"type":"string"}, "actorId":{"type":"string"},
            "module":{"type":"string"}, "language":{"type":"string"},
            "code":{"type":"string"}, "intent":{"type":"string"}, "rationale":{"type":"string"},
            "baseFrontier":{"type":"string"}, "goalId":{"type":"string"}
        });
        if tool["name"] != "ket_read" {
            schema["required"] = json!(["code"]);
        }
    }
    tool["inputSchema"] = schema;
    tool
}

fn handle_json_rpc(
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
                "capabilities": { "tools": {}, "resources": {"subscribe":true} }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tools.iter().cloned().map(tool_schema).collect::<Vec<_>>() }
        }),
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
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": err }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    }
}

/// Line-delimited JSON-RPC 2.0 MCP server over stdin/stdout.
pub fn serve_stdio(server: &mut KetWorkspaceServer) -> Result<(), String> {
    let (sender, receiver) = mpsc::sync_channel(16);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut subscriptions = resources::Subscriptions::new();
    let (events, mut changes) = tokio::sync::broadcast::channel(state::EVENT_CAPACITY);
    let mut previous = None;
    let mut stdout = io::stdout().lock();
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
                let Ok(req) = serde_json::from_str::<Value>(&line) else {
                    emit(
                        &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
                    )?;
                    continue;
                };
                if req.get("id").is_none() {
                    continue;
                }
                let result = if req["method"]
                    .as_str()
                    .is_some_and(|m| m.starts_with("resources/"))
                {
                    let _lock = server.lock_current()?;
                    let view = Snapshot::capture(server)?;
                    let result = resources::rpc(&view, &req, &mut subscriptions);
                    if previous.is_none() && !subscriptions.is_empty() {
                        previous = Some(view);
                    }
                    result
                } else {
                    handle_json_rpc(&req, &server.get_tool_definitions(), |name, args| {
                        server.call_tool(name, args)
                    })
                };
                emit(&result)?;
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
            while let Ok((event, _)) = changes.try_recv() {
                pending.extend(
                    subscriptions
                        .iter()
                        .filter(|uri| resources::affected(uri, event)),
                );
            }
            for uri in pending {
                emit(&resources::updated(uri))?;
            }
        }
    }
}
