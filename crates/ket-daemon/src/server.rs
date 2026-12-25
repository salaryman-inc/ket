mod descriptor;
mod http;
mod state;

pub use descriptor::DaemonClient;
pub use http::KetHttpDaemon;

use crate::workspace::KetWorkspaceServer;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn handle_json_rpc(
    req: &Value,
    tools: &[Value],
    call: impl FnOnce(&str, &Value) -> Result<Value, String>,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": { "name": "ket-rust", "version": "0.2.0" },
                "capabilities": { "tools": {} }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tools }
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
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|_| json!({ "jsonrpc": "2.0", "id": null, "method": "" }));
        let resp = handle_json_rpc(&req, &server.get_tool_definitions(), |name, args| {
            server.call_tool(name, args)
        });
        writeln!(
            stdout,
            "{}",
            serde_json::to_string(&resp).unwrap_or_default()
        )
        .map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}
