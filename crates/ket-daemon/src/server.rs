use crate::workspace::KetWorkspaceServer;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};

fn handle_json_rpc(server: &mut KetWorkspaceServer, req: &Value) -> Value {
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
            "result": { "tools": server.get_tool_definitions() }
        }),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match server.call_tool(name, &args) {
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
        let resp = handle_json_rpc(server, &req);
        writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap_or_default())
            .map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Shared multi-agent HTTP + SSE + JSON-RPC daemon (`ket serve-http`).
#[derive(Debug)]
pub struct KetHttpDaemon {
    pub addr: String,
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl KetHttpDaemon {
    pub fn start(workspace: Arc<Mutex<KetWorkspaceServer>>, port: u16) -> Result<Self, String> {
        let server =
            Server::http(format!("127.0.0.1:{port}")).map_err(|e| format!("HTTP bind failed: {e}"))?;
        let actual_addr = server.server_addr().to_ip().map_or_else(
            || format!("http://127.0.0.1:{port}"),
            |a| format!("http://{a}"),
        );

        let stop_flag = Arc::new(AtomicBool::new(false));
        let flag_clone = stop_flag.clone();

        let handle = thread::spawn(move || {
            while !flag_clone.load(Ordering::Relaxed) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(50)) else {
                    continue;
                };
                let url = req.url().to_string();
                let method = req.method().clone();

                match (method, url.as_str()) {
                    (Method::Post, "/rpc") => {
                        let mut body = String::new();
                        let mut r = req;
                        let _ = r.as_reader().read_to_string(&mut body);
                        let req_json: Value = serde_json::from_str(&body)
                            .unwrap_or_else(|_| json!({ "jsonrpc": "2.0", "id": null, "method": "" }));
                        let resp_json = {
                            let mut ws = workspace.lock().unwrap();
                            handle_json_rpc(&mut ws, &req_json)
                        };
                        let resp = Response::from_string(
                            serde_json::to_string(&resp_json).unwrap_or_default(),
                        )
                        .with_header(
                            Header::from_bytes("Content-Type", "application/json").unwrap(),
                        );
                        let _ = r.respond(resp);
                    }
                    (Method::Post, "/api/preview/deployment") => {
                        let mut body = String::new();
                        let mut r = req;
                        let _ = r.as_reader().read_to_string(&mut body);
                        let payload: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
                        let res = {
                            let mut ws = workspace.lock().unwrap();
                            ws.call_tool("ket_preview_set_deployment", &payload)
                                .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
                        };
                        let resp = Response::from_string(
                            serde_json::to_string(&res).unwrap_or_default(),
                        )
                        .with_header(
                            Header::from_bytes("Content-Type", "application/json").unwrap(),
                        );
                        let _ = r.respond(resp);
                    }
                    (Method::Get, "/api/snapshot") => {
                        let snap = {
                            let mut ws = workspace.lock().unwrap();
                            let status = ws.call_tool("ket_status", &json!({})).unwrap_or_default();
                            let envs = ws.call_tool("ket_envs", &json!({})).unwrap_or_default();
                            json!({ "status": status, "envs": envs })
                        };
                        let resp = Response::from_string(
                            serde_json::to_string(&snap).unwrap_or_default(),
                        )
                        .with_header(
                            Header::from_bytes("Content-Type", "application/json").unwrap(),
                        );
                        let _ = req.respond(resp);
                    }
                    (Method::Get, "/events") => {
                        let sse = {
                            let mut ws = workspace.lock().unwrap();
                            let _ = ws.with_snapshot(|_| Ok(()));
                            format!(
                                "event: connected\ndata: {{\"frontier\":\"{}\"}}\n\n{}",
                                ws.repo.frontier_id(),
                                ws.sse_events.join("")
                            )
                        };
                        let resp = Response::from_string(sse).with_header(
                            Header::from_bytes("Content-Type", "text/event-stream").unwrap(),
                        );
                        let _ = req.respond(resp);
                    }
                    (Method::Get, "/") => {
                        let html = {
                            let ws = workspace.lock().unwrap();
                            format!(
                                "<!doctype html><html><head><meta charset=\"utf-8\"><title>ket daemon (Rust)</title></head><body style=\"font-family:system-ui;background:#0b0e14;color:#e6edf7;padding:24px\"><h1>ket Frontier Daemon (Rust v0.2.0)</h1><p>Frontier: <strong>{}</strong> | Nodes: <strong>{}</strong> | Previews: <strong>{}</strong></p><p>Endpoints: <code>POST /rpc</code>, <code>GET /api/snapshot</code>, <code>POST /api/preview/deployment</code>, <code>GET /events</code></p></body></html>",
                                ws.repo.frontier_id(),
                                ws.repo.graph.nodes.len(),
                                ws.envs.previews.len()
                            )
                        };
                        let resp = Response::from_string(html)
                            .with_header(Header::from_bytes("Content-Type", "text/html").unwrap());
                        let _ = req.respond(resp);
                    }
                    _ => {
                        let _ = req.respond(Response::from_string("Not Found").with_status_code(404));
                    }
                }
            }
        });

        Ok(Self {
            addr: actual_addr,
            stop_flag,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for KetHttpDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}
