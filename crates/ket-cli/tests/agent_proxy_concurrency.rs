//! Integration tests for Issue #301: bounded concurrent MCP reads through `ket agent-proxy`.

use ket_crypto::{issue_signed_cert, sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn ket(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ket"));
    command
        .current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("home"))
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_PROXY_SERIALIZED");
    command
}

fn run_cli(root: &Path, args: &[&str]) {
    let out = ket(root).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ConcurrentPeer {
    _child: ChildGuard,
    stdin: Option<ChildStdin>,
    incoming: Receiver<Value>,
}

impl ConcurrentPeer {
    fn spawn(root: &Path, args: &[&str], token: Option<&str>) -> Self {
        let mut cmd = ket(root);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(tok) = token {
            cmd.env("KET_DAEMON_TOKEN", tok);
        }
        let mut child = ChildGuard(cmd.spawn().unwrap());
        let stdin = child.0.stdin.take();
        let stdout = child.0.stdout.take().unwrap();
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let parsed: Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("corrupted JSON-RPC line framing ({e}): {line:?}"));
                if tx.send(parsed).is_err() {
                    break;
                }
            }
        });
        Self {
            _child: child,
            stdin,
            incoming,
        }
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    fn send_raw_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn initialize(&mut self) {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": "init-0",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "clientInfo": { "name": "concurrency-test", "version": "1" },
                "capabilities": {}
            }
        }));
        let resp = self.recv_response_for(&json!("init-0"), Duration::from_secs(15));
        assert!(resp["error"].is_null(), "initialize failed: {resp}");
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    }

    fn recv_next(&self, timeout: Duration) -> Option<Value> {
        self.incoming.recv_timeout(timeout).ok()
    }

    fn recv_response_for(&self, id: &Value, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            let msg = self
                .incoming
                .recv_timeout(rem)
                .unwrap_or_else(|_| panic!("timed out waiting for response id={id}"));
            if msg.get("id") == Some(id) {
                return msg;
            }
        }
    }

    fn collect_messages(
        &self,
        expected_response_ids: usize,
        timeout: Duration,
    ) -> (Vec<Value>, Vec<Value>) {
        let deadline = Instant::now() + timeout;
        let mut responses = Vec::new();
        let mut notifications = Vec::new();
        while responses.len() < expected_response_ids {
            let rem = deadline.saturating_duration_since(Instant::now());
            let msg = self.incoming.recv_timeout(rem).unwrap_or_else(|_| {
                panic!(
                    "timed out waiting for {} responses (got {} responses, {} notifications)",
                    expected_response_ids,
                    responses.len(),
                    notifications.len()
                )
            });
            if msg.get("id").is_some() && !msg["id"].is_null() {
                responses.push(msg);
            } else if msg.get("method").is_some() {
                notifications.push(msg);
            } else {
                responses.push(msg);
            }
        }
        (responses, notifications)
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }
}

fn tool_payload(resp: &Value) -> Value {
    assert!(resp["error"].is_null(), "unexpected RPC error: {resp}");
    serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn read_http_req(
    reader: &mut BufReader<TcpStream>,
) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some((request_line, headers, body))
}

struct Gate {
    open: Mutex<bool>,
    cvar: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cvar.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let guard = self.open.lock().unwrap();
        let (guard, _) = self
            .cvar
            .wait_timeout_while(guard, timeout, |open| !*open)
            .unwrap();
        *guard
    }
}

struct MockMcpServer {
    addr: String,
    token: String,
    shutdown: Arc<AtomicBool>,
    deleted_sessions: Arc<AtomicUsize>,
    cancelled_ids: Arc<Mutex<Vec<Value>>>,
    seen_request_ids: Arc<Mutex<Vec<Value>>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for MockMcpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr.trim_start_matches("http://"));
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

enum MockPostReply {
    Json(Value),
    SseFrames(Vec<Value>),
}

impl MockMcpServer {
    fn start(
        handler: impl Fn(Value, Arc<AtomicBool>) -> MockPostReply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let token = "mock-concurrency-token".to_owned();
        let shutdown = Arc::new(AtomicBool::new(false));
        let deleted_sessions = Arc::new(AtomicUsize::new(0));
        let cancelled_ids = Arc::new(Mutex::new(Vec::new()));
        let seen_request_ids = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);

        let stop_bg = Arc::clone(&shutdown);
        let del_bg = Arc::clone(&deleted_sessions);
        let cancel_bg = Arc::clone(&cancelled_ids);
        let seen_bg = Arc::clone(&seen_request_ids);
        let token_bg = token.clone();
        let handle = thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let stop_c = Arc::clone(&stop_bg);
                        let del_c = Arc::clone(&del_bg);
                        let cancel_c = Arc::clone(&cancel_bg);
                        let seen_c = Arc::clone(&seen_bg);
                        let h_c = Arc::clone(&handler);
                        let tok_c = token_bg.clone();
                        conns.push(thread::spawn(move || {
                            let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                            let mut reader = BufReader::new(sock.try_clone().unwrap());
                            loop {
                                if stop_c.load(Ordering::SeqCst) {
                                    return;
                                }
                                let Some((req_line, headers, body)) = read_http_req(&mut reader)
                                else {
                                    return;
                                };
                                if headers.get("authorization").map(String::as_str)
                                    != Some(format!("Bearer {tok_c}").as_str())
                                {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                    return;
                                }
                                if req_line.starts_with("GET /mcp") {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                                    );
                                    let _ = sock.flush();
                                    while !stop_c.load(Ordering::SeqCst)
                                        && del_c.load(Ordering::SeqCst) == 0
                                    {
                                        thread::sleep(Duration::from_millis(20));
                                    }
                                    return;
                                }
                                if req_line.starts_with("DELETE /mcp") {
                                    del_c.fetch_add(1, Ordering::SeqCst);
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                    let _ = sock.flush();
                                    return;
                                }
                                if req_line.starts_with("POST /mcp") {
                                    let rpc: Value = serde_json::from_slice(&body).unwrap();
                                    if rpc.get("id").is_none() {
                                        if rpc["method"] == "notifications/cancelled" {
                                            cancel_c
                                                .lock()
                                                .unwrap()
                                                .push(rpc["params"]["requestId"].clone());
                                        }
                                        let _ = sock.write_all(
                                            b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                                        );
                                        let _ = sock.flush();
                                        continue;
                                    }
                                    if rpc["method"] == "initialize" {
                                        let resp_body = json!({
                                            "jsonrpc": "2.0",
                                            "id": rpc["id"],
                                            "result": {
                                                "protocolVersion": "2025-06-18",
                                                "capabilities": { "resources": { "subscribe": true } },
                                                "serverInfo": { "name": "mock-mcp", "version": "1" }
                                            }
                                        })
                                        .to_string();
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-mock-1\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                            resp_body.len(),
                                            resp_body
                                        );
                                        let _ = sock.write_all(resp.as_bytes());
                                        let _ = sock.flush();
                                        continue;
                                    }
                                    seen_c.lock().unwrap().push(rpc["id"].clone());
                                    match h_c(rpc, Arc::clone(&stop_c)) {
                                        MockPostReply::Json(reply) => {
                                            let resp_body = reply.to_string();
                                            let resp = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                                resp_body.len(),
                                                resp_body
                                            );
                                            if sock.write_all(resp.as_bytes()).is_err()
                                                || sock.flush().is_err()
                                            {
                                                return;
                                            }
                                        }
                                        MockPostReply::SseFrames(frames) => {
                                            let mut sse = String::new();
                                            for frame in frames {
                                                sse.push_str("data: ");
                                                sse.push_str(&frame.to_string());
                                                sse.push_str("\n\n");
                                            }
                                            let resp = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                                sse.len(),
                                                sse
                                            );
                                            let _ = sock.write_all(resp.as_bytes());
                                            let _ = sock.flush();
                                            return;
                                        }
                                    }
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for c in conns {
                let _ = c.join();
            }
        });
        Self {
            addr: format!("http://127.0.0.1:{port}"),
            token,
            shutdown,
            deleted_sessions,
            cancelled_ids,
            seen_request_ids,
            thread: Some(handle),
        }
    }
}

fn write_test_actor_creds(dir: &Path, actor: &str) -> (PathBuf, PathBuf) {
    let ca = ActorKeyPair::generate("mock-ca").unwrap();
    let kp = ActorKeyPair::generate(actor).unwrap();
    let cert = issue_signed_cert(
        &ca,
        format!("cert-{actor}-1"),
        actor,
        &kp.public_key_b64,
        0,
        u64::MAX,
        vec!["*".into()],
    )
    .unwrap();
    let key_path = dir.join(format!("{actor}.key"));
    let cert_path = dir.join(format!("{actor}.cert"));
    fs::write(&key_path, serde_json::to_vec(&kp).unwrap()).unwrap();
    fs::write(&cert_path, serde_json::to_vec(&cert).unwrap()).unwrap();
    (key_path, cert_path)
}

#[test]
fn delayed_first_read_allows_second_independent_read_first_and_serialized_fallback_orders() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().join("work");
    fs::create_dir(&cwd).unwrap();
    let (key_path, cert_path) = write_test_actor_creds(dir.path(), "alice");

    let gate = Gate::new();
    let gate_srv = Arc::clone(&gate);
    let server = MockMcpServer::start(move |req, _stop| {
        let id = req["id"].clone();
        if id == json!(1) {
            let tok = req
                .pointer("/params/_meta/progressToken")
                .cloned()
                .unwrap_or_else(|| json!("slow-tok"));
            gate_srv.wait_timeout(Duration::from_secs(5));
            return MockPostReply::SseFrames(vec![
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progressToken": tok, "progress": 1, "total": 2, "message": "reading" }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progressToken": tok, "progress": 2, "total": 2, "message": "done" }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": json!({"ok":true,"symbol":"slow"}).to_string() }],
                        "isError": false
                    }
                }),
            ]);
        }
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": json!({"ok":true,"symbol":"fast"}).to_string() }],
                "isError": false
            }
        }))
    });

    let key_s = key_path.to_string_lossy().into_owned();
    let cert_s = cert_path.to_string_lossy().into_owned();
    let mut peer = ConcurrentPeer::spawn(
        &cwd,
        &[
            "agent-proxy",
            "--daemon",
            &server.addr,
            "--key",
            &key_s,
            "--cert",
            &cert_s,
            "--max-concurrent-reads",
            "4",
        ],
        Some(&server.token),
    );
    peer.initialize();

    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_read",
            "arguments": { "symbol": "m::slow" },
            "_meta": { "progressToken": "prog-slow-1" }
        }
    }));
    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": "fast-2",
        "method": "tools/call",
        "params": {
            "name": "ket_read",
            "arguments": { "symbol": "m::fast" }
        }
    }));

    let fast_first = peer
        .recv_next(Duration::from_secs(5))
        .expect("fast second read must finish before delayed first read is released");
    assert_eq!(fast_first["id"], "fast-2");
    assert_eq!(tool_payload(&fast_first)["symbol"], "fast");

    gate.release();
    let (rest_resps, notifs) = peer.collect_messages(1, Duration::from_secs(5));
    assert_eq!(rest_resps[0]["id"], 1);
    assert_eq!(tool_payload(&rest_resps[0])["symbol"], "slow");
    let progress_events: Vec<&Value> = notifs
        .iter()
        .filter(|n| n["method"] == "notifications/progress")
        .collect();
    assert_eq!(progress_events.len(), 2, "progress events: {notifs:?}");
    assert_eq!(progress_events[0]["params"]["progressToken"], "prog-slow-1");
    assert_eq!(progress_events[1]["params"]["progress"], 2);
    peer.close_stdin();

    let ser_server = MockMcpServer::start(move |req, _stop| {
        let id = req["id"].clone();
        if id == json!(1) {
            thread::sleep(Duration::from_millis(80));
        }
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": json!({"ok":true,"id":id}).to_string() }],
                "isError": false
            }
        }))
    });
    let mut ser_peer = ConcurrentPeer::spawn(
        &cwd,
        &[
            "agent-proxy",
            "--daemon",
            &ser_server.addr,
            "--key",
            &key_s,
            "--cert",
            &cert_s,
            "--serialized",
        ],
        Some(&ser_server.token),
    );
    ser_peer.initialize();
    ser_peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "m::slow" } }
    }));
    ser_peer.send(&json!({
        "jsonrpc": "2.0",
        "id": "fast-2",
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "m::fast" } }
    }));
    let (ser_resps, _) = ser_peer.collect_messages(2, Duration::from_secs(5));
    assert_eq!(ser_resps[0]["id"], 1);
    assert_eq!(ser_resps[1]["id"], "fast-2");
    ser_peer.close_stdin();
}

#[test]
fn real_daemon_parallel_single_and_grouped_reads_barrier_edit_progress_and_subscriptions() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def base_rate() -> int:\n    return 10\n\ndef tax(x: int) -> int:\n    return x + base_rate()\n\ndef total(x: int) -> int:\n    return tax(x) + 1\n",
    )
    .unwrap();
    run_cli(&root, &["init"]);
    run_cli(
        &root,
        &[
            "actor",
            "keygen",
            "alice",
            "--key",
            "../alice.key",
            "--public-out",
            "../alice.pub",
        ],
    );
    run_cli(
        &root,
        &[
            "cert",
            "issue",
            "alice",
            "--public-key",
            "../alice.pub",
            "--out",
            "../alice.cert",
            "--allowed-modules",
            "pricing",
        ],
    );

    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let mut peer = ConcurrentPeer::spawn(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            &daemon.addr,
            "--key",
            "../alice.key",
            "--cert",
            "../alice.cert",
            "--max-concurrent-reads",
            "4",
        ],
        Some(daemon.token()),
    );
    peer.initialize();

    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/subscribe",
        "params": { "uri": "ket://frontier" }
    }));
    let sub_resp = peer.recv_response_for(&json!(1), Duration::from_secs(10));
    assert!(sub_resp["error"].is_null(), "{sub_resp}");

    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "ket_read",
            "arguments": { "symbol": "pricing::base_rate" },
            "_meta": { "progressToken": "daemon-read-10" }
        }
    }));
    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "ket_read",
            "arguments": { "symbols": ["pricing::tax", "pricing::total"], "depth": 1, "limit": 8 }
        }
    }));
    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": { "name": "ket_search", "arguments": { "query": "base_rate" } }
    }));
    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "pricing::base_rate",
                "code": "def base_rate() -> int:\n    return 25\n",
                "intent": "raise base rate after parallel reads"
            }
        }
    }));
    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "pricing::base_rate" } }
    }));

    let (responses, mut notifications) = peer.collect_messages(5, Duration::from_secs(30));
    let by_id: HashMap<i64, &Value> = responses
        .iter()
        .map(|r| (r["id"].as_i64().unwrap(), r))
        .collect();

    let read10 = tool_payload(by_id[&10]);
    assert_eq!(read10["ok"], true);
    assert_eq!(read10["readTracked"], true);
    assert_eq!(read10["frontier"], "F0");

    let grouped11 = tool_payload(by_id[&11]);
    assert_eq!(grouped11["ok"], true);
    assert_eq!(grouped11["view"], "group");
    assert_eq!(grouped11["readTracked"], true);
    assert_eq!(grouped11["frontier"], "F0");

    let search12 = tool_payload(by_id[&12]);
    assert_eq!(search12["ok"], true);

    let land13 = tool_payload(by_id[&13]);
    assert_eq!(land13["ok"], true, "{land13}");
    assert_eq!(land13["status"], "collapsed", "{land13}");
    assert_eq!(land13["frontier"], "F1");

    let read14 = tool_payload(by_id[&14]);
    assert_eq!(read14["ok"], true);
    assert_eq!(read14["frontier"], "F1");
    assert!(read14["code"].as_str().unwrap().contains("return 25"));

    let pos_land = responses.iter().position(|r| r["id"] == 13).unwrap();
    let pos_post_read = responses.iter().position(|r| r["id"] == 14).unwrap();
    for pre_id in [10, 11, 12] {
        let pos_pre = responses.iter().position(|r| r["id"] == pre_id).unwrap();
        assert!(
            pos_pre < pos_land,
            "pre-edit read {pre_id} must complete before edit barrier 13"
        );
    }
    assert!(
        pos_land < pos_post_read,
        "post-edit read 14 must run strictly after edit barrier 13"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let has_frontier_update = notifications.iter().any(|n| {
            n["method"] == "notifications/resources/updated"
                && n["params"]["uri"] == "ket://frontier"
        });
        let has_progress = notifications.iter().any(|n| {
            n["method"] == "notifications/progress"
                && n["params"]["progressToken"] == "daemon-read-10"
        });
        if has_frontier_update && has_progress {
            break;
        }
        if let Some(msg) = peer.recv_next(Duration::from_millis(100)) {
            notifications.push(msg);
        }
    }
    assert!(
        notifications.iter().any(|n| {
            n["method"] == "notifications/resources/updated"
                && n["params"]["uri"] == "ket://frontier"
        }),
        "expected preserved subscription notification for ket://frontier; got {notifications:?}"
    );
    assert!(
        notifications.iter().any(|n| {
            n["method"] == "notifications/progress"
                && n["params"]["progressToken"] == "daemon-read-10"
        }),
        "expected daemon progress notification for daemon-read-10; got {notifications:?}"
    );
    peer.close_stdin();
}

fn run_mixed_workload_mode(
    max_concurrent_reads: usize,
) -> (BTreeMap<String, Value>, String, usize) {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("calc.ts"),
        "export function alpha(): number { return 1; }\n\nexport function beta(): number { return alpha() + 2; }\n\nexport function gamma(): number { return 10; }\n\nexport function delta(): number { return 20; }\n",
    )
    .unwrap();
    run_cli(&root, &["init"]);
    for actor in ["alice", "bob"] {
        run_cli(
            &root,
            &[
                "actor",
                "keygen",
                actor,
                "--key",
                &format!("../{actor}.key"),
                "--public-out",
                &format!("../{actor}.pub"),
            ],
        );
        run_cli(
            &root,
            &[
                "cert",
                "issue",
                actor,
                "--public-key",
                &format!("../{actor}.pub"),
                "--out",
                &format!("../{actor}.cert"),
                "--allowed-modules",
                "calc",
            ],
        );
    }

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    let mut alice = ConcurrentPeer::spawn(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            &daemon.addr,
            "--key",
            "../alice.key",
            "--cert",
            "../alice.cert",
            "--max-concurrent-reads",
            &max_concurrent_reads.to_string(),
        ],
        Some(daemon.token()),
    );
    alice.initialize();

    let mut bob = ConcurrentPeer::spawn(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            &daemon.addr,
            "--key",
            "../bob.key",
            "--cert",
            "../bob.cert",
            "--serialized",
        ],
        Some(daemon.token()),
    );
    bob.initialize();

    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "calc::alpha" } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbols": ["calc::beta", "calc::gamma"], "depth": 1 } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "ket_search", "arguments": { "query": "return" } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "ket_check", "arguments": { "symbol": "calc::alpha" } }
    }));
    let (phase1, _) = alice.collect_messages(4, Duration::from_secs(30));
    for r in &phase1 {
        assert_eq!(tool_payload(r)["ok"], true, "{r}");
    }

    bob.send(&json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "calc::delta",
                "code": "export function delta(): number { return 200; }\n",
                "intent": "concurrent external frontier advance on delta"
            }
        }
    }));
    let bob_land1 = tool_payload(&bob.recv_response_for(&json!(100), Duration::from_secs(20)));
    assert_eq!(bob_land1["status"], "collapsed", "{bob_land1}");

    bob.send(&json!({
        "jsonrpc": "2.0",
        "id": 101,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "calc::gamma",
                "code": "export function gamma(): number { return 100; }\n",
                "intent": "external edit on gamma creating conflict for alice stale read"
            }
        }
    }));
    let bob_land2 = tool_payload(&bob.recv_response_for(&json!(101), Duration::from_secs(20)));
    assert_eq!(bob_land2["status"], "collapsed", "{bob_land2}");

    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "calc::alpha",
                "code": "export function alpha(): number { return 11; }\n",
                "intent": "disjoint edit on alpha"
            }
        }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "calc::alpha" } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "calc::delta" } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "calc::gamma",
                "code": "export function gamma(): number { return 333; }\n",
                "intent": "stale edit on gamma after concurrent external change"
            }
        }
    }));

    let (phase2, _) = alice.collect_messages(4, Duration::from_secs(30));
    let mut outcomes = BTreeMap::new();
    for r in phase2 {
        let id = r["id"].as_i64().unwrap();
        let payload = tool_payload(&r);
        if id == 5 {
            outcomes.insert("land_alpha_status".into(), payload["status"].clone());
        } else if id == 6 {
            outcomes.insert("read_alpha_code".into(), payload["code"].clone());
        } else if id == 7 {
            outcomes.insert("read_delta_code".into(), payload["code"].clone());
        } else if id == 8 {
            outcomes.insert("land_gamma_status".into(), payload["status"].clone());
        }
    }

    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "resources/read",
        "params": { "uri": "ket://frontier" }
    }));
    let frontier_resp = alice.recv_response_for(&json!(9), Duration::from_secs(10));
    let frontier_val: Value = serde_json::from_str(
        frontier_resp["result"]["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let merkle_root = frontier_val["merkleRoot"].as_str().unwrap().to_owned();
    alice.close_stdin();
    bob.close_stdin();
    drop(daemon);

    let final_ws = KetWorkspaceServer::new(&root, None, McpProfile::Full).unwrap();
    assert!(final_ws.log.verify_integrity(Some(&final_ws.keys)).ok);
    (outcomes, merkle_root, final_ws.log.entries.len())
}

#[test]
fn mixed_reads_and_writes_match_serialized_reference_under_concurrent_frontier_changes() {
    let (concurrent_outcomes, concurrent_root, concurrent_entries) = run_mixed_workload_mode(4);
    let (serial_outcomes, serial_root, serial_entries) = run_mixed_workload_mode(1);

    assert_eq!(concurrent_outcomes["land_alpha_status"], "collapsed");
    assert_eq!(concurrent_outcomes["land_gamma_status"], "superposition");
    assert_eq!(concurrent_outcomes, serial_outcomes);
    assert_eq!(concurrent_root, serial_root);
    assert_eq!(concurrent_entries, serial_entries);
}

#[test]
fn bounded_queues_backpressure_frame_limits_and_daemon_per_session_limits() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().join("work");
    fs::create_dir(&cwd).unwrap();
    let (key_path, cert_path) = write_test_actor_creds(dir.path(), "alice");

    let gate = Gate::new();
    let gate_srv = Arc::clone(&gate);
    let server = MockMcpServer::start(move |req, _stop| {
        let id = req["id"].clone();
        assert!(
            gate_srv.wait_timeout(Duration::from_secs(30)),
            "queue gate was never released"
        );
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": json!({"ok":true,"id":id}).to_string() }],
                "isError": false
            }
        }))
    });

    let key_s = key_path.to_string_lossy().into_owned();
    let cert_s = cert_path.to_string_lossy().into_owned();
    let mut peer = ConcurrentPeer::spawn(
        &cwd,
        &[
            "agent-proxy",
            "--daemon",
            &server.addr,
            "--key",
            &key_s,
            "--cert",
            &cert_s,
            "--max-concurrent-reads",
            "2",
            "--max-queued-requests",
            "2",
            "--max-request-bytes",
            "4096",
        ],
        Some(&server.token),
    );
    peer.initialize();

    for id in 1..=2 {
        peer.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": format!("m::f{id}") } }
        }));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !server.seen_request_ids.lock().unwrap().contains(&json!(id)) {
            assert!(
                Instant::now() < deadline,
                "request {id} never reached server"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    for id in 3..=6 {
        peer.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": format!("m::f{id}") } }
        }));
    }

    let (overflow_resps, _) = peer.collect_messages(2, Duration::from_secs(5));
    for r in &overflow_resps {
        assert_eq!(
            r["error"]["code"], -32029,
            "expected backpressure error: {r}"
        );
        assert_eq!(r["error"]["data"]["code"], "overloaded");
        assert_eq!(r["error"]["data"]["status"], "backpressure");
        assert_eq!(r["error"]["data"]["retryable"], true);
    }

    let oversized = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\",\"pad\":\"{}\"}}",
        "a".repeat(5000)
    );
    peer.send_raw_line(&oversized);
    let oversized_resp = peer.recv_next(Duration::from_secs(5)).unwrap();
    assert_eq!(oversized_resp["error"]["code"], -32600, "{oversized_resp}");
    assert_eq!(
        oversized_resp["error"]["data"]["code"], "frame_too_large",
        "{oversized_resp}"
    );

    gate.release();
    let (completed, _) = peer.collect_messages(4, Duration::from_secs(5));
    assert_eq!(completed.len(), 4);
    for r in &completed {
        assert!(r["error"].is_null(), "{r}");
    }
    peer.close_stdin();
}

#[test]
fn cancellation_drops_queued_and_aborts_in_flight_without_starvation() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().join("work");
    fs::create_dir(&cwd).unwrap();
    let (key_path, cert_path) = write_test_actor_creds(dir.path(), "alice");

    let gate10 = Gate::new();
    let gate11 = Gate::new();
    let gate10_srv = Arc::clone(&gate10);
    let gate11_srv = Arc::clone(&gate11);
    let server = MockMcpServer::start(move |req, _stop| {
        let id = req["id"].clone();
        if id == json!(10) {
            gate10_srv.wait_timeout(Duration::from_secs(5));
        } else if id == json!(11) {
            gate11_srv.wait_timeout(Duration::from_secs(5));
        }
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": json!({"ok":true,"id":id}).to_string() }],
                "isError": false
            }
        }))
    });

    let key_s = key_path.to_string_lossy().into_owned();
    let cert_s = cert_path.to_string_lossy().into_owned();
    let mut peer = ConcurrentPeer::spawn(
        &cwd,
        &[
            "agent-proxy",
            "--daemon",
            &server.addr,
            "--key",
            &key_s,
            "--cert",
            &cert_s,
            "--max-concurrent-reads",
            "2",
            "--max-queued-requests",
            "4",
        ],
        Some(&server.token),
    );
    peer.initialize();

    for id in [10, 11] {
        peer.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "ket_read",
                "arguments": { "symbol": format!("m::f{id}") },
                "_meta": { "progressToken": format!("tok-{id}") }
            }
        }));
    }
    let start = Instant::now();
    while server.seen_request_ids.lock().unwrap().len() < 2
        && start.elapsed() < Duration::from_secs(3)
    {
        thread::sleep(Duration::from_millis(10));
    }

    peer.send(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "ket_read",
            "arguments": { "symbol": "m::f12" },
            "_meta": { "progressToken": "tok-12" }
        }
    }));
    thread::sleep(Duration::from_millis(30));

    peer.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 12, "reason": "dropped while queued" }
    }));
    peer.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 10, "reason": "cancelled in flight" }
    }));

    let cancel_wait = Instant::now();
    while !server.cancelled_ids.lock().unwrap().contains(&json!(10))
        && cancel_wait.elapsed() < Duration::from_secs(3)
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        server.cancelled_ids.lock().unwrap().contains(&json!(10)),
        "expected notifications/cancelled for in-flight id=10 to reach upstream immediately"
    );

    gate10.release();
    gate11.release();

    let only_resp = peer
        .recv_next(Duration::from_secs(5))
        .expect("uncancelled id=11 must complete");
    assert_eq!(
        only_resp["id"], 11,
        "cancelled requests must not emit responses: {only_resp}"
    );
    assert!(
        peer.recv_next(Duration::from_millis(200)).is_none(),
        "no response should arrive for cancelled requests 10 or 12"
    );
    assert!(
        !server.seen_request_ids.lock().unwrap().contains(&json!(12)),
        "queued cancelled request 12 must never be dispatched upstream"
    );
    peer.close_stdin();
}

#[test]
fn request_timeout_returns_structured_error_and_cancels_upstream_while_fast_read_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().join("work");
    fs::create_dir(&cwd).unwrap();
    let (key_path, cert_path) = write_test_actor_creds(dir.path(), "alice");

    let server = MockMcpServer::start(move |req, stop| {
        let id = req["id"].clone();
        if id == json!(1) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(20));
            }
        }
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "ok": true }
        }))
    });

    let key_s = key_path.to_string_lossy().into_owned();
    let cert_s = cert_path.to_string_lossy().into_owned();
    let mut peer = ConcurrentPeer::spawn(
        &cwd,
        &[
            "agent-proxy",
            "--daemon",
            &server.addr,
            "--key",
            &key_s,
            "--cert",
            &cert_s,
            "--max-concurrent-reads",
            "2",
            "--request-timeout-ms",
            "200",
        ],
        Some(&server.token),
    );
    peer.initialize();

    peer.send(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}));
    peer.send(&json!({"jsonrpc":"2.0","id":2,"method":"ping"}));

    let (resps, _) = peer.collect_messages(2, Duration::from_secs(5));
    assert_eq!(
        resps[0]["id"], 2,
        "fast request should complete before timeout: {resps:?}"
    );
    assert!(resps[0]["error"].is_null());
    assert_eq!(resps[1]["id"], 1);
    assert_eq!(resps[1]["error"]["code"], -32001, "{resps:?}");
    assert_eq!(resps[1]["error"]["data"]["code"], "request_timeout");

    let wait = Instant::now();
    while !server.cancelled_ids.lock().unwrap().contains(&json!(1))
        && wait.elapsed() < Duration::from_secs(2)
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        server.cancelled_ids.lock().unwrap().contains(&json!(1)),
        "timed-out request must forward notifications/cancelled upstream"
    );
    peer.close_stdin();
}

#[test]
fn disconnect_and_slow_client_trigger_clean_session_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().join("work");
    fs::create_dir(&cwd).unwrap();
    let (key_path, cert_path) = write_test_actor_creds(dir.path(), "alice");
    let key_s = key_path.to_string_lossy().into_owned();
    let cert_s = cert_path.to_string_lossy().into_owned();

    let server_disc = MockMcpServer::start(move |req, _stop| {
        thread::sleep(Duration::from_millis(120));
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": { "ok": true }
        }))
    });
    let mut cmd = ket(&cwd);
    cmd.args([
        "agent-proxy",
        "--daemon",
        &server_disc.addr,
        "--key",
        &key_s,
        "--cert",
        &cert_s,
        "--max-concurrent-reads",
        "2",
    ])
    .env("KET_DAEMON_TOKEN", &server_disc.token)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc":"2.0","id":0,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"disc","version":"1"},"capabilities":{}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut init_line = String::new();
    reader.read_line(&mut init_line).unwrap();
    assert!(init_line.contains("\"protocolVersion\""));

    writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":1,"method":"ping"})).unwrap();
    stdin.flush().unwrap();
    drop(reader);
    drop(stdin);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exited = false;
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !exited {
        let _ = child.kill();
    }
    let _ = child.wait();
    assert!(exited, "proxy must exit cleanly after client disconnect");
    assert!(
        server_disc.deleted_sessions.load(Ordering::SeqCst) >= 1,
        "proxy teardown must DELETE /mcp session on disconnect"
    );

    let server_slow = MockMcpServer::start(move |req, _stop| {
        MockPostReply::Json(json!({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": { "blob": "x".repeat(40_000) }
        }))
    });
    let mut slow_cmd = ket(&cwd);
    slow_cmd
        .args([
            "agent-proxy",
            "--daemon",
            &server_slow.addr,
            "--key",
            &key_s,
            "--cert",
            &cert_s,
            "--max-concurrent-reads",
            "4",
            "--max-outbound-messages",
            "4",
            "--max-outbound-bytes",
            "65536",
            "--slow-client-timeout-ms",
            "250",
        ])
        .env("KET_DAEMON_TOKEN", &server_slow.token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut slow_child = slow_cmd.spawn().unwrap();
    let mut slow_stdin = slow_child.stdin.take().unwrap();
    let slow_stdout = slow_child.stdout.take().unwrap();
    let mut slow_reader = BufReader::new(slow_stdout);
    writeln!(
        slow_stdin,
        "{}",
        json!({
            "jsonrpc":"2.0","id":0,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"slow","version":"1"},"capabilities":{}}
        })
    )
    .unwrap();
    slow_stdin.flush().unwrap();
    let mut slow_init = String::new();
    slow_reader.read_line(&mut slow_init).unwrap();
    assert!(slow_init.contains("\"protocolVersion\""));

    for id in 1..=20 {
        if writeln!(
            slow_stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":"ping"})
        )
        .is_err()
        {
            break;
        }
    }
    let _ = slow_stdin.flush();

    let slow_deadline = Instant::now() + Duration::from_secs(6);
    let mut slow_exited = false;
    while Instant::now() < slow_deadline {
        if slow_child.try_wait().unwrap().is_some() {
            slow_exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    drop(slow_reader);
    drop(slow_stdin);
    if !slow_exited {
        let _ = slow_child.kill();
    }
    let _ = slow_child.wait();
    assert!(
        slow_exited,
        "proxy must enforce slow-client timeout and exit cleanly when stdout stalls"
    );
    assert!(
        server_slow.deleted_sessions.load(Ordering::SeqCst) >= 1,
        "slow-client teardown must DELETE /mcp session"
    );
}

fn test_python_bin() -> &'static str {
    if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else {
        "python"
    }
}

#[test]
fn credential_rotation_barrier_revocation_and_cross_session_isolation() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("public_mod.py"),
        "def hello() -> int:\n    return 1\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_mod.py"),
        "def vault() -> str:\n    return 'SENSITIVE_SECRET_BODY'\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    let ca = ActorKeyPair::generate("test-ca").unwrap();
    ws.add_trusted_ca(&ca);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let alice_key = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice_key.public_key_b64,
        ket_crypto::CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["public_mod".into()],
            ..ket_crypto::CapabilityPolicy::default()
        },
    );
    let alice_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "alice-short-1".into(),
            actor_id: "alice".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(5),
            not_after: now + 3,
            subject_public_key_b64: alice_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["public_mod".into()],
                allowed_read_modules: vec!["public_mod".into()],
                allowed_tracks: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let alice_cert_rotated = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "alice-short-2".into(),
            actor_id: "alice".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(5),
            not_after: now + 3600,
            subject_public_key_b64: alice_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["public_mod".into()],
                allowed_read_modules: vec!["public_mod".into()],
                allowed_tracks: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let bob_key = ActorKeyPair::generate("bob").unwrap();
    let bob_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "bob-full-1".into(),
            actor_id: "bob".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(5),
            not_after: now + 3600,
            subject_public_key_b64: bob_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["public_mod".into(), "secret_mod".into()],
                allowed_read_modules: vec!["public_mod".into(), "secret_mod".into()],
                allowed_tracks: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let alice_key_path = fixture.path().join("alice.key");
    let alice_cert_path = fixture.path().join("alice.cert");
    let alice_next_path = fixture.path().join("alice-next.cert");
    let ca_pub_path = fixture.path().join("ca.pub");
    let bob_key_path = fixture.path().join("bob.key");
    let bob_cert_path = fixture.path().join("bob.cert");

    fs::write(&alice_key_path, serde_json::to_vec(&alice_key).unwrap()).unwrap();
    fs::write(&alice_cert_path, serde_json::to_vec(&alice_cert).unwrap()).unwrap();
    fs::write(
        &alice_next_path,
        serde_json::to_vec(&alice_cert_rotated).unwrap(),
    )
    .unwrap();
    fs::write(&ca_pub_path, serde_json::to_vec(&ca.public_only()).unwrap()).unwrap();
    fs::write(&bob_key_path, serde_json::to_vec(&bob_key).unwrap()).unwrap();
    fs::write(&bob_cert_path, serde_json::to_vec(&bob_cert).unwrap()).unwrap();

    let shared_ws = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(Arc::clone(&shared_ws), 0).unwrap();

    let renew_script = fixture.path().join("emit_next_cert.py");
    fs::write(
        &renew_script,
        format!(
            "import sys\nwith open({path:?}, 'r', encoding='utf-8') as fh:\n    sys.stdout.write(fh.read())\n",
            path = alice_next_path.to_str().unwrap()
        ),
    )
    .unwrap();
    let renew_cmd = format!("{} '{}'", test_python_bin(), renew_script.display());
    let mut alice = ConcurrentPeer::spawn(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            &daemon.addr,
            "--key",
            alice_key_path.to_str().unwrap(),
            "--cert",
            alice_cert_path.to_str().unwrap(),
            "--ca-pubkey-file",
            ca_pub_path.to_str().unwrap(),
            "--renew-cmd",
            &renew_cmd,
            "--renew-margin-ratio",
            "0.80",
            "--renew-margin-secs",
            "10",
            "--max-concurrent-reads",
            "4",
        ],
        Some(daemon.token()),
    );
    alice.initialize();

    let mut bob = ConcurrentPeer::spawn(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            &daemon.addr,
            "--key",
            bob_key_path.to_str().unwrap(),
            "--cert",
            bob_cert_path.to_str().unwrap(),
            "--max-concurrent-reads",
            "4",
        ],
        Some(daemon.token()),
    );
    bob.initialize();

    bob.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "secret_mod::vault" } }
    }));
    bob.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "secret_mod::vault",
                "code": "def vault() -> str:\n    return 'SENSITIVE_SECRET_V2'\n",
                "intent": "bob updates secret_mod"
            }
        }
    }));

    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "public_mod::hello" } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "secret_mod::vault" } }
    }));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbols": ["public_mod::hello", "secret_mod::vault"] } }
    }));

    let (bob_resps, _) = bob.collect_messages(2, Duration::from_secs(20));
    assert_eq!(tool_payload(&bob_resps[0])["ok"], true);
    assert_eq!(tool_payload(&bob_resps[1])["status"], "collapsed");

    let (alice_resps, _) = alice.collect_messages(3, Duration::from_secs(20));
    let alice_by_id: HashMap<i64, Value> = alice_resps
        .iter()
        .map(|r| (r["id"].as_i64().unwrap(), tool_payload(r)))
        .collect();
    assert_eq!(alice_by_id[&10]["ok"], true);
    assert_eq!(alice_by_id[&11]["ok"], false);
    assert_eq!(alice_by_id[&11]["status"], "security_rejected");
    assert_eq!(alice_by_id[&11]["reason"], "read_module_denied");
    assert!(!alice_by_id[&11].to_string().contains("SENSITIVE_SECRET"));
    assert_eq!(alice_by_id[&12]["ok"], true);
    assert!(!alice_by_id[&12].to_string().contains("SENSITIVE_SECRET"));
    assert_eq!(alice_by_id[&12]["items"].as_array().unwrap().len(), 1);

    thread::sleep(Duration::from_millis(1200));
    alice.send(&json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "public_mod::hello" } }
    }));
    let post_rot = tool_payload(&alice.recv_response_for(&json!(13), Duration::from_secs(10)));
    assert_eq!(
        post_rot["ok"], true,
        "post-rotation read must succeed: {post_rot}"
    );

    {
        let mut ws_guard = shared_ws.lock().unwrap();
        ws_guard.revoke_actor("alice").unwrap();
    }
    bob.send(&json!({
        "jsonrpc": "2.0",
        "id": 25,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "public_mod::hello",
                "code": "def hello() -> int:\n    return 2\n",
                "intent": "publish updated authority snapshot after alice revocation"
            }
        }
    }));
    let bob_pub = tool_payload(&bob.recv_response_for(&json!(25), Duration::from_secs(15)));
    assert_eq!(bob_pub["status"], "collapsed", "{bob_pub}");

    for id in 20..=23 {
        alice.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "public_mod::hello" } }
        }));
    }
    let (revoked_resps, _) = alice.collect_messages(4, Duration::from_secs(15));
    for r in &revoked_resps {
        let payload = tool_payload(r);
        assert_eq!(
            payload["status"], "security_rejected",
            "revoked actor must be rejected on every concurrent read: {payload}"
        );
        assert_eq!(payload["reason"], "actor_revoked", "{payload}");
    }

    alice.close_stdin();
    drop(alice);

    bob.send(&json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": { "name": "ket_read", "arguments": { "symbol": "secret_mod::vault" } }
    }));
    let bob_after = tool_payload(&bob.recv_response_for(&json!(30), Duration::from_secs(10)));
    assert_eq!(bob_after["ok"], true);
    assert!(bob_after["code"]
        .as_str()
        .unwrap()
        .contains("SENSITIVE_SECRET_V2"));
    bob.close_stdin();
}
