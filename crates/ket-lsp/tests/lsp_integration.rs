use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{KetHttpDaemon, KetWorkspaceServer, McpProfile};
use ket_lsp::uri::path_to_uri;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct LspHarness {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<Value>,
}

impl LspHarness {
    fn spawn(workspace: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ket-lsp"))
            .arg("--workspace")
            .arg(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn ket-lsp binary");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            while let Some(msg) = read_lsp(&mut reader) {
                if tx.send(msg).is_err() {
                    break;
                }
            }
        });
        Self { child, stdin, rx }
    }

    fn send(&mut self, msg: &Value) {
        let body = serde_json::to_vec(msg).unwrap();
        write!(self.stdin, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        self.stdin.write_all(&body).unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv_until<F>(&self, timeout: Duration, mut predicate: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "Timed out waiting for matching LSP message. Seen messages: {seen:#?}"
            );
            match self.rx.recv_timeout(remaining) {
                Ok(msg) => {
                    if predicate(&msg) {
                        return msg;
                    }
                    seen.push(msg);
                }
                Err(err) => {
                    panic!("Channel error while waiting for LSP message: {err}. Seen: {seen:#?}");
                }
            }
        }
    }
}

impl Drop for LspHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_lsp(reader: &mut impl BufRead) -> Option<Value> {
    let mut len: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok();
            }
        }
    }
    let mut buf = vec![0u8; len?];
    reader.read_exact(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn rpc_call(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    let resp: Value = http_agent()
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(request)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert!(resp.get("error").is_none(), "{resp}");
    serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn lsp_pushes_zero_polling_diagnostics_hover_codelens_and_status_over_sse() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("m.ts");
    let initial_source = "export function f(): number {\n  return 0;\n}\n";
    fs::write(&file_path, initial_source).unwrap();

    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let agent_a = ActorKeyPair::generate("agent-a").unwrap();
    let agent_b = ActorKeyPair::generate("agent-b").unwrap();
    ws.register_public_key_agent(
        "agent-a",
        &agent_a.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "agent-b",
        &agent_b.public_key_b64,
        CapabilityPolicy::default(),
    );
    let reviewer_key = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_public_key_agent(
        "reviewer",
        &reviewer_key.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let root_uri = path_to_uri(dir.path());
    let file_uri = path_to_uri(&file_path);

    let mut lsp = LspHarness::spawn(dir.path());

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "processId": std::process::id(),
            "rootUri": root_uri,
            "capabilities": {},
        }
    }));
    let init_resp = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 1);
    assert_eq!(init_resp["result"]["capabilities"]["hoverProvider"], true);
    assert_eq!(
        init_resp["result"]["capabilities"]["codeActionProvider"],
        true
    );
    assert!(init_resp["result"]["capabilities"]["codeLensProvider"].is_object());
    assert_eq!(init_resp["result"]["capabilities"]["textDocumentSync"], 1);

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "method": "initialized",
        "params": {}
    }));
    let init_status = lsp.recv_until(Duration::from_secs(10), |m| m["method"] == "ket/status");
    assert_eq!(init_status["params"]["frontier"], "F0");
    assert_eq!(init_status["params"]["conflictCount"], 0);
    assert_eq!(init_status["params"]["syncState"], "connected_sse");

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": file_uri,
                "languageId": "typescript",
                "version": 1,
                "text": initial_source,
            }
        }
    }));

    let _ = rpc_call(
        &daemon,
        "ket_read",
        &ket_daemon::sign_read_args(&agent_a, json!({"symbol": "f"}), None).unwrap(),
    );
    let _ = rpc_call(
        &daemon,
        "ket_read",
        &ket_daemon::sign_read_args(&agent_b, json!({"symbol": "f"}), None).unwrap(),
    );
    let mut a_req = json!({
        "actorId": "agent-a",
        "symbol": "f",
        "module": "m",
        "intent": "Return 1",
        "code": "export function f(): number { return 1; }",
        "prepareOnly": true,
    });
    let a_prep = rpc_call(&daemon, "ket_land", &a_req);
    let mut a_patch: CausalPatch = serde_json::from_value(a_prep["unsignedPatch"].clone()).unwrap();
    a_req["prepareOnly"] = json!(false);
    a_req["clientSignature"] = json!(sign_patch(&mut a_patch, &agent_a).unwrap());
    let land_a = rpc_call(&daemon, "ket_land", &a_req);
    assert_eq!(land_a["status"], "collapsed");

    let f1_status = lsp.recv_until(Duration::from_secs(10), |m| {
        m["method"] == "ket/status" && m["params"]["frontier"] == "F1"
    });
    assert_eq!(f1_status["params"]["conflictCount"], 0);

    let mut b_req = json!({
        "actorId": "agent-b",
        "symbol": "f",
        "module": "m",
        "intent": "Return 2",
        "code": "export function f(): number { return 2; }",
        "prepareOnly": true,
    });
    let b_prep = rpc_call(&daemon, "ket_land", &b_req);
    let mut b_patch: CausalPatch = serde_json::from_value(b_prep["unsignedPatch"].clone()).unwrap();
    b_req["prepareOnly"] = json!(false);
    b_req["clientSignature"] = json!(sign_patch(&mut b_patch, &agent_b).unwrap());
    let land_b = rpc_call(&daemon, "ket_land", &b_req);
    assert_eq!(land_b["status"], "superposition");

    let diag_msg = lsp.recv_until(Duration::from_secs(10), |m| {
        m["method"] == "textDocument/publishDiagnostics"
            && m["params"]["diagnostics"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty())
    });
    let diags = diag_msg["params"]["diagnostics"].as_array().unwrap();
    assert_eq!(diags[0]["code"], "ket/superposition");
    assert_eq!(diags[0]["source"], "ket");
    assert!(
        diags[0]["message"].as_str().unwrap().contains("fn_m_f"),
        "{diag_msg}"
    );

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": file_uri },
            "position": { "line": 0, "character": 16 }
        }
    }));
    let hover = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 2);
    let hover_md = hover["result"]["contents"]["value"].as_str().unwrap();
    assert!(hover_md.contains("fn_m_f"), "{hover_md}");
    assert!(hover_md.contains("F1"), "{hover_md}");
    assert!(hover_md.contains("agent-a"), "{hover_md}");
    assert!(hover_md.contains("Active Superposition"), "{hover_md}");

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "textDocument/codeLens",
        "params": {
            "textDocument": { "uri": file_uri }
        }
    }));
    let lens_resp = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 3);
    let lenses = lens_resp["result"].as_array().unwrap();
    assert!(lenses.len() >= 2, "{lens_resp}");
    assert!(lenses.iter().any(|l| l["command"]["title"]
        .as_str()
        .unwrap()
        .contains("Open Superposition Diff")));
    assert!(lenses.iter().any(|l| l["command"]["title"]
        .as_str()
        .unwrap()
        .contains("ket resolve")));

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "textDocument/codeAction",
        "params": {
            "textDocument": { "uri": file_uri },
            "range": {
                "start": { "line": 0, "character": 0 },
                "end": { "line": 0, "character": 25 }
            },
            "context": { "diagnostics": diags }
        }
    }));
    let action_resp = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 4);
    let actions = action_resp["result"].as_array().unwrap();
    assert!(actions.iter().any(|a| a["title"]
        .as_str()
        .unwrap()
        .contains("Open Superposition Diff")));

    let unified_code = "export function f(): number { return 3; }";
    let prepared: Value = http_agent()
        .post(format!("{}/api/ui/prepare-resolve", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(json!({
            "actorId": "reviewer",
            "nodeId": "fn_m_f",
            "code": unified_code,
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, &reviewer_key).unwrap();
    let resolved: Value = http_agent()
        .post(format!("{}/api/ui/submit-signed", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(json!({
            "kind": "resolve_superposition",
            "actorId": "reviewer",
            "nodeId": "fn_m_f",
            "code": unified_code,
            "clientSignature": sig,
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(resolved["ok"], true, "{resolved}");

    let mut saw_cleared = false;
    let mut saw_f2 = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(saw_cleared && saw_f2) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "Timed out waiting for post-resolution status/diagnostics (saw_cleared={saw_cleared}, saw_f2={saw_f2})"
        );
        let msg = lsp.rx.recv_timeout(remaining).unwrap();
        if msg["method"] == "textDocument/publishDiagnostics"
            && msg["params"]["diagnostics"]
                .as_array()
                .is_some_and(Vec::is_empty)
        {
            saw_cleared = true;
        }
        if msg["method"] == "ket/status"
            && msg["params"]["frontier"] == "F2"
            && msg["params"]["conflictCount"] == 0
        {
            saw_f2 = true;
        }
    }

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "shutdown",
        "params": null
    }));
    let shutdown_resp = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 5);
    assert_eq!(shutdown_resp["result"], Value::Null);

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "method": "exit",
        "params": null
    }));
    let exit_status = lsp.child.wait().unwrap();
    assert!(exit_status.success(), "ket-lsp exit status: {exit_status}");
}

#[cfg(unix)]
fn set_tree_mode(root: &std::path::Path, dir_mode: u32, file_mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fn walk_ro(dir: &std::path::Path, dir_mode: u32, file_mode: u32) {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk_ro(&path, dir_mode, file_mode);
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(dir_mode));
                } else {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(file_mode));
                }
            }
        }
    }
    fn walk_rw(dir: &std::path::Path, dir_mode: u32, file_mode: u32) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode));
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk_rw(&path, dir_mode, file_mode);
                } else {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(file_mode));
                }
            }
        }
    }
    if dir_mode & 0o200 == 0 {
        walk_ro(root, dir_mode, file_mode);
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(dir_mode));
    } else {
        walk_rw(root, dir_mode, file_mode);
    }
}

#[test]
fn lsp_offline_fallback_is_read_only_and_verifies_hover_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("m.ts");
    let initial_source = "export function f(): number {\n  return 0;\n}\n";
    fs::write(&file_path, initial_source).unwrap();

    let agent_a = ActorKeyPair::generate("agent-a").unwrap();
    {
        let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        ws.register_public_key_agent(
            "agent-a",
            &agent_a.public_key_b64,
            CapabilityPolicy::default(),
        );
        let read_args = ket_daemon::sign_read_args(&agent_a, json!({ "symbol": "f" }), None)
            .expect("sign read");
        let _ = ws.call_tool("ket_read", &read_args).unwrap();
        let mut req = json!({
            "actorId": "agent-a",
            "symbol": "f",
            "module": "m",
            "intent": "Return 1",
            "code": "export function f(): number { return 1; }",
            "prepareOnly": true,
        });
        let prep = ws.call_tool("ket_land", &req).unwrap();
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        req["prepareOnly"] = json!(false);
        req["clientSignature"] = json!(sign_patch(&mut patch, &agent_a).unwrap());
        let landed = ws.call_tool("ket_land", &req).unwrap();
        assert_eq!(landed["status"], "collapsed");
    }

    let ket_dir = dir.path().join(".ket");
    let lock_path = ket_dir.join("lock");
    if lock_path.exists() {
        fs::remove_file(&lock_path).unwrap();
    }

    #[cfg(unix)]
    set_tree_mode(&ket_dir, 0o555, 0o444);

    let root_uri = path_to_uri(dir.path());
    let file_uri = path_to_uri(&file_path);

    let mut lsp = LspHarness::spawn(dir.path());
    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "processId": std::process::id(),
            "rootUri": root_uri,
            "capabilities": {},
        }
    }));
    let _ = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 1);
    lsp.send(&json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }));
    let status = lsp.recv_until(Duration::from_secs(10), |m| m["method"] == "ket/status");
    assert_eq!(status["params"]["frontier"], "F1");
    assert_eq!(status["params"]["syncState"], "offline_local");

    lsp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": file_uri },
            "position": { "line": 0, "character": 16 }
        }
    }));
    let hover = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 2);
    let hover_md = hover["result"]["contents"]["value"].as_str().unwrap();
    assert!(
        hover_md.contains("ML-DSA-87 verified"),
        "expected verified badge for genuine signature: {hover_md}"
    );

    thread::sleep(Duration::from_millis(650));
    assert!(
        !lock_path.exists(),
        "offline ket-lsp watcher must never create .ket/lock"
    );

    lsp.send(&json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": null }));
    let _ = lsp.recv_until(Duration::from_secs(10), |m| m["id"] == 3);
    lsp.send(&json!({ "jsonrpc": "2.0", "method": "exit", "params": null }));
    assert!(lsp.child.wait().unwrap().success());

    #[cfg(unix)]
    set_tree_mode(&ket_dir, 0o755, 0o644);

    let log_path = ket_dir.join("log.jsonl");
    let raw_log = fs::read_to_string(&log_path).unwrap();
    let mut entry: ket_crypto::LogEntry =
        ket_crypto::schema::decode(raw_log.trim().as_bytes()).unwrap();
    entry.patch.signature = Some("FORGED_SIGNATURE".to_string());
    entry.entry_hash =
        ket_crypto::PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch).unwrap();
    fs::write(
        &log_path,
        format!("{}\n", ket_crypto::schema::encode(&entry).unwrap()),
    )
    .unwrap();

    let mut lsp_forged = LspHarness::spawn(dir.path());
    lsp_forged.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "processId": std::process::id(),
            "rootUri": root_uri,
            "capabilities": {},
        }
    }));
    let _ = lsp_forged.recv_until(Duration::from_secs(10), |m| m["id"] == 1);
    lsp_forged.send(&json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }));
    let _ = lsp_forged.recv_until(Duration::from_secs(10), |m| m["method"] == "ket/status");

    lsp_forged.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": file_uri },
            "position": { "line": 0, "character": 16 }
        }
    }));
    let forged_hover = lsp_forged.recv_until(Duration::from_secs(10), |m| m["id"] == 2);
    let forged_md = forged_hover["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(
        !forged_md.contains("ML-DSA-87 verified"),
        "forged signature must never display ML-DSA-87 verified: {forged_md}"
    );
    assert!(
        forged_md.contains("unverified"),
        "forged signature should display unverified badge: {forged_md}"
    );

    lsp_forged.send(&json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": null }));
    let _ = lsp_forged.recv_until(Duration::from_secs(10), |m| m["id"] == 3);
    lsp_forged.send(&json!({ "jsonrpc": "2.0", "method": "exit", "params": null }));
    assert!(lsp_forged.child.wait().unwrap().success());
}
