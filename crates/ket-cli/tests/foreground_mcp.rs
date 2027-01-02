//! Integration tests for Issue #406: foreground stdio MCP without an installed service.

use ket_crypto::{sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::{list_stored_drafts, McpDraftRecord, McpDraftStatus, MCP_DRAFTS_SCHEMA_VERSION};
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn ket(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("home"))
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_SERVICE_MODE")
        .env_remove("KET_PROXY_SERIALIZED");
    cmd
}

fn run_ok(root: &Path, args: &[&str]) -> String {
    let out = ket(root).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn assert_no_daemon_files(root: &Path) {
    let ket_dir = root.join(".ket");
    for name in [
        "daemon.json",
        "daemon.lock",
        "daemon.start.lock",
        "daemon.log",
    ] {
        assert!(
            !ket_dir.join(name).exists(),
            "unexpected background daemon artifact: {}",
            ket_dir.join(name).display()
        );
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct StdioClient {
    child: ChildGuard,
    stdin: Option<ChildStdin>,
    incoming: Receiver<Value>,
    updates: Vec<Value>,
    progress: Vec<Value>,
    next_id: u64,
}

impl StdioClient {
    fn start(root: &Path, args: &[&str]) -> Self {
        Self::start_with_env(root, args, &[])
    }

    fn start_with_env(root: &Path, args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = ket(root);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = ChildGuard(cmd.spawn().unwrap());
        let stdin = child.0.stdin.take();
        let stdout = child.0.stdout.take().unwrap();
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&line) {
                    if tx.send(parsed).is_err() {
                        break;
                    }
                }
            }
        });
        let mut client = Self {
            child,
            stdin,
            incoming,
            updates: Vec::new(),
            progress: Vec::new(),
            next_id: 0,
        };
        let init = client.rpc(
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18",
                "clientInfo": { "name": "foreground-mcp-test", "version": "1" },
                "capabilities": {}
            }),
        );
        assert_eq!(init["capabilities"]["resources"]["subscribe"], true);
        assert_eq!(init["capabilities"]["experimental"]["ketCertRef"], true);
        client.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        client
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    fn send_request(&mut self, method: &str, params: &Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }));
        id
    }

    fn recv_for(&mut self, id: u64, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            let msg = self
                .incoming
                .recv_timeout(rem)
                .unwrap_or_else(|_| panic!("timed out waiting for MCP response id={id}"));
            match msg["method"].as_str() {
                Some("notifications/resources/updated") => {
                    self.updates.push(msg);
                    continue;
                }
                Some("notifications/progress") => {
                    self.progress.push(msg);
                    continue;
                }
                _ => {}
            }
            if msg["id"].as_u64() == Some(id) {
                return msg;
            }
        }
    }

    fn rpc_raw(&mut self, method: &str, params: &Value) -> Value {
        let id = self.send_request(method, params);
        self.recv_for(id, Duration::from_secs(30))
    }

    fn rpc(&mut self, method: &str, params: &Value) -> Value {
        let msg = self.rpc_raw(method, params);
        assert!(msg["error"].is_null(), "unexpected RPC error: {msg}");
        msg["result"].clone()
    }

    fn tool(&mut self, name: &str, arguments: &Value) -> Value {
        let result = self.rpc("tools/call", &json!({ "name": name, "arguments": arguments }));
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    fn read_resource(&mut self, uri: &str) -> Value {
        let result = self.rpc("resources/read", &json!({ "uri": uri }));
        serde_json::from_str(result["contents"][0]["text"].as_str().unwrap()).unwrap()
    }

    fn wait_update(&mut self, uri: &str, timeout: Duration) -> Value {
        if let Some(pos) = self
            .updates
            .iter()
            .position(|u| u.pointer("/params/uri").and_then(Value::as_str) == Some(uri))
        {
            return self.updates.remove(pos);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            let msg = self
                .incoming
                .recv_timeout(rem)
                .unwrap_or_else(|_| panic!("timed out waiting for update on {uri}"));
            if msg["method"] == "notifications/resources/updated" {
                if msg.pointer("/params/uri").and_then(Value::as_str) == Some(uri) {
                    return msg;
                }
                self.updates.push(msg);
            } else if msg["method"] == "notifications/progress" {
                self.progress.push(msg);
            }
        }
    }

    fn close_and_wait_exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        self.stdin.take();
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.0.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "foreground MCP process did not exit cleanly after stdin EOF"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn kill_hard(&mut self) {
        let _ = self.child.0.kill();
        let _ = self.child.0.wait();
    }
}

fn open_ws_with_home(root: &Path) -> KetWorkspaceServer {
    KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(root.parent().unwrap().join("home")),
    )
    .unwrap()
}

fn issue_actor_credentials(
    root: &Path,
    actor: &str,
    modules: &str,
    ttl_secs: u64,
) -> (PathBuf, PathBuf) {
    let key_path = root.parent().unwrap().join(format!("{actor}.key"));
    let pub_path = root.parent().unwrap().join(format!("{actor}.pub"));
    let cert_path = root.parent().unwrap().join(format!("{actor}.cert"));
    run_ok(
        root,
        &[
            "actor",
            "keygen",
            actor,
            "--key",
            key_path.to_str().unwrap(),
            "--public-out",
            pub_path.to_str().unwrap(),
        ],
    );
    run_ok(
        root,
        &[
            "cert",
            "issue",
            actor,
            "--public-key",
            pub_path.to_str().unwrap(),
            "--out",
            cert_path.to_str().unwrap(),
            "--allowed-modules",
            modules,
            "--allowed-read-modules",
            modules,
            "--ttl",
            &ttl_secs.to_string(),
        ],
    );
    (cert_path, key_path)
}

#[test]
fn foreground_isolated_agents_scoped_signing_read_tracking_and_zero_listeners() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("pricing.py"), "def price():\n    return 10\n").unwrap();
    fs::write(root.join("billing.py"), "def invoice():\n    return 20\n").unwrap();
    run_ok(&root, &["init"]);

    let (alice_cert, alice_key) = issue_actor_credentials(&root, "alice", "pricing", 3600);
    let (bob_cert, bob_key) = issue_actor_credentials(&root, "bob", "billing", 3600);

    let mut alice = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--profile",
            "agent",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let mut bob = StdioClient::start(
        &root,
        &[
            "serve",
            ".",
            "--profile",
            "agent",
            "--cert",
            bob_cert.to_str().unwrap(),
            "--key",
            bob_key.to_str().unwrap(),
        ],
    );
    assert_no_daemon_files(&root);

    let tools = alice.rpc("tools/list", &json!({}))["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tools.len(), 7);
    for tool in &tools {
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        for managed in ["actorId", "cert", "prepareOnly", "clientSignature", "readSignature"] {
            assert!(
                !props.contains_key(managed),
                "proxy tool {} exposed managed field {managed}",
                tool["name"]
            );
        }
    }

    let read_ok = alice.tool("ket_read", &json!({ "symbol": "pricing::price" }));
    assert_eq!(read_ok["ok"], true, "{read_ok}");
    assert_eq!(read_ok["readTracked"], true, "{read_ok}");

    let read_denied = alice.tool("ket_read", &json!({ "symbol": "billing::invoice" }));
    assert_eq!(read_denied["ok"], false, "{read_denied}");
    assert_eq!(read_denied["status"], "security_rejected");

    let cross_land = alice.tool(
        "ket_land",
        &json!({
            "symbol": "billing::invoice",
            "code": "def invoice():\n    return 999\n"
        }),
    );
    assert_eq!(cross_land["ok"], false, "{cross_land}");

    let check_ok = alice.tool(
        "ket_check",
        &json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 42\n"
        }),
    );
    assert_eq!(check_ok["ok"], true, "{check_ok}");

    let alice_land = alice.tool(
        "ket_land",
        &json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 42\n",
            "intent": "Update price in foreground stdio"
        }),
    );
    assert_eq!(alice_land["ok"], true, "{alice_land}");
    assert_eq!(alice_land["status"], "collapsed");

    let bob_read = bob.tool("ket_read", &json!({ "symbol": "billing::invoice" }));
    assert_eq!(bob_read["ok"], true, "{bob_read}");
    assert_eq!(bob_read["readTracked"], true, "{bob_read}");
    assert_eq!(bob_read["baseFrontier"], "F1");

    let bob_denied = bob.tool("ket_read", &json!({ "symbol": "pricing::price" }));
    assert_eq!(bob_denied["ok"], false, "{bob_denied}");

    let bob_land = bob.tool(
        "ket_land",
        &json!({
            "symbol": "billing::invoice",
            "code": "def invoice():\n    return 84\n",
            "intent": "Update invoice via ket serve --cert"
        }),
    );
    assert_eq!(bob_land["ok"], true, "{bob_land}");
    assert_eq!(bob_land["status"], "collapsed");
    assert_eq!(bob_land["frontier"], "F2");

    assert_no_daemon_files(&root);

    let alice_status = alice.close_and_wait_exit(Duration::from_secs(10));
    let bob_status = bob.close_and_wait_exit(Duration::from_secs(10));
    assert!(alice_status.success(), "alice exit: {alice_status:?}");
    assert!(bob_status.success(), "bob exit: {bob_status:?}");
    assert_no_daemon_files(&root);

    let ws = open_ws_with_home(&root);
    assert_eq!(ws.repo.frontier_id(), "F2");
    assert_eq!(ws.log.entries.len(), 2);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    assert!(!ws.keys.has_private_key("alice"));
    assert!(!ws.keys.has_private_key("bob"));
    assert!(list_stored_drafts(&root).unwrap().is_empty());
}

#[test]
fn multi_client_foreground_prevents_live_promotion_and_delegates_when_service_enabled() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def price():\n    return 0\n").unwrap();
    run_ok(&root, &["init"]);

    let (alice_cert, alice_key) = issue_actor_credentials(&root, "alice", "m", 3600);
    let (bob_cert, bob_key) = issue_actor_credentials(&root, "bob", "m", 3600);

    let service_fail = ket(&root)
        .args([
            "agent-proxy",
            "--backend",
            "service",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!service_fail.status.success());
    let stderr = String::from_utf8_lossy(&service_fail.stderr);
    assert!(
        stderr.contains("No active workspace daemon/service"),
        "expected actionable service error: {stderr}"
    );
    assert_no_daemon_files(&root);

    let mut alice = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let mut bob = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--cert",
            bob_cert.to_str().unwrap(),
            "--key",
            bob_key.to_str().unwrap(),
        ],
    );
    assert_no_daemon_files(&root);

    alice.rpc("resources/subscribe", &json!({ "uri": "ket://frontier" }));
    bob.rpc(
        "resources/subscribe",
        &json!({ "uri": "ket://superpositions" }),
    );
    assert_eq!(
        alice.tool("ket_read", &json!({ "symbol": "price" }))["baseFrontier"],
        "F0"
    );
    assert_eq!(
        bob.tool("ket_read", &json!({ "symbol": "price" }))["baseFrontier"],
        "F0"
    );

    let left = alice.tool(
        "ket_land",
        &json!({ "symbol": "price", "code": "def price():\n    return 1\n" }),
    );
    assert_eq!(left["status"], "collapsed", "{left}");
    let right = bob.tool(
        "ket_land",
        &json!({ "symbol": "price", "code": "def price():\n    return 2\n" }),
    );
    assert_eq!(right["status"], "superposition", "{right}");

    let bob_update = bob.wait_update("ket://superpositions", Duration::from_secs(10));
    assert_eq!(bob_update["params"]["uri"], "ket://superpositions");
    let resolved = bob.tool(
        "ket_resolve",
        &json!({
            "symbol": "price",
            "code": "def price():\n    return 3\n",
            "rationale": "Combine concurrent foreground edits"
        }),
    );
    assert_eq!(resolved["ok"], true, "{resolved}");
    let alice_update = alice.wait_update("ket://frontier", Duration::from_secs(10));
    assert_eq!(alice_update["params"]["uri"], "ket://frontier");
    assert_eq!(alice.read_resource("ket://frontier")["frontier"], "F2");
    assert_no_daemon_files(&root);

    assert!(alice.close_and_wait_exit(Duration::from_secs(10)).success());
    assert!(bob.close_and_wait_exit(Duration::from_secs(10)).success());
    assert_no_daemon_files(&root);

    let mut daemon = ChildGuard(
        ket(&root)
            .args([
                "daemon",
                "start",
                "--foreground",
                ".",
                "--profile",
                "agent",
                "--port",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let wait_start = Instant::now();
    let descriptor: Value = loop {
        if let Ok(raw) = fs::read(root.join(".ket/daemon.json")) {
            if let Ok(parsed) = serde_json::from_slice::<Value>(&raw) {
                break parsed;
            }
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none() && wait_start.elapsed() < Duration::from_secs(20),
            "daemon failed to publish descriptor"
        );
        thread::sleep(Duration::from_millis(25));
    };

    let conflict_out = ket(&root)
        .args([
            "agent-proxy",
            "--backend",
            "embedded",
            "--daemon",
            descriptor["addr"].as_str().unwrap(),
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!conflict_out.status.success());

    let mut delegated = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "service",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let delegated_tools = delegated.rpc("tools/list", &json!({}))["tools"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(
        delegated_tools, 7,
        "service backend should delegate to the active agent-profile daemon"
    );
    let delegated_land = delegated.tool(
        "ket_land",
        &json!({ "symbol": "price", "code": "def price():\n    return 4\n" }),
    );
    assert_eq!(delegated_land["ok"], true, "{delegated_land}");
    assert_eq!(delegated_land["frontier"], "F3");
    assert!(delegated
        .close_and_wait_exit(Duration::from_secs(10))
        .success());

    let mut embedded = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--profile",
            "full",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let embedded_tools = embedded.rpc("tools/list", &json!({}))["tools"]
        .as_array()
        .unwrap()
        .len();
    assert!(
        embedded_tools > 7,
        "embedded backend must stay in-process with its own full profile instead of delegating to agent daemon"
    );
    assert_eq!(embedded.read_resource("ket://frontier")["frontier"], "F3");
    assert!(embedded
        .close_and_wait_exit(Duration::from_secs(10))
        .success());
}

#[test]
fn foreground_cancellation_aborts_before_commit_and_preserves_draft() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def price():\n    return 1\n").unwrap();
    run_ok(&root, &["init"]);
    let (alice_cert, alice_key) = issue_actor_credentials(&root, "alice", "m", 3600);

    let mut client = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--unsafe-unsandboxed-witnesses",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    assert_no_daemon_files(&root);

    let check_id = client.send_request(
        "tools/call",
        &json!({
            "name": "ket_read",
            "arguments": { "symbol": "price" },
            "_meta": { "progressToken": "prog-read-1" }
        }),
    );
    let read_resp = client.recv_for(check_id, Duration::from_secs(15));
    assert!(read_resp["error"].is_null(), "{read_resp}");
    assert!(
        client
            .progress
            .iter()
            .any(|p| p["params"]["progressToken"] == "prog-read-1"),
        "expected progress notification in foreground stdio: {:?}",
        client.progress
    );

    let land_id = client.send_request(
        "tools/call",
        &json!({
            "name": "ket_land",
            "arguments": {
                "symbol": "price",
                "code": "def price():\n    return 77\n",
                "intent": "Should be cancelled mid-verification",
                "witnesses": [{
                    "id": "slow-check",
                    "description": "Deliberately slow witness for cancellation test",
                    "code": "import time\ntime.sleep(1.5)\nassert price() > 0\n",
                    "targetNodes": ["py_fn_m_price"]
                }]
            }
        }),
    );
    thread::sleep(Duration::from_millis(250));
    client.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": land_id, "reason": "User aborted edit" }
    }));

    let ping = client.rpc("ping", &json!({}));
    assert_eq!(ping, json!({}));
    thread::sleep(Duration::from_millis(1600));

    let frontier = client.read_resource("ket://frontier");
    assert_eq!(
        frontier["frontier"], "F0",
        "cancelled land must never advance the authoritative frontier"
    );

    let drafts = client.read_resource("ket://drafts");
    let entries = drafts["drafts"].as_array().unwrap();
    assert!(
        entries.iter().any(|d| {
            d["status"] == "cancelled"
                && d["arguments"]["intent"] == "Should be cancelled mid-verification"
                && d["alreadyCommitted"] == false
        }),
        "expected cancelled recoverable draft in ket://drafts, got: {drafts}"
    );
    assert!(client
        .close_and_wait_exit(Duration::from_secs(10))
        .success());
    assert_no_daemon_files(&root);

    let ws_after = open_ws_with_home(&root);
    assert_eq!(ws_after.repo.frontier_id(), "F0");
    assert!(ws_after.log.entries.is_empty());
}

#[test]
fn eof_and_crash_release_resources_escalate_superpositions_and_preserve_recoverable_drafts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 1\n\ndef discount():\n    return 0\n",
    )
    .unwrap();
    fs::write(root.join("billing.py"), "def invoice():\n    return 10\n").unwrap();
    run_ok(&root, &["init"]);

    let (alice_cert, alice_key) = issue_actor_credentials(&root, "alice", "pricing", 3600);
    let (bob_cert, bob_key) = issue_actor_credentials(&root, "bob", "billing", 3600);
    let (carol_cert, carol_key) = issue_actor_credentials(&root, "carol", "pricing", 3600);

    let mut alice = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let checked = alice.tool(
        "ket_check",
        &json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 55\n"
        }),
    );
    assert_eq!(checked["ok"], true, "{checked}");

    let failed = alice.tool(
        "ket_check",
        &json!({
            "symbol": "pricing::discount",
            "code": "def discount(:\n    return ???\n"
        }),
    );
    assert_eq!(failed["ok"], false, "{failed}");
    assert!(alice.close_and_wait_exit(Duration::from_secs(10)).success());

    let raw_drafts = list_stored_drafts(&root).unwrap();
    assert!(!raw_drafts.is_empty());
    let alice_key_raw = fs::read_to_string(&alice_key).unwrap();
    let alice_cert_raw = fs::read_to_string(&alice_cert).unwrap();
    let drafts_dir = root.join(".ket/mcp-drafts");
    for entry in fs::read_dir(&drafts_dir).unwrap().flatten() {
        let path = entry.path();
        let body = fs::read_to_string(&path).unwrap();
        assert!(!body.contains(&alice_key_raw));
        assert!(!body.contains(&alice_cert_raw));
        assert!(!body.contains("clientSignature"));
        assert!(!body.contains("privateKeyB64"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    let mut bob = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            bob_cert.to_str().unwrap(),
            "--key",
            bob_key.to_str().unwrap(),
        ],
    );
    let bob_drafts = bob.read_resource("ket://drafts");
    assert_eq!(
        bob_drafts["count"], 0,
        "isolated actor bob must not see alice's restricted-module drafts: {bob_drafts}"
    );
    assert!(bob.close_and_wait_exit(Duration::from_secs(10)).success());

    let mut alice_reconnected = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let alice_drafts = alice_reconnected.read_resource("ket://drafts");
    let checked_draft = alice_drafts["drafts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["status"] == "checked")
        .expect("missing checked draft after EOF")
        .clone();
    assert_eq!(checked_draft["arguments"]["symbol"], "pricing::price");
    let mut recovered_args = checked_draft["arguments"].clone();
    recovered_args["operationId"] = json!("op-recovered-land-1");
    let landed = alice_reconnected.tool("ket_land", &recovered_args);
    assert_eq!(landed["ok"], true, "{landed}");
    let landed_patch_id = landed["patchId"].as_str().unwrap().to_owned();

    let mut carol = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            carol_cert.to_str().unwrap(),
            "--key",
            carol_key.to_str().unwrap(),
        ],
    );
    assert_eq!(
        alice_reconnected.tool("ket_read", &json!({ "symbol": "pricing::price" }))["baseFrontier"],
        "F1"
    );
    assert_eq!(
        carol.tool("ket_read", &json!({ "symbol": "pricing::price" }))["baseFrontier"],
        "F1"
    );
    let a2 = alice_reconnected.tool(
        "ket_land",
        &json!({ "symbol": "pricing::price", "code": "def price():\n    return 56\n" }),
    );
    assert_eq!(a2["status"], "collapsed", "{a2}");
    let c2 = carol.tool(
        "ket_land",
        &json!({ "symbol": "pricing::price", "code": "def price():\n    return 57\n" }),
    );
    assert_eq!(c2["status"], "superposition", "{c2}");
    assert_eq!(c2["canSelfResolve"], true, "{c2}");
    assert!(carol.close_and_wait_exit(Duration::from_secs(10)).success());

    let ws_escalated = open_ws_with_home(&root);
    assert_eq!(ws_escalated.repo.active_superpositions.len(), 1);
    assert!(
        ws_escalated.repo.active_superpositions[0]
            .resolution
            .as_ref()
            .is_some_and(|r| r.escalated),
        "closing the foreground stdio session owning a superposition must escalate it"
    );
    drop(ws_escalated);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let simulated_committed = McpDraftRecord {
        schema_version: MCP_DRAFTS_SCHEMA_VERSION,
        draft_id: "crash-committed".into(),
        session_id: "crashed-sess".into(),
        actor_id: Some("alice".into()),
        tool: "ket_land".into(),
        status: McpDraftStatus::InFlight,
        base_frontier: Some("F0".into()),
        operation_id: Some("op-recovered-land-1".into()),
        target_key: Some("symbol:pricing::price".into()),
        reason: None,
        created_at: now,
        updated_at: now,
        arguments: json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 55\n",
            "operationId": "op-recovered-land-1"
        }),
    };
    let simulated_uncommitted = McpDraftRecord {
        schema_version: MCP_DRAFTS_SCHEMA_VERSION,
        draft_id: "crash-uncommitted".into(),
        session_id: "crashed-sess".into(),
        actor_id: Some("alice".into()),
        tool: "ket_land".into(),
        status: McpDraftStatus::InFlight,
        base_frontier: Some("F1".into()),
        operation_id: Some("op-never-landed-999".into()),
        target_key: Some("symbol:pricing::price".into()),
        reason: None,
        created_at: now,
        updated_at: now,
        arguments: json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 99\n",
            "operationId": "op-never-landed-999"
        }),
    };
    ket_crypto::persistence::write_private(
        &drafts_dir.join("crash-committed.json"),
        &serde_json::to_vec_pretty(&simulated_committed).unwrap(),
        true,
    )
    .unwrap();
    ket_crypto::persistence::write_private(
        &drafts_dir.join("crash-uncommitted.json"),
        &serde_json::to_vec_pretty(&simulated_uncommitted).unwrap(),
        true,
    )
    .unwrap();

    alice_reconnected.kill_hard();
    assert_no_daemon_files(&root);

    let mut recovery = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );
    let recovered = recovery.read_resource("ket://drafts");
    let list = recovered["drafts"].as_array().unwrap();
    let committed_view = list
        .iter()
        .find(|d| d["draftId"] == "crash-committed")
        .expect("missing crash-committed draft");
    assert_eq!(committed_view["alreadyCommitted"], true, "{committed_view}");
    assert_eq!(
        committed_view["committedPatchId"], landed_patch_id,
        "{committed_view}"
    );
    let uncommitted_view = list
        .iter()
        .find(|d| d["draftId"] == "crash-uncommitted")
        .expect("missing crash-uncommitted draft");
    assert_eq!(
        uncommitted_view["alreadyCommitted"], false,
        "{uncommitted_view}"
    );
    assert!(uncommitted_view["committedPatchId"].is_null());
    assert!(recovery
        .close_and_wait_exit(Duration::from_secs(10))
        .success());
    assert_no_daemon_files(&root);
}

#[test]
fn foreground_credential_rotation_and_scope_widening_rejection_without_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def price():\n    return 1\n\ndef discount():\n    return 0\n",
    )
    .unwrap();
    run_ok(&root, &["init"]);

    let mut ws_init = open_ws_with_home(&root);
    let ca_key = ws_init.local_signer().unwrap();
    ws_init.add_trusted_ca(&ca_key);
    ws_init.persist_all().unwrap();
    let ca_pub_path = tmp.path().join("ca.pub");
    fs::write(
        &ca_pub_path,
        serde_json::to_vec_pretty(&ca_key.public_only()).unwrap(),
    )
    .unwrap();
    drop(ws_init);

    let alice_key = ActorKeyPair::generate("alice").unwrap();
    let alice_key_path = tmp.path().join("alice.key");
    fs::write(
        &alice_key_path,
        serde_json::to_vec_pretty(&alice_key).unwrap(),
    )
    .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let cert1 = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "fg-cert-1".into(),
            actor_id: "alice".into(),
            subject_public_key_b64: alice_key.public_key_b64.clone(),
            issuer_id: ca_key.actor_id.clone(),
            issuer_cert_id: None,
            not_before: now.saturating_sub(1),
            not_after: now + 2,
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["pricing".into()],
                allowed_read_modules: vec!["pricing".into()],
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();
    let cert2 = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "fg-cert-2".into(),
            actor_id: "alice".into(),
            subject_public_key_b64: alice_key.public_key_b64.clone(),
            issuer_id: ca_key.actor_id.clone(),
            issuer_cert_id: None,
            not_before: now.saturating_sub(1),
            not_after: now + 3600,
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["pricing".into()],
                allowed_read_modules: vec!["pricing".into()],
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();
    let cert1_path = tmp.path().join("alice-1.cert");
    let cert2_path = tmp.path().join("alice-2.cert");
    fs::write(&cert1_path, serde_json::to_vec_pretty(&cert1).unwrap()).unwrap();
    fs::write(&cert2_path, serde_json::to_vec_pretty(&cert2).unwrap()).unwrap();

    let renew_cmd = format!(
        "python3 -c \"import sys; sys.stdout.write(open(r'{}').read())\"",
        cert2_path.display()
    );

    let mut client = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            cert1_path.to_str().unwrap(),
            "--key",
            alice_key_path.to_str().unwrap(),
            "--ca-pubkey-file",
            ca_pub_path.to_str().unwrap(),
            "--renew-cmd",
            &renew_cmd,
            "--renew-margin-ratio",
            "0.5",
            "--renew-margin-secs",
            "2",
        ],
    );
    assert_no_daemon_files(&root);

    let first = client.tool(
        "ket_land",
        &json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 10\n"
        }),
    );
    assert_eq!(first["ok"], true, "{first}");

    thread::sleep(Duration::from_secs(3));

    let second = client.tool(
        "ket_land",
        &json!({
            "symbol": "pricing::price",
            "code": "def price():\n    return 20\n"
        }),
    );
    assert_eq!(second["ok"], true, "{second}");
    assert_eq!(second["frontier"], "F2");
    assert!(client
        .close_and_wait_exit(Duration::from_secs(10))
        .success());
    assert_no_daemon_files(&root);

    let widened_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "fg-cert-widened".into(),
            actor_id: "alice".into(),
            subject_public_key_b64: alice_key.public_key_b64,
            issuer_id: ca_key.actor_id.clone(),
            issuer_cert_id: None,
            not_before: now.saturating_sub(1),
            not_after: now + 3600,
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["*".into()],
                allowed_read_modules: vec!["*".into()],
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();
    let widened_path = tmp.path().join("alice-widened.cert");
    fs::write(
        &widened_path,
        serde_json::to_vec_pretty(&widened_cert).unwrap(),
    )
    .unwrap();
    let bad_renew_cmd = format!(
        "python3 -c \"import sys; sys.stdout.write(open(r'{}').read())\"",
        widened_path.display()
    );
    let mut rejecting = StdioClient::start(
        &root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--cert",
            cert1_path.to_str().unwrap(),
            "--key",
            alice_key_path.to_str().unwrap(),
            "--ca-pubkey-file",
            ca_pub_path.to_str().unwrap(),
            "--renew-cmd",
            &bad_renew_cmd,
            "--renew-margin-ratio",
            "0.5",
            "--renew-margin-secs",
            "2",
        ],
    );
    let widened_resp = rejecting.rpc_raw(
        "tools/call",
        &json!({
            "name": "ket_land",
            "arguments": {
                "symbol": "pricing::price",
                "code": "def price():\n    return 30\n"
            }
        }),
    );
    assert!(
        !widened_resp["error"].is_null(),
        "widened certificate renewal must fail closed in foreground stdio: {widened_resp}"
    );
    assert!(rejecting
        .close_and_wait_exit(Duration::from_secs(10))
        .success());
    assert_no_daemon_files(&root);
}

#[test]
fn foreground_mcp_verification_parity_with_cli_check_and_land() {
    let tmp = tempfile::tempdir().unwrap();
    let cli_root = tmp.path().join("ws-cli");
    let mcp_root = tmp.path().join("ws-mcp");
    for dir in [&cli_root, &mcp_root] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("pricing.py"), "def price():\n    return 10\n").unwrap();
        run_ok(dir, &["init"]);
        let mut ws = open_ws_with_home(dir);
        ws.unsafe_unsandboxed_witnesses = true;
        let signer = ws.local_signer().unwrap();
        let mut prep_args = json!({
            "actorId": signer.actor_id,
            "symbol": "pricing::price",
            "code": "def price():\n    return 10\n",
            "intent": "Register positive-price witness",
            "witnesses": [{
                "id": "positive-price",
                "description": "price must remain positive",
                "code": "assert price() > 0\n",
                "targetNodes": ["py_fn_pricing_price"]
            }],
            "prepareOnly": true
        });
        let prep = ws.call_tool("ket_land", &prep_args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        let sig = ket_crypto::sign_patch(&mut patch, &signer).unwrap();
        prep_args["prepareOnly"] = json!(false);
        prep_args["clientSignature"] = json!(sig);
        let seeded = ws.call_tool("ket_land", &prep_args).unwrap();
        assert_eq!(seeded["ok"], true, "{seeded}");
        drop(ws);
        if dir == &cli_root {
            run_ok(dir, &["sync", "--local"]);
        }
    }

    let (alice_cert, alice_key) = issue_actor_credentials(&mcp_root, "alice", "pricing", 3600);
    let mut mcp = StdioClient::start(
        &mcp_root,
        &[
            "agent-proxy",
            "--backend",
            "embedded",
            "--unsafe-unsandboxed-witnesses",
            "--cert",
            alice_cert.to_str().unwrap(),
            "--key",
            alice_key.to_str().unwrap(),
        ],
    );

    let broken = "def price():\n    return -5\n";
    fs::write(cli_root.join("pricing.py"), broken).unwrap();
    let cli_bad_check = ket(&cli_root)
        .args(["--json", "check", "--unsafe-unsandboxed-witnesses"])
        .output()
        .unwrap();
    assert!(!cli_bad_check.status.success());
    let cli_bad_check_json: Value = serde_json::from_slice(&cli_bad_check.stdout).unwrap();
    assert_eq!(cli_bad_check_json["ok"], false);

    let mcp_bad_check = mcp.tool(
        "ket_check",
        &json!({ "symbol": "pricing::price", "code": broken }),
    );
    assert_eq!(mcp_bad_check["ok"], false, "{mcp_bad_check}");
    assert_eq!(mcp.read_resource("ket://frontier")["frontier"], "F1");

    let valid = "def price():\n    return 25\n";
    fs::write(cli_root.join("pricing.py"), valid).unwrap();
    let cli_ok_check = ket(&cli_root)
        .args(["--json", "check", "--unsafe-unsandboxed-witnesses"])
        .output()
        .unwrap();
    assert!(cli_ok_check.status.success(), "{cli_ok_check:?}");
    let cli_ok_check_json: Value = serde_json::from_slice(&cli_ok_check.stdout).unwrap();
    assert_eq!(cli_ok_check_json["ok"], true);

    let cli_ok_land = ket(&cli_root)
        .args(["--json", "land", "--unsafe-unsandboxed-witnesses", "-m", "good"])
        .output()
        .unwrap();
    assert!(cli_ok_land.status.success(), "{cli_ok_land:?}");
    let cli_ok_land_json: Value = serde_json::from_slice(&cli_ok_land.stdout).unwrap();
    assert_eq!(cli_ok_land_json["ok"], true);
    assert_eq!(cli_ok_land_json["frontier"], "F2");

    let mcp_ok_check = mcp.tool(
        "ket_check",
        &json!({ "symbol": "pricing::price", "code": valid }),
    );
    assert_eq!(mcp_ok_check["ok"], true, "{mcp_ok_check}");
    let mcp_ok_land = mcp.tool(
        "ket_land",
        &json!({ "symbol": "pricing::price", "code": valid, "intent": "good" }),
    );
    assert_eq!(mcp_ok_land["ok"], true, "{mcp_ok_land}");
    assert_eq!(mcp_ok_land["frontier"], "F2");

    fs::write(cli_root.join("pricing.py"), broken).unwrap();
    let cli_bad_land = ket(&cli_root)
        .args(["--json", "land", "--unsafe-unsandboxed-witnesses", "-m", "bad"])
        .output()
        .unwrap();
    assert!(!cli_bad_land.status.success());
    let cli_bad_land_json: Value = serde_json::from_slice(&cli_bad_land.stdout).unwrap();
    assert_eq!(cli_bad_land_json["ok"], false);

    let mcp_bad_land = mcp.tool(
        "ket_land",
        &json!({ "symbol": "pricing::price", "code": broken, "intent": "bad" }),
    );
    assert_eq!(mcp_bad_land["ok"], false, "{mcp_bad_land}");
    assert_eq!(mcp.read_resource("ket://frontier")["frontier"], "F2");
    assert!(mcp.close_and_wait_exit(Duration::from_secs(10)).success());
    assert_no_daemon_files(&mcp_root);

    let cli_ws = open_ws_with_home(&cli_root);
    let mcp_ws = open_ws_with_home(&mcp_root);
    assert_eq!(cli_ws.repo.frontier_id(), mcp_ws.repo.frontier_id());
    assert_eq!(
        cli_ws.repo.graph.get_node("py_fn_pricing_price").unwrap().body,
        mcp_ws.repo.graph.get_node("py_fn_pricing_price").unwrap().body
    );
    let _ = ket(&cli_root).args(["daemon", "stop"]).output();
}
