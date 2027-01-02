use ket_crypto::{persistence::WorkspaceLock, sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_workspace::workspace::{
    ensure_genesis_in_child_if_needed, genesis_already_published, KetWorkspaceServer, McpProfile,
    GENESIS_IN_PROCESS_ENV,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct FreshRepo {
    _temp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl FreshRepo {
    fn new_python() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let home = temp.path().join("home");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(
            root.join("billing.py"),
            "def compute_total(subtotal, tax):\n    return subtotal + tax\n\ndef compute_discount(subtotal):\n    return subtotal // 10\n",
        )
        .unwrap();
        fs::write(
            root.join("test_billing.py"),
            "from billing import compute_total\n\ndef test_compute_total():\n    assert compute_total(10, 2) == 12\n",
        )
        .unwrap();
        fs::write(
            root.join("secrets_mod.py"),
            "def internal_audit_token():\n    return \"internal-only\"\n",
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            home,
        }
    }

    fn ket_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(&self.root)
            .env("KET_HOME", &self.home)
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove(GENESIS_IN_PROCESS_ENV);
        cmd
    }
}

struct StdioMcpClient {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl StdioMcpClient {
    fn spawn(root: &Path, profile: &str, extra_env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.args(["serve", &root.to_string_lossy(), "--profile", profile])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: &Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "EOF waiting for response to {name}");
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert!(resp.get("error").is_none(), "RPC error for {name}: {resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    fn close_and_wait(mut self) {
        self.stdin = None;
        let status = self.child.wait().unwrap();
        assert!(status.success(), "ket serve exited with {status}");
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn embedded_serve_runs_one_genesis_worker_only_on_first_open() {
    let repo = FreshRepo::new_python();
    for expected_workers in [1, 0] {
        let output = repo
            .ket_cmd()
            .args(["serve", ".", "--backend", "embedded"])
            .env("KET_PROFILE_STARTUP", "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(
            stderr.matches("workspace.genesis_child_total").count(),
            expected_workers,
            "{stderr}"
        );
        assert!(genesis_already_published(&repo.root));
    }
}

#[test]
fn fresh_foreground_serve_publishes_atomically_without_listeners_or_held_locks() {
    let repo = FreshRepo::new_python();
    assert!(!genesis_already_published(&repo.root));

    let mut client = StdioMcpClient::spawn(
        &repo.root,
        "full",
        &[
            ("KET_DAEMON_TOKEN", "parent-daemon-secret"),
            ("KET_WEBHOOK_SECRET", "parent-webhook-secret"),
            ("KET_REMOTE_TOKEN", "parent-remote-secret"),
        ],
    );

    let search = client.call_tool(1, "ket_search", &json!({"query": "compute", "limit": 5}));
    let matches = search["matches"].as_array().unwrap();
    assert!(!matches.is_empty(), "expected search matches: {search}");

    assert!(genesis_already_published(&repo.root));
    assert!(repo.root.join(".ket/search/index.v1.bin").is_file());
    assert!(repo.root.join(".ket/witness-index.bin").is_file());
    assert!(
        !repo.root.join(".ket/daemon.json").exists(),
        "foreground serve must not spawn extra HTTP listeners"
    );
    assert!(
        !repo.root.join(".ket/daemon.lock").exists(),
        "foreground serve must not acquire daemon.lock"
    );

    let lock = WorkspaceLock::try_acquire(&repo.root.join(".ket"))
        .unwrap()
        .expect("workspace lock must not remain held after fresh serve opens");
    drop(lock);

    let read_plain = client.call_tool(
        2,
        "ket_read",
        &json!({"symbol": "billing::compute_total", "includeContext": false}),
    );
    assert!(read_plain["code"].as_str().unwrap().contains("return subtotal + tax"));

    let metrics = client.call_tool(3, "ket_metrics", &json!({}));
    assert!(metrics["memoryAttribution"].is_object());

    client.close_and_wait();
}

#[test]
fn simultaneous_fresh_initializers_converge_without_duplicate_ingestion_or_corruption() {
    let repo = FreshRepo::new_python();
    let root = repo.root.clone();

    let mut handles = Vec::with_capacity(4);
    for idx in 0..4 {
        let root = root.clone();
        handles.push(thread::spawn(move || {
            let mut client = StdioMcpClient::spawn(&root, "agent", &[]);
            let res = client.call_tool(
                idx + 1,
                "ket_search",
                &json!({"query": "compute_total", "limit": 5}),
            );
            let symbols: Vec<String> = res["matches"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["symbol"].as_str().unwrap().to_string())
                .collect();
            assert!(symbols.iter().any(|s| s == "billing::compute_total"));
            client.close_and_wait();
            symbols
        }));
    }

    let all: Vec<Vec<String>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for symbols in &all[1..] {
        assert_eq!(symbols, &all[0]);
    }
    assert!(genesis_already_published(&repo.root));
}

#[test]
fn fresh_child_isolation_matches_in_process_parity_for_search_auth_fidelity_witness_and_edits() {
    let isolated = FreshRepo::new_python();
    let in_process = FreshRepo::new_python();

    let mut isolated_client = StdioMcpClient::spawn(&isolated.root, "full", &[]);
    let mut in_proc_client = StdioMcpClient::spawn(
        &in_process.root,
        "full",
        &[(GENESIS_IN_PROCESS_ENV, "1")],
    );

    let s_iso = isolated_client.call_tool(1, "ket_search", &json!({"query": "compute", "limit": 10}));
    let s_inp = in_proc_client.call_tool(1, "ket_search", &json!({"query": "compute", "limit": 10}));
    assert_eq!(s_iso["matches"], s_inp["matches"]);

    let r_iso = isolated_client.call_tool(
        2,
        "ket_read",
        &json!({"symbol": "billing::compute_total", "includeContext": true}),
    );
    let r_inp = in_proc_client.call_tool(
        2,
        "ket_read",
        &json!({"symbol": "billing::compute_total", "includeContext": true}),
    );
    assert_eq!(r_iso["code"], r_inp["code"]);
    assert_eq!(r_iso["nodeId"], r_inp["nodeId"]);

    isolated_client.close_and_wait();
    in_proc_client.close_and_wait();

    let mut ws_iso = KetWorkspaceServer::open_with_genesis_child(
        &isolated.root,
        None,
        McpProfile::Full,
        Some(isolated.home.clone()),
        Path::new(env!("CARGO_BIN_EXE_ket")),
        false,
        None,
    )
    .unwrap();
    let ws_inp = KetWorkspaceServer::new_with_key_home(
        &in_process.root,
        None,
        McpProfile::Full,
        Some(in_process.home.clone()),
    )
    .unwrap();
    assert_eq!(
        ws_iso.repo.graph.merkle_root_hex(),
        ws_inp.repo.graph.merkle_root_hex(),
        "child-isolated and in-process genesis must produce identical Merkle roots"
    );

    let restricted = ActorKeyPair::generate("reader-restricted").unwrap();
    let policy = CapabilityPolicy {
        allowed_read_modules: vec!["billing".to_string()],
        ..CapabilityPolicy::default()
    };
    ws_iso.register_public_key_agent("reader-restricted", &restricted.public_key_b64, policy);

    let denied = ws_iso
        .call_tool(
            "ket_read",
            &json!({"actorId": "reader-restricted", "symbol": "secrets_mod::internal_audit_token"}),
        )
        .unwrap();
    assert_eq!(denied["ok"], false, "restricted read must fail closed: {denied}");

    let allowed = ws_iso
        .call_tool(
            "ket_read",
            &json!({"actorId": "reader-restricted", "symbol": "billing::compute_total"}),
        )
        .unwrap();
    assert_eq!(allowed["ok"], true, "allowed read must succeed: {allowed}");

    let editor = ActorKeyPair::generate("editor").unwrap();
    ws_iso.register_public_key_agent("editor", &editor.public_key_b64, CapabilityPolicy::default());
    let mut land_args = json!({
        "actorId": "editor",
        "module": "billing",
        "symbol": "compute_total",
        "code": "def compute_total(subtotal, tax):\n    return subtotal + tax + 1\n",
        "prepareOnly": true
    });
    let prep = ws_iso.call_tool("ket_land", &land_args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    land_args["prepareOnly"] = json!(false);
    land_args["clientSignature"] = json!(sign_patch(&mut patch, &editor).unwrap());
    let landed = ws_iso.call_tool("ket_land", &land_args).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    drop(ws_iso);

    let mut reopened = StdioMcpClient::spawn(&isolated.root, "full", &[]);
    let after = reopened.call_tool(
        1,
        "ket_read",
        &json!({"symbol": "billing::compute_total", "includeContext": false}),
    );
    assert!(after["code"]
        .as_str()
        .unwrap()
        .contains("return subtotal + tax + 1"));
    reopened.close_and_wait();

    let fsck = ket_workspace::workspace::maintenance::fsck(&isolated.root, false, None).unwrap();
    assert!(fsck.starts_with("OK."), "fsck after durable edit failed: {fsck}");
}

#[test]
fn child_failure_surfaces_error_and_leaves_no_partial_genesis() {
    let repo = FreshRepo::new_python();
    let script_dir = tempfile::tempdir().unwrap();

    #[cfg(unix)]
    let (failing_exe, noop_exe) = {
        use std::os::unix::fs::PermissionsExt;
        let fail = script_dir.path().join("fail-worker.sh");
        fs::write(
            &fail,
            "#!/bin/sh\necho 'simulated worker failure: ENOSPC' >&2\nexit 17\n",
        )
        .unwrap();
        fs::set_permissions(&fail, fs::Permissions::from_mode(0o755)).unwrap();

        let noop = script_dir.path().join("noop-worker.sh");
        fs::write(&noop, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&noop, fs::Permissions::from_mode(0o755)).unwrap();
        (fail, noop)
    };

    #[cfg(windows)]
    let (failing_exe, noop_exe) = {
        let fail = script_dir.path().join("fail-worker.cmd");
        fs::write(
            &fail,
            "@echo off\r\necho simulated worker failure: ENOSPC 1>&2\r\nexit /b 17\r\n",
        )
        .unwrap();
        let noop = script_dir.path().join("noop-worker.cmd");
        fs::write(&noop, "@echo off\r\nexit /b 0\r\n").unwrap();
        (fail, noop)
    };

    let err = ensure_genesis_in_child_if_needed(
        &failing_exe,
        &repo.root,
        &repo.root,
        None,
        false,
        None,
    )
    .unwrap_err();
    assert!(err.contains("17"), "expected exit code in error: {err}");
    assert!(
        err.contains("simulated worker failure: ENOSPC"),
        "expected stderr diagnostic in error: {err}"
    );
    assert!(!genesis_already_published(&repo.root));

    let noop_err = ensure_genesis_in_child_if_needed(
        &noop_exe,
        &repo.root,
        &repo.root,
        None,
        false,
        None,
    )
    .unwrap_err();
    assert!(
        noop_err.contains("without publishing"),
        "expected missing publication error: {noop_err}"
    );
    assert!(!genesis_already_published(&repo.root));
}

#[cfg(unix)]
#[test]
fn child_environment_contains_no_inherited_parent_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let repo = FreshRepo::new_python();
    let script_dir = tempfile::tempdir().unwrap();
    let dump_path = script_dir.path().join("env.txt");
    let probe = script_dir.path().join("dump-env.sh");
    fs::write(
        &probe,
        format!(
            "#!/bin/sh\nenv > '{}'\nexit 1\n",
            dump_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();

    let err = ensure_genesis_in_child_if_needed(&probe, &repo.root, &repo.root, None, false, None)
        .unwrap_err();
    assert!(err.contains("exit code 1"));
    let dumped = fs::read_to_string(&dump_path).unwrap();
    for secret_key in [
        "KET_HOME=",
        "KET_DAEMON_TOKEN=",
        "KET_WEBHOOK_SECRET=",
        "KET_REMOTE_TOKEN=",
        "KET_SIGNING_KEY=",
        "KET_ENCRYPTION_KEY=",
        "KET_OIDC_TOKEN=",
        "KET_SERVER_ADMIN_TOKEN=",
    ] {
        assert!(
            !dumped.contains(secret_key),
            "spawned genesis child must not inherit {secret_key}\nenv:\n{dumped}"
        );
    }
}

#[cfg(unix)]
#[test]
fn cancellation_terminates_and_reaps_child_and_descendant_process_group() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let repo = FreshRepo::new_python();
    let script_dir = tempfile::tempdir().unwrap();
    let pid_file = script_dir.path().join("grandchild.pid");
    let slow = script_dir.path().join("slow-worker.sh");
    fs::write(
        &slow,
        format!(
            "#!/bin/sh\nsleep 60 &\necho $! > '{}'\nwait\n",
            pid_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let pid_wait = pid_file.clone();
    let trigger = thread::spawn(move || {
        let start = Instant::now();
        while !pid_wait.is_file() && start.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(50));
        cancel_trigger.store(true, Ordering::Relaxed);
    });

    let t0 = Instant::now();
    let err = ensure_genesis_in_child_if_needed(
        &slow,
        &repo.root,
        &repo.root,
        None,
        false,
        Some(&cancel),
    )
    .unwrap_err();
    trigger.join().unwrap();

    assert!(err.contains("cancelled"), "expected cancellation error: {err}");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "cancellation should abort promptly"
    );
    assert!(!genesis_already_published(&repo.root));

    let grandchild_pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut alive = true;
    while Instant::now() < deadline {
        let out = Command::new("ps")
            .args(["-p", &grandchild_pid.to_string(), "-o", "pid="])
            .output()
            .unwrap();
        if String::from_utf8_lossy(&out.stdout).trim().is_empty() {
            alive = false;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(
        !alive,
        "descendant process {grandchild_pid} must be reaped after cancellation"
    );
}

#[test]
fn interrupted_publication_artifacts_are_swept_and_recovered_on_next_serve() {
    let repo = FreshRepo::new_python();
    let checkpoints = repo.root.join(".ket/checkpoints");
    let graph = repo.root.join(".ket/graph");
    let search = repo.root.join(".ket/search");
    let staging = repo.root.join(".ket/.staging-objects-interrupted");
    for d in [&checkpoints, &graph, &search, &staging] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(checkpoints.join("genesis.pack"), b"corrupt-partial-pack").unwrap();
    fs::write(checkpoints.join(".tmpinterrupted"), b"partial").unwrap();
    fs::write(graph.join(".ket-kgraph-tmp-interrupted"), b"partial").unwrap();
    fs::write(search.join(".ket-sseg-tmp-interrupted"), b"partial").unwrap();
    fs::write(staging.join("blob"), b"partial").unwrap();

    let mut client = StdioMcpClient::spawn(&repo.root, "agent", &[]);
    let res = client.call_tool(1, "ket_search", &json!({"query": "compute_total", "limit": 5}));
    assert!(!res["matches"].as_array().unwrap().is_empty());
    client.close_and_wait();

    assert!(genesis_already_published(&repo.root));
    assert!(!staging.exists());
    assert!(!checkpoints.join(".tmpinterrupted").exists());
    assert!(!graph.join(".ket-kgraph-tmp-interrupted").exists());
    assert!(!search.join(".ket-sseg-tmp-interrupted").exists());
}

struct DaemonStopGuard<'a>(&'a FreshRepo);

impl Drop for DaemonStopGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.ket_cmd().args(["daemon", "stop"]).output();
    }
}

#[test]
fn fresh_managed_daemon_starts_via_child_unloads_and_wakes_preserving_semantics() {
    let repo = FreshRepo::new_python();
    let _stop_guard = DaemonStopGuard(&repo);
    let root_arg = repo.root.to_string_lossy().into_owned();
    let start_out = repo
        .ket_cmd()
        .args([
            "daemon",
            "start",
            &root_arg,
            "--workspace-unload-secs",
            "1",
            "--idle-timeout-secs",
            "120",
        ])
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "daemon start failed: {start_out:?}"
    );
    assert!(genesis_already_published(&repo.root));

    let desc: Value =
        serde_json::from_slice(&fs::read(repo.root.join(".ket/daemon.json")).unwrap()).unwrap();
    let addr = desc["addr"].as_str().unwrap();
    let token = desc["token"].as_str().unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut went_dormant = false;
    while Instant::now() < deadline {
        let metrics: Value = ureq::get(format!("{addr}/api/metrics"))
            .header("Authorization", format!("Bearer {token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        if metrics["workspaceLifecycle"]["state"] == "dormant" {
            went_dormant = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(went_dormant, "fresh managed daemon did not unload on idle");

    let rpc: Value = ureq::post(format!("{addr}/rpc"))
        .header("Authorization", format!("Bearer {token}"))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "ket_search", "arguments": { "query": "compute_total", "limit": 5 } }
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let payload: Value =
        serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(!payload["matches"].as_array().unwrap().is_empty());

    let stop_out = repo.ket_cmd().args(["daemon", "stop"]).output().unwrap();
    assert!(stop_out.status.success(), "daemon stop failed: {stop_out:?}");
}

#[test]
fn standalone_cli_exits_naturally_without_daemon_or_background_residue() {
    let repo = FreshRepo::new_python();
    let out = repo
        .ket_cmd()
        .args(["ingest", &repo.root.to_string_lossy()])
        .output()
        .unwrap();
    assert!(out.status.success(), "ket ingest failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("nodesExtracted:"));
    assert!(
        !repo.root.join(".ket/daemon.json").exists(),
        "standalone ingest must not start a daemon"
    );
    assert!(
        !repo.root.join(".ket/daemon.lock").exists(),
        "standalone ingest must not create daemon.lock"
    );
}

#[test]
fn hidden_genesis_worker_is_not_exposed_in_public_help() {
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(!help.contains("genesis-worker"));
}
