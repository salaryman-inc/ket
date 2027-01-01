use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

struct Repo {
    _temp: tempfile::TempDir,
    root: PathBuf,
}

impl Repo {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("price.py"), "def price():\n    return 1\n").unwrap();
        let repo = Self { _temp: temp, root };
        repo.ok(&["init", "--actor", "alice"]);
        repo
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(&self.root)
            .env("KET_HOME", self.root.parent().unwrap().join("home"))
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_REMOTE_CERT")
            .env_remove("KET_REMOTE_KEY")
            .env("KET_REMOTE_TOKEN", "upstream-secret")
            .args(args);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(out.status.success(), "{args:?} {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn descriptor(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.join(".ket/daemon.json")).unwrap()).unwrap()
    }

    fn events(&self) -> BufReader<TcpStream> {
        let desc = self.descriptor();
        let host = desc["addr"]
            .as_str()
            .unwrap()
            .strip_prefix("http://")
            .unwrap();
        let mut stream = TcpStream::connect(host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET /events HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\n\r\n",
            desc["token"].as_str().unwrap()
        )
        .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("200 OK"));
        reader
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = self.run(&["daemon", "stop"]);
    }
}

#[test]
fn concurrent_clients_reuse_private_registration_and_idle_after_disconnect() {
    let repo = Repo::new();
    let path = repo.root.join(".ket/daemon.json");
    fs::write(&path, "stale").unwrap();
    let children: Vec<_> = (0..4)
        .map(|_| {
            repo.command(&["daemon", "ui"])
                .env("KET_DAEMON_IDLE_TIMEOUT_SECS", "2")
                .spawn()
                .unwrap()
        })
        .collect();
    let mut pids = Vec::new();
    for mut child in children {
        assert!(child.wait().unwrap().success());
        pids.push(repo.descriptor()["pid"].clone());
    }
    assert!(pids.iter().all(|pid| pid == &pids[0]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let events = repo.events();
    thread::sleep(Duration::from_millis(2400));
    assert_eq!(repo.descriptor()["pid"], pids[0]);
    drop(events);
    let start = Instant::now();
    let registration = fs::File::open(repo.root.join(".ket/daemon.lock")).unwrap();
    loop {
        if !path.exists() {
            match registration.try_lock_shared() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => {}
                Err(err) => panic!("Cannot probe daemon registration: {err}"),
            }
        }
        assert!(start.elapsed() < Duration::from_secs(8));
        thread::sleep(Duration::from_millis(50));
    }
    drop(registration);
    assert!(repo.ok(&["daemon", "status"]).contains("Stopped"));
    repo.ok(&["daemon", "start"]);
    assert_ne!(repo.descriptor()["pid"], pids[0]);
}

#[test]
fn standalone_land_does_not_start_daemon_and_explicit_daemon_controls_fail_closed() {
    let repo = Repo::new();
    fs::write(repo.root.join("price.py"), "def price():\n    return 2\n").unwrap();
    repo.ok(&["land"]);
    assert!(!repo.root.join(".ket/daemon.json").exists());
    assert!(!repo.root.join(".ket/daemon.lock").exists());
    assert!(!repo.root.join(".ket/daemon.start.lock").exists());
    assert!(!repo.root.join(".ket/daemon.log").exists());
    assert!(repo.ok(&["daemon", "status"]).contains("Stopped"));

    repo.ok(&["daemon", "start"]);
    let desc = repo.descriptor();
    let addr = desc["addr"].as_str().unwrap();
    let token = desc["token"].as_str().unwrap();
    assert!(repo
        .ok(&["daemon", "ui"])
        .contains(&format!("{addr}/#token={token}")));
    for cmd in ["status", "logs"] {
        let output = repo.ok(&["daemon", cmd]);
        assert!(output.contains(addr) && !output.contains(token));
    }
    assert!(!repo.run(&["daemon", "start"]).status.success());
    let mut fake = desc.clone();
    fake["token"] = "invalid".into();
    let path = repo.root.join(".ket/daemon.json");
    fs::write(&path, fake.to_string()).unwrap();
    assert!(!repo.run(&["daemon", "stop"]).status.success());
    fs::write(path, desc.to_string()).unwrap();
    repo.ok(&["daemon", "stop"]);
    assert!(!repo.root.join(".ket/daemon.json").exists());
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(repo.root.join(".ket/daemon.lock"))
        .unwrap();
    lock.try_lock().expect("daemon stop must release the registration lock");
    drop(lock);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(!repo
        .run(&[
            "daemon",
            "start",
            "--port",
            &listener.local_addr().unwrap().port().to_string()
        ])
        .status
        .success());
    assert!(repo.ok(&["daemon", "logs"]).contains("bind failed"));
}

fn accept_request(listener: &TcpListener) -> (TcpStream, Vec<String>) {
    let start = Instant::now();
    let incoming = loop {
        if let Ok((stream, _)) = listener.accept() {
            break stream;
        }
        assert!(start.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(10));
    };
    incoming.set_nonblocking(false).unwrap();
    incoming
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let headers: Vec<_> = BufReader::new(&incoming)
        .lines()
        .map(Result::unwrap)
        .take_while(|v| !v.is_empty())
        .collect();
    (incoming, headers)
}

#[test]
fn origin_events_are_authenticated_advisories_and_offline_is_local() {
    let repo = Repo::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://{}/v1/repos/org/repo",
        listener.local_addr().unwrap()
    );
    repo.ok(&["remote", "add", "origin", &url]);
    assert!(repo.ok(&["remote", "list"]).contains(&url));
    let file = repo.root.join("price.py");
    let dirty = "def price():\n    return 99\n";
    fs::write(&file, dirty).unwrap();
    repo.ok(&["daemon", "start", "--offline"]);
    repo.ok(&["sync", "--local"]);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    repo.ok(&["daemon", "stop"]);
    repo.ok(&["daemon", "start"]);
    let (mut incoming, headers) = accept_request(&listener);
    assert!(headers[0].starts_with("GET /v1/repos/org/repo/events "));
    assert!(headers
        .iter()
        .any(|v| v.eq_ignore_ascii_case("authorization: Bearer upstream-secret")));
    let events = repo.events();
    write!(incoming, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {{\"seq\":42,\"payload\":{{\"frontier\":\"F42\"}}}}\n\n").unwrap();
    assert!(events
        .lines()
        .map(Result::unwrap)
        .any(|s| s.contains("upstream.frontier") && s.contains("F42")));
    drop(incoming);
    let (mut reconnect, headers) = accept_request(&listener);
    assert!(headers
        .iter()
        .any(|v| v.eq_ignore_ascii_case("last-event-id: 42")));
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    write!(reconnect, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/events\r\nContent-Length: 0\r\n\r\n", other.local_addr().unwrap()).unwrap();
    drop(reconnect);
    let _retry = accept_request(&listener);
    assert_eq!(
        other.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read_to_string(file).unwrap(), dirty);
    assert!(!repo.ok(&["daemon", "logs"]).contains("upstream-secret"));
}

#[test]
fn remote_mutations_preserve_config_and_reject_secrets_and_tampering() {
    let repo = Repo::new();
    for url in [
        "https://user:secret@host/v1/repos/a/b",
        "https://host/v1/repos/a/b?token=secret",
        "https://host/v1/repos/a/b#secret",
        "http://example.org/v1/repos/a/b",
        "ssh://host/path",
    ] {
        let output = repo.run(&["remote", "add", "origin", url]);
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret"));
    }
    repo.ok(&["remote", "add", "origin", "../local"]);
    fs::write(
        repo.root.join(".ket/policy.json"),
        r#"{"escalationTimeoutSecs":73}"#,
    )
    .unwrap();
    repo.ok(&["superposition-policy", ".ket/policy.json"]);
    assert!(repo.ok(&["remote", "list"]).contains("origin"));
    assert!(!repo
        .run(&["remote", "add", "origin", "../other"])
        .status
        .success());
    repo.ok(&["remote", "set-url", "origin", "https://host/v1/repos/a/b"]);
    repo.ok(&["remote", "remove", "origin"]);
    assert!(repo.ok(&["remote", "list"]).is_empty());
    assert!(!repo.run(&["remote", "remove", "missing"]).status.success());
    let config = repo.root.join(".ket/config.json");
    let raw = fs::read_to_string(&config).unwrap();
    assert!(!raw.contains("upstream-secret"));
    let mut value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["superposition"]["escalationTimeoutSecs"], 73);
    value["remotes"]["origin"]["url"] = "https://host/v1/repos/a/b".into();
    fs::write(config, value.to_string()).unwrap();
    assert!(!repo.run(&["daemon", "start"]).status.success());
    assert!(!repo.run(&["sync"]).status.success());
}

#[test]
fn default_sync_uses_filesystem_origin_and_preserves_pending_changes() {
    let repo = Repo::new();
    let remote = repo.root.parent().unwrap().join("shared");
    repo.ok(&["remote", "add", "origin", "../shared"]);
    let dirty = "def price():\n    return 47\n";
    fs::write(repo.root.join("price.py"), dirty).unwrap();
    repo.ok(&["sync", "--local"]);
    assert!(!remote.exists());
    repo.ok(&["sync"]);
    assert!(remote.join("HEAD").is_file());
    assert_eq!(
        fs::read_to_string(repo.root.join("price.py")).unwrap(),
        dirty
    );
    repo.ok(&["sync", "--remote", "origin"]);
    repo.ok(&["land"]);
    assert!(!repo.root.join(".ket/daemon.json").exists());
    assert!(!repo.root.join(".ket/daemon.lock").exists());
    assert!(repo.ok(&["remote", "list"]).contains("origin"));
}

#[test]
fn foreground_ignores_idle_timeout_and_stops_via_authenticated_control() {
    let repo = Repo::new();
    let mut child = repo
        .command(&[
            "daemon",
            "start",
            "--foreground",
            "--idle-timeout-secs",
            "1",
            "--workspace-unload-secs",
            "1",
            "--pressure-idle-secs",
            "1",
        ])
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !repo.root.join(".ket/daemon.json").is_file() {
        assert!(child.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(25));
    }
    thread::sleep(Duration::from_millis(1350));
    assert!(child.try_wait().unwrap().is_none());
    let desc = repo.descriptor();
    let addr = desc["addr"].as_str().unwrap();
    let token = desc["token"].as_str().unwrap();
    let metrics: Value = ureq::get(format!("{addr}/api/metrics"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(metrics["workspaceLifecycle"]["foreground"], true);
    assert_eq!(metrics["workspaceLifecycle"]["state"], "active");
    assert_eq!(metrics["workspaceLifecycle"]["unloadCount"], 0);
    repo.ok(&["daemon", "stop"]);
    assert!(child.wait().unwrap().success());
}

#[test]
fn managed_daemon_unloads_inactive_workspace_and_wakes_on_demand() {
    let repo = Repo::new();
    repo.ok(&[
        "daemon",
        "start",
        "--workspace-unload-secs",
        "1",
        "--idle-timeout-secs",
        "120",
    ]);
    let desc = repo.descriptor();
    let addr = desc["addr"].as_str().unwrap();
    let token = desc["token"].as_str().unwrap();
    let pid_before = desc["pid"].clone();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut unloaded = false;
    while Instant::now() < deadline {
        let metrics: Value = ureq::get(format!("{addr}/api/metrics"))
            .header("Authorization", format!("Bearer {token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        if metrics["workspaceLifecycle"]["state"] == "dormant" {
            assert!(metrics["memoryAttribution"].is_null());
            assert!(metrics["workspaceLifecycle"]["unloadCount"].as_u64().unwrap_or(0) >= 1);
            unloaded = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(unloaded, "managed daemon did not unload inactive workspace");
    assert_eq!(repo.descriptor()["pid"], pid_before);

    let rpc: Value = ureq::post(format!("{addr}/rpc"))
        .header("Authorization", format!("Bearer {token}"))
        .send_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "ket_status", "arguments": {} }
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let payload: Value =
        serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["frontier"], "F0");

    let metrics_after: Value = ureq::get(format!("{addr}/api/metrics"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(metrics_after["workspaceLifecycle"]["state"], "active");
    assert_eq!(metrics_after["workspaceLifecycle"]["wakeCount"], 1);
    assert!(metrics_after["memoryAttribution"].is_object());
    assert_eq!(repo.descriptor()["pid"], pid_before);
}

#[test]
fn help_groups_expose_public_commands() {
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    let (daily, more) = help.split_once("Agents, Lenses & Daemon:").unwrap();
    let (agents, admin) = more.split_once("Environments, Security & Admin:").unwrap();
    assert!(daily.contains("Daily Workflow:") && daily.contains("  land "));
    assert!(agents.contains("  daemon ") && agents.contains("  agent-proxy "));
    assert!(admin.contains("  remote ") && admin.contains("  doctor "));
    assert!(!help.contains("probe-worker"));
}
