use ket_daemon::server::DaemonClient;
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, LocalLensManifest, McpProfile};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct IsolatedRepo {
    _temp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl IsolatedRepo {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let ket_home = temp.path().join("ket-home");
        let lenses_root = temp.path().join("lenses");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        fs::write(
            root.join("pricing.py"),
            "def price(x):\n    return x + 1\n",
        )
        .unwrap();
        let repo = Self {
            _temp: temp,
            root,
            ket_home,
            lenses_root,
        };
        repo.ok(&repo.root, &["init", "--actor", "alice"]);
        repo
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_REMOTE_TOKEN")
            .env_remove("KET_REMOTE_CERT")
            .env_remove("KET_REMOTE_KEY")
            .env_remove("KET_REMOTE_CERT_CHAIN")
            .args(args);
        cmd
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command(cwd, args).output().unwrap()
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} in {} failed:\nstdout: {}\nstderr: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        assert!(
            !out.status.success(),
            "ket {args:?} in {} unexpectedly succeeded:\nstdout: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout)
        );
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn assert_no_daemon_artifacts(&self) {
        for name in [
            "daemon.json",
            "daemon.lock",
            "daemon.start.lock",
            "daemon.log",
        ] {
            assert!(
                !self.root.join(".ket").join(name).exists(),
                "standalone execution must not create .ket/{name}"
            );
        }
        let status = self.ok(&self.root, &["daemon", "status"]);
        assert!(status.contains("Stopped"), "{status}");
    }

    fn descriptor(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.join(".ket/daemon.json")).unwrap()).unwrap()
    }

    fn server(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new_with_key_home(
            &self.root,
            None,
            McpProfile::Full,
            Some(self.ket_home.clone()),
        )
        .unwrap()
    }
}

impl Drop for IsolatedRepo {
    fn drop(&mut self) {
        let _ = self.run(&self.root, &["daemon", "stop"]);
    }
}

fn subscribe_sse(desc: &Value) -> BufReader<TcpStream> {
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
    let mut status = String::new();
    reader.read_line(&mut status).unwrap();
    assert!(status.contains("200 OK"), "{status}");
    reader
}

#[test]
fn fresh_install_runs_land_both_sync_paths_lens_spawn_and_watch_once_standalone() {
    let repo = IsolatedRepo::new();
    repo.assert_no_daemon_artifacts();

    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    origin_listener.set_nonblocking(true).unwrap();
    let http_origin = format!(
        "http://{}/v1/repos/acme/app",
        origin_listener.local_addr().unwrap()
    );
    repo.ok(&repo.root, &["remote", "add", "origin", &http_origin]);

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 2\n",
    )
    .unwrap();
    let landed = repo.ok(&repo.root, &["land", "-m", "standalone land"]);
    assert!(landed.contains("-> F1"), "{landed}");
    repo.assert_no_daemon_artifacts();

    let synced_local = repo.ok(&repo.root, &["sync", "--local"]);
    assert!(synced_local.contains("-> F1"), "{synced_local}");
    repo.assert_no_daemon_artifacts();

    let agent_lens = repo.lenses_root.join("agent-standalone");
    let spawned = repo.ok(
        &repo.root,
        &[
            "lens",
            "spawn",
            "agent-standalone",
            agent_lens.to_str().unwrap(),
            "--modules",
            "pricing",
        ],
    );
    assert!(spawned.contains("Spawned agent lens"), "{spawned}");
    repo.assert_no_daemon_artifacts();

    let watch_once = repo.ok(&agent_lens, &["watch", "--once"]);
    assert!(watch_once.contains("Frontier F1"), "{watch_once}");
    repo.assert_no_daemon_artifacts();

    fs::write(
        agent_lens.join("pricing.py"),
        "def price(x):\n    return x + 3\n",
    )
    .unwrap();
    let agent_land = repo.ok(&agent_lens, &["land", "-m", "agent standalone land"]);
    assert!(agent_land.contains("-> F2"), "{agent_land}");
    repo.assert_no_daemon_artifacts();

    let watch_sync = repo.ok(&repo.root, &["watch", "--once", "--sync"]);
    assert!(watch_sync.contains("Synced F2"), "{watch_sync}");
    repo.assert_no_daemon_artifacts();

    assert_eq!(
        origin_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "one-shot commands must never open an origin SSE subscription"
    );

    let fs_remote = repo.root.parent().unwrap().join("shared-remote");
    repo.ok(
        &repo.root,
        &["remote", "set-url", "origin", fs_remote.to_str().unwrap()],
    );
    let remote_sync: Value =
        serde_json::from_str(&repo.ok(&repo.root, &["sync", "--json"])).unwrap();
    assert_eq!(remote_sync["frontier"], "F2", "{remote_sync}");
    assert_eq!(remote_sync["pushed_entries"], 2, "{remote_sync}");
    assert!(fs_remote.join("HEAD").is_file());
    repo.assert_no_daemon_artifacts();

    let explicit_remote_sync: Value = serde_json::from_str(&repo.ok(
        &agent_lens,
        &["sync", "--remote", "origin", "--json"],
    ))
    .unwrap();
    assert_eq!(explicit_remote_sync["frontier"], "F2", "{explicit_remote_sync}");
    assert_eq!(explicit_remote_sync["new_entries"], 0, "{explicit_remote_sync}");
    repo.assert_no_daemon_artifacts();

    let fsck_out = repo.ok(&repo.root, &["fsck"]);
    assert!(fsck_out.contains("OK"), "{fsck_out}");
    repo.assert_no_daemon_artifacts();
}

#[test]
fn standalone_errors_never_start_daemon_or_corrupt_store() {
    let repo = IsolatedRepo::new();
    let bad_lens = repo.lenses_root.join("scoped-agent");
    repo.ok(
        &repo.root,
        &[
            "lens",
            "spawn",
            "scoped-agent",
            bad_lens.to_str().unwrap(),
            "--modules",
            "billing",
        ],
    );

    fs::write(
        bad_lens.join("pricing.py"),
        "def price(x):\n    return x + 99\n",
    )
    .unwrap();
    let denied = repo.fails(&bad_lens, &["land", "-m", "out of scope"]);
    assert!(denied.contains("module_out_of_scope"), "{denied}");
    repo.assert_no_daemon_artifacts();

    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let bad_remote = format!("http://127.0.0.1:{dead_port}/v1/repos/acme/app");
    let sync_err = repo.fails(&repo.root, &["sync", "--remote", &bad_remote]);
    assert!(!sync_err.is_empty());
    repo.assert_no_daemon_artifacts();

    let overlap_err = repo.fails(
        &repo.root,
        &[
            "lens",
            "spawn",
            "bad-overlap",
            repo.root.to_str().unwrap(),
        ],
    );
    assert!(overlap_err.contains("overlaps"), "{overlap_err}");
    repo.assert_no_daemon_artifacts();

    #[cfg(unix)]
    {
        let alias = repo.root.parent().unwrap().join("repo-alias");
        std::os::unix::fs::symlink(&repo.root, &alias).unwrap();
        let err = repo.fails(
            &repo.root,
            &["lens", "spawn", "bad-alias", alias.to_str().unwrap()],
        );
        assert!(err.contains("overlaps"), "{err}");
        repo.assert_no_daemon_artifacts();
    }

    let empty_dir = repo.root.parent().unwrap().join("uninitialized");
    fs::create_dir_all(&empty_dir).unwrap();
    let watch_err = repo.fails(&empty_dir, &["watch", "--once"]);
    assert!(!watch_err.is_empty());
    repo.assert_no_daemon_artifacts();

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 10\n",
    )
    .unwrap();
    assert!(repo.ok(&repo.root, &["land"]).contains("-> F1"));
    assert!(repo.ok(&repo.root, &["fsck"]).contains("OK"));
    repo.assert_no_daemon_artifacts();
}

#[test]
fn existing_stores_after_daemon_stop_and_stale_crash_metadata_run_standalone() {
    let repo = IsolatedRepo::new();
    let fs_remote = repo.root.parent().unwrap().join("existing-remote");
    repo.ok(
        &repo.root,
        &["remote", "add", "origin", fs_remote.to_str().unwrap()],
    );

    repo.ok(&repo.root, &["daemon", "start"]);
    assert!(repo.ok(&repo.root, &["daemon", "status"]).contains("Running"));
    repo.ok(&repo.root, &["daemon", "stop"]);
    assert!(repo.ok(&repo.root, &["daemon", "status"]).contains("Stopped"));
    assert!(repo.root.join(".ket/daemon.lock").is_file());
    assert!(repo.root.join(".ket/daemon.start.lock").is_file());
    assert!(!repo.root.join(".ket/daemon.json").exists());

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 5\n",
    )
    .unwrap();
    assert!(repo.ok(&repo.root, &["land"]).contains("-> F1"));
    assert!(repo.ok(&repo.root, &["sync", "--local"]).contains("-> F1"));
    assert!(repo.ok(&repo.root, &["watch", "--once"]).contains("Frontier F1"));
    let lens_a = repo.lenses_root.join("after-stop");
    repo.ok(
        &repo.root,
        &["lens", "spawn", "after-stop", lens_a.to_str().unwrap()],
    );
    assert!(!repo.root.join(".ket/daemon.json").exists());
    assert!(repo.ok(&repo.root, &["daemon", "status"]).contains("Stopped"));

    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let stale_descriptor = repo.root.join(".ket/daemon.json");
    fs::write(
        &stale_descriptor,
        serde_json::json!({
            "schemaVersion": 1,
            "addr": dead_addr,
            "token": "stale-crashed-token",
            "pid": 999_999,
        })
        .to_string(),
    )
    .unwrap();

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 6\n",
    )
    .unwrap();
    assert!(repo.ok(&repo.root, &["land"]).contains("-> F2"));
    assert!(repo.ok(&repo.root, &["sync", "--local"]).contains("-> F2"));
    let sync_json: Value =
        serde_json::from_str(&repo.ok(&repo.root, &["sync", "--json"])).unwrap();
    assert_eq!(sync_json["frontier"], "F2", "{sync_json}");
    assert_eq!(sync_json["pushed_entries"], 2, "{sync_json}");
    assert!(repo.ok(&repo.root, &["watch", "--once"]).contains("Frontier F2"));
    let lens_b = repo.lenses_root.join("after-crash");
    repo.ok(
        &repo.root,
        &["lens", "spawn", "after-crash", lens_b.to_str().unwrap()],
    );
    assert!(repo.ok(&repo.root, &["daemon", "status"]).contains("Stopped"));
    assert!(repo.ok(&repo.root, &["fsck"]).contains("OK"));

    fs::write(&stale_descriptor, "{corrupt").unwrap();
    assert!(repo.ok(&repo.root, &["watch", "--once"]).contains("Frontier F2"));
    assert!(repo.ok(&repo.root, &["sync", "--local"]).contains("-> F2"));
    assert!(repo.ok(&repo.root, &["daemon", "status"]).contains("Stopped"));
}

#[test]
fn active_daemon_owner_is_respected_by_all_commands() {
    let repo = IsolatedRepo::new();
    let fs_remote = repo.root.parent().unwrap().join("active-remote");
    repo.ok(
        &repo.root,
        &["remote", "add", "origin", fs_remote.to_str().unwrap()],
    );
    repo.ok(&repo.root, &["sync"]);

    let peer_dir = repo.root.parent().unwrap().join("peer-repo");
    let peer_home = repo.root.parent().unwrap().join("peer-home");
    let alice_pub = repo.root.parent().unwrap().join("alice.pub.json");
    let ws_cfg: Value =
        serde_json::from_slice(&fs::read(repo.root.join(".ket/config.json")).unwrap()).unwrap();
    let alice_pk = ws_cfg["publicKeys"]["alice"].as_str().unwrap();
    fs::write(
        &alice_pub,
        serde_json::to_vec_pretty(&serde_json::json!({
            "actorId": "alice",
            "algorithm": "ML-DSA-87",
            "publicKeyB64": alice_pk,
        }))
        .unwrap(),
    )
    .unwrap();
    let clone_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(repo.root.parent().unwrap())
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args([
            "clone",
            fs_remote.to_str().unwrap(),
            peer_dir.to_str().unwrap(),
            "--actor",
            "bob",
            "--trusted-key",
            alice_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_out.status.success(), "{clone_out:?}");

    let bob_pub = repo.root.parent().unwrap().join("bob.pub.json");
    let bob_cfg: Value =
        serde_json::from_slice(&fs::read(peer_dir.join(".ket/config.json")).unwrap()).unwrap();
    fs::write(
        &bob_pub,
        serde_json::to_vec_pretty(&serde_json::json!({
            "actorId": "bob",
            "algorithm": "ML-DSA-87",
            "publicKeyB64": bob_cfg["publicKeys"]["bob"].as_str().unwrap(),
        }))
        .unwrap(),
    )
    .unwrap();

    repo.ok(
        &repo.root,
        &[
            "daemon",
            "start",
            "--workspace-unload-secs",
            "0",
            "--idle-timeout-secs",
            "120",
        ],
    );
    let desc = repo.descriptor();
    let pid = desc["pid"].clone();
    let addr = desc["addr"].as_str().unwrap().to_owned();
    let token = desc["token"].as_str().unwrap().to_owned();

    let mut sse = subscribe_sse(&desc);
    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 11\n",
    )
    .unwrap();
    assert!(repo.ok(&repo.root, &["land"]).contains("-> F1"));
    assert_eq!(repo.descriptor()["pid"], pid);

    let mut saw_f1 = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut line = String::new();
        if sse.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if line.contains("frontier.advanced") && line.contains("\"F1\"") {
            saw_f1 = true;
            break;
        }
    }
    assert!(saw_f1, "active daemon SSE must observe ket land F1");
    drop(sse);

    let agent_lens = repo.lenses_root.join("agent-active");
    repo.ok(
        &repo.root,
        &[
            "lens",
            "spawn",
            "agent-active",
            agent_lens.to_str().unwrap(),
            "--modules",
            "pricing",
        ],
    );
    assert_eq!(repo.descriptor()["pid"], pid);

    fs::write(
        agent_lens.join("pricing.py"),
        "def price(x):\n    return x + 12\n",
    )
    .unwrap();
    assert!(repo.ok(&agent_lens, &["land"]).contains("-> F2"));
    assert!(repo.ok(&repo.root, &["sync", "--local"]).contains("-> F2"));
    assert!(repo.ok(&agent_lens, &["watch", "--once"]).contains("Frontier F2"));
    assert_eq!(repo.descriptor()["pid"], pid);

    fs::write(
        peer_dir.join("notes.py"),
        "def note():\n    return \"from-peer\"\n",
    )
    .unwrap();
    let peer_land = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["land", "-m", "peer note"])
        .output()
        .unwrap();
    assert!(peer_land.status.success(), "{peer_land:?}");
    let peer_sync = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["sync"])
        .output()
        .unwrap();
    assert!(peer_sync.status.success(), "{peer_sync:?}");

    let pulled: Value = serde_json::from_str(&repo.ok(
        &repo.root,
        &[
            "sync",
            "--remote",
            "origin",
            "--trusted-key",
            bob_pub.to_str().unwrap(),
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(pulled["frontier"], "F3", "{pulled}");
    assert_eq!(pulled["new_entries"], 1, "{pulled}");
    assert_eq!(repo.descriptor()["pid"], pid);

    let snap: Value = ureq::get(format!("{addr}/api/snapshot"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(snap["status"]["frontier"], "F3", "{snap}");

    let watch_sync = repo.ok(&agent_lens, &["watch", "--once", "--sync"]);
    assert!(watch_sync.contains("Synced F3"), "{watch_sync}");
    assert_eq!(repo.descriptor()["pid"], pid);
}

#[test]
fn landing_wakes_the_same_dormant_daemon() {
    let repo = IsolatedRepo::new();
    repo.ok(
        &repo.root,
        &[
            "daemon",
            "start",
            "--workspace-unload-secs",
            "1",
            "--idle-timeout-secs",
            "120",
        ],
    );
    let desc = repo.descriptor();
    let pid = desc["pid"].clone();
    let addr = desc["addr"].as_str().unwrap().to_owned();
    let token = desc["token"].as_str().unwrap().to_owned();

    let lifecycle = || {
        let metrics: Value = ureq::get(format!("{addr}/api/metrics"))
            .header("Authorization", format!("Bearer {token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        metrics["workspaceLifecycle"].clone()
    };
    let dormant_deadline = Instant::now() + Duration::from_secs(10);
    let mut dormant = false;
    while Instant::now() < dormant_deadline {
        if lifecycle()["state"] == "dormant" {
            dormant = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(dormant, "managed daemon should unload to dormant");

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 13\n",
    )
    .unwrap();
    assert!(repo.ok(&repo.root, &["land"]).contains("-> F1"));
    assert_eq!(repo.descriptor()["pid"], pid);
    assert_eq!(lifecycle()["wakeCount"], 1);
}

fn spawn_503_ping_server() -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut request = BufReader::new((&stream).take(8192));
                    let mut line = String::new();
                    loop {
                        line.clear();
                        assert_ne!(request.read_line(&mut line).unwrap(), 0, "incomplete ping");
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

#[test]
fn commands_fail_safely_during_owner_transitions_without_mutating_workspace() {
    let repo = IsolatedRepo::new();
    let fs_remote = repo.root.parent().unwrap().join("transition-remote");
    repo.ok(
        &repo.root,
        &["remote", "add", "origin", fs_remote.to_str().unwrap()],
    );
    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 50\n",
    )
    .unwrap();
    let spawn_target = repo.lenses_root.join("blocked-spawn");

    let assert_all_fail_safely = |expected_hint: &str| {
        for args in [
            &["land", "-m", "should fail during transition"][..],
            &["sync", "--local"][..],
            &["sync", "--remote", "origin"][..],
            &["watch", "--once"][..],
            &["lens", "spawn", "blocked", spawn_target.to_str().unwrap()][..],
        ] {
            let out = repo.run(&repo.root, args);
            assert_eq!(
                out.status.code(),
                Some(7),
                "ket {args:?} during transition must exit with E_SERVICE_UNAVAILABLE (7): {out:?}"
            );
            let err = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                err.to_ascii_lowercase().contains(expected_hint),
                "ket {args:?} error should mention '{expected_hint}': {err}"
            );
        }
        assert_eq!(repo.server().repo.frontier_id(), "F0");
        assert!(!spawn_target.exists());
        assert!(!fs_remote.exists());
    };

    {
        let start_lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(repo.root.join(".ket/daemon.start.lock"))
            .unwrap();
        start_lock.lock().unwrap();
        assert_all_fail_safely("starting up");
    }

    {
        let daemon_lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(repo.root.join(".ket/daemon.lock"))
            .unwrap();
        daemon_lock.lock().unwrap();
        let _ = fs::remove_file(repo.root.join(".ket/daemon.json"));
        assert_all_fail_safely("transitioning");

        fs::write(repo.root.join(".ket/daemon.json"), "{corrupt").unwrap();
        assert_all_fail_safely("transitioning");

        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        fs::write(
            repo.root.join(".ket/daemon.json"),
            serde_json::json!({
                "schemaVersion": 1,
                "addr": dead_addr,
                "token": "dead-token",
                "pid": std::process::id(),
            })
            .to_string(),
        )
        .unwrap();
        assert_all_fail_safely("transitioning");

        let (ping_503_addr, stop_503, handle_503) = spawn_503_ping_server();
        fs::write(
            repo.root.join(".ket/daemon.json"),
            serde_json::json!({
                "schemaVersion": 1,
                "addr": ping_503_addr,
                "token": "shutting-down-token",
                "pid": std::process::id(),
            })
            .to_string(),
        )
        .unwrap();
        assert_all_fail_safely("shutting down");
        let status_err = repo.fails(&repo.root, &["daemon", "status"]);
        assert!(
            status_err.to_ascii_lowercase().contains("shutting down"),
            "{status_err}"
        );
        stop_503.store(true, Ordering::Relaxed);
        handle_503.join().unwrap();
    }

    let _ = fs::remove_file(repo.root.join(".ket/daemon.json"));
    assert!(repo.ok(&repo.root, &["land"]).contains("-> F1"));
    assert!(repo.ok(&repo.root, &["sync", "--local"]).contains("-> F1"));
    assert!(repo.ok(&repo.root, &["watch", "--once"]).contains("Frontier F1"));
    repo.ok(
        &repo.root,
        &["lens", "spawn", "unblocked", spawn_target.to_str().unwrap()],
    );
    assert!(spawn_target.is_dir());

    let shared = Arc::new(Mutex::new(repo.server()));
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let client = DaemonClient::discover(&repo.root).unwrap().unwrap();
    client.ping().unwrap();
    client.shutdown().unwrap();
    let ping_err = client.ping().unwrap_err();
    assert!(
        ping_err.to_ascii_lowercase().contains("shutting down"),
        "real daemon /api/daemon/ping after /api/daemon/stop must report shutting down: {ping_err}"
    );
    daemon.stop();
}

#[test]
fn cancelled_watch_and_interrupted_transactions_recover_standalone() {
    let repo = IsolatedRepo::new();
    let lens_a = repo.lenses_root.join("lens-a");
    let lens_b = repo.lenses_root.join("lens-b");
    repo.ok(
        &repo.root,
        &["lens", "spawn", "agent-a", lens_a.to_str().unwrap()],
    );
    repo.ok(
        &repo.root,
        &["lens", "spawn", "agent-b", lens_b.to_str().unwrap()],
    );

    let ket_dir = repo.root.join(".ket");
    let f0_state_raw = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let f0_log_raw = fs::read_to_string(ket_dir.join("log.jsonl")).unwrap_or_default();

    let mut watcher = repo
        .command(
            &lens_b,
            &["watch", "--sync", "--interval-ms", "100"],
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    fs::write(
        lens_a.join("pricing.py"),
        "def price(x):\n    return x + 77\n",
    )
    .unwrap();
    assert!(repo.ok(&lens_a, &["land", "-m", "standalone update"]).contains("-> F1"));

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut synced = false;
    while Instant::now() < deadline {
        if LocalLensManifest::load(&lens_b).is_ok_and(|m| m.base_frontier == "F1") {
            synced = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(synced, "standalone continuous watch must sync via polling");

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-INT", &watcher.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = watcher.kill();
    }
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if watcher.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= exit_deadline {
            let _ = watcher.kill();
            let _ = watcher.wait();
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    repo.assert_no_daemon_artifacts();

    let config_raw = fs::read_to_string(ket_dir.join("config.json")).unwrap();
    let state_raw = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let log_raw = fs::read_to_string(ket_dir.join("log.jsonl")).unwrap();
    let metrics_raw = fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap_or_default();
    fs::write(
        ket_dir.join("transaction.json"),
        serde_json::json!({
            "schemaVersion": 1,
            "config": config_raw,
            "state": state_raw,
            "log": log_raw,
            "metrics": metrics_raw,
        })
        .to_string(),
    )
    .unwrap();
    fs::write(ket_dir.join("state.json"), &f0_state_raw).unwrap();
    fs::write(ket_dir.join("log.jsonl"), &f0_log_raw).unwrap();

    assert!(repo.ok(&repo.root, &["status"]).contains("F1"));
    assert!(repo.ok(&repo.root, &["watch", "--once"]).contains("Frontier F1"));
    assert!(!ket_dir.join("transaction.json").exists());
    assert_eq!(fs::read_to_string(ket_dir.join("state.json")).unwrap(), state_raw);

    fs::write(
        lens_a.join("pricing.py"),
        "def price(x):\n    return x + 78\n",
    )
    .unwrap();
    assert!(repo.ok(&lens_a, &["land", "-m", "post-recovery land"]).contains("-> F2"));
    assert!(repo.ok(&lens_b, &["sync", "--local"]).contains("-> F2"));
    assert!(repo.ok(&repo.root, &["fsck"]).contains("OK"));
    repo.assert_no_daemon_artifacts();
}

#[test]
fn explicit_long_running_commands_and_cli_help_reflect_standalone_default() {
    let repo = IsolatedRepo::new();

    let mut serve = repo
        .command(&repo.root, &["serve", "."])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = serve.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "ket_status", "arguments": {} }
            })
        )
        .unwrap();
    }
    let out = serve.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "ket serve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"ket-rust\""), "{stdout}");
    assert!(stdout.contains("F0"), "{stdout}");
    repo.assert_no_daemon_artifacts();

    let daemon_help = repo.ok(&repo.root, &["daemon", "--help"]);
    assert!(
        daemon_help.to_ascii_lowercase().contains("standalone by default"),
        "{daemon_help}"
    );
    let watch_help = repo.ok(&repo.root, &["watch", "--help"]);
    assert!(
        watch_help.to_ascii_lowercase().contains("standalone by default"),
        "{watch_help}"
    );
    let root_help = repo.ok(&repo.root, &["--help"]);
    assert!(root_help.contains("optional shared local workspace daemon"), "{root_help}");
}
