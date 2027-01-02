//! Cross-OS integration tests for Issue #427: standalone Ket CLI contract for
//! CI and ephemeral runners across Linux, macOS, and Windows.
//!
//! Covers disposable CI directories, fresh and initialized workspaces, explicit
//! credentials, offline operation without unrequested network access, read-only
//! workspace inspection, daemon ownership respect and conflict clarity,
//! deterministic #426 structured output fields, closed stdin, missing external
//! tools, verification timeouts, signal cancellation, failure cleanup, and the
//! portable `examples/ci-standalone/check_and_land.py` automation script.

use ket_crypto::{sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct CiRunnerEnv {
    temp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    tmp_dir: PathBuf,
    unwritable_home: PathBuf,
}

impl CiRunnerEnv {
    fn new_fresh(files: &[(&str, &str)]) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        let ket_home = temp.path().join("ci-ket-home");
        let tmp_dir = temp.path().join("ci-tmp");
        let unwritable_home = temp.path().join("nonexistent-home-dir");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&ket_home).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        for (rel, content) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
        Self {
            temp,
            root,
            ket_home,
            tmp_dir,
            unwritable_home,
        }
    }

    fn new_initialized(files: &[(&str, &str)]) -> Self {
        let env = Self::new_fresh(files);
        let init = env.run(&env.root, &["init", "--offline", "--actor", "ci-owner", "--json"]);
        assert_eq!(
            init.status.code(),
            Some(0),
            "ket init failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );
        env
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("KET_HOME", &self.ket_home)
            .env("TMPDIR", &self.tmp_dir)
            .env("TEMP", &self.tmp_dir)
            .env("TMP", &self.tmp_dir)
            .env("HOME", &self.unwritable_home)
            .env("XDG_CONFIG_HOME", self.unwritable_home.join("xdg-cfg"))
            .env("XDG_DATA_HOME", self.unwritable_home.join("xdg-data"))
            .env("XDG_CACHE_HOME", self.unwritable_home.join("xdg-cache"))
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_REMOTE_TOKEN")
            .env_remove("KET_SERVER_ADMIN_TOKEN")
            .env_remove("KET_OIDC_TOKEN")
            .env_remove("KET_WEBHOOK_SECRET")
            .env_remove("KET_UNSAFE_UNSANDBOXED_WITNESSES")
            .env_remove("KET_TSC_CMD")
            .env_remove("KET_PYTHON_CMD")
            .env_remove("KET_SANDBOX_TIMEOUT_SECS")
            .env_remove("KET_TRUST_PROJECT_RUNNERS")
            .args(args);
        cmd
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command(cwd, args).output().unwrap()
    }

    fn run_with_env(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = self.command(cwd, args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn ok_json(&self, cwd: &Path, args: &[&str]) -> Value {
        let out = self.run(cwd, args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "ket {args:?} failed (code={:?}):\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "ket {args:?} wrote unexpected stderr on success: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "ket {args:?} did not emit valid JSON ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        })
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
                "standalone CI execution must never create .ket/{name}"
            );
        }
    }

    fn assert_clean_temp_dir(&self) {
        let entries: Vec<String> = fs::read_dir(&self.tmp_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| {
                name.starts_with(".tmp")
                    || name.starts_with("ket-")
                    || name.starts_with("ket_")
                    || name.contains("ket-lang")
            })
            .collect();
        assert!(
            entries.is_empty(),
            "disposable CI TMPDIR leaked temporary artifacts: {entries:?}"
        );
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

impl Drop for CiRunnerEnv {
    fn drop(&mut self) {
        let _ = self.run(&self.root, &["daemon", "stop"]);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn python_bin() -> &'static str {
    if cfg!(windows) {
        "python"
    } else if Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "python3"
    } else {
        "python"
    }
}

fn snapshot_tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(dir, dir, &mut map);
    map
}

fn parse_stderr_error_json(out: &Output) -> Value {
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on structured stderr error, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stderr).unwrap_or_else(|e| {
        panic!(
            "expected valid JSON error envelope on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn deterministic_check_projection(doc: &Value) -> Value {
    let witnesses: Vec<Value> = doc["verification"]["witnessResults"]
        .as_array()
        .map_or_default(|arr| {
            arr.iter()
                .map(|w| {
                    json!({
                        "witnessId": w["witnessId"],
                        "passed": w["passed"],
                        "error": w["error"],
                    })
                })
                .collect()
        });
    json!({
        "ok": doc["ok"],
        "status": doc["status"],
        "dryRun": doc["dryRun"],
        "checkedAgainstFrontier": doc["checkedAgainstFrontier"],
        "frontier": doc["frontier"],
        "workingBase": doc["workingBase"],
        "clean": doc["clean"],
        "files": doc["files"],
        "candidate": doc["candidate"],
        "fresh": doc["fresh"],
        "verificationOk": doc["verification"]["ok"],
        "typeErrors": doc["verification"]["typeErrors"],
        "witnesses": witnesses,
        "errorCode": doc["errorCode"],
        "exitCategory": doc["exitCategory"],
        "exitCode": doc["exitCode"],
    })
}

struct ReadOnlyTreeGuard {
    root: PathBuf,
}

impl ReadOnlyTreeGuard {
    fn lock_tree(root: &Path) -> Self {
        set_tree_readonly(root, true);
        Self {
            root: root.to_path_buf(),
        }
    }
}

impl Drop for ReadOnlyTreeGuard {
    fn drop(&mut self) {
        set_tree_readonly(&self.root, false);
    }
}

#[cfg(unix)]
fn set_tree_readonly(root: &Path, readonly: bool) {
    use std::os::unix::fs::PermissionsExt;

    fn collect(cur: &Path, dirs: &mut Vec<PathBuf>, files: &mut Vec<PathBuf>) {
        if let Ok(rd) = fs::read_dir(cur) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    dirs.push(p.clone());
                    collect(&p, dirs, files);
                } else if p.is_file() {
                    files.push(p);
                }
            }
        }
    }

    if !readonly {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        collect(root, &mut dirs, &mut files);
        for d in &dirs {
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o755));
        }
        for f in &files {
            let _ = fs::set_permissions(f, fs::Permissions::from_mode(0o644));
        }
        return;
    }

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    collect(root, &mut dirs, &mut files);
    for f in &files {
        if let Ok(meta) = fs::metadata(f) {
            let mode = meta.permissions().mode() & !0o222;
            let _ = fs::set_permissions(f, fs::Permissions::from_mode(mode));
        }
    }
    for d in dirs.iter().rev() {
        if let Ok(meta) = fs::metadata(d) {
            let mode = meta.permissions().mode() & !0o222;
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(mode));
        }
    }
    if let Ok(meta) = fs::metadata(root) {
        let mode = meta.permissions().mode() & !0o222;
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(mode));
    }
}

#[cfg(not(unix))]
fn set_tree_readonly(root: &Path, readonly: bool) {
    fn walk(cur: &Path, readonly: bool) {
        if let Ok(rd) = fs::read_dir(cur) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk(&p, readonly);
                } else if p.is_file() {
                    if let Ok(meta) = fs::metadata(&p) {
                        let mut perms = meta.permissions();
                        perms.set_readonly(readonly);
                        let _ = fs::set_permissions(&p, perms);
                    }
                }
            }
        }
    }
    walk(root, readonly);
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
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut request = BufReader::new((&stream).take(8192));
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if request.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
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
fn clean_ci_disposable_dirs_fresh_and_initialized_workspaces() {
    let env = CiRunnerEnv::new_fresh(&[("calc.py", "def add(a, b):\n    return a + b\n")]);

    let fresh_check = env.ok_json(&env.root, &["check", ".", "--json"]);
    assert_eq!(fresh_check["ok"], true, "{fresh_check}");
    assert_eq!(fresh_check["dryRun"], true, "{fresh_check}");
    assert_eq!(fresh_check["checkedAgainstFrontier"], false, "{fresh_check}");
    assert!(!env.root.join(".ket").exists());
    assert!(!env.root.join(".ket-lens").exists());
    assert!(!env.unwritable_home.exists());
    env.assert_clean_temp_dir();

    let init = env.ok_json(&env.root, &["init", "--offline", "--actor", "ci-bot", "--json"]);
    assert_eq!(init["ok"], true, "{init}");
    assert_eq!(init["actorId"], "ci-bot", "{init}");
    assert!(!env.unwritable_home.exists());
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();

    let status = env.ok_json(&env.root, &["status", "--json"]);
    assert_eq!(status["clean"], true, "{status}");
    assert_eq!(status["frontier"], "F0", "{status}");

    fs::write(
        env.root.join("calc.py"),
        "def add(a, b):\n    return a + b + 1\n",
    )
    .unwrap();
    let check = env.ok_json(&env.root, &["check", "--json"]);
    assert_eq!(check["ok"], true, "{check}");
    assert_eq!(check["frontier"], "F0", "{check}");
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();

    let land = env.ok_json(&env.root, &["land", "-m", "CI clean landing", "--json"]);
    assert_eq!(land["ok"], true, "{land}");
    assert_eq!(land["status"], "landed", "{land}");
    assert_eq!(land["frontier"], "F1", "{land}");
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();

    let fsck = env.ok_json(&env.root, &["fsck", "--json"]);
    assert_eq!(fsck["ok"], true, "{fsck}");
    assert!(!env.unwritable_home.exists());
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn explicit_credentials_and_scoped_certificates_without_home_keys() {
    let env = CiRunnerEnv::new_initialized(&[
        ("pricing.py", "def price(x):\n    return x * 2\n"),
        ("billing.py", "def invoice(x):\n    return x + 10\n"),
    ]);

    let mut server = env.server();
    let ci_bot = ActorKeyPair::generate("ci-bot").unwrap();
    server.register_public_key_agent(
        "ci-bot",
        &ci_bot.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );
    let ca = server.local_signer().unwrap();
    server.add_trusted_ca(&ca);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "cert-ci-bot-pricing".to_string(),
            actor_id: "ci-bot".to_string(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: ci_bot.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                allowed_modules: vec!["pricing".to_string()],
                allowed_tracks: vec![server.default_landing_track()],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    server.persist_all().unwrap();
    drop(server);

    let creds_dir = env.temp.path().join("explicit-creds");
    let empty_ket_home = env.temp.path().join("empty-ci-home");
    fs::create_dir_all(&creds_dir).unwrap();
    fs::create_dir_all(&empty_ket_home).unwrap();
    let key_path = creds_dir.join("ci-bot.key.json");
    let cert_path = creds_dir.join("ci-bot.cert.json");
    fs::write(&key_path, ket_crypto::schema::encode(&ci_bot).unwrap()).unwrap();
    fs::write(&cert_path, serde_json::to_vec_pretty(&cert).unwrap()).unwrap();

    fs::write(
        env.root.join("billing.py"),
        "def invoice(x):\n    return x + 99\n",
    )
    .unwrap();
    let ket_before_denial = snapshot_tree(&env.root.join(".ket"));

    let denied_check = env.run_with_env(
        &env.root,
        &[
            "check",
            "--actor",
            "ci-bot",
            "--cert-file",
            cert_path.to_str().unwrap(),
            "--json",
        ],
        &[("KET_HOME", empty_ket_home.to_str().unwrap())],
    );
    assert_eq!(denied_check.status.code(), Some(6), "{denied_check:?}");
    let denied_check_doc: Value = serde_json::from_slice(&denied_check.stdout).unwrap();
    assert_eq!(denied_check_doc["ok"], false);
    assert_eq!(denied_check_doc["errorCode"], "E_PERMISSION_DENIED");

    let denied_land = env.run_with_env(
        &env.root,
        &[
            "land",
            "--key-file",
            key_path.to_str().unwrap(),
            "--cert-file",
            cert_path.to_str().unwrap(),
            "-m",
            "out of scope edit",
            "--json",
        ],
        &[("KET_HOME", empty_ket_home.to_str().unwrap())],
    );
    assert_eq!(denied_land.status.code(), Some(6), "{denied_land:?}");
    assert_eq!(
        snapshot_tree(&env.root.join(".ket")).get("log.jsonl"),
        ket_before_denial.get("log.jsonl"),
        "denied explicit-credential land must not advance log.jsonl"
    );

    fs::write(
        env.root.join("billing.py"),
        "def invoice(x):\n    return x + 10\n",
    )
    .unwrap();
    fs::write(
        env.root.join("pricing.py"),
        "def price(x):\n    return x * 3\n",
    )
    .unwrap();

    let allowed_check = env.run_with_env(
        &env.root,
        &[
            "check",
            "--actor",
            "ci-bot",
            "--cert-file",
            cert_path.to_str().unwrap(),
            "--json",
        ],
        &[("KET_HOME", empty_ket_home.to_str().unwrap())],
    );
    assert_eq!(allowed_check.status.code(), Some(0), "{allowed_check:?}");

    let allowed_land = env.run_with_env(
        &env.root,
        &[
            "land",
            "--cert-file",
            cert_path.to_str().unwrap(),
            "-m",
            "in-scope env key land",
            "--json",
        ],
        &[
            ("KET_HOME", empty_ket_home.to_str().unwrap()),
            ("KET_SIGNING_KEY", key_path.to_str().unwrap()),
        ],
    );
    assert_eq!(allowed_land.status.code(), Some(0), "{allowed_land:?}");
    let landed_doc: Value = serde_json::from_slice(&allowed_land.stdout).unwrap();
    assert_eq!(landed_doc["ok"], true);
    assert_eq!(landed_doc["frontier"], "F1");

    let secret_val = "ci-explicit-remote-secret-998877";
    let bad_show = env.run_with_env(
        &env.root,
        &["show", &format!("Bearer {secret_val}"), "--json"],
        &[
            ("KET_HOME", empty_ket_home.to_str().unwrap()),
            ("KET_REMOTE_TOKEN", secret_val),
        ],
    );
    assert!(!bad_show.status.success());
    let stderr_text = String::from_utf8_lossy(&bad_show.stderr);
    assert!(!stderr_text.contains(secret_val), "{stderr_text}");
    assert!(stderr_text.contains("<REDACTED:secret>"), "{stderr_text}");
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn offline_operation_performs_zero_unrequested_network_access() {
    let env = CiRunnerEnv::new_initialized(&[("app.py", "def value():\n    return 1\n")]);

    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    origin_listener.set_nonblocking(true).unwrap();
    let origin_url = format!(
        "http://{}/v1/repos/acme/offline",
        origin_listener.local_addr().unwrap()
    );
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    proxy_listener.set_nonblocking(true).unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());

    let add_remote = env.run(&env.root, &["remote", "add", "origin", &origin_url]);
    assert!(add_remote.status.success(), "{add_remote:?}");

    let proxy_env = [
        ("HTTP_PROXY", proxy_url.as_str()),
        ("HTTPS_PROXY", proxy_url.as_str()),
        ("http_proxy", proxy_url.as_str()),
        ("https_proxy", proxy_url.as_str()),
    ];

    fs::write(env.root.join("app.py"), "def value():\n    return 2\n").unwrap();
    for args in [
        &["status", "--json"][..],
        &["diff", "--json"][..],
        &["check", "--json"][..],
        &["land", "-m", "offline commit", "--json"][..],
        &["log", "--json"][..],
        &["show", "F1", "--json"][..],
        &["sync", "--local", "--json"][..],
        &["watch", "--once", "--json"][..],
        &["fsck", "--json"][..],
        &["doctor", "--json"][..],
        &["config", "list", "--json"][..],
        &["lens", "list", "--json"][..],
        &["scan", "."][..],
    ] {
        let out = env.run_with_env(&env.root, args, &proxy_env);
        assert_eq!(
            out.status.code(),
            Some(0),
            "offline command ket {args:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert_eq!(
        origin_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "ordinary commands must never initiate unrequested connections to HTTP origin"
    );
    assert_eq!(
        proxy_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "ordinary commands must never initiate unrequested connections via HTTP(S)_PROXY"
    );
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn read_only_workspace_inspection_succeeds_without_mutating_ket_store() {
    let env = CiRunnerEnv::new_initialized(&[("math.py", "def square(n):\n    return n * n\n")]);
    fs::write(
        env.root.join("math.py"),
        "def square(n):\n    return n * n + 0\n",
    )
    .unwrap();
    let landed = env.ok_json(&env.root, &["land", "-m", "seed F1", "--json"]);
    assert_eq!(landed["frontier"], "F1");

    let ket_before = snapshot_tree(&env.root.join(".ket"));

    {
        let _ro_guard = ReadOnlyTreeGuard::lock_tree(&env.root);

        for args in [
            &["status", "--json"][..],
            &["diff", "--json"][..],
            &["diff", "F0..F1", "--json"][..],
            &["log", "--json"][..],
            &["show", "F1", "--json"][..],
            &["fsck", "--json"][..],
            &["check", "--json"][..],
            &["watch", "--once", "--json"][..],
            &["lens", "list", "--json"][..],
            &["config", "list", "--json"][..],
            &["doctor", "--json"][..],
            &["scan", "."][..],
        ] {
            let out = env.run(&env.root, args);
            assert_eq!(
                out.status.code(),
                Some(0),
                "read-only command ket {args:?} failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                panic!(
                    "read-only command ket {args:?} emitted invalid JSON ({e}): {}",
                    String::from_utf8_lossy(&out.stdout)
                )
            });
            assert!(parsed.is_object(), "{args:?}: {parsed}");
        }

        let log_jsonl = env.run(&env.root, &["log", "--jsonl"]);
        assert_eq!(log_jsonl.status.code(), Some(0), "{log_jsonl:?}");
        for line in String::from_utf8(log_jsonl.stdout).unwrap().lines() {
            let _: Value = serde_json::from_str(line).unwrap();
        }
    }

    assert_eq!(
        snapshot_tree(&env.root.join(".ket")),
        ket_before,
        "read-only inspection commands must not modify a single byte under .ket/"
    );

    #[cfg(unix)]
    {
        let ket_dir = env.root.join(".ket");
        fs::write(
            ket_dir.join("transaction.json"),
            json!({
                "schemaVersion": 1,
                "config": fs::read_to_string(ket_dir.join("config.json")).unwrap(),
                "state": fs::read_to_string(ket_dir.join("state.json")).unwrap(),
                "log": fs::read_to_string(ket_dir.join("log.jsonl")).unwrap(),
                "metrics": fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap_or_default(),
            })
            .to_string(),
        )
        .unwrap();
        let snapshot_with_tx = snapshot_tree(&ket_dir);
        {
            let _ro_guard = ReadOnlyTreeGuard::lock_tree(&env.root);
            let ro_status = env.run(&env.root, &["status", "--json"]);
            assert!(
                !ro_status.status.success(),
                "read-only status must fail closed when transaction.json is pending"
            );
            let ro_fsck = env.run(&env.root, &["fsck", "--json"]);
            assert!(
                !ro_fsck.status.success(),
                "read-only fsck must fail closed when transaction.json is pending"
            );
        }
        assert_eq!(
            snapshot_tree(&ket_dir),
            snapshot_with_tx,
            "failed read-only inspection must leave pending transaction untouched"
        );
        fs::remove_file(ket_dir.join("transaction.json")).unwrap();
    }

    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn daemon_ownership_respected_and_conflicts_fail_closed_for_check_and_land() {
    let env = CiRunnerEnv::new_initialized(&[("svc.py", "def run():\n    return 1\n")]);

    let start = env.run(
        &env.root,
        &[
            "daemon",
            "start",
            "--workspace-unload-secs",
            "0",
            "--idle-timeout-secs",
            "120",
        ],
    );
    assert!(start.status.success(), "{start:?}");
    let desc_before: Value =
        serde_json::from_slice(&fs::read(env.root.join(".ket/daemon.json")).unwrap()).unwrap();
    let pid_before = desc_before["pid"].clone();

    fs::write(env.root.join("svc.py"), "def run():\n    return 2\n").unwrap();
    let check_ok = env.ok_json(&env.root, &["check", "--json"]);
    assert_eq!(check_ok["ok"], true);
    let land_ok = env.ok_json(&env.root, &["land", "-m", "via active daemon", "--json"]);
    assert_eq!(land_ok["ok"], true);
    assert_eq!(land_ok["frontier"], "F1");

    let desc_after: Value =
        serde_json::from_slice(&fs::read(env.root.join(".ket/daemon.json")).unwrap()).unwrap();
    assert_eq!(desc_after["pid"], pid_before);

    let dup_start = env.run(&env.root, &["daemon", "start", "--json"]);
    assert_eq!(dup_start.status.code(), Some(7), "{dup_start:?}");
    let dup_err = parse_stderr_error_json(&dup_start);
    assert_eq!(dup_err["error"]["code"], "E_SERVICE_UNAVAILABLE");

    let stop = env.run(&env.root, &["daemon", "stop"]);
    assert!(stop.status.success(), "{stop:?}");

    fs::write(env.root.join("svc.py"), "def run():\n    return 3\n").unwrap();
    let assert_check_and_land_fail_7 = |hint: &str| {
        for args in [
            &["check", "--json"][..],
            &["land", "-m", "blocked by ownership conflict", "--json"][..],
        ] {
            let out = env.run(&env.root, args);
            assert_eq!(
                out.status.code(),
                Some(7),
                "ket {args:?} during '{hint}' must exit with E_SERVICE_UNAVAILABLE (7): {out:?}"
            );
            let err = parse_stderr_error_json(&out);
            assert_eq!(err["error"]["code"], "E_SERVICE_UNAVAILABLE");
            assert_eq!(err["error"]["category"], "service_unavailable");
            assert_eq!(err["error"]["exitCode"], 7);
            assert!(
                err["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains(hint),
                "expected '{hint}' in {err}"
            );
        }
        assert_eq!(env.server().repo.frontier_id(), "F1");
    };

    {
        let start_lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(env.root.join(".ket/daemon.start.lock"))
            .unwrap();
        start_lock.lock().unwrap();
        assert_check_and_land_fail_7("starting up");
    }

    {
        let daemon_lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(env.root.join(".ket/daemon.lock"))
            .unwrap();
        daemon_lock.lock().unwrap();
        fs::write(env.root.join(".ket/daemon.json"), "{corrupt").unwrap();
        assert_check_and_land_fail_7("transitioning");

        let (ping_addr, stop_503, handle_503) = spawn_503_ping_server();
        fs::write(
            env.root.join(".ket/daemon.json"),
            json!({
                "schemaVersion": 1,
                "addr": ping_addr,
                "token": "shutting-down-token",
                "pid": std::process::id(),
            })
            .to_string(),
        )
        .unwrap();
        assert_check_and_land_fail_7("shutting down");
        stop_503.store(true, Ordering::Relaxed);
        handle_503.join().unwrap();
    }

    let _ = fs::remove_file(env.root.join(".ket/daemon.json"));
    let recovered_land = env.ok_json(&env.root, &["land", "-m", "after transition", "--json"]);
    assert_eq!(recovered_land["frontier"], "F2");
    env.assert_clean_temp_dir();
}

#[test]
fn deterministic_structured_fields_and_closed_stdin_contract() {
    let env = CiRunnerEnv::new_initialized(&[("lib.py", "def double(x):\n    return x * 2\n")]);
    fs::write(
        env.root.join("lib.py"),
        "def double(x):\n    return x + x\n",
    )
    .unwrap();

    let first = env.ok_json(&env.root, &["check", "--fresh", "--json"]);
    let second = env.ok_json(&env.root, &["check", "--fresh", "--json"]);
    assert_eq!(
        deterministic_check_projection(&first),
        deterministic_check_projection(&second),
        "repeated ket check --json runs must produce identical deterministic fields"
    );
    assert_eq!(first["ok"], true);
    assert_eq!(first["dryRun"], true);
    assert_eq!(first["checkedAgainstFrontier"], true);
    assert_eq!(first["frontier"], "F0");
    assert_eq!(first["workingBase"], "F0");
    assert_eq!(first["files"], json!(["lib.py"]));
    assert!(first["candidate"]["candidateMerkleRoot"].is_string());

    let landed = env.ok_json(&env.root, &["land", "-m", "deterministic land", "--json"]);
    assert_eq!(landed["ok"], true);
    assert_eq!(landed["status"], "landed");
    assert_eq!(landed["frontier"], "F1");
    assert_eq!(landed["files"], json!(["lib.py"]));
    assert_eq!(landed["landedPatches"].as_array().unwrap().len(), 1);

    let interactive_fail = env.run(
        &env.root,
        &["secret", "set", "secrets/prod", "CI_SECRET", "--interactive", "--json"],
    );
    assert_eq!(interactive_fail.status.code(), Some(2), "{interactive_fail:?}");
    let interactive_err = parse_stderr_error_json(&interactive_fail);
    assert_eq!(interactive_err["error"]["code"], "E_INTERACTIVE_REQUIRED");
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn missing_external_tools_fail_closed_with_missing_dependency_exit_code() {
    let ts_env = CiRunnerEnv::new_initialized(&[(
        "math.ts",
        "export function add(a: number, b: number): number {\n  return a + b;\n}\n",
    )]);
    fs::write(
        ts_env.root.join("math.ts"),
        "export function add(a: number, b: number): number {\n  return a + b + 1;\n}\n",
    )
    .unwrap();

    let missing_tsc = ts_env
        .temp
        .path()
        .join("missing-tools")
        .join("nonexistent-tsc");
    let tsc_override = [("KET_TSC_CMD", missing_tsc.to_str().unwrap())];

    let ts_check =
        ts_env.run_with_env(&ts_env.root, &["check", "--fresh", "--json"], &tsc_override);
    assert_eq!(ts_check.status.code(), Some(8), "{ts_check:?}");
    assert!(ts_check.stderr.is_empty(), "{ts_check:?}");
    let ts_check_doc: Value = serde_json::from_slice(&ts_check.stdout).unwrap();
    assert_eq!(ts_check_doc["ok"], false);
    assert_eq!(ts_check_doc["errorCode"], "E_MISSING_DEPENDENCY");
    assert_eq!(ts_check_doc["exitCategory"], "missing_dependency");
    assert_eq!(ts_check_doc["exitCode"], 8);

    let ts_land = ts_env.run_with_env(
        &ts_env.root,
        &["land", "--fresh", "-m", "must fail missing tsc", "--json"],
        &tsc_override,
    );
    assert_eq!(ts_land.status.code(), Some(8), "{ts_land:?}");
    assert!(ts_land.stderr.is_empty(), "{ts_land:?}");
    let ts_land_doc: Value = serde_json::from_slice(&ts_land.stdout).unwrap();
    assert_eq!(ts_land_doc["ok"], false);
    assert_eq!(ts_land_doc["errorCode"], "E_MISSING_DEPENDENCY");
    assert_eq!(ts_env.server().repo.frontier_id(), "F0");
    ts_env.assert_no_daemon_artifacts();
    ts_env.assert_clean_temp_dir();

    let py_env = CiRunnerEnv::new_initialized(&[("svc.py", "def f(x):\n    return x + 1\n")]);
    fs::write(py_env.root.join("svc.py"), "def f(x):\n    return x + 2\n").unwrap();
    let missing_py = py_env
        .temp
        .path()
        .join("missing-tools")
        .join("nonexistent-python");
    let py_override = [("KET_PYTHON_CMD", missing_py.to_str().unwrap())];

    let py_check = py_env.run_with_env(&py_env.root, &["check", "--fresh", "--json"], &py_override);
    assert_eq!(py_check.status.code(), Some(8), "{py_check:?}");
    let py_check_doc: Value = serde_json::from_slice(&py_check.stdout).unwrap();
    assert_eq!(py_check_doc["errorCode"], "E_MISSING_DEPENDENCY");

    let py_land = py_env.run_with_env(
        &py_env.root,
        &["land", "--fresh", "-m", "must fail missing python", "--json"],
        &py_override,
    );
    assert_eq!(py_land.status.code(), Some(8), "{py_land:?}");
    assert_eq!(py_env.server().repo.frontier_id(), "F0");

    let runner_env = CiRunnerEnv::new_initialized(&[
        ("calc.py", "def val():\n    return 1\n"),
        (
            "test_calc.py",
            "from calc import val\n\ndef test_val():\n    assert val() == 1\n",
        ),
    ]);
    let cfg_path = runner_env.root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    let missing_runner = runner_env
        .temp
        .path()
        .join("missing-tools")
        .join("nonexistent-pytest");
    cfg["tests"] = json!({
        "runners": {
            "pytest": [missing_runner.to_str().unwrap()]
        },
        "redToGreen": false
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    fs::write(runner_env.root.join("calc.py"), "def val():\n    return 2\n").unwrap();

    let trust_env = [("KET_TRUST_PROJECT_RUNNERS", "1")];
    let runner_check = runner_env.run_with_env(
        &runner_env.root,
        &["check", "--fresh", "--json"],
        &trust_env,
    );
    assert_eq!(runner_check.status.code(), Some(8), "{runner_check:?}");
    let runner_land = runner_env.run_with_env(
        &runner_env.root,
        &["land", "--fresh", "-m", "missing runner", "--json"],
        &trust_env,
    );
    assert_eq!(runner_land.status.code(), Some(8), "{runner_land:?}");
    assert_eq!(runner_env.server().repo.frontier_id(), "F0");
    runner_env.assert_no_daemon_artifacts();
    runner_env.assert_clean_temp_dir();
}

#[test]
fn verification_timeout_fails_closed_cleans_up_temp_dirs_and_preserves_store() {
    let env = CiRunnerEnv::new_initialized(&[
        ("slow.py", "def factor():\n    return 1\n"),
        (
            "test_slow.py",
            "from slow import factor\n\ndef test_sleep():\n    assert factor() >= 1\n",
        ),
    ]);
    let cfg_path = env.root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"] = json!({
        "runners": {
            "pytest": [
                python_bin(),
                "-c",
                "import time; time.sleep(25)"
            ]
        },
        "redToGreen": false
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    fs::write(env.root.join("slow.py"), "def factor():\n    return 2\n").unwrap();
    let timeout_env = [
        ("KET_TRUST_PROJECT_RUNNERS", "1"),
        ("KET_SANDBOX_TIMEOUT_SECS", "1"),
    ];

    let started = Instant::now();
    let check_out = env.run_with_env(&env.root, &["check", "--fresh", "--json"], &timeout_env);
    let check_elapsed = started.elapsed();
    assert_eq!(check_out.status.code(), Some(3), "{check_out:?}");
    assert!(
        check_elapsed < Duration::from_secs(15),
        "timed-out ket check took too long ({check_elapsed:?})"
    );
    let check_doc: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_doc["ok"], false);
    assert_eq!(check_doc["errorCode"], "E_VERIFICATION_FAILED");
    assert!(
        check_doc.to_string().to_ascii_lowercase().contains("timed out"),
        "{check_doc}"
    );

    let land_start = Instant::now();
    let land_out = env.run_with_env(
        &env.root,
        &["land", "--fresh", "-m", "timeout land", "--json"],
        &timeout_env,
    );
    let land_elapsed = land_start.elapsed();
    assert_eq!(land_out.status.code(), Some(3), "{land_out:?}");
    assert!(
        land_elapsed < Duration::from_secs(15),
        "timed-out ket land took too long ({land_elapsed:?})"
    );
    assert_eq!(env.server().repo.frontier_id(), "F0");

    let fsck = env.ok_json(&env.root, &["fsck", "--json"]);
    assert_eq!(fsck["ok"], true);
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[cfg(unix)]
#[test]
fn signal_cancellation_exits_with_documented_code_reaps_workers_and_never_publishes() {
    let env = CiRunnerEnv::new_initialized(&[
        ("cancel_mod.py", "def num():\n    return 1\n"),
        (
            "test_cancel.py",
            "from cancel_mod import num\n\ndef test_wait():\n    assert num() == 2\n",
        ),
    ]);
    let cfg_path = env.root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["tests"] = json!({
        "runners": {
            "pytest": [
                python_bin(),
                "-c",
                "import sys, time; sys.stderr.write('RUNNER_STARTED\\n'); sys.stderr.flush(); time.sleep(25)"
            ]
        },
        "redToGreen": false
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    fs::write(env.root.join("cancel_mod.py"), "def num():\n    return 2\n").unwrap();

    for (signal_flag, args) in [
        ("-INT", &["check", "--fresh", "--json"][..]),
        ("-TERM", &["land", "--fresh", "-m", "cancelled land", "--json"][..]),
    ] {
        let child = env
            .command(&env.root, args)
            .env("KET_TRUST_PROJECT_RUNNERS", "1")
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(600));
        let sent = Command::new("kill")
            .args([signal_flag, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());

        let started_wait = Instant::now();
        let out = child.wait_with_output().unwrap();
        assert!(
            started_wait.elapsed() < Duration::from_secs(10),
            "cancelled ket {args:?} hung after {signal_flag}"
        );
        assert_eq!(
            out.status.code(),
            Some(130),
            "cancelled ket {args:?} must exit with 130 (E_CANCELLED):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_error_json(&out);
        assert_eq!(err["error"]["code"], "E_CANCELLED");
        assert_eq!(err["error"]["category"], "cancelled");
        assert_eq!(err["error"]["exitCode"], 130);
    }

    assert_eq!(
        env.server().repo.frontier_id(),
        "F0",
        "cancelled ket land must never publish a partial commit"
    );

    let watcher = env
        .command(&env.root, &["watch", "--interval-ms", "100", "--jsonl"])
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    let _ = Command::new("kill")
        .args(["-INT", &watcher.id().to_string()])
        .status();
    let watch_out = watcher.wait_with_output().unwrap();
    assert_eq!(watch_out.status.code(), Some(130), "{watch_out:?}");
    let watch_err: Value = serde_json::from_slice(&watch_out.stderr).unwrap();
    assert_eq!(watch_err["type"], "error");
    assert_eq!(watch_err["error"]["code"], "E_CANCELLED");

    let fsck = env.ok_json(&env.root, &["fsck", "--json"]);
    assert_eq!(fsck["ok"], true);
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn portable_ci_example_executes_check_and_land_across_supported_os() {
    let env = CiRunnerEnv::new_initialized(&[("greet.py", "def hello():\n    return 'hi'\n")]);
    let script = repo_root().join("examples/ci-standalone/check_and_land.py");
    assert!(script.is_file(), "missing {}", script.display());

    let run_helper = |args: &[&str]| -> Output {
        Command::new(python_bin())
            .arg(&script)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("KET_HOME", &env.ket_home)
            .env("TMPDIR", &env.tmp_dir)
            .env("TEMP", &env.tmp_dir)
            .env("TMP", &env.tmp_dir)
            .env("HOME", &env.unwritable_home)
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_UNSAFE_UNSANDBOXED_WITNESSES")
            .output()
            .unwrap()
    };

    fs::write(env.root.join("greet.py"), "def hello(:\n    return 'bad'\n").unwrap();
    let bad_check = run_helper(&[
        "check",
        "--dir",
        env.root.to_str().unwrap(),
        "--ket-bin",
        env!("CARGO_BIN_EXE_ket"),
    ]);
    assert_eq!(bad_check.status.code(), Some(3), "{bad_check:?}");
    let bad_summary: Value = serde_json::from_slice(&bad_check.stdout).unwrap();
    assert_eq!(bad_summary["mode"], "check");
    assert_eq!(bad_summary["ok"], false);
    assert_eq!(bad_summary["exitCode"], 3);
    assert_eq!(bad_summary["errorCode"], "E_VERIFICATION_FAILED");
    assert_eq!(env.server().repo.frontier_id(), "F0");

    fs::write(
        env.root.join("greet.py"),
        "def hello():\n    return 'hello ci'\n",
    )
    .unwrap();
    let good_check = run_helper(&[
        "check",
        "--dir",
        env.root.to_str().unwrap(),
        "--ket-bin",
        env!("CARGO_BIN_EXE_ket"),
        "--fresh",
    ]);
    assert_eq!(good_check.status.code(), Some(0), "{good_check:?}");
    let good_summary: Value = serde_json::from_slice(&good_check.stdout).unwrap();
    assert_eq!(good_summary["mode"], "check");
    assert_eq!(good_summary["ok"], true);
    assert_eq!(good_summary["verificationOk"], true);
    assert_eq!(good_summary["frontier"], "F0");
    assert!(good_summary["candidateMerkleRoot"].is_string());

    let landed = run_helper(&[
        "land",
        "--dir",
        env.root.to_str().unwrap(),
        "--ket-bin",
        env!("CARGO_BIN_EXE_ket"),
        "-m",
        "Portable CI helper landing",
    ]);
    assert_eq!(landed.status.code(), Some(0), "{landed:?}");
    let land_summary: Value = serde_json::from_slice(&landed.stdout).unwrap();
    assert_eq!(land_summary["mode"], "land");
    assert_eq!(land_summary["ok"], true);
    assert_eq!(land_summary["status"], "landed");
    assert_eq!(land_summary["frontier"], "F1");
    assert_eq!(land_summary["landedPatches"].as_array().unwrap().len(), 1);

    let fsck = env.ok_json(&env.root, &["fsck", "--json"]);
    assert_eq!(fsck["ok"], true);
    env.assert_no_daemon_artifacts();
    env.assert_clean_temp_dir();
}

#[test]
fn background_configured_probe_finishes_before_standalone_publication() {
    let env = CiRunnerEnv::new_initialized(&[("value.py", "def value():\n    return 1\n")]);
    let path = env.root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cfg["tests"] = json!({"behavioralProbes": [{
        "id": "positive-value",
        "kind": "command",
        "command": [python_bin(), "-c",
            "import json, sys; from value import value; ok = value() > 0; print(json.dumps({'passed': ok})); sys.exit(0 if ok else 1)"],
        "runAsBackgroundProbe": true,
        "timeoutMs": 30000
    }]});
    fs::write(path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    for (value, code, entries) in [(0, 3, 0), (2, 0, 1)] {
        fs::write(
            env.root.join("value.py"),
            format!("def value():\n    return {value}\n"),
        )
        .unwrap();
        let out = env.run_with_env(
            &env.root,
            &["land", "--fresh", "--json", "--unsafe-unsandboxed-witnesses"],
            &[("KET_TRUST_PROJECT_RUNNERS", "1")],
        );
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        if code != 0 {
            assert_eq!(report["errorCode"], "E_VERIFICATION_FAILED");
            let witness = &report["verificationFailures"][0]["witnessResults"][0];
            assert_eq!(witness["witnessId"], "probe:positive-value");
            assert_eq!(witness["passed"], false);
        }
        #[cfg(target_os = "linux")]
        for process in fs::read_dir("/proc").unwrap().flatten() {
            if process.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            let Ok(cmd) = fs::read(process.path().join("cmdline")) else {
                continue;
            };
            if cmd.split(|b| *b == 0).any(|arg| arg == b"probe-worker") {
                assert!(!String::from_utf8_lossy(&cmd).contains(env.root.to_str().unwrap()));
                assert_ne!(fs::read_link(process.path().join("cwd")).ok().as_ref(), Some(&env.root));
            }
        }
        let ws = env.server();
        assert_eq!(ws.repo.frontier_id(), format!("F{entries}"));
        assert_eq!(ws.log.entries.len(), entries);
        env.assert_no_daemon_artifacts();
        env.assert_clean_temp_dir();
    }
}
