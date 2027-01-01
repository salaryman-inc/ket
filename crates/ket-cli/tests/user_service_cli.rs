//! End-to-end CLI and MCP integration tests for the optional per-user service (`#408` / `#409`).
//!
//! Exercises default-disabled standalone behavior, explicit `ket service install/status/stop/
//! restart/disable/uninstall`, cold `ket clone` registration, `ket status`/`ket land`/`ket check`
//! routing with local signing, fail-closed stopped/enabled mode, competing legacy daemon
//! rejection, simultaneous `ket service install` launches, isolated multi-user contexts, and
//! `ket serve` MCP routing with agent credentials using an isolated native-manager test double.

use ket_crypto::{sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;

const fn ket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ket")
}

fn ket_daemon_bin() -> PathBuf {
    let ket = PathBuf::from(ket_bin());
    let name = format!("ket-daemon{}", std::env::consts::EXE_SUFFIX);
    let sibling = ket.with_file_name(&name);
    if sibling.is_file() {
        return sibling;
    }
    if let Some(parent) = ket.parent().and_then(Path::parent) {
        let up = parent.join(&name);
        if up.is_file() {
            return up;
        }
    }
    panic!("Bundled `{name}` executable not found alongside `{}`", ket.display());
}

const fn python_bin() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

const SIMPLE_SYSTEMD_STUB_PY: &str = r#"import json, os, shlex, signal, subprocess, sys, time

STATE_FILE = os.environ["KET_STUB_STATE_FILE"]
UNIT_DIR = os.environ["KET_SERVICE_UNIT_DIR"]

def load():
    if os.path.isfile(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"registered": False, "enabled": False, "pid": None}

def save(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)

def alive(pid):
    if not pid:
        return False
    if os.name == "nt":
        r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True)
        return str(pid) in r.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def stop(st):
    pid = st.get("pid")
    if pid and alive(pid):
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, check=False)
            else:
                os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        end = time.time() + 4.0
        while time.time() < end and alive(pid):
            time.sleep(0.03)
    st["pid"] = None

def start(st):
    if alive(st.get("pid")):
        return
    unit = os.path.join(UNIT_DIR, "ket-daemon.service")
    env = dict(os.environ)
    argv = None
    with open(unit, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("ExecStart="):
                argv = [p.replace("%%", "%").replace("$$", "$") for p in shlex.split(line[10:])]
            elif line.startswith("Environment="):
                for p in shlex.split(line[12:]):
                    p = p.replace("%%", "%").replace("$$", "$")
                    if "=" in p:
                        k, v = p.split("=", 1)
                        env[k] = v
    log_path = STATE_FILE + ".daemon.log"
    log_f = open(log_path, "ab")
    kw = {"stdin": subprocess.DEVNULL, "stdout": log_f, "stderr": log_f, "env": env}
    if os.name == "nt":
        kw["creationflags"] = 0x00000200 | 0x08000000
    else:
        kw["start_new_session"] = True
    st["pid"] = subprocess.Popen(argv, **kw).pid
    log_f.close()

args = sys.argv[1:]
st = load()
if args and args[0] == "--cleanup":
    stop(st)
    save(st)
    sys.exit(0)
if args and args[0] == "--user":
    args = args[1:]
cmd = args[0] if args else ""
unit_exists = os.path.isfile(os.path.join(UNIT_DIR, "ket-daemon.service"))
if cmd == "daemon-reload":
    st["registered"] = unit_exists
elif cmd == "enable":
    st["registered"] = True
    st["enabled"] = True
elif cmd == "disable":
    st["enabled"] = False
elif cmd == "start":
    start(st)
elif cmd == "stop":
    stop(st)
elif cmd == "is-enabled":
    print("enabled" if (unit_exists and st.get("enabled")) else "disabled")
    sys.exit(0 if (unit_exists and st.get("enabled")) else 1)
elif cmd == "show":
    running = alive(st.get("pid"))
    if not running:
        st["pid"] = None
    print(f"LoadState={'loaded' if unit_exists else 'not-found'}")
    print(f"UnitFileState={'enabled' if (unit_exists and st.get('enabled')) else 'disabled'}")
    print(f"ActiveState={'active' if running else 'inactive'}")
    print(f"SubState={'running' if running else 'dead'}")
    print(f"MainPID={st.get('pid') or 0}")
    print("ExecMainStatus=0")
save(st)
"#;

struct StubContext {
    unit_dir: PathBuf,
    stub_state_file: PathBuf,
    stub_script: PathBuf,
    stub_exec: PathBuf,
}

impl StubContext {
    fn new(base: &Path) -> Self {
        let unit_dir = base.join("native-units");
        let stub_dir = base.join("stub-bin");
        fs::create_dir_all(&unit_dir).unwrap();
        fs::create_dir_all(&stub_dir).unwrap();
        let stub_state_file = base.join("stub-state.json");
        let stub_script = stub_dir.join("systemd_stub.py");
        fs::write(&stub_script, SIMPLE_SYSTEMD_STUB_PY).unwrap();
        #[cfg(unix)]
        let stub_exec = {
            use std::os::unix::fs::PermissionsExt;
            let path = stub_dir.join("systemctl-stub");
            fs::write(
                &path,
                format!("#!/bin/sh\nexec {} \"{}\" \"$@\"\n", python_bin(), stub_script.display()),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        #[cfg(windows)]
        let stub_exec = {
            let path = stub_dir.join("systemctl-stub.cmd");
            fs::write(
                &path,
                format!("@echo off\r\n{} \"{}\" %*\r\n", python_bin(), stub_script.display()),
            )
            .unwrap();
            path
        };
        Self {
            unit_dir,
            stub_state_file,
            stub_script,
            stub_exec,
        }
    }
}

impl Drop for StubContext {
    fn drop(&mut self) {
        let _ = Command::new(python_bin())
            .arg(&self.stub_script)
            .arg("--cleanup")
            .env("KET_STUB_STATE_FILE", &self.stub_state_file)
            .env("KET_SERVICE_UNIT_DIR", &self.unit_dir)
            .output();
    }
}

fn run_ket(
    cwd: &Path,
    ket_home: &Path,
    state_dir: &Path,
    stub: &StubContext,
    args: &[&str],
) -> Output {
    Command::new(ket_bin())
        .current_dir(cwd)
        .env("KET_HOME", ket_home)
        .env("HOME", ket_home)
        .env("USERPROFILE", ket_home)
        .env("XDG_CONFIG_HOME", ket_home.join(".config"))
        .env("KET_SERVICE_STATE_DIR", state_dir)
        .env("KET_SERVICE_UNIT_DIR", &stub.unit_dir)
        .env("KET_SERVICE_PLATFORM_OVERRIDE", "linux_systemd")
        .env("KET_STUB_STATE_FILE", &stub.stub_state_file)
        .env("KET_SYSTEMCTL_BIN", &stub.stub_exec)
        .env("KET_LAUNCHCTL_BIN", &stub.stub_exec)
        .env("KET_SCHTASKS_BIN", &stub.stub_exec)
        .env("KET_LAUNCHCTL_DOMAIN", "gui/501")
        .env("KET_WINDOWS_TASK_NAME", "KetUserServiceCliTestStub")
        .env("KET_DAEMON_BIN", ket_daemon_bin())
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("KET_SERVICE_MODE")
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .args(args)
        .output()
        .expect("spawn ket binary")
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (code={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_cli_repo(
    repo_dir: &Path,
    ket_home: &Path,
    state_dir: &Path,
    stub: &StubContext,
    fn_name: &str,
) {
    fs::create_dir_all(repo_dir).unwrap();
    fs::write(
        repo_dir.join("math_ops.py"),
        format!("def {fn_name}(n):\n    return n + 1\n"),
    )
    .unwrap();
    let out = run_ket(
        repo_dir,
        ket_home,
        state_dir,
        stub,
        &["init", "--actor", "cli-human", "--tracks", "main"],
    );
    assert_ok(&out, "ket init");
}

#[test]
fn standalone_default_disabled_never_touches_per_user_service() {
    let tmp = tempfile::tempdir().unwrap();
    let ket_home = tmp.path().join("home");
    let state_dir = tmp.path().join("svc-state");
    let repo = tmp.path().join("standalone-repo");
    let stub = StubContext::new(tmp.path());
    fs::create_dir_all(&ket_home).unwrap();

    init_cli_repo(&repo, &ket_home, &state_dir, &stub, "addOne");

    let st = run_ket(&repo, &ket_home, &state_dir, &stub, &["--json", "status"]);
    let st_text = assert_ok(&st, "standalone status");
    let st_json: Value = serde_json::from_str(&st_text).unwrap();
    assert_eq!(st_json["frontier"], "F0");
    assert!(!state_dir.exists(), "disabled standalone mode must not create service state dir");

    fs::write(
        repo.join("math_ops.py"),
        "def addOne(n):\n    return n + 2\n",
    )
    .unwrap();
    let land = run_ket(
        &repo,
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "land", "-m", "standalone edit"],
    );
    let land_text = assert_ok(&land, "standalone land");
    let land_json: Value = serde_json::from_str(&land_text).unwrap();
    assert_eq!(land_json["ok"], true);
    assert_eq!(land_json["frontier"], "F1");
    assert!(!state_dir.exists());
}

#[test]
fn enabled_per_user_service_cli_lifecycle_clone_land_fail_closed_and_mcp() {
    let tmp = tempfile::tempdir().unwrap();
    let ket_home = tmp.path().join("home");
    let state_dir = tmp.path().join("svc-state");
    let origin_repo = tmp.path().join("origin-repo");
    let fs_remote = tmp.path().join("bare-remote");
    let cloned_repo = tmp.path().join("cloned-repo");
    let stub = StubContext::new(tmp.path());
    fs::create_dir_all(&ket_home).unwrap();
    fs::create_dir_all(&fs_remote).unwrap();

    init_cli_repo(&origin_repo, &ket_home, &state_dir, &stub, "doubleVal");
    assert_ok(
        &run_ket(
            &origin_repo,
            &ket_home,
            &state_dir,
            &stub,
            &["remote", "add", "origin", fs_remote.to_str().unwrap()],
        ),
        "add fs remote",
    );
    assert_ok(
        &run_ket(&origin_repo, &ket_home, &state_dir, &stub, &["sync"]),
        "initial push to fs remote",
    );

    let en = run_ket(
        &origin_repo,
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "service", "install"],
    );
    let en_json: Value = serde_json::from_str(&assert_ok(&en, "service install")).unwrap();
    assert_eq!(en_json["enabled"], true);
    assert_eq!(en_json["status"]["host"]["registeredCount"], 0);
    assert_eq!(en_json["status"]["host"]["residentCount"], 0);
    let epoch_1 = en_json["status"]["serviceEpoch"].as_u64().unwrap();

    let legacy_start = run_ket(&origin_repo, &ket_home, &state_dir, &stub, &["daemon", "start"]);
    assert!(
        !legacy_start.status.success(),
        "ket daemon start must fail closed while per-user service is enabled"
    );

    let clone_out = run_ket(
        tmp.path(),
        &ket_home,
        &state_dir,
        &stub,
        &[
            "clone",
            fs_remote.to_str().unwrap(),
            cloned_repo.to_str().unwrap(),
        ],
    );
    assert_ok(&clone_out, "ket clone with service enabled");

    let st_after_clone = run_ket(
        tmp.path(),
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "service", "status"],
    );
    let st_after_clone_json: Value =
        serde_json::from_str(&assert_ok(&st_after_clone, "service status after clone")).unwrap();
    assert_eq!(st_after_clone_json["status"]["host"]["registeredCount"], 1);
    assert_eq!(st_after_clone_json["status"]["host"]["residentCount"], 0);
    assert_eq!(st_after_clone_json["status"]["host"]["coldCount"], 1);

    let repo_status = run_ket(&origin_repo, &ket_home, &state_dir, &stub, &["--json", "status"]);
    let repo_status_json: Value =
        serde_json::from_str(&assert_ok(&repo_status, "ket status via service")).unwrap();
    assert_eq!(repo_status_json["frontier"], "F0");

    fs::write(
        origin_repo.join("math_ops.py"),
        "def doubleVal(n):\n    return n * 2\n",
    )
    .unwrap();
    let land = run_ket(
        &origin_repo,
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "land", "-m", "land via per-user service"],
    );
    let land_json: Value =
        serde_json::from_str(&assert_ok(&land, "ket land via per-user service")).unwrap();
    assert_eq!(land_json["ok"], true);
    assert_eq!(land_json["frontier"], "F1");

    let ca_key = ActorKeyPair::generate("mcp-ca").unwrap();
    let agent_key = ActorKeyPair::generate("mcp-agent").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "mcp-cert-1".to_owned(),
            actor_id: agent_key.actor_id.clone(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope::default()),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &origin_repo,
            None,
            McpProfile::Full,
            Some(ket_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "mcp-agent",
            &agent_key.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.persist_all().unwrap();
    }
    let key_file = tmp.path().join("mcp-agent.key.json");
    let cert_file = tmp.path().join("mcp-agent.cert.json");
    fs::write(&key_file, serde_json::to_vec(&agent_key).unwrap()).unwrap();
    fs::write(&cert_file, serde_json::to_vec(&cert).unwrap()).unwrap();

    let mut serve_child = Command::new(ket_bin())
        .current_dir(&origin_repo)
        .env("KET_HOME", &ket_home)
        .env("HOME", &ket_home)
        .env("USERPROFILE", &ket_home)
        .env("XDG_CONFIG_HOME", ket_home.join(".config"))
        .env("KET_SERVICE_STATE_DIR", &state_dir)
        .args([
            "serve",
            "--cert",
            cert_file.to_str().unwrap(),
            "--key",
            key_file.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ket serve");
    {
        let stdin = serve_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_status","arguments":{}}})
        )
        .unwrap();
    }
    let serve_out = serve_child.wait_with_output().unwrap();
    let serve_stdout = assert_ok(&serve_out, "ket serve via per-user service");
    let lines: Vec<Value> = serve_stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines.len() >= 2, "expected 2 MCP responses: {serve_stdout}");
    let status_resp = lines.iter().find(|v| v["id"] == 2).unwrap();
    let tool_payload: Value =
        serde_json::from_str(status_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(tool_payload["frontier"], "F1");

    let stop_out = run_ket(
        &origin_repo,
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "service", "stop"],
    );
    assert_ok(&stop_out, "service stop");

    let status_while_stopped =
        run_ket(&origin_repo, &ket_home, &state_dir, &stub, &["--json", "status"]);
    assert!(
        !status_while_stopped.status.success(),
        "ket status must fail closed when enabled service is intentionally stopped"
    );

    let restart_out = run_ket(
        &origin_repo,
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "service", "restart"],
    );
    let restart_json: Value =
        serde_json::from_str(&assert_ok(&restart_out, "service restart")).unwrap();
    let epoch_2 = restart_json["status"]["serviceEpoch"].as_u64().unwrap();
    assert!(epoch_2 > epoch_1);

    let status_after_restart =
        run_ket(&origin_repo, &ket_home, &state_dir, &stub, &["--json", "status"]);
    let after_json: Value =
        serde_json::from_str(&assert_ok(&status_after_restart, "status after restart")).unwrap();
    assert_eq!(after_json["frontier"], "F1");

    let disable_out = run_ket(
        &origin_repo,
        &ket_home,
        &state_dir,
        &stub,
        &["--json", "service", "disable"],
    );
    let disable_json: Value =
        serde_json::from_str(&assert_ok(&disable_out, "service disable")).unwrap();
    assert_eq!(disable_json["enabled"], false);

    let standalone_again = run_ket(&origin_repo, &ket_home, &state_dir, &stub, &["--json", "status"]);
    let standalone_json: Value =
        serde_json::from_str(&assert_ok(&standalone_again, "standalone after disable")).unwrap();
    assert_eq!(standalone_json["frontier"], "F1");
}

#[test]
fn simultaneous_cli_service_launches_and_independent_user_contexts() {
    let tmp = tempfile::tempdir().unwrap();
    let home_u1 = tmp.path().join("home-u1");
    let state_u1 = tmp.path().join("state-u1");
    let home_u2 = tmp.path().join("home-u2");
    let state_u2 = tmp.path().join("state-u2");
    fs::create_dir_all(&home_u1).unwrap();
    fs::create_dir_all(&home_u2).unwrap();
    let stub_u1 = Arc::new(StubContext::new(&tmp.path().join("u1-stub")));
    let stub_u2 = StubContext::new(&tmp.path().join("u2-stub"));

    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let cwd = tmp.path().to_path_buf();
        let h = home_u1.clone();
        let s = state_u1.clone();
        let stub = Arc::clone(&stub_u1);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let out = run_ket(&cwd, &h, &s, &stub, &["--json", "service", "install"]);
            if !out.status.success() {
                let svc_log = fs::read_to_string(s.join("service.log")).unwrap_or_default();
                let stub_st = fs::read_to_string(&stub.stub_state_file).unwrap_or_default();
                let daemon_log = fs::read_to_string(format!("{}.daemon.log", stub.stub_state_file.display())).unwrap_or_default();
                panic!(
                    "concurrent service install failed (code={:?}):\nstdout:\n{}\nstderr:\n{}\nservice.log:\n{}\ndaemon.log:\n{}\nstub_state:\n{}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr),
                    svc_log,
                    daemon_log,
                    stub_st
                );
            }
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let val: Value = serde_json::from_str(&text).unwrap();
            (
                val["status"]["serviceId"].as_str().unwrap().to_owned(),
                val["status"]["pid"].as_u64().unwrap(),
            )
        }));
    }
    let results: Vec<(String, u64)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results[0], results[1]);
    assert_eq!(results[1], results[2]);

    let u2_start = run_ket(
        tmp.path(),
        &home_u2,
        &state_u2,
        &stub_u2,
        &["--json", "service", "install"],
    );
    if !u2_start.status.success() {
        let svc_log = fs::read_to_string(state_u2.join("service.log")).unwrap_or_default();
        let stub_st = fs::read_to_string(&stub_u2.stub_state_file).unwrap_or_default();
        let daemon_log = fs::read_to_string(format!("{}.daemon.log", stub_u2.stub_state_file.display())).unwrap_or_default();
        panic!(
            "user 2 service install failed (code={:?}):\nstdout:\n{}\nstderr:\n{}\nservice.log:\n{}\ndaemon.log:\n{}\nstub_state:\n{}",
            u2_start.status.code(),
            String::from_utf8_lossy(&u2_start.stdout),
            String::from_utf8_lossy(&u2_start.stderr),
            svc_log,
            daemon_log,
            stub_st
        );
    }
    let u2_json: Value =
        serde_json::from_str(&String::from_utf8_lossy(&u2_start.stdout)).unwrap();
    assert_ne!(
        u2_json["status"]["serviceId"].as_str().unwrap(),
        results[0].0
    );

    assert_ok(
        &run_ket(tmp.path(), &home_u1, &state_u1, &stub_u1, &["service", "uninstall"]),
        "uninstall user 1",
    );
    assert_ok(
        &run_ket(tmp.path(), &home_u2, &state_u2, &stub_u2, &["service", "uninstall"]),
        "uninstall user 2",
    );
}

#[test]
fn enabled_service_mode_fails_closed_for_unsupported_direct_workspace_cli_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let ket_home = tmp.path().join("ket-home");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-fail-closed");
    let stub = StubContext::new(tmp.path());
    fs::create_dir_all(&ket_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pricing.py"), "def calc(x):\n    return x + 1\n").unwrap();

    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["init", "--actor", "alice"]),
        "ket init",
    );
    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["--json", "service", "install"]),
        "ket service install",
    );

    let repo_arg = repo.to_string_lossy().to_string();
    let lens_arg = tmp.path().join("extra-lens").to_string_lossy().to_string();
    for args in [
        vec!["--json", "diff"],
        vec!["--json", "log"],
        vec!["--json", "metrics", &repo_arg],
        vec!["--json", "open", &repo_arg, &lens_arg],
        vec!["--json", "watch", "--once"],
        vec!["--json", "lens", "list"],
    ] {
        let out = run_ket(&repo, &ket_home, &state_dir, &stub, &args);
        assert!(
            !out.status.success(),
            "expected `{}` to fail closed while service mode is enabled; stdout={} stderr={}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("not routed through the enabled per-user service")
                || combined.contains("service_command_unsupported"),
            "expected fail-closed unsupported-command diagnostic for `{}`; got: {combined}",
            args.join(" ")
        );
    }

    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["service", "uninstall"]),
        "ket service uninstall",
    );
}
