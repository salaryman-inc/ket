//! End-to-end CLI and MCP integration tests for the optional per-user service (`#408` / `#409`).
//!
//! Exercises default-disabled standalone behavior, explicit `ket service install/status/stop/
//! restart/disable/uninstall`, cold `ket clone` registration, `ket status`/`ket land`/`ket check`
//! routing with local signing, fail-closed stopped/enabled mode, competing legacy daemon
//! rejection, simultaneous `ket service install` launches, isolated multi-user contexts, and
//! `ket serve` MCP routing with agent credentials using an isolated native-manager test double.

use ket_crypto::{sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_workspace::{KetWorkspaceServer, McpProfile};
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
    let git_out_arg = tmp.path().join("git-out").to_string_lossy().to_string();
    for args in [
        vec!["--json", "gc"],
        vec!["--json", "git-export", &repo_arg, &git_out_arg],
        vec!["--json", "witness", "list"],
        vec!["--json", "migration", "status"],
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

#[test]
#[allow(clippy::similar_names)]
fn parity_and_initialization_counts_across_standalone_and_enabled_service() {
    let tmp = tempfile::tempdir().unwrap();
    let stub = StubContext::new(tmp.path());
    let home_standalone = tmp.path().join("home-standalone");
    let state_standalone = tmp.path().join("state-standalone");
    let repo_standalone = tmp.path().join("repo-standalone");
    let home_service = tmp.path().join("home-service");
    let state_service = tmp.path().join("state-service");
    let repo_service = tmp.path().join("repo-service");
    fs::create_dir_all(&home_standalone).unwrap();
    fs::create_dir_all(&home_service).unwrap();

    init_cli_repo(&repo_standalone, &home_standalone, &state_standalone, &stub, "compute");
    init_cli_repo(&repo_service, &home_service, &state_service, &stub, "compute");

    let reviewer_key = ActorKeyPair::generate("reviewer-human").unwrap();
    let reviewer_key_file = tmp.path().join("reviewer.key.json");
    fs::write(&reviewer_key_file, serde_json::to_vec(&reviewer_key).unwrap()).unwrap();
    for (repo_dir, home_dir) in [
        (&repo_standalone, &home_standalone),
        (&repo_service, &home_service),
    ] {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            repo_dir,
            None,
            McpProfile::Full,
            Some(home_dir.clone()),
        )
        .unwrap();
        ws.keys
            .register_public_key(&reviewer_key.actor_id, &reviewer_key.public_key_b64);
        ws.human_actors.insert(reviewer_key.actor_id.clone());
        ws.policies.insert(
            reviewer_key.actor_id.clone(),
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                can_approve_proposals: true,
                can_approve_tracks: vec!["*".to_owned()],
                can_manage_policy: true,
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }

    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["--json", "service", "install"],
        ),
        "install service for parity test",
    );

    let run_both = |args: &[&str], label: &str| -> (Value, Value) {
        let out_sa = run_ket(&repo_standalone, &home_standalone, &state_standalone, &stub, args);
        let out_sv = run_ket(&repo_service, &home_service, &state_service, &stub, args);
        assert_eq!(
            out_sa.status.code(),
            out_sv.status.code(),
            "exit code mismatch for {label}"
        );
        let s_sa = assert_ok(&out_sa, &format!("standalone {label}"));
        let s_sv = assert_ok(&out_sv, &format!("service {label}"));
        (
            serde_json::from_str(&s_sa).unwrap(),
            serde_json::from_str(&s_sv).unwrap(),
        )
    };

    let (st_sa, st_sv) = run_both(&["--json", "status"], "initial status");
    assert_eq!(st_sa["frontier"], st_sv["frontier"]);
    assert_eq!(st_sa["workingBase"], st_sv["workingBase"]);
    assert_eq!(st_sa["clean"], st_sv["clean"]);
    assert_eq!(st_sa["files"], st_sv["files"]);

    fs::write(
        repo_standalone.join("math_ops.py"),
        "def compute(n):\n    return n + 10\n",
    )
    .unwrap();
    fs::write(
        repo_service.join("math_ops.py"),
        "def compute(n):\n    return n + 10\n",
    )
    .unwrap();

    let (diff_sa, diff_sv) = run_both(&["--json", "diff"], "local diff");
    assert_eq!(diff_sa["frontier"], diff_sv["frontier"]);
    assert_eq!(diff_sa["files"].as_array().unwrap().len(), 1);
    assert_eq!(
        diff_sa["files"][0]["path"],
        diff_sv["files"][0]["path"]
    );
    assert_eq!(
        diff_sa["files"][0]["unifiedDiff"],
        diff_sv["files"][0]["unifiedDiff"]
    );

    let (chk_local_sa, chk_local_sv) = run_both(&["--json", "check", "--local"], "check --local");
    assert_eq!(chk_local_sa["ok"], true);
    assert_eq!(chk_local_sv["ok"], true);
    assert_eq!(chk_local_sa["checkedAgainstFrontier"], false);
    assert_eq!(chk_local_sv["checkedAgainstFrontier"], false);

    let (chk_fr_sa, chk_fr_sv) = run_both(&["--json", "check"], "check frontier");
    assert_eq!(chk_fr_sa["ok"], true);
    assert_eq!(chk_fr_sv["ok"], true);
    assert_eq!(chk_fr_sa["checkedAgainstFrontier"], true);
    assert_eq!(chk_fr_sv["checkedAgainstFrontier"], true);

    let (land_sa, land_sv) = run_both(&["--json", "land", "-m", "bump to 10"], "land F1");
    assert_eq!(land_sa["ok"], true);
    assert_eq!(land_sv["ok"], true);
    assert_eq!(land_sa["frontier"], "F1");
    assert_eq!(land_sv["frontier"], "F1");
    let patch_sa = land_sa["landedPatches"][0].as_str().unwrap().to_owned();
    let patch_sv = land_sv["landedPatches"][0].as_str().unwrap().to_owned();

    let (rdiff_sa, rdiff_sv) = run_both(&["--json", "diff", "F0..F1"], "range diff F0..F1");
    assert_eq!(rdiff_sa["from"], rdiff_sv["from"]);
    assert_eq!(rdiff_sa["to"], rdiff_sv["to"]);
    assert_eq!(
        rdiff_sa["changes"].as_array().unwrap().len(),
        rdiff_sv["changes"].as_array().unwrap().len()
    );

    let (log_sa, log_sv) = run_both(&["--json", "log"], "log");
    assert_eq!(log_sa["auditVerified"], true);
    assert_eq!(log_sv["auditVerified"], true);
    assert_eq!(
        log_sa["entries"].as_array().unwrap().len(),
        log_sv["entries"].as_array().unwrap().len()
    );

    let (show_sa, show_sv) = run_both(&["--json", "show", "F1"], "show F1");
    assert_eq!(show_sa["entries"][0]["frontier"], "F1");
    assert_eq!(show_sv["entries"][0]["frontier"], "F1");

    let (co_sa, co_sv) = run_both(&["--json", "checkout", "F1"], "checkout inspect F1");
    assert_eq!(co_sa["frontier"], co_sv["frontier"]);
    assert_eq!(
        co_sa["nodes"].as_array().unwrap().len(),
        co_sv["nodes"].as_array().unwrap().len()
    );

    let (watch_sa, watch_sv) = run_both(&["--json", "watch", "--once"], "watch --once");
    assert_eq!(watch_sa["frontier"], watch_sv["frontier"]);
    assert_eq!(watch_sa["baseFrontier"], watch_sv["baseFrontier"]);

    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &["goal", "create", "g-1", "--title", "Goal One"],
        ),
        "standalone goal create",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["goal", "create", "g-1", "--title", "Goal One"],
        ),
        "service goal create",
    );
    let (gl_sa, gl_sv) = run_both(&["goal", "list"], "goal list");
    assert_eq!(gl_sa.as_array().unwrap().len(), 1);
    assert_eq!(gl_sv.as_array().unwrap().len(), 1);

    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &["track", "create", "review-track", "--require-approval"],
        ),
        "standalone track create review-track",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["track", "create", "review-track", "--require-approval"],
        ),
        "service track create review-track",
    );

    let prop_create_sa = assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &[
                "proposal",
                "create",
                "p-1",
                "--base",
                "review-track",
                &patch_sa,
            ],
        ),
        "standalone proposal create",
    );
    let prop_create_sv = assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "proposal",
                "create",
                "p-1",
                "--base",
                "review-track",
                &patch_sv,
            ],
        ),
        "service proposal create",
    );
    assert_eq!(
        prop_create_sa, prop_create_sv,
        "standalone and service proposal create outputs must match"
    );

    let (pi_sa, pi_sv) = run_both(&["proposal", "inspect", "p-1"], "proposal inspect");
    assert_eq!(pi_sa["ok"], true);
    assert_eq!(pi_sv["ok"], true);
    let (pl_sa, pl_sv) = run_both(&["--json", "proposal", "list"], "proposal list");
    assert_eq!(pl_sa["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(pl_sv["proposals"].as_array().unwrap().len(), 1);

    let reviewer_key_str = reviewer_key_file.to_str().unwrap();
    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &[
                "proposal",
                "request-changes",
                "p-1",
                "--expected-revision",
                "1",
                "--instructions",
                "please verify",
                "--key-file",
                reviewer_key_str,
            ],
        ),
        "standalone proposal request-changes",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "proposal",
                "request-changes",
                "p-1",
                "--expected-revision",
                "1",
                "--instructions",
                "please verify",
                "--key-file",
                reviewer_key_str,
            ],
        ),
        "service proposal request-changes",
    );
    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &[
                "proposal",
                "revise",
                "p-1",
                "--expected-revision",
                "1",
                &patch_sa,
            ],
        ),
        "standalone proposal revise",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "proposal",
                "revise",
                "p-1",
                "--expected-revision",
                "1",
                &patch_sv,
            ],
        ),
        "service proposal revise",
    );
    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &["proposal", "verify", "p-1", "--expected-revision", "2"],
        ),
        "standalone proposal verify",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["proposal", "verify", "p-1", "--expected-revision", "2"],
        ),
        "service proposal verify",
    );
    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &[
                "proposal",
                "approve",
                "p-1",
                "--expected-revision",
                "2",
                "--key-file",
                reviewer_key_str,
            ],
        ),
        "standalone proposal approve",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "proposal",
                "approve",
                "p-1",
                "--expected-revision",
                "2",
                "--key-file",
                reviewer_key_str,
            ],
        ),
        "service proposal approve",
    );
    let (rt_sa, rt_sv) = run_both(
        &["--json", "track", "show", "review-track"],
        "track show review-track after approval",
    );
    assert_eq!(
        rt_sa["track"]["patchIds"].as_array().unwrap().len(),
        1,
        "approved proposal must be integrated on review-track (standalone): {rt_sa}"
    );
    assert_eq!(
        rt_sv["track"]["patchIds"].as_array().unwrap().len(),
        1,
        "approved proposal must be integrated on review-track (service): {rt_sv}"
    );

    let lens_sa = tmp.path().join("lens-sa");
    let lens_sv = tmp.path().join("lens-sv");
    let open_sa = assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &[
                "--json",
                "open",
                repo_standalone.to_str().unwrap(),
                lens_sa.to_str().unwrap(),
            ],
        ),
        "standalone open lens",
    );
    let open_sv = assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "--json",
                "open",
                repo_service.to_str().unwrap(),
                lens_sv.to_str().unwrap(),
            ],
        ),
        "service open lens",
    );
    let open_sa_j: Value = serde_json::from_str(&open_sa).unwrap();
    let open_sv_j: Value = serde_json::from_str(&open_sv).unwrap();
    assert_eq!(open_sa_j["baseFrontier"], open_sv_j["baseFrontier"]);

    let spawn_sa = tmp.path().join("spawn-sa");
    let spawn_sv = tmp.path().join("spawn-sv");
    assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &[
                "--json",
                "lens",
                "spawn",
                "worker-1",
                spawn_sa.to_str().unwrap(),
                "--modules",
                "math_ops",
            ],
        ),
        "standalone lens spawn",
    );
    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "--json",
                "lens",
                "spawn",
                "worker-1",
                spawn_sv.to_str().unwrap(),
                "--modules",
                "math_ops",
            ],
        ),
        "service lens spawn",
    );

    let (ll_sa, ll_sv) = run_both(&["--json", "lens", "list"], "lens list");
    assert_eq!(
        ll_sa["lenses"].as_array().unwrap().len(),
        ll_sv["lenses"].as_array().unwrap().len()
    );

    let check_edit_sv = assert_ok(
        &run_ket(
            &spawn_sv,
            &home_service,
            &state_service,
            &stub,
            &[
                "--json",
                "lens",
                "check-edit",
                spawn_sv.join("math_ops.py").to_str().unwrap(),
            ],
        ),
        "service lens check-edit",
    );
    let check_edit_sv_j: Value = serde_json::from_str(&check_edit_sv).unwrap();
    assert_eq!(check_edit_sv_j["ok"], true);

    let close_dry_sv: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "--json",
                "lens",
                "close",
                spawn_sv.to_str().unwrap(),
                "--dry-run",
                "--revoke",
            ],
        ),
        "service lens close --dry-run",
    ))
    .unwrap();
    let plan_id = close_dry_sv["planId"].as_str().unwrap();
    let close_sv: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &[
                "--json",
                "lens",
                "close",
                spawn_sv.to_str().unwrap(),
                "--plan",
                plan_id,
                "--revoke",
            ],
        ),
        "service lens close --plan --revoke",
    ))
    .unwrap();
    assert_eq!(close_sv["removed"], true);
    assert_eq!(close_sv["revokedActor"], "worker-1");

    let rev_sa: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo_standalone,
            &home_standalone,
            &state_standalone,
            &stub,
            &["--json", "revert", &patch_sa],
        ),
        "standalone revert",
    ))
    .unwrap();
    let rev_sv: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["--json", "revert", &patch_sv],
        ),
        "service revert",
    ))
    .unwrap();
    assert_eq!(rev_sa["frontier"], "F2");
    assert_eq!(rev_sv["frontier"], "F2");

    let svc_status: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["--json", "service", "status"],
        ),
        "service status initialization count",
    ))
    .unwrap();
    let slots = svc_status["status"]["host"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 1, "expected 1 registered repo slot");
    assert_eq!(
        slots[0]["openCount"], 1,
        "enabled per-user service must initialize the workspace exactly ONCE across all thin CLI commands: {svc_status}"
    );
    assert!(
        !state_standalone.exists(),
        "standalone mode must never touch per-user service state"
    );

    assert_ok(
        &run_ket(
            &repo_service,
            &home_service,
            &state_service,
            &stub,
            &["service", "disable"],
        ),
        "disable service after parity test",
    );
}

#[test]
fn mcp_thin_client_resources_notifications_restart_and_log_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let stub = StubContext::new(tmp.path());
    let ket_home = tmp.path().join("home");
    let state_dir = tmp.path().join("svc-state");
    let repo = tmp.path().join("mcp-repo");
    fs::create_dir_all(&ket_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("beta.py"),
        "def calcBeta(y):\n    return y * 2\n",
    )
    .unwrap();

    assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &["init", "--actor", "cli-human", "--tracks", "main"],
        ),
        "init mcp repo",
    );

    let ca_key = ActorKeyPair::generate("mcp-ca").unwrap();
    let alpha_key = ActorKeyPair::generate("alpha-agent").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let alpha_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "alpha-mcp-1".to_owned(),
            actor_id: "alpha-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: alpha_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["alpha".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                allowed_tracks: vec!["main".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(ket_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alpha-agent",
            &alpha_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }
    let key_file = tmp.path().join("alpha.key.json");
    let cert_file = tmp.path().join("alpha.cert.json");
    fs::write(&key_file, serde_json::to_vec(&alpha_key).unwrap()).unwrap();
    fs::write(&cert_file, serde_json::to_vec(&alpha_cert).unwrap()).unwrap();

    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["--json", "service", "install"]),
        "install service for mcp test",
    );

    let mut serve_child = Command::new(ket_bin())
        .current_dir(&repo)
        .env("KET_HOME", &ket_home)
        .env("HOME", &ket_home)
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

    let mut stdin = serve_child.stdin.take().unwrap();
    let stdout = serve_child.stdout.take().unwrap();
    let (line_tx, line_rx) = std::sync::mpsc::channel::<Value>();
    let reader_handle = thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(val) = serde_json::from_str::<Value>(&line) {
                let _ = line_tx.send(val);
            }
        }
    });

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"ket://symbol/alpha::calcAlpha"}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"ket://symbol/beta::calcBeta"}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":4,"method":"resources/subscribe","params":{"uri":"ket://symbol/alpha::calcAlpha"}})
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut responses = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while responses.len() < 4 && std::time::Instant::now() < deadline {
        if let Ok(msg) = line_rx.recv_timeout(std::time::Duration::from_millis(200)) {
            if msg.get("id").is_some() {
                responses.push(msg);
            }
        }
    }
    assert_eq!(responses.len(), 4, "expected 4 initial MCP responses: {responses:?}");
    let r2 = responses.iter().find(|v| v["id"] == 2).unwrap();
    assert!(r2["error"].is_null(), "alpha resource read should succeed: {r2}");
    let r3 = responses.iter().find(|v| v["id"] == 3).unwrap();
    assert!(
        !r3["error"].is_null(),
        "out-of-scope beta resource read must be denied: {r3}"
    );
    let r4 = responses.iter().find(|v| v["id"] == 4).unwrap();
    assert!(r4["error"].is_null(), "alpha subscribe should succeed: {r4}");

    thread::sleep(std::time::Duration::from_millis(200));

    fs::write(
        repo.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 42\n",
    )
    .unwrap();
    assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &["--json", "land", "-m", "trigger resource notification"],
        ),
        "land alpha edit to trigger MCP notification",
    );

    let mut saw_resource_update = false;
    let notif_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < notif_deadline {
        if let Ok(msg) = line_rx.recv_timeout(std::time::Duration::from_millis(150)) {
            if msg["method"] == "notifications/resources/updated"
                && msg["params"]["uri"] == "ket://symbol/alpha::calcAlpha"
            {
                saw_resource_update = true;
                break;
            }
        }
    }
    assert!(
        saw_resource_update,
        "expected live notifications/resources/updated push for ket://symbol/alpha::calcAlpha"
    );

    assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &["--json", "service", "restart"],
        ),
        "restart service while MCP session active",
    );

    let mut saw_reset_notif = false;
    let reset_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < reset_deadline {
        if let Ok(msg) = line_rx.recv_timeout(std::time::Duration::from_millis(150)) {
            if msg["method"] == "notifications/resources/updated"
                && msg["params"]["resetRequired"] == true
            {
                saw_reset_notif = true;
                break;
            }
        }
    }
    assert!(
        saw_reset_notif,
        "expected resetRequired resource notification after service restart epoch rollover"
    );

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ket_status","arguments":{}}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut saw_post_restart_reply = false;
    let reply_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < reply_deadline {
        if let Ok(msg) = line_rx.recv_timeout(std::time::Duration::from_millis(150)) {
            if msg["id"] == 5 {
                assert!(msg["error"].is_null(), "post-restart read should reconnect cleanly: {msg}");
                saw_post_restart_reply = true;
                break;
            }
        }
    }
    assert!(saw_post_restart_reply, "expected post-restart MCP reply");

    drop(stdin);
    let _ = serve_child.wait();
    let _ = reader_handle.join();

    let log_file = state_dir.join("service.log");
    let mut existing_log = fs::read_to_string(&log_file).unwrap_or_default();
    existing_log.push_str("\n{\"privateKeyB64\":\"LEAKED_KEY_VALUE\"} Authorization: Bearer secret_tok_999\n");
    fs::write(&log_file, existing_log).unwrap();
    let logs_out = assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["service", "logs"]),
        "ket service logs redaction",
    );
    assert!(!logs_out.contains("LEAKED_KEY_VALUE"));
    assert!(!logs_out.contains("secret_tok_999"));
    assert!(logs_out.contains(ket_core::REDACTED_SECRET_MARKER));

    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["service", "disable"]),
        "disable service after mcp test",
    );
}

#[test]
fn disjoint_agents_diff_attenuation_and_superposition_resolve_via_enabled_service() {
    let tmp = tempfile::tempdir().unwrap();
    let stub = StubContext::new(tmp.path());
    let ket_home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&ket_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("beta.py"),
        "def calcBeta(x):\n    return x * 2\n",
    )
    .unwrap();
    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["init"]),
        "init disjoint repo",
    );

    let ca_key = ActorKeyPair::generate("disjoint-ca").unwrap();
    let alpha_key_pair = ActorKeyPair::generate("alpha-agent").unwrap();
    let beta_key_pair = ActorKeyPair::generate("beta-agent").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let alpha_cert_obj = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "alpha-disjoint-1".to_owned(),
            actor_id: "alpha-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: alpha_key_pair.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["alpha".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                allowed_tracks: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let beta_cert_obj = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "beta-disjoint-1".to_owned(),
            actor_id: "beta-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now - 60,
            not_after: now + 600,
            subject_public_key_b64: beta_key_pair.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["beta".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                allowed_tracks: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(ket_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alpha-agent",
            &alpha_key_pair.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "beta-agent",
            &beta_key_pair.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }
    let alpha_key_path = tmp.path().join("alpha-disjoint.key.json");
    let alpha_cert_path = tmp.path().join("alpha-disjoint.cert.json");
    let beta_key_path = tmp.path().join("beta-disjoint.key.json");
    let beta_cert_path = tmp.path().join("beta-disjoint.cert.json");
    fs::write(&alpha_key_path, serde_json::to_vec(&alpha_key_pair).unwrap()).unwrap();
    fs::write(&alpha_cert_path, serde_json::to_vec(&alpha_cert_obj).unwrap()).unwrap();
    fs::write(&beta_key_path, serde_json::to_vec(&beta_key_pair).unwrap()).unwrap();
    fs::write(&beta_cert_path, serde_json::to_vec(&beta_cert_obj).unwrap()).unwrap();

    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["--json", "service", "install"]),
        "install service",
    );

    fs::write(
        repo.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 10\n",
    )
    .unwrap();
    fs::write(
        repo.join("beta.py"),
        "def calcBeta(x):\n    return x * 20\n",
    )
    .unwrap();
    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["--json", "land", "-m", "both modules"]),
        "land both modules F1",
    );

    let alpha_diff: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &[
                "--json",
                "diff",
                "F0..F2",
            ],
        ),
        "human range diff F0..F2",
    ))
    .unwrap();
    assert_eq!(
        alpha_diff["changes"].as_array().unwrap().len(),
        2,
        "human range diff should see both alpha and beta changes: {alpha_diff}"
    );

    let lens_a = tmp.path().join("human-lens-a");
    let lens_b = tmp.path().join("human-lens-b");
    assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &[
                "--json",
                "open",
                repo.to_str().unwrap(),
                lens_a.to_str().unwrap(),
            ],
        ),
        "open human lens A",
    );
    assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &[
                "--json",
                "open",
                repo.to_str().unwrap(),
                lens_b.to_str().unwrap(),
            ],
        ),
        "open human lens B",
    );

    fs::write(
        lens_a.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 100\n",
    )
    .unwrap();
    fs::write(
        lens_b.join("alpha.py"),
        "def calcAlpha(x):\n    return x + 200\n",
    )
    .unwrap();

    assert_ok(
        &run_ket(&lens_a, &ket_home, &state_dir, &stub, &["--json", "land", "-m", "lens A edit"]),
        "land lens A edit",
    );
    let sup_out = run_ket(&lens_b, &ket_home, &state_dir, &stub, &["--json", "land", "-m", "lens B competing edit"]);
    let sup_json: Value = serde_json::from_str(&String::from_utf8_lossy(&sup_out.stdout)).unwrap();
    assert!(
        sup_json["superpositions"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
            || sup_json["outcome"] == "superposition",
        "expected superposition from competing lens edits: {sup_json}"
    );

    let resolved: Value = serde_json::from_str(&assert_ok(
        &run_ket(
            &repo,
            &ket_home,
            &state_dir,
            &stub,
            &[
                "--json",
                "resolve",
                "alpha::calcAlpha",
                "--take",
                "1",
                "-m",
                "pick variant 1 via service",
            ],
        ),
        "ket resolve via enabled service",
    ))
    .unwrap();
    assert_eq!(resolved["ok"], true, "resolve should succeed: {resolved}");

    let status_after: Value = serde_json::from_str(&assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["--json", "status"]),
        "status after resolve",
    ))
    .unwrap();
    assert!(
        status_after["superpositions"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "superpositions should be cleared after service resolve: {status_after}"
    );

    let alpha_key = alpha_key_path.to_str().unwrap().to_owned();
    let alpha_cert = alpha_cert_path.to_str().unwrap().to_owned();
    let beta_key = beta_key_path.to_str().unwrap().to_owned();
    let beta_cert = beta_cert_path.to_str().unwrap().to_owned();

    let mut serve_alpha = Command::new(ket_bin())
        .current_dir(&repo)
        .env("KET_HOME", &ket_home)
        .env("HOME", &ket_home)
        .env("KET_SERVICE_STATE_DIR", &state_dir)
        .args([
            "serve",
            ".",
            "--backend",
            "service",
            "--key",
            &alpha_key,
            "--cert",
            &alpha_cert,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alpha serve");
    let mut serve_beta = Command::new(ket_bin())
        .current_dir(&repo)
        .env("KET_HOME", &ket_home)
        .env("HOME", &ket_home)
        .env("KET_SERVICE_STATE_DIR", &state_dir)
        .args([
            "serve",
            ".",
            "--backend",
            "service",
            "--key",
            &beta_key,
            "--cert",
            &beta_cert,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn beta serve");

    let send_and_read = |child: &mut std::process::Child, reqs: &[Value]| -> Vec<Value> {
        use std::io::BufRead;
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        for req in reqs {
            writeln!(stdin, "{req}").unwrap();
        }
        stdin.flush().unwrap();
        drop(stdin);
        let reader = std::io::BufReader::new(stdout);
        reader
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| serde_json::from_str::<Value>(&line).ok())
            .collect()
    };

    let alpha_resps = send_and_read(
        &mut serve_alpha,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"alpha::calcAlpha"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"beta::calcBeta"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ket_edit","arguments":{"symbol":"beta::calcBeta","code":"def calcBeta(x):\n    return 0\n","intent":"cross-module write"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ket_status","arguments":{}}}),
        ],
    );
    let beta_resps = send_and_read(
        &mut serve_beta,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"beta::calcBeta"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"alpha::calcAlpha"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ket_edit","arguments":{"symbol":"beta::calcBeta","code":"def calcBeta(x):\n    return x * 30\n","intent":"beta own edit"}}}),
        ],
    );
    let _ = serve_alpha.wait();
    let _ = serve_beta.wait();

    let a_ok = alpha_resps.iter().find(|v| v["id"] == 2).unwrap();
    assert!(a_ok["error"].is_null() && a_ok["result"]["isError"] != true, "alpha read own module: {a_ok}");
    let a_denied = alpha_resps.iter().find(|v| v["id"] == 3).unwrap();
    assert!(!a_denied["error"].is_null() || a_denied["result"]["isError"] == true, "alpha denied beta module read: {a_denied}");
    let a_write_denied = alpha_resps.iter().find(|v| v["id"] == 4).unwrap();
    assert!(
        !a_write_denied["error"].is_null() || a_write_denied["result"]["isError"] == true,
        "alpha denied beta module write: {a_write_denied}"
    );
    let a_status = alpha_resps.iter().find(|v| v["id"] == 5).unwrap();
    let a_status_text = a_status["result"]["content"][0]["text"].as_str().unwrap();
    let a_status_val: Value = serde_json::from_str(a_status_text).unwrap();
    assert_eq!(a_status_val["filtered"], true);
    assert_eq!(a_status_val["nodeCount"], 1);
    assert!(!a_status_text.contains("calcBeta"));

    let b_ok = beta_resps.iter().find(|v| v["id"] == 2).unwrap();
    assert!(b_ok["error"].is_null() && b_ok["result"]["isError"] != true, "beta read own module: {b_ok}");
    let b_denied = beta_resps.iter().find(|v| v["id"] == 3).unwrap();
    assert!(!b_denied["error"].is_null() || b_denied["result"]["isError"] == true, "beta denied alpha module: {b_denied}");
    let b_edit = beta_resps.iter().find(|v| v["id"] == 4).unwrap();
    assert!(
        b_edit["error"].is_null() && b_edit["result"]["isError"] != true,
        "beta local-signed edit on own module must succeed: {b_edit}"
    );

    assert_ok(
        &run_ket(&repo, &ket_home, &state_dir, &stub, &["service", "disable"]),
        "disable service",
    );
}
