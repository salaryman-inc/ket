//! Deterministic cross-platform integration tests for `#409` native per-user service
//! installation, lifecycle controls, upgrades, rollback, crash recovery, redacted logs,
//! `ket doctor`, and isolated multi-user operation.
//!
//! Uses isolated temporary homes and a cross-platform Python native-manager test double
//! that parses the REAL generated systemd unit, macOS `LaunchAgent` plist, or Windows Task
//! Scheduler XML and launches the REAL bundled `ket-daemon` executable without ever
//! touching the real user's OS service manager or configuration.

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
    panic!(
        "Bundled `{name}` executable not found alongside `{}`; build with `cargo build -p ket-daemon`",
        ket.display()
    );
}

const fn python_bin() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

const MANAGER_STUB_PY: &str = r#"import json
import os
import plistlib
import shlex
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

STATE_FILE = os.environ["KET_STUB_STATE_FILE"]
UNIT_DIR = os.environ["KET_SERVICE_UNIT_DIR"]
PLATFORM = os.environ["KET_STUB_PLATFORM"]


def load_state():
    if os.path.isfile(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "registered": False,
        "enabled": False,
        "pid": None,
        "lastExitCode": 0,
        "xmlPath": None,
        "calls": [],
    }


def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def pid_alive(pid):
    if not pid:
        return False
    if os.name == "nt":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
        )
        return str(pid) in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def stop_pid(st, force=False):
    pid = st.get("pid")
    if not pid:
        return
    if pid_alive(pid):
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/F"],
                    capture_output=True,
                    check=False,
                )
            else:
                sig = signal.SIGKILL if force else signal.SIGTERM
                os.kill(pid, sig)
        except OSError:
            pass
        deadline = time.time() + 4.0
        while time.time() < deadline and pid_alive(pid):
            time.sleep(0.03)
    st["pid"] = None


def parse_launch_command(st):
    env = dict(os.environ)
    if PLATFORM == "linux_systemd":
        unit_path = os.path.join(UNIT_DIR, "ket-daemon.service")
        if not os.path.isfile(unit_path):
            raise RuntimeError(f"missing unit file {unit_path}")
        exec_args = None
        with open(unit_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("ExecStart="):
                    raw = line[len("ExecStart="):]
                    exec_args = [
                        part.replace("%%", "%").replace("$$", "$")
                        for part in shlex.split(raw)
                    ]
                elif line.startswith("Environment="):
                    raw = line[len("Environment="):]
                    for part in shlex.split(raw):
                        part = part.replace("%%", "%").replace("$$", "$")
                        if "=" in part:
                            k, v = part.split("=", 1)
                            env[k] = v
        if not exec_args:
            raise RuntimeError("ExecStart missing in unit file")
        return exec_args, env
    if PLATFORM == "macos_launchd":
        plist_path = os.path.join(UNIT_DIR, "inc.salaryman.ket.daemon.plist")
        if not os.path.isfile(plist_path):
            raise RuntimeError(f"missing plist {plist_path}")
        with open(plist_path, "rb") as f:
            data = plistlib.load(f)
        for k, v in data.get("EnvironmentVariables", {}).items():
            env[str(k)] = str(v)
        return [str(x) for x in data["ProgramArguments"]], env
    xml_path = st.get("xmlPath") or os.path.join(UNIT_DIR, "ket-daemon-task.xml")
    if not os.path.isfile(xml_path):
        raise RuntimeError(f"missing task XML {xml_path}")
    tree = ET.parse(xml_path)
    root = tree.getroot()
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    cmd = root.find(".//t:Exec/t:Command", ns).text.strip()
    args_el = root.find(".//t:Exec/t:Arguments", ns)
    args_text = args_el.text.strip() if args_el is not None and args_el.text else ""
    parsed_args = shlex.split(args_text, posix=(os.name != "nt"))
    cleaned = []
    for tok in parsed_args:
        if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
            cleaned.append(tok[1:-1])
        else:
            cleaned.append(tok)
    return [cmd] + cleaned, env


def spawn_daemon(st):
    if os.environ.get("KET_STUB_IGNORE_START") == "1":
        return
    if pid_alive(st.get("pid")):
        return
    argv, env = parse_launch_command(st)
    kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = 0x00000200 | 0x08000000
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    st["pid"] = proc.pid


def main():
    args = sys.argv[1:]
    st = load_state()
    st["calls"].append(args)

    if args and args[0] == "--stub-simulate-sign-in":
        if st.get("registered") and st.get("enabled"):
            spawn_daemon(st)
        save_state(st)
        return 0

    if args and args[0] == "--stub-crash-kill":
        stop_pid(st, force=True)
        st["lastExitCode"] = 137
        save_state(st)
        return 0

    if args and args[0] == "--stub-cleanup":
        stop_pid(st, force=True)
        save_state(st)
        return 0

    if os.environ.get("KET_STUB_UNAVAILABLE") == "1":
        if PLATFORM == "linux_systemd":
            sys.stderr.write("Failed to connect to bus: No medium found\n")
        elif PLATFORM == "macos_launchd":
            sys.stderr.write("Bootstrap failed: 5: Input/output error (Could not find domain)\n")
        else:
            sys.stderr.write("ERROR: The Task Scheduler service is not running.\n")
        return 1

    if PLATFORM == "linux_systemd":
        if args and args[0] == "--user":
            args = args[1:]
        cmd = args[0] if args else ""
        unit_exists = os.path.isfile(os.path.join(UNIT_DIR, "ket-daemon.service"))
        if cmd == "daemon-reload":
            st["registered"] = unit_exists
            save_state(st)
            return 0
        if cmd == "enable":
            if not unit_exists:
                sys.stderr.write("Unit file ket-daemon.service does not exist.\n")
                return 1
            st["registered"] = True
            st["enabled"] = True
            save_state(st)
            return 0
        if cmd == "disable":
            st["enabled"] = False
            save_state(st)
            return 0
        if cmd == "start":
            if not unit_exists:
                sys.stderr.write("Unit ket-daemon.service not found.\n")
                return 1
            spawn_daemon(st)
            save_state(st)
            return 0
        if cmd == "stop":
            stop_pid(st, force=False)
            save_state(st)
            return 0
        if cmd == "is-enabled":
            if st.get("enabled") and unit_exists:
                print("enabled")
                return 0
            print("disabled")
            return 1
        if cmd == "show":
            alive = pid_alive(st.get("pid"))
            if not alive:
                st["pid"] = None
                save_state(st)
            unit_load_state = "loaded" if unit_exists else "not-found"
            uf_state = "enabled" if (unit_exists and st.get("enabled")) else "disabled"
            active = "active" if alive else "inactive"
            sub = "running" if alive else "dead"
            print(f"LoadState={unit_load_state}")
            print(f"UnitFileState={uf_state}")
            print(f"ActiveState={active}")
            print(f"SubState={sub}")
            print(f"MainPID={st.get('pid') or 0}")
            print(f"ExecMainStatus={st.get('lastExitCode', 0)}")
            return 0
        return 0

    if PLATFORM == "macos_launchd":
        cmd = args[0] if args else ""
        plist_exists = os.path.isfile(
            os.path.join(UNIT_DIR, "inc.salaryman.ket.daemon.plist")
        )
        if cmd == "enable":
            st["registered"] = plist_exists
            st["enabled"] = True
            save_state(st)
            return 0
        if cmd == "disable":
            st["enabled"] = False
            save_state(st)
            return 0
        if cmd == "bootstrap":
            st["registered"] = True
            save_state(st)
            return 0
        if cmd == "kickstart":
            if not plist_exists:
                sys.stderr.write("Could not find service\n")
                return 1
            spawn_daemon(st)
            save_state(st)
            return 0
        if cmd == "bootout":
            stop_pid(st, force=False)
            save_state(st)
            return 0
        if cmd == "print":
            alive = pid_alive(st.get("pid"))
            if not alive:
                st["pid"] = None
                save_state(st)
            if not plist_exists and not alive:
                sys.stderr.write("Could not find service\n")
                return 113
            print("gui/501/inc.salaryman.ket.daemon = {")
            print(f"\tstate = {'running' if alive else 'not running'}")
            if alive:
                print(f"\tpid = {st['pid']}")
            print(f"\tlast exit code = {st.get('lastExitCode', 0)}")
            print("}")
            return 0
        return 0

    cmd = args[0].upper() if args else ""
    if cmd == "/CREATE":
        xml_path = None
        for i, tok in enumerate(args):
            if tok.upper() == "/XML" and i + 1 < len(args):
                xml_path = args[i + 1]
        if not xml_path or not os.path.isfile(xml_path):
            sys.stderr.write("ERROR: The system cannot find the file specified.\n")
            return 1
        tree = ET.parse(xml_path)
        root = tree.getroot()
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        en_el = root.find(".//t:Settings/t:Enabled", ns)
        enabled = en_el is not None and (en_el.text or "").strip().lower() == "true"
        st["registered"] = True
        st["enabled"] = enabled
        st["xmlPath"] = xml_path
        save_state(st)
        return 0
    if cmd == "/CHANGE":
        if not st.get("registered"):
            sys.stderr.write("ERROR: The system cannot find the file specified.\n")
            return 1
        upper_args = [a.upper() for a in args]
        if "/ENABLE" in upper_args:
            st["enabled"] = True
        if "/DISABLE" in upper_args:
            st["enabled"] = False
        save_state(st)
        return 0
    if cmd == "/RUN":
        if not st.get("registered"):
            sys.stderr.write("ERROR: The system cannot find the file specified.\n")
            return 1
        spawn_daemon(st)
        save_state(st)
        return 0
    if cmd == "/END":
        stop_pid(st, force=False)
        save_state(st)
        return 0
    if cmd == "/DELETE":
        stop_pid(st, force=False)
        st["registered"] = False
        st["enabled"] = False
        st["xmlPath"] = None
        save_state(st)
        return 0
    if cmd == "/QUERY":
        if not st.get("registered"):
            sys.stderr.write("ERROR: The system cannot find the file specified.\n")
            return 1
        alive = pid_alive(st.get("pid"))
        if not alive:
            st["pid"] = None
            save_state(st)
        status = "Running" if alive else ("Ready" if st.get("enabled") else "Disabled")
        task_state = "Enabled" if st.get("enabled") else "Disabled"
        print("TaskName: \\KetPerUserService")
        print(f"Status: {status}")
        print(f"Scheduled Task State: {task_state}")
        print(f"Last Result: {st.get('lastExitCode', 0)}")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
"#;

struct IsolatedNativeEnv {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    state_dir: PathBuf,
    unit_dir: PathBuf,
    stub_state_file: PathBuf,
    stub_script: PathBuf,
    stub_exec: PathBuf,
    platform: &'static str,
}

impl IsolatedNativeEnv {
    fn new(platform: &'static str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let ket_home = root.join("home");
        let state_dir = root.join("svc-state");
        let unit_dir = root.join("native-units");
        let stub_dir = root.join("stub-bin");
        fs::create_dir_all(&ket_home).unwrap();
        fs::create_dir_all(&unit_dir).unwrap();
        fs::create_dir_all(&stub_dir).unwrap();

        let stub_state_file = root.join("stub-state.json");
        let stub_script = stub_dir.join("manager_stub.py");
        fs::write(&stub_script, MANAGER_STUB_PY).unwrap();

        let stub_exec = create_python_launcher(&stub_dir, "native_mgr", &stub_script);

        Self {
            _tmp: tmp,
            root,
            ket_home,
            state_dir,
            unit_dir,
            stub_state_file,
            stub_script,
            stub_exec,
            platform,
        }
    }

    fn base_cmd(&self, cwd: &Path) -> Command {
        let mut cmd = Command::new(ket_bin());
        cmd.current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env("HOME", &self.ket_home)
            .env("USERPROFILE", &self.ket_home)
            .env("XDG_CONFIG_HOME", self.ket_home.join(".config"))
            .env("KET_SERVICE_STATE_DIR", &self.state_dir)
            .env("KET_SERVICE_UNIT_DIR", &self.unit_dir)
            .env("KET_SERVICE_PLATFORM_OVERRIDE", self.platform)
            .env("KET_STUB_PLATFORM", self.platform)
            .env("KET_STUB_STATE_FILE", &self.stub_state_file)
            .env("KET_LAUNCHCTL_DOMAIN", "gui/501")
            .env("KET_WINDOWS_TASK_NAME", "KetTestStubTask")
            .env("KET_DAEMON_BIN", ket_daemon_bin())
            .env("KET_SYSTEMCTL_BIN", &self.stub_exec)
            .env("KET_LAUNCHCTL_BIN", &self.stub_exec)
            .env("KET_SCHTASKS_BIN", &self.stub_exec)
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("KET_SERVICE_MODE")
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_STUB_UNAVAILABLE")
            .env_remove("KET_STUB_IGNORE_START");
        cmd
    }

    fn run_ket(&self, cwd: &Path, args: &[&str]) -> Output {
        self.base_cmd(cwd)
            .args(args)
            .output()
            .expect("spawn ket")
    }

    fn run_ket_with_env(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = self.base_cmd(cwd);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.args(args).output().expect("spawn ket")
    }

    fn run_stub_action(&self, flag: &str) {
        let out = Command::new(python_bin())
            .arg(&self.stub_script)
            .arg(flag)
            .env("KET_STUB_PLATFORM", self.platform)
            .env("KET_STUB_STATE_FILE", &self.stub_state_file)
            .env("KET_SERVICE_UNIT_DIR", &self.unit_dir)
            .env("KET_HOME", &self.ket_home)
            .env("HOME", &self.ket_home)
            .env("KET_SERVICE_STATE_DIR", &self.state_dir)
            .output()
            .expect("run stub action");
        assert!(
            out.status.success(),
            "stub action {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn artifact_path(&self) -> PathBuf {
        match self.platform {
            "linux_systemd" => self.unit_dir.join("ket-daemon.service"),
            "macos_launchd" => self.unit_dir.join("inc.salaryman.ket.daemon.plist"),
            _ => self.unit_dir.join("ket-daemon-task.xml"),
        }
    }

    fn stub_pid(&self) -> Option<u64> {
        let raw = fs::read_to_string(&self.stub_state_file).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        val["pid"].as_u64()
    }

    fn stub_call_count(&self) -> usize {
        fs::read_to_string(&self.stub_state_file)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|val| val["calls"].as_array().map(Vec::len))
            .unwrap_or(0)
    }
}

impl Drop for IsolatedNativeEnv {
    fn drop(&mut self) {
        let _ = Command::new(python_bin())
            .arg(&self.stub_script)
            .arg("--stub-cleanup")
            .env("KET_STUB_PLATFORM", self.platform)
            .env("KET_STUB_STATE_FILE", &self.stub_state_file)
            .env("KET_SERVICE_UNIT_DIR", &self.unit_dir)
            .output();
    }
}

fn create_python_launcher(dir: &Path, name: &str, script: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let wrapper = format!(
            "#!/bin/sh\nexec {} \"{}\" \"$@\"\n",
            python_bin(),
            script.display()
        );
        fs::write(&path, wrapper).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = dir.join(format!("{name}.cmd"));
        let wrapper = format!("@echo off\r\n{} \"{}\" %*\r\n", python_bin(), script.display());
        fs::write(&path, wrapper).unwrap();
        path
    }
}

#[allow(clippy::too_many_arguments)]
fn create_mock_daemon_wrapper(
    dir: &Path,
    name: &str,
    real_daemon: &Path,
    software_version: &str,
    protocol_min: u32,
    protocol_max: u32,
    storage_schema_version: u32,
    fail_on_run: bool,
) -> PathBuf {
    let py = dir.join(format!("{name}.py"));
    let script = format!(
        r#"import json, subprocess, sys
REAL = {real:?}
if len(sys.argv) >= 2 and sys.argv[1] == "metadata":
    print(json.dumps({{
        "softwareVersion": {ver:?},
        "protocolRange": {{"min": {pmin}, "max": {pmax}}},
        "requiredCapabilities": [
            "store_multiplexing",
            "mutual_auth",
            "agent_cert_pop",
            "durable_receipts",
            "cursor_subscriptions",
            "handoff_fencing",
            "client_side_signing"
        ],
        "optionalCapabilities": ["upgrade_drain"],
        "storageSchemaVersion": {schema},
        "executable": sys.argv[0]
    }}))
    sys.exit(0)
if {fail}:
    sys.stderr.write("simulated upgrade startup crash\n")
    sys.exit(42)
sys.exit(subprocess.call([REAL] + sys.argv[1:]))
"#,
        real = real_daemon.display().to_string(),
        ver = software_version,
        pmin = protocol_min,
        pmax = protocol_max,
        schema = storage_schema_version,
        fail = if fail_on_run { "True" } else { "False" },
    );
    fs::write(&py, script).unwrap();
    create_python_launcher(dir, name, &py)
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

fn init_repo(env: &IsolatedNativeEnv, repo_dir: &Path, fn_name: &str) {
    fs::create_dir_all(repo_dir).unwrap();
    fs::write(
        repo_dir.join("calc.py"),
        format!("def {fn_name}(x):\n    return x + 1\n"),
    )
    .unwrap();
    assert_ok(
        &env.run_ket(repo_dir, &["init", "--actor", "alice", "--tracks", "main"]),
        "ket init",
    );
}

fn exercise_full_lifecycle_for_platform(platform: &'static str) {
    let env = IsolatedNativeEnv::new(platform);
    let repo = env.root.join("repo-lifecycle");
    init_repo(&env, &repo, "step");

    assert!(!env.state_dir.exists(), "default standalone must not create service dir");
    assert!(!env.artifact_path().exists(), "default standalone must not create OS service unit");

    assert_ok(
        &env.run_ket(&repo, &["config", "set", "--scope", "user", "output.color", "never"]),
        "set non-service user config key",
    );
    let cfg_before = assert_ok(
        &env.run_ket(&repo, &["config", "get", "output.color"]),
        "verify user config before install",
    );
    assert!(cfg_before.contains("never"));

    let doc_standalone: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "doctor"]),
        "ket doctor standalone",
    ))
    .unwrap();
    let checks = doc_standalone["checks"].as_array().unwrap();
    assert!(checks
        .iter()
        .any(|c| c["name"] == "execution_mode" && c["details"]["executionMode"] == "standalone"));
    assert!(checks
        .iter()
        .any(|c| c["name"] == "verification_mode" && c["details"]["landingVerification"] == "synchronous"));
    assert!(checks
        .iter()
        .any(|c| c["name"] == "background_sync" && c["details"]["backgroundSyncEnabled"] == false));

    let prov: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "install", "--disabled"]),
        "ket service install --disabled",
    ))
    .unwrap();
    assert_eq!(prov["installed"], true);
    assert_eq!(prov["disabled"], true);
    assert_eq!(prov["running"], false);
    assert_eq!(prov["executionMode"], "standalone");
    assert!(env.artifact_path().is_file(), "unit/plist/xml must exist after install --disabled");
    assert!(env.stub_pid().is_none(), "install --disabled must not spawn ket-daemon");
    assert!(
        env.stub_call_count() > 0,
        "isolated native manager test double must handle registration calls"
    );

    let prov_repeat: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "install", "--disabled"]),
        "repeated ket service install --disabled while disabled",
    ))
    .unwrap();
    assert_eq!(prov_repeat["installed"], true);
    assert_eq!(prov_repeat["disabled"], true);
    assert_eq!(prov_repeat["running"], false);
    assert!(env.stub_pid().is_none());

    let start_while_disabled = env.run_ket(&repo, &["--json", "service", "start"]);
    assert!(
        !start_while_disabled.status.success(),
        "ket service start must fail closed when disabled"
    );

    fs::write(repo.join("calc.py"), "def step(x):\n    return x + 2\n").unwrap();
    let land1: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "land", "-m", "standalone while disabled"]),
        "standalone land while disabled",
    ))
    .unwrap();
    assert_eq!(land1["frontier"], "F1");

    let enabled: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "enable"]),
        "ket service enable",
    ))
    .unwrap();
    assert_eq!(enabled["enabled"], true);
    assert_eq!(enabled["running"], true);
    let epoch_1 = enabled["status"]["serviceEpoch"].as_u64().unwrap();
    let pid_1 = enabled["status"]["pid"].as_u64().unwrap();

    let repeat_install_human = assert_ok(
        &env.run_ket(&repo, &["service", "install"]),
        "repeated ket service install",
    );
    assert!(
        repeat_install_human.contains("ket service status"),
        "install output should point to ket service status: {repeat_install_human}"
    );
    let st_repeat: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "status"]),
        "status after repeated install",
    ))
    .unwrap();
    assert_eq!(st_repeat["status"]["pid"].as_u64().unwrap(), pid_1);
    assert_eq!(st_repeat["health"], "healthy");
    assert_eq!(st_repeat["enabledAtLogin"], true);
    assert_eq!(st_repeat["versionCompatible"], true);

    let disabled_while_active =
        env.run_ket(&repo, &["--json", "service", "install", "--disabled"]);
    assert!(
        !disabled_while_active.status.success(),
        "ket service install --disabled must refuse while service is active/enabled"
    );
    let active_err = String::from_utf8_lossy(&disabled_while_active.stderr);
    assert!(
        active_err.contains("service_already_enabled") && active_err.contains("ket service disable"),
        "expected actionable refusal when install --disabled runs on active service: {active_err}"
    );
    let st_still_active: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "status"]),
        "status unchanged after refused install --disabled",
    ))
    .unwrap();
    assert_eq!(st_still_active["running"], true);
    assert_eq!(st_still_active["enabledAtLogin"], true);
    assert_eq!(st_still_active["executionMode"], "service");
    assert_eq!(st_still_active["status"]["pid"].as_u64().unwrap(), pid_1);

    fs::write(repo.join("calc.py"), "def step(x):\n    return x + 3\n").unwrap();
    let land2: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "land", "-m", "service land"]),
        "service land",
    ))
    .unwrap();
    assert_eq!(land2["frontier"], "F2");

    let ws_list: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "workspaces"]),
        "ket service workspaces",
    ))
    .unwrap();
    assert_eq!(ws_list["registeredCount"], 1);
    assert_eq!(ws_list["residentCount"], 1);

    let doc_service: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "doctor"]),
        "ket doctor in service mode",
    ))
    .unwrap();
    let svc_checks = doc_service["checks"].as_array().unwrap();
    assert!(svc_checks
        .iter()
        .any(|c| c["name"] == "execution_mode" && c["details"]["executionMode"] == "service"));
    assert!(svc_checks
        .iter()
        .any(|c| c["name"] == "service_state" && c["status"] == "ok" && c["details"]["running"] == true));
    assert!(svc_checks
        .iter()
        .any(|c| c["name"] == "service_resources" && c["details"]["activeWorkspaceCount"] == 1));

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "stop"]),
        "ket service stop",
    );
    let fail_closed = env.run_ket(&repo, &["--json", "status"]);
    assert!(
        !fail_closed.status.success(),
        "ket status must fail closed after intentional stop (no silent fallback)"
    );
    let st_stopped: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "status"]),
        "status while intentionally stopped",
    ))
    .unwrap();
    assert_eq!(st_stopped["running"], false);
    assert_eq!(st_stopped["intentionallyStopped"], true);
    assert_eq!(st_stopped["crashDetected"], false);
    assert_eq!(st_stopped["health"], "intentionally_stopped");

    let disabled_while_stopped =
        env.run_ket(&repo, &["--json", "service", "install", "--disabled"]);
    assert!(
        !disabled_while_stopped.status.success(),
        "ket service install --disabled must refuse while enabled service is temporarily stopped"
    );
    let stopped_err = String::from_utf8_lossy(&disabled_while_stopped.stderr);
    assert!(
        stopped_err.contains("service_already_enabled"),
        "expected service_already_enabled refusal while intentionally stopped: {stopped_err}"
    );

    env.run_stub_action("--stub-simulate-sign-in");
    let st_signin: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "start"]),
        "verify ready after sign-in startup",
    ))
    .unwrap();
    assert_eq!(st_signin["running"], true);

    let restarted: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "restart"]),
        "ket service restart",
    ))
    .unwrap();
    let epoch_after_restart = restarted["status"]["serviceEpoch"].as_u64().unwrap();
    assert!(epoch_after_restart > epoch_1);

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "disable"]),
        "ket service disable",
    );
    assert!(
        env.artifact_path().is_file(),
        "ket service disable must preserve native registration on disk"
    );
    assert!(env.stub_pid().is_none(), "no daemon process may remain after disable");

    env.run_stub_action("--stub-simulate-sign-in");
    assert!(
        env.stub_pid().is_none(),
        "sign-in startup must not launch a disabled service"
    );

    let re_provision_disabled: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "install", "--disabled"]),
        "ket service install --disabled succeeds again after ket service disable",
    ))
    .unwrap();
    assert_eq!(re_provision_disabled["disabled"], true);
    assert_eq!(re_provision_disabled["running"], false);

    fs::write(repo.join("calc.py"), "def step(x):\n    return x + 4\n").unwrap();
    let land3: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "land", "-m", "standalone after disable"]),
        "standalone land after disable",
    ))
    .unwrap();
    assert_eq!(land3["frontier"], "F3");

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "enable"]),
        "re-enable service",
    );
    let st_re: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "status"]),
        "status after re-enable",
    ))
    .unwrap();
    assert_eq!(st_re["frontier"], "F3");

    let uninst: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "uninstall"]),
        "ket service uninstall",
    ))
    .unwrap();
    assert_eq!(uninst["uninstalled"], true);
    assert_eq!(uninst["executionMode"], "standalone");
    assert!(
        !env.artifact_path().exists(),
        "ket service uninstall must remove native unit/plist/xml"
    );
    assert!(env.stub_pid().is_none(), "no daemon process may remain after uninstall");

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "uninstall"]),
        "repeated ket service uninstall is idempotent",
    );

    assert!(repo.join(".ket/config.json").is_file(), "repo preserved after uninstall");
    assert!(env.ket_home.join("keys").is_dir(), "credentials preserved after uninstall");
    let cfg_check = assert_ok(
        &env.run_ket(&repo, &["config", "get", "output.color"]),
        "user config preserved after uninstall",
    );
    assert!(cfg_check.contains("never"));

    fs::write(repo.join("calc.py"), "def step(x):\n    return x + 5\n").unwrap();
    let land4: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "land", "-m", "standalone after uninstall"]),
        "standalone land after uninstall",
    ))
    .unwrap();
    assert_eq!(land4["frontier"], "F4");

    let one_cmd: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "install"]),
        "fresh one-command ket service install from unregistered state",
    ))
    .unwrap();
    assert_eq!(one_cmd["installed"], true);
    assert_eq!(one_cmd["enabled"], true);
    assert_eq!(one_cmd["running"], true);
    assert_eq!(one_cmd["executionMode"], "service");
    assert!(one_cmd["status"]["serviceEpoch"].as_u64().unwrap() >= 1);
    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "uninstall"]),
        "clean uninstall after one-command activation",
    );
    assert!(env.stub_pid().is_none());
}

#[test]
fn native_lifecycle_linux_systemd_adapter() {
    exercise_full_lifecycle_for_platform("linux_systemd");
}

#[test]
fn native_lifecycle_macos_launchd_adapter() {
    exercise_full_lifecycle_for_platform("macos_launchd");
}

#[test]
fn native_lifecycle_windows_task_adapter() {
    exercise_full_lifecycle_for_platform("windows_task");
}

#[test]
fn partial_registration_readiness_failure_unsupported_manager_crash_and_redacted_logs() {
    let env = IsolatedNativeEnv::new("linux_systemd");
    let repo = env.root.join("repo-faults");
    init_repo(&env, &repo, "compute");

    let unavail = env.run_ket_with_env(
        &repo,
        &["--json", "service", "install"],
        &[("KET_STUB_UNAVAILABLE", "1")],
    );
    assert!(!unavail.status.success());
    let unavail_err = String::from_utf8_lossy(&unavail.stderr);
    assert!(
        unavail_err.contains("native_manager_unavailable"),
        "expected native_manager_unavailable, got: {unavail_err}"
    );

    let readiness_fail = env.run_ket_with_env(
        &repo,
        &[
            "--json",
            "service",
            "install",
            "--readiness-timeout-secs",
            "1",
        ],
        &[("KET_STUB_IGNORE_START", "1")],
    );
    assert!(
        !readiness_fail.status.success(),
        "install must NEVER report success when readiness fails"
    );
    let rf_err = String::from_utf8_lossy(&readiness_fail.stderr);
    assert!(
        rf_err.contains("readiness_failed"),
        "expected readiness_failed diagnostic: {rf_err}"
    );

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "uninstall"]),
        "cleanup after readiness failure",
    );

    fs::write(env.artifact_path(), "[Unit]\nDescription=Orphan\n").unwrap();
    let st_partial: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "status"]),
        "status on partial registration",
    ))
    .unwrap();
    assert_eq!(st_partial["registrationHealth"]["state"], "partial");

    let repaired: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "enable"]),
        "enable repairs partial registration",
    ))
    .unwrap();
    assert_eq!(repaired["repaired"], true);
    assert_eq!(repaired["running"], true);

    let log_path = env.state_dir.join("service.log");
    let mut log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .unwrap();
    writeln!(
        log_file,
        "diagnostic Authorization: Bearer super-secret-bearer-value controlSecretHex=abcdef0123456789 privateKeyB64=TOPSECRETKEY"
    )
    .unwrap();
    drop(log_file);

    let logs_out: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "logs"]),
        "ket service logs redacted",
    ))
    .unwrap();
    let joined_logs = logs_out["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(logs_out["redacted"], true);
    assert!(!joined_logs.contains("super-secret-bearer-value"));
    assert!(!joined_logs.contains("abcdef0123456789"));
    assert!(!joined_logs.contains("TOPSECRETKEY"));
    assert!(joined_logs.contains("<REDACTED:secret>"));

    env.run_stub_action("--stub-crash-kill");

    let status_after_crash = env.run_ket(&repo, &["--json", "status"]);
    assert!(
        !status_after_crash.status.success(),
        "ket status must fail closed after crash with zero silent fallback"
    );
    let crash_stderr = String::from_utf8_lossy(&status_after_crash.stderr);
    assert!(
        crash_stderr.contains("service_crashed"),
        "expected crash classification, got: {crash_stderr}"
    );

    let svc_status_crashed: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "status"]),
        "service status after crash",
    ))
    .unwrap();
    assert_eq!(svc_status_crashed["crashDetected"], true);
    assert_eq!(svc_status_crashed["intentionallyStopped"], false);
    assert_eq!(svc_status_crashed["health"], "crashed");

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "restart"]),
        "recover crashed service via restart",
    );
    let recovered: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "status"]),
        "repo status after crash recovery",
    ))
    .unwrap();
    assert_eq!(recovered["frontier"], "F0");

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "uninstall"]),
        "final uninstall",
    );
}

#[test]
fn upgrade_incompatible_detection_active_agent_reconnect_and_failed_upgrade_rollback() {
    let env = IsolatedNativeEnv::new("linux_systemd");
    let repo = env.root.join("repo-upgrade");
    init_repo(&env, &repo, "price");

    let wrappers_dir = env.root.join("daemon-versions");
    fs::create_dir_all(&wrappers_dir).unwrap();
    let real_daemon = ket_daemon_bin();

    let v_compat = create_mock_daemon_wrapper(
        &wrappers_dir,
        "ket-daemon-v030",
        &real_daemon,
        "0.3.0",
        1,
        1,
        1,
        false,
    );
    let v_incompat_proto = create_mock_daemon_wrapper(
        &wrappers_dir,
        "ket-daemon-v99",
        &real_daemon,
        "9.9.0",
        99,
        99,
        1,
        false,
    );
    let v_incompat_storage = create_mock_daemon_wrapper(
        &wrappers_dir,
        "ket-daemon-storage99",
        &real_daemon,
        "0.4.0",
        1,
        1,
        99,
        false,
    );
    let v_broken_start = create_mock_daemon_wrapper(
        &wrappers_dir,
        "ket-daemon-broken",
        &real_daemon,
        "0.3.1",
        1,
        1,
        1,
        true,
    );

    let inst: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "install"]),
        "initial install",
    ))
    .unwrap();
    let initial_epoch = inst["status"]["serviceEpoch"].as_u64().unwrap();
    let initial_pid = inst["status"]["pid"].as_u64().unwrap();

    let bad_proto = env.run_ket(
        &repo,
        &[
            "--json",
            "service",
            "restart",
            "--daemon-bin",
            v_incompat_proto.to_str().unwrap(),
        ],
    );
    assert!(
        !bad_proto.status.success(),
        "incompatible protocol upgrade must fail before stopping running daemon"
    );
    let bad_proto_err = String::from_utf8_lossy(&bad_proto.stderr);
    assert!(bad_proto_err.contains("Incompatible service IPC protocol"));

    let bad_storage = env.run_ket(
        &repo,
        &[
            "--json",
            "service",
            "restart",
            "--daemon-bin",
            v_incompat_storage.to_str().unwrap(),
        ],
    );
    assert!(!bad_storage.status.success());
    let bad_storage_err = String::from_utf8_lossy(&bad_storage.stderr);
    assert!(bad_storage_err.contains("Incompatible workspace storage schema"));

    let still_alive: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "status"]),
        "daemon untouched after rejected incompatible upgrades",
    ))
    .unwrap();
    assert_eq!(still_alive["status"]["pid"].as_u64().unwrap(), initial_pid);

    let ca_key = ActorKeyPair::generate("upgrade-ca").unwrap();
    let agent_key = ActorKeyPair::generate("upgrade-agent").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "upg-cert-1".to_owned(),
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
            &repo,
            None,
            McpProfile::Full,
            Some(env.ket_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "upgrade-agent",
            &agent_key.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.persist_all().unwrap();
    }
    let key_file = env.root.join("upgrade-agent.key.json");
    let cert_file = env.root.join("upgrade-agent.cert.json");
    fs::write(&key_file, serde_json::to_vec(&agent_key).unwrap()).unwrap();
    fs::write(&cert_file, serde_json::to_vec(&cert).unwrap()).unwrap();

    let run_agent_status = || -> Value {
        let mut child = env
            .base_cmd(&repo)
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
            .expect("spawn agent serve");
        {
            let stdin = child.stdin.as_mut().unwrap();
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
        let out = child.wait_with_output().unwrap();
        let stdout = assert_ok(&out, "agent ket serve");
        let lines: Vec<Value> = stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let resp = lines.iter().find(|v| v["id"] == 2).unwrap();
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    assert_eq!(run_agent_status()["frontier"], "F0");

    let upgraded: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(
            &repo,
            &[
                "--json",
                "service",
                "restart",
                "--daemon-bin",
                v_compat.to_str().unwrap(),
            ],
        ),
        "coordinated upgrade restart",
    ))
    .unwrap();
    assert_eq!(upgraded["upgraded"], true);
    assert!(upgraded["status"]["serviceEpoch"].as_u64().unwrap() > initial_epoch);

    assert_eq!(run_agent_status()["frontier"], "F0");

    let failed_upgrade = env.run_ket(
        &repo,
        &[
            "--json",
            "service",
            "restart",
            "--daemon-bin",
            v_broken_start.to_str().unwrap(),
            "--readiness-timeout-secs",
            "1",
        ],
    );
    assert!(
        !failed_upgrade.status.success(),
        "interrupted/failed upgrade startup must not report success"
    );
    let fail_err = String::from_utf8_lossy(&failed_upgrade.stderr);
    assert!(
        fail_err.contains("upgrade_startup_failed") && fail_err.contains("--rollback"),
        "expected rollback guidance on failed upgrade: {fail_err}"
    );

    let rolled_back: Value = serde_json::from_str(&assert_ok(
        &env.run_ket(&repo, &["--json", "service", "restart", "--rollback"]),
        "rollback to previous ket-daemon",
    ))
    .unwrap();
    assert_eq!(rolled_back["rolledBack"], true);
    assert_eq!(run_agent_status()["frontier"], "F0");

    assert_ok(
        &env.run_ket(&repo, &["--json", "service", "uninstall"]),
        "cleanup after upgrade tests",
    );
}

#[test]
fn concurrent_lifecycle_requests_single_service_across_repos_and_user_isolation() {
    let env_u1 = Arc::new(IsolatedNativeEnv::new("linux_systemd"));
    let env_u2 = IsolatedNativeEnv::new("linux_systemd");
    let repo_a = env_u1.root.join("repo-a");
    let repo_b = env_u1.root.join("repo-b");
    init_repo(&env_u1, &repo_a, "alpha");
    init_repo(&env_u1, &repo_b, "beta");

    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let e = Arc::clone(&env_u1);
        let r = repo_a.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let out = e.run_ket(&r, &["--json", "service", "install"]);
            let val: Value = serde_json::from_str(&assert_ok(&out, "concurrent install")).unwrap();
            (
                val["status"]["serviceId"].as_str().unwrap().to_owned(),
                val["status"]["pid"].as_u64().unwrap(),
            )
        }));
    }
    let results: Vec<(String, u64)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results[0], results[1]);
    assert_eq!(results[1], results[2]);

    assert_ok(&env_u1.run_ket(&repo_a, &["--json", "status"]), "repo-a status");
    assert_ok(&env_u1.run_ket(&repo_b, &["--json", "status"]), "repo-b status");
    let ws_list: Value = serde_json::from_str(&assert_ok(
        &env_u1.run_ket(&repo_a, &["--json", "service", "workspaces"]),
        "two repos under one user service",
    ))
    .unwrap();
    assert_eq!(ws_list["registeredCount"], 2);

    let u2_inst: Value = serde_json::from_str(&assert_ok(
        &env_u2.run_ket(&env_u2.root, &["--json", "service", "install"]),
        "user 2 independent service install",
    ))
    .unwrap();
    assert_ne!(
        u2_inst["status"]["serviceId"].as_str().unwrap(),
        results[0].0
    );

    assert_ok(
        &env_u1.run_ket(&repo_a, &["--json", "service", "uninstall"]),
        "uninstall user 1",
    );
    assert_ok(
        &env_u2.run_ket(&env_u2.root, &["--json", "service", "uninstall"]),
        "uninstall user 2",
    );
}
