//! End-to-end CLI tests for `ket readiness` (alias `ket preflight`): human, `--json`,
//! `--jsonl`, `--quiet`, `--explain`/`-vv`, `--fail-if-not-ready` exit codes, secret/path
//! redaction, non-mutation, zero implicit service startup, and enabled per-user service parity.

use ket_daemon::server::ManualClock;
use ket_daemon::user_service::{UserServiceConfig, UserServiceServer, SERVICE_CONTROL_FILE};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn ket_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ket"))
}

fn ket_cmd(home: &Path, state_dir: &Path, machine_cfg: &Path) -> Command {
    let mut cmd = Command::new(ket_bin());
    cmd.env("KET_HOME", home)
        .env("KET_SERVICE_STATE_DIR", state_dir)
        .env("KET_MACHINE_CONFIG", machine_cfg)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_REMOTE_TOKEN")
        .env_remove("KET_SERVER_ADMIN_TOKEN")
        .env_remove("KET_TRUST_PROJECT_RUNNERS")
        .env_remove("KET_OFFLINE")
        .env_remove("KET_OUTPUT_FORMAT")
        .env_remove("KET_COLOR")
        .env_remove("KET_QUIET")
        .env_remove("KET_VERBOSITY")
        .env_remove("NO_COLOR");
    cmd
}

#[test]
fn cli_readiness_formats_exit_codes_redaction_and_non_mutation() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let uninit = tmp.path().join("uninitialized-dir");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&uninit).unwrap();

    let out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&uninit)
        .args(["preflight", "--json", "--fail-if-not-ready"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(8),
        "uninitialized workspace with --fail-if-not-ready must exit 8 (missing_dependency); stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "stdout-emitted negative JSON report must keep stderr empty; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["ready"], false);
    assert_eq!(doc["status"], "missing");
    assert_eq!(doc["errorCode"], "E_MISSING_DEPENDENCY");
    assert_eq!(doc["workspace"]["status"], "missing");
    assert_eq!(doc["scopedRights"]["status"], "unknown");
    assert_eq!(doc["filesystem"]["status"], "unknown");
    assert!(!uninit.join(".ket").exists(), "readiness must never create .ket");
    assert!(
        !state_dir.join(SERVICE_CONTROL_FILE).exists(),
        "standalone readiness must never start per-user service"
    );

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("notes.txt"), "hello readiness\n").unwrap();
    let init_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["init", "--actor", "alice"])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "ket init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let human_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness"])
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human_text = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_text.contains("Workspace readiness:"), "{human_text}");
    assert!(human_text.contains("Toolchains:"), "{human_text}");
    assert!(human_text.contains("Dependencies:"), "{human_text}");
    assert!(human_text.contains("Runners:"), "{human_text}");
    assert!(human_text.contains("Scoped rights:"), "{human_text}");
    assert!(human_text.contains("Synchronization:"), "{human_text}");
    assert!(human_text.contains("Resources:"), "{human_text}");
    assert!(human_text.contains("Filesystem:"), "{human_text}");

    let jsonl_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--jsonl", "--explain", "-v"])
        .output()
        .unwrap();
    assert!(
        jsonl_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&jsonl_out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&jsonl_out.stdout)
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(lines.iter().any(|l| l["type"] == "check" && l["category"] == "toolchains"));
    assert!(lines.iter().any(|l| l["type"] == "summary" && l["schemaVersion"] == 1));
    assert!(lines.iter().any(|l| l["type"] == "explanation"));
    assert!(lines.iter().any(|l| l["type"] == "diagnostic"));

    let cfg_path = repo.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg["remotes"] = json!({
        "origin": { "url": "https://user:CLI_SECRET_TOKEN_999@example.invalid/org/repo" }
    });
    cfg["tests"] = json!({
        "runners": { "cargo": ["cargo", "test"] }
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let untrusted_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .env("KET_REMOTE_TOKEN", "ENV_REMOTE_SECRET_888")
        .args(["readiness", "--json", "--offline", "--fail-if-not-ready"])
        .output()
        .unwrap();
    assert_eq!(
        untrusted_out.status.code(),
        Some(6),
        "untrusted runners with --fail-if-not-ready must exit 6 (permission_denied); stdout={}",
        String::from_utf8_lossy(&untrusted_out.stdout)
    );
    let raw_json = String::from_utf8_lossy(&untrusted_out.stdout);
    assert!(!raw_json.contains("CLI_SECRET_TOKEN_999"), "{raw_json}");
    assert!(!raw_json.contains("ENV_REMOTE_SECRET_888"), "{raw_json}");
    assert!(!raw_json.contains(&repo.display().to_string()), "{raw_json}");
    let untrusted_doc: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(untrusted_doc["ready"], false);
    assert_eq!(untrusted_doc["status"], "denied");
    assert_eq!(untrusted_doc["runners"]["status"], "denied");
    assert_eq!(untrusted_doc["synchronization"]["offline"], true);
    assert_eq!(untrusted_doc["synchronization"]["remoteStatus"], "unknown");
}

#[test]
fn cli_readiness_service_mode_parity_and_fail_closed_when_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("notes.txt"), "service parity test\n").unwrap();

    let init_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["init", "--actor", "alice"])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let standalone_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--json"])
        .output()
        .unwrap();
    assert!(standalone_out.status.success());
    let standalone_doc: Value = serde_json::from_slice(&standalone_out.stdout).unwrap();
    assert_eq!(standalone_doc["executionMode"], "standalone");

    let enable_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["config", "set", "service.mode", "service"])
        .output()
        .unwrap();
    assert!(
        enable_out.status.success(),
        "ket config set service.mode service failed: {}",
        String::from_utf8_lossy(&enable_out.stderr)
    );

    let stopped_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        stopped_out.status.code(),
        Some(7),
        "enabled service mode with stopped service must fail closed (exit 7); stderr={}",
        String::from_utf8_lossy(&stopped_out.stderr)
    );
    let err_env: Value = serde_json::from_slice(&stopped_out.stderr).unwrap();
    assert_eq!(err_env["error"]["code"], "E_SERVICE_UNAVAILABLE");

    let clock = Arc::new(ManualClock::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    ));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock;
    let server = UserServiceServer::start(cfg).unwrap();

    let svc_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--json"])
        .output()
        .unwrap();
    assert!(
        svc_out.status.success(),
        "enabled service readiness failed: stderr={}",
        String::from_utf8_lossy(&svc_out.stderr)
    );
    let svc_doc: Value = serde_json::from_slice(&svc_out.stdout).unwrap();
    assert_eq!(svc_doc["executionMode"], "per_user_service");
    assert_eq!(svc_doc["ready"], standalone_doc["ready"]);
    assert_eq!(svc_doc["status"], standalone_doc["status"]);
    assert_eq!(svc_doc["workspace"]["status"], standalone_doc["workspace"]["status"]);
    assert_eq!(svc_doc["trust"]["status"], standalone_doc["trust"]["status"]);
    assert_eq!(svc_doc["toolchains"]["status"], standalone_doc["toolchains"]["status"]);
    assert_eq!(svc_doc["dependencies"]["status"], standalone_doc["dependencies"]["status"]);
    assert_eq!(svc_doc["runners"]["status"], standalone_doc["runners"]["status"]);
    assert_eq!(
        svc_doc["scopedRights"]["status"],
        standalone_doc["scopedRights"]["status"]
    );
    assert_eq!(
        svc_doc["synchronization"]["status"],
        standalone_doc["synchronization"]["status"]
    );
    assert_eq!(svc_doc["filesystem"]["status"], standalone_doc["filesystem"]["status"]);

    drop(server);
}

#[cfg(unix)]
#[test]
fn cli_readiness_handles_non_utf8_env_vars_and_unsafe_cert_files() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("notes.txt"), "non-utf8 env test\n").unwrap();

    let init_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["init", "--actor", "alice"])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let non_utf8_val = OsStr::from_bytes(b"raw-\xff-secret-\xfe-bytes");
    let out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .env("KET_PLUGIN_TOKEN_NONUTF8", non_utf8_val)
        .env("UNRELATED_NONUTF8_VAR", non_utf8_val)
        .args(["readiness", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "readiness must not panic on non-UTF8 env vars; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["workspace"]["status"], "ready");

    let cert_fifo = tmp.path().join("cert.fifo");
    let mkfifo_status = Command::new("mkfifo").arg(&cert_fifo).status().unwrap();
    assert!(mkfifo_status.success());
    let fifo_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--json", "--cert-file"])
        .arg(&cert_fifo)
        .output()
        .unwrap();
    assert_eq!(
        fifo_out.status.code(),
        Some(6),
        "FIFO --cert-file must fail closed as permission_denied without hanging; stderr={}",
        String::from_utf8_lossy(&fifo_out.stderr)
    );

    let decoy = tmp.path().join("decoy.json");
    fs::write(&decoy, b"{}").unwrap();
    let cert_link = tmp.path().join("cert.link");
    std::os::unix::fs::symlink(&decoy, &cert_link).unwrap();
    let sym_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--json", "--cert-file"])
        .arg(&cert_link)
        .output()
        .unwrap();
    assert_eq!(
        sym_out.status.code(),
        Some(6),
        "symlink --cert-file must fail closed as permission_denied; stderr={}",
        String::from_utf8_lossy(&sym_out.stderr)
    );

    let huge_cert = tmp.path().join("huge.cert.json");
    let file = fs::File::create(&huge_cert).unwrap();
    file.set_len(300 * 1024).unwrap();
    let huge_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["readiness", "--json", "--cert-file"])
        .arg(&huge_cert)
        .output()
        .unwrap();
    assert!(
        !huge_out.status.success(),
        "oversized --cert-file must be rejected"
    );
}
