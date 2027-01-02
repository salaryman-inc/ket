//! End-to-end CLI tests for #403 verified-before-publish local landings:
//! crash/kill during verification, cross-process reader visibility, timeout/missing-runner
//! blocking, edit preservation, and counterexample pinning from blocked landings.

use ket_core::FinalityState;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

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

fn invoke(root: &Path, args: &[&str], trust: bool) -> Output {
    let home = root.parent().unwrap().join("ket-home");
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(args)
        .current_dir(root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", if trust { "1" } else { "0" })
        .output()
        .unwrap()
}

fn ket(root: &Path, args: &[&str]) -> String {
    let out = invoke(root, args, true);
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn setup(root: &Path, policy: Value) {
    ket(root, &["init", "--actor", "alice"]);
    let path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cfg["tests"] = policy;
    fs::write(path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
}

#[test]
fn cli_crash_during_probe_verification_leaves_frontier_untouched_preserves_edits_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    let gate = root.join("node_modules");
    fs::create_dir_all(&gate).unwrap();
    fs::write(root.join("app.py"), "def score():\n    return 10\n").unwrap();

    let probe = r#"
import time
from pathlib import Path
from app import score
if score() == 42 and not Path("node_modules/release").exists():
    while not Path("node_modules/release").exists():
        time.sleep(0.02)
assert score() >= 10
"#;
    setup(
        &root,
        json!({
            "behavioralProbes": [
                {
                    "id": "score-probe",
                    "kind": "command",
                    "command": [python_bin(), "-c", probe],
                    "timeoutMs": 30000,
                    "runAsBackgroundProbe": true
                }
            ]
        }),
    );

    fs::write(root.join("app.py"), "def score():\n    return 42\n").unwrap();
    let home = root.parent().unwrap().join("ket-home");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(["land", "--unsafe-unsandboxed-witnesses"])
        .current_dir(&root)
        .env("KET_HOME", &home)
        .env_remove("KET_SIGNING_KEY")
        .env("KET_TRUST_PROJECT_RUNNERS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    std::thread::sleep(Duration::from_millis(450));
    assert!(
        child.try_wait().unwrap().is_none(),
        "ket land must still be paused on probe gate"
    );

    let reader_status = ket(&root, &["--json", "status"]);
    let reader_val: Value = serde_json::from_str(&reader_status).unwrap();
    assert_eq!(reader_val["frontier"], "F0", "{reader_val}");
    assert!(
        reader_val["finality"].as_array().unwrap().is_empty(),
        "concurrent CLI reader must never see tentative state during verification: {reader_val}"
    );

    let _ = child.kill();
    let _ = child.wait();

    let after_crash = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(after_crash.repo.frontier_id(), "F0");
    assert!(after_crash.log.entries.is_empty());
    assert!(after_crash.finality.records.is_empty());
    assert!(
        fs::read_to_string(root.join("app.py"))
            .unwrap()
            .contains("return 42"),
        "crash during verification must preserve local edits on disk"
    );
    let fsck = ket(&root, &["fsck"]);
    assert!(fsck.contains("OK"), "{fsck}");

    fs::write(gate.join("release"), "go").unwrap();
    ket(&root, &["land", "--unsafe-unsandboxed-witnesses"]);
    let recovered = KetWorkspaceServer::open_for_review(root, None).unwrap();
    assert_eq!(recovered.repo.frontier_id(), "F1");
    assert_eq!(
        recovered.finality.records["p_1_alice"].state,
        FinalityState::Settled
    );
    assert!(recovered.repo.graph.find_by_name("score")[0]
        .body
        .contains("return 42"));
}

#[test]
fn cli_timeout_blocks_publication_and_reports_reason_without_losing_edits() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("a.py"), "def x():\n    return 1\n").unwrap();
    setup(
        &root,
        json!({
            "behavioralProbes": [
                {
                    "id": "slow-probe",
                    "kind": "command",
                    "command": [python_bin(), "-c", "import time; time.sleep(5)"],
                    "timeoutMs": 250,
                    "runAsBackgroundProbe": true
                }
            ]
        }),
    );
    fs::write(root.join("a.py"), "def x():\n    return 2\n").unwrap();
    let out = invoke(&root, &["land", "--unsafe-unsandboxed-witnesses"], true);
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("slow-probe") && stderr.to_ascii_lowercase().contains("timed out"),
        "{stderr}"
    );
    assert!(fs::read_to_string(root.join("a.py"))
        .unwrap()
        .contains("return 2"));
    let ws = KetWorkspaceServer::open_for_review(root, None).unwrap();
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert!(ws.log.entries.is_empty());
    assert!(ws.finality.records.is_empty());
}
