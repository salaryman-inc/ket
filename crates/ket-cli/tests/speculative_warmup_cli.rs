//! End-to-end CLI tests for `#414` (`ket service warmup` and `ket doctor`).

use ket_daemon::service_ipc::BoundedWaitPolicy;
use ket_daemon::user_service::{LocalOpenOptions, UserServiceConfig, UserServiceServer};
use ket_workspace::{init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn run_ket(
    cwd: &Path,
    ket_home: &Path,
    state_dir: &Path,
    service_mode: &str,
    args: &[&str],
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(cwd)
        .env("KET_HOME", ket_home)
        .env("KET_SERVICE_STATE_DIR", state_dir)
        .env("KET_SERVICE_MODE", service_mode)
        .env("KET_ACTOR", "alice")
        .env_remove("KET_TRUST_PROJECT_RUNNERS")
        .args(args)
        .output()
        .expect("run ket CLI")
}

fn run_ket_json(
    cwd: &Path,
    ket_home: &Path,
    state_dir: &Path,
    service_mode: &str,
    args: &[&str],
) -> Value {
    let out = run_ket(cwd, ket_home, state_dir, service_mode, args);
    assert!(
        out.status.success(),
        "ket {:?} failed:\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from ket {:?}: {e}\nstdout:\n{}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    pred()
}

#[test]
fn cli_warmup_lifecycle_doctor_and_standalone_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let ket_home = tmp.path().join("ket-home");
    let state_dir = tmp.path().join("service-state");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        repo_dir.join("pricing.py"),
        "def price(x):\n    return x + 1\n",
    )
    .unwrap();

    let (_, _, _) = init_ket_workspace_in(&repo_dir, "alice", Some(&ket_home)).unwrap();
    {
        let ws = KetWorkspaceServer::new_with_key_home(
            &repo_dir,
            None,
            McpProfile::Full,
            Some(ket_home.clone()),
        )
        .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, &repo_dir, &ws.repo.frontier_id()).unwrap();
        ws.persist_all().unwrap();
    }

    let doctor = run_ket_json(&repo_dir, &ket_home, &state_dir, "embedded", &["doctor", "--json"]);
    let warmup_check = doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"].as_str() == Some("speculative_warmup"))
        .expect("doctor must report speculative_warmup");
    assert_eq!(warmup_check["status"].as_str(), Some("ok"));
    assert_eq!(
        warmup_check["details"]["speculativeWarmupEnabled"].as_bool(),
        Some(false)
    );
    assert_eq!(
        warmup_check["details"]["optInPerWorkspace"].as_bool(),
        Some(true)
    );

    let standalone_enable = run_ket(
        &repo_dir,
        &ket_home,
        &state_dir,
        "embedded",
        &["service", "warmup", "enable", "--json"],
    );
    assert!(
        !standalone_enable.status.success(),
        "standalone mode must fail closed on `ket service warmup enable`"
    );

    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options = LocalOpenOptions {
        profile: McpProfile::Full,
        key_home_override: Some(ket_home.clone()),
        ..LocalOpenOptions::default()
    };
    let server = UserServiceServer::start(cfg).unwrap();

    let canonical_repo = fs::canonicalize(&repo_dir).unwrap();
    let enable_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &[
            "service",
            "warmup",
            "enable",
            "--lens-dir",
            canonical_repo.to_str().unwrap(),
            "--debounce-ms",
            "20",
            "--foreground-cooldown-ms",
            "0",
            "--json",
        ],
    );
    assert_eq!(enable_val["ok"].as_bool(), Some(true));
    assert_eq!(enable_val["workspace"]["enabled"].as_bool(), Some(true));

    let list_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &[
            "service",
            "warmup",
            "list",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(list_val["summary"]["enrolledWorkspaces"].as_u64(), Some(1));

    let notify_noise = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &[
            "service",
            "warmup",
            "notify",
            "--lens-dir",
            canonical_repo.to_str().unwrap(),
            "--path",
            ".git/index.lock",
            "--json",
        ],
    );
    assert_eq!(notify_noise["scheduled"].as_bool(), Some(false));

    fs::write(
        repo_dir.join("pricing.py"),
        "def price(x):\n    return x + 7\n",
    )
    .unwrap();
    let trigger_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &[
            "service",
            "warmup",
            "trigger",
            "--lens-dir",
            canonical_repo.to_str().unwrap(),
            "--immediate",
            "--json",
        ],
    );
    assert_eq!(trigger_val["ok"].as_bool(), Some(true));

    assert!(wait_until(Duration::from_secs(10), || {
        let s = server.speculative_warmup().summary();
        s.telemetry.runs_completed_total >= 1 && s.active_jobs == 0
    }));

    let pause_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &[
            "service",
            "warmup",
            "pause",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(pause_val["paused"].as_bool(), Some(true));

    let resume_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &[
            "service",
            "warmup",
            "resume",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(resume_val["paused"].as_bool(), Some(false));

    let status_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &["service", "warmup", "status", "--json"],
    );
    assert_eq!(status_val["workspace"]["enabled"].as_bool(), Some(true));
    assert!(
        status_val["workspace"]["telemetry"]["runsCompletedTotal"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let disable_val = run_ket_json(
        &repo_dir,
        &ket_home,
        &state_dir,
        "service",
        &["service", "warmup", "disable", "--clear-telemetry", "--json"],
    );
    assert_eq!(disable_val["workspace"]["enabled"].as_bool(), Some(false));

    server.stop_intentionally(BoundedWaitPolicy::default()).unwrap();
}
