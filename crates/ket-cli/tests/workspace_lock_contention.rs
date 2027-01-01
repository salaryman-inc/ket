//! End-to-end CLI lock-contention tests for Issue #453.
//!
//! Starts an active managed daemon (with its background freshness poller running) and runs
//! `ket status`, `ket check`, `ket sync`, and `ket lens spawn` with `KET_STARTUP_PROFILE=1`,
//! asserting zero multi-second `.ket/lock` contention across all read-only and projection commands.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct ActiveDaemonRepo {
    _temp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl ActiveDaemonRepo {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let ket_home = temp.path().join("ket-home");
        let lenses_root = temp.path().join("lenses");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        for idx in 0..8 {
            fs::write(
                root.join(format!("mod_{idx}.py")),
                format!("def fn_{idx}(x):\n    return x + {idx}\n"),
            )
            .unwrap();
        }
        let repo = Self {
            _temp: temp,
            root,
            ket_home,
            lenses_root,
        };
        let out = repo.run(&repo.root, &["init", "--actor", "alice"], false);
        assert!(
            out.status.success(),
            "ket init failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        repo
    }

    fn run(&self, cwd: &Path, args: &[&str], profile: bool) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_SERVICE_MODE")
            .args(args);
        if profile {
            cmd.env("KET_STARTUP_PROFILE", "1");
        } else {
            cmd.env_remove("KET_STARTUP_PROFILE");
        }
        cmd.output().unwrap()
    }

    fn ok_profiled(&self, cwd: &Path, args: &[&str]) -> (String, String) {
        let out = self.run(cwd, args, true);
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            out.status.success(),
            "ket {args:?} failed:\nstdout: {stdout}\nstderr: {stderr}"
        );
        (stdout, stderr)
    }
}

impl Drop for ActiveDaemonRepo {
    fn drop(&mut self) {
        let _ = self.run(&self.root, &["daemon", "stop"], false);
    }
}

fn max_lock_wait_ms(stderr: &str) -> f64 {
    let mut max_ms = 0.0f64;
    for line in stderr.lines() {
        let Some(json_part) = line.strip_prefix("KET_PROFILE ") else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<Value>(json_part) else {
            continue;
        };
        if rec["phase"].as_str() == Some("workspace.lock_wait") {
            if let Some(dur) = rec["dur_ms"].as_f64() {
                if dur > max_ms {
                    max_ms = dur;
                }
            }
        }
    }
    max_ms
}

#[test]
fn cli_check_sync_lens_spawn_and_status_have_zero_multi_second_lock_contention_with_active_daemon() {
    let repo = ActiveDaemonRepo::new();

    // Start an active managed daemon (runs background 500ms freshness poller).
    let start_out = repo.run(&repo.root, &["daemon", "start"], false);
    assert!(
        start_out.status.success(),
        "ket daemon start failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );

    // 1. `ket status` against active daemon.
    let (_status_out, status_err) = repo.ok_profiled(&repo.root, &["status", "--json"]);
    let status_wait = max_lock_wait_ms(&status_err);
    assert!(
        status_wait < 500.0,
        "ket status experienced lock contention ({status_wait} ms):\n{status_err}"
    );

    // 2. `ket check` against active daemon.
    let (check_out, check_err) = repo.ok_profiled(&repo.root, &["check", "--json"]);
    let check_json: Value = serde_json::from_str(&check_out).unwrap();
    assert_eq!(check_json["ok"], true, "{check_out}");
    let check_wait = max_lock_wait_ms(&check_err);
    assert!(
        check_wait < 500.0,
        "ket check experienced lock contention ({check_wait} ms):\n{check_err}"
    );

    // 3. `ket sync` against active daemon.
    let (sync_out, sync_err) = repo.ok_profiled(&repo.root, &["sync", "--json"]);
    let sync_json: Value = serde_json::from_str(&sync_out).unwrap();
    assert_eq!(sync_json["ok"], true, "{sync_out}");
    let sync_wait = max_lock_wait_ms(&sync_err);
    assert!(
        sync_wait < 500.0,
        "ket sync experienced lock contention ({sync_wait} ms):\n{sync_err}"
    );

    // 4. `ket lens spawn` against active daemon.
    let spawned_dir = repo.lenses_root.join("agent-1");
    let spawned_str = spawned_dir.to_string_lossy().to_string();
    let (spawn_out, spawn_err) = repo.ok_profiled(
        &repo.root,
        &["lens", "spawn", "agent-1", &spawned_str, "--json"],
    );
    let spawn_json: Value = serde_json::from_str(&spawn_out).unwrap();
    assert_eq!(spawn_json["ok"], true, "{spawn_out}");
    let spawn_wait = max_lock_wait_ms(&spawn_err);
    assert!(
        spawn_wait < 500.0,
        "ket lens spawn experienced lock contention ({spawn_wait} ms):\n{spawn_err}"
    );
    assert!(spawned_dir.join("mod_0.py").is_file());

    // 5. `ket check` inside the spawned lens while the active daemon is running.
    let (lens_check_out, lens_check_err) = repo.ok_profiled(&spawned_dir, &["check", "--json"]);
    let lens_check_json: Value = serde_json::from_str(&lens_check_out).unwrap();
    assert_eq!(lens_check_json["ok"], true, "{lens_check_out}");
    let lens_check_wait = max_lock_wait_ms(&lens_check_err);
    assert!(
        lens_check_wait < 500.0,
        "spawned lens ket check experienced lock contention ({lens_check_wait} ms):\n{lens_check_err}"
    );
}
