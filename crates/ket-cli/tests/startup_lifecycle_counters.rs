//! Deterministic PR CI tests for Issue #397:
//! Assert exact workspace open counts, graph hydration counts, daemon spawns/wakes,
//! surviving daemon lifetimes, lock acquisitions, signing/verification/persistence
//! traces, and init-vs-command-work separation without wall-clock thresholds.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

struct TraceRecord {
    pid: u32,
    phase: String,
    start_ms: f64,
    end_ms: f64,
    dur_ms: f64,
    detail: String,
}

#[derive(Debug, Default)]
struct Counters {
    cli_startup: usize,
    cli_discovery: usize,
    cli_command_work: usize,
    cli_workspace_loads: usize,
    daemon_workspace_loads: usize,
    graph_hydrations: usize,
    daemon_discovers: usize,
    daemon_pings: usize,
    daemon_owner_checks: usize,
    daemon_spawns: usize,
    daemon_wakes: usize,
    lock_acquisitions: usize,
    sign_ops: usize,
    verify_ops: usize,
    persist_ops: usize,
    lens_project_ops: usize,
    lens_materialize_ops: usize,
    daemon_alive_after: bool,
}

struct TestRepo {
    temp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    trace_file: PathBuf,
}

impl TestRepo {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let home = temp.path().join("home");
        let trace_file = temp.path().join("trace.jsonl");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&home).unwrap();
        fs::write(
            root.join("lib.rs"),
            "pub fn answer(x: i64) -> i64 {\n    x + 1\n}\n",
        )
        .unwrap();
        let repo = Self {
            temp,
            root,
            home,
            trace_file,
        };
        let out = repo.cmd(&["init", "--actor", "alice"], false).output().unwrap();
        assert!(out.status.success(), "ket init failed: {out:?}");
        repo
    }

    fn cmd(&self, args: &[&str], traced: bool) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.current_dir(&self.root)
            .env("KET_HOME", &self.home)
            .env("KET_UNSAFE_UNSANDBOXED_WITNESSES", "1")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_PROFILE_STARTUP")
            .env_remove("KET_PROFILE_STARTUP_FILE")
            .args(args);
        if traced {
            cmd.env("KET_PROFILE_STARTUP_FILE", &self.trace_file);
        }
        cmd
    }

    fn daemon_running(&self) -> bool {
        let out = self.cmd(&["daemon", "status"], false).output().unwrap();
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("Running at ")
    }

    fn stop_daemon(&self) {
        let _ = self.cmd(&["daemon", "stop"], false).output();
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.root.join(".ket/daemon.json").exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn start_daemon(&self, unload_secs: u64) {
        self.stop_daemon();
        let unload = unload_secs.to_string();
        let out = self
            .cmd(
                &[
                    "daemon",
                    "start",
                    "--profile",
                    "full",
                    "--workspace-unload-secs",
                    &unload,
                    "--idle-timeout-secs",
                    "1200",
                ],
                true,
            )
            .output()
            .unwrap();
        assert!(out.status.success(), "daemon start failed: {out:?}");
    }

    fn daemon_descriptor(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.join(".ket/daemon.json")).unwrap()).unwrap()
    }

    fn wait_for_dormant(&self) {
        let desc = self.daemon_descriptor();
        let addr = desc["addr"].as_str().unwrap();
        let token = desc["token"].as_str().unwrap();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(mut resp) = agent
                .get(format!("{addr}/api/metrics"))
                .header("Authorization", format!("Bearer {token}"))
                .call()
            {
                if let Ok(body) = resp.body_mut().read_json::<Value>() {
                    if body["workspaceLifecycle"]["state"].as_str() == Some("dormant") {
                        return;
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("Managed daemon did not transition to dormant state within 15s");
    }

    fn run_traced(&self, args: &[&str]) -> (Output, Counters) {
        let offset = fs::metadata(&self.trace_file).map_or(0, |m| m.len()) as usize;
        let child = self
            .cmd(args, true)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let cli_pid = child.id();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "command {args:?} failed: {out:?}");

        let raw = fs::read(&self.trace_file).unwrap_or_default();
        let slice = String::from_utf8_lossy(&raw[offset.min(raw.len())..]);
        let records = parse_records(&slice);
        let mut c = summarize(&records, cli_pid);
        c.daemon_alive_after = self.daemon_running();
        (out, c)
    }
}

impl Drop for TestRepo {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn parse_records(text: &str) -> Vec<TraceRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed).unwrap_or_else(|e| {
            panic!("Invalid trace JSON line: {e}: {trimmed}");
        });
        out.push(TraceRecord {
            pid: v["pid"].as_u64().unwrap() as u32,
            phase: v["phase"].as_str().unwrap().to_owned(),
            start_ms: v["start_ms"].as_f64().unwrap(),
            end_ms: v["end_ms"].as_f64().unwrap(),
            dur_ms: v["dur_ms"].as_f64().unwrap(),
            detail: v["detail"].as_str().unwrap_or_default().to_owned(),
        });
    }
    out
}

fn summarize(records: &[TraceRecord], cli_pid: u32) -> Counters {
    let mut c = Counters::default();
    for r in records {
        assert!(
            r.dur_ms >= 0.0 && r.start_ms >= 0.0 && r.end_ms >= 0.0,
            "Negative timestamp/duration in {}: start={} end={} dur={} detail={}",
            r.phase,
            r.start_ms,
            r.end_ms,
            r.dur_ms,
            r.detail
        );
        let is_cli = r.pid == cli_pid;
        match r.phase.as_str() {
            "cli.startup" if is_cli => c.cli_startup += 1,
            "cli.discovery" if is_cli => c.cli_discovery += 1,
            "cli.command_work" if is_cli => c.cli_command_work += 1,
            "workspace.load" if is_cli => c.cli_workspace_loads += 1,
            "workspace.load" => c.daemon_workspace_loads += 1,
            "workspace.hydrate_graph" => c.graph_hydrations += 1,
            "daemon.discover" if is_cli => c.daemon_discovers += 1,
            "daemon.ping" if is_cli => c.daemon_pings += 1,
            "daemon.ensure" | "daemon.active_owner" if is_cli => c.daemon_owner_checks += 1,
            "daemon.spawn" if is_cli => c.daemon_spawns += 1,
            "daemon.wake" if !is_cli => c.daemon_wakes += 1,
            "workspace.lock_wait" | "daemon.lock_wait" => c.lock_acquisitions += 1,
            "crypto.sign" => c.sign_ops += 1,
            "verify.run" => c.verify_ops += 1,
            "workspace.persist" => c.persist_ops += 1,
            "lens.project" => c.lens_project_ops += 1,
            "lens.materialize" => c.lens_materialize_ops += 1,
            _ => {}
        }
    }
    c
}

#[test]
fn tracing_disabled_emits_zero_output_noise() {
    let repo = TestRepo::new();
    let out = repo.cmd(&["status"], false).output().unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stderr.contains("KET_PROFILE"), "unexpected stderr trace: {stderr}");
    assert!(!stdout.contains("KET_PROFILE"), "unexpected stdout trace: {stdout}");
    assert!(!repo.trace_file.exists());
}

#[test]
fn absent_service_standalone_counters_across_all_six_commands() {
    {
        let repo = TestRepo::new();
        let (_, c) = repo.run_traced(&["status"]);
        assert_eq!(c.cli_startup, 1);
        assert_eq!(c.cli_discovery, 1);
        assert_eq!(c.cli_command_work, 1);
        assert_eq!(c.cli_workspace_loads, 1);
        assert_eq!(c.daemon_workspace_loads, 0);
        assert_eq!(c.daemon_spawns, 0);
        assert_eq!(c.graph_hydrations, 1);
        assert_eq!((c.sign_ops, c.verify_ops, c.persist_ops), (0, 0, 0));
        assert!(c.lock_acquisitions >= 1);
        assert!(!c.daemon_alive_after, "status must not spawn a surviving daemon");
    }

    {
        let repo = TestRepo::new();
        fs::write(
            repo.root.join("lib.rs"),
            "pub fn answer(x: i64) -> i64 {\n    x + 2\n}\n",
        )
        .unwrap();
        let (_, c) = repo.run_traced(&["check", "--unsafe-unsandboxed-witnesses"]);
        assert_eq!(c.cli_startup, 1);
        assert_eq!(c.cli_discovery, 1);
        assert_eq!(c.cli_command_work, 1);
        assert_eq!(c.cli_workspace_loads, 1);
        assert_eq!(c.daemon_workspace_loads, 0);
        assert_eq!(c.daemon_spawns, 0);
        assert_eq!(c.graph_hydrations, 1);
        assert_eq!(c.verify_ops, 1, "check must emit exactly one verify.run");
        assert_eq!((c.sign_ops, c.persist_ops), (0, 0), "check must not sign or persist");
        assert!(!c.daemon_alive_after, "check must not spawn a surviving daemon");
    }

    {
        let repo = TestRepo::new();
        fs::write(
            repo.root.join("lib.rs"),
            "pub fn answer(x: i64) -> i64 {\n    x + 3\n}\n",
        )
        .unwrap();
        let (_, c) = repo.run_traced(&["land", "-m", "edit", "--unsafe-unsandboxed-witnesses"]);
        assert_eq!(c.cli_startup, 1);
        assert_eq!(c.cli_discovery, 1);
        assert_eq!(c.cli_command_work, 1);
        assert_eq!(c.daemon_owner_checks, 1);
        assert_eq!(c.daemon_spawns, 0, "standalone land must not spawn daemon when absent");
        assert_eq!(c.cli_workspace_loads, 1);
        assert_eq!(c.daemon_workspace_loads, 0);
        assert_eq!(c.graph_hydrations, 1);
        assert_eq!(c.sign_ops, 1, "land must trace one crypto.sign");
        assert_eq!(c.verify_ops, 1, "land must trace one verify.run");
        assert_eq!(c.persist_ops, 2, "land must trace two workspace.persist");
        assert!(!c.daemon_alive_after, "standalone land must not leave surviving daemon");
    }

    {
        let repo = TestRepo::new();
        let (_, c) = repo.run_traced(&["sync"]);
        assert_eq!(c.cli_startup, 1);
        assert_eq!(c.cli_command_work, 1);
        assert_eq!(c.daemon_owner_checks, 1);
        assert_eq!(c.daemon_spawns, 0, "standalone sync must not spawn daemon when absent");
        assert_eq!(c.cli_workspace_loads, 1, "bare sync reuses the origin-check workspace open");
        assert_eq!(c.graph_hydrations, 1);
        assert_eq!(c.daemon_workspace_loads, 0);
        assert!(c.lens_project_ops >= 1, "sync must emit lens.project spans");
        assert!(c.lens_materialize_ops >= 1, "sync must emit lens.materialize spans");
        assert!(!c.daemon_alive_after, "standalone sync must not leave surviving daemon");
    }

    {
        let repo = TestRepo::new();
        let lens_dir = repo.temp.path().join("agent-lens");
        let lens_str = lens_dir.to_string_lossy().into_owned();
        let (_, c) = repo.run_traced(&["lens", "spawn", "worker-1", &lens_str]);
        assert_eq!(c.cli_startup, 1);
        assert_eq!(c.cli_discovery, 1);
        assert_eq!(c.cli_command_work, 1);
        assert_eq!(c.daemon_owner_checks, 1);
        assert_eq!(c.daemon_spawns, 0, "standalone lens spawn must not spawn daemon when absent");
        assert_eq!(c.cli_workspace_loads, 1);
        assert_eq!(c.daemon_workspace_loads, 0);
        assert_eq!(c.graph_hydrations, 1);
        assert_eq!(c.sign_ops, 1, "lens spawn must trace one cert signing");
        assert_eq!(c.persist_ops, 1, "lens spawn must trace one metadata persistence");
        assert!(c.lens_project_ops >= 1, "lens spawn must emit lens.project spans");
        assert!(c.lens_materialize_ops >= 1, "lens spawn must emit lens.materialize spans");
        assert!(!c.daemon_alive_after, "standalone lens spawn must not leave surviving daemon");
    }

    {
        let repo = TestRepo::new();
        let (_, c) = repo.run_traced(&["watch", "--once"]);
        assert_eq!(c.cli_startup, 1);
        assert_eq!(c.cli_discovery, 1);
        assert_eq!(c.cli_command_work, 1);
        assert_eq!(c.daemon_owner_checks, 1);
        assert_eq!(c.daemon_spawns, 0, "standalone watch --once must not spawn daemon when absent");
        assert_eq!(c.cli_workspace_loads, 1);
        assert_eq!(c.graph_hydrations, 1);
        assert_eq!(c.daemon_workspace_loads, 0);
        assert!(!c.daemon_alive_after, "standalone watch --once must not leave surviving daemon");
    }
}

#[test]
fn warm_and_dormant_service_state_open_and_wake_counters() {
    let repo = TestRepo::new();

    repo.start_daemon(0);
    {
        let (_, c) = repo.run_traced(&["sync"]);
        assert_eq!(c.daemon_spawns, 0, "warm daemon must be reused");
        assert_eq!(c.daemon_wakes, 0, "warm daemon must not wake");
        assert_eq!(c.cli_workspace_loads, 0, "daemon owner serves sync without a CLI open");
        assert_eq!(c.daemon_workspace_loads, 0);
        assert!(c.lens_project_ops >= 1, "warm daemon sync must emit lens.project spans");
        assert!(c.lens_materialize_ops >= 1, "warm daemon sync must emit lens.materialize spans");
        assert!(c.daemon_alive_after);
    }
    {
        fs::write(
            repo.root.join("lib.rs"),
            "pub fn answer(x: i64) -> i64 {\n    x + 10\n}\n",
        )
        .unwrap();
        let (_, c) = repo.run_traced(&["land", "-m", "warm-edit", "--unsafe-unsandboxed-witnesses"]);
        assert_eq!(c.daemon_spawns, 0);
        assert_eq!(c.daemon_wakes, 0);
        assert_eq!(c.cli_workspace_loads, 0, "daemon owner serves land without a CLI open");
        assert_eq!(c.daemon_workspace_loads, 0);
        assert_eq!((c.sign_ops, c.verify_ops, c.persist_ops), (1, 1, 2));
        assert!(c.daemon_alive_after);
    }

    repo.start_daemon(1);
    repo.wait_for_dormant();
    {
        let (_, c) = repo.run_traced(&["sync"]);
        assert_eq!(c.daemon_spawns, 0);
        assert_eq!(c.daemon_wakes, 1, "sync must wake dormant daemon");
        assert_eq!(c.daemon_workspace_loads, 1, "dormant wake reopens daemon workspace");
        assert_eq!(c.cli_workspace_loads, 0, "daemon owner serves sync without a CLI open");
        assert!(c.daemon_alive_after);
    }

    repo.start_daemon(1);
    repo.wait_for_dormant();
    {
        fs::write(
            repo.root.join("lib.rs"),
            "pub fn answer(x: i64) -> i64 {\n    x + 20\n}\n",
        )
        .unwrap();
        let (_, c) = repo.run_traced(&["land", "-m", "dormant-edit", "--unsafe-unsandboxed-witnesses"]);
        assert_eq!(c.daemon_spawns, 0);
        assert_eq!(c.daemon_wakes, 1, "land must wake dormant daemon");
        assert_eq!(c.daemon_workspace_loads, 1);
        assert_eq!(c.cli_workspace_loads, 0);
        assert_eq!((c.sign_ops, c.verify_ops, c.persist_ops), (1, 1, 2));
        assert!(c.daemon_alive_after);
    }

    repo.start_daemon(1);
    repo.wait_for_dormant();
    {
        let lens_dir = repo.temp.path().join("dormant-lens");
        let lens_str = lens_dir.to_string_lossy().into_owned();
        let (_, c) = repo.run_traced(&["lens", "spawn", "worker-dormant", &lens_str]);
        assert_eq!(c.daemon_spawns, 0);
        assert_eq!(c.daemon_wakes, 1, "lens spawn refreshes active dormant daemon via sync");
        assert_eq!(c.daemon_workspace_loads, 1);
        assert_eq!(c.cli_workspace_loads, 0);
        assert_eq!((c.sign_ops, c.persist_ops), (1, 1));
        assert!(c.daemon_alive_after);
    }
}

#[test]
fn cold_service_and_sync_local_open_counters() {
    let repo = TestRepo::new();
    repo.start_daemon(0);
    let (_, local_c) = repo.run_traced(&["sync", "--local"]);
    assert_eq!(local_c.daemon_spawns, 0);
    assert_eq!(local_c.daemon_wakes, 0);
    assert_eq!(
        local_c.cli_workspace_loads, 0,
        "sync --local is served by the active daemon owner without a CLI open"
    );
    assert_eq!(local_c.daemon_workspace_loads, 0);

    let (_, check_c) = repo.run_traced(&["check", "--unsafe-unsandboxed-witnesses"]);
    assert_eq!(check_c.daemon_discovers, 1, "check must discover the active owner once");
    assert_eq!(check_c.daemon_pings, 1, "check must authenticate the active owner once");
    assert_eq!(check_c.daemon_spawns, 0);
    assert_eq!(check_c.daemon_wakes, 0);
    assert_eq!(check_c.cli_workspace_loads, 1);
    assert_eq!(check_c.daemon_workspace_loads, 0);
}
