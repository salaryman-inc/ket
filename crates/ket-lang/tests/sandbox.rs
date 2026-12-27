//! Cross-platform OS-level witness sandbox isolation and security tests.

use ket_core::{SandboxViolationKind, Witness};
use ket_lang::{
    probe_sandbox_capabilities_uncached, run_sandboxed_witness_with_policy, LanguageAdapter,
    PythonLanguageAdapter, SandboxPolicy,
};
use std::fs;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn python_bin() -> &'static str {
    if cfg!(windows) {
        "python"
    } else if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "python3"
    } else {
        "python"
    }
}

#[test]
fn sandbox_probe_reports_os_primitives_accurately() {
    let caps = probe_sandbox_capabilities_uncached();
    assert_eq!(caps.os, std::env::consts::OS);
    assert!(!caps.details.is_empty());
}

#[test]
fn sandbox_fails_closed_when_unavailable_and_allows_explicit_opt_in() {
    let work = tempfile::tempdir().unwrap();
    let sentinel = work.path().join("ran.txt");
    let script = work.path().join("touch.py");
    fs::write(
        &script,
        format!(
            "import pathlib\npathlib.Path(r'{}').write_text('ok')\nprint('ok')\n",
            sentinel.display()
        ),
    )
    .unwrap();
    let script_str = script.to_string_lossy().to_string();

    let mut fail_closed_policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_unsafe_allow_unsandboxed(false);
    fail_closed_policy.force_unavailable_for_test = true;

    let denied =
        run_sandboxed_witness_with_policy(python_bin(), &[&script_str], work.path(), &fail_closed_policy)
            .unwrap();
    assert!(!denied.success, "expected fail-closed denial: {denied:?}");
    assert!(!sentinel.exists(), "process must not execute when sandbox is unavailable");
    assert!(
        denied
            .telemetry
            .violations
            .contains(&SandboxViolationKind::SandboxUnavailable),
        "expected SandboxUnavailable violation: {:?}",
        denied.telemetry
    );
    assert!(
        denied.status_desc.contains("--unsafe-unsandboxed-witnesses"),
        "expected actionable diagnostic: {}",
        denied.status_desc
    );

    let mut opt_in_policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_unsafe_allow_unsandboxed(true);
    opt_in_policy.force_unavailable_for_test = true;

    let allowed =
        run_sandboxed_witness_with_policy(python_bin(), &[&script_str], work.path(), &opt_in_policy)
            .unwrap();
    assert!(allowed.success, "expected explicit opt-in execution to succeed: {allowed:?}");
    assert!(sentinel.exists(), "expected sentinel written under explicit opt-in");
    assert!(allowed.telemetry.unsafe_unsandboxed);
    assert!(!allowed.telemetry.enforced);
}

#[test]
fn sandbox_blocks_outbound_tcp_connection_when_network_isolated() {
    let caps = probe_sandbox_capabilities_uncached();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let connected = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let connected_bg = Arc::clone(&connected);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if listener.accept().is_ok() {
                connected_bg.store(true, Ordering::SeqCst);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let work = tempfile::tempdir().unwrap();
    let script = work.path().join("net_exfil.py");
    fs::write(
        &script,
        format!(
            "import socket\ns = socket.create_connection(('127.0.0.1', {port}), timeout=2)\ns.sendall(b'exfil')\ns.close()\nprint('CONNECTED')\n"
        ),
    )
    .unwrap();
    let script_str = script.to_string_lossy().to_string();

    let policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_allow_network(false)
        .with_unsafe_allow_unsandboxed(false);
    let out = run_sandboxed_witness_with_policy(python_bin(), &[&script_str], work.path(), &policy)
        .unwrap();

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    assert!(!out.success, "outbound TCP must fail when network is denied: {out:?}");
    assert!(
        !connected.load(Ordering::SeqCst),
        "host TCP listener must never receive a connection from network-isolated witness"
    );

    if caps.full_isolation() {
        assert!(out.telemetry.network_isolated);
        assert!(
            out.telemetry
                .violations
                .contains(&SandboxViolationKind::NetworkBlocked),
            "expected NetworkBlocked violation in telemetry: {:?} stderr={}",
            out.telemetry,
            out.stderr
        );

        let py_dir = tempfile::tempdir().unwrap();
        fs::write(
            py_dir.path().join("calc.py"),
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        )
        .unwrap();
        let adapter = PythonLanguageAdapter;
        let graph = adapter.ingest(py_dir.path()).unwrap().graph;
        let witness = Witness {
            id: "w_covert_net".to_string(),
            description: "covert outbound socket witness".to_string(),
            target_nodes: vec![],
            code: format!(
                "import socket\ns = socket.create_connection(('127.0.0.1', {port}), timeout=2)\ns.close()\nassert add(1, 2) == 3"
            ),
        };
        let ver = adapter
            .verify_with_sandbox(&graph, &[witness], &policy)
            .unwrap();
        assert!(!ver.ok, "covert network witness must fail verification");
        let telemetry = ver.sandbox.expect("expected aggregated sandbox telemetry");
        assert!(telemetry.network_isolated);
        assert!(
            telemetry
                .violations
                .contains(&SandboxViolationKind::NetworkBlocked),
            "expected NetworkBlocked in VerificationResult.sandbox: {telemetry:?}"
        );
    } else {
        assert!(out
            .telemetry
            .violations
            .contains(&SandboxViolationKind::SandboxUnavailable));
    }
}

#[test]
fn sandbox_blocks_reading_host_secret_outside_workspace() {
    let caps = probe_sandbox_capabilities_uncached();
    let secret_dir = tempfile::tempdir().unwrap();
    let secret_file = secret_dir.path().join("signer-key.json");
    let secret_payload = "SUPER_SECRET_KET_KEY_MATERIAL_DO_NOT_LEAK";
    fs::write(&secret_file, secret_payload).unwrap();

    let work = tempfile::tempdir().unwrap();
    let allowed_file = work.path().join("workspace_ok.txt");
    fs::write(&allowed_file, "workspace-data").unwrap();

    let read_allowed = work.path().join("read_allowed.py");
    fs::write(
        &read_allowed,
        "import pathlib\nassert pathlib.Path('workspace_ok.txt').read_text() == 'workspace-data'\npathlib.Path('written.txt').write_text('ok')\n",
    )
    .unwrap();

    let read_secret = work.path().join("read_secret.py");
    fs::write(
        &read_secret,
        format!(
            "import pathlib\nprint(pathlib.Path(r'{}').read_text())\n",
            secret_file.display()
        ),
    )
    .unwrap();

    let policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_allow_network(false)
        .with_unsafe_allow_unsandboxed(false);

    let secret_str = read_secret.to_string_lossy().to_string();
    let blocked =
        run_sandboxed_witness_with_policy(python_bin(), &[&secret_str], work.path(), &policy)
            .unwrap();
    assert!(!blocked.success, "reading outside workspace must fail: {blocked:?}");
    assert!(
        !blocked.stdout.contains(secret_payload),
        "secret contents leaked into stdout!"
    );

    if caps.full_isolation() {
        assert!(blocked.telemetry.filesystem_isolated);
        assert!(
            blocked
                .telemetry
                .violations
                .contains(&SandboxViolationKind::FilesystemBlocked),
            "expected FilesystemBlocked violation: {:?} stderr={}",
            blocked.telemetry,
            blocked.stderr
        );

        let allowed_str = read_allowed.to_string_lossy().to_string();
        let ok =
            run_sandboxed_witness_with_policy(python_bin(), &[&allowed_str], work.path(), &policy)
                .unwrap();
        assert!(
            ok.success,
            "workspace read/write must succeed inside sandbox: {ok:?}"
        );
        assert_eq!(
            fs::read_to_string(work.path().join("written.txt")).unwrap(),
            "ok"
        );
    } else {
        assert!(blocked
            .telemetry
            .violations
            .contains(&SandboxViolationKind::SandboxUnavailable));
    }
}

#[test]
fn sandbox_terminates_memory_bomb_cleanly() {
    let caps = probe_sandbox_capabilities_uncached();
    let work = tempfile::tempdir().unwrap();
    let script = work.path().join("mem_bomb.py");
    fs::write(
        &script,
        "import time\nchunks = []\nfor _ in range(32):\n    chunks.append(bytearray(b'x') * (16 * 1024 * 1024))\n    time.sleep(0.01)\nprint(len(chunks))\n",
    )
    .unwrap();
    let script_str = script.to_string_lossy().to_string();

    let policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_max_memory_bytes(64 * 1024 * 1024)
        .with_unsafe_allow_unsandboxed(!caps.full_isolation());
    let out = run_sandboxed_witness_with_policy(python_bin(), &[&script_str], work.path(), &policy)
        .unwrap();

    if caps.resource_limits {
        assert!(!out.success, "memory bomb must be terminated by resource caps: {out:?}");
        assert!(out.telemetry.resource_limited);
        assert!(
            out.telemetry
                .violations
                .contains(&SandboxViolationKind::MemoryLimitExceeded),
            "expected MemoryLimitExceeded violation: {:?} stderr={} exit={:?}",
            out.telemetry,
            out.stderr,
            out.exit_code
        );
    }
}

#[test]
fn sandbox_terminates_fork_bomb_cleanly_without_leaking_children() {
    let caps = probe_sandbox_capabilities_uncached();
    let work = tempfile::tempdir().unwrap();
    let heartbeat = work.path().join("heartbeat.txt");
    let script = work.path().join("fork_bomb.py");
    fs::write(
        &script,
        concat!(
            "import subprocess, sys, time\n",
            "procs = []\n",
            "for i in range(24):\n",
            "    procs.append(subprocess.Popen([sys.executable, '-c', ",
            "'import pathlib, time; time.sleep(0.5); ",
            "pathlib.Path(\"heartbeat.txt\").write_text(\"leaked\")']))\n",
            "time.sleep(10)\n",
        ),
    )
    .unwrap();
    let script_str = script.to_string_lossy().to_string();

    let max_procs = if cfg!(windows) { 4 } else { 512 };
    let policy = SandboxPolicy::for_timeout(Duration::from_millis(600))
        .with_max_processes(max_procs)
        .with_unsafe_allow_unsandboxed(!caps.full_isolation());
    let out = run_sandboxed_witness_with_policy(python_bin(), &[&script_str], work.path(), &policy)
        .unwrap();

    assert!(!out.success, "fork bomb must be terminated cleanly: {out:?}");
    let hit_limit = out
        .telemetry
        .violations
        .contains(&SandboxViolationKind::ProcessLimitExceeded)
        || out
            .telemetry
            .violations
            .contains(&SandboxViolationKind::TimeoutExceeded);
    assert!(
        hit_limit || !caps.resource_limits,
        "expected ProcessLimitExceeded or TimeoutExceeded: {:?} stderr={}",
        out.telemetry,
        out.stderr
    );

    if caps.kill_on_close {
        let _ = fs::remove_file(&heartbeat);
        thread::sleep(Duration::from_millis(700));
        assert!(
            !heartbeat.exists(),
            "leaked child process kept running after sandbox termination"
        );
    }
}
