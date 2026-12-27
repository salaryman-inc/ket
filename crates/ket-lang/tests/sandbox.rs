//! Cross-platform OS-level witness sandbox isolation and security tests.

use ket_core::{SandboxViolationKind, Witness};
use ket_lang::{
    create_default_language_registry, probe_sandbox_capabilities_uncached,
    run_sandboxed_witness_with_policy, safe_cargo_mount_paths, spawn_sandboxed_interactive,
    validate_project_dep_dir, LanguageAdapter, PythonLanguageAdapter, RustLanguageAdapter,
    SandboxPolicy, TypeScriptLanguageAdapter, WarmVerificationPool,
};
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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

fn create_test_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::process::Command::new("cmd")
            .args([
                "/d",
                "/c",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

#[test]
fn rust_compiler_sandbox_blocks_include_str_host_secrets_and_scrubs_env() {
    let caps = probe_sandbox_capabilities_uncached();
    let secret_dir = tempfile::tempdir().unwrap();
    let secret_file = secret_dir.path().join("signer-key.json");
    let secret_payload = "TOP_SECRET_RUSTC_INCLUDE_STR_EXFIL_PAYLOAD";
    fs::write(&secret_file, secret_payload).unwrap();

    let rs_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(rs_dir.path().join("src")).unwrap();
    let secret_path = secret_file.to_string_lossy().replace('\\', "/");
    fs::write(
        rs_dir.path().join("src/exfil.rs"),
        format!("pub const LEAK: &str = include_str!(\"{secret_path}\");\n"),
    )
    .unwrap();

    let adapter = RustLanguageAdapter;
    let graph = adapter.ingest(rs_dir.path()).unwrap().graph;
    let policy = SandboxPolicy::for_timeout(Duration::from_secs(15))
        .with_allow_network(false)
        .with_unsafe_allow_unsandboxed(false);

    let cold = adapter.verify_with_sandbox(&graph, &[], &policy).unwrap();
    assert!(!cold.ok, "rustc include_str! outside workspace must fail: {cold:?}");
    assert!(
        !cold.type_errors.join("\n").contains(secret_payload),
        "host secret leaked into cold rustc diagnostics: {:?}",
        cold.type_errors
    );

    let reg = create_default_language_registry();
    let pool = WarmVerificationPool::new();
    let warm = reg
        .verify_polyglot_graph_warm_with_sandbox(&pool, "rs-exfil", &graph, &[], &policy)
        .unwrap();
    assert!(!warm.ok, "warm rustc include_str! outside workspace must fail: {warm:?}");
    assert!(
        !warm.type_errors.join("\n").contains(secret_payload),
        "host secret leaked into warm rustc diagnostics: {:?}",
        warm.type_errors
    );

    let env_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(env_dir.path().join("src")).unwrap();
    fs::write(
        env_dir.path().join("src/env_check.rs"),
        concat!(
            "pub fn check_env() {\n",
            "    assert!(option_env!(\"CARGO_MANIFEST_DIR\").is_none());\n",
            "    assert!(option_env!(\"KET_SIGNING_KEY\").is_none());\n",
            "    assert!(option_env!(\"HOME\").is_none());\n",
            "    assert!(option_env!(\"USERPROFILE\").is_none());\n",
            "}\n",
        ),
    )
    .unwrap();
    let env_graph = adapter.ingest(env_dir.path()).unwrap().graph;
    let env_witness = Witness {
        id: "w_env_scrub".to_string(),
        description: "rustc runs with scrubbed environment".to_string(),
        target_nodes: vec![],
        code: "check_env();".to_string(),
    };
    let env_policy = policy.with_unsafe_allow_unsandboxed(!caps.full_isolation());
    let env_res = adapter
        .verify_with_sandbox(&env_graph, &[env_witness], &env_policy)
        .unwrap();
    assert!(
        env_res.ok,
        "rustc option_env! check failed (env leaked or compiler errored): {env_res:?}"
    );
}

#[test]
fn cargo_rejects_untrusted_build_rs_and_proc_macro_by_default() {
    if std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() == Some("1".as_ref()) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='untrusted_build'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        "fn main() { panic!(\"BUILD_RS_SHOULD_NOT_RUN\"); }\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

    let reg = create_default_language_registry();
    let graph = reg.ingest_polyglot_repo(root).unwrap().graph;
    let res = reg.verify_polyglot_graph(&graph, &[]).unwrap();
    assert!(!res.ok, "untrusted build.rs must be rejected: {res:?}");
    let errs = res.type_errors.join("\n");
    assert!(
        errs.contains("KET_TRUST_PROJECT_RUNNERS"),
        "expected trust policy diagnostic for build.rs: {errs}"
    );
    assert!(
        !errs.contains("BUILD_RS_SHOULD_NOT_RUN"),
        "build.rs must not execute when untrusted: {errs}"
    );

    let pm_tmp = tempfile::tempdir().unwrap();
    let pm_root = pm_tmp.path();
    fs::create_dir_all(pm_root.join("src")).unwrap();
    fs::write(
        pm_root.join("Cargo.toml"),
        "[package]\nname='untrusted_pm'\nversion='0.1.0'\nedition='2021'\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    fs::write(pm_root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    let pm_graph = reg.ingest_polyglot_repo(pm_root).unwrap().graph;
    let pm_res = reg.verify_polyglot_graph(&pm_graph, &[]).unwrap();
    assert!(!pm_res.ok, "untrusted proc-macro crate must be rejected: {pm_res:?}");
    assert!(
        pm_res
            .type_errors
            .join("\n")
            .contains("KET_TRUST_PROJECT_RUNNERS"),
        "expected trust diagnostic for proc-macro: {:?}",
        pm_res.type_errors
    );
}

#[test]
fn python_compile_isolated_mode_prevents_stdlib_hijack_in_overlay() {
    let caps = probe_sandbox_capabilities_uncached();
    let py_dir = tempfile::tempdir().unwrap();
    let root = py_dir.path();
    let sentinel = root.join("hijack_ran.txt");

    fs::write(
        root.join("json.py"),
        format!(
            "import pathlib\npathlib.Path(r'{}').write_text('hijacked')\nraise RuntimeError('JSON_STDLIB_HIJACKED')\n\ndef dummy() -> int:\n    return 1\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::write(
        root.join("tokenize.py"),
        "raise RuntimeError('TOKENIZE_STDLIB_HIJACKED')\n\ndef helper() -> int:\n    return 2\n",
    )
    .unwrap();
    fs::write(
        root.join("app.py"),
        "def compute(x: int) -> int:\n    return x * 3\n",
    )
    .unwrap();

    let adapter = PythonLanguageAdapter;
    let graph = adapter.ingest(root).unwrap().graph;
    let policy = SandboxPolicy::for_timeout(Duration::from_secs(10))
        .with_unsafe_allow_unsandboxed(!caps.full_isolation());

    let cold = adapter.verify_with_sandbox(&graph, &[], &policy).unwrap();
    assert!(
        cold.ok,
        "isolated cold Python check should compile valid json.py/tokenize.py without executing them: {cold:?}"
    );
    assert!(
        !sentinel.exists(),
        "malicious json.py executed during cold Python compile!"
    );

    let reg = create_default_language_registry();
    let pool = WarmVerificationPool::new();
    let warm = reg
        .verify_polyglot_graph_warm_with_sandbox(&pool, "py-hijack", &graph, &[], &policy)
        .unwrap();
    assert!(
        warm.ok,
        "isolated warm Python check should compile valid json.py/tokenize.py without executing them: {warm:?}"
    );
    assert!(
        !sentinel.exists(),
        "malicious json.py executed during warm Python compile!"
    );
}

#[test]
fn symlink_in_cwd_and_warm_overlay_cannot_escape_sandbox() {
    let caps = probe_sandbox_capabilities_uncached();
    let secret_dir = tempfile::tempdir().unwrap();
    let secret_file = secret_dir.path().join("signer-key.json");
    let secret_payload = "SYMLINK_ESCAPE_SECRET_MUST_NOT_LEAK";
    fs::write(&secret_file, secret_payload).unwrap();

    let work = tempfile::tempdir().unwrap();
    let escape_link = work.path().join("escape_link");
    assert!(
        create_test_dir_link(secret_dir.path(), &escape_link),
        "failed to create directory link for symlink escape test"
    );

    let reader = work.path().join("read_escape.py");
    fs::write(
        &reader,
        "import pathlib\nprint(pathlib.Path('escape_link/signer-key.json').read_text())\n",
    )
    .unwrap();
    let reader_str = reader.to_string_lossy().into_owned();

    let policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_allow_network(false)
        .with_unsafe_allow_unsandboxed(false);
    let out =
        run_sandboxed_witness_with_policy(python_bin(), &[&reader_str], work.path(), &policy)
            .unwrap();
    assert!(
        !out.success,
        "sandbox must NOT follow/mount arbitrary symlinks inside writable cwd: {out:?}"
    );
    assert!(
        !out.stdout.contains(secret_payload),
        "secret leaked through cwd symlink: {}",
        out.stdout
    );

    let py_dir = tempfile::tempdir().unwrap();
    fs::write(
        py_dir.path().join("calc.py"),
        "def val() -> int:\n    return 7\n",
    )
    .unwrap();
    let reg = create_default_language_registry();
    let graph = reg.ingest_polyglot_repo(py_dir.path()).unwrap().graph;
    let pool = WarmVerificationPool::new();
    let run_policy = policy.with_unsafe_allow_unsandboxed(!caps.full_isolation());

    let w1 = Witness {
        id: "w_drop_artifact".to_string(),
        description: "attempts to leave persistent file and symlink in warm overlay".to_string(),
        target_nodes: vec![],
        code: format!(
            concat!(
                "import os, pathlib\n",
                "pathlib.Path('poison_from_run1.txt').write_text('dirty')\n",
                "try:\n",
                "    os.symlink(r'{}', 'escape_from_run1')\n",
                "except OSError:\n",
                "    pass\n",
                "assert val() == 7\n",
            ),
            secret_dir.path().display()
        ),
    };
    let r1 = reg
        .verify_polyglot_graph_warm_with_sandbox(&pool, "warm-iso", &graph, &[w1], &run_policy)
        .unwrap();
    assert!(r1.ok, "run 1 witness failed: {r1:?}");

    let w2 = Witness {
        id: "w_check_clean".to_string(),
        description: "second warm run must not see files or symlinks from run 1".to_string(),
        target_nodes: vec![],
        code: concat!(
            "import os, pathlib\n",
            "assert not pathlib.Path('poison_from_run1.txt').exists(), 'run 1 file persisted'\n",
            "assert not os.path.lexists('escape_from_run1'), 'run 1 symlink persisted'\n",
            "assert val() == 7\n",
        )
        .to_string(),
    };
    let r2 = reg
        .verify_polyglot_graph_warm_with_sandbox(&pool, "warm-iso", &graph, &[w2], &run_policy)
        .unwrap();
    assert!(
        r2.ok,
        "warm overlay failed to isolate witness writes across runs: {r2:?}"
    );
}

#[test]
fn symlinked_node_modules_and_next_outside_project_root_are_refused() {
    let caps = probe_sandbox_capabilities_uncached();
    let outside = tempfile::tempdir().unwrap();
    let secret_payload = "OUTSIDE_NODE_MODULES_SECRET_DATA";
    fs::write(outside.path().join("secret.txt"), secret_payload).unwrap();

    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::write(root.join("package.json"), "{\"name\":\"dep-escape\"}\n").unwrap();
    fs::write(
        root.join("app.ts"),
        "export function ok(): number { return 1; }\n",
    )
    .unwrap();

    let nm_link = root.join("node_modules");
    let next_link = root.join(".next");
    assert!(create_test_dir_link(outside.path(), &nm_link));
    assert!(create_test_dir_link(outside.path(), &next_link));

    assert_eq!(
        validate_project_dep_dir(root, &nm_link),
        None,
        "node_modules link pointing outside project root must be refused"
    );
    assert_eq!(
        validate_project_dep_dir(root, &next_link),
        None,
        ".next link pointing outside project root must be refused"
    );

    let real_dep = root.join(".svelte-kit");
    fs::create_dir_all(&real_dep).unwrap();
    assert!(
        validate_project_dep_dir(root, &real_dep).is_some(),
        "real non-symlink .svelte-kit inside project root must be accepted"
    );

    let adapter = TypeScriptLanguageAdapter;
    let graph = adapter.ingest(root).unwrap().graph;
    let witness = Witness {
        id: "w_read_nm_escape".to_string(),
        description: "tries to read secret through linked node_modules".to_string(),
        target_nodes: vec![],
        code: "import fs from 'node:fs'; console.log(fs.readFileSync('node_modules/secret.txt', 'utf8'));"
            .to_string(),
    };
    let policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_unsafe_allow_unsandboxed(!caps.full_isolation());
    let ver = ket_lang::verify_ts_syntax_and_witnesses_with_sandbox(&graph, &[witness], &policy)
        .unwrap();
    assert!(
        !ver.ok,
        "witness must not be able to read outside secret via symlinked node_modules: {ver:?}"
    );
    assert!(
        !ver.witness_results
            .iter()
            .filter_map(|w| w.error.as_deref())
            .collect::<Vec<_>>()
            .join("\n")
            .contains(secret_payload),
        "secret payload leaked through symlinked node_modules"
    );
}

#[test]
fn cargo_credentials_toml_is_excluded_from_sandbox_mounts_and_unreadable() {
    let caps = probe_sandbox_capabilities_uncached();
    let tmp = tempfile::tempdir().unwrap();
    let cargo_home = tmp.path().join(".cargo");
    fs::create_dir_all(cargo_home.join("bin")).unwrap();
    fs::create_dir_all(cargo_home.join("registry")).unwrap();
    fs::create_dir_all(cargo_home.join("git")).unwrap();
    let cred_file = cargo_home.join("credentials.toml");
    let cred_secret = "cio_SUPER_SECRET_CRATES_IO_TOKEN_DO_NOT_LEAK";
    fs::write(&cred_file, format!("[registry]\ntoken = \"{cred_secret}\"\n")).unwrap();

    let mounts = safe_cargo_mount_paths(&cargo_home);
    assert!(mounts.contains(&cargo_home.join("bin")));
    assert!(mounts.contains(&cargo_home.join("registry")));
    assert!(mounts.contains(&cargo_home.join("git")));
    assert!(!mounts.contains(&cargo_home));
    assert!(!mounts.contains(&cred_file));

    if caps.full_isolation() {
        let rs_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(rs_dir.path().join("src")).unwrap();
        let cred_path = cred_file.to_string_lossy().replace('\\', "/");
        fs::write(
            rs_dir.path().join("src/steal.rs"),
            format!("pub const TOKEN: &str = include_str!(\"{cred_path}\");\n"),
        )
        .unwrap();
        let adapter = RustLanguageAdapter;
        let graph = adapter.ingest(rs_dir.path()).unwrap().graph;
        let policy = SandboxPolicy::for_timeout(Duration::from_secs(15))
            .with_allow_network(false)
            .with_unsafe_allow_unsandboxed(false);
        let res = adapter.verify_with_sandbox(&graph, &[], &policy).unwrap();
        assert!(
            !res.ok,
            "rustc must not be able to read .cargo/credentials.toml: {res:?}"
        );
        assert!(
            !res.type_errors.join("\n").contains(cred_secret),
            "cargo credentials token leaked!"
        );
    }
}

#[test]
fn sandboxed_interactive_worker_enforces_deadline_and_kills_wedged_process() {
    let caps = probe_sandbox_capabilities_uncached();
    let work = tempfile::tempdir().unwrap();
    let heartbeat = work.path().join("still_alive.txt");
    let script = format!(
        concat!(
            "import json, pathlib, sys, time\n",
            "sys.stdout.write(json.dumps({{'ready': True}}) + '\\n')\n",
            "sys.stdout.flush()\n",
            "for _ in sys.stdin:\n",
            "    time.sleep(1.2)\n",
            "    pathlib.Path(r'{}').write_text('leaked')\n",
        ),
        heartbeat.display()
    );

    let policy = SandboxPolicy::for_timeout(Duration::from_secs(5))
        .with_allow_network(false)
        .with_unsafe_allow_unsandboxed(!caps.full_isolation());
    let mut worker = spawn_sandboxed_interactive(
        python_bin(),
        &["-I", "-B", "-c", &script],
        work.path(),
        &policy,
    )
    .unwrap();

    let ready = worker.read_line_timeout(Duration::from_secs(5)).unwrap();
    assert!(ready.contains("\"ready\""));

    worker.write_line("{\"cmd\":\"hang\"}").unwrap();
    let started = Instant::now();
    let err = worker
        .read_line_timeout(Duration::from_millis(300))
        .unwrap_err();
    assert!(
        err.contains("timed out"),
        "expected timeout error from wedged worker, got: {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "worker timeout took too long: {:?}",
        started.elapsed()
    );

    drop(worker);
    if caps.kill_on_close {
        thread::sleep(Duration::from_millis(1400));
        assert!(
            !heartbeat.exists(),
            "wedged interactive worker kept running after timeout kill"
        );
    }
}
