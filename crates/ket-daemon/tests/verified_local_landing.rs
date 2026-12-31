//! Integration tests for #403 verified-before-publish local landings across standalone lens,
//! MCP (`KetWorkspaceServer::call_tool`), and daemon/service (`KetHttpDaemon`) modes.

use base64::Engine as _;
use ket_core::{CausalPatch, FinalityState};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, CertScope};
use ket_daemon::{
    init_ket_workspace_in, land_human_lens_detailed, land_human_lens_with_daemon,
    land_human_lens_with_options, open_human_lens, server::DaemonClient, KetHttpDaemon,
    KetWorkspaceServer, LensLandOptions, LensLandStatus, McpProfile,
};
use ket_lang::{BehavioralProbeConfig, CancelFlag, ProbeRunnerKind};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock,
};
use std::time::{Duration, Instant};

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct TrustEnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev_trust: Option<std::ffi::OsString>,
}

impl TrustEnvGuard {
    fn set(val: Option<&str>) -> Self {
        let lock = ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev_trust = std::env::var_os("KET_TRUST_PROJECT_RUNNERS");
        match val {
            Some(v) => std::env::set_var("KET_TRUST_PROJECT_RUNNERS", v),
            None => std::env::remove_var("KET_TRUST_PROJECT_RUNNERS"),
        }
        Self {
            _lock: lock,
            prev_trust,
        }
    }
}

impl Drop for TrustEnvGuard {
    fn drop(&mut self) {
        match &self.prev_trust {
            Some(v) => std::env::set_var("KET_TRUST_PROJECT_RUNNERS", v),
            None => std::env::remove_var("KET_TRUST_PROJECT_RUNNERS"),
        }
    }
}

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

fn setup_repo(
    files: &[(&str, &str)],
) -> (
    tempfile::TempDir,
    PathBuf,
    PathBuf,
    KetWorkspaceServer,
    ActorKeyPair,
) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&home).unwrap();
    for (rel, body) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    }
    let (_, _, key) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap()
    .with_unsafe_unsandboxed_witnesses(true);
    (dir, root, home, ws, key)
}

fn open_lens(ws: &KetWorkspaceServer, dir: &Path) {
    let mut manifest =
        open_human_lens(&ws.registry, &ws.repo.graph, dir, &ws.repo.frontier_id()).unwrap();
    manifest.store_root = Some(ws.store_root.clone());
    manifest.source_dir = Some(ws.source_dir.clone());
    manifest.save(dir).unwrap();
}

fn signed_mcp_land(
    ws: &mut KetWorkspaceServer,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "prepare failed: {prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    ws.call_tool("ket_land", &args).unwrap()
}

fn wait_for_probe_gate(done: &AtomicBool) {
    std::thread::sleep(Duration::from_millis(350));
    assert!(
        !done.load(Ordering::SeqCst),
        "landing finished before gate release"
    );
}

#[test]
fn identical_settled_finality_across_standalone_mcp_and_daemon_with_behavioral_probes() {
    let _trust = TrustEnvGuard::set(Some("1"));
    let (dir, root, home, mut ws, key) = setup_repo(&[
        ("calc.py", "def value():\n    return 1\n"),
        ("other.py", "def extra():\n    return 10\n"),
    ]);
    ws.tests.behavioral_probes.push(BehavioralProbeConfig {
        id: "value-positive".to_string(),
        kind: ProbeRunnerKind::Json,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import json, sys; from calc import value; ok = value() > 0; print(json.dumps({'passed': ok, 'counterexample': None if ok else {'minimalInput': f'value() == {value()}', 'invariantViolated': 'value() > 0'}})); sys.exit(0 if ok else 1)".to_string(),
        ],
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    });
    ws.persist_all().unwrap();

    let lens_standalone = dir.path().join("lens-standalone");
    open_lens(&ws, &lens_standalone);
    fs::write(
        lens_standalone.join("calc.py"),
        "def value():\n    return 2\n",
    )
    .unwrap();
    let standalone_ok =
        land_human_lens_detailed(&lens_standalone, &mut ws, "dev", "standalone pass").unwrap();
    assert!(standalone_ok.ok, "{standalone_ok:?}");
    assert_eq!(standalone_ok.frontier, "F1");
    assert_eq!(
        ws.finality.records["p_1_dev"].state,
        FinalityState::Settled
    );

    let mcp_ok = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "symbol": "calc::value",
            "code": "def value():\n    return 3\n",
            "intent": "mcp pass"
        }),
        &key,
    );
    assert_eq!(mcp_ok["ok"], true, "{mcp_ok}");
    assert_eq!(mcp_ok["frontier"], "F2");
    assert_eq!(mcp_ok["finality"]["state"], "settled");

    let mcp_bad = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "symbol": "calc::value",
            "code": "def value():\n    return 0\n",
            "intent": "mcp fail"
        }),
        &key,
    );
    assert_eq!(mcp_bad["ok"], false, "{mcp_bad}");
    assert_eq!(mcp_bad["frontier"], "F2");
    assert!(mcp_bad["finality"].is_null(), "{mcp_bad}");
    assert!(ws.repo.pending_patches.is_empty());
    assert!(!ws.load_blocked_landings().is_empty());

    let shared_ws = Arc::new(Mutex::new(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap()
            .with_unsafe_unsandboxed_witnesses(true),
    ));
    let mut daemon = KetHttpDaemon::start(Arc::clone(&shared_ws), 0).unwrap();
    let client = DaemonClient::discover(&root).unwrap().unwrap();
    let lens_daemon = dir.path().join("lens-daemon");
    let mut ws_cli =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .unwrap()
            .with_unsafe_unsandboxed_witnesses(true);
    open_lens(&ws_cli, &lens_daemon);
    fs::write(lens_daemon.join("calc.py"), "def value():\n    return 0\n").unwrap();
    let daemon_bad = land_human_lens_with_daemon(
        &lens_daemon,
        &mut ws_cli,
        "dev",
        "daemon bad",
        Some(&client),
    )
    .unwrap();
    assert!(!daemon_bad.ok, "{daemon_bad:?}");
    assert_eq!(daemon_bad.status, LensLandStatus::VerificationFailed);
    assert_eq!(daemon_bad.frontier, "F2");
    {
        let mut server = shared_ws.lock().unwrap();
        for tool in ["ket_status", "ket_explore"] {
            let summary = server.call_tool(tool, &json!({})).unwrap();
            assert_eq!(summary["counterexampleCount"], 2, "{tool}: {summary}");
            assert_eq!(summary["counterexamples"].as_object().unwrap().len(), 2);
        }
        let mut args = json!({"section": "counterexamples", "limit": 1});
        for id in ["p_4_dev", "p_3_dev"] {
            let page = server.call_tool("ket_status", &args).unwrap();
            assert_eq!(page["totalMatching"], 2, "{page}");
            assert_eq!(page["counterexamples"].as_object().unwrap().len(), 1);
            assert!(page["counterexamples"][id].is_object(), "{page}");
            args["cursor"] = page["nextCursor"].clone();
        }
        assert!(args["cursor"].is_null());
    }


    fs::write(lens_daemon.join("calc.py"), "def value():\n    return 4\n").unwrap();
    let daemon_ok = land_human_lens_with_daemon(
        &lens_daemon,
        &mut ws_cli,
        "dev",
        "daemon pass",
        Some(&client),
    )
    .unwrap();
    assert!(daemon_ok.ok, "{daemon_ok:?}");
    assert_eq!(daemon_ok.frontier, "F3");
    assert_eq!(daemon_ok.landed_patches.len(), 1);
    let daemon_patch_id = &daemon_ok.landed_patches[0];
    let mcp_bad_patch_id = mcp_bad["patchId"].as_str().unwrap();
    assert_eq!(mcp_ok["patchId"], "p_2_dev", "{mcp_ok}");
    assert_eq!(mcp_bad_patch_id, "p_3_dev", "{mcp_bad}");
    assert_eq!(
        daemon_patch_id, "p_5_dev",
        "blocked MCP (p_3_dev) and daemon lens (p_4_dev) landings must retain their patch IDs so later landings never reuse them"
    );
    let final_ws = shared_ws.lock().unwrap();
    let logged_ids: Vec<&str> = final_ws
        .log
        .entries
        .iter()
        .map(|e| e.patch.id.as_str())
        .collect();
    assert_eq!(logged_ids, vec!["p_1_dev", "p_2_dev", "p_5_dev"]);
    assert!(!logged_ids.contains(&mcp_bad_patch_id));
    let blocked_ids: Vec<String> = final_ws
        .load_blocked_landings()
        .into_iter()
        .map(|r| r.patch_id)
        .collect();
    assert_eq!(blocked_ids, vec!["p_3_dev", "p_4_dev"], "{blocked_ids:?}");
    assert!(!final_ws.finality.records.contains_key("p_4_dev"));
    assert_eq!(final_ws.repo.frontier_id(), "F3");
    assert_eq!(final_ws.log.entries.len(), 3);
    assert!(!final_ws.finality.records.contains_key(mcp_bad_patch_id));
    assert_eq!(
        final_ws.finality.records[daemon_patch_id].state,
        FinalityState::Settled
    );
    assert!(final_ws
        .finality
        .records
        .values()
        .all(|rec| rec.state == FinalityState::Settled));
    drop(final_ws);
    daemon.stop();
}

#[test]
fn parallel_behavioral_probes_execute_concurrently_in_deterministic_order() {
    let _trust = TrustEnvGuard::set(Some("1"));
    let (_dir, _root, _home, mut ws, key) = setup_repo(&[("m.py", "def f():\n    return 1\n")]);

    let sleep_script = r"import json, time
from m import f
if f() == 0:
    start = time.monotonic_ns()
    time.sleep(0.5)
    print(json.dumps({'passed': False, 'counterexample': {'minimalInput': f'{start} {time.monotonic_ns()}'}}))
";
    for id in ["parallel-a", "parallel-b", "parallel-c"] {
        ws.tests.behavioral_probes.push(BehavioralProbeConfig {
            id: id.to_string(),
            kind: ProbeRunnerKind::Command,
            command: vec![
                python_bin().to_string(),
                "-c".to_string(),
                sleep_script.to_string(),
            ],
            timeout_ms: Some(15_000),
            run_as_background_probe: true,
            ..BehavioralProbeConfig::default()
        });
    }
    ws.persist_all().unwrap();

    let failed = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "m::f", "code": "def f():\n    return 0\n"}),
        &key,
    );
    assert_eq!(failed["ok"], false, "{failed}");
    let blocked = ws.load_blocked_landings();
    let intervals: Vec<_> = blocked[0]
        .counterexamples
        .iter()
        .map(|trace| {
            let (start, end) = trace
                .minimal_input
                .as_deref()
                .unwrap()
                .split_once(' ')
                .unwrap();
            (start.parse::<u64>().unwrap(), end.parse::<u64>().unwrap())
        })
        .collect();
    assert_eq!(intervals.len(), 3, "{failed}");
    assert!(
        intervals.iter().enumerate().any(|(i, &(start, end))| {
            intervals[..i]
                .iter()
                .any(|&(other_start, other_end)| start < other_end && other_start < end)
        }),
        "probe execution intervals did not overlap: {intervals:?}"
    );

    let res = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "symbol": "m::f",
            "code": "def f():\n    return 2\n"
        }),
        &key,
    );
    assert_eq!(res["ok"], true, "parallel probes must pass: {res}");
    assert_eq!(res["finality"]["state"], "settled");
    let witness_ids: Vec<&str> = res["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["witnessId"].as_str())
        .filter(|id| id.starts_with("probe:"))
        .collect();
    assert_eq!(
        witness_ids,
        vec!["probe:parallel-a", "probe:parallel-b", "probe:parallel-c"]
    );
}

#[test]
fn blocks_publication_on_timeout_cancellation_missing_runner_and_untrusted_policy() {
    let (_dir, root, _home, mut ws, key) = setup_repo(&[("m.py", "def f():\n    return 1\n")]);

    {
        let _untrusted = TrustEnvGuard::set(Some("0"));
        ws.tests.behavioral_probes = vec![BehavioralProbeConfig {
            id: "untrusted-probe".to_string(),
            kind: ProbeRunnerKind::Command,
            command: vec![python_bin().to_string(), "-c".to_string(), "pass".to_string()],
            run_as_background_probe: true,
            ..BehavioralProbeConfig::default()
        }];
        let res = signed_mcp_land(
            &mut ws,
            json!({"actorId": "dev", "symbol": "m::f", "code": "def f():\n    return 2\n"}),
            &key,
        );
        assert_eq!(res["ok"], false, "{res}");
        assert_eq!(ws.repo.frontier_id(), "F0");
        assert!(res.to_string().contains("KET_TRUST_PROJECT_RUNNERS"), "{res}");
    }

    let _trust = TrustEnvGuard::set(Some("1"));

    ws.tests.behavioral_probes = vec![BehavioralProbeConfig {
        id: "missing-runner".to_string(),
        kind: ProbeRunnerKind::Command,
        command: vec!["ket-missing-probe-runner-403".to_string()],
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    }];
    let missing_res = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "m::f", "code": "def f():\n    return 2\n"}),
        &key,
    );
    assert_eq!(missing_res["ok"], false, "{missing_res}");
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert!(ws.finality.records.is_empty());
    assert!(
        missing_res.to_string().contains("ket-missing-probe-runner-403"),
        "{missing_res}"
    );

    ws.tests.behavioral_probes = vec![BehavioralProbeConfig {
        id: "timeout-probe".to_string(),
        kind: ProbeRunnerKind::Command,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import time; time.sleep(5)".to_string(),
        ],
        timeout_ms: Some(250),
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    }];
    let timeout_res = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "m::f", "code": "def f():\n    return 3\n"}),
        &key,
    );
    assert_eq!(timeout_res["ok"], false, "{timeout_res}");
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert!(ws.finality.records.is_empty());
    assert!(
        timeout_res.to_string().to_ascii_lowercase().contains("timed out"),
        "{timeout_res}"
    );

    let cancel_flag = CancelFlag::new();
    ws.set_verification_cancel_flag(Some(cancel_flag.clone()));
    ws.tests.behavioral_probes = vec![BehavioralProbeConfig {
        id: "cancel-probe".to_string(),
        kind: ProbeRunnerKind::Command,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import time; time.sleep(30)".to_string(),
        ],
        timeout_ms: Some(30_000),
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    }];
    let cancel_trigger = cancel_flag;
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        cancel_trigger.cancel();
    });
    let cancel_start = Instant::now();
    let cancel_res = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "m::f", "code": "def f():\n    return 4\n"}),
        &key,
    );
    canceller.join().unwrap();
    let _ = root;
    assert!(
        cancel_start.elapsed() < Duration::from_secs(10),
        "cancellation must abort running probe promptly"
    );
    assert_eq!(cancel_res["ok"], false, "{cancel_res}");
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert!(ws.finality.records.is_empty());
    assert!(
        cancel_res.to_string().to_ascii_lowercase().contains("cancelled"),
        "{cancel_res}"
    );
}

#[test]
fn reader_visibility_during_verification_and_retry_with_failing_dependent_patch() {
    let _trust = TrustEnvGuard::set(Some("1"));
    let (dir, root, home, mut ws, _key) = setup_repo(&[
        ("base.py", "def base_val():\n    return 1\n"),
        ("dep.py", "def extra_val():\n    return 1\n"),
        ("other.py", "def unrelated():\n    return 1\n"),
    ]);
    let gate = root.join("node_modules");
    fs::create_dir_all(&gate).unwrap();
    let release = gate.join("dep_probe_release");

    ws.tests.behavioral_probes.push(BehavioralProbeConfig {
        id: "sum-limit".to_string(),
        kind: ProbeRunnerKind::Json,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import json, sys, time\nfrom pathlib import Path\nfrom base import base_val\nfrom dep import extra_val\nif extra_val() == 3:\n    while not Path('node_modules/dep_probe_release').exists():\n        time.sleep(0.02)\ns = base_val() + extra_val()\nok = s <= 5\nprint(json.dumps({'passed': ok, 'counterexample': None if ok else {'minimalInput': f'base={base_val()}, extra={extra_val()}', 'invariantViolated': 'base_val() + extra_val() <= 5'}}))\nsys.exit(0 if ok else 1)\n".to_string(),
        ],
        timeout_ms: Some(30_000),
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    });
    ws.persist_all().unwrap();

    let lens_a = dir.path().join("lens-a");
    let lens_b = dir.path().join("lens-b");
    open_lens(&ws, &lens_a);
    open_lens(&ws, &lens_b);

    fs::write(lens_b.join("dep.py"), "def extra_val():\n    return 3\n").unwrap();
    let root_b = root.clone();
    let home_b = home;
    let lens_b_path = lens_b.clone();
    let b_done = Arc::new(AtomicBool::new(false));
    let b_done_bg = Arc::clone(&b_done);
    let worker_b = std::thread::spawn(move || {
        let mut ws_b = KetWorkspaceServer::new_with_key_home(
            &root_b,
            None,
            McpProfile::Full,
            Some(home_b),
        )
        .unwrap()
        .with_unsafe_unsandboxed_witnesses(true);
        let rep =
            land_human_lens_detailed(&lens_b_path, &mut ws_b, "dev", "set extra_val=3").unwrap();
        b_done_bg.store(true, Ordering::SeqCst);
        rep
    });

    wait_for_probe_gate(&b_done);

    let reader = KetWorkspaceServer::open_for_review(root.clone(), None).unwrap();
    assert_eq!(reader.repo.frontier_id(), "F0");
    assert!(reader.finality.records.is_empty());
    assert!(reader.repo.graph.find_by_name("extra_val")[0]
        .body
        .contains("return 1"));

    fs::write(lens_a.join("base.py"), "def base_val():\n    return 3\n").unwrap();
    let land_a = land_human_lens_detailed(&lens_a, &mut ws, "dev", "set base_val=3").unwrap();
    assert!(land_a.ok, "concurrent base_val=3 must succeed: {land_a:?}");
    assert_eq!(land_a.frontier, "F1");
    assert_eq!(ws.finality.records["p_1_dev"].state, FinalityState::Settled);

    fs::write(&release, "go").unwrap();
    let land_b = worker_b.join().unwrap();
    assert!(
        !land_b.ok,
        "stale F0 verification (1+3<=5) must revalidate against F1 (3+3>5) and block publication: {land_b:?}"
    );
    assert_eq!(land_b.status, LensLandStatus::VerificationFailed);
    assert_eq!(land_b.frontier, "F1");
    assert!(
        fs::read_to_string(lens_b.join("dep.py"))
            .unwrap()
            .contains("return 3"),
        "blocked dependent edit must remain preserved in lens for recovery"
    );

    let after = KetWorkspaceServer::open_for_review(root, None).unwrap();
    assert_eq!(after.repo.frontier_id(), "F1");
    assert_eq!(after.log.entries.len(), 1);
    assert!(after.repo.graph.find_by_name("base_val")[0]
        .body
        .contains("return 3"));
    assert!(after.repo.graph.find_by_name("extra_val")[0]
        .body
        .contains("return 1"));

    fs::write(
        lens_b.join("dep.py"),
        "def extra_val():\n    return 2\n",
    )
    .unwrap();
    let retry_ok = land_human_lens_detailed(&lens_b, &mut ws, "dev", "fix extra_val=2").unwrap();
    assert!(retry_ok.ok, "fixed dependent edit must land cleanly: {retry_ok:?}");
    assert_eq!(retry_ok.frontier, "F2");
    let blocked_ids: Vec<String> = ws
        .load_blocked_landings()
        .into_iter()
        .map(|r| r.patch_id)
        .collect();
    assert_eq!(blocked_ids, vec!["p_2_dev"], "{blocked_ids:?}");
    assert_eq!(retry_ok.landed_patches, vec!["p_3_dev".to_string()]);
    assert!(!ws.finality.records.contains_key("p_2_dev"));
    assert_eq!(ws.finality.records["p_3_dev"].state, FinalityState::Settled);
}

#[test]
fn commit_revalidates_concurrent_compatible_retry_and_blocks_revoked_or_expired_authority() {
    let _trust = TrustEnvGuard::set(Some("1"));
    let (dir, root, home, mut ws, _op_key) = setup_repo(&[
        ("a.py", "def a():\n    return 1\n"),
        ("b.py", "def b():\n    return 1\n"),
    ]);
    let gate = root.join("node_modules");
    fs::create_dir_all(&gate).unwrap();
    let release = gate.join("retry_release");

    ws.tests.behavioral_probes.push(BehavioralProbeConfig {
        id: "gated-pass".to_string(),
        kind: ProbeRunnerKind::Command,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import time\nfrom pathlib import Path\nfrom a import a\nif a() == 2:\n    while not Path('node_modules/retry_release').exists():\n        time.sleep(0.02)\n".to_string(),
        ],
        timeout_ms: Some(30_000),
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    });

    let bob_key = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob_key.public_key_b64,
        CapabilityPolicy {
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let lens_a = dir.path().join("lens-a");
    let lens_b = dir.path().join("lens-b");
    open_lens(&ws, &lens_a);
    open_lens(&ws, &lens_b);
    fs::write(lens_a.join("a.py"), "def a():\n    return 2\n").unwrap();

    let root_a = root.clone();
    let home_a = home.clone();
    let lens_a_path = lens_a;
    let a_done = Arc::new(AtomicBool::new(false));
    let a_done_bg = Arc::clone(&a_done);
    let worker_a = std::thread::spawn(move || {
        let mut ws_a = KetWorkspaceServer::new_with_key_home(
            &root_a,
            None,
            McpProfile::Full,
            Some(home_a),
        )
        .unwrap()
        .with_unsafe_unsandboxed_witnesses(true);
        let rep = land_human_lens_detailed(&lens_a_path, &mut ws_a, "dev", "update a").unwrap();
        a_done_bg.store(true, Ordering::SeqCst);
        rep
    });

    wait_for_probe_gate(&a_done);
    fs::write(lens_b.join("b.py"), "def b():\n    return 2\n").unwrap();
    let land_b = land_human_lens_detailed(&lens_b, &mut ws, "dev", "concurrent b").unwrap();
    assert!(land_b.ok, "{land_b:?}");
    assert_eq!(land_b.frontier, "F1");

    fs::write(&release, "go").unwrap();
    let land_a = worker_a.join().unwrap();
    assert!(
        land_a.ok,
        "compatible concurrent edit must retry against F1 and land cleanly: {land_a:?}"
    );
    assert_eq!(land_a.frontier, "F2");

    ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap()
    .with_unsafe_unsandboxed_witnesses(true);
    let rev_release = gate.join("rev_release");
    ws.tests.behavioral_probes = vec![BehavioralProbeConfig {
        id: "rev-gate".to_string(),
        kind: ProbeRunnerKind::Command,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import time\nfrom pathlib import Path\nfrom a import a\nif a() == 3:\n    while not Path('node_modules/rev_release').exists():\n        time.sleep(0.02)\n".to_string(),
        ],
        timeout_ms: Some(30_000),
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    }];
    ws.persist_all().unwrap();

    let lens_bob = dir.path().join("lens-bob");
    open_lens(&ws, &lens_bob);
    fs::write(lens_bob.join("a.py"), "def a():\n    return 3\n").unwrap();
    let root_bob = root.clone();
    let home_bob = home.clone();
    let lens_bob_path = lens_bob;
    let bob_signer = bob_key.clone();
    let bob_done = Arc::new(AtomicBool::new(false));
    let bob_done_bg = Arc::clone(&bob_done);
    let bob_thread = std::thread::spawn(move || {
        let mut ws_bob = KetWorkspaceServer::new_with_key_home(
            &root_bob,
            None,
            McpProfile::Full,
            Some(home_bob),
        )
        .unwrap()
        .with_unsafe_unsandboxed_witnesses(true);
        let res = land_human_lens_with_options(
            &lens_bob_path,
            &mut ws_bob,
            "bob",
            "bob revoked during verify",
            None,
            &LensLandOptions {
                signer: Some(bob_signer),
                ..LensLandOptions::default()
            },
        );
        bob_done_bg.store(true, Ordering::SeqCst);
        res
    });

    wait_for_probe_gate(&bob_done);
    ws.revoke_actor("bob").unwrap();
    ws.persist_all().unwrap();
    fs::write(&rev_release, "go").unwrap();

    let bob_res = bob_thread.join().unwrap();
    assert!(
        bob_res.is_err(),
        "actor revoked during verification must be blocked at commit revalidation: {bob_res:?}"
    );
    let err_msg = bob_res.unwrap_err();
    assert!(
        err_msg.contains("revoked"),
        "expected revocation error, got: {err_msg}"
    );

    let carol_key = ActorKeyPair::generate("carol").unwrap();
    let ca = ws.local_signer().unwrap();
    let short_cert = ws
        .issue_cert_by(
            &ca,
            None,
            &carol_key.public_only(),
            2,
            vec!["*".into()],
            CertScope {
                allowed_tracks: vec!["dev".into()],
                can_land_lens: true,
                ..CertScope::default()
            },
        )
        .unwrap();
    let exp_release = gate.join("exp_release");
    ws.tests.behavioral_probes = vec![BehavioralProbeConfig {
        id: "exp-gate".to_string(),
        kind: ProbeRunnerKind::Command,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import time\nfrom pathlib import Path\nfrom a import a\nif a() == 4:\n    while not Path('node_modules/exp_release').exists():\n        time.sleep(0.02)\n".to_string(),
        ],
        timeout_ms: Some(30_000),
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    }];
    ws.persist_all().unwrap();

    let lens_carol = dir.path().join("lens-carol");
    open_lens(&ws, &lens_carol);
    fs::write(lens_carol.join("a.py"), "def a():\n    return 4\n").unwrap();
    let root_carol = root.clone();
    let home_carol = home;
    let lens_carol_path = lens_carol;
    let carol_done = Arc::new(AtomicBool::new(false));
    let carol_done_bg = Arc::clone(&carol_done);
    let carol_thread = std::thread::spawn(move || {
        let mut ws_carol = KetWorkspaceServer::new_with_key_home(
            &root_carol,
            None,
            McpProfile::Full,
            Some(home_carol),
        )
        .unwrap()
        .with_unsafe_unsandboxed_witnesses(true);
        let res = land_human_lens_with_options(
            &lens_carol_path,
            &mut ws_carol,
            "carol",
            "carol expired during verify",
            None,
            &LensLandOptions {
                signer: Some(carol_key),
                cert: Some(short_cert),
                ..LensLandOptions::default()
            },
        );
        carol_done_bg.store(true, Ordering::SeqCst);
        res
    });

    wait_for_probe_gate(&carol_done);
    std::thread::sleep(Duration::from_secs(3));
    fs::write(&exp_release, "go").unwrap();
    let carol_res = carol_thread.join().unwrap();
    assert!(
        carol_res.is_err(),
        "certificate expiring during verification must be blocked at commit revalidation: {carol_res:?}"
    );
    let cert_err = carol_res.unwrap_err();
    assert!(
        cert_err.contains("Certificate rejected") || cert_err.contains("expired"),
        "expected expired certificate error, got: {cert_err}"
    );

    let after = KetWorkspaceServer::open_for_review(root, None).unwrap();
    assert_eq!(after.repo.frontier_id(), "F2");
    assert_eq!(after.log.entries.len(), 2);
}

#[test]
fn resolves_legacy_tentative_records_safely_on_upgrade_and_retains_security_excision() {
    let (_dir, root, home, mut ws, key) = setup_repo(&[
        ("good.py", "def good():\n    return 1\n"),
        ("bad.py", "def bad():\n    return 1\n"),
        ("indep.py", "def indep():\n    return 1\n"),
    ]);

    let r1 = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "good::good", "code": "def good():\n    return 2\n"}),
        &key,
    );
    assert_eq!(r1["ok"], true, "{r1}");
    let r2 = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "bad::bad", "code": "def bad():\n    return 0\n"}),
        &key,
    );
    assert_eq!(r2["ok"], true, "{r2}");
    let r3 = signed_mcp_land(
        &mut ws,
        json!({"actorId": "dev", "symbol": "indep::indep", "code": "def indep():\n    return 9\n"}),
        &key,
    );
    assert_eq!(r3["ok"], true, "{r3}");

    ws.finality.mark_tentative("p_2_dev");
    ws.finality.mark_tentative("p_3_dev");
    ws.tests.behavioral_probes.push(BehavioralProbeConfig {
        id: "legacy-check".to_string(),
        kind: ProbeRunnerKind::Json,
        command: vec![
            python_bin().to_string(),
            "-c".to_string(),
            "import json, sys; from bad import bad; ok = bad() > 0; print(json.dumps({'passed': ok, 'counterexample': None if ok else {'minimalInput': 'bad() == 0', 'invariantViolated': 'bad() > 0'}})); sys.exit(0 if ok else 1)".to_string(),
        ],
        run_as_background_probe: true,
        ..BehavioralProbeConfig::default()
    });
    ws.persist_all().unwrap();
    drop(ws);

    {
        let _untrusted = TrustEnvGuard::set(Some("0"));
        let mut untrusted_ws = KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Full,
            Some(home.clone()),
        )
        .unwrap()
        .with_unsafe_unsandboxed_witnesses(true);
        assert_eq!(
            untrusted_ws.finality.records["p_2_dev"].state,
            FinalityState::Tentative,
            "untrusted upgrade open must never silently settle legacy tentative records"
        );
        let blocked_land = untrusted_ws.call_tool(
            "ket_land",
            &json!({"actorId": "dev", "symbol": "good::good", "code": "def good():\n    return 5\n"}),
        );
        assert!(
            blocked_land.is_err(),
            "new local landings must be blocked while unresolved legacy tentative records exist: {blocked_land:?}"
        );
    }

    {
        let _trust = TrustEnvGuard::set(Some("1"));
        let mut upgraded = KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Full,
            Some(home.clone()),
        )
        .unwrap()
        .with_unsafe_unsandboxed_witnesses(true);
        assert!(
            upgraded.unresolved_legacy_tentative_ids().is_empty(),
            "trusted upgrade open must synchronously resolve legacy tentative records"
        );
        assert_eq!(
            upgraded.finality.records["p_1_dev"].state,
            FinalityState::Settled
        );
        assert_eq!(
            upgraded.finality.records["p_2_dev"].state,
            FinalityState::RolledBack
        );
        assert!(upgraded.finality.records["p_2_dev"].counterexample.is_some());
        assert_eq!(
            upgraded.finality.records["p_3_dev"].state,
            FinalityState::Settled
        );
        assert!(upgraded.repo.graph.find_by_name("bad")[0]
            .body
            .contains("return 1"));
        assert!(upgraded.repo.graph.find_by_name("indep")[0]
            .body
            .contains("return 9"));

        let fsck = ket_daemon::workspace::maintenance::fsck(&root, false, None).unwrap();
        assert!(fsck.starts_with("OK."), "{fsck}");

        let mallory = ActorKeyPair::generate("mallory").unwrap();
        upgraded.register_public_key_agent(
            "mallory",
            &mallory.public_key_b64,
            CapabilityPolicy::default(),
        );
        upgraded.tests.behavioral_probes.clear();
        upgraded.persist_all().unwrap();
        let bad_actor_land = signed_mcp_land(
            &mut upgraded,
            json!({
                "actorId": "mallory",
                "symbol": "bad::bad",
                "code": "def bad():\n    return 666\n"
            }),
            &mallory,
        );
        assert_eq!(bad_actor_land["ok"], true, "{bad_actor_land}");
        let bad_pid = bad_actor_land["patchId"].as_str().unwrap().to_string();
        assert_eq!(
            upgraded.finality.records[&bad_pid].state,
            FinalityState::Settled
        );

        let excise_prep = upgraded
            .call_tool(
                "ket_excise_actor",
                &json!({
                    "requesterId": "dev",
                    "actorId": "mallory",
                    "prepareOnly": true
                }),
            )
            .unwrap();
        assert_eq!(excise_prep["ok"], true, "{excise_prep}");
        let excise_nonce = excise_prep["nonce"].as_str().unwrap().to_string();
        let excise_ts = excise_prep["timestamp"].as_u64().unwrap();
        let excise_payload = base64::engine::general_purpose::STANDARD
            .decode(excise_prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        let excise_sig = key.sign_bytes(&excise_payload).unwrap();
        let excise_res = upgraded
            .call_tool(
                "ket_excise_actor",
                &json!({
                    "requesterId": "dev",
                    "actorId": "mallory",
                    "nonce": excise_nonce,
                    "timestamp": excise_ts,
                    "requesterSignature": excise_sig
                }),
            )
            .unwrap();
        assert_eq!(excise_res["ok"], true, "{excise_res}");
        assert_eq!(
            upgraded.finality.records[&bad_pid].state,
            FinalityState::Excised
        );
        assert!(upgraded.repo.graph.find_by_name("bad")[0]
            .body
            .contains("return 1"));
        assert!(upgraded.repo.graph.find_by_name("good")[0]
            .body
            .contains("return 2"));
        assert!(upgraded.repo.graph.find_by_name("indep")[0]
            .body
            .contains("return 9"));

        let mut no_probe_legacy = upgraded;
        let p_after = signed_mcp_land(
            &mut no_probe_legacy,
            json!({"actorId": "dev", "symbol": "bad::bad", "code": "def bad():\n    return 7\n"}),
            &key,
        );
        assert_eq!(p_after["ok"], true, "{p_after}");
        let pid_after = p_after["patchId"].as_str().unwrap().to_string();
        no_probe_legacy.finality.mark_tentative(&pid_after);
        no_probe_legacy.persist_all().unwrap();
        drop(no_probe_legacy);

        let settled_on_upgrade = KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Full,
            Some(home),
        )
        .unwrap();
        assert_eq!(
            settled_on_upgrade.finality.records[&pid_after].state,
            FinalityState::Settled
        );
        let _ = BTreeMap::<String, String>::new();
    }
}
