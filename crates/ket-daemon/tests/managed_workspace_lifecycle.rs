//! Deterministic controllable-clock integration tests for Issue #351:
//! Release inactive managed workspaces and resume safely on demand.

use ket_core::{WorkspaceCacheBudgets, DEFAULT_EVENT_REPLAY_CAPACITY};
use ket_crypto::{sign_patch, ActorKeyPair};
use ket_daemon::{
    acquire_upload_lease, init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, LifecycleClock,
    ManualClock, McpProfile, WorkspaceLifecyclePolicy, WorkspaceResidencyState, WorkspaceWakeHook,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn rpc_call(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> (u16, Value) {
    let mut resp = http_agent()
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        }))
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_json::<Value>().unwrap_or(Value::Null);
    (status, body)
}

fn rpc_tool_payload(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> Value {
    let (status, resp) = rpc_call(daemon, name, arguments);
    assert_eq!(status, 200, "unexpected HTTP status for {name}: {resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("expected JSON-RPC text payload");
    serde_json::from_str(text).expect("parse tool payload JSON")
}

fn get_metrics_json(daemon: &KetHttpDaemon) -> Value {
    let mut resp = http_agent()
        .get(format!("{}/api/metrics", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    resp.body_mut().read_json::<Value>().unwrap()
}

fn get_metrics_prometheus(daemon: &KetHttpDaemon) -> String {
    let mut resp = http_agent()
        .get(format!("{}/api/metrics?format=prometheus", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    resp.body_mut().read_to_string().unwrap()
}

fn ping(daemon: &KetHttpDaemon) -> u16 {
    http_agent()
        .get(format!("{}/api/daemon/ping", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .status()
        .as_u16()
}

fn post_stop(daemon: &KetHttpDaemon) -> u16 {
    http_agent()
        .post(format!("{}/api/daemon/stop", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_empty()
        .unwrap()
        .status()
        .as_u16()
}

fn open_events_stream(daemon: &KetHttpDaemon) -> BufReader<TcpStream> {
    let host = daemon
        .addr
        .strip_prefix("http://")
        .expect("loopback http url");
    let mut stream = TcpStream::connect(host).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET /events HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\n\r\n",
        daemon.token()
    )
    .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("200 OK"), "unexpected SSE status: {line}");
    reader
}

fn setup_python_repo(dir: &Path) -> ActorKeyPair {
    fs::write(
        dir.join("app.py"),
        "def compute(x):\n    return x + 1\n\ndef helper(y):\n    return y * 2\n",
    )
    .unwrap();
    let (_, _, signer) = init_ket_workspace_in(dir, "alice", None).unwrap();
    signer
}

fn signed_land_local(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

const fn test_policy(unload_secs: u64, exit_secs: u64, pressure_secs: u64) -> WorkspaceLifecyclePolicy {
    WorkspaceLifecyclePolicy {
        foreground: false,
        idle_unload_after: Duration::from_secs(unload_secs),
        idle_exit_after: Duration::from_secs(exit_secs),
        pressure_unload_after: Duration::from_secs(pressure_secs),
        pressure_utilization_threshold: 0.85,
        pressure_live_bytes_threshold: None,
        min_residency_after_wake: Duration::from_secs(5),
        thrash_window: Duration::from_secs(60),
        max_unload_backoff: Duration::from_secs(240),
        mcp_session_grace: Duration::from_secs(10),
    }
}

#[test]
fn policy_env_parsing_and_defaults_are_safe() {
    let default_policy = WorkspaceLifecyclePolicy::managed_default();
    assert!(!default_policy.foreground);
    assert_eq!(default_policy.idle_unload_after, Duration::from_secs(60));
    assert_eq!(default_policy.idle_exit_after, Duration::from_mins(20));
    assert_eq!(default_policy.pressure_unload_after, Duration::from_secs(10));
    assert!(default_policy.unload_enabled());
    assert!(default_policy.exit_enabled());

    let parsed = WorkspaceLifecyclePolicy::from_env_with(|key| match key {
        "KET_DAEMON_WORKSPACE_UNLOAD_SECS" => Some("45".into()),
        "KET_DAEMON_IDLE_TIMEOUT_SECS" => Some("900".into()),
        "KET_DAEMON_PRESSURE_IDLE_SECS" => Some("7".into()),
        "KET_DAEMON_PRESSURE_UTILIZATION" => Some("0.75".into()),
        "KET_DAEMON_PRESSURE_LIVE_BYTES" => Some("32MiB".into()),
        "KET_DAEMON_MIN_RESIDENCY_SECS" => Some("12".into()),
        "KET_DAEMON_THRASH_WINDOW_SECS" => Some("90".into()),
        "KET_DAEMON_MAX_UNLOAD_BACKOFF_SECS" => Some("360".into()),
        "KET_DAEMON_MCP_SESSION_GRACE_SECS" => Some("20".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(parsed.idle_unload_after, Duration::from_secs(45));
    assert_eq!(parsed.idle_exit_after, Duration::from_mins(15));
    assert_eq!(parsed.pressure_unload_after, Duration::from_secs(7));
    assert!((parsed.pressure_utilization_threshold - 0.75).abs() < f64::EPSILON);
    assert_eq!(parsed.pressure_live_bytes_threshold, Some(32 * 1024 * 1024));
    assert_eq!(parsed.min_residency_after_wake, Duration::from_secs(12));
    assert_eq!(parsed.thrash_window, Duration::from_secs(90));
    assert_eq!(parsed.max_unload_backoff, Duration::from_secs(360));
    assert_eq!(parsed.mcp_session_grace, Duration::from_secs(20));

    assert!(WorkspaceLifecyclePolicy::from_env_with(|k| {
        (k == "KET_DAEMON_PRESSURE_UTILIZATION").then(|| "1.5".into())
    })
    .is_err());
    assert!(WorkspaceLifecyclePolicy::from_env_with(|k| {
        (k == "KET_DAEMON_WORKSPACE_UNLOAD_SECS").then(|| "invalid".into())
    })
    .is_err());
}

#[test]
fn idle_and_pressure_unload_probe_metrics_without_waking_and_avoid_thrashing() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let mut policy = test_policy(60, 600, 10);
    policy.pressure_live_bytes_threshold = Some(1);

    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
    )
    .unwrap();

    let status = rpc_tool_payload(&daemon, "ket_status", &json!({}));
    assert_eq!(status["frontier"], "F0");

    clock.advance(Duration::from_secs(9));
    let before = daemon.poll_lifecycle();
    assert!(!before.unloaded);
    assert_eq!(before.state, WorkspaceResidencyState::Active);

    clock.advance(Duration::from_secs(1));
    let at_pressure = daemon.poll_lifecycle();
    assert!(at_pressure.unloaded);
    assert_eq!(at_pressure.state, WorkspaceResidencyState::Dormant);
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    assert_eq!(ping(&daemon), 204);
    let metrics = get_metrics_json(&daemon);
    assert!(metrics["memoryAttribution"].is_null());
    assert_eq!(metrics["workspaceLifecycle"]["state"], "dormant");
    assert_eq!(metrics["workspaceLifecycle"]["unloadCount"], 1);
    assert_eq!(
        metrics["workspaceLifecycle"]["lastUnloadReason"],
        "memory_pressure"
    );
    let prom = get_metrics_prometheus(&daemon);
    assert!(prom.contains("ket_workspace_resident 0"));
    assert!(prom.contains("ket_workspace_unloads_total 1"));
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    clock.advance(Duration::from_secs(15));
    let woke_status = rpc_tool_payload(&daemon, "ket_status", &json!({}));
    assert_eq!(woke_status["frontier"], "F0");
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);
    let report = daemon.lifecycle_report();
    assert_eq!(report.wake_count, 1);
    assert_eq!(report.backoff_level, 1);
    assert_eq!(report.backoff_multiplier, 2);

    clock.advance(Duration::from_secs(15));
    let during_backoff = daemon.poll_lifecycle();
    assert!(!during_backoff.unloaded);
    assert_eq!(during_backoff.state, WorkspaceResidencyState::Active);

    clock.advance(Duration::from_secs(5));
    let after_backed_off_threshold = daemon.poll_lifecycle();
    assert!(after_backed_off_threshold.unloaded);
    assert_eq!(
        after_backed_off_threshold.state,
        WorkspaceResidencyState::Dormant
    );

    clock.advance(Duration::from_secs(120));
    let _ = rpc_tool_payload(&daemon, "ket_status", &json!({}));
    assert_eq!(daemon.lifecycle_report().backoff_level, 0);

    clock.advance(Duration::from_secs(3));
    let in_min_residency = daemon.poll_lifecycle();
    assert!(!in_min_residency.unloaded);
    assert!(in_min_residency
        .blocked_reasons
        .contains(&"min_residency".to_owned()));

    daemon.stop();
}

#[test]
fn pressure_signal_integrates_with_349_tight_cache_budget() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let mut policy = test_policy(300, 1200, 8);
    policy.pressure_utilization_threshold = 0.01;
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut budgets = WorkspaceCacheBudgets::from_total_memory_bytes(16 * 1024);
    budgets.snapshot_view_bytes = 4 * 1024;
    ws.set_cache_budgets(budgets);

    let mut daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
    )
    .unwrap();

    let search = rpc_tool_payload(&daemon, "ket_search", &json!({ "query": "compute", "limit": 5 }));
    assert_eq!(search["ok"], true);
    let _ = rpc_tool_payload(&daemon, "ket_status", &json!({}));

    let metrics = get_metrics_json(&daemon);
    assert_eq!(
        metrics["workspaceLifecycle"]["pressure"]["underPressure"],
        true,
        "expected pressure signal under tight #349 budget: {metrics}"
    );

    clock.advance(Duration::from_secs(8));
    let eval = daemon.poll_lifecycle();
    assert!(eval.unloaded);
    assert_eq!(
        daemon.lifecycle_report().last_unload_reason.as_deref(),
        Some("memory_pressure")
    );

    daemon.stop();
}

#[test]
fn concurrent_wakeups_coalesce_into_single_load() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = test_policy(10, 600, 0);
    let wake_calls = Arc::new(AtomicUsize::new(0));
    let wake_entered = Arc::new(Barrier::new(2));
    let release_wake = Arc::new(Barrier::new(2));

    let calls_hook = Arc::clone(&wake_calls);
    let entered_hook = Arc::clone(&wake_entered);
    let release_hook = Arc::clone(&release_wake);
    let hook: WorkspaceWakeHook = Arc::new(move |src, store, profile| {
        calls_hook.fetch_add(1, Ordering::SeqCst);
        entered_hook.wait();
        release_hook.wait();
        KetWorkspaceServer::new(src, Some(store.to_path_buf()), profile)
    });

    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut daemon = KetHttpDaemon::start_with_lifecycle_and_wake_hook(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
        Some(hook),
    )
    .unwrap();

    clock.advance(Duration::from_secs(15));
    assert!(daemon.poll_lifecycle().unloaded);
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    let addr = daemon.addr.clone();
    let token = daemon.token().to_owned();
    let start_barrier = Arc::new(Barrier::new(6));
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let addr = addr.clone();
            let token = token.clone();
            let barrier = Arc::clone(&start_barrier);
            thread::spawn(move || {
                barrier.wait();
                let mut resp = http_agent()
                    .post(format!("{addr}/rpc"))
                    .header("Authorization", format!("Bearer {token}"))
                    .send_json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": "ket_status", "arguments": {} }
                    }))
                    .unwrap();
                assert_eq!(resp.status().as_u16(), 200);
                let body: Value = resp.body_mut().read_json().unwrap();
                let payload: Value =
                    serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap())
                        .unwrap();
                assert_eq!(payload["frontier"], "F0");
            })
        })
        .collect();

    wake_entered.wait();
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Waking);
    release_wake.wait();

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(wake_calls.load(Ordering::SeqCst), 1);
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);
    assert_eq!(daemon.lifecycle_report().wake_count, 1);

    daemon.stop();
}

#[test]
fn failed_wake_returns_clean_error_stays_dormant_and_recovers_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = test_policy(10, 600, 0);
    let fail_wake = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicUsize::new(0));

    let fail_hook = Arc::clone(&fail_wake);
    let attempts_hook = Arc::clone(&attempts);
    let hook: WorkspaceWakeHook = Arc::new(move |src, store, profile| {
        let n = attempts_hook.fetch_add(1, Ordering::SeqCst) + 1;
        if fail_hook.load(Ordering::SeqCst) {
            return Err(format!("simulated wake failure #{n}"));
        }
        KetWorkspaceServer::new(src, Some(store.to_path_buf()), profile)
    });

    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut daemon = KetHttpDaemon::start_with_lifecycle_and_wake_hook(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
        Some(hook),
    )
    .unwrap();

    clock.advance(Duration::from_secs(15));
    assert!(daemon.poll_lifecycle().unloaded);

    let (status1, _) = rpc_call(&daemon, "ket_status", &json!({}));
    assert_eq!(status1, 500);
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);
    assert_eq!(daemon.lifecycle_report().failed_wake_count, 1);
    assert!(daemon
        .lifecycle_report()
        .last_wake_error
        .as_deref()
        .unwrap_or_default()
        .contains("simulated wake failure #1"));

    let (status2, _) = rpc_call(&daemon, "ket_status", &json!({}));
    assert_eq!(status2, 500);
    assert_eq!(daemon.lifecycle_report().failed_wake_count, 2);

    fail_wake.store(false, Ordering::SeqCst);
    let recovered = rpc_tool_payload(&daemon, "ket_status", &json!({}));
    assert_eq!(recovered["frontier"], "F0");
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);
    assert_eq!(daemon.lifecycle_report().wake_count, 1);
    assert_eq!(daemon.lifecycle_report().last_wake_error, None);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    daemon.stop();
}

#[test]
fn authorization_changes_while_dormant_are_enforced_immediately_on_wake() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    {
        let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
        ws.ensure_agent("bob").unwrap();
        ws.policies
            .insert("bob".to_owned(), ket_crypto::CapabilityPolicy::operator_full());
        ws.persist_all().unwrap();
    }

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = test_policy(10, 600, 0);
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
    )
    .unwrap();

    let allowed = rpc_tool_payload(&daemon, "ket_status", &json!({ "actorId": "bob" }));
    assert_eq!(allowed["ok"], true);

    clock.advance(Duration::from_secs(15));
    assert!(daemon.poll_lifecycle().unloaded);
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    {
        let mut admin = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
        admin.revoke_actor("bob").unwrap();
        admin.persist_all().unwrap();
    }

    let denied = rpc_tool_payload(&daemon, "ket_status", &json!({ "actorId": "bob" }));
    assert_eq!(denied["status"], "security_rejected");
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);

    daemon.stop();
}

#[test]
fn stale_checkpoint_while_dormant_replays_cleanly_without_losing_committed_state() {
    let dir = tempfile::tempdir().unwrap();
    let signer = setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = test_policy(10, 600, 0);
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
    )
    .unwrap();

    let before = rpc_tool_payload(&daemon, "ket_status", &json!({}));
    assert_eq!(before["frontier"], "F0");

    let latest_cp_path = dir.path().join(".ket/checkpoints/latest.json");
    let stale_cp_bytes = fs::read(&latest_cp_path).ok();

    clock.advance(Duration::from_secs(15));
    assert!(daemon.poll_lifecycle().unloaded);

    {
        let mut ext = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
        let edit_res = signed_land_local(
            &mut ext,
            json!({
                "actorId": "alice",
                "baseFrontier": "F0",
                "symbol": "app::compute",
                "code": "def compute(x):\n    return x + 42\n",
                "intent": "external commit while dormant"
            }),
            &signer,
        );
        assert_eq!(edit_res["ok"], true, "external edit failed: {edit_res}");
    }

    if let Some(stale) = stale_cp_bytes {
        fs::write(&latest_cp_path, stale).unwrap();
    } else {
        let _ = fs::remove_file(&latest_cp_path);
    }

    let after = rpc_tool_payload(&daemon, "ket_status", &json!({}));
    assert_eq!(after["frontier"], "F1");
    let read_res = rpc_tool_payload(
        &daemon,
        "ket_read",
        &json!({ "symbol": "app::compute", "includeContext": false }),
    );
    assert!(read_res["code"].as_str().unwrap().contains("x + 42"));

    daemon.stop();
}

#[test]
fn protects_active_sse_subscriptions_leases_mcp_subscriptions_and_pending_persistence() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = test_policy(10, 30, 0);
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let shared_ws = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::clone(&shared_ws),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
    )
    .unwrap();

    let sse = open_events_stream(&daemon);
    clock.advance(Duration::from_secs(40));
    let eval_sse = daemon.poll_lifecycle();
    assert!(!eval_sse.unloaded);
    assert!(!eval_sse.should_exit);
    assert!(!daemon.should_stop(Duration::from_secs(30)));
    assert!(eval_sse
        .blocked_reasons
        .contains(&"active_requests".to_owned()));
    drop(sse);
    for _ in 0..50 {
        if daemon.lifecycle_report().active_requests == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let advisory_path = dir.path().join(".ket/advisory.json");
    let expires_at = clock.now_unix_secs() + 100;
    fs::write(
        &advisory_path,
        serde_json::to_vec(&json!([{
            "path": "app.py",
            "holder": "alice",
            "expiresAt": expires_at,
        }]))
        .unwrap(),
    )
    .unwrap();
    clock.advance(Duration::from_secs(50));
    let eval_lease = daemon.poll_lifecycle();
    assert!(!eval_lease.unloaded);
    assert!(!eval_lease.should_exit);
    assert!(eval_lease
        .blocked_reasons
        .contains(&"active_advisory_leases".to_owned()));

    let (_upload_lease, upload_guard) = acquire_upload_lease(
        dir.path(),
        "alice",
        500,
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        Some(clock.now_unix_secs()),
    )
    .unwrap();
    clock.advance(Duration::from_secs(60));
    let eval_upload = daemon.poll_lifecycle();
    assert!(!eval_upload.unloaded);
    assert!(eval_upload
        .blocked_reasons
        .contains(&"active_upload_leases".to_owned()));
    upload_guard.release().unwrap();

    let mut init_resp = http_agent()
        .post(format!("{}/mcp", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }))
        .unwrap();
    assert_eq!(init_resp.status().as_u16(), 200);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let _ = init_resp.body_mut().read_to_string();

    let sub_resp = http_agent()
        .post(format!("{}/mcp", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("mcp-session-id", &session_id)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/subscribe",
            "params": { "uri": "ket://frontier" }
        }))
        .unwrap();
    assert_eq!(sub_resp.status().as_u16(), 200);

    clock.advance(Duration::from_secs(40));
    let eval_mcp_sub = daemon.poll_lifecycle();
    assert!(!eval_mcp_sub.unloaded);
    assert!(eval_mcp_sub
        .blocked_reasons
        .contains(&"protected_mcp_sessions".to_owned()));

    let unsub_resp = http_agent()
        .post(format!("{}/mcp", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("mcp-session-id", &session_id)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/unsubscribe",
            "params": { "uri": "ket://frontier" }
        }))
        .unwrap();
    assert_eq!(unsub_resp.status().as_u16(), 200);

    let tx_journal = dir.path().join(".ket/transaction.json");
    fs::write(&tx_journal, b"{}").unwrap();
    clock.advance(Duration::from_secs(40));
    let eval_tx = daemon.poll_lifecycle();
    assert!(!eval_tx.unloaded);
    assert!(eval_tx
        .blocked_reasons
        .contains(&"pending_transaction".to_owned()));
    fs::remove_file(&tx_journal).unwrap();

    let eval_clear = daemon.poll_lifecycle();
    assert!(eval_clear.unloaded);
    assert_eq!(eval_clear.state, WorkspaceResidencyState::Dormant);
    assert!(daemon.should_stop(Duration::from_secs(30)));

    let mut mcp_wake = http_agent()
        .post(format!("{}/mcp", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("mcp-session-id", &session_id)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "ket_status", "arguments": {} }
        }))
        .unwrap();
    assert_eq!(mcp_wake.status().as_u16(), 200);
    let body: Value = mcp_wake.body_mut().read_json().unwrap();
    assert!(body["result"]["content"][0]["text"].is_string());
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);

    daemon.stop();
}

#[test]
fn protects_in_flight_edit_and_shutdown_while_dormant_does_not_wake() {
    let dir = tempfile::tempdir().unwrap();
    let signer = setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = test_policy(10, 60, 0);
    let wake_calls = Arc::new(AtomicUsize::new(0));
    let wake_calls_hook = Arc::clone(&wake_calls);
    let hook: WorkspaceWakeHook = Arc::new(move |src, store, profile| {
        wake_calls_hook.fetch_add(1, Ordering::SeqCst);
        KetWorkspaceServer::new(src, Some(store.to_path_buf()), profile)
    });

    let edit_entered = Arc::new(Barrier::new(2));
    let edit_release = Arc::new(Barrier::new(2));
    let entered_v = Arc::clone(&edit_entered);
    let release_v = Arc::clone(&edit_release);
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.set_custom_verifier(Some(Arc::new(move |_, _| {
        entered_v.wait();
        release_v.wait();
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));

    let mut daemon = KetHttpDaemon::start_with_lifecycle_and_wake_hook(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        policy,
        clock.clone(),
        Some(hook),
    )
    .unwrap();

    let base_args = json!({
        "actorId": "alice",
        "baseFrontier": "F0",
        "symbol": "app::compute",
        "code": "def compute(x):\n    return x + 7\n",
        "intent": "protected in-flight edit"
    });
    let mut prep_args = base_args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = rpc_tool_payload(&daemon, "ket_land", &prep_args);
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, &signer).unwrap();
    let mut commit_args = base_args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);

    let addr = daemon.addr.clone();
    let token = daemon.token().to_owned();
    let edit_thread = thread::spawn(move || {
        let mut resp = http_agent()
            .post(format!("{addr}/rpc"))
            .header("Authorization", format!("Bearer {token}"))
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": commit_args
                }
            }))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.body_mut().read_json::<Value>().unwrap()
    });

    edit_entered.wait();
    clock.advance(Duration::from_secs(120));
    let during_edit = daemon.poll_lifecycle();
    assert!(!during_edit.unloaded);
    assert!(!during_edit.should_exit);
    assert!(during_edit
        .blocked_reasons
        .contains(&"active_writes".to_owned()));
    edit_release.wait();
    let edit_resp = edit_thread.join().unwrap();
    let payload: Value =
        serde_json::from_str(edit_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["ok"], true);

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let report = daemon.lifecycle_report();
        if report.active_requests == 0 && report.active_writes == 0 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{report:?}");
        thread::sleep(Duration::from_millis(5));
    }
    clock.advance(Duration::from_secs(15));
    loop {
        let evaluation = daemon.poll_lifecycle();
        if evaluation.unloaded || daemon.residency_state() == WorkspaceResidencyState::Dormant {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{evaluation:?}");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    assert_eq!(post_stop(&daemon), 204);
    assert_eq!(
        daemon.residency_state(),
        WorkspaceResidencyState::ShuttingDown
    );
    assert!(daemon.should_stop(Duration::from_secs(60)));
    assert_eq!(wake_calls.load(Ordering::SeqCst), 0);

    daemon.stop();
}

#[test]
fn explicit_foreground_policy_never_unloads_or_exits_on_idle_clock() {
    let dir = tempfile::tempdir().unwrap();
    setup_python_repo(dir.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let mut daemon = KetHttpDaemon::start_with_lifecycle(
        Arc::new(Mutex::new(ws)),
        0,
        None,
        DEFAULT_EVENT_REPLAY_CAPACITY,
        WorkspaceLifecyclePolicy::foreground_default(),
        clock.clone(),
    )
    .unwrap();

    clock.advance(Duration::from_hours(24));
    let eval = daemon.poll_lifecycle();
    assert!(!eval.unloaded);
    assert!(!eval.should_exit);
    assert_eq!(eval.state, WorkspaceResidencyState::Active);
    assert!(!daemon.should_stop(Duration::from_secs(1)));

    let report = daemon.lifecycle_report();
    assert!(report.foreground);
    assert_eq!(report.unload_count, 0);

    assert_eq!(post_stop(&daemon), 204);
    assert!(daemon.should_stop(Duration::from_secs(1)));
    daemon.stop();
}
