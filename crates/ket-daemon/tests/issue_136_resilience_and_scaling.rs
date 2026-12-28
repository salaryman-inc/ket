//! End-to-end integration tests for GitHub Issue #136:
//! - Bounded `metrics.jsonl` rotation & `O(1)` suffix journaling
//! - Out-of-lock verification with concurrent reads/queries and optimistic re-validation
//! - Stale filesystem remote `LOCK` reclamation
//! - Signed post-excision sync across peers (and fail-closed tampering checks)
//! - Durable transactional webhook outbox (no pre-commit firing, durable retry & dead-lettering)
//! - SHA-512 CNSA 2.0 graph Merkle root & SLSA provenance consistency

use ket_core::{CausalPatch, VerificationResult, VerificationTimings};
use ket_crypto::{
    persistence::WorkspaceLock, schema, sign_patch, verify_slsa_provenance_bundle, ActorKeyPair,
    CapabilityPolicy,
};
use ket_daemon::remote::{self, RemoteLockInfo, SyncHead, SyncInventory};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    generate_action_nonce, init_ket_workspace_in, sign_rpc_action, KetHttpDaemon,
    KetWorkspaceServer, McpProfile, ReadOnlyWorkspaceSnapshot, WebhookConfig, WebhookOutboxStatus,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed: {prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut patch, signer).unwrap();
    let mut submit_args = args;
    submit_args["clientSignature"] = json!(patch.signature.unwrap());
    ws.call_tool("ket_land", &submit_args).unwrap()
}

fn signed_rpc_call(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    signer: &ActorKeyPair,
    target: &Value,
    mut args: Value,
    sig_field: &str,
) -> Value {
    let nonce = generate_action_nonce().unwrap();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sig = sign_rpc_action(
        tool,
        &ws.workspace_id(),
        &ws.repo.frontier_id(),
        signer,
        target,
        &nonce,
        ts,
    )
    .unwrap();
    args["nonce"] = json!(nonce);
    args["timestamp"] = json!(ts);
    args[sig_field] = json!(sig);
    ws.call_tool(tool, &args).unwrap()
}

fn signed_excise(
    ws: &mut KetWorkspaceServer,
    bad_actor: &str,
    requester: &ActorKeyPair,
) -> Value {
    signed_rpc_call(
        ws,
        "ket_excise_actor",
        requester,
        &json!({ "actorId": bad_actor }),
        json!({
            "actorId": bad_actor,
            "requesterId": requester.actor_id,
        }),
        "requesterSignature",
    )
}

fn unwrap_rpc_payload(v: Value) -> Value {
    if let Some(text) = v.pointer("/result/content/0/text").and_then(Value::as_str) {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            return parsed;
        }
    }
    v
}

fn http_rpc(daemon: &KetHttpDaemon, id: u64, name: &str, arguments: &Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    let resp = ureq::post(&format!("{}/rpc", daemon.addr))
        .header("Authorization", &format!("Bearer {}", daemon.token()))
        .send_json(&body)
        .unwrap();
    let v: Value = resp.into_body().read_json().unwrap();
    unwrap_rpc_payload(v)
}

fn http_post_json(daemon: &KetHttpDaemon, path: &str, body: &Value) -> Value {
    let resp = ureq::post(&format!("{}{path}", daemon.addr))
        .header("Authorization", &format!("Bearer {}", daemon.token()))
        .send_json(body)
        .unwrap();
    resp.into_body().read_json().unwrap()
}

fn signed_http_land(daemon: &KetHttpDaemon, id: u64, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prep = http_rpc(daemon, id, "ket_land", &prep_args);
    assert_eq!(prep["ok"], true, "http prepareOnly failed: {prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut patch, signer).unwrap();
    let mut submit_args = args;
    submit_args["clientSignature"] = json!(patch.signature.unwrap());
    http_rpc(daemon, id + 1, "ket_land", &submit_args)
}

fn copy_dir_py(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, dst.join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn metrics_jsonl_rotation_bounds_events_and_bytes_across_commits_and_restart() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    fs::write(src.path().join("m.py"), "def f():\n    return 0\n").unwrap();

    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    ws.set_metrics_limits(8, 1200);

    let agent = ActorKeyPair::generate("agent-metrics").unwrap();
    ws.register_public_key_agent(
        "agent-metrics",
        &agent.public_key_b64,
        CapabilityPolicy::default(),
    );

    for i in 1..=12 {
        let res = signed_land(
            &mut ws,
            json!({
                "actorId": "agent-metrics",
                "module": "m",
                "symbol": "f",
                "intent": format!("step {i}"),
                "code": format!("def f():\n    return {i}\n")
            }),
            &agent,
        );
        assert_eq!(res["ok"], true, "step {i} failed: {res}");
    }

    let metrics_path = store.path().join(".ket").join("metrics.jsonl");
    let raw = fs::read_to_string(&metrics_path).unwrap();
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() <= 8,
        "expected bounded metrics events <= 8, got {}",
        lines.len()
    );
    assert!(
        raw.len() <= 1200,
        "expected bounded metrics bytes <= 1200, got {}",
        raw.len()
    );
    assert!(
        raw.contains("p_12_agent-metrics"),
        "most recent metric event must be retained after rotation: {raw}"
    );

    fsck(store.path(), false, None).unwrap();
    let reopened = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F12");
    assert_eq!(reopened.metrics.events.len(), lines.len());

    let ro = ReadOnlyWorkspaceSnapshot::load(store.path()).unwrap();
    assert_eq!(ro.frontier, "F12");
    assert_eq!(ro.merkle_root, reopened.repo.graph.merkle_root_hex());
}

#[test]
fn verification_runs_outside_workspace_mutex_and_file_lock_with_optimistic_revalidation() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    fs::write(
        src.path().join("m.py"),
        "def a():\n    return 1\n\ndef b():\n    return 2\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy {
            can_excise_actors: true,
            ..CapabilityPolicy::default()
        },
    );
    let workspace_id = ws.workspace_id();
    let frontier = ws.repo.frontier_id();
    ws.persist_all().unwrap();

    let verifier_calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let calls_clone = Arc::clone(&verifier_calls);
    let gate_clone = Arc::clone(&gate);
    let entered_clone = Arc::clone(&entered_tx);

    ws.set_custom_verifier(Some(Arc::new(move |graph, _witnesses| {
        calls_clone.fetch_add(1, Ordering::SeqCst);
        let pause = graph
            .nodes
            .values()
            .any(|n| n.name == "a" && n.body.contains("return 101"));
        if pause {
            let maybe_tx = entered_clone.lock().unwrap().take();
            if let Some(tx) = maybe_tx {
                let _ = tx.send(());
            }
            let (lock, cvar) = &*gate_clone;
            let (_guard, timeout) = cvar
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(30), |open| !*open)
                .unwrap();
            assert!(!timeout.timed_out(), "verifier gate was never released");
        }
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();

    let prep_a = http_rpc(
        &daemon,
        1,
        "ket_land",
        &json!({
            "actorId": "alice",
            "module": "m",
            "symbol": "a",
            "prepareOnly": true,
            "code": "def a():\n    return 101\n"
        }),
    );
    let mut patch_a: CausalPatch =
        serde_json::from_value(prep_a["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut patch_a, &alice).unwrap();
    let sig_a = patch_a.signature.unwrap();

    let addr = daemon.addr.clone();
    let token = daemon.token().to_string();
    let slow_handle = thread::spawn(move || {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "actorId": "alice",
                    "module": "m",
                    "symbol": "a",
                    "code": "def a():\n    return 101\n",
                    "clientSignature": sig_a
                }
            }
        });
        let resp = ureq::post(&format!("{addr}/rpc"))
            .header("Authorization", &format!("Bearer {token}"))
            .send_json(&body)
            .unwrap();
        let v: Value = resp.into_body().read_json().unwrap();
        unwrap_rpc_payload(v)
    });

    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("slow verifier should have been entered");

    let file_lock = WorkspaceLock::acquire(&store.path().join(".ket"))
        .expect(".ket/lock must NOT be held during verification");
    drop(file_lock);

    let nonce = generate_action_nonce().unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = sign_rpc_action(
        "ket_excise_actor",
        &workspace_id,
        &frontier,
        &reviewer,
        &json!({"actorId": "alice", "dryRun": true}),
        &nonce,
        timestamp,
    )
    .unwrap();
    let concurrent_query = http_post_json(
        &daemon,
        "/api/ui/taint-preview",
        &json!({
            "actorId": "alice",
            "requesterId": "reviewer",
            "nonce": nonce,
            "timestamp": timestamp,
            "signature": signature,
        }),
    );
    assert_eq!(concurrent_query["ok"], true, "{concurrent_query}");

    let concurrent_check = http_rpc(
        &daemon,
        3,
        "ket_check",
        &json!({
            "actorId": "bob",
            "module": "m",
            "symbol": "b",
            "code": "def b():\n    return 202\n"
        }),
    );
    assert_eq!(concurrent_check["ok"], true, "{concurrent_check}");

    let calls_before_release = verifier_calls.load(Ordering::SeqCst);
    {
        let (lock, cvar) = &*gate;
        let mut released = lock.lock().unwrap();
        *released = true;
        cvar.notify_all();
    }

    let land_a = slow_handle.join().unwrap();
    assert_eq!(land_a["ok"], true, "{land_a}");
    assert_eq!(land_a["frontier"], "F1");
    assert_eq!(
        verifier_calls.load(Ordering::SeqCst),
        calls_before_release,
        "optimistic commit should reuse PreverifiedResults without re-running verifier under lock"
    );

    let (stale_tx, stale_rx) = mpsc::channel::<()>();
    let stale_tx = Arc::new(Mutex::new(Some(stale_tx)));
    let stale_gate = Arc::new((Mutex::new(false), Condvar::new()));
    let stale_gate_clone = Arc::clone(&stale_gate);
    let stale_tx_clone = Arc::clone(&stale_tx);

    daemon.stop();

    let mut ws2 = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    ws2.set_custom_verifier(Some(Arc::new(move |graph, _witnesses| {
        let pause = graph
            .nodes
            .values()
            .any(|n| n.name == "a" && n.body.contains("return 303"));
        if pause {
            let maybe_tx = stale_tx_clone.lock().unwrap().take();
            if let Some(tx) = maybe_tx {
                let _ = tx.send(());
            }
            let (lock, cvar) = &*stale_gate_clone;
            let (_guard, timeout) = cvar
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(30), |open| !*open)
                .unwrap();
            assert!(!timeout.timed_out(), "verifier gate was never released");
        }
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let mut daemon2 = KetHttpDaemon::start(Arc::new(Mutex::new(ws2)), 0).unwrap();

    let prep_stale = http_rpc(
        &daemon2,
        10,
        "ket_land",
        &json!({
            "actorId": "alice",
            "module": "m",
            "symbol": "a",
            "prepareOnly": true,
            "code": "def a():\n    return 303\n"
        }),
    );
    let mut patch_stale: CausalPatch =
        serde_json::from_value(prep_stale["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut patch_stale, &alice).unwrap();
    let sig_stale = patch_stale.signature.unwrap();

    let addr2 = daemon2.addr.clone();
    let token2 = daemon2.token().to_string();
    let stale_handle = thread::spawn(move || {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "actorId": "alice",
                    "module": "m",
                    "symbol": "a",
                    "code": "def a():\n    return 303\n",
                    "clientSignature": sig_stale
                }
            }
        });
        let resp = ureq::post(&format!("{addr2}/rpc"))
            .header("Authorization", &format!("Bearer {token2}"))
            .send_json(&body)
            .unwrap();
        let v: Value = resp.into_body().read_json().unwrap();
        unwrap_rpc_payload(v)
    });

    stale_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("second slow verifier should have been entered");

    let concurrent_land_b = signed_http_land(
        &daemon2,
        20,
        json!({
            "actorId": "bob",
            "module": "m",
            "symbol": "b",
            "code": "def b():\n    return 404\n"
        }),
        &bob,
    );
    assert_eq!(concurrent_land_b["ok"], true, "{concurrent_land_b}");
    assert_eq!(concurrent_land_b["frontier"], "F2");

    {
        let (lock, cvar) = &*stale_gate;
        let mut released = lock.lock().unwrap();
        *released = true;
        cvar.notify_all();
    }

    let stale_outcome = stale_handle.join().unwrap();
    assert_eq!(
        stale_outcome["ok"], false,
        "stale patch signed for prior patch_counter must be rejected cleanly after concurrent commit: {stale_outcome}"
    );
    assert_eq!(stale_outcome["retryPreparation"], true, "{stale_outcome}");

    daemon2.stop();
}

#[test]
fn filesystem_remote_reclaims_stale_dead_pid_and_expired_lease_locks_without_clobbering_active_lock()
{
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let remote_dir = tempfile::tempdir().unwrap();
    fs::write(src.path().join("m.py"), "def f():\n    return 1\n").unwrap();

    let (_, _, alice) =
        init_ket_workspace_in(store.path(), "alice", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.persist_all().unwrap();

    let _ = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "module": "m",
            "symbol": "f",
            "code": "def f():\n    return 2\n"
        }),
        &alice,
    );

    let lock_path = remote_dir.path().join("LOCK");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let expired_lock = RemoteLockInfo {
        pid: 42_424,
        host: "other-crashed-host.invalid".to_string(),
        owner_id: "expired-owner".to_string(),
        acquired_at_unix: 1,
        heartbeat_at_unix: 1,
        lease_ttl_secs: 5,
    };
    fs::write(&lock_path, serde_json::to_vec(&expired_lock).unwrap()).unwrap();
    let t1 = remote::push(&ws, remote_dir.path()).unwrap();
    assert_eq!(t1.frontier, "F1");
    assert!(!lock_path.exists());

    let dead_pid = {
        let child = if cfg!(windows) {
            Command::new("cmd").args(["/C", "exit 0"]).spawn().unwrap()
        } else {
            Command::new("true").spawn().unwrap()
        };
        let pid = child.id();
        let _ = child.wait_with_output();
        pid
    };
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "localhost".to_string());

    let dead_pid_lock = RemoteLockInfo {
        pid: dead_pid,
        host: host.clone(),
        owner_id: "dead-local-pid-owner".to_string(),
        acquired_at_unix: now,
        heartbeat_at_unix: now,
        lease_ttl_secs: 3600,
    };
    fs::write(&lock_path, serde_json::to_vec(&dead_pid_lock).unwrap()).unwrap();
    let t2 = remote::push(&ws, remote_dir.path()).unwrap();
    assert_eq!(t2.frontier, "F1");
    assert!(!lock_path.exists());

    let active_lock = RemoteLockInfo {
        pid: std::process::id(),
        host,
        owner_id: "live-active-writer".to_string(),
        acquired_at_unix: now,
        heartbeat_at_unix: now,
        lease_ttl_secs: 3600,
    };
    fs::write(&lock_path, serde_json::to_vec(&active_lock).unwrap()).unwrap();
    let busy_err = remote::push(&ws, remote_dir.path()).unwrap_err();
    assert!(
        busy_err.contains("active lock") || busy_err.contains("LOCK"),
        "{busy_err}"
    );
    assert!(lock_path.exists());
}

#[test]
fn signed_post_excision_sync_converges_across_peers_while_unsigned_and_tampered_rewrites_fail_closed(
) {
    let src_a = tempfile::tempdir().unwrap();
    let store_a = tempfile::tempdir().unwrap();
    let home_a = tempfile::tempdir().unwrap();
    let src_b = tempfile::tempdir().unwrap();
    let store_b = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let remote_dir = tempfile::tempdir().unwrap();

    fs::write(
        src_a.path().join("m.py"),
        "def clean():\n    return 1\n\ndef suspect():\n    return 2\n",
    )
    .unwrap();
    copy_dir_py(src_a.path(), src_b.path());

    let (_, _, alice) =
        init_ket_workspace_in(store_a.path(), "alice-op", Some(home_a.path())).unwrap();
    let bob = ActorKeyPair::generate("bob-clean").unwrap();
    let mallory = ActorKeyPair::generate("mallory-bad").unwrap();

    let mut ws_a = KetWorkspaceServer::new_with_key_home(
        src_a.path(),
        Some(store_a.path().to_path_buf()),
        McpProfile::Full,
        Some(home_a.path().to_path_buf()),
    )
    .unwrap();
    ws_a.register_public_key_agent("bob-clean", &bob.public_key_b64, CapabilityPolicy::default());
    ws_a.register_public_key_agent(
        "mallory-bad",
        &mallory.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws_a.persist_all().unwrap();

    let mut ws_b = KetWorkspaceServer::new_with_key_home(
        src_b.path(),
        Some(store_b.path().to_path_buf()),
        McpProfile::Full,
        Some(home_b.path().to_path_buf()),
    )
    .unwrap();
    ws_b.register_human_public_key("alice-op", &alice.public_key_b64, CapabilityPolicy::default());
    ws_b.register_public_key_agent("bob-clean", &bob.public_key_b64, CapabilityPolicy::default());
    ws_b.register_public_key_agent(
        "mallory-bad",
        &mallory.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws_b.persist_all().unwrap();

    let r_bob = signed_land(
        &mut ws_a,
        json!({
            "actorId": "bob-clean",
            "module": "m",
            "symbol": "clean",
            "code": "def clean():\n    return 10\n"
        }),
        &bob,
    );
    assert_eq!(r_bob["ok"], true, "{r_bob}");

    let r_mal = signed_land(
        &mut ws_a,
        json!({
            "actorId": "mallory-bad",
            "module": "m",
            "symbol": "suspect",
            "code": "def suspect():\n    return 666\n"
        }),
        &mallory,
    );
    assert_eq!(r_mal["ok"], true, "{r_mal}");

    remote::push(&ws_a, remote_dir.path()).unwrap();
    remote::pull(&mut ws_b, remote_dir.path()).unwrap();
    assert_eq!(ws_b.repo.frontier_id(), "F2");
    assert_eq!(
        ws_b.repo.graph.merkle_root_hex(),
        ws_a.repo.graph.merkle_root_hex()
    );

    let excised = signed_excise(&mut ws_a, "mallory-bad", &alice);
    assert_eq!(excised["ok"], true, "{excised}");
    assert_eq!(ws_a.excision_records.len(), 1);
    assert_eq!(ws_a.repo.frontier_id(), "F1");

    let push_after_excise = remote::push(&ws_a, remote_dir.path()).unwrap();
    assert_eq!(push_after_excise.frontier, "F1");

    let pull_after_excise = remote::pull(&mut ws_b, remote_dir.path()).unwrap();
    assert_eq!(pull_after_excise.frontier, "F1");
    assert_eq!(
        ws_b.repo.graph.merkle_root_hex(),
        ws_a.repo.graph.merkle_root_hex()
    );
    assert_eq!(ws_b.excised_patch_ids, ws_a.excised_patch_ids);
    assert_eq!(ws_b.excision_records, ws_a.excision_records);
    let suspect_b = ws_b
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "suspect")
        .unwrap();
    assert!(suspect_b.body.contains("return 2"), "{}", suspect_b.body);
    let clean_b = ws_b
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "clean")
        .unwrap();
    assert!(clean_b.body.contains("return 10"), "{}", clean_b.body);

    let tampered_remote = tempfile::tempdir().unwrap();
    let src_c = tempfile::tempdir().unwrap();
    let store_c = tempfile::tempdir().unwrap();
    copy_dir_py(src_a.path(), src_c.path());
    let mut ws_c = KetWorkspaceServer::new(
        src_c.path(),
        Some(store_c.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    ws_c.register_human_public_key("alice-op", &alice.public_key_b64, CapabilityPolicy::default());
    ws_c.register_public_key_agent("bob-clean", &bob.public_key_b64, CapabilityPolicy::default());
    ws_c.register_public_key_agent(
        "mallory-bad",
        &mallory.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws_c.persist_all().unwrap();

    remote::push(&ws_a, tampered_remote.path()).unwrap();
    let head_bytes = fs::read(tampered_remote.path().join("HEAD")).unwrap();
    let head: SyncHead = serde_json::from_slice(&head_bytes).unwrap();
    let inv_path = tampered_remote
        .path()
        .join("objects")
        .join(&head.manifest[..2])
        .join(format!("{}.json", head.manifest));
    let mut inv: SyncInventory = serde_json::from_slice(&fs::read(&inv_path).unwrap()).unwrap();
    inv.excision_records[0]
        .excised_patch_ids
        .insert(r_bob["patchId"].as_str().unwrap().to_string());
    let new_inv_bytes = serde_json::to_vec(&inv).unwrap();
    let new_manifest = hex::encode(Sha384::digest(&new_inv_bytes));
    let new_inv_path = tampered_remote
        .path()
        .join("objects")
        .join(&new_manifest[..2])
        .join(format!("{new_manifest}.json"));
    fs::create_dir_all(new_inv_path.parent().unwrap()).unwrap();
    fs::write(&new_inv_path, &new_inv_bytes).unwrap();
    let new_sig = alice
        .sign_bytes(format!("ket-sync-v1:{new_manifest}").as_bytes())
        .unwrap();
    let new_head = SyncHead {
        manifest: new_manifest,
        signer: alice.actor_id.clone(),
        signature: new_sig,
    };
    fs::write(
        tampered_remote.path().join("HEAD"),
        serde_json::to_vec(&new_head).unwrap(),
    )
    .unwrap();

    let tamper_err = remote::pull(&mut ws_c, tampered_remote.path()).unwrap_err();
    assert!(
        tamper_err.contains("causal taint partition"),
        "expected tampered excision partition to fail closed: {tamper_err}"
    );

    ws_a.excision_records.clear();
    let unsigned_err = remote::push(&ws_a, remote_dir.path()).unwrap_err();
    assert!(
        unsigned_err.contains("signed excision records"),
        "expected unsigned excised history push to fail closed: {unsigned_err}"
    );
}

#[test]
fn durable_transactional_webhook_outbox_never_fires_pre_commit_and_retries_until_delivered_or_dead_lettered(
) {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    fs::write(src.path().join("m.py"), "def f():\n    return 1\n").unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let hits_srv = Arc::clone(&hits);
    let stop_srv = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv_clone = Arc::clone(&stop_srv);

    let srv_handle = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let attempt = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let resp = if attempt == 1 {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    ws.set_webhook_auto_dispatch(false);
    ws.set_webhook_config(WebhookConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        max_attempts: 1,
        initial_backoff: Duration::from_millis(10),
        outbox_max_attempts: 3,
        outbox_base_backoff_secs: 60,
    });
    let agent = ActorKeyPair::generate("agent-wh").unwrap();
    ws.register_public_key_agent(
        "agent-wh",
        &agent.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.add_proposal_webhook_with_secret(format!("http://{hook_addr}/hook"), "outbox-secret-136");
    ws.persist_all().unwrap();

    let mut prep_q = json!({
        "actorId": "agent-wh",
        "module": "m",
        "symbol": "f",
        "solveMode": "queue",
        "prepareOnly": true,
        "code": "def f():\n    return 2\n"
    });
    let prep_res = ws.call_tool("ket_land", &prep_q).unwrap();
    let mut queued_patch: CausalPatch =
        serde_json::from_value(prep_res["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut queued_patch, &agent).unwrap();
    prep_q["prepareOnly"] = json!(false);
    prep_q["clientSignature"] = json!(queued_patch.signature.unwrap());
    let queued = ws.call_tool("ket_land", &prep_q).unwrap();
    assert_eq!(queued["ok"], true, "{queued}");
    let pid = queued["patchId"].as_str().unwrap().to_string();

    let failed_pv = ws.call_tool(
        "ket_proposal_create",
        &json!({
            "slug": "bad-proposal",
            "author": "agent-wh",
            "baseTrack": "nonexistent-track",
            "patchIds": [&pid]
        }),
    );
    assert!(failed_pv.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(ws.webhook_outbox().unwrap().entries.len(), 0);

    let created = signed_rpc_call(
        &mut ws,
        "ket_proposal_create",
        &agent,
        &json!({
            "slug": "good-proposal",
            "baseTrack": "prod",
            "patchIds": [&pid]
        }),
        json!({
            "slug": "good-proposal",
            "author": "agent-wh",
            "baseTrack": "prod",
            "patchIds": [pid]
        }),
        "signature",
    );
    assert_eq!(created["ok"], true, "{created}");

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "webhook must be persisted durably in outbox, never fired pre-commit"
    );
    let outbox_before = ws.webhook_outbox().unwrap();
    assert_eq!(outbox_before.pending_count(), 1);
    assert_eq!(outbox_before.entries[0].status, WebhookOutboxStatus::Pending);

    let first_flush = ws.flush_webhook_outbox().unwrap();
    assert_eq!(first_flush.attempted, 1);
    assert_eq!(first_flush.delivered, 0);
    assert_eq!(first_flush.retried, 1);
    assert_eq!(first_flush.remaining_pending, 1);

    let after_fail = ws.webhook_outbox().unwrap();
    assert_eq!(after_fail.entries[0].attempts, 1);
    assert_eq!(after_fail.entries[0].status, WebhookOutboxStatus::Pending);
    assert!(after_fail.entries[0]
        .last_error
        .as_deref()
        .is_some_and(|e| e.contains("HTTP 500")));

    let mut reopened = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    reopened.set_webhook_auto_dispatch(false);
    reopened.set_webhook_config(WebhookConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        max_attempts: 1,
        initial_backoff: Duration::from_millis(10),
        outbox_max_attempts: 3,
        outbox_base_backoff_secs: 0,
    });
    reopened.add_proposal_webhook_with_secret(format!("http://{hook_addr}/hook"), "outbox-secret-136");
    let second_flush = reopened.flush_webhook_outbox_force().unwrap();
    assert_eq!(second_flush.attempted, 1);
    assert_eq!(second_flush.delivered, 1);
    assert_eq!(second_flush.remaining_pending, 0);

    let after_ok = reopened.webhook_outbox().unwrap();
    assert_eq!(after_ok.entries[0].status, WebhookOutboxStatus::Delivered);
    assert_eq!(after_ok.entries[0].last_status_code, Some(200));
    assert!(after_ok.entries[0].delivered_at_unix.is_some());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    fsck(store.path(), false, None).unwrap();

    stop_srv.store(true, Ordering::SeqCst);
    let _ = srv_handle.join();

    let dl_src = tempfile::tempdir().unwrap();
    let dl_store = tempfile::tempdir().unwrap();
    fs::write(dl_src.path().join("m.py"), "def f():\n    return 1\n").unwrap();
    let mut dl_ws = KetWorkspaceServer::new(
        dl_src.path(),
        Some(dl_store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    dl_ws.set_webhook_auto_dispatch(false);
    dl_ws.set_webhook_config(WebhookConfig {
        connect_timeout: Duration::from_millis(250),
        request_timeout: Duration::from_millis(250),
        max_attempts: 1,
        initial_backoff: Duration::from_millis(5),
        outbox_max_attempts: 2,
        outbox_base_backoff_secs: 0,
    });
    dl_ws.register_public_key_agent(
        "agent-wh",
        &agent.public_key_b64,
        CapabilityPolicy::default(),
    );
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    dl_ws.add_proposal_webhook(format!("http://127.0.0.1:{closed_port}/dead"));
    dl_ws.persist_all().unwrap();

    let mut q2 = json!({
        "actorId": "agent-wh",
        "module": "m",
        "symbol": "f",
        "solveMode": "queue",
        "prepareOnly": true,
        "code": "def f():\n    return 3\n"
    });
    let q2_prep = dl_ws.call_tool("ket_land", &q2).unwrap();
    let mut q2_patch: CausalPatch =
        serde_json::from_value(q2_prep["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut q2_patch, &agent).unwrap();
    q2["prepareOnly"] = json!(false);
    q2["clientSignature"] = json!(q2_patch.signature.unwrap());
    let q2_res = dl_ws.call_tool("ket_land", &q2).unwrap();
    let q2_pid = q2_res["patchId"].as_str().unwrap().to_string();

    let dl_created = signed_rpc_call(
        &mut dl_ws,
        "ket_proposal_create",
        &agent,
        &json!({
            "slug": "dead-letter-proposal",
            "baseTrack": "prod",
            "patchIds": [&q2_pid]
        }),
        json!({
            "slug": "dead-letter-proposal",
            "author": "agent-wh",
            "baseTrack": "prod",
            "patchIds": [q2_pid]
        }),
        "signature",
    );
    assert_eq!(dl_created["ok"], true, "{dl_created}");

    let r1 = dl_ws.flush_webhook_outbox_force().unwrap();
    assert_eq!(r1.retried, 1);
    assert_eq!(r1.dead_lettered, 0);
    let r2 = dl_ws.flush_webhook_outbox_force().unwrap();
    assert_eq!(r2.dead_lettered, 1);
    assert_eq!(r2.remaining_pending, 0);
    let dl_outbox = dl_ws.webhook_outbox().unwrap();
    assert_eq!(dl_outbox.dead_letter_count(), 1);
    assert_eq!(dl_outbox.entries[0].status, WebhookOutboxStatus::DeadLetter);
    let raw_outbox_disk =
        fs::read_to_string(dl_store.path().join(".ket").join("webhook_outbox.json")).unwrap();
    let _: Value = schema::decode(raw_outbox_disk.as_bytes()).unwrap();
}

#[test]
fn sha512_merkle_root_matches_cnsa20_slsa_provenance_and_release_attestation() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::write(src.path().join("m.py"), "def f():\n    return 1\n").unwrap();

    let (_, _, alice) =
        init_ket_workspace_in(store.path(), "alice", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.persist_all().unwrap();

    let res = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "module": "m",
            "symbol": "f",
            "code": "def f():\n    return 42\n"
        }),
        &alice,
    );
    assert_eq!(res["ok"], true, "{res}");

    let merkle_root = ws.repo.graph.merkle_root_hex();
    assert_eq!(
        merkle_root.len(),
        128,
        "graph Merkle root must be 128-char hex SHA-512 (CNSA 2.0)"
    );
    assert!(merkle_root.bytes().all(|b| b.is_ascii_hexdigit()));

    let bundle = ws
        .export_provenance_bundle("https://ket.local/test", "ket://local/test", vec![])
        .unwrap();
    let primary_digests = &bundle.subject[0].digest;
    assert_eq!(
        primary_digests.get("merkle_sha512").map(String::as_str),
        Some(merkle_root.as_str())
    );
    assert!(primary_digests.get("sha256").is_none());

    let report = verify_slsa_provenance_bundle(&bundle, Some(&ws.keys), &[]);
    assert!(report.ok, "SLSA provenance verification failed: {:?}", report.errors);
    assert!(report.audit_chain_valid);
    assert!(report.statement_signature_verified);
}
