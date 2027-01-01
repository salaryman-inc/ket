//! Integration tests for Issue #433: typed `WorkspaceError` serialization across local
//! daemon HTTP and JSON-RPC IPC, legacy IPC compatibility, and deterministic port regression
//! coverage (`45401`, `40312`).

use ket_daemon::server::DaemonClient;
use ket_daemon::{
    classify_legacy_message, init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile,
    WorkspaceError, WorkspaceErrorCategory, WorkspaceErrorCode, IPC_ERROR_CATEGORY_HEADER,
    IPC_ERROR_CODE_HEADER, IPC_ERROR_PAYLOAD_HEADER,
};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

fn setup_workspace() -> (tempfile::TempDir, std::path::PathBuf, KetWorkspaceServer) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let key_home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&key_home).unwrap();
    fs::write(root.join("m.py"), "def f(x):\n    return x + 1\n").unwrap();
    init_ket_workspace_in(&root, "alice", Some(&key_home)).unwrap();
    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home);
    (tmp, root, ws)
}

fn write_locked_descriptor(root: &Path, addr: &str, token: &str) -> File {
    let dir = root.join(".ket");
    fs::create_dir_all(&dir).unwrap();
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("daemon.lock"))
        .unwrap();
    lock.lock().unwrap();
    let descriptor = json!({
        "schemaVersion": 1,
        "addr": addr,
        "token": token,
        "pid": std::process::id(),
    });
    fs::write(dir.join("daemon.json"), descriptor.to_string()).unwrap();
    lock
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into()
}

#[test]
fn live_daemon_ipc_emits_typed_headers_and_preserves_legacy_envelopes() {
    let (_tmp, root, ws) = setup_workspace();
    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let agent = http_agent();

    let unauth_resp = agent
        .get(format!("{}/api/daemon/ping", daemon.addr))
        .header("Authorization", "Bearer wrong-token")
        .call()
        .unwrap();
    assert_eq!(unauth_resp.status().as_u16(), 401);
    assert_eq!(
        unauth_resp
            .headers()
            .get(IPC_ERROR_CODE_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("E_PERMISSION_DENIED")
    );
    assert_eq!(
        unauth_resp
            .headers()
            .get(IPC_ERROR_CATEGORY_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("permission_denied")
    );
    let b64_payload = unauth_resp
        .headers()
        .get(IPC_ERROR_PAYLOAD_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    let decoded = WorkspaceError::decode_header_payload(b64_payload).unwrap();
    assert_eq!(decoded.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(decoded.category(), WorkspaceErrorCategory::PermissionDenied);
    assert_eq!(decoded.exit_code(), 6);

    let mut bad_cfg_resp = agent
        .get(format!("{}/api/config?action=unknown_action", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(bad_cfg_resp.status().as_u16(), 400);
    assert!(bad_cfg_resp.headers().get(IPC_ERROR_CODE_HEADER).is_some());
    let bad_cfg_body: Value = bad_cfg_resp.body_mut().read_json().unwrap();
    assert_eq!(bad_cfg_body["ok"], false);
    assert!(bad_cfg_body["error"].is_string());
    assert!(bad_cfg_body["errorCode"].is_string());
    assert!(bad_cfg_body["ketError"]["code"].is_string());

    let mut rpc_resp = agent
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "unknown/method",
            "params": {}
        }))
        .unwrap();
    assert_eq!(rpc_resp.status().as_u16(), 200);
    let rpc_body: Value = rpc_resp.body_mut().read_json().unwrap();
    assert_eq!(rpc_body["error"]["code"], -32601);
    assert!(rpc_body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Method not found"));
    let rpc_typed = WorkspaceError::from_json_rpc_error(&rpc_body["error"]).unwrap();
    assert_eq!(rpc_typed.code, WorkspaceErrorCode::InvalidInvocation);
    assert_eq!(rpc_typed.exit_code(), 2);

    let client = DaemonClient::discover_typed(&root).unwrap().unwrap();
    assert!(client.ping_typed().is_ok());
    let rpc_tool_err = client
        .call_tool_typed("ket_nonexistent_tool", &json!({}))
        .unwrap_err();
    assert_ne!(rpc_tool_err.message(), "");

    let daemon_json = root.join(".ket/daemon.json");
    let orig = fs::read(&daemon_json).unwrap();
    let mut bad_desc: Value = serde_json::from_slice(&orig).unwrap();
    bad_desc["token"] = json!("tampered-token");
    fs::write(&daemon_json, bad_desc.to_string()).unwrap();

    let bad_client = DaemonClient::discover_typed(&root).unwrap().unwrap();
    let ping_err = bad_client.ping_typed().unwrap_err();
    assert_eq!(ping_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(ping_err.exit_code(), 6);
    let sync_err = bad_client.sync_typed().unwrap_err();
    assert_eq!(sync_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(sync_err.exit_code(), 6);

    fs::write(&daemon_json, orig).unwrap();
    daemon.stop();
}

fn spawn_one_shot_http_server(raw_response: String) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(raw_response.as_bytes());
            let _ = stream.flush();
        }
    });
    (addr, handle)
}

#[test]
fn daemon_client_uses_typed_headers_without_string_matching_and_supports_legacy_peers() {
    let typed_err = WorkspaceError::integrity_error("plain neutral failure with no keywords")
        .with_next_step("Run `ket fsck`")
        .with_details(json!({"component": "object_store"}));
    let b64 = typed_err.encode_header_payload().unwrap();
    let legacy_body = r#"{"Err":"plain neutral failure with no keywords"}"#;
    let typed_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{IPC_ERROR_CODE_HEADER}: E_INTEGRITY_ERROR\r\n{IPC_ERROR_CATEGORY_HEADER}: integrity_error\r\n{IPC_ERROR_PAYLOAD_HEADER}: {b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{legacy_body}",
        legacy_body.len()
    );
    let (addr1, h1) = spawn_one_shot_http_server(typed_response);
    let tmp1 = tempfile::tempdir().unwrap();
    let _lock1 = write_locked_descriptor(tmp1.path(), &addr1, "tok-1");
    let client1 = DaemonClient::discover_typed(tmp1.path()).unwrap().unwrap();
    let err1 = client1.sync_typed().unwrap_err();
    assert_eq!(err1.code, WorkspaceErrorCode::IntegrityError);
    assert_eq!(err1.exit_code(), 9);
    assert_eq!(err1.next_steps, vec!["Run `ket fsck`"]);
    assert_eq!(err1.details.unwrap()["component"], "object_store");
    h1.join().unwrap();

    let legacy_only_body = r#"{"Err":"Text byte budget exceeded"}"#;
    let legacy_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{legacy_only_body}",
        legacy_only_body.len()
    );
    let (addr2, h2) = spawn_one_shot_http_server(legacy_response);
    let tmp2 = tempfile::tempdir().unwrap();
    let _lock2 = write_locked_descriptor(tmp2.path(), &addr2, "tok-2");
    let client2 = DaemonClient::discover_typed(tmp2.path()).unwrap().unwrap();
    let err2 = client2.sync_typed().unwrap_err();
    assert_eq!(err2.code, WorkspaceErrorCode::ResourceLimit);
    assert_eq!(err2.exit_code(), 10);
    assert_eq!(err2.message(), "Text byte budget exceeded");
    h2.join().unwrap();

    let legacy_rpc_body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Unknown track staging"}}"#;
    let legacy_rpc_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{legacy_rpc_body}",
        legacy_rpc_body.len()
    );
    let (addr3, h3) = spawn_one_shot_http_server(legacy_rpc_resp);
    let tmp3 = tempfile::tempdir().unwrap();
    let _lock3 = write_locked_descriptor(tmp3.path(), &addr3, "tok-3");
    let client3 = DaemonClient::discover_typed(tmp3.path()).unwrap().unwrap();
    let err3 = client3.call_tool_typed("ket_track_show", &json!({})).unwrap_err();
    assert_eq!(err3.code, WorkspaceErrorCode::MissingDependency);
    assert_eq!(err3.exit_code(), 8);
    h3.join().unwrap();

    let typed_rpc_err = WorkspaceError::conflict("plain rpc conflict");
    let typed_rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": typed_rpc_err.to_json_rpc_error(-32000),
    })
    .to_string();
    let typed_rpc_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{typed_rpc_body}",
        typed_rpc_body.len()
    );
    let (addr4, h4) = spawn_one_shot_http_server(typed_rpc_resp);
    let tmp4 = tempfile::tempdir().unwrap();
    let _lock4 = write_locked_descriptor(tmp4.path(), &addr4, "tok-4");
    let client4 = DaemonClient::discover_typed(tmp4.path()).unwrap().unwrap();
    let err4 = client4.call_tool_typed("ket_land", &json!({})).unwrap_err();
    assert_eq!(err4.code, WorkspaceErrorCode::Conflict);
    assert_eq!(err4.exit_code(), 4);
    assert_eq!(err4.message(), "plain rpc conflict");
    h4.join().unwrap();
}

#[test]
fn daemon_unavailable_ports_45401_and_40312_map_to_service_unavailable() {
    for port in [45401u16, 40312u16] {
        let msg = format!(
            "Active workspace daemon at http://127.0.0.1:{port} is unavailable or transitioning"
        );
        assert_eq!(
            classify_legacy_message(&msg),
            WorkspaceErrorCode::ServiceUnavailable,
            "legacy classifier must not confuse port {port} with HTTP 401/403"
        );

        let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) else {
            continue;
        };
        let addr = format!("http://127.0.0.1:{port}");
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
            }
        });
        let tmp = tempfile::tempdir().unwrap();
        let _lock = write_locked_descriptor(tmp.path(), &addr, "tok-port");
        let client = DaemonClient::discover_typed(tmp.path()).unwrap().unwrap();
        let err = client.ping_typed().unwrap_err();
        assert_eq!(err.code, WorkspaceErrorCode::ServiceUnavailable);
        assert_eq!(err.exit_code(), 7);
        handle.join().unwrap();
    }
}

#[test]
fn typed_workspace_storage_policy_and_export_errors_map_without_string_matching() {
    let empty_dir = tempfile::tempdir().unwrap();
    let missing_fsck = ket_daemon::workspace::maintenance::fsck_typed(empty_dir.path(), false, None)
        .unwrap_err();
    assert_eq!(missing_fsck.code, WorkspaceErrorCode::MissingDependency);
    assert_eq!(missing_fsck.exit_code(), 8);

    let missing_recover =
        ket_daemon::recover_workspace_transaction_typed(empty_dir.path(), None).unwrap_err();
    assert_eq!(missing_recover.code, WorkspaceErrorCode::MissingDependency);
    assert_eq!(missing_recover.exit_code(), 8);

    let (_tmp, root, mut ws) = setup_workspace();

    let reject_val = ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "alice",
                "requesterId": "alice",
                "dryRun": true
            }),
        )
        .unwrap();
    assert_eq!(reject_val["ok"], false);
    assert_eq!(reject_val["status"], "security_rejected");
    assert_eq!(reject_val["errorCode"], "E_PERMISSION_DENIED");
    let policy_err = WorkspaceError::from_tool_payload(&reject_val).unwrap();
    assert_eq!(policy_err.code, WorkspaceErrorCode::PermissionDenied);
    assert_eq!(policy_err.exit_code(), 6);

    let lens_dir = tempfile::tempdir().unwrap();
    ket_daemon::open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lens_dir.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    fs::write(lens_dir.path().join("big.bin"), vec![0x5Au8; 1024 * 1024 + 64]).unwrap();
    ket_daemon::land_human_lens(lens_dir.path(), &mut ws, "alice", "Add binary asset").unwrap();
    let git_dir = tempfile::tempdir().unwrap();
    let mut git_policy = ws.git_export_policy.clone();
    git_policy.blob_policy.max_blob_bytes = 16;
    git_policy.blob_policy.oversized_mode = ket_core::OversizedBlobMode::FailClosed;
    let export_err = ket_daemon::export_with_options_typed(
        &ws,
        git_dir.path(),
        &ket_daemon::GitExportOptions::from_policy(git_policy),
    )
    .unwrap_err();
    assert_eq!(export_err.code, WorkspaceErrorCode::ResourceLimit);
    assert_eq!(export_err.exit_code(), 10);
    assert_eq!(export_err.details.as_ref().unwrap()["maxBlobBytes"], 16);

    let log_path = root.join(".ket/log.jsonl");
    let raw_log = fs::read_to_string(&log_path).unwrap();
    let first_line = raw_log.lines().next().unwrap();
    let mut entry: ket_crypto::LogEntry = serde_json::from_str(first_line).unwrap();
    entry.patch.signature = Some("forged-signature".into());
    entry.entry_hash =
        ket_crypto::PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch).unwrap();
    fs::write(&log_path, serde_json::to_vec(&entry).unwrap()).unwrap();

    let integrity_err =
        ket_daemon::workspace::maintenance::fsck_typed(&root, false, None).unwrap_err();
    assert_eq!(integrity_err.code, WorkspaceErrorCode::IntegrityError);
    assert_eq!(integrity_err.exit_code(), 9);
}
