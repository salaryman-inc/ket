use ket_daemon::{server::DaemonClient, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

fn workspace() -> (tempfile::TempDir, KetWorkspaceServer) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function f() { return 0; }\n",
    )
    .unwrap();
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    (dir, ws)
}
fn client() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}
fn call(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}
    });
    let response: Value = client()
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(request)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert!(response.get("error").is_none(), "{response}");
    serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}
fn events(daemon: &KetHttpDaemon) -> impl BufRead {
    let response = client()
        .get(format!("{}/events", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    BufReader::new(response.into_body().into_reader())
}
fn next_event(reader: &mut impl BufRead) -> String {
    let mut data = String::new();
    while !data.ends_with("\n\n") {
        assert!(reader.read_line(&mut data).unwrap() > 0, "stream ended");
    }
    data
}

#[test]
fn clients_receive_live_commits_and_conflicts_while_reads_bypass_the_verifier() {
    let (_dir, mut ws) = workspace();
    ws.ensure_agent("a").unwrap();
    ws.ensure_agent("b").unwrap();
    let (started, wait) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let gate = Mutex::new(Some(blocked));
    ws.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
        let receiver = gate.lock().unwrap().take();
        if let Some(blocked) = receiver {
            started.send(()).unwrap();
            blocked.recv_timeout(Duration::from_secs(20)).unwrap();
        }
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let mut first = events(&daemon);
    let mut second = events(&daemon);
    assert!(next_event(&mut first).contains("event: connected"));
    assert!(next_event(&mut second).contains("F0"));
    let edit = |actor: &str, value: u32| {
        json!({
            "actorId": actor, "symbol": "f", "module": "m",
            "code": format!("export function f() {{ return {value}; }}")
        })
    };
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| call(&daemon, "ket_land", &edit("a", 1)));
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F0");
        let read = call(&daemon, "ket_read", &json!({"actorId":"b","symbol":"f"}));
        assert_eq!(read["baseFrontier"], "F0");
        assert!(read["code"].as_str().unwrap().contains("return 0"));
        release.send(()).unwrap();
        assert_eq!(pending.join().unwrap()["status"], "collapsed");
    });
    let update = next_event(&mut first);
    assert!(update.contains("event: frontier") && update.contains("data: F1"));
    assert_eq!(next_event(&mut second), update);
    let settled = next_event(&mut first);
    assert_eq!(next_event(&mut second), settled);
    assert!(settled.contains("event: finality"), "{settled}");
    assert!(settled.contains(r#""patchId":"p_1_a""#), "{settled}");
    assert!(settled.contains(r#""state":"settled""#), "{settled}");
    assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F1");
    assert_eq!(
        call(&daemon, "ket_land", &edit("b", 2))["status"],
        "superposition"
    );
    assert!(next_event(&mut first).contains("event: superposition"));
    assert!(next_event(&mut second).contains("event: superposition"));
}

#[test]
fn descriptor_lifetime_auth_origin_and_webhook_rejections() {
    let (dir, ws) = workspace();
    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_auth(
        shared.clone(),
        0,
        Some("rpc-token".into()),
        Some("secret".into()),
    )
    .unwrap();
    let path = dir.path().join(".ket/daemon.json");
    let bytes = fs::read(&path).unwrap();
    let descriptor: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(descriptor["schemaVersion"], 1);
    assert_eq!(descriptor["addr"], daemon.addr);
    assert_eq!(descriptor["token"], "rpc-token");
    assert!(!format!("{daemon:?}").contains("rpc-token"));
    assert!(!String::from_utf8_lossy(&bytes).contains("secret"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    #[cfg(windows)]
    {
        let acl = std::process::Command::new("icacls.exe")
            .arg(&path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&acl.stdout);
        assert!(
            acl.status.success() && !text.contains("(I)") && text.contains("(F)"),
            "{text}"
        );
    }
    assert!(KetHttpDaemon::start(shared.clone(), 0).is_err());
    let agent = client();
    for path in ["/events", "/api/snapshot", "/"] {
        assert_eq!(
            agent
                .get(format!("{}{path}", daemon.addr))
                .call()
                .unwrap()
                .status(),
            401
        );
    }
    let rpc = format!("{}/rpc", daemon.addr);
    assert_eq!(agent.post(&rpc).send_json(json!({})).unwrap().status(), 401);
    assert_eq!(
        agent
            .post(&rpc)
            .header("Authorization", "Bearer wrong")
            .send_json(json!({}))
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        agent
            .post(&rpc)
            .header("Authorization", "Bearer rpc-token")
            .header("Origin", "https://foreign.example")
            .send_json(json!({}))
            .unwrap()
            .status(),
        403
    );
    let hook = format!("{}/api/preview/deployment", daemon.addr);
    assert_eq!(
        agent
            .post(&hook)
            .header("Authorization", "Bearer rpc-token")
            .send_json(json!({}))
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        agent
            .post(&hook)
            .header("X-Hub-Signature-256", format!("sha256={}", "00".repeat(32)))
            .send_json(json!({}))
            .unwrap()
            .status(),
        401
    );
    let active = DaemonClient::discover(dir.path()).unwrap().unwrap();
    active.sync().unwrap();
    daemon.stop();
    assert!(!path.exists());
    fs::write(&path, bytes).unwrap();
    assert!(DaemonClient::discover(dir.path()).unwrap().is_none());
    let next = KetHttpDaemon::start(shared, 0).unwrap();
    assert_eq!(next.token().len(), 64);
    assert_eq!(
        agent
            .post(format!("{}/api/preview/deployment", next.addr))
            .send_json(json!({}))
            .unwrap()
            .status(),
        403
    );
}

#[test]
fn background_refresh_streams_external_commits_and_rejects_replayed_lens_edits() {
    use ket_daemon::{init_ket_workspace_in, land_human_lens, open_human_lens};

    let (root, _) = workspace();
    let key_home = tempfile::tempdir().unwrap();
    let lens = tempfile::tempdir().unwrap();
    init_ket_workspace_in(root.path(), "dev", Some(key_home.path())).unwrap();
    let open = || {
        KetWorkspaceServer::new(root.path(), None, McpProfile::Full)
            .unwrap()
            .with_key_home(key_home.path())
    };
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(open())), 0).unwrap();
    let mut stream = events(&daemon);
    assert!(next_event(&mut stream).contains("F0"));
    let mut external = open();
    external.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    open_human_lens(&external.registry, &external.repo.graph, lens.path(), "F0").unwrap();
    fs::write(
        lens.path().join("m.ts"),
        "export function f() { return 9; }\n",
    )
    .unwrap();
    land_human_lens(lens.path(), &mut external, "dev", "external commit").unwrap();
    assert!(next_event(&mut stream).contains("data: F1"));
    assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F1");
    let submit = |patch: &ket_core::CausalPatch| {
        client()
            .post(format!("{}/api/lens/land", daemon.addr))
            .header("Authorization", format!("Bearer {}", daemon.token()))
            .send_json(patch)
            .unwrap()
            .body_mut()
            .read_json::<Result<Option<String>, String>>()
            .unwrap()
            .unwrap_err()
    };
    let mut patch = external.log.entries[0].patch.clone();
    assert!(submit(&patch).contains("Stale"));
    patch.id = "p_2_dev".into();
    assert!(submit(&patch).contains("signature"));
    assert_eq!(open().log.entries.len(), 1);
}
