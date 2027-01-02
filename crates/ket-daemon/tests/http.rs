use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair};
use ket_daemon::{server::DaemonClient, sign_read_args, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

fn signed_rpc_land(daemon: &KetHttpDaemon, mut args: Value, key: &ActorKeyPair) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = call(daemon, "ket_land", &args);
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    call(daemon, "ket_land", &args)
}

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
    let key_a = ActorKeyPair::generate("a").unwrap();
    let key_b = ActorKeyPair::generate("b").unwrap();
    ws.register_public_key_agent("a", &key_a.public_key_b64, ket_crypto::CapabilityPolicy::default());
    ws.register_public_key_agent("b", &key_b.public_key_b64, ket_crypto::CapabilityPolicy::default());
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
    let first_conn = next_event(&mut first);
    assert!(first_conn.contains("event: stream.connected"), "{first_conn}");
    assert!(first_conn.contains("id: 0"), "{first_conn}");
    let second_conn = next_event(&mut second);
    assert!(second_conn.contains("event: stream.connected"), "{second_conn}");
    assert!(second_conn.contains(r#""frontier":"F0""#), "{second_conn}");
    let edit = |actor: &str, value: u32| {
        json!({
            "actorId": actor, "symbol": "f", "module": "m",
            "code": format!("export function f() {{ return {value}; }}")
        })
    };
    let mut edit_a = edit("a", 1);
    edit_a["prepareOnly"] = json!(true);
    let prep_a = call(&daemon, "ket_land", &edit_a);
    assert_eq!(prep_a["ok"], true, "{prep_a}");
    let mut patch_a: CausalPatch = serde_json::from_value(prep_a["unsignedPatch"].clone()).unwrap();
    edit_a["prepareOnly"] = json!(false);
    edit_a["clientSignature"] = json!(sign_patch(&mut patch_a, &key_a).unwrap());
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| call(&daemon, "ket_land", &edit_a));
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F0");
        let read_args = sign_read_args(&key_b, json!({"symbol":"f"}), None).unwrap();
        let read = call(&daemon, "ket_read", &read_args);
        assert_eq!(read["baseFrontier"], "F0");
        assert_eq!(read["readTracked"], true);
        assert!(read["code"].as_str().unwrap().contains("return 0"));
        release.send(()).unwrap();
        assert_eq!(pending.join().unwrap()["status"], "collapsed");
    });
    let update = next_event(&mut first);
    assert!(
        update.contains("event: frontier.advanced")
            && update.contains("id: 1")
            && update.contains(r#""schemaVersion":1"#)
            && update.contains(r#""frontier":"F1""#),
        "{update}"
    );
    assert_eq!(next_event(&mut second), update);
    let settled = next_event(&mut first);
    assert_eq!(next_event(&mut second), settled);
    assert!(settled.contains("event: finality.settled"), "{settled}");
    assert!(settled.contains("id: 2"), "{settled}");
    assert!(settled.contains(r#""patchId":"p_1_a""#), "{settled}");
    assert!(settled.contains(r#""state":"settled""#), "{settled}");
    assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F1");
    assert_eq!(
        signed_rpc_land(&daemon, edit("b", 2), &key_b)["status"],
        "superposition"
    );
    let sup1 = next_event(&mut first);
    assert!(sup1.contains("event: superposition.opened"), "{sup1}");
    assert_eq!(next_event(&mut second), sup1);
}

#[test]
fn discovery_rechecks_missing_descriptor_until_unlock_or_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let ket = dir.path().join(".ket");
    fs::create_dir(&ket).unwrap();
    let lock = fs::File::create(ket.join("daemon.lock")).unwrap();
    lock.lock().unwrap();
    let err = DaemonClient::discover(dir.path()).unwrap_err();
    assert!(err.contains("Read active daemon.json"), "{err}");
    let shutdown = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(40));
        drop(lock);
    });
    assert!(DaemonClient::discover(dir.path()).unwrap().is_none());
    shutdown.join().unwrap();
}

#[test]
fn descriptor_lifetime_auth_and_origin_rejections() {
    let (dir, ws) = workspace();
    let shared = Arc::new(Mutex::new(ws));
    let mut daemon =
        KetHttpDaemon::start_with_auth(shared.clone(), 0, Some("rpc-token".into())).unwrap();
    let path = dir.path().join(".ket/daemon.json");
    let bytes = fs::read(&path).unwrap();
    let descriptor: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(descriptor["schemaVersion"], 1);
    assert_eq!(descriptor["addr"], daemon.addr);
    assert_eq!(descriptor["token"], "rpc-token");
    let pid = std::process::id();
    assert!(DaemonClient::discover_spawned(dir.path(), pid.wrapping_add(1)).is_none());
    assert_eq!(
        DaemonClient::discover_spawned(dir.path(), pid).unwrap().addr(),
        daemon.addr
    );
    assert!(!format!("{daemon:?}").contains("rpc-token"));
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
    for path in ["/events", "/api/snapshot", "/api/ui/state", "/mcp"] {
        assert_eq!(
            agent
                .get(format!("{}{path}", daemon.addr))
                .call()
                .unwrap()
                .status(),
            401,
            "expected 401 for unauthenticated GET {path}"
        );
    }
    for path in ["/", "/ui/app.js", "/ui/style.css"] {
        let resp = agent.get(format!("{}{path}", daemon.addr)).call().unwrap();
        assert_eq!(resp.status(), 200, "expected 200 for GET {path}");
        assert!(
            resp.headers().contains_key("content-security-policy"),
            "expected CSP header on GET {path}"
        );
    }
    assert_eq!(
        agent
            .post(format!("{}/", daemon.addr))
            .send_empty()
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        agent
            .get(format!("{}/", daemon.addr))
            .header("Host", "attacker.invalid:12345")
            .call()
            .unwrap()
            .status(),
        403
    );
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
    assert_eq!(
        agent
            .post(format!("{}/api/preview/deployment", daemon.addr))
            .header("Authorization", "Bearer rpc-token")
            .send_json(json!({}))
            .unwrap()
            .status(),
        404
    );
    let active = DaemonClient::discover(dir.path()).unwrap().unwrap();
    active.sync().unwrap();
    daemon.stop();
    assert!(!path.exists());
    fs::write(&path, bytes).unwrap();
    let discover_deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if DaemonClient::discover(dir.path()).unwrap().is_none() {
            break;
        }
        assert!(
            std::time::Instant::now() < discover_deadline,
            "DaemonClient::discover still saw stale daemon after stop"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let next = KetHttpDaemon::start(shared, 0).unwrap();
    assert_eq!(next.token().len(), 64);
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
    let ext_ev = next_event(&mut stream);
    assert!(
        ext_ev.contains("event: frontier.advanced") && ext_ev.contains(r#""frontier":"F1""#),
        "{ext_ev}"
    );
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

#[test]
fn outbound_webhook_signs_hmac_and_retries_503() {
    use ket_daemon::{deliver_webhook_json, verify_webhook_signature, WebhookConfig};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let captured_clone = captured.clone();
    let server = std::thread::spawn(move || {
        for attempt in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected_total = None;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&buf[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&bytes[..pos]);
                        let len = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + len);
                    }
                }
                if expected_total.is_some_and(|total| bytes.len() >= total) {
                    break;
                }
            }
            let raw = String::from_utf8_lossy(&bytes).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            captured_clone
                .lock()
                .unwrap()
                .push((head.to_string(), body.to_string()));
            if attempt == 0 {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nretry",
                );
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        }
    });

    let body = br#"{"kind":"created","slug":"combo"}"#;
    let secret = "per-webhook-secret-52";
    let config = WebhookConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        max_attempts: 3,
        initial_backoff: Duration::from_millis(20),
        ..WebhookConfig::default()
    };
    let status = deliver_webhook_json(
        &format!("http://{addr}/hook"),
        "created",
        body,
        Some(secret),
        &config,
    )
    .unwrap();
    assert_eq!(status, 200);
    server.join().unwrap();

    let attempts = captured.lock().unwrap();
    assert_eq!(attempts.len(), 2);
    let sig_header = attempts[1]
        .0
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("x-ket-signature")
                .then(|| v.trim().to_string())
        })
        .expect("missing X-Ket-Signature header");
    assert!(verify_webhook_signature(secret, body, &sig_header));
    assert!(!verify_webhook_signature("wrong-secret", body, &sig_header));
    assert!(!verify_webhook_signature(secret, b"{}", &sig_header));

    let bad_scheme = deliver_webhook_json("ftp://127.0.0.1/hook", "created", body, None, &config);
    assert!(bad_scheme.unwrap_err().contains("https://"));
}

#[test]
fn outbound_webhook_enforces_timeout() {
    use ket_daemon::{deliver_webhook_json, WebhookConfig};
    use std::net::TcpListener;
    use std::time::Instant;

    let stall_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let _stall_thread = std::thread::spawn(move || {
        if let Ok((_stream, _)) = stall_listener.accept() {
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    let fast_timeout = WebhookConfig {
        connect_timeout: Duration::from_millis(250),
        request_timeout: Duration::from_millis(250),
        max_attempts: 1,
        initial_backoff: Duration::from_millis(10),
        ..WebhookConfig::default()
    };
    let start = Instant::now();
    let timed_out = deliver_webhook_json(
        &format!("http://{stall_addr}/slow"),
        "created",
        b"{}",
        None,
        &fast_timeout,
    );
    assert!(timed_out.is_err());
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn outbound_webhook_sends_tls_client_hello() {
    use ket_daemon::{deliver_webhook_json, WebhookConfig};
    use std::io::Read;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let deadline = Duration::from_secs(5);
    let (tx, rx) = mpsc::channel();
    let client = std::thread::spawn(move || {
        let config = WebhookConfig {
            connect_timeout: deadline,
            request_timeout: deadline,
            max_attempts: 1,
            ..WebhookConfig::default()
        };
        let result = deliver_webhook_json(
            &format!("https://{addr}/tls"),
            "created",
            b"{}",
            Some("test-secret"),
            &config,
        );
        tx.send(result).unwrap();
    });
    listener.set_nonblocking(true).unwrap();
    let start = std::time::Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < deadline, "TLS accept timed out: {:?}", rx.try_recv());
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("TLS accept failed: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(deadline)).unwrap();
    let mut handshake = [0u8; 6];
    let read = stream.read_exact(&mut handshake);
    drop(stream);
    let err = rx.recv_timeout(deadline).unwrap().unwrap_err();
    client.join().unwrap();
    assert!(!err.contains("Only http://"), "{err}");
    read.unwrap_or_else(|e| panic!("TLS header read failed: {e}, client: {err}"));
    assert_eq!(handshake[0], 0x16, "Expected TLS handshake record");
    assert_eq!(handshake[5], 0x01, "Expected ClientHello");
}

fn parse_sse_frame(raw: &str) -> (Option<u64>, String, ket_core::KetEvent) {
    let mut id = None;
    let mut event_name = String::new();
    let mut data_lines = Vec::new();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("id:") {
            id = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("event:") {
            event_name = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("data:") {
            data_lines.push(v.strip_prefix(' ').unwrap_or(v));
        }
    }
    let data = data_lines.join("\n");
    let envelope: ket_core::KetEvent = serde_json::from_str(&data)
        .unwrap_or_else(|e| panic!("Invalid KetEvent JSON in SSE frame ({e}): {raw}"));
    (id, event_name, envelope)
}

fn events_with_cursor(
    daemon: &KetHttpDaemon,
    last_event_id: Option<&str>,
    since_query: Option<&str>,
) -> impl BufRead {
    let url = match since_query {
        Some(q) => format!("{}/events?since={q}", daemon.addr),
        None => format!("{}/events", daemon.addr),
    };
    let mut req = client()
        .get(url)
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("Accept", "text/event-stream");
    if let Some(id) = last_event_id {
        req = req.header("Last-Event-ID", id);
    }
    let response = req.call().unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    BufReader::new(response.into_body().into_reader())
}

#[test]
fn sse_reconnect_replays_via_last_event_id_and_since_query_and_emits_stream_reset_on_evicted_cursor()
{
    let (_dir, mut ws) = workspace();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let key_a = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent(
        "alice",
        &key_a.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );
    let daemon =
        KetHttpDaemon::start_with_event_capacity(Arc::new(Mutex::new(ws)), 0, None, 4).unwrap();

    let mut fresh = events_with_cursor(&daemon, None, None);
    let (conn_id, conn_ev_name, conn_ev) = parse_sse_frame(&next_event(&mut fresh));
    assert_eq!(conn_id, Some(0));
    assert_eq!(conn_ev_name, "stream.connected");
    assert_eq!(conn_ev.schema_version, 1);
    assert_eq!(conn_ev.seq, 0);
    assert!(conn_ev.event_id.starts_with("evt_"));
    assert_eq!(conn_ev.tenant, "local");
    assert_eq!(conn_ev.payload["frontier"], "F0");
    assert_eq!(conn_ev.payload["latestSeq"], 0);

    let land = |value: u32, goal: &str| {
        let res = signed_rpc_land(
            &daemon,
            json!({
                "actorId": "alice",
                "symbol": "f",
                "module": "m",
                "goalId": goal,
                "sessionId": "runner",
                "metadata": {"job": goal},
                "code": format!("export function f() {{ return {value}; }}")
            }),
            &key_a,
        );
        assert_eq!(res["status"], "collapsed", "{res}");
    };

    land(1, "goal_replay_1");
    let (id1, name1, ev1) = parse_sse_frame(&next_event(&mut fresh));
    assert_eq!(id1, Some(1));
    assert_eq!(name1, "frontier.advanced");
    assert_eq!(ev1.seq, 1);
    assert_eq!(ev1.actor_id.as_deref(), Some("alice"));
    assert_eq!(ev1.goal_id.as_deref(), Some("goal_replay_1"));
    assert_eq!(ev1.payload["frontier"], "F1");
    let (id2, name2, ev2) = parse_sse_frame(&next_event(&mut fresh));
    assert_eq!(id2, Some(2));
    assert_eq!(name2, "finality.settled");
    assert_eq!(ev2.seq, 2);
    for event in [&ev1, &ev2] {
        assert_eq!(event.session_id.as_deref(), Some("runner"));
        assert_eq!(event.metadata["job"], "goal_replay_1");
    }
    drop(fresh);

    land(2, "goal_replay_2");

    let mut resumed = events_with_cursor(&daemon, Some("2"), None);
    let (id3, name3, ev3) = parse_sse_frame(&next_event(&mut resumed));
    assert_eq!(id3, Some(3));
    assert_eq!(name3, "frontier.advanced");
    assert_eq!(ev3.seq, 3);
    assert_eq!(ev3.goal_id.as_deref(), Some("goal_replay_2"));
    assert_eq!(ev3.payload["frontier"], "F2");
    let (id4, name4, ev4) = parse_sse_frame(&next_event(&mut resumed));
    assert_eq!(id4, Some(4));
    assert_eq!(name4, "finality.settled");
    assert_eq!(ev4.seq, 4);

    land(3, "goal_replay_3");
    let (id5, name5, ev5) = parse_sse_frame(&next_event(&mut resumed));
    assert_eq!(id5, Some(5));
    assert_eq!(name5, "frontier.advanced");
    assert_eq!(ev5.seq, 5);
    assert_eq!(ev5.payload["frontier"], "F3");
    let (id6, name6, ev6) = parse_sse_frame(&next_event(&mut resumed));
    assert_eq!(id6, Some(6));
    assert_eq!(name6, "finality.settled");
    assert_eq!(ev6.seq, 6);
    drop(resumed);

    let mut since_stream = events_with_cursor(&daemon, None, Some("4"));
    let (s5_id, s5_name, s5_ev) = parse_sse_frame(&next_event(&mut since_stream));
    assert_eq!(s5_id, Some(5));
    assert_eq!(s5_name, "frontier.advanced");
    assert_eq!(s5_ev.seq, 5);
    let (s6_id, s6_name, s6_ev) = parse_sse_frame(&next_event(&mut since_stream));
    assert_eq!(s6_id, Some(6));
    assert_eq!(s6_name, "finality.settled");
    assert_eq!(s6_ev.seq, 6);
    drop(since_stream);

    let mut lagged = events_with_cursor(&daemon, Some("1"), None);
    let (rst_id, rst_name, rst_ev) = parse_sse_frame(&next_event(&mut lagged));
    assert_eq!(rst_id, Some(6));
    assert_eq!(rst_name, "stream.reset");
    assert_eq!(rst_ev.schema_version, 1);
    assert_eq!(rst_ev.seq, 6);
    assert_eq!(rst_ev.payload["earliestAvailableSeq"], 3);
    assert_eq!(rst_ev.payload["latestSeq"], 6);
    assert_eq!(rst_ev.payload["reason"], "cursor_evicted");
    drop(lagged);

    let mut ahead = events_with_cursor(&daemon, None, Some("99"));
    let (ah_id, ah_name, ah_ev) = parse_sse_frame(&next_event(&mut ahead));
    assert_eq!(ah_id, Some(6));
    assert_eq!(ah_name, "stream.reset");
    assert_eq!(ah_ev.payload["earliestAvailableSeq"], 3);
    assert_eq!(ah_ev.payload["latestSeq"], 6);
    assert_eq!(ah_ev.payload["reason"], "cursor_ahead_of_stream");
}

#[test]
fn outbound_webhook_and_sse_emit_matching_ket_event_proposal_schema() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use ket_daemon::verify_webhook_signature;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let (_dir, mut ws) = workspace();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let key_a = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent(
        "alice",
        &key_a.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );

    let secret = "webhook-parity-secret-201";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Option::<(String, Vec<u8>)>::None));
    let captured_clone = captured.clone();
    let hook_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected_total = None;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let len = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + len);
                    }
                }
                if expected_total.is_some_and(|total| raw.len() >= total) {
                    break;
                }
            }
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..pos]).to_string();
                let body = raw[pos + 4..].to_vec();
                *captured_clone.lock().unwrap() = Some((head, body));
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });

    ws.add_proposal_webhook_with_secret(format!("http://{hook_addr}/hook"), secret);
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let mut sse = events_with_cursor(&daemon, None, None);
    let _ = parse_sse_frame(&next_event(&mut sse));

    let queued = signed_rpc_land(
        &daemon,
        json!({
            "actorId": "alice",
            "symbol": "f",
            "module": "m",
            "solveMode": "queue",
            "code": "export function f() { return 42; }"
        }),
        &key_a,
    );
    let pid = queued["patchId"].as_str().unwrap().to_string();

    let mut prop_args = json!({
        "slug": "parity-check",
        "author": "alice",
        "baseTrack": "prod",
        "patchIds": [pid],
        "prepareOnly": true
    });
    let prep = call(&daemon, "ket_proposal_create", &prop_args);
    assert_eq!(prep["ok"], true, "{prep}");
    let payload_bytes = B64
        .decode(prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    prop_args["prepareOnly"] = json!(false);
    prop_args["nonce"] = prep["nonce"].clone();
    prop_args["timestamp"] = prep["timestamp"].clone();
    prop_args["signature"] = json!(key_a.sign_bytes(&payload_bytes).unwrap());
    let created = call(&daemon, "ket_proposal_create", &prop_args);
    assert_eq!(created["ok"], true, "{created}");

    let mut sse_proposal = None;
    for _ in 0..8 {
        let (_id, ev_name, ev) = parse_sse_frame(&next_event(&mut sse));
        if ev_name == "proposal.created" {
            sse_proposal = Some(ev);
            break;
        }
    }
    let sse_ev = sse_proposal.expect("expected proposal.created KetEvent over SSE");

    hook_thread.join().unwrap();
    let (head, raw_body) = captured
        .lock()
        .unwrap()
        .take()
        .expect("expected outbound webhook HTTP delivery");
    let event_header = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("x-ket-event")
                .then(|| v.trim().to_string())
        })
        .expect("missing X-Ket-Event header");
    let sig_header = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("x-ket-signature")
                .then(|| v.trim().to_string())
        })
        .expect("missing X-Ket-Signature header");
    assert_eq!(event_header, "proposal.created");
    assert!(verify_webhook_signature(secret, &raw_body, &sig_header));

    let webhook_ev: ket_core::KetEvent = serde_json::from_slice(&raw_body).unwrap();
    assert_eq!(webhook_ev.schema_version, ket_core::KET_EVENT_SCHEMA_VERSION);
    assert_eq!(webhook_ev.event_type, sse_ev.event_type);
    assert_eq!(webhook_ev.tenant, sse_ev.tenant);
    assert!(webhook_ev.seq >= 1);
    assert!(webhook_ev.event_id.starts_with("evt_"));
    assert!(webhook_ev.timestamp_unix_secs > 0);
    assert_eq!(webhook_ev.payload, sse_ev.payload);
    assert_eq!(webhook_ev.payload["kind"], "created");
    assert_eq!(webhook_ev.payload["slug"], "parity-check");
}

#[test]
fn security_effect_check_and_land_share_authenticated_cursor_replay() {
    let (_dir, mut ws) = workspace();
    let key = ActorKeyPair::generate("worker").unwrap();
    ws.register_public_key_agent(
        "worker",
        &key.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );
    let mut daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let mut feed = events(&daemon);
    let _ = next_event(&mut feed);
    let args = json!({"actorId":"worker","symbol":"f","module":"m","code":"export function f() { void fetch('https://example.invalid'); return process.env.SECRET; }"});
    let result = call(&daemon, "ket_check", &args);
    assert_eq!(result["ok"], false, "{result}");
    let (seq, name, first) = parse_sse_frame(&next_event(&mut feed));
    assert_eq!(name, "security.effect_escalation");
    assert!(!first.payload.to_string().contains("example.invalid"));
    let (_, path, event) = parse_sse_frame(&next_event(&mut feed));
    assert_eq!(path, "security.effect_path_introduced");
    let mut replay = events_with_cursor(&daemon, Some(&seq.unwrap().to_string()), None);
    assert_eq!(
        parse_sse_frame(&next_event(&mut replay)).2.event_id,
        event.event_id
    );
    let _ = call(&daemon, "ket_land", &args);
    let mut seen = false;
    for _ in 0..3 {
        if parse_sse_frame(&next_event(&mut feed)).1 == "security.effect_path_introduced" {
            seen = true;
            break;
        }
    }
    assert!(seen);
    daemon.stop();
}

#[test]
fn external_release_updates_replay_over_authenticated_sse() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    let home = tmp.path().join("home");
    ket_daemon::init_ket_workspace_in(&root, "operator", Some(&home)).unwrap();
    let open = || {
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap()
    };
    let mut ws = open();
    let path = tmp.path().join("release.json");
    let mut key = ket_crypto::LmsReleaseKeyPair::create_persisted(
        &path,
        "release",
        ket_crypto::HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let public = key.public.clone();
    ws.pin_release_trust_root(&public, 1).unwrap();
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(open())), 0).unwrap();
    let mut live = events(&daemon);
    let (_, _, connected) = parse_sse_frame(&next_event(&mut live));
    ws.create_release(
        "nightly",
        "F0",
        ket_daemon::releases::Details::default(),
        None,
        &public,
        |m| key.sign_release_persisted(&path, m),
    )
    .unwrap();
    let (_, kind, _) = parse_sse_frame(&next_event(&mut live));
    assert_eq!(kind, "release.created");
    ws.withdraw_release("nightly", "private reason", &public, |m| {
        key.sign_release_persisted(&path, m)
    })
    .unwrap();
    let (_, kind, _) = parse_sse_frame(&next_event(&mut live));
    assert_eq!(kind, "release.withdrawn");
    let mut replay = events_with_cursor(&daemon, Some(&connected.seq.to_string()), None);
    for expected in ["release.created", "release.withdrawn"] {
        let (_, kind, event) = parse_sse_frame(&next_event(&mut replay));
        assert_eq!(kind, expected);
        assert_eq!(event.payload, json!({"label":"nightly"}));
    }
    assert_eq!(
        call(&daemon, "ket_releases", &json!({"label":"nightly"}))["withdrawn"],
        true
    );
}

#[test]
fn overlapping_edits_revalidate_independent_checks_with_one_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let keys: Vec<_> = (0..4)
        .map(|i| {
            fs::write(
                dir.path().join(format!("m{i}.py")),
                format!("def f{i}():\n    return 0\n"),
            )
            .unwrap();
            ActorKeyPair::generate(format!("writer{i}")).unwrap()
        })
        .collect();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.set_commit_retry_policy(ket_daemon::CommitRetryPolicy {
        max_retries: 1,
        initial_backoff_ms: 0,
        ..Default::default()
    });
    for key in &keys {
        ws.register_public_key_agent(
            &key.actor_id,
            &key.public_key_b64,
            ket_crypto::CapabilityPolicy::default(),
        );
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let (started, waiting) = mpsc::channel();
    ws.set_custom_verifier(Some(Arc::new(move |_, _| {
        if count.fetch_add(1, Ordering::SeqCst) < 4 {
            let (release, wait) = mpsc::channel();
            started.send(release).unwrap();
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let cache = ws.verification_cache.clone();
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    std::thread::scope(|scope| {
        let daemon = &daemon;
        let requests: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                scope.spawn(move || {
                    signed_rpc_land(
                        daemon,
                        json!({
                            "actorId": key.actor_id, "symbol": format!("m{i}::f{i}"),
                            "baseFrontier": "F0", "operationId": format!("edit-{i}"),
                            "code": format!("def f{i}():\n    return 1\n"),
                        }),
                        key,
                    )
                })
            })
            .collect();
        let releases: Vec<_> = (0..4)
            .map(|_| waiting.recv_timeout(Duration::from_secs(10)).unwrap())
            .collect();
        for release in releases {
            release.send(()).unwrap();
        }
        for request in requests {
            let result = request.join().unwrap();
            assert_eq!(result["status"], "collapsed", "{result}");
        }
    });
    assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F4");
    assert_eq!(calls.load(Ordering::SeqCst), 4, "{:?}", cache.stats());
    assert!(cache.stats().positive_hits >= 3);
}

#[test]
fn overlapping_edits_recheck_changed_dependency_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.py"),
        "def price():\n    return 1\n\ndef total():\n    return price() + 1\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let key = ActorKeyPair::generate("writer").unwrap();
    ws.register_public_key_agent(
        "writer",
        &key.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );
    let other = ActorKeyPair::generate("other").unwrap();
    ws.register_public_key_agent(
        "other",
        &other.public_key_b64,
        ket_crypto::CapabilityPolicy::default(),
    );
    let (started, waiting) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let gate = Mutex::new(Some(wait));
    let (checked, observed) = mpsc::channel();
    ws.set_custom_verifier(Some(Arc::new(move |graph, _| {
        let first = gate.lock().unwrap().take();
        if let Some(wait) = first {
            started.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        let combined = graph
            .nodes
            .values()
            .filter(|n| n.body.contains('3'))
            .count()
            == 2;
        if combined {
            checked.send(()).unwrap();
        }
        ket_core::VerificationResult {
            ok: !combined,
            type_errors: if combined {
                vec!["total exceeds limit".into()]
            } else {
                vec![]
            },
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let edit = |key: &ActorKeyPair, symbol: &str, code: &str| {
        signed_rpc_land(
            &daemon,
            json!({
                "actorId": key.actor_id, "symbol": symbol, "baseFrontier": "F0",
                "operationId": symbol, "code": code,
            }),
            key,
        )
    };
    std::thread::scope(|scope| {
        let pending =
            scope.spawn(|| edit(&key, "m::total", "def total():\n    return price() + 3\n"));
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        let price = edit(&other, "m::price", "def price():\n    return 3\n");
        release.send(()).unwrap();
        assert_eq!(price["status"], "collapsed", "{price}");
        let result = pending.join().unwrap();
        assert_eq!(result["ok"], false, "{result}");
        assert!(observed.try_recv().is_ok(), "{result}");
    });
    assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F1");
}
