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
    assert!(next_event(&mut first).contains("event: connected"));
    assert!(next_event(&mut second).contains("F0"));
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
    assert!(update.contains("event: frontier") && update.contains("data: F1"));
    assert_eq!(next_event(&mut second), update);
    let settled = next_event(&mut first);
    assert_eq!(next_event(&mut second), settled);
    assert!(settled.contains("event: finality"), "{settled}");
    assert!(settled.contains(r#""patchId":"p_1_a""#), "{settled}");
    assert!(settled.contains(r#""state":"settled""#), "{settled}");
    assert_eq!(call(&daemon, "ket_status", &json!({}))["frontier"], "F1");
    assert_eq!(
        signed_rpc_land(&daemon, edit("b", 2), &key_b)["status"],
        "superposition"
    );
    assert!(next_event(&mut first).contains("event: superposition"));
    assert!(next_event(&mut second).contains("event: superposition"));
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

#[test]
fn outbound_webhook_signs_hmac_retries_503_enforces_timeout_and_accepts_https() {
    use ket_daemon::{deliver_webhook_json, verify_webhook_signature, WebhookConfig};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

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
        body,
        None,
        &fast_timeout,
    );
    assert!(timed_out.is_err());
    assert!(start.elapsed() < Duration::from_secs(2));

    let plain_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let tls_probe = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = plain_listener.accept() {
            let mut first = [0u8; 3];
            let _ = stream.read(&mut first);
            first
        } else {
            [0u8; 3]
        }
    });
    let https_res = deliver_webhook_json(
        &format!("https://{plain_addr}/tls"),
        "created",
        body,
        Some(secret),
        &fast_timeout,
    );
    assert!(https_res.is_err());
    let err = https_res.unwrap_err();
    assert!(!err.contains("Only http://"), "{err}");
    let handshake = tls_probe.join().unwrap();
    assert_eq!(handshake[0], 0x16, "Expected TLS ClientHello record");
}
