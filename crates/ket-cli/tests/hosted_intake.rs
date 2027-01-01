//! Exercise the public transport with independent key homes and synthetic signed evidence.
use base64::Engine;
use ket_crypto::{
    verification::{Checks, Statement},
    ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride,
};
use ket_daemon::{
    remote::{self, RemoteAuth},
    KetWorkspaceServer, McpProfile,
};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn hosted_intake() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    let m = &server.manager;
    let mut policy = CapabilityPolicy::operator_full();
    policy.can_attest_verification = true;
    m.create_or_update_org(
        "org",
        "Org",
        OrgCapabilityPolicy::new("org", policy.clone()),
    )
    .unwrap();
    for name in ["app", "other"] {
        m.create_repo("org", name, RepoCapabilityOverride::default())
            .unwrap();
    }
    let url = format!("{}/v1/repos/org/app", server.addr);
    let token = |actor: &str, write| m.issue_tenant_token("org", "app", actor, write).unwrap();
    let read = token("outside", false);
    let agent = token("bot", false);
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    let runner = ActorKeyPair::generate("runner").unwrap();
    let review = m
        .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
        .unwrap()
        .token;
    let worker = token("runner", false);
    let command = |dir: &str, home: &str, token: &str, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(root.join(dir))
            .env("KET_HOME", root.join(home))
            .env("KET_REMOTE_TOKEN", token)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?} {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/app.py"), "def value():\n    return 1\n").unwrap();
    fs::write(root.join("src/extra.py"), "def extra():\n    return 1\n").unwrap();
    command("src", "up-home", "", &["init", "--actor", "up"]);
    let ws = KetWorkspaceServer::new_with_key_home(
        root.join("src"),
        None,
        McpProfile::Full,
        Some(root.join("up-home")),
    )
    .unwrap();
    let signer = ws.local_signer().unwrap();
    for key in [&signer, &reviewer, &runner] {
        m.enroll_repo_actor(
            "org",
            "app",
            &key.actor_id,
            &key.public_key_b64,
            Some(if key.actor_id == "runner" {
                policy.clone()
            } else {
                CapabilityPolicy::operator_full()
            }),
        )
        .unwrap();
    }
    fs::write(
        root.join("up.json"),
        serde_json::to_vec(&signer.public_only()).unwrap(),
    )
    .unwrap();
    remote::push_url(&ws, &url, Some(&RemoteAuth::bearer(token("up", true)))).unwrap();
    let http: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let post = |auth: &str, path: &str, body: Value| {
        let mut res = http
            .post(format!("{url}/{path}"))
            .header("Authorization", format!("Bearer {auth}"))
            .send_json(body)
            .unwrap();
        (
            res.status().as_u16(),
            res.body_mut().read_json::<Value>().unwrap(),
        )
    };
    let call = |auth: &str, path: &str, body: Value| {
        let (code, v) = post(auth, path, body);
        assert_eq!(code, 200, "{path}: {v}");
        v
    };
    let configure = json!({"grants":{"outside":["prod"],"bot":["prod"]}});
    assert_eq!(post(&read, "intake/configure", configure.clone()).0, 403);
    let clone = |actor: &str, auth: &str| {
        command(
            ".",
            actor,
            auth,
            &[
                "clone",
                &url,
                &format!("copy-{actor}"),
                "--actor",
                actor,
                "--trusted-key",
                "up.json",
            ],
        );
    };
    clone("outside", &read);
    let cli = |args: &[&str]| command("copy-outside", "outside", &read, args);
    fs::write(
        root.join("copy-outside/app.py"),
        "def value():\n    return 2\n",
    )
    .unwrap();
    cli(&["land"]);
    cli(&[
        "proposal",
        "create",
        "rates",
        "--base",
        "prod",
        "p_1_outside",
    ]);
    let export = |name: &str| {
        let file = root.join(name);
        cli(&[
            "proposal",
            "export",
            "rates",
            "--out",
            file.to_str().unwrap(),
        ]);
        fs::read_to_string(file).unwrap()
    };
    let first = export("first");
    let args = |data: &str| json!({"repository":"org/app","target":"prod","bundle":data});
    assert_eq!(post(&read, "intake/submit", args(&first)).0, 403);
    call(&review, "intake/configure", configure);
    let submit = || {
        serde_json::from_str::<Value>(&cli(&[
            "proposal", "submit", "rates", "--to", "origin", "--target", "prod",
        ]))
        .unwrap()
    };
    let initial = submit();
    let slug = initial["slug"].as_str().unwrap();
    assert_eq!(initial, submit());
    let status = json!({"slug":slug});
    assert_eq!(post(&agent, "intake/status", status.clone()).0, 403);
    assert_eq!(post(&agent, "intake/events", status.clone()).0, 403);
    assert_eq!(post(&agent, "intake/submit", args(&first)).0, 403);
    assert_eq!(post(&read, "intake/admit", status.clone()).0, 403);
    assert_eq!(post(&read, "proposals", json!({})).0, 403);
    for auth in [&read, &agent] {
        assert_eq!(post(auth, "sync/push", json!({})).0, 403);
        assert_eq!(post(auth, "verifier/v1/configure", json!({})).0, 403);
    }
    let record = || m.metadata.get_repo("org", "app").unwrap().unwrap();
    assert!(record().track_state.proposals.is_empty());
    let admit = |slug: &str, revision: u64| {
        let inspected = call(&review, "intake/inspect", json!({"slug":slug}));
        call(
            &review,
            "intake/admit",
            json!({"slug":slug,"revision":revision,"targetHash":inspected["targetHash"],"bundle":inspected["review"]["bundle"]}),
        )
    };
    assert_eq!(
        post(
            &review,
            "intake/admit",
            json!({"slug":slug,"revision":1,"targetHash":"stale"})
        )
        .0,
        409
    );
    let admitted = admit(slug, 1);
    assert!(
        admitted.to_string().contains("infrastructure_unavailable"),
        "{admitted}"
    );
    let approve = |slug: &str| {
        let p = &record().track_state.proposals[slug];
        let prepared = call(&review, "intake/inspect", json!({"slug":slug}));
        let mut body = prepared["approval"].clone();
        let nonce = body["nonce"].as_str().unwrap();
        let now = body["timestamp"].as_u64().unwrap();
        let payload = ket_crypto::canonical_proposal_approval_payload(
            &ket_server::hosted_workspace_id("org", "app"),
            slug,
            "prod",
            &p.base_frontier,
            &p.patch_ids_digest(),
            "reviewer",
            None,
            nonce,
            now,
        )
        .unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(&payload),
            prepared["canonicalPayloadB64"]
        );
        body["approverSignature"] = json!(reviewer.sign_bytes(&payload).unwrap());
        let path = format!("proposals/{slug}/approve");
        assert_eq!(post(&read, &path, body.clone()).0, 403);
        call(&review, &path, body);
    };
    approve(slug);
    assert!(record().track_state.tracks["prod"].patch_ids.is_empty());
    call(&worker, "verifier/v1/register", json!({}));
    admit(slug, 1);
    let old = call(&worker, "verifier/v1/claim", json!({}));
    let proof = |lease: &Value| {
        let job: ket_daemon::verifier::Job = serde_json::from_value(lease["job"].clone()).unwrap();
        let proof = Statement {
            subject: job.subject,
            verifier: "runner".into(),
            builder_id: "ket-runner://org/worker".into(),
            env_fingerprint: "aa".repeat(48),
            sandbox_mode: "os_network_denied".into(),
            verification_result: Checks {
                passed: true,
                typecheck: true,
                first_failure: None,
                infrastructure_unavailable: false,
                witness_ids: std::collections::BTreeSet::new(),
                red_to_green: None,
                loop2: None,
                violations: vec![],
            },
            lease: job.lease,
        }
        .sign(&runner)
        .unwrap();
        json!({"id":lease["id"],"proof":proof})
    };
    fs::write(
        root.join("copy-outside/extra.py"),
        "def extra():\n    return 3\n",
    )
    .unwrap();
    cli(&["land"]);
    cli(&[
        "proposal",
        "revise",
        "rates",
        "--expected-revision",
        "1",
        "p_1_outside",
        "p_2_outside",
    ]);
    assert_eq!(submit()["revision"], 2);
    assert_eq!(post(&read, "intake/submit", args(&first)).0, 409);
    assert_eq!(post(&worker, "verifier/v1/submit", proof(&old)).0, 409);
    assert!(!record().track_state.proposals.contains_key(slug));
    admit(slug, 2);
    assert!(record().track_state.proposals[slug].approvals.is_empty());
    let job = call(&worker, "verifier/v1/claim", json!({}));
    call(&worker, "verifier/v1/submit", proof(&job));
    assert!(record().track_state.tracks["prod"].patch_ids.is_empty());
    approve(slug);
    let final_state = record().track_state;
    assert_eq!(final_state.tracks["prod"].patch_ids.len(), 2);
    assert_eq!(final_state.patch_catalog["p_1_outside"].author, "outside");
    let events = call(
        &read,
        "intake/events",
        json!({"slug":slug,"after":admitted["cursor"]}),
    );
    assert_eq!(events["status"], "integrated");
    assert!(events["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["seq"].as_u64() > admitted["cursor"].as_u64()));
    let subscribe = |token: &str, after: u64| {
        http.get(format!("{url}/intake/{slug}/events"))
            .header("Authorization", format!("Bearer {token}"))
            .header("Last-Event-ID", after.to_string())
            .call()
            .unwrap()
    };
    assert_eq!(subscribe(&agent, 0).status().as_u16(), 403);
    let stream = subscribe(&read, events["cursor"].as_u64().unwrap() - 1)
        .body_mut()
        .read_to_string()
        .unwrap();
    assert!(stream.contains("proposal.integrated"), "{stream}");
    assert!(!stream.contains("approval") && !stream.contains("runner"));
    let other = m
        .issue_tenant_token("org", "other", "outside", false)
        .unwrap();
    assert_eq!(post(&other, "intake/status", status.clone()).0, 403);
    assert_eq!(
        post(
            &read,
            "intake/submit",
            json!({"repository":"org/other","target":"prod","bundle":first})
        )
        .0,
        403
    );
    assert_eq!(
        post(
            &read,
            "intake/submit",
            json!({"repository":"org/app","target":"dev","bundle":first})
        )
        .0,
        403
    );
    let bot = ActorKeyPair::generate("bot").unwrap();
    m.enroll_repo_actor(
        "org",
        "app",
        "bot",
        &bot.public_key_b64,
        Some(CapabilityPolicy {
            can_land_lens: false,
            ..CapabilityPolicy::default()
        }),
    )
    .unwrap();
    let tools = call(
        &agent,
        "mcp",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    );
    for name in ["ket_proposal_submit", "ket_proposal_status"] {
        assert!(tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == name && t["inputSchema"]["type"] == "object"));
    }
    let rpc = |name: &str, arguments: Value| json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    assert_eq!(
        post(&agent, "mcp", rpc("ket_proposal_status", status.clone())).0,
        403
    );
    assert_eq!(post(&agent, "mcp", rpc("ket_check", status)).0, 403);
    let agent_call = |name: &str, arguments: Value| {
        let response = call(&agent, "mcp", rpc(name, arguments));
        serde_json::from_str::<Value>(response["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap()
    };
    clone("writer", &read);
    let writer = |args: &[&str]| command("copy-writer", "writer", &read, args);
    fs::write(
        root.join("copy-writer/new.py"),
        "def added():\n    return 42\n",
    )
    .unwrap();
    writer(&["land"]);
    let forward = |name: &str| {
        writer(&["proposal", "create", name, "--base", "prod", "p_1_writer"]);
        let path = root.join(name);
        writer(&["proposal", "export", name, "--out", path.to_str().unwrap()]);
        let data = fs::read_to_string(path).unwrap();
        agent_call("ket_proposal_submit", args(&data))
    };
    let dropped = forward("decline");
    let before = record().track_state.tracks;
    let decline = json!({"slug":dropped["slug"],"revision":1});
    assert_eq!(post(&agent, "intake/reject", decline.clone()).0, 403);
    call(&review, "intake/reject", decline.clone());
    assert_eq!(
        agent_call("ket_proposal_status", decline)["status"],
        "rejected"
    );
    assert_eq!(before, record().track_state.tracks);
    let next = forward("forward");
    let next_slug = next["slug"].as_str().unwrap();
    admit(next_slug, 1);
    approve(next_slug);
    let stale_job = call(&worker, "verifier/v1/claim", json!({}));
    let mut config = record().track_state.to_config();
    config
        .definitions
        .get_mut("prod")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    m.update_repo_tracks("org", "app", &config).unwrap();
    assert_eq!(
        agent_call("ket_proposal_status", json!({"slug":next_slug}))["status"],
        "target_changed"
    );
    assert_eq!(
        post(&worker, "verifier/v1/submit", proof(&stale_job)).0,
        409
    );
    admit(next_slug, 1);
    assert!(record().track_state.proposals[next_slug]
        .approvals
        .is_empty());
    approve(next_slug);
    assert_eq!(record().track_state.tracks["prod"].patch_ids.len(), 2);
    if ket_lang::sandbox::probe_sandbox_capabilities().full_isolation() {
        eprintln!("Running isolated outbound worker");
        let key = root.join("worker.json");
        fs::write(&key, serde_json::to_vec(&runner).unwrap()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_ket"))
            .args([
                "runner",
                "--remote",
                &url,
                "--key",
                key.to_str().unwrap(),
                "--builder-id",
                "ket-runner://org/worker",
                "--toolchain",
                "fixture",
                "--once",
            ])
            .env("KET_RUNNER_TOKEN", &worker)
            .env("KET_HOME", root.join("worker-home"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    } else {
        let last = call(&worker, "verifier/v1/claim", json!({}));
        call(&worker, "verifier/v1/submit", proof(&last));
    }
    assert_eq!(
        agent_call("ket_proposal_status", json!({"slug":next_slug}))["status"],
        "integrated"
    );
    let track = record().track_state;
    assert_eq!(track.tracks["prod"].patch_ids.len(), 3);
    assert_eq!(track.patch_catalog["p_1_writer"].author, "writer");
    assert_eq!(
        track.patch_catalog["p_1_writer"].metadata["ket.submitter"],
        "bot"
    );
    assert!(!record().enrolled_keys.contains_key("writer"));
    let mut partial: Value = serde_json::from_str(&first).unwrap();
    partial["offer"]["patches"] = json!([]);
    assert_eq!(
        post(&agent, "intake/submit", args(&partial.to_string())).0,
        400
    );
    for _ in 0..10 {
        let code = post(&agent, "intake/submit", args("{}")).0;
        if code == 507 {
            break;
        }
        assert_eq!(code, 400);
    }
    assert_eq!(post(&agent, "intake/submit", args("{}")).0, 507);
    let future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 8 * 86400;
    m.run_repo_gc(
        "org",
        "app",
        &ket_server::ServerGcRequest {
            now_unix: Some(future),
            ..ket_server::ServerGcRequest::default()
        },
    )
    .unwrap();
    assert_eq!(post(&read, "intake/status", json!({"slug":slug})).0, 403);
    assert_eq!(record().track_state.tracks, track.tracks);
    call(&review, "intake/configure", json!({"grants":{}}));
    assert_eq!(subscribe(&read, 0).status().as_u16(), 403);
}

#[test]
#[ignore = "signed KetKeep loopback pilot latency and idle overhead measurement; run with --ignored --nocapture"]
fn hosted_intake_signed_pilot_latency_and_idle_overhead() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    fn proc_cpu_ms() -> f64 {
        let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let after_comm = stat.rsplit_once(") ").map_or("", |(_, tail)| tail);
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        // fields[11] = utime (field 14), fields[12] = stime (field 15) in clock ticks (100 Hz on Linux)
        let utime: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
        let stime: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
        (utime + stime) as f64 * 10.0
    }

    fn median(mut xs: Vec<f64>) -> f64 {
        xs.sort_by(f64::total_cmp);
        let mid = xs.len() / 2;
        if xs.len() % 2 == 1 {
            xs[mid]
        } else {
            f64::midpoint(xs[mid - 1], xs[mid])
        }
    }

    fn open_sse(addr: &str, slug: &str, token: &str, after: u64) -> BufReader<TcpStream> {
        let host_port = addr.strip_prefix("http://").unwrap();
        let path = format!("/v1/repos/org/app/intake/{slug}/events");
        let mut stream = TcpStream::connect(host_port).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nLast-Event-ID: {after}\r\nAccept: text/event-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        assert!(status.contains("200"), "{status}");
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0);
            if line == "\r\n" {
                break;
            }
        }
        reader
    }

    fn read_next_sse_status(reader: &mut BufReader<TcpStream>, want_status: &str) -> (u64, Instant) {
        let mut data_lines = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "EOF before {want_status}");
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                if !data_lines.is_empty() {
                    let received = Instant::now();
                    let raw = data_lines.join("\n");
                    data_lines.clear();
                    let ev: Value = serde_json::from_str(&raw).unwrap();
                    if ev["payload"]["status"].as_str() == Some(want_status) {
                        return (ev["seq"].as_u64().unwrap(), received);
                    }
                }
            } else if let Some(v) = trimmed.strip_prefix("data:") {
                data_lines.push(v.strip_prefix(' ').unwrap_or(v).to_string());
            }
        }
    }

    let phases_ms: [u64; 4] = [0, 250, 500, 750];
    let isolated_runner = ket_lang::sandbox::probe_sandbox_capabilities().full_isolation();
    eprintln!(
        "=== Signed KetKeep Loopback Pilot (isolated_runner={isolated_runner}) ==="
    );

    // 1. Repeat the 3-cell signed pilot aligned to subscription start (phase=0ms) + phase sweep.
    for &phase_ms in &phases_ms {
        let mut fail_cmd = Vec::new();
        let mut fail_sse = Vec::new();
        let mut fail_reconcile = Vec::new();
        let mut fail_total = Vec::new();
        let mut fail_live_delivery = Vec::new();

        let mut pass_cmd = Vec::new();
        let mut pass_sse = Vec::new();
        let mut pass_reconcile = Vec::new();
        let mut pass_total = Vec::new();
        let mut pass_live_delivery = Vec::new();

        let mut approve_cmd = Vec::new();
        let mut approve_sse = Vec::new();
        let mut approve_reconcile = Vec::new();
        let mut approve_total = Vec::new();
        let mut approve_delivery = Vec::new();

        let cells = if phase_ms == 0 { 3 } else { 1 };
        for _cell in 0..cells {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let server = KetServerHandle::start(
                KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
            )
            .unwrap();
            let m = &server.manager;
            let mut policy = CapabilityPolicy::operator_full();
            policy.can_attest_verification = true;
            m.create_or_update_org(
                "org",
                "Org",
                OrgCapabilityPolicy::new("org", policy.clone()),
            )
            .unwrap();
            m.create_repo("org", "app", RepoCapabilityOverride::default())
                .unwrap();
            let url = format!("{}/v1/repos/org/app", server.addr);
            let read = m.issue_tenant_token("org", "app", "outside", false).unwrap();
            let reviewer = ActorKeyPair::generate("reviewer").unwrap();
            let runner = ActorKeyPair::generate("runner").unwrap();
            let review = m
                .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
                .unwrap()
                .token;
            let worker = m.issue_tenant_token("org", "app", "runner", false).unwrap();
            let run_ket = |dir: &str, home: &str, token: &str, args: &[&str]| {
                let out = Command::new(env!("CARGO_BIN_EXE_ket"))
                    .current_dir(root.join(dir))
                    .env("KET_HOME", root.join(home))
                    .env("KET_REMOTE_TOKEN", token)
                    .env_remove("KET_SIGNING_KEY")
                    .args(args)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{args:?} {out:?}");
                String::from_utf8(out.stdout).unwrap()
            };
            fs::create_dir(root.join("src")).unwrap();
            fs::write(root.join("src/app.py"), "def value():\n    return 1\n").unwrap();
            fs::write(root.join("src/extra.py"), "def extra():\n    return 0\n").unwrap();
            run_ket("src", "up-home", "", &["init", "--actor", "up"]);
            let ws = KetWorkspaceServer::new_with_key_home(
                root.join("src"),
                None,
                McpProfile::Full,
                Some(root.join("up-home")),
            )
            .unwrap();
            let signer = ws.local_signer().unwrap();
            for key in [&signer, &reviewer, &runner] {
                m.enroll_repo_actor(
                    "org",
                    "app",
                    &key.actor_id,
                    &key.public_key_b64,
                    Some(policy.clone()),
                )
                .unwrap();
            }
            fs::write(
                root.join("up.json"),
                serde_json::to_vec(&signer.public_only()).unwrap(),
            )
            .unwrap();
            let up_tok = m.issue_tenant_token("org", "app", "up", true).unwrap();
            remote::push_url(&ws, &url, Some(&RemoteAuth::bearer(up_tok))).unwrap();

            let http: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .into();
            let call = |auth: &str, path: &str, body: Value| -> Value {
                let mut res = http
                    .post(format!("{url}/{path}"))
                    .header("Authorization", format!("Bearer {auth}"))
                    .send_json(body)
                    .unwrap();
                assert_eq!(res.status().as_u16(), 200, "{path}");
                res.body_mut().read_json::<Value>().unwrap()
            };
            call(
                &review,
                "intake/configure",
                json!({"grants": {"outside": ["prod"]}}),
            );
            call(&worker, "verifier/v1/register", json!({}));
            // Configure a sandboxed probe that fails on revision 1 (2+0!=5) and passes on revision 2 (2+3==5).
            let mut tests = ket_lang::suites::TestPolicy::default();
            tests.probes.push(vec![
                "python3".into(),
                "-c".into(),
                "import sys; sys.path.insert(0, '.'); import app, extra; assert app.value() + extra.extra() == 5".into(),
            ]);
            call(&review, "verifier/v1/configure", json!({"tests": tests}));
            run_ket(
                ".",
                "outside",
                &read,
                &[
                    "clone",
                    &url,
                    "copy-outside",
                    "--actor",
                    "outside",
                    "--trusted-key",
                    "up.json",
                ],
            );
            let worker_key_path = root.join("worker.json");
            fs::write(&worker_key_path, serde_json::to_vec(&runner).unwrap()).unwrap();

            // Revision 1: app.value()=2, extra.extra()=0 -> 2+0 != 5 -> fails sandboxed probe!
            fs::write(
                root.join("copy-outside/app.py"),
                "def value():\n    return 2\n",
            )
            .unwrap();
            run_ket("copy-outside", "outside", &read, &["land"]);
            run_ket(
                "copy-outside",
                "outside",
                &read,
                &["proposal", "create", "rates", "--base", "prod", "p_1_outside"],
            );
            let sub1: Value = serde_json::from_str(&run_ket(
                "copy-outside",
                "outside",
                &read,
                &["proposal", "submit", "rates", "--to", "origin", "--target", "prod"],
            ))
            .unwrap();
            let slug = sub1["slug"].as_str().unwrap().to_owned();
            let insp1 = call(&review, "intake/inspect", json!({"slug": slug}));
            let adm1 = call(
                &review,
                "intake/admit",
                json!({
                    "slug": slug,
                    "revision": 1,
                    "targetHash": insp1["targetHash"],
                    "bundle": insp1["review"]["bundle"],
                }),
            );
            let c1 = adm1["cursor"].as_u64().unwrap();

            let run_once = || {
                if isolated_runner {
                    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
                        .args([
                            "runner",
                            "--remote",
                            &url,
                            "--key",
                            worker_key_path.to_str().unwrap(),
                            "--builder-id",
                            "ket-runner://org/worker",
                            "--toolchain",
                            "fixture",
                            "--once",
                        ])
                        .env("KET_RUNNER_TOKEN", &worker)
                        .env("KET_TRUST_PROJECT_RUNNERS", "1")
                        .env("KET_HOME", root.join("worker-home"))
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{out:?}");
                } else {
                    let lease = call(&worker, "verifier/v1/claim", json!({}));
                    let job: ket_daemon::verifier::Job =
                        serde_json::from_value(lease["job"].clone()).unwrap();
                    let pass = job
                        .graph
                        .nodes
                        .values()
                        .any(|n| n.body.contains("return 2"));
                    let proof = Statement {
                        subject: job.subject,
                        verifier: "runner".into(),
                        builder_id: "ket-runner://org/worker".into(),
                        env_fingerprint: "aa".repeat(48),
                        sandbox_mode: "os_network_denied".into(),
                        verification_result: Checks {
                            passed: pass,
                            typecheck: true,
                            first_failure: (!pass).then(|| "py-check".into()),
                            infrastructure_unavailable: false,
                            witness_ids: std::collections::BTreeSet::new(),
                            red_to_green: None,
                            loop2: None,
                            violations: vec![],
                        },
                        lease: job.lease,
                    }
                    .sign(&runner)
                    .unwrap();
                    call(
                        &worker,
                        "verifier/v1/submit",
                        json!({"id": lease["id"], "proof": proof}),
                    );
                }
            };

            // --- Action 1: Fail revision 1 ---
            let sse_received_slot = Arc::new(Mutex::new(None::<(u64, Instant)>));
            let mut reader = open_sse(&server.addr, &slug, &read, c1);
            if phase_ms > 0 {
                thread::sleep(Duration::from_millis(phase_ms));
            }
            let slot_c = Arc::clone(&sse_received_slot);
            let sub_thread = thread::spawn(move || {
                let res = read_next_sse_status(&mut reader, "checks_failed");
                *slot_c.lock().unwrap() = Some(res);
            });
            let action_start = Instant::now();
            run_once();
            let cmd_done = Instant::now();
            sub_thread.join().unwrap();
            let (seq1, sse_ts) = sse_received_slot.lock().unwrap().unwrap();
            let rec_start = Instant::now();
            let st1 = call(&read, "intake/status", json!({"slug": slug, "after": seq1}));
            let agent_done = Instant::now();
            assert_eq!(st1["cursor"].as_u64(), Some(seq1));
            let fail_cmd_ms = cmd_done.duration_since(action_start).as_secs_f64() * 1000.0;
            let fail_sse_ms = sse_ts.duration_since(action_start).as_secs_f64() * 1000.0;
            fail_cmd.push(fail_cmd_ms);
            fail_sse.push(fail_sse_ms);
            fail_live_delivery.push((fail_sse_ms - fail_cmd_ms).max(0.0));
            fail_reconcile.push(agent_done.duration_since(rec_start).as_secs_f64() * 1000.0);
            fail_total.push(agent_done.duration_since(action_start).as_secs_f64() * 1000.0);

            // --- Action 2: Pass revision 2 ---
            fs::write(
                root.join("copy-outside/extra.py"),
                "def extra():\n    return 3\n",
            )
            .unwrap();
            run_ket("copy-outside", "outside", &read, &["land"]);
            run_ket(
                "copy-outside",
                "outside",
                &read,
                &[
                    "proposal",
                    "revise",
                    "rates",
                    "--expected-revision",
                    "1",
                    "p_1_outside",
                    "p_2_outside",
                ],
            );
            run_ket(
                "copy-outside",
                "outside",
                &read,
                &["proposal", "submit", "rates", "--to", "origin", "--target", "prod"],
            );
            let insp2 = call(&review, "intake/inspect", json!({"slug": slug}));
            let adm2 = call(
                &review,
                "intake/admit",
                json!({
                    "slug": slug,
                    "revision": 2,
                    "targetHash": insp2["targetHash"],
                    "bundle": insp2["review"]["bundle"],
                }),
            );
            let c2 = adm2["cursor"].as_u64().unwrap();
            assert_eq!(adm2["status"], "admitted", "adm2={adm2}");
            let adm2_events = adm2["events"].as_array().unwrap();
            assert_eq!(
                adm2_events.last().unwrap()["payload"]["status"],
                "pending",
                "adm2={adm2}"
            );

            let sse_received_slot = Arc::new(Mutex::new(None::<(u64, Instant)>));
            let mut reader = open_sse(&server.addr, &slug, &read, c2);
            if phase_ms > 0 {
                thread::sleep(Duration::from_millis(phase_ms));
            }
            let slot_c = Arc::clone(&sse_received_slot);
            let sub_thread = thread::spawn(move || {
                let res = read_next_sse_status(&mut reader, "passed");
                *slot_c.lock().unwrap() = Some(res);
            });
            let action_start = Instant::now();
            run_once();
            let cmd_done = Instant::now();
            sub_thread.join().unwrap();
            let (seq2, sse_ts) = sse_received_slot.lock().unwrap().unwrap();
            let rec_start = Instant::now();
            let st2 = call(&read, "intake/status", json!({"slug": slug, "after": seq2}));
            let agent_done = Instant::now();
            assert_eq!(st2["cursor"].as_u64(), Some(seq2));
            let pass_cmd_ms = cmd_done.duration_since(action_start).as_secs_f64() * 1000.0;
            let pass_sse_ms = sse_ts.duration_since(action_start).as_secs_f64() * 1000.0;
            pass_cmd.push(pass_cmd_ms);
            pass_sse.push(pass_sse_ms);
            pass_live_delivery.push((pass_sse_ms - pass_cmd_ms).max(0.0));
            pass_reconcile.push(agent_done.duration_since(rec_start).as_secs_f64() * 1000.0);
            pass_total.push(agent_done.duration_since(action_start).as_secs_f64() * 1000.0);

            // --- Action 3: Approve and integrate ---
            let rec = m.metadata.get_repo("org", "app").unwrap().unwrap();
            let prop = &rec.track_state.proposals[&slug];
            let prepared = call(&review, "intake/inspect", json!({"slug": slug}));
            let mut body = prepared["approval"].clone();
            let payload = ket_crypto::canonical_proposal_approval_payload(
                &ket_server::hosted_workspace_id("org", "app"),
                &slug,
                "prod",
                &prop.base_frontier,
                &prop.patch_ids_digest(),
                "reviewer",
                None,
                body["nonce"].as_str().unwrap(),
                body["timestamp"].as_u64().unwrap(),
            )
            .unwrap();
            body["approverSignature"] = json!(reviewer.sign_bytes(&payload).unwrap());

            let sse_received_slot = Arc::new(Mutex::new(None::<(u64, Instant)>));
            let mut reader = open_sse(&server.addr, &slug, &read, seq2);
            if phase_ms > 0 {
                thread::sleep(Duration::from_millis(phase_ms));
            }
            let slot_c = Arc::clone(&sse_received_slot);
            let sub_thread = thread::spawn(move || {
                let res = read_next_sse_status(&mut reader, "integrated");
                *slot_c.lock().unwrap() = Some(res);
            });
            let action_start = Instant::now();
            call(&review, &format!("proposals/{slug}/approve"), body);
            let cmd_done = Instant::now();
            sub_thread.join().unwrap();
            let (seq3, sse_ts) = sse_received_slot.lock().unwrap().unwrap();
            let rec_start = Instant::now();
            let st3 = call(&read, "intake/status", json!({"slug": slug, "after": seq3}));
            let agent_done = Instant::now();
            assert_eq!(st3["status"], "integrated");
            assert_eq!(st3["cursor"].as_u64(), Some(seq3));
            let approve_cmd_ms = cmd_done.duration_since(action_start).as_secs_f64() * 1000.0;
            let approve_sse_ms = sse_ts.duration_since(action_start).as_secs_f64() * 1000.0;
            approve_cmd.push(approve_cmd_ms);
            approve_sse.push(approve_sse_ms);
            approve_delivery.push((approve_sse_ms - approve_cmd_ms).max(0.0));
            approve_reconcile.push(agent_done.duration_since(rec_start).as_secs_f64() * 1000.0);
            approve_total.push(agent_done.duration_since(action_start).as_secs_f64() * 1000.0);
        }

        eprintln!("Phase offset = {phase_ms} ms (cells={cells}):");
        eprintln!(
            "  Fail revision 1      : runner_cmd={:.2}ms | sse_from_start={:.2}ms | post_cmd_delivery={:.2}ms | reconcile={:.2}ms | agent_confirmed={:.2}ms",
            median(fail_cmd),
            median(fail_sse),
            median(fail_live_delivery),
            median(fail_reconcile),
            median(fail_total),
        );
        eprintln!(
            "  Pass revision 2      : runner_cmd={:.2}ms | sse_from_start={:.2}ms | post_cmd_delivery={:.2}ms | reconcile={:.2}ms | agent_confirmed={:.2}ms",
            median(pass_cmd),
            median(pass_sse),
            median(pass_live_delivery),
            median(pass_reconcile),
            median(pass_total),
        );
        eprintln!(
            "  Approve & integrate  : approve_cmd={:.2}ms | sse_from_start={:.2}ms | post_cmd_delivery={:.2}ms | reconcile={:.2}ms | agent_confirmed={:.2}ms",
            median(approve_cmd),
            median(approve_sse),
            median(approve_delivery),
            median(approve_reconcile),
            median(approve_total),
        );
    }

    // 2. Pure commit-to-SSE live delivery latency (excluding runner subprocess execution) & idle overhead.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    let m = &server.manager;
    let mut policy = CapabilityPolicy::operator_full();
    policy.can_attest_verification = true;
    m.create_or_update_org("org", "Org", OrgCapabilityPolicy::new("org", policy.clone()))
        .unwrap();
    m.create_repo("org", "app", RepoCapabilityOverride::default())
        .unwrap();
    let url = format!("{}/v1/repos/org/app", server.addr);
    let read = m.issue_tenant_token("org", "app", "outside", false).unwrap();
    let review = m
        .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
        .unwrap()
        .token;
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/app.py"), "def value():\n    return 1\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root.join("src"))
        .env("KET_HOME", root.join("up-home"))
        .args(["init", "--actor", "up"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let ws = KetWorkspaceServer::new_with_key_home(
        root.join("src"),
        None,
        McpProfile::Full,
        Some(root.join("up-home")),
    )
    .unwrap();
    let signer = ws.local_signer().unwrap();
    for key in [&signer, &reviewer] {
        m.enroll_repo_actor(
            "org",
            "app",
            &key.actor_id,
            &key.public_key_b64,
            Some(policy.clone()),
        )
        .unwrap();
    }
    fs::write(
        root.join("up.json"),
        serde_json::to_vec(&signer.public_only()).unwrap(),
    )
    .unwrap();
    let up_tok = m.issue_tenant_token("org", "app", "up", true).unwrap();
    remote::push_url(&ws, &url, Some(&RemoteAuth::bearer(up_tok))).unwrap();
    let http: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut r = http
        .post(format!("{url}/intake/configure"))
        .header("Authorization", format!("Bearer {review}"))
        .send_json(json!({"grants": {"outside": ["prod"]}}))
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let _ = r.body_mut().read_to_string();

    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", root.join("outside"))
        .env("KET_REMOTE_TOKEN", &read)
        .args([
            "clone",
            &url,
            "copy-outside",
            "--actor",
            "outside",
            "--trusted-key",
            "up.json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    fs::write(
        root.join("copy-outside/app.py"),
        "def value():\n    return 2\n",
    )
    .unwrap();
    for args in [
        &["land"][..],
        &["proposal", "create", "idle", "--base", "prod", "p_1_outside"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(root.join("copy-outside"))
            .env("KET_HOME", root.join("outside"))
            .env("KET_REMOTE_TOKEN", &read)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root.join("copy-outside"))
        .env("KET_HOME", root.join("outside"))
        .env("KET_REMOTE_TOKEN", &read)
        .args(["proposal", "submit", "idle", "--to", "origin", "--target", "prod"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sub: Value = serde_json::from_slice(&out.stdout).unwrap();
    let slug = sub["slug"].as_str().unwrap().to_owned();
    let cur = sub["cursor"].as_u64().unwrap();

    for (label, fallback_ms, n_streams) in [
        ("new_default_5000ms_1stream", 5000u64, 1usize),
        ("new_default_5000ms_16streams", 5000u64, 16usize),
        ("legacy_1000ms_16streams", 1000u64, 16usize),
    ] {
        m.set_intake_fallback_interval(Duration::from_millis(fallback_ms));
        let streams: Vec<_> = (0..n_streams)
            .map(|_| open_sse(&server.addr, &slug, &read, cur))
            .collect();
        thread::sleep(Duration::from_millis(100));
        let reads_start = m.intake_stream_read_count();
        let cpu_start = proc_cpu_ms();
        let wall_start = Instant::now();
        thread::sleep(Duration::from_secs(6));
        let wall_secs = wall_start.elapsed().as_secs_f64();
        let reads_delta = m.intake_stream_read_count() - reads_start;
        let cpu_delta_ms = (proc_cpu_ms() - cpu_start).max(0.0);
        eprintln!(
            "Idle [{label}]: wall={wall_secs:.2}s | streams={n_streams} | storage_reads={reads_delta} ({:.2} reads/s) | proc_cpu={cpu_delta_ms:.1}ms ({:.2}% of 1 core)",
            reads_delta as f64 / wall_secs,
            (cpu_delta_ms / (wall_secs * 1000.0)) * 100.0,
        );
        drop(streams);
        // Trigger a wake so dropped sockets release permits cleanly before next run.
        let _ = http
            .post(format!("{url}/intake/configure"))
            .header("Authorization", format!("Bearer {review}"))
            .send_json(json!({"grants": {"outside": ["prod"]}}));
        thread::sleep(Duration::from_millis(100));
    }
}
