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
