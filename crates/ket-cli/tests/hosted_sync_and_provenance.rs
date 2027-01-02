//! CLI integration test for `ket push` / `ket pull` over HTTP(S) against a live `ket-server`
//! and `ket provenance export` / `ket provenance verify`.

use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_server::{KetServerConfig, KetServerHandle};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

const fn ket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ket")
}

fn run_ket(args: &[&str], ket_home: &Path) -> String {
    let out = Command::new(ket_bin())
        .args(args)
        .env("KET_HOME", ket_home)
        .output()
        .expect("run ket cli");
    assert!(
        out.status.success(),
        "ket {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn cli_push_pull_and_provenance_export_against_hosted_ket_server() {
    let srv_dir = tempdir().unwrap();
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "cli-admin").unwrap();
    let mut server = KetServerHandle::start(cfg).unwrap();

    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "cli-app", RepoCapabilityOverride::default())
        .unwrap();
    let token = server
        .manager
        .issue_tenant_token("acme", "cli-app", "dev-cli", true)
        .unwrap();
    let remote_url = format!("{}/v1/repos/acme/cli-app", server.addr);

    let client_a = tempdir().unwrap();
    let proj_a = client_a.path().join("app");
    let home_a = client_a.path().join("home");
    fs::create_dir_all(&proj_a).unwrap();
    fs::write(
        proj_a.join("calc.py"),
        "def compute(x):\n    return x + 1\n",
    )
    .unwrap();

    run_ket(
        &["init", proj_a.to_str().unwrap(), "--actor", "dev-cli"],
        &home_a,
    );
    let cfg_a: serde_json::Value =
        serde_json::from_slice(&fs::read(proj_a.join(".ket/config.json")).unwrap()).unwrap();
    let dev_cli_pk = cfg_a["publicKeys"]["dev-cli"]
        .as_str()
        .unwrap()
        .to_string();
    server
        .manager
        .enroll_repo_actor("acme", "cli-app", "dev-cli", &dev_cli_pk, None)
        .unwrap();
    let dev_cli_pub_path = client_a.path().join("dev-cli-pub.json");
    fs::write(
        &dev_cli_pub_path,
        serde_json::to_vec_pretty(&ket_crypto::ActorKeyPair {
            actor_id: "dev-cli".to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: dev_cli_pk,
            private_key_b64: None,
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        proj_a.join("calc.py"),
        "def compute(x):\n    return x + 42\n",
    )
    .unwrap();
    run_ket(
        &[
            "land",
            proj_a.to_str().unwrap(),
            "-m",
            "Update compute constant",
            "--unsafe-unsandboxed-witnesses",
        ],
        &home_a,
    );

    let push_out = run_ket(
        &[
            "push",
            proj_a.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
        ],
        &home_a,
    );
    let push_json: serde_json::Value = serde_json::from_str(push_out.trim()).unwrap();
    assert_eq!(push_json["frontier"], "F1");
    assert_eq!(push_json["new_entries"], 1);

    let client_b = tempdir().unwrap();
    let proj_b = client_b.path().join("app");
    let home_b = client_b.path().join("home");
    fs::create_dir_all(&proj_b).unwrap();
    let tofu_pull = Command::new(ket_bin())
        .args([
            "pull",
            proj_b.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
        ])
        .env("KET_HOME", &home_b)
        .output()
        .expect("run untrusted ket pull");
    assert!(
        !tofu_pull.status.success(),
        "expected TOFU pull without trusted key or CA to fail closed"
    );

    let pull_out = run_ket(
        &[
            "pull",
            proj_b.to_str().unwrap(),
            &remote_url,
            "--token",
            &token,
            "--trusted-key",
            dev_cli_pub_path.to_str().unwrap(),
        ],
        &home_b,
    );
    let pull_json: serde_json::Value = serde_json::from_str(pull_out.trim()).unwrap();
    assert_eq!(pull_json["frontier"], "F1");
    assert_eq!(pull_json["new_entries"], 1);

    let bundle_path = client_a.path().join("slsa-bundle.json");
    run_ket(
        &[
            "provenance",
            "export",
            "--remote",
            &remote_url,
            "--token",
            &token,
            "--out",
            bundle_path.to_str().unwrap(),
        ],
        &home_a,
    );
    assert!(bundle_path.is_file());

    let outside_dir = tempdir().unwrap();
    let fail_outside = Command::new(ket_bin())
        .args([
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            outside_dir.path().to_str().unwrap(),
        ])
        .env("KET_HOME", &home_a)
        .output()
        .expect("run ket provenance verify outside repo");
    assert!(
        !fail_outside.status.success(),
        "expected provenance verify outside repo without trusted keys to fail closed"
    );
    assert!(
        !outside_dir.path().join(".ket").exists(),
        "provenance verify must not initialize .ket in an uninitialized directory"
    );

    let fail_untrusted_ca = Command::new(ket_bin())
        .args([
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ])
        .env("KET_HOME", &home_a)
        .output()
        .expect("run ket provenance verify without server CA key");
    assert!(
        !fail_untrusted_ca.status.success(),
        "expected provenance verify without trusted server CA key to fail closed"
    );

    let ca_key_path = client_a.path().join("server-ca-pub.json");
    fs::write(
        &ca_key_path,
        serde_json::to_vec_pretty(&server.manager.ca.ca_public_key()).unwrap(),
    )
    .unwrap();
    let verify_out = run_ket(
        &[
            "provenance",
            "verify",
            bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
            "--trusted-key",
            ca_key_path.to_str().unwrap(),
        ],
        &home_a,
    );
    let verify_json: serde_json::Value = serde_json::from_str(verify_out.trim()).unwrap();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["auditChainValid"], true);
    assert_eq!(verify_json["auditSignaturesVerified"], true);
    assert_eq!(verify_json["statementSignatureVerified"], true);
    assert_eq!(verify_json["tipAttestationVerified"], true);
    assert_eq!(verify_json["checkedAuditEntries"], 1);

    let local_bundle_path = client_a.path().join("local-slsa-bundle.json");
    run_ket(
        &[
            "provenance",
            "export",
            proj_a.to_str().unwrap(),
            "--out",
            local_bundle_path.to_str().unwrap(),
        ],
        &home_a,
    );
    let local_verify_out = run_ket(
        &[
            "provenance",
            "verify",
            local_bundle_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ],
        &home_a,
    );
    let local_verify_json: serde_json::Value =
        serde_json::from_str(local_verify_out.trim()).unwrap();
    assert_eq!(local_verify_json["ok"], true);
    assert_eq!(local_verify_json["auditChainValid"], true);
    assert_eq!(local_verify_json["auditSignaturesVerified"], true);
    assert_eq!(local_verify_json["statementSignatureVerified"], true);
    assert_eq!(local_verify_json["checkedAuditEntries"], 1);

    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&local_bundle_path).unwrap()).unwrap();
    tampered["subject"][0]["digest"]["merkle_sha512"] = serde_json::Value::String("0".repeat(128));
    let tampered_path = client_a.path().join("tampered-slsa-bundle.json");
    fs::write(&tampered_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let fail_tampered = Command::new(ket_bin())
        .args([
            "provenance",
            "verify",
            tampered_path.to_str().unwrap(),
            "--repo",
            proj_a.to_str().unwrap(),
        ])
        .env("KET_HOME", &home_a)
        .output()
        .expect("run ket provenance verify on tampered bundle");
    assert!(
        !fail_tampered.status.success(),
        "expected tampered bundle to fail CLI verification"
    );

    server.stop();
}

#[test]
fn outbound_runner_checks_then_publishes_signed_push_and_verifies_offline() {
    use serde_json::{json, Value};
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let mut server = KetServerHandle::start(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "synthetic-admin").unwrap(),
    )
    .unwrap();
    let mgr = &server.manager;
    let mut ceiling = CapabilityPolicy::operator_full();
    ceiling.can_attest_verification = true;
    mgr.create_or_update_org("org", "Org", OrgCapabilityPolicy::new("org", ceiling))
        .unwrap();
    mgr.create_repo("org", "sample", RepoCapabilityOverride::default())
        .unwrap();
    let runner = ket_crypto::ActorKeyPair::generate("runner").unwrap();
    let key = root.join("key");
    fs::write(&key, serde_json::to_vec(&runner).unwrap()).unwrap();
    mgr.enroll_repo_actor(
        "org",
        "sample",
        "runner",
        &runner.public_key_b64,
        Some(CapabilityPolicy {
            can_attest_verification: true,
            ..Default::default()
        }),
    )
    .unwrap();
    let runner_token = mgr
        .issue_tenant_token("org", "sample", "runner", false)
        .unwrap();
    let token = mgr
        .issue_tenant_token("org", "sample", "author", true)
        .unwrap();
    let url = format!("{}/v1/repos/org/sample", server.addr);
    let home = root.join("home");
    let project = root.join("project");
    let src = project.to_str().unwrap();
    fs::create_dir(&project).unwrap();
    fs::write(project.join("calc.py"), "def f():\n    return 1\n").unwrap();
    run_ket(&["init", src, "--actor", "author"], &home);
    fs::write(project.join("calc.py"), "def f():\n    return 2\n").unwrap();
    run_ket(
        &[
            "land",
            src,
            "-m",
            "Change result",
            "--unsafe-unsandboxed-witnesses",
        ],
        &home,
    );
    let cfg: Value =
        serde_json::from_slice(&fs::read(project.join(".ket/config.json")).unwrap()).unwrap();
    mgr.enroll_repo_actor(
        "org",
        "sample",
        "author",
        cfg["publicKeys"]["author"].as_str().unwrap(),
        Some(CapabilityPolicy::operator_full()),
    )
    .unwrap();
    let local = root.join("local.json");
    if !ket_lang::sandbox::probe_sandbox_capabilities().full_isolation() {
        eprintln!("OS isolation unavailable");
        return;
    }
    run_ket(
        &[
            "provenance",
            "export",
            src,
            "--self-attest",
            "--repo-uri",
            "ket://org/sample",
            "--out",
            local.to_str().unwrap(),
        ],
        &home,
    );
    assert!(run_ket(
        &[
            "provenance",
            "verify",
            local.to_str().unwrap(),
            "--repo",
            src
        ],
        &home
    )
    .contains("self_attested"));
    let author = mgr
        .authenticate_tenant("org", "sample", Some(&token), None, false)
        .unwrap();
    let local_bundle: Value = serde_json::from_slice(&fs::read(&local).unwrap()).unwrap();
    mgr.verifier_rpc(
        &author,
        "self",
        &json!({"proof":local_bundle["verificationAttestation"]}),
    )
    .unwrap();
    let staged = root.join("staged");
    run_ket(&["push", src, staged.to_str().unwrap()], &home);
    let head: Value = serde_json::from_slice(&fs::read(staged.join("HEAD")).unwrap()).unwrap();
    let mut inventory = Value::Null;
    for dir in fs::read_dir(staged.join("objects")).unwrap() {
        for file in fs::read_dir(dir.unwrap().path()).unwrap() {
            let file = file.unwrap();
            let data = fs::read(file.path()).unwrap();
            let name = file.file_name();
            let name = name.to_str().unwrap();
            if name == format!("{}.json", head["manifest"].as_str().unwrap()) {
                inventory = serde_json::from_slice(&data).unwrap();
            }
            mgr.objects.put_object("org/sample", name, &data).unwrap();
        }
    }
    let push = json!({"head":head,"inventory":inventory});
    let mcp = |name: &str| {
        let mut res=ureq::post(format!("{url}/mcp")).header("Authorization",format!("Bearer {token}")).send_json(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{"push":push}}})).unwrap();
        let v: Value = res.body_mut().read_json().unwrap();
        serde_json::from_str::<Value>(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let run = || {
        let out = Command::new(ket_bin())
            .args([
                "runner",
                "--remote",
                &url,
                "--key",
                key.to_str().unwrap(),
                "--builder-id",
                "ket-runner://org/a",
                "--toolchain",
                "fixture",
                "--once",
            ])
            .env("KET_RUNNER_TOKEN", &runner_token)
            .env("KET_TRUST_PROJECT_RUNNERS", "1")
            .env("KET_SYNTHETIC_CANARY", "synthetic-canary-199")
            .env("KET_HOME", root.join("isolated"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    assert_eq!(mcp("ket_check")["status"], "infrastructure_unavailable");
    run();
    assert_eq!(mcp("ket_check")["status"], "pending");
    run();
    let checked = mcp("ket_check");
    assert_eq!(checked["status"], "passed", "{checked}");
    assert!(mgr
        .metadata
        .get_repo("org", "sample")
        .unwrap()
        .unwrap()
        .head
        .is_none());
    assert_eq!(mcp("ket_land")["status"], "landed");
    let caller = mgr
        .authenticate_tenant("org", "sample", Some(&token), None, false)
        .unwrap();
    let bundle = mgr.export_provenance(&caller).unwrap();
    assert_eq!(bundle.verification_tier, "runner_attested");
    let mut keys = ket_crypto::KeyRegistry::default();
    keys.register_public_key("author", cfg["publicKeys"]["author"].as_str().unwrap());
    let ca = mgr.ca.ca_public_key();
    keys.register_public_key(&ca.actor_id, &ca.public_key_b64);
    keys.register_public_key("runner", &runner.public_key_b64);
    assert!(!ket_crypto::verify_slsa_provenance_bundle(&bundle, Some(&keys), &[]).ok);
    let report = ket_crypto::provenance::verify_with_runners(
        &bundle,
        Some(&keys),
        &[],
        &["runner".to_string()].into(),
    );
    assert!(report.ok, "{report:?}");
    let reviewer = ket_crypto::ActorKeyPair::generate("review").unwrap();
    mgr.enroll_repo_actor(
        "org",
        "sample",
        "review",
        &reviewer.public_key_b64,
        Some(CapabilityPolicy::operator_full()),
    )
    .unwrap();
    let review_token = mgr
        .issue_tenant_token("org", "sample", "review", true)
        .unwrap();
    let reviewer_caller = mgr
        .authenticate_tenant("org", "sample", Some(&review_token), None, false)
        .unwrap();
    let (mut tracks, state) = mgr.get_repo_tracks("org", "sample").unwrap();
    let id = state.tracks["dev"].patch_ids[0].clone();
    let target = tracks.definitions.get_mut("staging").unwrap();
    target.min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    target.require_approval = true;
    mgr.update_repo_tracks("org", "sample", &tracks).unwrap();
    let p = mgr
        .create_proposal(
            &caller,
            ket_server::CreateProposalRequest {
                slug: "change".into(),
                base_track: Some("staging".into()),
                author: "author".into(),
                patch_ids: vec![id.clone()],
            },
        )
        .unwrap();
    let check = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_check","arguments":{"slug":"change"}}});
    assert!(mgr.handle_mcp_rpc(&caller, &check).is_err());
    assert!(mgr.verifier_rpc(&caller, "register", &json!({})).is_err());
    let check_state = || {
        let v = mgr.handle_mcp_rpc(&reviewer_caller, &check).unwrap();
        serde_json::from_str::<Value>(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    assert_eq!(check_state()["status"], "pending");
    let worker = mgr
        .authenticate_tenant("org", "sample", Some(&runner_token), None, false)
        .unwrap();
    let claim = mgr.verifier_rpc(&worker, "claim", &json!({})).unwrap();
    let mut outdated = bundle.verification_attestation.unwrap().statement;
    outdated.subject = serde_json::from_value(claim["job"]["subject"].clone()).unwrap();
    outdated.lease = claim["job"]["lease"].as_str().unwrap().into();
    let submit = json!({"id":claim["id"],"proof":outdated.sign(&runner).unwrap()});
    tracks
        .definitions
        .get_mut("staging")
        .unwrap()
        .allowed_builder_ids = vec!["ket-runner://org/*".into()];
    mgr.update_repo_tracks("org", "sample", &tracks).unwrap();
    assert!(matches!(
        mgr.verifier_rpc(&worker, "submit", &submit),
        Err(ket_server::TenantError::Conflict(_))
    ));
    assert_eq!(check_state()["status"], "pending");
    run();
    assert_eq!(check_state()["status"], "passed");
    assert!(
        mgr.get_repo_tracks("org", "sample").unwrap().1.tracks["staging"]
            .patch_ids
            .is_empty()
    );
    let mut advanced = mgr.metadata.get_repo("org", "sample").unwrap().unwrap();
    advanced
        .track_state
        .tracks
        .get_mut("staging")
        .unwrap()
        .frontier_index += 1;
    advanced
        .track_state
        .proposals
        .get_mut("change")
        .unwrap()
        .base_frontier = advanced.track_state.tracks["staging"].frontier_label();
    mgr.metadata
        .compare_and_swap_repo(advanced.version, advanced)
        .unwrap();
    let reused = check_state();
    assert_eq!(reused["status"], "passed");
    assert_eq!(reused["evaluatedFrontier"], p.base_frontier);
    let p = mgr.get_repo_tracks("org", "sample").unwrap().1.proposals["change"].clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bytes = ket_crypto::canonical_proposal_approval_payload(
        &ket_server::hosted_workspace_id("org", "sample"),
        "change",
        "staging",
        &p.base_frontier,
        &p.patch_ids_digest(),
        "review",
        None,
        "unique-199",
        now,
    )
    .unwrap();
    mgr.approve_proposal(
        &reviewer_caller,
        "change",
        &ket_server::ApproveProposalRequest {
            approver_id: "review".into(),
            approver_signature: reviewer.sign_bytes(&bytes).unwrap(),
            target_track: Some("staging".into()),
            nonce: "unique-199".into(),
            timestamp: now,
            approver_cert: None,
            approver_cert_chain: vec![],
        },
    )
    .unwrap();
    assert_eq!(
        mgr.get_repo_tracks("org", "sample").unwrap().1.tracks["staging"].patch_ids,
        vec![id]
    );
    #[cfg(unix)]
    {
        let admin_token = mgr
            .issue_tenant_token_with_options("org", "sample", "review", true, true, 300)
            .unwrap();
        let admin = mgr
            .authenticate_tenant("org", "sample", Some(&admin_token.token), None, false)
            .unwrap();
        mgr.verifier_rpc(
            &admin,
            "configure",
            &json!({"tests":{"probes":[["/bin/sh","-c","echo \"$KET_WITNESS_CANARY\"; exit 1"]]}}),
        )
        .unwrap();
        let mut events = mgr.subscribe_repo_events("org", "sample");
        let req = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ket_check","arguments":{}}});
        mgr.handle_mcp_rpc(&caller, &req).unwrap();
        run();
        let mut kinds = Vec::new();
        while let Ok(event) = events.try_recv() {
            assert!(!event
                .event
                .payload
                .to_string()
                .contains("synthetic-canary-199"));
            if event.event.event_type == "proposal.verification" {
                assert_eq!(
                    event.event.payload["status"], "checks_failed",
                    "{:?}",
                    event.event.payload
                );
                assert_eq!(event.event.payload["verificationResult"]["loop2"], false);
                assert_eq!(
                    event.event.payload["verificationResult"]["firstFailure"],
                    "probe-1"
                );
            }
            kinds.push(event.event.event_type);
        }
        assert!(
            kinds.iter().any(|s| s == "security.canary_leak"),
            "{kinds:?}"
        );
        assert!(kinds.iter().any(|s| s == "proposal.verification"));
    }

    server.stop();
}

#[test]
fn detached_proposal_proof_is_the_last_gate_on_reopen() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ket_workspace::{KetWorkspaceServer, McpProfile};
    use serde_json::json;
    if !ket_lang::sandbox::probe_sandbox_capabilities().full_isolation() {
        return;
    }
    let fixture = tempdir().unwrap();
    let home = fixture.path().join("home");
    let project = fixture.path().join("src");
    let src = project.to_str().unwrap();
    fs::create_dir(&project).unwrap();
    fs::write(project.join("value.py"), "def amount():\n    return 1\n").unwrap();
    run_ket(&["init", src, "--actor", "owner"], &home);
    fs::write(project.join("value.py"), "def amount():\n    return 2\n").unwrap();
    run_ket(&["land", src, "-m", "Update amount"], &home);
    let open = || {
        KetWorkspaceServer::new_with_key_home(&project, None, McpProfile::Full, Some(home.clone()))
            .unwrap()
    };
    let mut ws = open();
    let key = ket_crypto::ActorKeyPair::generate("runner").unwrap();
    let path = fixture.path().join("runner.json");
    fs::write(&path, serde_json::to_vec(&key).unwrap()).unwrap();
    ws.register_public_key_agent(
        "runner",
        &key.public_key_b64,
        CapabilityPolicy {
            can_attest_verification: true,
            ..CapabilityPolicy::default()
        },
    );
    ws.tracks
        .tracks
        .get_mut("staging")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    let mut args = json!({"slug":"review","actorId":"owner","baseTrack":"staging","patchIds":ws.tracks.tracks["dev"].patch_ids,"prepareOnly":true});
    let prep = ws.call_tool("ket_proposal_create", &args).unwrap();
    let bytes = STANDARD
        .decode(prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    args["signature"] = json!(ws.local_signer().unwrap().sign_bytes(&bytes).unwrap());
    args["prepareOnly"] = json!(false);
    args["nonce"] = prep["nonce"].clone();
    args["timestamp"] = prep["timestamp"].clone();
    let result = ws.call_tool("ket_proposal_create", &args).unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(ws.tracks.tracks["staging"].frontier_index, 0);
    drop(ws);
    let job = fs::read_dir(project.join(".ket/verification"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    run_ket(
        &[
            "runner",
            "--job",
            job.to_str().unwrap(),
            "--key",
            path.to_str().unwrap(),
            "--builder-id",
            "ket-runner://lab/a",
            "--toolchain",
            "fixture",
        ],
        &fixture.path().join("worker"),
    );
    assert_eq!(open().tracks.tracks["staging"].frontier_index, 1);
}
