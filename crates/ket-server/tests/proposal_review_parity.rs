//! End-to-end parity tests verifying that `ket-server` hosted Proposal review uses
//! `ket-workspace`'s pure in-memory `ProposalReviewContext` without tempdirs/locks/workers
//! and produces identical review output and permission enforcement to local `ket-workspace`
//! and strictly read-only `ReadOnlyWorkspaceSnapshot` review.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_server::{KetServerConfig, KetServerHandle};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::{
    init_ket_workspace_in, KetWorkspaceServer, McpProfile, ProposalReviewContext,
    ReadOnlyWorkspaceSnapshot,
};
use serde_json::{json, Value};
use std::fs;

fn signed_call(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        let sig = key.sign_bytes(&payload).unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(sig);
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

#[test]
fn ket_server_proposal_review_matches_local_and_readonly_ket_workspace_review() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    let manager = &server.manager;
    let policy = CapabilityPolicy::operator_full();
    manager
        .create_or_update_org("org", "Org", OrgCapabilityPolicy::new("org", policy.clone()))
        .unwrap();
    manager
        .create_repo("org", "app", RepoCapabilityOverride::default())
        .unwrap();

    // Seed identical genesis in upstream and contributor workspaces.
    let up_dir = root.join("upstream");
    let up_home = root.join("up-home");
    let contrib_dir = root.join("contrib");
    let contrib_home = root.join("contrib-home");
    for d in [&up_dir, &contrib_dir] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("app.py"), "def rate():\n    return 10\n").unwrap();
    }

    let (_, _, up_key) = init_ket_workspace_in(&up_dir, "up", Some(&up_home)).unwrap();
    let (_, _, contrib_key) =
        init_ket_workspace_in(&contrib_dir, "outside", Some(&contrib_home)).unwrap();
    let reviewer_key = ActorKeyPair::generate("reviewer").unwrap();

    for key in [&up_key, &reviewer_key] {
        manager
            .enroll_repo_actor(
                "org",
                "app",
                &key.actor_id,
                &key.public_key_b64,
                Some(policy.clone()),
            )
            .unwrap();
    }

    let up_ws = KetWorkspaceServer::new_with_key_home(
        &up_dir,
        None,
        McpProfile::Full,
        Some(up_home),
    )
    .unwrap();
    let repo_url = format!("{}/v1/repos/org/app", server.addr);
    let up_token = manager.issue_tenant_token("org", "app", "up", true).unwrap();
    remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(up_token))).unwrap();

    // Contributor lands a change and exports a signed Proposal bundle.
    let mut contrib_ws = KetWorkspaceServer::new_with_key_home(
        &contrib_dir,
        None,
        McpProfile::Full,
        Some(contrib_home),
    )
    .unwrap();
    let landed = signed_call(
        &mut contrib_ws,
        "ket_land",
        json!({
            "actorId": "outside",
            "symbol": "app::rate",
            "code": "def rate():\n    return 25\n",
        }),
        &contrib_key,
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let patch_id = landed["patchId"].as_str().unwrap().to_owned();
    let created = signed_call(
        &mut contrib_ws,
        "ket_proposal_create",
        json!({
            "actorId": "outside",
            "slug": "rate-bump",
            "baseTrack": "prod",
            "patchIds": [patch_id],
        }),
        &contrib_key,
    );
    assert_eq!(created["ok"], true, "{created}");
    let (bundle_bytes, _) = contrib_ws.signed_proposal("rate-bump").unwrap();
    let bundle_str = String::from_utf8(bundle_bytes.clone()).unwrap();

    // Configure hosted intake grant and submit + inspect via ket-server HTTP API.
    let review_token = manager
        .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
        .unwrap()
        .token;
    let contrib_token = manager
        .issue_tenant_token("org", "app", "outside", false)
        .unwrap();
    let http: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();

    let post = |auth: &str, path: &str, body: Value| -> (u16, Value) {
        let mut res = http
            .post(format!("{repo_url}/{path}"))
            .header("Authorization", format!("Bearer {auth}"))
            .send_json(body)
            .unwrap();
        (
            res.status().as_u16(),
            res.body_mut().read_json::<Value>().unwrap(),
        )
    };

    let (cfg_code, cfg_body) = post(
        &review_token,
        "intake/configure",
        json!({"grants": {"outside": ["prod"]}}),
    );
    assert_eq!(cfg_code, 200, "{cfg_body}");

    let (sub_code, sub_body) = post(
        &contrib_token,
        "intake/submit",
        json!({"repository": "org/app", "target": "prod", "bundle": bundle_str}),
    );
    assert_eq!(sub_code, 200, "{sub_body}");
    let slug = sub_body["slug"].as_str().unwrap();

    let (insp_code, insp_body) = post(&review_token, "intake/inspect", json!({"slug": slug}));
    assert_eq!(insp_code, 200, "{insp_body}");
    let hosted_review = &insp_body["review"];

    // Compare against local KetWorkspaceServer, ReadOnlyWorkspaceSnapshot, and pure ProposalReviewContext.
    let local_offer = up_ws.hosted_offer(&bundle_bytes, "prod", &policy).unwrap();
    let ro_snap = ReadOnlyWorkspaceSnapshot::load(&up_dir).unwrap();
    let ro_offer = ro_snap
        .review_proposal_bundle(&bundle_bytes, "prod", &[], &policy)
        .unwrap();
    let mem_offer = ProposalReviewContext::from_persisted_state(
        up_ws.genesis_graph.clone(),
        up_ws.repo.graph.clone(),
        up_ws.tracks.export_persisted_state(),
        up_ws.excised_patch_ids.clone(),
    )
    .review_offer(&bundle_bytes, "prod", &[], &policy)
    .unwrap();

    assert_eq!(hosted_review, &local_offer.view);
    assert_eq!(hosted_review, &ro_offer.view);
    assert_eq!(hosted_review, &mem_offer.view);

    // Tampered bundle is rejected consistently by ket-server and local/read-only engines.
    let tampered = bundle_str.replacen("rate-bump", "rate-xump", 1);
    let (bad_code, _) = post(
        &contrib_token,
        "intake/submit",
        json!({"repository": "org/app", "target": "prod", "bundle": tampered}),
    );
    assert_eq!(bad_code, 400);
    assert!(ro_snap
        .review_proposal_bundle(tampered.as_bytes(), "prod", &[], &policy)
        .is_err());
    assert!(up_ws
        .hosted_offer(tampered.as_bytes(), "prod", &policy)
        .is_err());
}
