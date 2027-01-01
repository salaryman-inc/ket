//! Integration tests for Issue #211 in `ket-server`:
//! syncing declarative custom track topologies & heads across hosted `ket-server` and filesystem
//! remotes, and enforcing `OrgCapabilityPolicy` glob-matched track ceilings (`*-prod`, `prod*`).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, TracksConfig, VerificationTier};
use ket_crypto::{
    sign_patch, ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, OrgTrackPolicyRule,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::{init_ket_workspace_with_options, InitKeyMode, KetWorkspaceServer, McpProfile};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

fn signed_tool(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    signer: &ActorKeyPair,
) -> Result<Value, String> {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args)?;
    if prep["ok"] != true {
        return Ok(prep);
    }
    args["prepareOnly"] = json!(false);
    if !prep["unsignedPatch"].is_null() {
        let mut patch: CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).map_err(|e| e.to_string())?;
        let sig = sign_patch(&mut patch, signer)?;
        args["clientSignature"] = json!(sig);
    } else if let Some(b64) = prep["canonicalPayloadB64"].as_str() {
        let payload = B64.decode(b64).map_err(|e| e.to_string())?;
        let sig = signer.sign_bytes(&payload)?;
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        match tool {
            "ket_proposal_approve" => args["approverSignature"] = json!(sig),
            _ => args["signature"] = json!(sig),
        }
    }
    ws.call_tool(tool, &args)
}

fn attach_fast_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
}

#[test]
fn ket_server_syncs_custom_dag_topology_and_enforces_org_glob_ceilings() {
    let srv_dir = tempdir().unwrap();
    let admin_token = "admin-secret-211";
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let server = KetServerHandle::start(cfg).unwrap();
    let agent = http_agent();
    let base = server.addr.clone();

    let mut org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    org_policy.track_policies.push(OrgTrackPolicyRule {
        track_pattern: "*-prod".to_string(),
        require_approval: true,
        min_verification_tier: VerificationTier::RunnerAttested,
        require_protected: true,
        required_integrate_from: vec!["qa".to_string(), "canary".to_string()],
        forbid_disabled_secret_scope: true,
    });

    let org_resp = agent
        .post(&format!("{base}/v1/orgs"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme Corp",
            "policy": org_policy
        }))
        .unwrap();
    assert_eq!(org_resp.status().as_u16(), 201);

    let bad_tracks: TracksConfig = serde_json::from_value(json!({
        "defaultLanding": "dev",
        "defaultProposalBase": "eu-prod",
        "definitions": {
            "dev": { "requireApproval": false },
            "qa": { "integrateFrom": ["dev"], "requireApproval": false },
            "eu-prod": {
                "integrateFrom": ["qa"],
                "requireApproval": false,
                "minVerificationTier": "runner_attested",
                "protected": true
            }
        }
    }))
    .unwrap();

    let bad_repo_resp = agent
        .post(&format!("{base}/v1/orgs/acme/repos"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": "bad-billing", "tracks": bad_tracks }))
        .unwrap();
    assert_eq!(
        bad_repo_resp.status().as_u16(),
        403,
        "repo creation violating *-prod org glob ceiling must fail closed"
    );

    let repo_resp = agent
        .post(&format!("{base}/v1/orgs/acme/repos"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": "billing" }))
        .unwrap();
    assert_eq!(repo_resp.status().as_u16(), 201);

    let put_bad_tracks = agent
        .put(&format!("{base}/v1/repos/acme/billing/tracks"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(&bad_tracks)
        .unwrap();
    assert_eq!(
        put_bad_tracks.status().as_u16(),
        403,
        "PUT /tracks violating *-prod org glob ceiling must fail closed"
    );

    let ws_dir = tempdir().unwrap();
    let bad_root = ws_dir.path().join("bad-repo");
    let bad_home = ws_dir.path().join("bad-home");
    fs::create_dir_all(bad_root.join("src")).unwrap();
    fs::write(
        bad_root.join("src/price.ts"),
        "export function price(): number { return 10; }\n",
    )
    .unwrap();
    let (_, _, bad_op) = init_ket_workspace_with_options(
        &bad_root,
        Some("alice"),
        Some(&bad_home),
        &InitKeyMode::NewIdentity,
        Some(bad_tracks),
    )
    .unwrap();

    let enroll = agent
        .post(&format!("{base}/v1/repos/acme/billing/actors"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "alice",
            "publicKeyB64": bad_op.public_key_b64,
            "policy": CapabilityPolicy::operator_full()
        }))
        .unwrap();
    assert!(matches!(enroll.status().as_u16(), 200 | 201));

    let mut tok_resp = agent
        .post(&format!("{base}/v1/repos/acme/billing/tokens"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "alice",
            "canWrite": true
        }))
        .unwrap();
    assert!(matches!(tok_resp.status().as_u16(), 200 | 201));
    let tok_body: Value = tok_resp.body_mut().read_json().unwrap();
    let bearer = tok_body["token"].as_str().unwrap().to_string();

    let mut bad_ws =
        KetWorkspaceServer::new_with_key_home(&bad_root, None, McpProfile::Full, Some(bad_home))
            .unwrap();
    attach_fast_ts_verifier(&mut bad_ws);
    let landed_a = signed_tool(
        &mut bad_ws,
        "ket_land",
        json!({
            "actorId": "alice",
            "symbol": "price",
            "code": "export function price(): number { return 25; }"
        }),
        &bad_op,
    )
    .unwrap();
    assert_eq!(landed_a["ok"], true, "{landed_a}");
    let pid_a = landed_a["patchId"].as_str().unwrap().to_string();

    let repo_url = format!("{base}/v1/repos/acme/billing");
    let auth = RemoteAuth::bearer(bearer);
    let bad_push = remote::push_url(&bad_ws, &repo_url, Some(&auth));
    assert!(
        bad_push.is_err(),
        "sync push with non-compliant *-prod track definition must fail closed: {bad_push:?}"
    );

    let good_tracks: TracksConfig = serde_json::from_value(json!({
        "defaultLanding": "dev",
        "defaultProposalBase": "eu-prod",
        "definitions": {
            "dev": { "requireApproval": false, "secretScope": null },
            "qa": { "integrateFrom": ["dev"], "requireApproval": false, "secretScope": null },
            "eu-prod": {
                "integrateFrom": ["qa"],
                "requireApproval": true,
                "minVerificationTier": "runner_attested",
                "secretScope": "secrets/eu-prod",
                "protected": true
            }
        }
    }))
    .unwrap();

    let put_good_tracks = agent
        .put(&format!("{base}/v1/repos/acme/billing/tracks"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(&good_tracks)
        .unwrap();
    assert_eq!(put_good_tracks.status().as_u16(), 200);

    let mut ws_a = bad_ws;
    let op_a = bad_op;
    let fix_eu = signed_tool(
        &mut ws_a,
        "ket_track_update",
        json!({
            "actorId": "alice",
            "name": "eu-prod",
            "requireApproval": true,
            "secretScope": "secrets/eu-prod"
        }),
        &op_a,
    )
    .unwrap();
    assert_eq!(fix_eu["ok"], true, "{fix_eu}");

    let fix_qa = signed_tool(
        &mut ws_a,
        "ket_track_update",
        json!({
            "actorId": "alice",
            "name": "qa",
            "secretScope": null
        }),
        &op_a,
    )
    .unwrap();
    assert_eq!(fix_qa["ok"], true, "{fix_qa}");

    let int_qa = signed_tool(
        &mut ws_a,
        "ket_integrate",
        json!({ "fromTrack": "dev", "toTrack": "qa", "integratedBy": "alice" }),
        &op_a,
    )
    .unwrap();
    assert_eq!(int_qa["ok"], true, "{int_qa}");

    let push_ok = remote::push_url(&ws_a, &repo_url, Some(&auth)).unwrap();
    assert_eq!(push_ok.new_entries, 1);

    let mut get_tracks_resp = agent
        .get(&format!("{base}/v1/repos/acme/billing/tracks"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(get_tracks_resp.status().as_u16(), 200);
    let fetched: Value = get_tracks_resp.body_mut().read_json().unwrap();
    assert_eq!(fetched["config"]["defaultLanding"], "dev");
    assert_eq!(fetched["config"]["defaultProposalBase"], "eu-prod");
    assert_eq!(fetched["tracks"]["qa"]["patchIds"], json!([pid_a]));
    assert_eq!(fetched["tracks"]["eu-prod"]["patchIds"], json!([]));

    let root_b = ws_dir.path().join("repo-b");
    let home_b = ws_dir.path().join("home-b");
    fs::create_dir_all(root_b.join("src")).unwrap();
    fs::write(
        root_b.join("src/price.ts"),
        "export function price(): number { return 10; }\n",
    )
    .unwrap();
    init_ket_workspace_with_options(
        &root_b,
        Some("bob"),
        Some(&home_b),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();
    let mut ws_b =
        KetWorkspaceServer::new_with_key_home(&root_b, None, McpProfile::Full, Some(home_b))
            .unwrap();
    ws_b.register_public_key_agent(
        "alice",
        &op_a.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    attach_fast_ts_verifier(&mut ws_b);

    let pull_ok = remote::pull_url(&mut ws_b, &repo_url, Some(&auth)).unwrap();
    assert_eq!(pull_ok.new_entries, 1);
    assert_eq!(ws_b.default_landing_track(), "dev");
    assert_eq!(ws_b.default_proposal_base(), "eu-prod");
    assert!(ws_b.tracks.tracks.contains_key("eu-prod"));
    assert_eq!(ws_b.tracks.tracks["dev"].patch_ids, vec![pid_a.clone()]);
    assert_eq!(ws_b.tracks.tracks["qa"].patch_ids, vec![pid_a.clone()]);
    assert!(ws_b.tracks.tracks["eu-prod"].patch_ids.is_empty());

    let fs_remote = ws_dir.path().join("fs-remote");
    let fs_push = remote::push(&ws_a, &fs_remote).unwrap();
    assert_eq!(fs_push.new_entries, 1);

    let root_c = ws_dir.path().join("repo-c");
    let home_c = ws_dir.path().join("home-c");
    fs::create_dir_all(root_c.join("src")).unwrap();
    fs::write(
        root_c.join("src/price.ts"),
        "export function price(): number { return 10; }\n",
    )
    .unwrap();
    init_ket_workspace_with_options(
        &root_c,
        Some("carol"),
        Some(&home_c),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();
    let mut ws_c =
        KetWorkspaceServer::new_with_key_home(&root_c, None, McpProfile::Full, Some(home_c))
            .unwrap();
    ws_c.register_public_key_agent(
        "alice",
        &op_a.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    attach_fast_ts_verifier(&mut ws_c);

    let fs_pull = remote::pull(&mut ws_c, &fs_remote).unwrap();
    assert_eq!(fs_pull.new_entries, 1);
    assert_eq!(ws_c.default_proposal_base(), "eu-prod");
    assert_eq!(ws_c.tracks.tracks["qa"].patch_ids, vec![pid_a]);
    assert!(ws_c.tracks.tracks["eu-prod"].patch_ids.is_empty());
}

#[test]
fn ket_server_syncs_single_track_and_staged_topologies_and_rejects_legacy_fields() {
    let legacy_oidc = serde_json::from_value::<ket_server::oidc::OidcClaimPolicyRule>(json!({
        "claimKey": "role",
        "claimValue": "ci",
        "policyCeiling": CapabilityPolicy::default(),
        "allowedEnvs": ["dev"]
    }));
    assert!(
        legacy_oidc.is_err(),
        "OidcClaimPolicyRule must fail closed on legacy allowedEnvs"
    );

    let data_dir = tempdir().unwrap();
    let admin_token = "admin-tok-staged-221";
    let srv_cfg = KetServerConfig::local(data_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let server = KetServerHandle::start(srv_cfg).unwrap();
    let base = server.addr.clone();
    let agent = http_agent();

    let org_resp = agent
        .post(&format!("{base}/v1/orgs"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": "solo",
            "displayName": "Solo Org",
            "policy": OrgCapabilityPolicy::new("solo", CapabilityPolicy::operator_full()),
        }))
        .unwrap();
    assert_eq!(org_resp.status().as_u16(), 201);

    let single_cfg = TracksConfig::from_track_names(&["main"], false).unwrap();
    let create_single = agent
        .post(&format!("{base}/v1/orgs/solo/repos"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "repo": "app",
            "tracks": single_cfg,
        }))
        .unwrap();
    assert_eq!(create_single.status().as_u16(), 201);

    let legacy_put = agent
        .put(&format!("{base}/v1/repos/solo/app/tracks"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "defaultLanding": "dev",
            "defaultProposalBase": "prod",
            "definitions": {
                "dev": {},
                "prod": { "promotesFrom": ["dev"], "requireApproval": true }
            }
        }))
        .unwrap();
    assert!(
        legacy_put.status().as_u16() == 400 || legacy_put.status().as_u16() == 422,
        "ket-server PUT /tracks must fail closed on legacy promotesFrom: {}",
        legacy_put.status()
    );

    let staged_cfg = TracksConfig::from_track_names(&["dev", "qa", "prod"], true).unwrap();
    let create_staged = agent
        .post(&format!("{base}/v1/orgs/solo/repos"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "repo": "staged",
            "tracks": staged_cfg,
        }))
        .unwrap();
    assert_eq!(create_staged.status().as_u16(), 201);

    let mut get_single = agent
        .get(&format!("{base}/v1/repos/solo/app/tracks"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(get_single.status().as_u16(), 200);
    let single_body: Value = get_single.body_mut().read_json().unwrap();
    assert_eq!(single_body["config"]["defaultLanding"], "main");
    assert_eq!(single_body["config"]["defaultProposalBase"], "main");
    assert!(single_body["tracks"].get("main").is_some());
    assert!(single_body["tracks"].get("dev").is_none());

    let mut get_staged = agent
        .get(&format!("{base}/v1/repos/solo/staged/tracks"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(get_staged.status().as_u16(), 200);
    let staged_body: Value = get_staged.body_mut().read_json().unwrap();
    assert_eq!(staged_body["config"]["defaultLanding"], "dev");
    assert_eq!(staged_body["config"]["defaultProposalBase"], "prod");
    assert_eq!(
        staged_body["config"]["definitions"]["qa"]["integrateFrom"],
        json!(["dev"])
    );
    assert_eq!(
        staged_body["config"]["definitions"]["prod"]["integrateFrom"],
        json!(["qa"])
    );
}
