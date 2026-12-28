//! Integration tests for Issue #211: declarative Track topologies, `integrateFrom` DAG policies,
//! selective backports, unauthorized reverse integration, proposal-bypass prevention, target-bound
//! approvals, preservation of destination-only patches, secret-scope wiring, and signed `ket_track_*`
//! lifecycle mutations.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, SecretValueKind, TracksConfig};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    init_ket_workspace_with_options, InitKeyMode, KetWorkspaceServer, McpProfile, SetSecretRequest,
};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;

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
fn single_track_main_topology_works_without_dev_staging_prod() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("single-track");
    let key_home = dir.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/math.ts"),
        "export function double(x: number): number { return x * 2; }\n",
    )
    .unwrap();

    let single_cfg = TracksConfig::from_track_names(&["main"], true).unwrap();
    let (_, _, op) = init_ket_workspace_with_options(
        &root,
        Some("alice"),
        Some(&key_home),
        &InitKeyMode::NewIdentity,
        Some(single_cfg),
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(key_home.clone()),
    )
    .unwrap();
    attach_fast_ts_verifier(&mut ws);

    assert_eq!(ws.default_landing_track(), "main");
    assert_eq!(ws.default_proposal_base(), "main");
    assert!(ws.tracks.tracks.contains_key("main"));
    assert!(!ws.tracks.tracks.contains_key("dev"));
    assert!(!ws.tracks.tracks.contains_key("staging"));
    assert!(!ws.tracks.tracks.contains_key("prod"));

    let landed = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "alice",
            "symbol": "double",
            "code": "export function double(x: number): number { return x + x; }"
        }),
        &op,
    )
    .unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    let pid = landed["patchId"].as_str().unwrap().to_string();
    assert_eq!(ws.tracks.tracks["main"].patch_ids, vec![pid]);

    let tracks_view = ws.call_tool("ket_tracks", &json!({})).unwrap();
    assert_eq!(tracks_view["defaultLanding"], "main");
    assert_eq!(tracks_view["defaultProposalBase"], "main");
    assert_eq!(tracks_view["tracks"].as_array().unwrap().len(), 1);
    assert_eq!(tracks_view["tracks"][0]["name"], "main");
    assert_eq!(tracks_view["tracks"][0]["frontierLabel"], "main@F1");

    drop(ws);
    let reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(key_home))
            .unwrap();
    assert_eq!(reopened.default_landing_track(), "main");
    assert_eq!(reopened.tracks.tracks["main"].frontier_label(), "main@F1");
}

#[test]
fn branching_dag_enforces_integrate_from_prevents_proposal_bypass_and_binds_approvals() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("dag-repo");
    let key_home = dir.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/app.ts"),
        "export function feature(): number { return 1; }\nexport function helper(): number { return 2; }\n",
    )
    .unwrap();

    let dag_cfg: TracksConfig = serde_json::from_value(json!({
        "defaultLanding": "dev",
        "defaultProposalBase": "eu-prod",
        "definitions": {
            "dev": { "requireApproval": false, "secretScope": null },
            "qa": { "integrateFrom": ["dev"], "requireApproval": false, "secretScope": null },
            "canary": { "integrateFrom": ["qa"], "requireApproval": false, "secretScope": null },
            "us-prod": {
                "integrateFrom": ["canary"],
                "requireApproval": true,
                "secretScope": null,
                "protected": true
            },
            "eu-prod": {
                "integrateFrom": ["canary"],
                "requireApproval": true,
                "secretScope": null,
                "protected": true
            }
        }
    }))
    .unwrap();

    let (_, _, op) = init_ket_workspace_with_options(
        &root,
        Some("operator"),
        Some(&key_home),
        &InitKeyMode::NewIdentity,
        Some(dag_cfg),
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(key_home))
            .unwrap();
    attach_fast_ts_verifier(&mut ws);

    let coder = ActorKeyPair::generate("coder-bot").unwrap();
    let us_reviewer = ActorKeyPair::generate("us-reviewer").unwrap();
    let eu_reviewer = ActorKeyPair::generate("eu-reviewer").unwrap();
    ws.register_public_key_agent("coder-bot", &coder.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent(
        "us-reviewer",
        &us_reviewer.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["us-prod".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "eu-reviewer",
        &eu_reviewer.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["eu-prod".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let land_dev = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "coder-bot",
            "symbol": "feature",
            "code": "export function feature(): number { return 10; }"
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(land_dev["ok"], true, "{land_dev}");
    let dev_pid = land_dev["patchId"].as_str().unwrap().to_string();

    let skip_to_canary = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "dev", "toTrack": "canary", "integratedBy": "operator" }),
        &op,
    );
    assert!(
        skip_to_canary.is_err(),
        "direct dev -> canary must be blocked by integrateFrom=['qa']: {skip_to_canary:?}"
    );

    for (slug, base_track) in [
        ("bypass-from-dev", "dev"),
        ("bypass-from-qa", "qa"),
        ("bypass-from-canary", "canary"),
        ("bypass-from-eu-prod", "eu-prod"),
    ] {
        let created = signed_tool(
            &mut ws,
            "ket_proposal_create",
            json!({
                "slug": slug,
                "author": "coder-bot",
                "baseTrack": base_track,
                "patchIds": [&dev_pid]
            }),
            &coder,
        )
        .unwrap();
        assert_eq!(created["ok"], true, "{slug}: {created}");

        let approved = signed_tool(
            &mut ws,
            "ket_proposal_approve",
            json!({
                "slug": slug,
                "approverId": "eu-reviewer",
                "targetTrack": "eu-prod"
            }),
            &eu_reviewer,
        )
        .unwrap();
        assert_eq!(approved["ok"], true, "{slug}: {approved}");

        let bypass_attempt = signed_tool(
            &mut ws,
            "ket_integrate",
            json!({
                "proposalSlug": slug,
                "toTrack": "eu-prod",
                "integratedBy": "operator"
            }),
            &op,
        );
        assert!(
            bypass_attempt.is_err(),
            "proposal '{slug}' (baseTrack={base_track}) carrying dev-only patch must NOT bypass eu-prod integrateFrom=['canary']: {bypass_attempt:?}"
        );
    }

    let dev_to_qa = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "dev", "toTrack": "qa", "integratedBy": "operator" }),
        &op,
    )
    .unwrap();
    assert_eq!(dev_to_qa["ok"], true, "{dev_to_qa}");

    let qa_to_canary = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "qa", "toTrack": "canary", "integratedBy": "operator" }),
        &op,
    )
    .unwrap();
    assert_eq!(qa_to_canary["ok"], true, "{qa_to_canary}");

    let release_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "release-v1",
            "author": "coder-bot",
            "baseTrack": "eu-prod",
            "patchIds": [&dev_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(release_prop["ok"], true, "{release_prop}");

    let self_approve = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "release-v1",
            "approverId": "coder-bot",
            "targetTrack": "eu-prod"
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(self_approve["status"], "security_rejected", "{self_approve}");

    let us_for_eu_denied = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "release-v1",
            "approverId": "us-reviewer",
            "targetTrack": "eu-prod"
        }),
        &us_reviewer,
    )
    .unwrap();
    assert_eq!(
        us_for_eu_denied["status"], "security_rejected",
        "us-reviewer must not approve eu-prod: {us_for_eu_denied}"
    );

    let us_approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "release-v1",
            "approverId": "us-reviewer",
            "targetTrack": "us-prod"
        }),
        &us_reviewer,
    )
    .unwrap();
    assert_eq!(us_approved["ok"], true, "{us_approved}");

    let replay_us_approval_on_eu = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "release-v1",
            "toTrack": "eu-prod",
            "integratedBy": "operator"
        }),
        &op,
    )
    .unwrap();
    assert_eq!(
        replay_us_approval_on_eu["status"], "security_rejected",
        "approval bound to us-prod must NOT authorize eu-prod: {replay_us_approval_on_eu}"
    );

    let eu_approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "release-v1",
            "approverId": "eu-reviewer",
            "targetTrack": "eu-prod"
        }),
        &eu_reviewer,
    )
    .unwrap();
    assert_eq!(eu_approved["ok"], true, "{eu_approved}");

    let to_eu_prod = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "release-v1",
            "toTrack": "eu-prod",
            "integratedBy": "operator"
        }),
        &op,
    )
    .unwrap();
    assert_eq!(to_eu_prod["ok"], true, "{to_eu_prod}");
    assert_eq!(ws.tracks.tracks["eu-prod"].patch_ids, vec![dev_pid.clone()]);

    let us_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "release-us-v1",
            "author": "coder-bot",
            "baseTrack": "us-prod",
            "patchIds": [&dev_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(us_prop["ok"], true, "{us_prop}");
    let us_approved_2 = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "release-us-v1",
            "approverId": "us-reviewer",
            "targetTrack": "us-prod"
        }),
        &us_reviewer,
    )
    .unwrap();
    assert_eq!(us_approved_2["ok"], true, "{us_approved_2}");
    let to_us_prod = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "release-us-v1",
            "toTrack": "us-prod",
            "integratedBy": "operator"
        }),
        &op,
    )
    .unwrap();
    assert_eq!(to_us_prod["ok"], true, "{to_us_prod}");
    assert_eq!(ws.tracks.tracks["us-prod"].patch_ids, vec![dev_pid]);

    let reverse_direct = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "eu-prod", "toTrack": "canary", "integratedBy": "operator" }),
        &op,
    );
    assert!(
        reverse_direct.is_err(),
        "unauthorized reverse integration eu-prod -> canary must be rejected: {reverse_direct:?}"
    );

    let reverse_to_qa = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "canary", "toTrack": "qa", "integratedBy": "operator" }),
        &op,
    );
    assert!(
        reverse_to_qa.is_err(),
        "unauthorized reverse integration canary -> qa must be rejected: {reverse_to_qa:?}"
    );
}

#[test]
fn selective_backports_preserve_destination_only_patches_and_verify_resulting_state() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("backport-repo");
    let key_home = dir.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/svc.ts"),
        "export function banner(): string { return 'v0'; }\nexport function authCheck(ok: boolean): boolean { return ok; }\nexport function newFeature(): number { return 0; }\n",
    )
    .unwrap();

    let cfg: TracksConfig = serde_json::from_value(json!({
        "defaultLanding": "main",
        "defaultProposalBase": "release-1",
        "definitions": {
            "dev": { "requireApproval": false, "secretScope": null },
            "main": { "integrateFrom": ["dev"], "requireApproval": false, "secretScope": null, "protected": true },
            "release-1": {
                "integrateFrom": ["main"],
                "requireApproval": true,
                "secretScope": null,
                "protected": true
            }
        }
    }))
    .unwrap();

    let (_, _, op) = init_ket_workspace_with_options(
        &root,
        Some("operator"),
        Some(&key_home),
        &InitKeyMode::NewIdentity,
        Some(cfg),
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(key_home))
            .unwrap();
    attach_fast_ts_verifier(&mut ws);

    let coder = ActorKeyPair::generate("coder").unwrap();
    let release_mgr = ActorKeyPair::generate("release-mgr").unwrap();
    ws.register_public_key_agent("coder", &coder.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent(
        "release-mgr",
        &release_mgr.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["release-1".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let mut lts_banner_req = json!({
        "actorId": "coder",
        "symbol": "banner",
        "targetTrack": "release-1",
        "cosignerId": "release-mgr",
        "code": "export function banner(): string { return 'v1-lts'; }",
        "prepareOnly": true
    });
    let lts_prep = ws.call_tool("ket_land", &lts_banner_req).unwrap();
    assert_eq!(lts_prep["ok"], true, "{lts_prep}");
    let mut lts_patch: CausalPatch =
        serde_json::from_value(lts_prep["unsignedPatch"].clone()).unwrap();
    let mut lts_auth: ket_core::LandingAuthorization =
        serde_json::from_value(lts_prep["authorization"].clone()).unwrap();
    let lts_cosig = ket_crypto::sign_landing_approval(&mut lts_auth, &release_mgr).unwrap();
    lts_patch.authorization = Some(lts_auth);
    let lts_sig = sign_patch(&mut lts_patch, &coder).unwrap();
    lts_banner_req["prepareOnly"] = json!(false);
    lts_banner_req["clientSignature"] = json!(lts_sig);
    lts_banner_req["cosignature"] = json!(lts_cosig);
    let lts_landed = ws.call_tool("ket_land", &lts_banner_req).unwrap();
    assert_eq!(lts_landed["ok"], true, "{lts_landed}");
    let lts_only_pid = lts_landed["patchId"].as_str().unwrap().to_string();

    let reverse_lts_to_main = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "release-1", "toTrack": "main", "integratedBy": "operator" }),
        &op,
    );
    assert!(
        reverse_lts_to_main.is_err(),
        "unauthorized reverse integration release-1 -> main must be rejected: {reverse_lts_to_main:?}"
    );
    let reverse_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "sneaky-reverse",
            "author": "coder",
            "baseTrack": "main",
            "patchIds": [&lts_only_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(reverse_prop["ok"], true, "{reverse_prop}");
    let reverse_via_prop = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "sneaky-reverse",
            "toTrack": "main",
            "integratedBy": "operator"
        }),
        &op,
    );
    assert!(
        reverse_via_prop.is_err(),
        "proposal reverse integration release-1 -> main must be rejected: {reverse_via_prop:?}"
    );

    let sec_fix_land = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "coder",
            "symbol": "authCheck",
            "targetTrack": "main",
            "code": "export function authCheck(ok: boolean): boolean { return ok === true; }"
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(sec_fix_land["ok"], true, "{sec_fix_land}");
    let sec_fix_pid = sec_fix_land["patchId"].as_str().unwrap().to_string();

    let unrelated_feat = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "coder",
            "symbol": "newFeature",
            "targetTrack": "main",
            "code": "export function newFeature(): number { return 999; }"
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(unrelated_feat["ok"], true, "{unrelated_feat}");
    let unrelated_pid = unrelated_feat["patchId"].as_str().unwrap().to_string();

    let backport_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "backport-sec-fix",
            "author": "coder",
            "baseTrack": "release-1",
            "patchIds": [&sec_fix_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(backport_prop["ok"], true, "{backport_prop}");

    let backport_approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "backport-sec-fix",
            "approverId": "release-mgr",
            "targetTrack": "release-1"
        }),
        &release_mgr,
    )
    .unwrap();
    assert_eq!(backport_approved["ok"], true, "{backport_approved}");

    let backport_ok = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "backport-sec-fix",
            "toTrack": "release-1",
            "integratedBy": "operator"
        }),
        &op,
    )
    .unwrap();
    assert_eq!(backport_ok["ok"], true, "{backport_ok}");

    let release_patch_ids = &ws.tracks.tracks["release-1"].patch_ids;
    assert!(
        release_patch_ids.contains(&lts_only_pid),
        "selective backport MUST preserve destination-only patch {lts_only_pid}: {release_patch_ids:?}"
    );
    assert!(
        release_patch_ids.contains(&sec_fix_pid),
        "selective backport MUST include security fix {sec_fix_pid}: {release_patch_ids:?}"
    );
    assert!(
        !release_patch_ids.contains(&unrelated_pid),
        "selective backport MUST NOT pull unrelated patch {unrelated_pid}: {release_patch_ids:?}"
    );

    let release_graph = ws.tracks.materialize_graph(release_patch_ids).unwrap();
    assert!(release_graph
        .find_by_name("banner")[0]
        .body
        .contains("v1-lts"));
    assert!(release_graph
        .find_by_name("authCheck")[0]
        .body
        .contains("ok === true"));
    assert!(release_graph
        .find_by_name("newFeature")[0]
        .body
        .contains("return 0"));

    let conflicting_main_banner = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "coder",
            "symbol": "banner",
            "baseFrontier": "F0",
            "parents": [],
            "solve": false,
            "targetTrack": "main",
            "code": "export function banner(): string { return 'v2-main'; }"
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(conflicting_main_banner["ok"], true, "{conflicting_main_banner}");
    let conflict_pid = conflicting_main_banner["patchId"].as_str().unwrap().to_string();
    ws.tracks
        .tracks
        .get_mut("main")
        .unwrap()
        .patch_ids
        .push(conflict_pid.clone());

    let conflict_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "banner-conflict",
            "author": "coder",
            "baseTrack": "release-1",
            "patchIds": [&conflict_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(conflict_prop["ok"], true, "{conflict_prop}");

    let conflict_approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "banner-conflict",
            "approverId": "release-mgr",
            "targetTrack": "release-1"
        }),
        &release_mgr,
    )
    .unwrap();
    assert_eq!(conflict_approved["ok"], true, "{conflict_approved}");

    let conflict_integrate = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "banner-conflict",
            "toTrack": "release-1",
            "integratedBy": "operator"
        }),
        &op,
    );
    assert!(
        conflict_integrate.is_err(),
        "conflicting integration against destination-only patch must fail closed instead of clobbering: {conflict_integrate:?}"
    );
    assert_eq!(
        ws.tracks.tracks["release-1"].patch_ids.len(),
        2,
        "release-1 must remain untouched after conflicting integration"
    );
}

#[test]
fn newly_created_track_wires_secret_scope_and_enforces_signed_lifecycle_and_safe_deletes() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("lifecycle-repo");
    let key_home = dir.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join(".env.example"),
        "STRIPE_KEY=\n",
    )
    .unwrap();
    fs::write(
        root.join("src/pay.ts"),
        "export function charge(): string { return process.env.STRIPE_KEY ?? ''; }\n",
    )
    .unwrap();

    let mut base_cfg = TracksConfig::from_track_names(&["dev", "qa"], true).unwrap();
    base_cfg.definitions.get_mut("qa").unwrap().require_approval = false;
    let (_, _, op) = init_ket_workspace_with_options(
        &root,
        Some("operator"),
        Some(&key_home),
        &InitKeyMode::NewIdentity,
        Some(base_cfg),
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(key_home))
            .unwrap();
    attach_fast_ts_verifier(&mut ws);

    let unpriv = ActorKeyPair::generate("dev-agent").unwrap();
    ws.register_public_key_agent("dev-agent", &unpriv.public_key_b64, CapabilityPolicy::default());

    let unsigned_create = ws
        .call_tool(
            "ket_track_create",
            &json!({
                "actorId": "operator",
                "name": "eu-prod",
                "integrateFrom": ["qa"],
                "secretScope": "secrets/eu-prod"
            }),
        )
        .unwrap();
    assert_eq!(unsigned_create["status"], "security_rejected", "{unsigned_create}");

    let unpriv_create = signed_tool(
        &mut ws,
        "ket_track_create",
        json!({
            "actorId": "dev-agent",
            "name": "eu-prod",
            "integrateFrom": ["qa"],
            "secretScope": "secrets/eu-prod"
        }),
        &unpriv,
    )
    .unwrap();
    assert_eq!(unpriv_create["status"], "security_rejected", "{unpriv_create}");

    let created_eu = signed_tool(
        &mut ws,
        "ket_track_create",
        json!({
            "actorId": "operator",
            "name": "eu-prod",
            "integrateFrom": ["qa"],
            "requireApproval": false,
            "secretScope": "secrets/eu-prod",
            "protected": true
        }),
        &op,
    )
    .unwrap();
    assert_eq!(created_eu["ok"], true, "{created_eu}");

    let created_sandbox = signed_tool(
        &mut ws,
        "ket_track_create",
        json!({
            "actorId": "operator",
            "name": "sandbox",
            "integrateFrom": ["dev"],
            "requireApproval": false,
            "secretScope": null
        }),
        &op,
    )
    .unwrap();
    assert_eq!(created_sandbox["ok"], true, "{created_sandbox}");

    let land_dev = signed_tool(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "operator",
            "symbol": "charge",
            "code": "export function charge(): string { return (process.env.STRIPE_KEY ?? '').trim(); }"
        }),
        &op,
    )
    .unwrap();
    assert_eq!(land_dev["ok"], true, "{land_dev}");
    let dev_pid = land_dev["patchId"].as_str().unwrap().to_string();

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/qa".to_string(),
            key_name: "STRIPE_KEY".to_string(),
            env_name: "qa".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["qa".to_string(), "eu-prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: b"qa-stripe-key".to_vec(),
        },
        Some(&op),
        None,
    )
    .unwrap();

    let to_sandbox = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "dev", "toTrack": "sandbox", "integratedBy": "operator" }),
        &op,
    )
    .unwrap();
    assert_eq!(
        to_sandbox["ok"], true,
        "track with secretScope: null must skip secret-scope integration gate: {to_sandbox}"
    );

    let to_qa = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "dev", "toTrack": "qa", "integratedBy": "operator" }),
        &op,
    )
    .unwrap();
    assert_eq!(to_qa["ok"], true, "{to_qa}");

    let blocked_eu = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "qa", "toTrack": "eu-prod", "integratedBy": "operator" }),
        &op,
    )
    .unwrap();
    assert_eq!(
        blocked_eu["ok"], false,
        "newly created eu-prod must block integration when secrets/eu-prod lacks STRIPE_KEY: {blocked_eu}"
    );

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/eu-prod".to_string(),
            key_name: "STRIPE_KEY".to_string(),
            env_name: "eu-prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["qa".to_string(), "eu-prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: b"eu-prod-stripe-key".to_vec(),
        },
        Some(&op),
        None,
    )
    .unwrap();

    let allowed_eu = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({ "fromTrack": "qa", "toTrack": "eu-prod", "integratedBy": "operator" }),
        &op,
    )
    .unwrap();
    assert_eq!(allowed_eu["ok"], true, "{allowed_eu}");

    let del_protected = signed_tool(
        &mut ws,
        "ket_track_delete",
        json!({ "actorId": "operator", "name": "eu-prod" }),
        &op,
    );
    assert!(del_protected.is_err(), "must refuse deleting protected track");

    let del_default = signed_tool(
        &mut ws,
        "ket_track_delete",
        json!({ "actorId": "operator", "name": "dev" }),
        &op,
    );
    assert!(del_default.is_err(), "must refuse deleting defaultLanding track");

    let del_referenced = signed_tool(
        &mut ws,
        "ket_track_delete",
        json!({ "actorId": "operator", "name": "qa" }),
        &op,
    );
    assert!(
        del_referenced.is_err(),
        "must refuse deleting track referenced by defaultProposalBase or integrateFrom"
    );

    let open_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "sandbox-open-prop",
            "author": "dev-agent",
            "baseTrack": "sandbox",
            "patchIds": [&dev_pid]
        }),
        &unpriv,
    )
    .unwrap();
    assert_eq!(open_prop["ok"], true, "{open_prop}");

    let del_with_open_prop = signed_tool(
        &mut ws,
        "ket_track_delete",
        json!({ "actorId": "operator", "name": "sandbox" }),
        &op,
    );
    assert!(
        del_with_open_prop.is_err(),
        "must refuse deleting track targeted by an active open proposal: {del_with_open_prop:?}"
    );

    let unprotect_eu = signed_tool(
        &mut ws,
        "ket_track_update",
        json!({
            "actorId": "operator",
            "name": "eu-prod",
            "protected": false
        }),
        &op,
    )
    .unwrap();
    assert_eq!(unprotect_eu["ok"], true, "{unprotect_eu}");

    let del_eu_ok = signed_tool(
        &mut ws,
        "ket_track_delete",
        json!({ "actorId": "operator", "name": "eu-prod" }),
        &op,
    )
    .unwrap();
    assert_eq!(del_eu_ok["ok"], true, "{del_eu_ok}");
    assert!(!ws.tracks.tracks.contains_key("eu-prod"));
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
}
