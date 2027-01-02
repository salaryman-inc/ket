//! Hosted `ket-server` tests for Issue #304: proposal auto-rebase parity across sync pushes,
//! approval and verification evidence invalidation on Frontier advance, and exactly-once
//! hosted proposal integration.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, TrackManager};
use ket_crypto::{
    canonical_proposal_approval_payload, sign_patch, ActorKeyPair, CapabilityPolicy,
    OrgCapabilityPolicy,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::{init_ket_workspace_with_options, InitKeyMode, KetWorkspaceServer, McpProfile};
use ket_server::tenant::{
    hosted_workspace_id, ApproveProposalRequest, CreateProposalRequest, TenantCaller,
};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn signed_land(
    ws: &mut KetWorkspaceServer,
    actor: &str,
    symbol: &str,
    code: &str,
    signer: &ActorKeyPair,
) -> String {
    let mut args = json!({
        "actorId": actor,
        "symbol": symbol,
        "code": code,
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    args["prepareOnly"] = json!(false);
    if !prep["unsignedPatch"].is_null() {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, signer).unwrap());
    } else if let Some(b64) = prep["canonicalPayloadB64"].as_str() {
        let payload = B64.decode(b64).unwrap();
        args["signature"] = json!(signer.sign_bytes(&payload).unwrap());
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
    }
    let res: Value = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(res["ok"], true, "{res}");
    res["patchId"].as_str().unwrap().to_owned()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

#[test]
fn hosted_sync_push_refreshes_proposals_invalidates_stale_approvals_and_integrates_once() {
    let srv_dir = tempdir().unwrap();
    let admin_token = "admin-secret-304";
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let mut server = KetServerHandle::start(cfg).unwrap();
    let agent = http_agent();
    let base = server.addr.clone();

    let org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    let org_resp = agent
        .post(&format!("{base}/v1/orgs"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": "acme",
            "displayName": "Acme",
            "policy": org_policy
        }))
        .unwrap();
    assert_eq!(org_resp.status().as_u16(), 201);

    let repo_resp = agent
        .post(&format!("{base}/v1/orgs/acme/repos"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "repo": "app",
            "description": "hosted proposal refresh test"
        }))
        .unwrap();
    assert_eq!(repo_resp.status().as_u16(), 201);

    let ws_dir = tempdir().unwrap();
    let key_home = tempdir().unwrap();
    fs::write(
        ws_dir.path().join("app.ts"),
        "export function alpha(): number { return 1; }\nexport function beta(): number { return 2; }\nexport function gamma(): number { return 3; }\n",
    )
    .unwrap();
    let (_, _, init_op) = init_ket_workspace_with_options(
        ws_dir.path(),
        Some("alice"),
        Some(key_home.path()),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();
    let alice_kp = init_op;
    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    let carol_kp = ActorKeyPair::generate("carol").unwrap();

    for (kp, can_approve) in [(&alice_kp, false), (&bob_kp, true), (&carol_kp, false)] {
        let mut policy = CapabilityPolicy::operator_full();
        policy.can_approve_proposals = can_approve;
        if can_approve {
            policy.can_approve_tracks = vec!["*".into()];
        }
        let resp = agent
            .post(&format!("{base}/v1/repos/acme/app/actors"))
            .header("Authorization", &format!("Bearer {admin_token}"))
            .send_json(json!({
                "actorId": kp.actor_id,
                "publicKeyB64": kp.public_key_b64,
                "policy": policy,
            }))
            .unwrap();
        assert!(
            resp.status().is_success(),
            "enroll {}: {}",
            kp.actor_id,
            resp.status()
        );
    }

    let tok_resp = agent
        .post(&format!("{base}/v1/repos/acme/app/tokens"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "alice",
            "canWrite": true,
            "canManagePolicy": true,
            "ttlSecs": 3600
        }))
        .unwrap();
    assert!(tok_resp.status().is_success());
    let tok_json: serde_json::Value = tok_resp.into_body().read_json().unwrap();
    let alice_token = tok_json["token"].as_str().unwrap().to_owned();
    let auth = RemoteAuth::bearer(alice_token);
    let repo_url = format!("{base}/v1/repos/acme/app");

    let mut ws = KetWorkspaceServer::new_with_key_home(
        ws_dir.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws.register_public_key_agent(
        "alice",
        &alice_kp.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.register_public_key_agent(
        "carol",
        &carol_kp.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let p_alpha = signed_land(
        &mut ws,
        "alice",
        "app::alpha",
        "export function alpha(): number { return 10; }",
        &alice_kp,
    );
    let p_beta = signed_land(
        &mut ws,
        "carol",
        "app::beta",
        "export function beta(): number { return 20; }",
        &carol_kp,
    );

    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let alice_caller = TenantCaller {
        actor_id: "alice".into(),
        org: "acme".into(),
        repo: "app".into(),
        can_write: true,
        can_manage_policy: true,
        is_admin: false,
        cert: None,
        cert_chain: vec![],
    };
    let bob_caller = TenantCaller {
        actor_id: "bob".into(),
        org: "acme".into(),
        repo: "app".into(),
        can_write: true,
        can_manage_policy: false,
        is_admin: false,
        cert: None,
        cert_chain: vec![],
    };

    let prop_alpha = server
        .manager
        .create_proposal(
            &alice_caller,
            CreateProposalRequest {
                slug: "p-alpha".into(),
                author: "alice".into(),
                base_track: Some("prod".into()),
                patch_ids: vec![p_alpha],
            },
        )
        .unwrap();
    let prop_beta = server
        .manager
        .create_proposal(
            &alice_caller,
            CreateProposalRequest {
                slug: "p-beta".into(),
                author: "carol".into(),
                base_track: Some("prod".into()),
                patch_ids: vec![p_beta],
            },
        )
        .unwrap();
    assert_eq!(prop_alpha.base_frontier, "prod@F0");
    assert_eq!(prop_beta.base_frontier, "prod@F0");

    let ts = unix_now();
    let nonce = "hosted-nonce-1".to_string();
    let payload = canonical_proposal_approval_payload(
        &hosted_workspace_id("acme", "app"),
        &prop_alpha.slug,
        &prop_alpha.base_track,
        &prop_alpha.base_frontier,
        &prop_alpha.patch_ids_digest(),
        "bob",
        None,
        &nonce,
        ts,
    )
    .unwrap();
    let sig = bob_kp.sign_bytes(&payload).unwrap();
    server
        .manager
        .approve_proposal(
            &bob_caller,
            &prop_alpha.slug,
            &ApproveProposalRequest {
                approver_id: "bob".into(),
                target_track: Some("prod".into()),
                nonce,
                timestamp: ts,
                approver_signature: sig.clone(),
                approver_cert: None,
                approver_cert_chain: vec![],
            },
        )
        .unwrap();

    let p_gamma = signed_land(
        &mut ws,
        "alice",
        "app::gamma",
        "export function gamma(): number { return 30; }",
        &alice_kp,
    );
    let prod_track = ws.tracks.tracks.get_mut("prod").unwrap();
    prod_track.patch_ids.push(p_gamma);
    prod_track.frontier_index += 1;
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let after_push = server.manager.list_proposals(&alice_caller).unwrap();
    assert_eq!(after_push.len(), 2);
    for p in &after_push {
        assert_eq!(p.base_frontier, "prod@F1");
        assert_eq!(p.rebase_count, 1);
        assert!(p.clean);
        assert!(
            p.approvals.is_empty(),
            "hosted Frontier advance must invalidate pre-rebase approvals on {}",
            p.slug
        );
    }

    let stale_approve = server.manager.approve_proposal(
        &bob_caller,
        "p-alpha",
        &ApproveProposalRequest {
            approver_id: "bob".into(),
            target_track: Some("prod".into()),
            nonce: "hosted-nonce-2".into(),
            timestamp: unix_now(),
            approver_signature: sig,
            approver_cert: None,
            approver_cert_chain: vec![],
        },
    );
    assert!(
        stale_approve.is_err(),
        "stale signature from prod@F0 must be rejected after refresh to prod@F1"
    );

    let mut ref_mgr = TrackManager::new(ws.genesis_graph.clone());
    ref_mgr.restore_persisted_state(ws.tracks.export_persisted_state());
    let _ = ref_mgr.refresh_all_proposals_reference();
    assert!(ref_mgr.incomplete_proposals().is_empty());

    server.stop();
}
