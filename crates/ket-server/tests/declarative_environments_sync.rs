//! Integration tests for Issue #211 in `ket-server`:
//! syncing declarative custom environment topologies & heads across hosted `ket-server`
//! and enforcing `OrgCapabilityPolicy` glob-matched environment ceilings (`*-prod`, `prod*`).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, EnvironmentsConfig, VerificationTier};
use ket_crypto::{
    sign_patch, ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, OrgEnvPolicyRule,
};
use ket_daemon::remote::{self, RemoteAuth};
use ket_daemon::{init_ket_workspace_with_options, InitKeyMode, KetWorkspaceServer, McpProfile};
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
    org_policy.env_policies.push(OrgEnvPolicyRule {
        env_pattern: "*-prod".to_string(),
        require_approval: true,
        min_verification_tier: VerificationTier::RunnerAttested,
        require_protected: true,
        required_promote_from: vec!["qa".to_string(), "canary".to_string()],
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

    let repo_resp = agent
        .post(&format!("{base}/v1/orgs/acme/repos"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": "billing" }))
        .unwrap();
    assert_eq!(repo_resp.status().as_u16(), 201);

    let ws_dir = tempdir().unwrap();
    let root_a = ws_dir.path().join("repo-a");
    let home_a = ws_dir.path().join("home-a");
    fs::create_dir_all(root_a.join("src")).unwrap();
    fs::write(
        root_a.join("src/price.ts"),
        "export function price(): number { return 10; }\n",
    )
    .unwrap();

    let bad_envs: EnvironmentsConfig = serde_json::from_value(json!({
        "defaultLanding": "dev",
        "defaultProposalBase": "eu-prod",
        "definitions": {
            "dev": { "requireApproval": false },
            "qa": { "promoteFrom": ["dev"], "requireApproval": false },
            "eu-prod": {
                "promoteFrom": ["qa"],
                "requireApproval": false,
                "minVerificationTier": "runner_attested",
                "protected": true
            }
        }
    }))
    .unwrap();
    let (_, _, alice) = init_ket_workspace_with_options(
        &root_a,
        Some("alice"),
        Some(&home_a),
        &InitKeyMode::Default,
        Some(bad_envs),
    )
    .unwrap();

    let enroll = agent
        .post(&format!("{base}/v1/repos/acme/billing/actors"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "alice",
            "publicKeyB64": alice.public_key_b64,
            "policy": CapabilityPolicy::operator_full()
        }))
        .unwrap();
    assert!(matches!(enroll.status().as_u16(), 200 | 201));

    let mut tok_resp = agent
        .post(&format!("{base}/v1/repos/acme/billing/tokens"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "actorId": "alice", "canWrite": true }))
        .unwrap();
    assert!(matches!(tok_resp.status().as_u16(), 200 | 201));
    let tok_json: Value = tok_resp.body_mut().read_json().unwrap();
    let alice_token = tok_json["token"].as_str().unwrap().to_string();

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&root_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    attach_fast_ts_verifier(&mut ws_a);
    let edit = signed_tool(
        &mut ws_a,
        "ket_edit",
        json!({
            "actorId": "alice",
            "symbol": "price",
            "code": "export function price(): number { return 25; }"
        }),
        &alice,
    )
    .unwrap();
    assert_eq!(edit["ok"], true, "{edit}");
    let pid = edit["patchId"].as_str().unwrap().to_string();

    let remote_url = format!("{base}/v1/repos/acme/billing");
    let auth = RemoteAuth::bearer(alice_token);
    let push_err = remote::push_target(&ws_a, &remote_url, Some(&auth)).unwrap_err();
    assert!(
        push_err.contains("requireApproval") && push_err.contains("eu-prod"),
        "expected org *-prod ceiling to reject push: {push_err}"
    );

    let fix_eu = signed_tool(
        &mut ws_a,
        "ket_env_update",
        json!({
            "name": "eu-prod",
            "actorId": "alice",
            "requireApproval": true
        }),
        &alice,
    )
    .unwrap();
    assert_eq!(fix_eu["ok"], true, "{fix_eu}");

    let promote_qa = signed_tool(
        &mut ws_a,
        "ket_promote",
        json!({
            "fromEnv": "dev",
            "toEnv": "qa",
            "promotedBy": "alice"
        }),
        &alice,
    )
    .unwrap();
    assert_eq!(promote_qa["ok"], true, "{promote_qa}");

    remote::push_target(&ws_a, &remote_url, Some(&auth)).unwrap();

    let mut env_resp = agent
        .get(&format!("{base}/v1/repos/acme/billing/environments"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(env_resp.status().as_u16(), 200);
    let env_json: Value = env_resp.body_mut().read_json().unwrap();
    assert_eq!(env_json["config"]["defaultLanding"], "dev");
    assert_eq!(env_json["config"]["defaultProposalBase"], "eu-prod");
    assert_eq!(env_json["environments"]["qa"]["patchIds"], json!([pid]));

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
        &InitKeyMode::Default,
        None,
    )
    .unwrap();
    let mut ws_b =
        KetWorkspaceServer::new_with_key_home(&root_b, None, McpProfile::Full, Some(home_b))
            .unwrap();
    ws_b.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws_b.persist_all().unwrap();

    remote::pull_target(&mut ws_b, &remote_url, Some(&auth)).unwrap();
    assert_eq!(ws_b.default_landing_env(), "dev");
    assert_eq!(ws_b.default_proposal_base(), "eu-prod");
    assert!(ws_b.envs.environments.contains_key("qa"));
    assert!(ws_b.envs.environments.contains_key("eu-prod"));
    assert!(!ws_b.envs.environments.contains_key("staging"));
    assert_eq!(ws_b.envs.environments["qa"].patch_ids, vec![pid]);
    assert_eq!(
        ws_b.envs.environments["eu-prod"].min_verification_tier,
        VerificationTier::RunnerAttested
    );
}
