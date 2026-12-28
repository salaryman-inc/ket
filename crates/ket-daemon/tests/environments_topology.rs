//! Integration tests for Issue #211: declarative project-configurable environments,
//! single-env (`main`) and branching DAG (`dev -> qa -> canary -> us-prod & eu-prod`) topologies,
//! `canManagePolicy` + ML-DSA-87 signed lifecycle, unsafe deletion refusal, secret-scope wiring,
//! and filesystem remote topology sync.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, EnvironmentsConfig, SecretValueKind, VerificationResult, VerificationTimings,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    init_ket_workspace_with_options, remote, InitKeyMode, KetWorkspaceServer, McpProfile,
    SetSecretRequest,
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
    } else {
        return Err(format!(
            "Unexpected prepareOnly response for {tool}: {prep}"
        ));
    }
    ws.call_tool(tool, &args)
}

fn attach_fast_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap_or_else(|err| {
            VerificationResult {
                ok: false,
                type_errors: vec![err],
                witness_results: vec![],
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        })
    })));
}

#[test]
fn single_environment_main_topology_works_end_to_end_without_dev_staging_prod() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("single-env");
    let key_home = dir.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/math.ts"),
        "export function add(a: number, b: number): number { return a + b; }\n",
    )
    .unwrap();

    let env_cfg = EnvironmentsConfig::from_env_names(&["main"], true).unwrap();
    let (_, _, alice) = init_ket_workspace_with_options(
        &root,
        Some("alice"),
        Some(&key_home),
        &InitKeyMode::Default,
        Some(env_cfg),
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

    assert_eq!(ws.default_landing_env(), "main");
    assert_eq!(ws.default_proposal_base(), "main");
    assert_eq!(ws.envs.environments.len(), 1);
    assert!(ws.envs.environments.contains_key("main"));
    assert!(!ws.envs.environments.contains_key("dev"));
    assert!(!ws.envs.environments.contains_key("staging"));
    assert!(!ws.envs.environments.contains_key("prod"));

    let landed = signed_tool(
        &mut ws,
        "ket_edit",
        json!({
            "actorId": "alice",
            "symbol": "add",
            "code": "export function add(a: number, b: number): number { return a + b + 1; }"
        }),
        &alice,
    )
    .unwrap();
    assert_eq!(landed["ok"], true, "{landed}");
    let patch_id = landed["patchId"].as_str().unwrap().to_string();
    assert_eq!(
        ws.envs.environments["main"].patch_ids,
        vec![patch_id.clone()]
    );

    let reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(key_home))
            .unwrap();
    assert_eq!(reopened.default_landing_env(), "main");
    assert_eq!(reopened.envs.environments["main"].patch_ids, vec![patch_id]);
}

#[test]
fn branching_dag_promote_from_signing_deletion_guards_secret_wiring_and_remote_sync() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("dag-repo");
    let key_home = dir.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/server.ts"),
        "export function loadApi(): string { return process.env.BILLING_KEY ?? ''; }\n",
    )
    .unwrap();

    let init_envs = EnvironmentsConfig::from_env_names(&["dev"], true).unwrap();
    let (_, _, alice) = init_ket_workspace_with_options(
        &root,
        Some("alice"),
        Some(&key_home),
        &InitKeyMode::Default,
        Some(init_envs),
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(key_home))
            .unwrap();
    attach_fast_ts_verifier(&mut ws);

    let coder = ActorKeyPair::generate("coder").unwrap();
    let coder_policy = CapabilityPolicy {
        can_manage_policy: false,
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("coder", &coder.public_key_b64, coder_policy);

    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    let mut reviewer_policy = CapabilityPolicy::operator_full();
    reviewer_policy.can_manage_policy = false;
    ws.register_human_public_key("reviewer", &reviewer.public_key_b64, reviewer_policy);
    ws.policies.get_mut("reviewer").unwrap().can_manage_policy = false;
    ws.persist_all().unwrap();

    let denied_create = signed_tool(
        &mut ws,
        "ket_env_create",
        json!({
            "name": "qa",
            "actorId": "coder",
            "promoteFrom": ["dev"]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(denied_create["ok"], false, "{denied_create}");
    assert!(
        denied_create["reason"]
            .as_str()
            .unwrap_or("")
            .contains("canManagePolicy"),
        "{denied_create}"
    );

    let unsigned_create = ws
        .call_tool(
            "ket_env_create",
            &json!({
                "name": "qa",
                "actorId": "alice",
                "promoteFrom": ["dev"]
            }),
        )
        .unwrap();
    assert_eq!(unsigned_create["ok"], false, "{unsigned_create}");

    for req in [
        json!({
            "name": "qa",
            "actorId": "alice",
            "promoteFrom": ["dev"],
            "secretScope": "secrets/qa"
        }),
        json!({
            "name": "canary",
            "actorId": "alice",
            "promoteFrom": ["qa"]
        }),
        json!({
            "name": "us-prod",
            "actorId": "alice",
            "promoteFrom": ["canary"],
            "requireApproval": true,
            "minVerificationTier": "runner_attested",
            "protected": true
        }),
        json!({
            "name": "eu-prod",
            "actorId": "alice",
            "promoteFrom": ["canary"],
            "requireApproval": true,
            "minVerificationTier": "runner_attested",
            "secretScope": "vault/eu",
            "protected": true,
            "initSecretScope": true
        }),
        json!({
            "name": "scratch",
            "actorId": "alice",
            "secretScope": null
        }),
    ] {
        let res = signed_tool(&mut ws, "ket_env_create", req, &alice).unwrap();
        assert_eq!(res["ok"], true, "{res}");
    }

    let set_def = signed_tool(
        &mut ws,
        "ket_env_set_default",
        json!({
            "actorId": "alice",
            "defaultLanding": "dev",
            "defaultProposalBase": "eu-prod"
        }),
        &alice,
    )
    .unwrap();
    assert_eq!(set_def["ok"], true, "{set_def}");
    assert_eq!(ws.default_proposal_base(), "eu-prod");

    let keyring = ws.load_verified_keyring().unwrap().unwrap();
    assert!(keyring.current_epoch("vault/eu").is_some());

    let dev_secret = ws
        .set_secret(
            SetSecretRequest {
                scope_id: "secrets/dev".to_string(),
                key_name: "BILLING_KEY".to_string(),
                env_name: "dev".to_string(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec!["dev".to_string(), "qa".to_string(), "eu-prod".to_string()],
                rotation_ttl_secs: None,
                default_value: None,
                client_exposed: false,
                description: None,
                plaintext_value: b"dev-billing-key".to_vec(),
            },
            Some(&alice),
            None,
        )
        .unwrap();

    let edit = signed_tool(
        &mut ws,
        "ket_edit",
        json!({
            "actorId": "coder",
            "symbol": "loadApi",
            "code": "export function loadApi(): string { return (process.env.BILLING_KEY ?? '') + ':v2'; }"
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(edit["ok"], true, "{edit}");
    let feat_pid = edit["patchId"].as_str().unwrap().to_string();

    let skip_qa = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "dev", "toEnv": "canary", "promotedBy": "alice" }),
        &alice,
    );
    assert!(
        skip_qa.unwrap_err().contains("promoteFrom"),
        "direct dev -> canary must fail promoteFrom gate"
    );

    let qa_blocked_secret = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "dev", "toEnv": "qa", "promotedBy": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(qa_blocked_secret["ok"], false, "{qa_blocked_secret}");
    assert!(
        qa_blocked_secret["reason"]
            .as_str()
            .unwrap_or("")
            .contains("secrets/qa"),
        "promotion to custom qa env must enforce its secretScope: {qa_blocked_secret}"
    );

    let scratch_ok = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "dev", "toEnv": "scratch", "promotedBy": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(
        scratch_ok["ok"], true,
        "env with secretScope=null must skip missing secret promotion gate: {scratch_ok}"
    );

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/qa".to_string(),
            key_name: "BILLING_KEY".to_string(),
            env_name: "qa".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["dev".to_string(), "qa".to_string(), "eu-prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: b"qa-billing-key".to_vec(),
        },
        Some(&alice),
        None,
    )
    .unwrap();
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/canary".to_string(),
            key_name: "BILLING_KEY".to_string(),
            env_name: "canary".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["dev".to_string(), "qa".to_string(), "eu-prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: b"canary-billing-key".to_vec(),
        },
        Some(&alice),
        None,
    )
    .unwrap();

    let qa_ok = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "dev", "toEnv": "qa", "promotedBy": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(qa_ok["ok"], true, "{qa_ok}");

    let prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "ship-eu",
            "actorId": "coder",
            "patchIds": [dev_secret.patch_id, feat_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(prop["ok"], true, "{prop}");
    assert_eq!(prop["proposal"]["baseEnv"], "eu-prod");

    let approve = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "ship-eu",
            "approverId": "reviewer",
            "targetEnv": "eu-prod"
        }),
        &reviewer,
    )
    .unwrap();
    assert_eq!(approve["ok"], true, "{approve}");

    let skip_canary_prop = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "proposalSlug": "ship-eu", "toEnv": "eu-prod", "promotedBy": "reviewer" }),
        &reviewer,
    );
    assert!(
        skip_canary_prop.unwrap_err().contains("promoteFrom"),
        "proposal promotion before canary must fail promoteFrom gate"
    );

    let del_protected = signed_tool(
        &mut ws,
        "ket_env_delete",
        json!({ "name": "eu-prod", "actorId": "alice" }),
        &alice,
    );
    assert!(del_protected.unwrap_err().contains("protected"));
    let unprotect_dev = signed_tool(
        &mut ws,
        "ket_env_update",
        json!({ "name": "dev", "actorId": "alice", "protected": false }),
        &alice,
    )
    .unwrap();
    assert_eq!(unprotect_dev["ok"], true, "{unprotect_dev}");
    let del_default = signed_tool(
        &mut ws,
        "ket_env_delete",
        json!({ "name": "dev", "actorId": "alice" }),
        &alice,
    );
    assert!(del_default.unwrap_err().contains("defaultLanding"));
    let del_scratch = signed_tool(
        &mut ws,
        "ket_env_delete",
        json!({ "name": "scratch", "actorId": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(del_scratch["ok"], true, "{del_scratch}");
    assert!(!ws.envs.environments.contains_key("scratch"));

    let canary_ok = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "qa", "toEnv": "canary", "promotedBy": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(canary_ok["ok"], true, "{canary_ok}");

    let eu_blocked_secret = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "proposalSlug": "ship-eu", "toEnv": "eu-prod", "promotedBy": "reviewer" }),
        &reviewer,
    )
    .unwrap();
    assert_eq!(eu_blocked_secret["ok"], false, "{eu_blocked_secret}");
    assert!(
        eu_blocked_secret["reason"]
            .as_str()
            .unwrap_or("")
            .contains("vault/eu"),
        "eu-prod promotion must enforce custom vault/eu scope: {eu_blocked_secret}"
    );

    let eu_secret = ws
        .set_secret(
            SetSecretRequest {
                scope_id: "vault/eu".to_string(),
                key_name: "BILLING_KEY".to_string(),
                env_name: "eu-prod".to_string(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec!["dev".to_string(), "qa".to_string(), "eu-prod".to_string()],
                rotation_ttl_secs: None,
                default_value: None,
                client_exposed: false,
                description: None,
                plaintext_value: b"eu-prod-billing-key".to_vec(),
            },
            Some(&alice),
            None,
        )
        .unwrap();
    let enc_kp = ws.local_encryption_key().unwrap();
    let decrypted_eu = ws
        .decrypt_env_secrets_in_memory("eu-prod", &enc_kp)
        .unwrap();
    assert_eq!(
        decrypted_eu.get("BILLING_KEY").map(String::as_str),
        Some("eu-prod-billing-key")
    );

    let canary_refresh = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "dev", "toEnv": "qa", "promotedBy": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(canary_refresh["ok"], true, "{canary_refresh}");
    let canary_refresh2 = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "fromEnv": "qa", "toEnv": "canary", "promotedBy": "alice" }),
        &alice,
    )
    .unwrap();
    assert_eq!(canary_refresh2["ok"], true, "{canary_refresh2}");

    let eu_secret_patch = ws
        .envs
        .patch_catalog
        .get(&eu_secret.patch_id)
        .unwrap()
        .clone();
    let mut eu_secret_cosigned = eu_secret_patch;
    eu_secret_cosigned.co_signed = true;
    let mut dev_secret_cosigned = ws
        .envs
        .patch_catalog
        .get(&dev_secret.patch_id)
        .unwrap()
        .clone();
    dev_secret_cosigned.co_signed = true;
    ws.envs.land_in_env("eu-prod", dev_secret_cosigned).unwrap();
    ws.envs.land_in_env("eu-prod", eu_secret_cosigned).unwrap();
    ws.persist_all().unwrap();

    let prop_ready = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "ship-eu-ready",
            "actorId": "coder",
            "patchIds": [feat_pid]
        }),
        &coder,
    )
    .unwrap();
    assert_eq!(prop_ready["ok"], true, "{prop_ready}");
    assert_eq!(prop_ready["proposal"]["clean"], true, "{prop_ready}");
    let approve_ready = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "ship-eu-ready",
            "approverId": "reviewer",
            "targetEnv": "eu-prod"
        }),
        &reviewer,
    )
    .unwrap();
    assert_eq!(approve_ready["ok"], true, "{approve_ready}");

    let eu_ok = signed_tool(
        &mut ws,
        "ket_promote",
        json!({ "proposalSlug": "ship-eu-ready", "toEnv": "eu-prod", "promotedBy": "reviewer" }),
        &reviewer,
    )
    .unwrap();
    assert_eq!(eu_ok["ok"], true, "{eu_ok}");
    assert!(ws.envs.environments["eu-prod"]
        .patch_ids
        .contains(&feat_pid));
    assert!(!ws.envs.environments["us-prod"]
        .patch_ids
        .contains(&feat_pid));

    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws, &remote_dir).unwrap();

    let clone_dir = dir.path().join("clone-repo");
    let clone_keys = dir.path().join("clone-keys");
    fs::create_dir_all(clone_dir.join("src")).unwrap();
    fs::write(
        clone_dir.join("src/server.ts"),
        "export function loadApi(): string { return process.env.BILLING_KEY ?? ''; }\n",
    )
    .unwrap();
    init_ket_workspace_with_options(
        &clone_dir,
        Some("bob"),
        Some(&clone_keys),
        &InitKeyMode::Default,
        None,
    )
    .unwrap();
    let mut clone_ws =
        KetWorkspaceServer::new_with_key_home(&clone_dir, None, McpProfile::Full, Some(clone_keys))
            .unwrap();
    clone_ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    clone_ws.register_public_key_agent("coder", &coder.public_key_b64, CapabilityPolicy::default());
    clone_ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    clone_ws.persist_all().unwrap();

    remote::pull(&mut clone_ws, &remote_dir).unwrap();
    assert_eq!(clone_ws.default_landing_env(), "dev");
    assert_eq!(clone_ws.default_proposal_base(), "eu-prod");
    assert!(clone_ws.envs.environments.contains_key("qa"));
    assert!(clone_ws.envs.environments.contains_key("canary"));
    assert!(clone_ws.envs.environments.contains_key("eu-prod"));
    assert!(clone_ws.envs.environments.contains_key("us-prod"));
    assert!(!clone_ws.envs.environments.contains_key("staging"));
    assert_eq!(
        clone_ws.envs.environments["eu-prod"].promote_from,
        vec!["canary".to_string()]
    );
    assert_eq!(
        clone_ws.envs.environments["eu-prod"]
            .resolved_secret_scope()
            .as_deref(),
        Some("vault/eu")
    );
    assert!(clone_ws.envs.environments["eu-prod"]
        .patch_ids
        .contains(&feat_pid));
}
