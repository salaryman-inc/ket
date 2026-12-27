use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, CounterexampleTrace, SemanticGraph, VerificationResult, VerificationTimings,
    Witness,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    canonical_read_payload, canonical_rpc_action_payload, generate_action_nonce,
    init_ket_workspace_in, sign_read_args, sign_rpc_action, KetHttpDaemon,
    KetWorkspaceServer, McpProfile,
};
use serde_json::{json, Value};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
}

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
        match tool {
            "ket_preview_approve" => args["approverSignature"] = json!(sig),
            "ket_excise_actor" => args["requesterSignature"] = json!(sig),
            _ => args["signature"] = json!(sig),
        }
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn raw_rpc(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> Value {
    http_agent()
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap()
}

#[test]
fn ket_excise_actor_blocks_missing_unsigned_forged_unprivileged_self_and_replayed_requests() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function f(): number { return 0; }\n",
    )
    .unwrap();
    let (_, _, operator) =
        init_ket_workspace_in(dir.path(), "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    attach_fast_verifier(&mut ws);

    let rogue = ActorKeyPair::generate("rogue").unwrap();
    ws.register_public_key_agent("rogue", &rogue.public_key_b64, CapabilityPolicy::default());
    let sec_admin = ActorKeyPair::generate("sec-admin").unwrap();
    ws.register_public_key_agent(
        "sec-admin",
        &sec_admin.public_key_b64,
        CapabilityPolicy {
            can_excise_actors: true,
            ..CapabilityPolicy::default()
        },
    );

    let landed = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "rogue",
            "module": "m",
            "symbol": "f",
            "code": "export function f(): number { return 1; }"
        }),
        &rogue,
    );
    assert_eq!(landed["ok"], true, "{landed}");

    let missing_req = ws
        .call_tool("ket_excise_actor", &json!({ "actorId": "operator" }))
        .unwrap();
    assert_eq!(missing_req["status"], "security_rejected", "{missing_req}");

    let unsigned_req = ws
        .call_tool(
            "ket_excise_actor",
            &json!({ "actorId": "rogue", "requesterId": "sec-admin" }),
        )
        .unwrap();
    assert_eq!(unsigned_req["status"], "security_rejected", "{unsigned_req}");

    let self_excise = signed_call(
        &mut ws,
        "ket_excise_actor",
        json!({ "actorId": "operator", "requesterId": "operator" }),
        &operator,
    );
    assert_eq!(self_excise["status"], "security_rejected", "{self_excise}");
    assert!(self_excise["reason"]
        .as_str()
        .unwrap()
        .contains("cannot excise self"));

    let unpriv_excise = signed_call(
        &mut ws,
        "ket_excise_actor",
        json!({ "actorId": "operator", "requesterId": "rogue" }),
        &rogue,
    );
    assert_eq!(
        unpriv_excise["status"], "security_rejected",
        "{unpriv_excise}"
    );
    assert!(unpriv_excise["reason"]
        .as_str()
        .unwrap()
        .contains("canExciseActors"));

    let prep = ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "rogue",
                "requesterId": "sec-admin",
                "prepareOnly": true
            }),
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let payload = B64
        .decode(prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();

    let forged_sig = rogue.sign_bytes(&payload).unwrap();
    let forged = ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "rogue",
                "requesterId": "sec-admin",
                "nonce": prep["nonce"],
                "timestamp": prep["timestamp"],
                "requesterSignature": forged_sig,
            }),
        )
        .unwrap();
    assert_eq!(forged["status"], "security_rejected", "{forged}");

    let stale_ts = now_unix().saturating_sub(600);
    let stale_nonce = generate_action_nonce().unwrap();
    let stale_sig = sign_rpc_action(
        "ket_excise_actor",
        &ws.workspace_id(),
        &ws.repo.frontier_id(),
        &sec_admin,
        &json!({ "actorId": "rogue" }),
        &stale_nonce,
        stale_ts,
    )
    .unwrap();
    let stale = ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "rogue",
                "requesterId": "sec-admin",
                "nonce": stale_nonce,
                "timestamp": stale_ts,
                "requesterSignature": stale_sig,
            }),
        )
        .unwrap();
    assert_eq!(stale["status"], "security_rejected", "{stale}");
    assert!(stale["reason"].as_str().unwrap().contains("Stale"));

    let wrong_ws_nonce = generate_action_nonce().unwrap();
    let wrong_ws_ts = now_unix();
    let wrong_ws_sig = sign_rpc_action(
        "ket_excise_actor",
        "different-workspace-id",
        &ws.repo.frontier_id(),
        &sec_admin,
        &json!({ "actorId": "rogue" }),
        &wrong_ws_nonce,
        wrong_ws_ts,
    )
    .unwrap();
    let wrong_ws = ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "rogue",
                "requesterId": "sec-admin",
                "nonce": wrong_ws_nonce,
                "timestamp": wrong_ws_ts,
                "requesterSignature": wrong_ws_sig,
            }),
        )
        .unwrap();
    assert_eq!(wrong_ws["status"], "security_rejected", "{wrong_ws}");

    let valid_sig = sec_admin.sign_bytes(&payload).unwrap();
    let valid_req = json!({
        "actorId": "rogue",
        "requesterId": "sec-admin",
        "nonce": prep["nonce"],
        "timestamp": prep["timestamp"],
        "requesterSignature": valid_sig,
    });
    let ok = ws.call_tool("ket_excise_actor", &valid_req).unwrap();
    assert_eq!(ok["ok"], true, "{ok}");
    assert_eq!(ok["excisedCount"], 1);

    let replayed = ws.call_tool("ket_excise_actor", &valid_req).unwrap();
    assert_eq!(replayed["status"], "security_rejected", "{replayed}");
    assert!(replayed["reason"].as_str().unwrap().contains("Replay"));

    drop(ws);
    let mut reopened = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    let replayed_after_restart = reopened.call_tool("ket_excise_actor", &valid_req).unwrap();
    assert_eq!(
        replayed_after_restart["status"], "security_rejected",
        "{replayed_after_restart}"
    );
    assert!(replayed_after_restart["reason"]
        .as_str()
        .unwrap()
        .contains("Replay"));
}

#[test]
fn daemon_never_auto_signs_in_ket_edit_ket_pin_counterexample_or_ket_preview_approve() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.py"),
        "def compute(x: int) -> int:\n    return x\n",
    )
    .unwrap();
    let (_, _, operator) =
        init_ket_workspace_in(dir.path(), "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    attach_fast_verifier(&mut ws);

    ws.ensure_agent("held-private-bot").unwrap();
    assert!(ws.keys.has_private_key("held-private-bot"));
    let held_key = ws.keys.get("held-private-bot").unwrap().clone();

    let unsigned_edit = ws
        .call_tool(
            "ket_edit",
            &json!({
                "actorId": "held-private-bot",
                "module": "m",
                "symbol": "compute",
                "code": "def compute(x: int) -> int:\n    return x + 1\n"
            }),
        )
        .unwrap();
    assert_eq!(
        unsigned_edit["status"], "security_rejected",
        "ket_edit must never auto-sign even when private key is in memory: {unsigned_edit}"
    );
    assert_eq!(ws.log.entries.len(), 0);

    let missing_actor_edit = ws
        .call_tool(
            "ket_land",
            &json!({
                "module": "m",
                "symbol": "compute",
                "code": "def compute(x: int) -> int:\n    return x + 1\n"
            }),
        )
        .unwrap();
    assert_eq!(
        missing_actor_edit["status"], "security_rejected",
        "{missing_actor_edit}"
    );

    let trace = CounterexampleTrace {
        runner_kind: "quint".to_string(),
        probe_id: Some("probe-1".to_string()),
        property_name: Some("non_negative".to_string()),
        invariant_violated: Some("result >= 0".to_string()),
        seed: Some("7".to_string()),
        shrunk: true,
        minimal_input: Some("x = -1".to_string()),
        steps: vec![],
        spec_file: None,
        replay_code: None,
        raw_excerpt: None,
        target_nodes: vec!["py_fn_m_compute".to_string()],
    };

    let pin_default_actor = ws
        .call_tool(
            "ket_pin_counterexample",
            &json!({
                "counterexample": trace,
                "code": "assert compute(0) == 0",
                "allowFailing": true
            }),
        )
        .unwrap();
    assert_eq!(
        pin_default_actor["status"], "security_rejected",
        "ket_pin_counterexample must not default actorId to local_signer: {pin_default_actor}"
    );

    let pin_unsigned_operator = ws
        .call_tool(
            "ket_pin_counterexample",
            &json!({
                "actorId": "operator",
                "counterexample": trace,
                "code": "assert compute(0) == 0",
                "allowFailing": true
            }),
        )
        .unwrap();
    assert_eq!(
        pin_unsigned_operator["status"], "security_rejected",
        "ket_pin_counterexample must never auto-sign with local_signer: {pin_unsigned_operator}"
    );

    let pin_unsigned_held = ws
        .call_tool(
            "ket_pin_counterexample",
            &json!({
                "actorId": "held-private-bot",
                "counterexample": trace,
                "code": "assert compute(0) == 0"
            }),
        )
        .unwrap();
    assert_eq!(
        pin_unsigned_held["status"], "security_rejected",
        "ket_pin_counterexample must never auto-sign with ws.keys private key: {pin_unsigned_held}"
    );

    let pin_unpriv_allow_failing = signed_call(
        &mut ws,
        "ket_pin_counterexample",
        json!({
            "actorId": "held-private-bot",
            "counterexample": trace,
            "code": "assert False",
            "allowFailing": true
        }),
        &held_key,
    );
    assert_eq!(
        pin_unpriv_allow_failing["status"], "security_rejected",
        "{pin_unpriv_allow_failing}"
    );

    let pin_signed_ok = signed_call(
        &mut ws,
        "ket_pin_counterexample",
        json!({
            "actorId": "operator",
            "counterexample": trace,
            "code": "assert compute(0) == 0"
        }),
        &operator,
    );
    assert_eq!(pin_signed_ok["ok"], true, "{pin_signed_ok}");

    ws.ensure_agent("held-approver").unwrap();
    ws.policies
        .insert("held-approver".into(), CapabilityPolicy::operator_enrolled());
    assert!(ws.keys.has_private_key("held-approver"));
    let pv = signed_call(
        &mut ws,
        "ket_preview_create",
        json!({
            "slug": "no-autosign-pv",
            "author": "held-private-bot",
            "baseEnv": "prod",
            "patchIds": []
        }),
        &held_key,
    );
    assert_eq!(pv["ok"], true, "{pv}");

    let unsigned_approve_held = ws
        .call_tool(
            "ket_preview_approve",
            &json!({
                "slug": "no-autosign-pv",
                "approverId": "held-approver"
            }),
        )
        .unwrap();
    assert_eq!(
        unsigned_approve_held["status"], "security_rejected",
        "ket_preview_approve must never skip signature verification when private key is present: {unsigned_approve_held}"
    );
}

#[test]
fn unauthenticated_mutating_rpc_tools_reject_bare_actor_strings_and_enforce_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pricing.ts"),
        "export function tax(n: number): number { return n; }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("pricing_rs.rs"),
        "pub fn tax(n: i64) -> i64 {\n    n\n}\n",
    )
    .unwrap();
    let (_, _, operator) =
        init_ket_workspace_in(dir.path(), "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    attach_fast_verifier(&mut ws);

    let dev_bot = ActorKeyPair::generate("dev-bot").unwrap();
    ws.register_public_key_agent("dev-bot", &dev_bot.public_key_b64, CapabilityPolicy::default());
    let ci_bot = ActorKeyPair::generate("ci-bot").unwrap();
    ws.enroll_actor(&ci_bot.public_only(), ActorRole::Ci).unwrap();

    let queued = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "dev-bot",
            "symbol": "pricing::tax",
            "solve": false,
            "code": "export function tax(n: number): number { return n + 1; }"
        }),
        &dev_bot,
    );
    assert_eq!(queued["status"], "queued", "{queued}");
    let q_pid = queued["patchId"].as_str().unwrap().to_string();

    let unsigned_withdraw = ws
        .call_tool("ket_withdraw", &json!({ "patchId": q_pid }))
        .unwrap();
    assert_eq!(unsigned_withdraw["status"], "security_rejected");
    let unsigned_withdraw_with_actor = ws
        .call_tool(
            "ket_withdraw",
            &json!({ "patchId": q_pid, "actorId": "dev-bot" }),
        )
        .unwrap();
    assert_eq!(unsigned_withdraw_with_actor["status"], "security_rejected");
    let other_withdraw = signed_call(
        &mut ws,
        "ket_withdraw",
        json!({ "patchId": q_pid, "actorId": "ci-bot" }),
        &ci_bot,
    );
    assert_eq!(other_withdraw["status"], "security_rejected");
    let owner_withdraw = signed_call(
        &mut ws,
        "ket_withdraw",
        json!({ "patchId": q_pid, "actorId": "dev-bot" }),
        &dev_bot,
    );
    assert_eq!(owner_withdraw["ok"], true, "{owner_withdraw}");

    let unsigned_solve = ws.call_tool("ket_solve", &json!({})).unwrap();
    assert_eq!(unsigned_solve["status"], "security_rejected");

    let unsigned_pv_create = ws
        .call_tool(
            "ket_preview_create",
            &json!({ "slug": "unauth-pv", "author": "dev-bot", "baseEnv": "prod", "patchIds": [] }),
        )
        .unwrap();
    assert_eq!(unsigned_pv_create["status"], "security_rejected");

    let pv_ok = signed_call(
        &mut ws,
        "ket_preview_create",
        json!({ "slug": "auth-pv", "author": "dev-bot", "baseEnv": "staging", "patchIds": [] }),
        &dev_bot,
    );
    assert_eq!(pv_ok["ok"], true, "{pv_ok}");

    let unsigned_deploy = ws
        .call_tool(
            "ket_preview_set_deployment",
            &json!({
                "slug": "auth-pv",
                "previewUrl": "https://auth-pv.example.test",
                "status": "ready"
            }),
        )
        .unwrap();
    assert_eq!(unsigned_deploy["status"], "security_rejected");

    let unpriv_deploy = signed_call(
        &mut ws,
        "ket_preview_set_deployment",
        json!({
            "actorId": "dev-bot",
            "slug": "auth-pv",
            "previewUrl": "https://auth-pv.example.test",
            "status": "ready"
        }),
        &dev_bot,
    );
    assert_eq!(unpriv_deploy["status"], "security_rejected");

    let ci_deploy = signed_call(
        &mut ws,
        "ket_preview_set_deployment",
        json!({
            "actorId": "ci-bot",
            "slug": "auth-pv",
            "previewUrl": "https://auth-pv.example.test",
            "status": "ready"
        }),
        &ci_bot,
    );
    assert_eq!(ci_deploy["ok"], true, "{ci_deploy}");

    let unsigned_promote = ws
        .call_tool(
            "ket_promote",
            &json!({
                "previewSlug": "auth-pv",
                "toEnv": "staging",
                "promotedBy": "operator"
            }),
        )
        .unwrap();
    assert_eq!(unsigned_promote["status"], "security_rejected");

    let unpriv_promote = signed_call(
        &mut ws,
        "ket_promote",
        json!({
            "previewSlug": "auth-pv",
            "toEnv": "staging",
            "promotedBy": "dev-bot"
        }),
        &dev_bot,
    );
    assert_eq!(unpriv_promote["status"], "security_rejected");

    let op_promote = signed_call(
        &mut ws,
        "ket_promote",
        json!({
            "previewSlug": "auth-pv",
            "toEnv": "staging",
            "promotedBy": "operator"
        }),
        &operator,
    );
    assert_eq!(op_promote["ok"], true, "{op_promote}");

    let unsigned_mig_reg = ws
        .call_tool(
            "ket_migration_register",
            &json!({ "symbol": "pricing::tax", "targetLang": "rs" }),
        )
        .unwrap();
    assert_eq!(unsigned_mig_reg["status"], "security_rejected");

    let unpriv_mig_reg = signed_call(
        &mut ws,
        "ket_migration_register",
        json!({ "actorId": "dev-bot", "symbol": "pricing::tax", "targetLang": "rs" }),
        &dev_bot,
    );
    assert_eq!(unpriv_mig_reg["status"], "security_rejected");

    let op_mig_reg = signed_call(
        &mut ws,
        "ket_migration_register",
        json!({
            "actorId": "operator",
            "symbol": "pricing::tax",
            "targetLang": "rs",
            "targetSymbol": "pricing_rs::tax"
        }),
        &operator,
    );
    assert_eq!(op_mig_reg["ok"], true, "{op_mig_reg}");

    let unsigned_mig_verify = ws
        .call_tool(
            "ket_migration_verify",
            &json!({ "symbol": "pricing::tax", "passed": true }),
        )
        .unwrap();
    assert_eq!(unsigned_mig_verify["status"], "security_rejected");

    let unpriv_mig_override = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({ "actorId": "dev-bot", "symbol": "pricing::tax", "passed": true }),
        &dev_bot,
    );
    assert_eq!(
        unpriv_mig_override["status"], "security_rejected",
        "{unpriv_mig_override}"
    );

    let op_mig_verify = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({ "actorId": "operator", "symbol": "pricing::tax", "passed": true }),
        &operator,
    );
    assert_eq!(op_mig_verify["ok"], true, "{op_mig_verify}");

    let unsigned_mig_cut = ws
        .call_tool("ket_migration_cutover", &json!({ "symbol": "pricing::tax" }))
        .unwrap();
    assert_eq!(unsigned_mig_cut["status"], "security_rejected");

    let unpriv_mig_cut = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "dev-bot", "symbol": "pricing::tax" }),
        &dev_bot,
    );
    assert_eq!(unpriv_mig_cut["status"], "security_rejected");

    let op_mig_cut = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "operator", "symbol": "pricing::tax" }),
        &operator,
    );
    assert_eq!(op_mig_cut["ok"], true, "{op_mig_cut}");
}

#[test]
fn mcp_profile_agent_blocks_disallowed_tools_on_direct_call_rpc_and_mcp_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function f(): number { return 0; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let disallowed = [
        "ket_excise_actor",
        "ket_promote",
        "ket_withdraw",
        "ket_preview_create",
        "ket_preview_approve",
        "ket_preview_set_deployment",
        "ket_migration_register",
        "ket_migration_verify",
        "ket_migration_cutover",
        "ket_pin_counterexample",
        "ket_edit",
        "ket_solve",
        "ket_status",
        "ket_envs",
    ];
    for tool in disallowed {
        let err = ws.call_tool(tool, &json!({})).unwrap_err();
        assert!(
            err.contains("Agent"),
            "McpProfile::Agent must reject direct call_tool({tool}): {err}"
        );
    }

    let ok_explore = ws.call_tool("ket_explore", &json!({})).unwrap();
    assert_eq!(ok_explore["ok"], true);

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    for tool in ["ket_excise_actor", "ket_promote", "ket_status", "ket_envs", "ket_edit"] {
        let resp = raw_rpc(&daemon, tool, &json!({}));
        assert!(
            resp["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("Agent")),
            "/rpc must enforce McpProfile::Agent for {tool}: {resp}"
        );
    }

    let ok_rpc = raw_rpc(&daemon, "ket_explore", &json!({}));
    assert!(ok_rpc.get("error").is_none(), "{ok_rpc}");

    let init_resp = http_agent()
        .post(format!("{}/mcp", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("Accept", "application/json")
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .unwrap();
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    for tool in ["ket_excise_actor", "ket_status", "ket_envs", "ket_promote"] {
        let mcp_resp: Value = http_agent()
            .post(format!("{}/mcp", daemon.addr))
            .header("Authorization", format!("Bearer {}", daemon.token()))
            .header("Accept", "application/json")
            .header("mcp-session-id", &session_id)
            .header("mcp-protocol-version", "2025-06-18")
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": tool, "arguments": {} }
            }))
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        assert!(
            mcp_resp["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("Agent")),
            "/mcp must enforce McpProfile::Agent for {tool}: {mcp_resp}"
        );
    }
}

#[test]
fn read_tracking_requires_signed_authentication_and_enforces_bounded_lru_eviction() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function a(): number { return 1; }\nexport function b(): number { return 2; }\nexport function c(): number { return 3; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    attach_fast_verifier(&mut ws);
    ws.set_read_tracking_limits(2, 2);

    let k1 = ActorKeyPair::generate("actor-1").unwrap();
    let k2 = ActorKeyPair::generate("actor-2").unwrap();
    let k3 = ActorKeyPair::generate("actor-3").unwrap();
    for k in [&k1, &k2, &k3] {
        ws.register_public_key_agent(&k.actor_id, &k.public_key_b64, CapabilityPolicy::default());
    }

    for i in 0..50 {
        let unauth = ws
            .call_tool(
                "ket_read",
                &json!({ "actorId": format!("spoof-{i}"), "symbol": "a" }),
            )
            .unwrap();
        assert_eq!(unauth["ok"], true);
        assert_eq!(unauth["readTracked"], false);
    }
    assert_eq!(
        ws.tracked_read_actor_count(),
        0,
        "unauthenticated ket_read calls must never pollute or grow ReadTracking"
    );

    let spoof_existing = ws
        .call_tool("ket_read", &json!({ "actorId": "actor-1", "symbol": "a" }))
        .unwrap();
    assert_eq!(spoof_existing["readTracked"], false);
    assert_eq!(ws.tracked_read_node_count("actor-1"), 0);

    let forged_sig = k2
        .sign_bytes(&canonical_read_payload("actor-1", "a", now_unix()))
        .unwrap();
    let forged = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "actor-1",
                "symbol": "a",
                "timestamp": now_unix(),
                "readSignature": forged_sig
            }),
        )
        .unwrap();
    assert_eq!(forged["status"], "security_rejected", "{forged}");
    assert_eq!(ws.tracked_read_actor_count(), 0);

    let stale_ts = now_unix().saturating_sub(600);
    let stale_sig = k1
        .sign_bytes(&canonical_read_payload("actor-1", "a", stale_ts))
        .unwrap();
    let stale = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "actor-1",
                "symbol": "a",
                "timestamp": stale_ts,
                "readSignature": stale_sig
            }),
        )
        .unwrap();
    assert_eq!(stale["status"], "security_rejected", "{stale}");

    for sym in ["a", "b", "c"] {
        let args = sign_read_args(&k1, json!({ "symbol": sym }), None).unwrap();
        let res = ws.call_tool("ket_read", &args).unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["readTracked"], true);
    }
    assert_eq!(ws.tracked_read_actor_count(), 1);
    assert_eq!(
        ws.tracked_read_node_count("actor-1"),
        2,
        "per-actor node tracking must cap at max_nodes_per_actor (LRU eviction)"
    );

    let r2 = ws
        .call_tool(
            "ket_read",
            &sign_read_args(&k2, json!({ "symbol": "a" }), None).unwrap(),
        )
        .unwrap();
    assert_eq!(r2["readTracked"], true);
    assert_eq!(ws.tracked_read_actor_count(), 2);

    let r3 = ws
        .call_tool(
            "ket_read",
            &sign_read_args(&k3, json!({ "symbol": "a" }), None).unwrap(),
        )
        .unwrap();
    assert_eq!(r3["readTracked"], true);
    assert_eq!(
        ws.tracked_read_actor_count(),
        2,
        "tracked actors must cap at max_actors (LRU eviction)"
    );
    assert_eq!(
        ws.tracked_read_node_count("actor-1"),
        0,
        "LRU actor (actor-1) must be evicted when actor-3 arrives"
    );
    assert_eq!(ws.tracked_read_node_count("actor-2"), 1);
    assert_eq!(ws.tracked_read_node_count("actor-3"), 1);

    let r3_check = canonical_rpc_action_payload(
        "ket_excise_actor",
        &ws.workspace_id(),
        &ws.repo.frontier_id(),
        "actor-3",
        &json!({"actorId": "actor-2"}),
        "nonce-1",
        now_unix(),
    );
    assert!(!r3_check.is_empty());
}
