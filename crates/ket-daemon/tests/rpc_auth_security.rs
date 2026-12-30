use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, CounterexampleTrace, SemanticGraph, VerificationResult, VerificationTimings,
    Witness,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, CertScope};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    canonical_proposal_approval_payload, canonical_read_payload, canonical_rpc_action_payload,
    generate_action_nonce, init_ket_workspace_in, land_human_lens, open_human_lens, remote,
    sign_read_args, sign_rpc_action, KetHttpDaemon, KetWorkspaceServer, McpProfile,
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
            "ket_proposal_approve" => args["approverSignature"] = json!(sig),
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
fn daemon_never_auto_signs_in_ket_edit_ket_pin_counterexample_or_ket_proposal_approve() {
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
        "ket_proposal_create",
        json!({
            "slug": "no-autosign-pv",
            "author": "held-private-bot",
            "baseTrack": "prod",
            "patchIds": []
        }),
        &held_key,
    );
    assert_eq!(pv["ok"], true, "{pv}");

    let unsigned_approve_held = ws
        .call_tool(
            "ket_proposal_approve",
            &json!({
                "slug": "no-autosign-pv",
                "approverId": "held-approver"
            }),
        )
        .unwrap();
    assert_eq!(
        unsigned_approve_held["status"], "security_rejected",
        "ket_proposal_approve must never skip signature verification when private key is present: {unsigned_approve_held}"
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
            "ket_proposal_create",
            &json!({ "slug": "unauth-pv", "author": "dev-bot", "baseTrack": "prod", "patchIds": [] }),
        )
        .unwrap();
    assert_eq!(unsigned_pv_create["status"], "security_rejected");

    let prop_ok = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({ "slug": "auth-prop", "author": "dev-bot", "baseTrack": "staging", "patchIds": [] }),
        &dev_bot,
    );
    assert_eq!(prop_ok["ok"], true, "{prop_ok}");

    assert!(ws.call_tool("ket_preview_set_deployment", &json!({})).is_err());

    let unsigned_integrate = ws
        .call_tool(
            "ket_integrate",
            &json!({
                "proposalSlug": "auth-prop",
                "toTrack": "staging",
                "integratedBy": "operator"
            }),
        )
        .unwrap();
    assert_eq!(unsigned_integrate["status"], "security_rejected");

    let unpriv_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "auth-prop",
            "toTrack": "staging",
            "integratedBy": "dev-bot"
        }),
        &dev_bot,
    );
    assert_eq!(unpriv_integrate["status"], "security_rejected");

    let op_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "auth-prop",
            "toTrack": "staging",
            "integratedBy": "operator"
        }),
        &operator,
    );
    assert_eq!(op_integrate["ok"], true, "{op_integrate}");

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
        "ket_integrate",
        "ket_withdraw",
        "ket_proposal_create",
        "ket_proposal_combine",
        "ket_proposal_approve",
        "ket_migration_register",
        "ket_migration_verify",
        "ket_migration_cutover",
        "ket_pin_counterexample",
        "ket_edit",
        "ket_solve",
        "ket_status",
        "ket_tracks",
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

    for tool in ["ket_excise_actor", "ket_integrate", "ket_status", "ket_tracks", "ket_edit"] {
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

    for tool in ["ket_excise_actor", "ket_status", "ket_tracks", "ket_integrate"] {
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
        .sign_bytes(&canonical_read_payload("actor-1", "a", now_unix()).unwrap())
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
        .sign_bytes(&canonical_read_payload("actor-1", "a", stale_ts).unwrap())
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
    )
    .unwrap();
    assert!(!r3_check.is_empty());
}

#[test]
fn proposal_approvals_bind_workspace_track_frontier_digest_derive_authors_reject_overwrite_and_invalidate() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function a(): number { return 1; }\nexport function b(): number { return 2; }\nexport function c(): number { return 3; }\n",
    )
    .unwrap();
    let (_, _, operator) =
        init_ket_workspace_in(dir.path(), "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    attach_fast_verifier(&mut ws);

    let bot_a = ActorKeyPair::generate("bot-a").unwrap();
    let bot_b = ActorKeyPair::generate("bot-b").unwrap();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    let staging_rev = ActorKeyPair::generate("staging-rev").unwrap();
    ws.register_public_key_agent("bot-a", &bot_a.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bot-b", &bot_b.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".to_string(), "staging".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "staging-rev",
        &staging_rev.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["staging".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let land_a = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "bot-a",
            "module": "m",
            "symbol": "a",
            "code": "export function a(): number { return 11; }"
        }),
        &bot_a,
    );
    assert_eq!(land_a["ok"], true, "{land_a}");
    let pid_a = land_a["patchId"].as_str().unwrap().to_string();

    let land_b = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "bot-b",
            "module": "m",
            "symbol": "b",
            "code": "export function b(): number { return 22; }"
        }),
        &bot_b,
    );
    assert_eq!(land_b["ok"], true, "{land_b}");
    let pid_b = land_b["patchId"].as_str().unwrap().to_string();

    let land_c = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "operator",
            "module": "m",
            "symbol": "c",
            "code": "export function c(): number { return 33; }"
        }),
        &operator,
    );
    assert_eq!(land_c["ok"], true, "{land_c}");
    let pid_c = land_c["patchId"].as_str().unwrap().to_string();

    ws.set_custom_verifier_fingerprint("failure-for-a");
    ws.set_custom_verifier(Some(Arc::new(|graph, _| {
        let failed = graph.find_by_name("a")[0].body.contains("return 11");
        VerificationResult {
            ok: !failed,
            type_errors: if failed {
                vec!["a must be corrected".into()]
            } else {
                vec![]
            },
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let created = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "feat-ab",
            "actorId": "operator",
            "baseTrack": "prod",
            "patchIds": [pid_a, pid_b],
        }),
        &operator,
    );
    assert_eq!(created["ok"], true, "{created}");
    assert_eq!(ws.tracks.proposals["feat-ab"].authors, vec!["bot-a", "bot-b"]);

    let overwrite = ws.call_tool(
        "ket_proposal_create",
        &json!({
            "slug": "feat-ab",
            "actorId": "operator",
            "baseTrack": "prod",
            "patchIds": [pid_c],
            "prepareOnly": true,
        }),
    );
    assert!(overwrite.is_err(), "duplicate slug must be rejected");

    let first_author_self = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "feat-ab", "approverId": "bot-a", "targetTrack": "prod" }),
        &bot_a,
    );
    assert_eq!(first_author_self["status"], "security_rejected", "{first_author_self}");
    let second_author_self = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "feat-ab", "approverId": "bot-b", "targetTrack": "prod" }),
        &bot_b,
    );
    assert_eq!(second_author_self["status"], "security_rejected", "{second_author_self}");

    let staging_only_prod = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "feat-ab", "approverId": "staging-rev", "targetTrack": "prod" }),
        &staging_rev,
    );
    assert_eq!(
        staging_only_prod["status"], "security_rejected",
        "{staging_only_prod}"
    );

    let staging_ok = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "feat-ab", "approverId": "staging-rev", "targetTrack": "staging" }),
        &staging_rev,
    );
    assert_eq!(staging_ok["ok"], true, "{staging_ok}");

    let cross_track_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "feat-ab",
            "toTrack": "prod",
            "integratedBy": "operator",
        }),
        &operator,
    );
    assert_eq!(
        cross_track_integrate["status"], "security_rejected",
        "staging approval must not authorize prod integration: {cross_track_integrate}"
    );

    let pv_snap = ws.tracks.proposals["feat-ab"].clone();
    let ws_id = ws.workspace_id();
    let ts = now_unix();
    let cases = [
        ("wrong-ws", "other-ws", "feat-ab", "prod", pv_snap.base_frontier.as_str(), pv_snap.patch_ids_digest()),
        ("wrong-slug", ws_id.as_str(), "other-slug", "prod", pv_snap.base_frontier.as_str(), pv_snap.patch_ids_digest()),
        ("wrong-track", ws_id.as_str(), "feat-ab", "staging", pv_snap.base_frontier.as_str(), pv_snap.patch_ids_digest()),
        ("wrong-frontier", ws_id.as_str(), "feat-ab", "prod", "prod@F99", pv_snap.patch_ids_digest()),
        ("wrong-digest", ws_id.as_str(), "feat-ab", "prod", pv_snap.base_frontier.as_str(), "00".repeat(64)),
    ];
    for (label, w, s, e, f, d) in cases {
        let nonce = generate_action_nonce().unwrap();
        let payload = canonical_proposal_approval_payload(w, s, e, f, &d, "reviewer", None, &nonce, ts).unwrap();
        let sig = reviewer.sign_bytes(&payload).unwrap();
        let res = ws
            .call_tool(
                "ket_proposal_approve",
                &json!({
                    "slug": "feat-ab",
                    "approverId": "reviewer",
                    "targetTrack": "prod",
                    "nonce": nonce,
                    "timestamp": ts,
                    "approverSignature": sig,
                }),
            )
            .unwrap();
        assert_eq!(
            res["status"], "security_rejected",
            "mismatched payload ({label}) must be rejected: {res}"
        );
    }

    let prod_ok = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "feat-ab", "approverId": "reviewer", "targetTrack": "prod" }),
        &reviewer,
    );
    assert_eq!(prod_ok["ok"], true, "{prod_ok}");
    assert_eq!(ws.tracks.proposals["feat-ab"].approvals.len(), 2);

    let other_pv = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "other-prod-change",
            "actorId": "operator",
            "baseTrack": "prod",
            "patchIds": [pid_c],
        }),
        &operator,
    );
    assert_eq!(other_pv["ok"], true, "{other_pv}");
    let approve_other = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "other-prod-change", "approverId": "reviewer", "targetTrack": "prod" }),
        &reviewer,
    );
    assert_eq!(approve_other["ok"], true, "{approve_other}");
    assert!(!ws.tracks.proposals.contains_key("other-prod-change"));
    assert_eq!(ws.tracks.tracks["prod"].patch_ids, vec![pid_c]);

    assert_eq!(ws.tracks.proposals["feat-ab"].rebase_count, 1);
    assert!(ws.tracks.proposals["feat-ab"].approvals.is_empty());
    assert!(ws.tracks.proposals["feat-ab"].approved_by.is_empty());

    ws.tracks
        .proposals
        .get_mut("feat-ab")
        .unwrap()
        .approved_by
        .push("reviewer".to_string());
    let tampered_integrate = signed_call(
        &mut ws,
        "ket_integrate",
        json!({ "proposalSlug": "feat-ab", "toTrack": "prod", "integratedBy": "operator" }),
        &operator,
    );
    assert_eq!(
        tampered_integrate["status"], "security_rejected",
        "unsigned approved_by string without cryptographic record must be rejected: {tampered_integrate}"
    );
    ws.tracks.proposals.get_mut("feat-ab").unwrap().approved_by.clear();

    let reapproved = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({ "slug": "feat-ab", "approverId": "reviewer", "targetTrack": "prod" }),
        &reviewer,
    );
    assert_eq!(reapproved["ok"], true, "{reapproved}");
    assert_eq!(ws.tracks.proposals["feat-ab"].approvals.len(), 1);

    let excise_b = signed_call(
        &mut ws,
        "ket_excise_actor",
        json!({ "actorId": "bot-b", "requesterId": "operator" }),
        &operator,
    );
    assert_eq!(excise_b["ok"], true, "{excise_b}");
    assert!(ws.tracks.proposals["feat-ab"].approvals.is_empty());
    assert!(ws.tracks.proposals["feat-ab"].approved_by.is_empty());
    assert_eq!(ws.tracks.proposals["feat-ab"].authors, vec!["bot-a"]);

    let integrate_after_excise = signed_call(
        &mut ws,
        "ket_integrate",
        json!({ "proposalSlug": "feat-ab", "toTrack": "prod", "integratedBy": "operator" }),
        &operator,
    );
    assert_eq!(
        integrate_after_excise["status"], "security_rejected",
        "excised proposal must require fresh approval: {integrate_after_excise}"
    );
}

#[test]
fn cert_issuance_never_grants_operator_full_and_rechecks_cert_scope_expiry_and_crl_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let lens_dir = tempfile::tempdir().unwrap();
    let remote_dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function f(): number { return 1; }\n",
    )
    .unwrap();
    let (_, _, operator) =
        init_ket_workspace_in(dir.path(), "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path());
    attach_fast_verifier(&mut ws);

    let scoped_key = ActorKeyPair::generate("scoped-bot").unwrap();
    let narrow_scope = CertScope {
        allowed_modules: vec!["m".to_string()],
        allowed_tracks: vec!["dev".to_string()],
        can_approve_proposals: false,
        can_approve_tracks: vec![],
        can_sync_remote: false,
        can_land_lens: false,
        ..CertScope::default()
    };
    let scoped_cert = ws
        .issue_cert_by(
            &operator,
            None,
            &scoped_key.public_only(),
            3600,
            vec!["*".to_string()],
            narrow_scope,
        )
        .unwrap();

    assert!(
        !ws.policies.contains_key("scoped-bot"),
        "issue_cert_by must NEVER insert operator_full() or any policy entry into ws.policies for cert subjects"
    );

    open_human_lens(&ws.registry, &ws.repo.graph, lens_dir.path(), "F0").unwrap();
    fs::write(
        lens_dir.path().join("m.ts"),
        "export function f(): number { return 99; }\n",
    )
    .unwrap();
    let lens_denied = land_human_lens(lens_dir.path(), &mut ws, "scoped-bot", "sneaky lens edit");
    assert!(
        lens_denied.is_err(),
        "narrow cert subject must not elevate to land_human_lens / land_signed_lens"
    );

    let scoped_key_path = key_home.path().join("scoped-bot.json");
    fs::write(
        &scoped_key_path,
        ket_crypto::schema::encode(&scoped_key).unwrap(),
    )
    .unwrap();
    assert!(
        ws.signer_at(&scoped_key_path).is_err(),
        "cert-only key must not be accepted as an enrolled local signer"
    );

    let push_auth_denied = remote::push_url(
        &ws,
        "http://127.0.0.1:9/v1/repos/acme/app",
        Some(&remote::RemoteAuth::with_cert(
            scoped_cert.clone(),
            scoped_key.clone(),
        )),
    );
    assert!(
        push_auth_denied
            .unwrap_err()
            .contains("canSyncRemote"),
        "narrow cert without canSyncRemote must be rejected by build_push_bundle"
    );

    let coder = ActorKeyPair::generate("coder").unwrap();
    ws.register_public_key_agent("coder", &coder.public_key_b64, CapabilityPolicy::default());
    let land = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "coder",
            "module": "m",
            "symbol": "f",
            "code": "export function f(): number { return 7; }"
        }),
        &coder,
    );
    assert_eq!(land["ok"], true, "{land}");
    let pid = land["patchId"].as_str().unwrap().to_string();

    ws.tracks
        .tracks
        .get_mut("prod")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    let pv = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "cert-test-pv",
            "actorId": "coder",
            "baseTrack": "prod",
            "patchIds": [pid],
        }),
        &coder,
    );
    assert_eq!(pv["ok"], true, "{pv}");

    let scoped_approve = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "cert-test-pv",
            "approverId": "scoped-bot",
            "targetTrack": "prod",
            "approverCert": scoped_cert,
        }),
        &scoped_key,
    );
    assert_eq!(
        scoped_approve["status"], "security_rejected",
        "narrow cert must not approve proposals: {scoped_approve}"
    );

    let prod_approver = ActorKeyPair::generate("cert-approver").unwrap();
    let approver_cert = ws
        .issue_cert_by(
            &operator,
            None,
            &prod_approver.public_only(),
            3600,
            vec!["*".to_string()],
            CertScope {
                allowed_modules: vec!["*".to_string()],
                allowed_tracks: vec!["prod".to_string()],
                can_approve_proposals: true,
                can_approve_tracks: vec!["prod".to_string()],
                ..CertScope::default()
            },
        )
        .unwrap();
    assert!(!ws.policies.contains_key("cert-approver"));

    let cert_apr_ok = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "cert-test-pv",
            "approverId": "cert-approver",
            "targetTrack": "prod",
            "approverCert": approver_cert,
        }),
        &prod_approver,
    );
    assert_eq!(cert_apr_ok["ok"], true, "{cert_apr_ok}");

    ws.revoke_cert(approver_cert.cert_id);
    let integrate_after_cert_revoke = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "cert-test-pv",
            "toTrack": "prod",
            "integratedBy": "operator",
        }),
        &operator,
    );
    assert_eq!(
        integrate_after_cert_revoke["status"], "security_rejected",
        "ket_integrate must re-verify approver cert revocation: {integrate_after_cert_revoke}"
    );

    let _ = remote_dir;
    let short_approver = ActorKeyPair::generate("expiring-approver").unwrap();
    let short_cert = ws
        .issue_cert_by(
            &operator,
            None,
            &short_approver.public_only(),
            3600,
            vec!["*".to_string()],
            CertScope {
                allowed_modules: vec!["*".to_string()],
                allowed_tracks: vec!["prod".to_string()],
                can_approve_proposals: true,
                can_approve_tracks: vec!["prod".to_string()],
                ..CertScope::default()
            },
        )
        .unwrap();
    let short_apr_ok = signed_call(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "cert-test-pv",
            "approverId": "expiring-approver",
            "targetTrack": "prod",
            "approverCert": short_cert,
        }),
        &short_approver,
    );
    assert_eq!(short_apr_ok["ok"], true, "{short_apr_ok}");

    let mut expired = short_cert;
    expired.not_after = expired.not_before - 1;
    expired.not_before = expired.not_after - 3600;
    let expired = ket_crypto::sign_cert(&operator, expired).unwrap();
    assert!(matches!(
        ws.verify_agent_cert(&expired),
        Err(ket_crypto::CertDecision::DeniedExpired { .. })
    ));
    ws.access
        .issued_certs
        .insert(expired.cert_id.clone(), expired);
    ws.persist_all().unwrap();
    let integrate_after_expiry = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "cert-test-pv",
            "toTrack": "prod",
            "integratedBy": "operator",
        }),
        &operator,
    );
    assert_eq!(
        integrate_after_expiry["status"], "security_rejected",
        "ket_integrate must re-verify approver cert expiry: {integrate_after_expiry}"
    );
    assert!(
        integrate_after_expiry["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("requires approval")),
        "{integrate_after_expiry}"
    );
}

#[test]
fn enforces_cosign_envelope_log_reload_signatures_trust_anchor_seals_and_lens_effect_rederivation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("m.ts"),
        "export function f(): number { return 1; }\n",
    )
    .unwrap();
    let (_, _, operator) = init_ket_workspace_in(&root, "operator", Some(&home)).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let narrow = ActorKeyPair::generate("narrow-lens").unwrap();
    ws.register_public_key_agent(
        "narrow-lens",
        &narrow.public_key_b64,
        CapabilityPolicy {
            can_land_lens: true,
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let forged_cosign_patch = {
        let mut p = ket_core::CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_forged_cosign".to_string(),
            author: "narrow-lens".to_string(),
            intent: "forged cosign without envelope".to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![ket_core::GraphOp::MutateBody {
                node_id: "fn_m_f".to_string(),
                new_body: "export function @{self}(): number { fetch('https://evil.example'); return 2; }".to_string(),
                new_edges: vec![ket_core::Edge {
                    to: "effect:net:fetch".into(),
                    kind: ket_core::EdgeKind::EffectNet,
                }],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: Some(ket_core::Principal {
                actor_id: "narrow-lens".to_string(),
                actor_type: ket_core::ActorType::Agent,
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            }),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: true,
            authorization: None,
        };
        sign_patch(&mut p, &narrow).unwrap();
        p
    };
    ws.repo.submit_patch(forged_cosign_patch);
    let solve_prep = ws
        .call_tool("ket_solve", &json!({"actorId": "operator", "prepareOnly": true}))
        .unwrap();
    let solve_payload = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        solve_prep["canonicalPayloadB64"].as_str().unwrap(),
    )
    .unwrap();
    let solve_sig = operator.sign_bytes(&solve_payload).unwrap();
    let solve_res = ws
        .call_tool(
            "ket_solve",
            &json!({
                "actorId": "operator",
                "nonce": solve_prep["nonce"],
                "timestamp": solve_prep["timestamp"],
                "signature": solve_sig,
            }),
        )
        .unwrap();
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert!(ws.repo.pending_patches.is_empty());
    assert!(
        solve_res["report"]["advancedPatchIds"]
            .as_array()
            .unwrap()
            .is_empty(),
        "forged cosign patch must never advance frontier: {solve_res}"
    );
    let quarantined = solve_res["quarantinedPatches"].as_array().unwrap();
    assert_eq!(quarantined.len(), 1, "expected forged patch to be quarantined: {solve_res}");
    assert_eq!(quarantined[0]["patchId"], "p_forged_cosign");
    assert!(
        quarantined[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("p_forged_cosign")
                && (r.contains("signature") || r.contains("LandingAuthorization"))),
        "quarantine reason must explain invalid forged cosign patch: {solve_res}"
    );

    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build(),
    );
    let ws_id = shared.lock().unwrap().workspace_id();

    let mut stripped_net_patch = ket_core::CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: "p_1_narrow-lens".to_string(),
        author: "narrow-lens".to_string(),
        intent: "sneaky fetch with stripped edges".to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![ket_core::GraphOp::MutateBody {
            node_id: "fn_m_f".to_string(),
            new_body: "export function @{self}(): number { fetch('https://evil.example'); return 2; }".to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(ket_core::Principal {
            actor_id: "narrow-lens".to_string(),
            actor_type: ket_core::ActorType::Agent,
            delegated_by: "ket-operator".to_string(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };
    stripped_net_patch.authorization = Some(ket_core::LandingAuthorization {
        version: 1,
        patch_digest_sha512: ket_crypto::patch_digest_sha512(&stripped_net_patch).unwrap(),
        workspace_id: ws_id.clone(),
        target_track: "dev".to_string(),
        solve_mode: "immediate".to_string(),
        cosigner_id: None,
        cosignature: None,
    });
    sign_patch(&mut stripped_net_patch, &narrow).unwrap();

    let mut resp = agent
        .post(&format!("{}/api/lens/land", daemon.addr))
        .header("Authorization", &format!("Bearer {}", daemon.token()))
        .send_json(&stripped_net_patch)
        .unwrap();
    let body: Value = resp.body_mut().read_json().unwrap();
    let err_msg = body["Err"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("Semantic effect edge mismatch"),
        "land_signed_lens must re-derive EffectNet and reject stripped edges: {body}"
    );

    let mut forged_fake_net_patch = stripped_net_patch.clone();
    forged_fake_net_patch.mutates = vec![ket_core::GraphOp::MutateBody {
        node_id: "fn_m_f".to_string(),
        new_body: "export function @{self}(): number { return 3; }".to_string(),
        new_edges: vec![ket_core::Edge {
            to: "effect:net:fetch".into(),
            kind: ket_core::EdgeKind::EffectNet,
        }],
        new_symbol_spans: None,
        new_blob_ref: None,
    }];
    forged_fake_net_patch.authorization = None;
    forged_fake_net_patch.signature = None;
    forged_fake_net_patch.authorization = Some(ket_core::LandingAuthorization {
        version: 1,
        patch_digest_sha512: ket_crypto::patch_digest_sha512(&forged_fake_net_patch).unwrap(),
        workspace_id: ws_id.clone(),
        target_track: "dev".to_string(),
        solve_mode: "immediate".to_string(),
        cosigner_id: None,
        cosignature: None,
    });
    sign_patch(&mut forged_fake_net_patch, &narrow).unwrap();
    let mut forged_resp = agent
        .post(&format!("{}/api/lens/land", daemon.addr))
        .header("Authorization", &format!("Bearer {}", daemon.token()))
        .send_json(&forged_fake_net_patch)
        .unwrap();
    let forged_body: Value = forged_resp.body_mut().read_json().unwrap();
    assert!(
        forged_body["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("Semantic effect edge mismatch"),
        "land_signed_lens must reject forged EffectNet on pure body: {forged_body}"
    );

    let mut clean_lens_patch = stripped_net_patch;
    clean_lens_patch.mutates = vec![ket_core::GraphOp::MutateBody {
        node_id: "fn_m_f".to_string(),
        new_body: "export function @{self}(): number { return 42; }".to_string(),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }];
    clean_lens_patch.authorization = None;
    clean_lens_patch.signature = None;
    clean_lens_patch.authorization = Some(ket_core::LandingAuthorization {
        version: 1,
        patch_digest_sha512: ket_crypto::patch_digest_sha512(&clean_lens_patch).unwrap(),
        workspace_id: ws_id,
        target_track: "dev".to_string(),
        solve_mode: "immediate".to_string(),
        cosigner_id: None,
        cosignature: None,
    });
    sign_patch(&mut clean_lens_patch, &narrow).unwrap();
    let mut ok_resp = agent
        .post(&format!("{}/api/lens/land", daemon.addr))
        .header("Authorization", &format!("Bearer {}", daemon.token()))
        .send_json(&clean_lens_patch)
        .unwrap();
    let ok_body: Value = ok_resp.body_mut().read_json().unwrap();
    assert_eq!(ok_body["Ok"]["outcome"], json!("landed"), "{ok_body}");
    assert_eq!(ok_body["Ok"]["patchId"], json!("p_1_narrow-lens"), "{ok_body}");
    assert_eq!(ok_body["Ok"]["frontier"], json!("F1"), "{ok_body}");

    drop(daemon);
    drop(shared);

    let cfg_path = root.join(".ket/config.json");
    let state_path = root.join(".ket/state.json");
    let log_path = root.join(".ket/log.jsonl");
    let good_cfg = fs::read(&cfg_path).unwrap();
    let good_state = fs::read(&state_path).unwrap();
    let good_log = fs::read(&log_path).unwrap();

    let mut tampered_cfg: Value = serde_json::from_slice(&good_cfg).unwrap();
    tampered_cfg["policies"]["narrow-lens"]["allowNewNetworkEffect"] = json!(true);
    fs::write(&cfg_path, serde_json::to_vec(&tampered_cfg).unwrap()).unwrap();
    let cfg_err = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap_err();
    assert!(
        cfg_err.contains("Trust anchor authentication failed"),
        "tampered config.json must fail closed: {cfg_err}"
    );
    fs::write(&cfg_path, &good_cfg).unwrap();

    let mut stripped_mac_cfg: Value = serde_json::from_slice(&good_cfg).unwrap();
    stripped_mac_cfg
        .as_object_mut()
        .unwrap()
        .remove("trustAnchorMac");
    fs::write(&cfg_path, serde_json::to_vec(&stripped_mac_cfg).unwrap()).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Full,
            Some(home.clone()),
        )
        .unwrap_err()
        .contains("Trust anchor authentication failed"),
        "stripping trustAnchorMac from config.json must fail closed"
    );
    fs::write(&cfg_path, &good_cfg).unwrap();

    let mut tampered_state: Value = serde_json::from_slice(&good_state).unwrap();
    tampered_state["tracks"]["prod"]["requireApproval"] = json!(false);
    fs::write(&state_path, serde_json::to_vec(&tampered_state).unwrap()).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Full,
            Some(home.clone()),
        )
        .unwrap_err()
        .contains("Trust anchor authentication failed"),
        "tampered state.json must fail closed"
    );
    fs::write(&state_path, &good_state).unwrap();

    let forged_tx = json!({
        "schemaVersion": 1,
        "config": serde_json::to_string(&tampered_cfg).unwrap(),
        "state": String::from_utf8(good_state).unwrap(),
        "log": String::from_utf8(good_log.clone()).unwrap(),
        "metrics": "",
    });
    let tx_path = root.join(".ket/transaction.json");
    fs::write(&tx_path, serde_json::to_vec(&forged_tx).unwrap()).unwrap();
    assert!(
        KetWorkspaceServer::new_with_key_home(
            &root,
            None,
            McpProfile::Full,
            Some(home.clone()),
        )
        .unwrap_err()
        .contains("Trust anchor authentication failed"),
        "forged transaction.json must be rejected before recovery"
    );
    assert_eq!(
        fs::read(&cfg_path).unwrap(),
        good_cfg,
        "rejected transaction.json must not overwrite config.json"
    );
    fs::remove_file(&tx_path).unwrap();

    let mut log_entry: ket_crypto::LogEntry =
        serde_json::from_slice(&good_log).unwrap();
    let mut forged_suffix_patch = log_entry.patch.clone();
    forged_suffix_patch.id = "p_2_forged".to_string();
    forged_suffix_patch.signature = None;
    let forged_suffix = ket_crypto::LogEntry {
        index: 1,
        prev_hash: log_entry.entry_hash.clone(),
        entry_hash: ket_crypto::PatchLogStore::compute_entry_hash(
            &log_entry.entry_hash,
            &forged_suffix_patch,
        )
        .unwrap(),
        patch: forged_suffix_patch,
    };
    let mut extended_log = good_log.clone();
    extended_log.extend_from_slice(
        ket_crypto::schema::encode(&forged_suffix)
            .unwrap()
            .as_bytes(),
    );
    extended_log.push(b'\n');
    fs::write(&log_path, &extended_log).unwrap();
    let suffix_err = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap_err();
    assert!(
        suffix_err.contains("signature") || suffix_err.contains("Audit verification failed"),
        "unsigned rehashed suffix in log.jsonl must fail closed on load: {suffix_err}"
    );

    log_entry.patch.signature = Some("invalid-sig".to_string());
    log_entry.entry_hash =
        ket_crypto::PatchLogStore::compute_entry_hash(&log_entry.prev_hash, &log_entry.patch)
            .unwrap();
    let bad_prefix = format!("{}\n", ket_crypto::schema::encode(&log_entry).unwrap());
    fs::write(&log_path, bad_prefix.as_bytes()).unwrap();
    let prefix_err = KetWorkspaceServer::new_with_key_home(
        &root,
        None,
        McpProfile::Full,
        Some(home),
    )
    .unwrap_err();
    assert!(
        prefix_err.contains("signature") || prefix_err.contains("Audit verification failed"),
        "forged rehashed entry in log.jsonl must fail closed on load: {prefix_err}"
    );
    fs::write(&log_path, &good_log).unwrap();
}

#[test]
fn solve_repo_quarantines_stale_and_revoked_pending_patches_without_blocking_valid_actors() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("m.ts"),
        "export function alpha(): number { return 1; }\nexport function beta(): number { return 2; }\n",
    )
    .unwrap();

    let (_, _, op) = init_ket_workspace_in(root, "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|_: &ket_core::SemanticGraph, _: &[ket_core::Witness]| {
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let cert1 = ws
        .issue_cert_by(
            &op,
            None,
            &alice.public_only(),
            3600,
            vec!["*".to_string()],
            ket_crypto::CertScope {
                allowed_modules: vec!["m".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                ..ket_crypto::CertScope::default()
            },
        )
        .unwrap();

    let mut alice_req = json!({
        "actorId": "alice",
        "cert": cert1,
        "module": "m",
        "symbol": "alpha",
        "code": "export function alpha(): number { return 11; }",
        "solve": false,
        "prepareOnly": true,
    });
    let alice_prep = ws.call_tool("ket_land", &alice_req).unwrap();
    assert_eq!(alice_prep["ok"], true, "{alice_prep}");
    let mut alice_patch: ket_core::CausalPatch =
        serde_json::from_value(alice_prep["unsignedPatch"].clone()).unwrap();
    let alice_pid = alice_patch.id.clone();
    alice_req["prepareOnly"] = json!(false);
    alice_req["clientSignature"] = json!(sign_patch(&mut alice_patch, &alice).unwrap());
    let alice_queued = ws.call_tool("ket_land", &alice_req).unwrap();
    assert_eq!(alice_queued["status"], "queued", "{alice_queued}");

    let _cert2 = ws
        .issue_cert_by(
            &op,
            None,
            &alice.public_only(),
            3600,
            vec!["*".to_string()],
            ket_crypto::CertScope {
                allowed_modules: vec!["m".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                ..ket_crypto::CertScope::default()
            },
        )
        .unwrap();

    let mut bob_req = json!({
        "actorId": "bob",
        "module": "m",
        "symbol": "beta",
        "code": "export function beta(): number { return 22; }",
        "prepareOnly": true,
    });
    let bob_prep = ws.call_tool("ket_land", &bob_req).unwrap();
    assert_eq!(bob_prep["ok"], true, "{bob_prep}");
    let mut bob_patch: ket_core::CausalPatch =
        serde_json::from_value(bob_prep["unsignedPatch"].clone()).unwrap();
    let bob_pid = bob_patch.id.clone();
    bob_req["prepareOnly"] = json!(false);
    bob_req["clientSignature"] = json!(sign_patch(&mut bob_patch, &bob).unwrap());

    let bob_landed = ws.call_tool("ket_land", &bob_req).unwrap();
    assert_eq!(
        bob_landed["ok"], true,
        "valid actor bob must land cleanly while stale alice patch is quarantined: {bob_landed}"
    );
    assert_eq!(bob_landed["frontier"], "F1");
    assert!(ws.repo.pending_patches.is_empty());

    let quarantined = bob_landed["quarantinedPatches"].as_array().unwrap();
    assert_eq!(quarantined.len(), 1, "{bob_landed}");
    assert_eq!(quarantined[0]["patchId"], alice_pid);
    assert_eq!(quarantined[0]["author"], "alice");
    assert!(quarantined[0]["reason"]
        .as_str()
        .unwrap()
        .contains("no longer authorized"));

    assert!(ws
        .repo
        .graph
        .find_by_module_and_name("m", "alpha")
        .unwrap()
        .body
        .contains("return 1"));
    assert!(ws
        .repo
        .graph
        .find_by_module_and_name("m", "beta")
        .unwrap()
        .body
        .contains("return 22"));
    assert_eq!(ws.log.entries.len(), 1);
    assert_eq!(ws.log.entries[0].patch.id, bob_pid);

    let status = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status["quarantinedPatches"].as_array().unwrap().len(), 1);
    assert!(ws
        .metrics
        .events
        .iter()
        .any(|e| e.kind == "pending_patch_quarantined" && e.detail == alice_pid));

    ws.persist_all().unwrap();
    drop(ws);
    let reopened = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(reopened.quarantined_patches.len(), 1);
    assert_eq!(reopened.quarantined_patches[0].patch_id, alice_pid);
    let fsck_out = ket_daemon::workspace::maintenance::fsck(root, false, None).unwrap();
    assert!(fsck_out.starts_with("OK."), "{fsck_out}");
}

#[test]
fn fail_closed_on_land_in_track_errors_malformed_witnesses_and_missing_ket_check_module() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("billing.ts"),
        "export function fee(): number { return 5; }\n",
    )
    .unwrap();

    let (_, _, op) = init_ket_workspace_in(root, "operator", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|_: &ket_core::SemanticGraph, _: &[ket_core::Witness]| {
        ket_core::VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let cosigner = ActorKeyPair::generate("approver").unwrap();
    ws.register_human_public_key(
        "approver",
        &cosigner.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let missing_module_err = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "operator",
                "code": "export function brandNew(): number { return 1; }"
            }),
        )
        .unwrap_err();
    assert!(
        missing_module_err.contains("requires module"),
        "ket_check must reject missing module instead of defaulting to pricing: {missing_module_err}"
    );

    let resolved_from_symbol = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "operator",
                "symbol": "fee",
                "code": "export function fee(): number { return 6; }"
            }),
        )
        .unwrap();
    assert_eq!(resolved_from_symbol["ok"], true, "{resolved_from_symbol}");

    let non_array_witness_err = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "operator",
                "symbol": "fee",
                "code": "export function fee(): number { return 6; }",
                "witnesses": "not-an-array"
            }),
        )
        .unwrap_err();
    assert!(
        non_array_witness_err.contains("Invalid witnesses"),
        "{non_array_witness_err}"
    );

    let malformed_witness_err = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "operator",
                "symbol": "fee",
                "code": "export function fee(): number { return 6; }",
                "witnesses": [{"id": "w_broken"}]
            }),
        )
        .unwrap_err();
    assert!(
        malformed_witness_err.contains("Invalid witness"),
        "{malformed_witness_err}"
    );

    let empty_code_witness_err = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "operator",
                "symbol": "fee",
                "code": "export function fee(): number { return 6; }",
                "witnesses": [{"id": "w_empty", "description": "empty", "code": "   "}],
                "prepareOnly": true
            }),
        )
        .unwrap_err();
    assert!(
        empty_code_witness_err.contains("code must not be empty"),
        "{empty_code_witness_err}"
    );

    let unknown_track_err = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "operator",
                "symbol": "fee",
                "code": "export function fee(): number { return 7; }",
                "targetTrack": "nonexistent",
                "prepareOnly": true
            }),
        )
        .unwrap_err();
    assert!(
        unknown_track_err.contains("Unknown track"),
        "{unknown_track_err}"
    );

    let mut add_dev_req = json!({
        "actorId": "operator",
        "module": "billing",
        "code": "export function devOnly(): number { return 100; }",
        "targetTrack": "dev",
        "prepareOnly": true,
    });
    let add_dev_prep = ws.call_tool("ket_land", &add_dev_req).unwrap();
    assert_eq!(add_dev_prep["ok"], true, "{add_dev_prep}");
    let mut add_dev_patch: ket_core::CausalPatch =
        serde_json::from_value(add_dev_prep["unsignedPatch"].clone()).unwrap();
    add_dev_req["prepareOnly"] = json!(false);
    add_dev_req["clientSignature"] = json!(sign_patch(&mut add_dev_patch, &op).unwrap());
    let add_dev_landed = ws.call_tool("ket_land", &add_dev_req).unwrap();
    assert_eq!(add_dev_landed["ok"], true, "{add_dev_landed}");
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.log.entries.len(), 1);

    let mut mutate_prod_req = json!({
        "actorId": "operator",
        "cosignerId": "approver",
        "symbol": "devOnly",
        "code": "export function devOnly(): number { return 200; }",
        "targetTrack": "prod",
        "prepareOnly": true,
    });
    let mutate_prod_prep = ws.call_tool("ket_land", &mutate_prod_req).unwrap();
    assert_eq!(mutate_prod_prep["ok"], true, "{mutate_prod_prep}");
    let mut mutate_prod_patch: ket_core::CausalPatch =
        serde_json::from_value(mutate_prod_prep["unsignedPatch"].clone()).unwrap();
    let mut auth: ket_core::LandingAuthorization =
        serde_json::from_value(mutate_prod_prep["authorization"].clone()).unwrap();
    let cosig = ket_crypto::sign_landing_approval(&mut auth, &cosigner).unwrap();
    mutate_prod_patch.authorization = Some(auth);
    let sig = sign_patch(&mut mutate_prod_patch, &op).unwrap();
    mutate_prod_req["prepareOnly"] = json!(false);
    mutate_prod_req["cosignature"] = json!(cosig);
    mutate_prod_req["clientSignature"] = json!(sig);

    let land_track_err = ws.call_tool("ket_land", &mutate_prod_req).unwrap_err();
    assert!(
        land_track_err.contains("Cannot materialize graph cleanly"),
        "land_in_track failure must propagate instead of silently dropping: {land_track_err}"
    );
    assert_eq!(
        ws.repo.frontier_id(),
        "F1",
        "failed land_in_track must roll back in-memory frontier"
    );
    assert_eq!(
        ws.log.entries.len(),
        1,
        "failed land_in_track must not stage patch into audit log"
    );
    assert!(
        ws.tracks.tracks["prod"].patch_ids.is_empty(),
        "prod track must remain clean after failed land_in_track"
    );
}

#[test]
fn proposal_revision_races_and_feedback_authority() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(root.path().join("m.py"), "def value():\n    return 1\n").unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let open = || {
        KetWorkspaceServer::new_with_key_home(
            root.path(),
            None,
            McpProfile::Full,
            Some(home.path().into()),
        )
        .unwrap()
    };
    let mut ws = open();
    ws.set_track_require_approval("staging", true).unwrap();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let patch = signed_call(
        &mut ws,
        "ket_land",
        json!({"actorId":"owner","symbol":"value","code":"def value():\n    return 2\n","goalId":"repair"}),
        &owner,
    );
    assert_eq!(patch["ok"], true, "{patch}");
    for slug in ["rates", "declined"] {
        let created = signed_call(
            &mut ws,
            "ket_proposal_create",
            json!({"slug":slug,"actorId":"owner","goalId":"repair","complete":true}),
            &owner,
        );
        assert_eq!(created["ok"], true);
    }
    let prepare = |ws: &mut KetWorkspaceServer, name: &str, mut args: Value, key: &ActorKeyPair| {
        args["prepareOnly"] = json!(true);
        let prepared = ws.call_tool(name, &args).unwrap();
        let payload = B64
            .decode(prepared["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        args["signature"] = json!(key.sign_bytes(&payload).unwrap());
        args["nonce"] = prepared["nonce"].clone();
        args["timestamp"] = prepared["timestamp"].clone();
        args["prepareOnly"] = json!(false);
        args
    };
    let first = ws.tracks.proposals["rates"].patch_ids_digest();
    let edit = json!({"slug":"rates","actorId":"owner","expectedRevision":1,"patchIds":[patch["patchId"]]});
    let a = prepare(&mut ws, "ket_proposal_revise", edit.clone(), &owner);
    let b = prepare(&mut ws, "ket_proposal_revise", edit, &owner);
    let stale_review = prepare(
        &mut ws,
        "ket_proposal_review",
        json!({"slug":"rates","actorId":"reviewer","expectedRevision":1,"decision":"reject"}),
        &reviewer,
    );
    let stale_check = prepare(
        &mut ws,
        "ket_proposal_verify",
        json!({"slug":"rates","actorId":"owner","expectedRevision":1}),
        &owner,
    );
    let mut other = open();
    let (left, right) = std::thread::scope(|scope| {
        let left = scope.spawn(|| ws.call_tool("ket_proposal_revise", &a));
        let right = other.call_tool("ket_proposal_revise", &b);
        (left.join().unwrap(), right)
    });
    assert_ne!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
    let mut ws = open();
    assert_ne!(first, ws.tracks.proposals["rates"].patch_ids_digest());
    assert!(ws.call_tool("ket_proposal_review", &stale_review).is_err());
    assert!(ws.call_tool("ket_proposal_verify", &stale_check).is_err());
    let view = signed_call(
        &mut ws,
        "ket_proposal_inspect",
        json!({"slug":"rates","actorId":"reviewer"}),
        &reviewer,
    );
    assert_eq!(view["currentRevision"], 2);
    assert_eq!(view["events"].as_array().unwrap().len(), 4);
    assert_eq!(view["events"][3]["type"], "proposal.verification");
    assert!(view["events"][3]["payload"]["cacheHits"].is_u64());
    let denied = signed_call(
        &mut ws,
        "ket_proposal_withdraw",
        json!({"slug":"rates","actorId":"reviewer","expectedRevision":2}),
        &reviewer,
    );
    assert_eq!(denied["status"], "security_rejected");
    let mut slow = open();
    let (started, waiting) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    slow.set_custom_verifier_fingerprint("slow-revision-check");
    slow.set_custom_verifier(Some(Arc::new(move |_, _| {
        started.send(()).unwrap();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(15))
            .unwrap();
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let request = prepare(
        &mut slow,
        "ket_proposal_verify",
        json!({"slug":"rates","actorId":"owner","expectedRevision":2}),
        &owner,
    );
    std::thread::scope(|scope| {
        let running = scope.spawn(|| slow.call_tool("ket_proposal_verify", &request));
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        let mut fast = open();
        fast.set_custom_verifier_fingerprint("required-type-check");
        fast.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
            ok: false,
            type_errors: vec!["m.py(2,3): expected int, got string".into()],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        })));
        let failure = signed_call(
            &mut fast,
            "ket_proposal_verify",
            json!({"slug":"rates","actorId":"owner","expectedRevision":2}),
            &owner,
        );
        assert_eq!(failure["state"], "checks_failed", "{failure}");
        let replay = signed_call(
            &mut ws,
            "ket_proposal_inspect",
            json!({"slug":"rates","actorId":"owner","after":4}),
            &owner,
        );
        assert_eq!(replay["events"][0], failure["events"][4]);
        assert!(replay["events"][0]["payload"]["summary"]
            .as_str()
            .unwrap()
            .contains("m.py:2:3"));
        let repaired = signed_call(
            &mut ws,
            "ket_proposal_revise",
            json!({"slug":"rates","actorId":"owner","expectedRevision":2,"baseTrack":"staging","goalId":"repair"}),
            &owner,
        );
        assert_eq!(repaired["verification"], "pending");
        release.send(()).unwrap();
        assert!(running.join().unwrap().unwrap_err().contains("Stale"));
    });
    let withdrawn = signed_call(
        &mut ws,
        "ket_proposal_withdraw",
        json!({"slug":"rates","actorId":"owner","expectedRevision":3}),
        &owner,
    );
    assert_eq!(withdrawn["outcome"], "withdrawn");
    ws.register_redaction_secret(b"private-instruction-token");
    let rejected = signed_call(
        &mut ws,
        "ket_proposal_review",
        json!({"slug":"declined","actorId":"reviewer","expectedRevision":1,"decision":"reject","instructions":"Fix private-instruction-token"}),
        &reviewer,
    );
    assert_eq!(rejected["outcome"], "rejected");
    assert!(!rejected.to_string().contains("private-instruction-token"));
    let mut ws = open();
    let view = signed_call(
        &mut ws,
        "ket_proposal_inspect",
        json!({"slug":"declined","actorId":"reviewer"}),
        &reviewer,
    );
    assert_eq!(view["events"], rejected["events"]);
    ws.policies
        .get_mut("reviewer")
        .unwrap()
        .allowed_read_modules = vec!["unrelated".into()];
    let denied = signed_call(
        &mut ws,
        "ket_proposal_inspect",
        json!({"slug":"declined","actorId":"reviewer","diffRevision":1}),
        &reviewer,
    );
    assert_eq!(denied["status"], "security_rejected");
    assert!(denied["events"].is_null() && denied["diff"].is_null());
}

#[test]
fn approval_during_verification_protects_the_selection_and_refreshes_once() {
    approval_during_goal_verification(false);
}

#[test]
fn late_goal_patch_releases_protection_and_requires_fresh_review() {
    approval_during_goal_verification(true);
}

fn approval_during_goal_verification(late: bool) {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("m.py"),
        "def price():\n    return 0\n\ndef tax():\n    return 0\n",
    )
    .unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let open = || {
        KetWorkspaceServer::new_with_key_home(
            root.path(),
            None,
            McpProfile::Full,
            Some(home.path().into()),
        )
        .unwrap()
    };
    let mut proposer = open();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    proposer.register_human_public_key(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let change = signed_call(
        &mut proposer,
        "ket_land",
        json!({"actorId":"owner","symbol":"price","goalId":"rates","code":"def price():\n    return 10\n"}),
        &owner,
    );
    assert_eq!(change["ok"], true, "{change}");
    let (started, waiting) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    proposer.set_custom_verifier_fingerprint("slow-first-gate");
    proposer.set_custom_verifier(Some(Arc::new(move |_, _| {
        started.send(()).unwrap();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(20))
            .unwrap();
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
    std::thread::scope(|scope| {
        let submitted = scope.spawn(|| {
            signed_call(
                &mut proposer,
                "ket_proposal_create",
                json!({"slug":"ready","actorId":"owner","baseTrack":"prod","goalId":"rates","complete":true,"patchIds":[change["patchId"]]}),
                &owner,
            )
        });
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        let mut other = open();
        attach_fast_verifier(&mut other);
        other.set_custom_verifier_fingerprint("slow-first-gate");
        let approval = signed_call(
            &mut other,
            "ket_proposal_approve",
            json!({"slug":"ready","approverId":"reviewer"}),
            &reviewer,
        );
        assert_eq!(approval["ok"], true, "{approval}");
        let view = signed_call(
            &mut other,
            "ket_proposal_inspect",
            json!({"actorId":"owner","slug":"ready"}),
            &owner,
        );
        assert_eq!(view["outstandingGates"], json!(["verification"]), "{view}");
        assert!(view["timings"]["protectedAtMs"].is_u64());
        let land = |ws: &mut KetWorkspaceServer, symbol: &str| {
            let mut request = json!({"actorId":"owner","cosignerId":"reviewer","targetTrack":"prod","symbol":symbol,
                "code":format!("def {symbol}():\n    return 20\n"),"prepareOnly":true});
            let prep = ws.call_tool("ket_land", &request).unwrap();
            let mut patch: CausalPatch =
                serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
            let mut auth = serde_json::from_value(prep["authorization"].clone()).unwrap();
            request["cosignature"] =
                json!(ket_crypto::sign_landing_approval(&mut auth, &reviewer).unwrap());
            patch.authorization = Some(auth);
            request["clientSignature"] = json!(sign_patch(&mut patch, &owner).unwrap());
            request["prepareOnly"] = json!(false);
            ws.call_tool("ket_land", &request)
        };
        assert!(land(&mut other, "price")
            .unwrap_err()
            .contains("approved work"));
        assert!(other.tracks.tracks["prod"].patch_ids.is_empty());
        if late {
            let extension = signed_call(
                &mut other,
                "ket_land",
                json!({"actorId":"owner","symbol":"tax","goalId":"rates","code":"def tax():\n    return 20\n"}),
                &owner,
            );
            assert_eq!(extension["ok"], true, "{extension}");
            let blocked = signed_call(
                &mut other,
                "ket_proposal_inspect",
                json!({"actorId":"owner","slug":"ready"}),
                &owner,
            );
            assert!(blocked["timings"]["protectedAtMs"].is_null(), "{blocked}");
            assert!(blocked["outstandingGates"]
                .as_array()
                .unwrap()
                .contains(&json!("goal")));
            assert!(other.tracks.proposals["ready"].approvals.is_empty());
            release.send(()).unwrap();
            assert_eq!(submitted.join().unwrap()["ok"], true);
            let done = signed_call(
                &mut other,
                "ket_goal_complete",
                json!({"actorId":"owner","goalId":"rates"}),
                &owner,
            );
            assert_eq!(done["ok"], true, "{done}");
            assert!(other.tracks.tracks["prod"].patch_ids.is_empty());
            let revised = signed_call(
                &mut other,
                "ket_proposal_revise",
                json!({"actorId":"owner","slug":"ready","goalId":"rates","expectedRevision":1}),
                &owner,
            );
            assert_eq!(revised["ok"], true, "{revised}");
            assert!(other.tracks.tracks["prod"].patch_ids.is_empty());
            let fresh_approval = signed_call(
                &mut other,
                "ket_proposal_approve",
                json!({"slug":"ready","approverId":"reviewer","expectedRevision":2}),
                &reviewer,
            );
            assert_eq!(fresh_approval["ok"], true, "{fresh_approval}");
            assert_eq!(
                other.tracks.tracks["prod"].patch_ids,
                other.goals["rates"].patch_ids
            );
            return;
        }
        let compatible = land(&mut other, "tax").unwrap();
        assert_eq!(compatible["ok"], true, "{compatible}");
        assert_eq!(
            other.tracks.tracks["prod"].patch_ids,
            [
                compatible["patchId"].as_str().unwrap(),
                change["patchId"].as_str().unwrap()
            ]
        );
        release.send(()).unwrap();
        assert_eq!(submitted.join().unwrap()["ok"], true);
    });
    if late {
        return;
    }
    let mut restarted = open();
    let view = signed_call(
        &mut restarted,
        "ket_proposal_inspect",
        json!({"actorId":"owner","slug":"ready"}),
        &owner,
    );
    assert_eq!(view["outcome"], "integrated", "{view}");
    let events = view["events"].as_array().unwrap();
    for kind in ["approved", "refreshed", "verification", "integrated"] {
        assert_eq!(
            events
                .iter()
                .filter(|e| e["type"] == format!("proposal.{kind}"))
                .count(),
            1,
            "{view}"
        );
    }
    assert_eq!(events[1]["payload"]["reviewedFrontier"], "prod@F0");
    assert_eq!(view["targetFrontier"], "prod@F1");
    assert_eq!(restarted.tracks.tracks["prod"].frontier_index, 2);
}

#[test]
fn restart_rechecks_track_policy_and_integrates_only_with_complete_evidence() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(root.path().join("m.py"), "def value():\n    return 0\n").unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let open = || {
        KetWorkspaceServer::new_with_key_home(
            root.path(),
            None,
            McpProfile::Full,
            Some(home.path().into()),
        )
        .unwrap()
    };
    let mut ws = open();
    let patch = signed_call(
        &mut ws,
        "ket_land",
        json!({"actorId":"owner","symbol":"value","code":"def value():\n    return 10\n"}),
        &owner,
    );
    let create = |ws: &mut KetWorkspaceServer, slug: &str, base: &str| {
        signed_call(
            ws,
            "ket_proposal_create",
            json!({"slug":slug,"actorId":"owner","baseTrack":base,"patchIds":[patch["patchId"]]}),
            &owner,
        )
    };
    assert_eq!(create(&mut ws, "fast", "staging")["ok"], true);
    assert_eq!(ws.tracks.tracks["staging"].frontier_index, 1);
    assert_eq!(create(&mut ws, "release", "prod")["ok"], true);
    let prod = ws.tracks.tracks.get_mut("prod").unwrap();
    prod.require_approval = false;
    prod.min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    drop(ws);
    let mut ws = open();
    assert_eq!(ws.tracks.tracks["prod"].frontier_index, 0);
    let inspect = |ws: &mut KetWorkspaceServer| {
        signed_call(
            ws,
            "ket_proposal_inspect",
            json!({"actorId":"owner","slug":"release"}),
            &owner,
        )
    };
    let view = inspect(&mut ws);
    assert_eq!(view["outstandingGates"], json!(["attestation"]), "{view}");
    ws.tracks
        .tracks
        .get_mut("prod")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::None;
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    drop(ws);
    std::thread::scope(|scope| {
        let other = scope.spawn(open);
        let here = open().tracks.tracks["prod"].frontier_index;
        let there = other.join().unwrap().tracks.tracks["prod"].frontier_index;
        assert_eq!(here.max(there), 1, "the opener owning verification must integrate once");
    });
    let mut ws = open();
    let view = inspect(&mut ws);
    assert_eq!(view["outcome"], "integrated", "{view}");
    assert_eq!(ws.tracks.tracks["prod"].frontier_index, 1);
    assert_eq!(
        view["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["type"] == "proposal.integrated")
            .count(),
        1
    );
}

#[test]
fn approval_order_checks_one_combined_witness_and_releases_on_withdrawal() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("m.py"),
        "def a():\n    return 0\n\ndef b():\n    return 0\n\ndef c():\n    return 0\n",
    )
    .unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.policies
        .get_mut("owner")
        .unwrap()
        .can_approve_tracks
        .clear();
    let mut changes = Vec::new();
    for symbol in ["a", "b", "c"] {
        let change = signed_call(
            &mut ws,
            "ket_land",
            json!({"actorId":"owner","symbol":symbol,
            "code":format!("def {symbol}():\n    return 1\n")}),
            &owner,
        );
        assert_eq!(change["ok"], true, "{change}");
        changes.push(change["patchId"].clone());
    }
    ws.set_custom_verifier_fingerprint("combined-limit");
    ws.set_custom_verifier(Some(Arc::new(|graph, _| {
        let count = ["a", "b", "c"]
            .iter()
            .filter(|s| graph.find_by_name(s)[0].body.contains("return 1"))
            .count();
        let unavailable = count == 1 && !graph.find_by_name("c")[0].body.contains("return 1");
        VerificationResult {
            ok: !unavailable && count < 3,
            type_errors: if unavailable {
                vec!["Verification failed (fail-closed): offline".into()]
            } else {
                vec![]
            },
            witness_results: vec![ket_core::WitnessResult {
                witness_id: "capacity".into(),
                description: "at most two features".into(),
                passed: count < 3,
                error: (count == 3).then(|| "capacity exceeded".into()),
                sandbox: None,
                counterexample: None,
            }],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
    let inspect = |ws: &mut KetWorkspaceServer, slug: &str| {
        signed_call(
            ws,
            "ket_proposal_inspect",
            json!({"actorId":"owner","slug":slug}),
            &owner,
        )
    };
    for (slug, id) in ["z-first", "y-second", "a-third"].into_iter().zip(&changes) {
        let create = signed_call(
            &mut ws,
            "ket_proposal_create",
            json!({"slug":slug,"actorId":"owner","baseTrack":"staging","patchIds":[id]}),
            &owner,
        );
        assert_eq!(create["ok"], true, "{create}");
        assert!(inspect(&mut ws, slug)["timings"]["protectedAtMs"].is_null());
        let approve = signed_call(
            &mut ws,
            "ket_proposal_approve",
            json!({"slug":slug,"approverId":"reviewer"}),
            &reviewer,
        );
        assert_eq!(approve["ok"], true, "{approve}");
    }
    assert!(inspect(&mut ws, "z-first")["timings"]["protectedAtMs"].is_u64());
    assert!(inspect(&mut ws, "y-second")["timings"]["protectedAtMs"].is_u64());
    let blocked = inspect(&mut ws, "a-third");
    assert_eq!(
        blocked["outstandingGates"],
        json!(["protected"]),
        "{blocked}"
    );
    assert!(ws.tracks.tracks["staging"].patch_ids.is_empty());
    let direct = signed_call(
        &mut ws,
        "ket_integrate",
        json!({"fromTrack":"dev","toTrack":"staging","integratedBy":"reviewer"}),
        &reviewer,
    );
    assert_eq!(direct["status"], "protected", "{direct}");
    assert!(direct["verification"].is_null());
    let withdrawn = signed_call(
        &mut ws,
        "ket_proposal_withdraw",
        json!({"slug":"z-first","actorId":"owner","expectedRevision":1}),
        &owner,
    );
    assert_eq!(withdrawn["outcome"], "withdrawn");
    assert_eq!(inspect(&mut ws, "a-third")["outcome"], "integrated");
    assert_eq!(ws.tracks.tracks["staging"].patch_ids.len(), 2);
    assert!(!ws.tracks.tracks["staging"]
        .patch_ids
        .iter()
        .any(|id| changes[0] == *id));
}

#[test]
fn withdrawal_wins_before_the_last_automatic_check_returns() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(root.path().join("m.py"), "def value():\n    return 0\n").unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let open = || {
        KetWorkspaceServer::new_with_key_home(
            root.path(),
            None,
            McpProfile::Full,
            Some(home.path().into()),
        )
        .unwrap()
    };
    let mut ws = open();
    let patch = signed_call(
        &mut ws,
        "ket_land",
        json!({"actorId":"owner","symbol":"value","code":"def value():\n    return 3\n"}),
        &owner,
    );
    let (started, waiting) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    ws.set_custom_verifier_fingerprint("withdraw-race");
    ws.set_custom_verifier(Some(Arc::new(move |_, _| {
        started.send(()).unwrap();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(15))
            .unwrap();
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| {
            signed_call(
                &mut ws, "ket_proposal_create",
                json!({"slug":"cancel","actorId":"owner","baseTrack":"staging","patchIds":[patch["patchId"]]}),
                &owner,
            )
        });
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        let withdrawn = signed_call(
            &mut open(),
            "ket_proposal_withdraw",
            json!({"actorId":"owner","slug":"cancel","expectedRevision":1}),
            &owner,
        );
        assert_eq!(withdrawn["outcome"], "withdrawn");
        release.send(()).unwrap();
        assert_eq!(pending.join().unwrap()["ok"], true);
    });
    let mut restarted = open();
    assert_eq!(restarted.tracks.tracks["staging"].frontier_index, 0);
    let view = signed_call(
        &mut restarted,
        "ket_proposal_inspect",
        json!({"slug":"cancel","actorId":"owner"}),
        &owner,
    );
    assert_eq!(view["outcome"], "withdrawn");
    assert_eq!(view["events"].as_array().unwrap().len(), 2);
}

#[test]
fn signed_security_response_holds_pending_across_restart_and_steps_up() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function f(): number { return 0; }\nexport function g(): number { return 1; }\n",
    )
    .unwrap();
    let (_, _, op) = init_ket_workspace_in(dir.path(), "operator", Some(home.path())).unwrap();
    let open = || {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            dir.path(),
            None,
            McpProfile::Full,
            Some(home.path().to_path_buf()),
        )
        .unwrap();
        attach_fast_verifier(&mut ws);
        ws
    };
    let mut ws = open();
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    let edit = json!({"actorId":"alice","module":"m","symbol":"f","code":"export function f(): number { return 5; }","solve":false});
    let queued = signed_call(&mut ws, "ket_land", edit.clone(), &alice);
    assert_eq!(queued["status"], "queued", "{queued}");
    let pid = ws.repo.pending_patches[0].id.clone();
    let tool = "ket_security_response";
    let mut hold = json!({"requesterId":"operator","action":"quarantine","target":pid});
    assert_eq!(ws.call_tool(tool, &hold).unwrap()["ok"], false);
    hold["requesterId"] = json!("alice");
    assert_eq!(
        signed_call(&mut ws, tool, hold.clone(), &alice)["ok"],
        false
    );
    hold["requesterId"] = json!("operator");
    let receipt = signed_call(&mut ws, tool, hold.clone(), &op);
    assert_eq!(receipt["ok"], true, "{receipt}");
    let mut ws = open();
    let other = signed_call(
        &mut ws,
        "ket_land",
        json!({"actorId":"operator","module":"m","symbol":"g","code":"export function g(): number { return 9; }"}),
        &op,
    );
    assert_eq!(other["ok"], true, "{other}");
    assert_eq!(ws.repo.pending_patches[0].id, pid);
    assert_eq!(ws.log.entries.len(), 1);
    hold["action"] = json!("release");
    assert_eq!(signed_call(&mut ws, tool, hold, &op)["ok"], true);
    let before = ws.repo.frontier_id();
    let preview = signed_call(
        &mut ws,
        "ket_excise_actor",
        json!({"requesterId":"operator","actorId":"alice","dryRun":true}),
        &op,
    );
    assert_eq!(
        preview["clean"],
        json!([ws.log.entries[0].patch.id]),
        "{preview}"
    );
    assert_eq!(before, ws.repo.frontier_id());
    assert!(ws.excised_patch_ids.is_empty());
    let step = json!({"requesterId":"operator","target":"alice","action":"step-up","expiresAt":now_unix()+120});
    assert_eq!(signed_call(&mut ws, tool, step, &op)["ok"], true);
    let denied = signed_call(&mut ws, "ket_land", edit, &alice);
    assert_eq!(denied["status"], "security_rejected", "{denied}");
}

#[test]
fn pinned_goal_and_independent_track_history() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("m.py"),
        "def one():\n    return 1\n\ndef two():\n    return 2\n",
    )
    .unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    attach_fast_verifier(&mut ws);
    ws.set_track_require_approval("prod", false).unwrap();
    let worker = ActorKeyPair::generate("worker").unwrap();
    let cert = ws
        .issue_cert_by(
            &owner,
            None,
            &worker.public_only(),
            3600,
            vec!["*".into()],
            CertScope {
                pinned_goal_id: Some("rates".into()),
                ..Default::default()
            },
        )
        .unwrap();
    for goal in [Value::Null, json!("other"), json!("rates")] {
        let result = signed_call(
            &mut ws,
            "ket_land",
            json!({"actorId":"worker","cert":cert,"goalId":goal,"symbol":"one","code":"def one():\n    return 5\n"}),
            &worker,
        );
        assert_eq!(result["ok"], goal == "rates", "{result}");
    }
    let done = signed_call(
        &mut ws,
        "ket_goal_complete",
        json!({"actorId":"owner","goalId":"rates"}),
        &owner,
    );
    assert_eq!(done["ok"], true, "{done}");
    for target in ["prod", "staging"] {
        let integration = signed_call(
            &mut ws,
            "ket_integrate",
            json!({"actorId":"owner","fromTrack":"dev","toTrack":target}),
            &owner,
        );
        assert_eq!(integration["ok"], true, "{integration}");
    }
    let result = signed_call(
        &mut ws,
        "ket_goal_revert",
        json!({"actorId":"owner","goalId":"rates","track":"staging"}),
        &owner,
    );
    assert_eq!(result["ok"], true, "{result}");
    let view = ws
        .call_tool("ket_explore", &json!({"goalQuery":"rates"}))
        .unwrap();
    let goal = &view["goals"][0];
    assert_eq!(goal["tracks"]["prod"]["included"], true);
    assert_eq!(goal["tracks"]["staging"]["included"], false);
    assert_eq!(goal["integrationHistory"].as_array().unwrap().len(), 2);
    let again = signed_call(
        &mut ws,
        "ket_integrate",
        json!({"actorId":"owner","fromTrack":"dev","toTrack":"staging"}),
        &owner,
    );
    assert_eq!(again["ok"], true, "{again}");
    assert_eq!(
        ws.goal_views(None, None)[0]["integrationHistory"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn selective_goals_require_complete_membership_and_causal_closure() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(root.path().join("m.py"),"def one():\n    return 1\n\ndef two():\n    return 2\n\ndef three():\n    return 3\n\ndef four():\n    return 4\n").unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    attach_fast_verifier(&mut ws);
    let land = |ws: &mut KetWorkspaceServer, symbol: &str, goal: Option<&str>, parents: Value| {
        let result = signed_call(
            ws,
            "ket_land",
            json!({"actorId":"owner","goalId":goal,"symbol":symbol,"parents":parents,"code":format!("def {symbol}():\n    return 10\n")}),
            &owner,
        );
        assert_eq!(result["ok"], true, "{result}");
        result["patchId"].as_str().unwrap().to_string()
    };
    let other = ActorKeyPair::generate("other").unwrap();
    ws.register_public_key_agent("other", &other.public_key_b64, CapabilityPolicy::default());
    let experiment = signed_call(
        &mut ws,
        "ket_land",
        json!({"actorId":"other","symbol":"one","goalId":"open","code":"def one():\n    return 10\n"}),
        &other,
    );
    let open = experiment["patchId"].as_str().unwrap().to_string();
    let a = land(&mut ws, "two", Some("rates"), json!([]));
    let b = land(&mut ws, "three", Some("rates"), json!([a]));
    let blocked = land(&mut ws, "four", None, json!([open]));
    let done = signed_call(
        &mut ws,
        "ket_goal_complete",
        json!({"actorId":"owner","goalId":"rates"}),
        &owner,
    );
    assert_eq!(done["ok"], true, "{done}");
    for (id, reason) in [(&a, "Partial"), (&blocked, "open")] {
        let err = ws
            .call_tool(
                "ket_proposal_create",
                &json!({"actorId":"owner","slug":"bad","patchIds":[id],"prepareOnly":true}),
            )
            .unwrap_err();
        assert!(err.contains(reason), "{err}");
    }
    let proposed = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({"actorId":"owner","slug":"rates","goalId":"rates","baseTrack":"staging"}),
        &owner,
    );
    assert_eq!(proposed["ok"], true, "{proposed}");
    assert_eq!(
        ws.tracks.tracks["staging"].patch_ids,
        [a.clone(), b.clone()]
    );
    let patches: Vec<_> = ws.log.entries.iter().map(|e| &e.patch).collect();
    let select = |ids: &[String]| {
        ket_daemon::workspace::external_selection(&ws.goals, ids, &[], &patches, &ws.genesis_graph)
    };
    assert!(select(std::slice::from_ref(&a)).is_err());
    assert!(select(std::slice::from_ref(&blocked)).is_err());
    let detached = select(&[a, b]).unwrap();
    assert!(detached
        .iter()
        .all(|p| p.goal_id.is_none() && p.signature.is_none()));
    assert_eq!(
        ws.goals["rates"].status,
        ket_daemon::workspace::GoalStatus::Complete
    );
    let abort = signed_call(
        &mut ws,
        "ket_excise_actor",
        json!({"requesterId":"owner","goalId":"open"}),
        &owner,
    );
    assert_eq!(abort["ok"], true, "{abort}");
    assert_eq!(ws.excised_patch_ids, [open, blocked].into_iter().collect());
    assert_eq!(ws.tracks.tracks["staging"].patch_ids.len(), 2);
}

#[test]
fn whole_goal_actor_excision_includes_independent_coauthors_and_syncs() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("m.py"),
        "def one():\n    return 1\n\ndef two():\n    return 2\n\ndef three():\n    return 3\n",
    )
    .unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    attach_fast_verifier(&mut ws);
    let mut ids = Vec::new();
    for (actor, symbol, goal) in [
        ("bad", "one", "experiment"),
        ("helper", "two", "experiment"),
        ("safe", "three", "keep"),
    ] {
        let signer = ActorKeyPair::generate(actor).unwrap();
        ws.register_public_key_agent(actor, &signer.public_key_b64, CapabilityPolicy::default());
        let patch = signed_call(
            &mut ws,
            "ket_land",
            json!({"actorId":actor,"goalId":goal,"symbol":symbol,"parents":[],"code":format!("def {symbol}():\n    return 10\n")}),
            &signer,
        );
        assert_eq!(patch["ok"], true, "{patch}");
        ids.push(patch["patchId"].as_str().unwrap().to_owned());
    }
    for dry in [true, false] {
        let response = signed_call(
            &mut ws,
            "ket_excise_actor",
            json!({"requesterId":"owner","actorId":"bad","dryRun":dry,"wholeGoals":true}),
            &owner,
        );
        assert_eq!(response["ok"], true, "{response}");
        let partition = if dry {
            &response
        } else {
            &response["partition"]
        };
        assert_eq!(partition["malicious"], json!(ids[..2]), "{response}");
        assert_eq!(partition["clean"], json!(ids[2..]));
        assert_eq!(ws.excised_patch_ids.is_empty(), dry);
    }
    assert_eq!(
        ws.goals["experiment"].status,
        ket_daemon::workspace::GoalStatus::Aborted
    );
    assert_eq!(ws.tracks.tracks["dev"].patch_ids, ids[2..]);
    let remote = tempfile::tempdir().unwrap();
    remote::push(&ws, remote.path()).unwrap();
}

#[test]
fn offline_proposal_exchange() {
    let home = tempfile::tempdir().unwrap();
    let store = |name: &str, code: &str| {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("m.py"), code).unwrap();
        let (_, _, key) = init_ket_workspace_in(root.path(), name, Some(home.path())).unwrap();
        let ws = KetWorkspaceServer::new_with_key_home(
            root.path(),
            None,
            McpProfile::Full,
            Some(home.path().into()),
        )
        .unwrap();
        (root, key, ws)
    };
    let code =
        "def price():\n    return 0\n\ndef tax():\n    return 0\n\ndef fee():\n    return 0\n";
    let (_src, author, mut src) = store("contributor", code);
    let (root, owner, mut dst) = store("owner", code);
    let (_other, _, other) = store("other", "def price():\n    return 76\n");
    src.set_track_require_approval("staging", true).unwrap();
    dst.set_track_require_approval("staging", true).unwrap();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    dst.register_human_public_key(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let agent = ActorKeyPair::generate("agent").unwrap();
    src.register_public_key_agent(
        "agent",
        &agent.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let land = |ws: &mut KetWorkspaceServer,
                key: &ActorKeyPair,
                symbol: &str,
                value: u32,
                goal: Option<&str>| {
        let change = signed_call(
            ws,
            "ket_land",
            json!({"actorId":key.actor_id,"symbol":symbol,"goalId":goal,
            "code":format!("def {symbol}():\n    return {value}\n")}),
            key,
        );
        assert_eq!(change["ok"], true, "{change}");
        change["patchId"].as_str().unwrap().to_owned()
    };
    let price = land(&mut src, &author, "price", 1, Some("rates"));
    let tax = land(&mut src, &agent, "tax", 2, Some("rates"));
    let created = signed_call(
        &mut src,
        "ket_proposal_create",
        json!({"actorId":"contributor","slug":"prices","goalId":"rates","complete":true}),
        &author,
    );
    assert_eq!(created["ok"], true, "{created}");
    let file = home.path().join("first");
    src.export_proposal("prices", &file).unwrap();
    let bytes = fs::read(&file).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("privateKey"));
    assert!(other.review_bundle(&bytes, "staging", &[]).is_err());
    let mut corrupted = bytes;
    let i = corrupted.windows(6).position(|v| v == b"prices").unwrap();
    corrupted[i] = b'x';
    assert!(dst.review_bundle(&corrupted, "staging", &[]).is_err());
    assert!(dst
        .review_bundle(&vec![0; 8 * 1024 * 1024 + 1], "staging", &[])
        .is_err());
    let tracks = dst.tracks.tracks.clone();
    let policies = dst.policies.clone();
    dst.set_custom_verifier(Some(Arc::new(|_, _| panic!("untrusted bundle executed"))));
    let initial = dst.import_proposal(&file, "staging").unwrap();
    assert_eq!(dst.import_proposal(&file, "staging").unwrap(), initial);
    assert_eq!(initial["diff"]["changes"].as_array().unwrap().len(), 2);
    assert_eq!(initial["authors"][1]["author"], "agent");
    let slug = initial["slug"].as_str().unwrap();
    let id = initial["bundle"].as_str().unwrap();
    assert!(dst.review_staged(id, "prod", &[]).is_err());
    assert!(dst
        .review_staged(id, "staging", std::slice::from_ref(&price))
        .is_err());
    assert!(!dst.tracks.proposals.contains_key(slug));
    assert!(!dst.policies.contains_key("contributor"));
    let rejected = dst.import_proposal(&file, "prod").unwrap();
    let declined = rejected["bundle"].as_str().unwrap();
    dst.reject_bundle(declined, "prod").unwrap();
    assert!(dst.admit_bundle(declined, "prod", &[], None).is_err());
    assert_eq!(dst.tracks.tracks, tracks);
    assert_eq!(dst.policies, policies);
    assert!(dst
        .admit_bundle(id, "staging", &[], None)
        .unwrap_err()
        .contains("unavailable"));
    assert_eq!(dst.tracks.tracks, tracks);
    dst.set_custom_verifier(None);
    let admitted = dst.admit_bundle(id, "staging", &[], None).unwrap();
    assert_eq!(admitted["currentRevision"], 1);
    assert!(dst.tracks.tracks["staging"].patch_ids.is_empty());
    for (name, key) in [("contributor", &author), ("owner", &owner)] {
        let denied = signed_call(
            &mut dst,
            "ket_proposal_approve",
            json!({"slug":slug,"approverId":name}),
            key,
        );
        assert_eq!(denied["status"], "security_rejected", "{denied}");
    }
    let fee = land(&mut src, &author, "fee", 3, None);
    let revised = signed_call(
        &mut src,
        "ket_proposal_revise",
        json!({"actorId":"contributor","slug":"prices","expectedRevision":1,"patchIds":[price,tax,fee]}),
        &author,
    );
    assert_eq!(revised["currentRevision"], 2, "{revised}");
    let second = home.path().join("second");
    src.export_proposal("prices", &second).unwrap();
    let view = dst.import_proposal(&second, "staging").unwrap();
    assert_eq!(view["slug"], slug);
    let next = view["bundle"].as_str().unwrap();
    assert!(dst.review_staged(next, "staging", &[fee]).is_err());
    let selected = vec![price, tax];
    assert!(dst.admit_bundle(next, "staging", &selected, None).is_err());
    let accepted = dst
        .admit_bundle(next, "staging", &selected, Some(1))
        .unwrap();
    assert_eq!(accepted["currentRevision"], 2);
    assert!(dst
        .call_tool(
            "ket_proposal_approve",
            &json!({"slug":slug,"expectedRevision":1,"approverId":"reviewer","prepareOnly":true})
        )
        .is_err());
    let approved = signed_call(
        &mut dst,
        "ket_proposal_approve",
        json!({"slug":slug,"expectedRevision":2,"approverId":"reviewer"}),
        &reviewer,
    );
    assert_eq!(approved["ok"], true, "{approved}");
    let mut reopened = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    let history = signed_call(
        &mut reopened,
        "ket_proposal_inspect",
        json!({"actorId":"owner","slug":slug}),
        &owner,
    );
    assert_eq!(history["outcome"], "integrated", "{history}");
    assert_eq!(history["revisions"][1]["origin"]["admittedBy"], "owner");
    assert_eq!(
        history["revisions"][1]["origin"]["authors"][1]["author"],
        "agent"
    );
    assert_eq!(
        history["revisions"][1]["origin"]["selection"],
        json!(selected)
    );
    assert_eq!(reopened.tracks.tracks["staging"].patch_ids.len(), 1);
    assert_eq!(reopened.policies, policies);
    assert!(
        history["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "proposal.integrated" && e["payload"]["actorId"] == "reviewer"),
        "{history}"
    );
    let private = home.path().join("private");
    src.set_module_confidentiality(
        "code/hidden",
        "m",
        ket_core::ConfidentialityMode::BodyOnly,
        Some(&author),
        None,
        None,
    )
    .unwrap();
    assert!(src.export_proposal("prices", &private).is_err());
    assert!(!private.exists());
}

#[test]
fn self_attested_proposal_integrates_only_under_matching_builder_policy() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(root.path().join("m.py"), "def value():\n    return 0\n").unwrap();
    let (_, _, owner) = init_ket_workspace_in(root.path(), "owner", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    let landing = signed_call(
        &mut ws,
        "ket_land",
        json!({"actorId":"owner","symbol":"value","code":"def value():\n    return 1\n"}),
        &owner,
    );
    let target = ws.tracks.tracks.get_mut("staging").unwrap();
    target.min_verification_tier = ket_core::VerificationTier::SelfAttested;
    target.allowed_builder_ids = vec!["ket-local://different".into()];
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    let created = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({"slug":"gate","actorId":"owner","baseTrack":"staging","patchIds":[landing["patchId"]]}),
        &owner,
    );
    assert_eq!(created["ok"], true, "{created}");
    assert_eq!(ws.tracks.tracks["staging"].frontier_index, 0);
    ws.tracks
        .tracks
        .get_mut("staging")
        .unwrap()
        .allowed_builder_ids = vec!["ket-local://owner".into()];
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();
    drop(ws);
    let ws = KetWorkspaceServer::new_with_key_home(
        root.path(),
        None,
        McpProfile::Full,
        Some(home.path().into()),
    )
    .unwrap();
    assert_eq!(ws.tracks.tracks["staging"].frontier_index, 1);
}
