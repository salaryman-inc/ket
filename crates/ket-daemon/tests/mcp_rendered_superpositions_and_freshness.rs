//! Integration tests for issue #190:
//! 1. Compact, LLM-friendly rendered superpositions across `ket_land`, `ket_check`, `ket_explore`,
//!    and `ket_read` (with `raw: true` opt-in and read ACL / confidentiality enforcement).
//! 2. Ergonomic `ket_resolve` accepting `take: <variant>` and `baseVariant` + surgical `edits`.
//! 3. Per-session `frontierNotice` freshness footers on Streamable HTTP `/mcp` sessions
//!    (covering Frontier advances, superpositions, resolutions, excisions, and read ACLs).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, ConfidentialityMode};
use ket_crypto::{
    canonical_read_payload, sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sign_read(key: &ActorKeyPair, mut args: Value) -> Value {
    let target = args["nodeId"]
        .as_str()
        .or_else(|| args["symbol"].as_str())
        .map(String::from)
        .or_else(|| args["file"].as_str().map(|f| format!("file:{f}")))
        .or_else(|| args["module"].as_str().map(|m| format!("module:{m}")))
        .unwrap_or_default();
    let ts = now_unix();
    let payload = canonical_read_payload(&key.actor_id, &target, ts).unwrap();
    let sig = key.sign_bytes(&payload).unwrap();
    args["actorId"] = json!(key.actor_id);
    args["timestamp"] = json!(ts);
    args["readSignature"] = json!(sig);
    args
}

fn signed_land(ws: &mut KetWorkspaceServer, mut args: Value, key: &ActorKeyPair) -> Value {
    args["actorId"] = json!(key.actor_id);
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "prepare failed: {prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    ws.call_tool("ket_land", &args).unwrap()
}

fn signed_resolve(
    ws: &mut KetWorkspaceServer,
    mut args: Value,
    key: &ActorKeyPair,
) -> Result<Value, String> {
    args["actorId"] = json!(key.actor_id);
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_resolve", &args)?;
    if prep["ok"] != true {
        return Ok(prep);
    }
    let mut patch: CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).map_err(|e| e.to_string())?;
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, key)?);
    ws.call_tool("ket_resolve", &args)
}

fn assert_rendered_superposition(sup: &Value, expected_symbol: &str, expected_file: &str) {
    assert_eq!(sup["symbol"], expected_symbol, "{sup}");
    assert_eq!(sup["file"], expected_file, "{sup}");
    assert!(sup["nodeId"].is_string(), "{sup}");
    let base = sup["base"]
        .as_str()
        .expect("rendered superposition must include rendered base code string");
    assert!(base.contains("calcTax"), "base missing symbol code: {base}");
    assert!(
        sup.get("hint")
            .and_then(Value::as_str)
            .is_some_and(|h| h.contains("ket_resolve")
                && h.contains("take")
                && h.contains("baseVariant")),
        "missing actionable resolve hint: {sup}"
    );
    let wire = sup.to_string();
    assert!(
        !wire.contains("symbolSpans") && !wire.contains("symbol_spans"),
        "rendered superposition must omit symbol_spans noise: {wire}"
    );
    assert!(
        !wire.contains("\"edges\""),
        "rendered superposition must omit internal edge structs: {wire}"
    );
    let variants = sup["variants"]
        .as_array()
        .expect("variants must be an array");
    assert_eq!(variants.len(), 2, "{sup}");
    for (idx, v) in variants.iter().enumerate() {
        assert_eq!(v["variant"], idx + 1, "{v}");
        assert!(v["patchId"].is_string(), "{v}");
        assert!(v["author"].is_string(), "{v}");
        assert!(v["intent"].is_string(), "{v}");
        assert!(
            v["code"].as_str().is_some_and(|c| c.contains("calcTax")),
            "{v}"
        );
        assert!(v["witnessesPassed"].is_u64(), "{v}");
        assert!(v["witnessesFailed"].is_u64(), "{v}");
        assert!(v["witnessStatus"].is_string(), "{v}");
    }
}

#[test]
fn rendered_superpositions_across_mcp_tools_respect_raw_opt_in_and_read_acls() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(
        src.path().join("pricing.ts"),
        "export function calcTax(amount: number): number {\n  return amount * 0.08;\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("vault.ts"),
        "export function vaultSecret(): string {\n  return \"VAULT_SECRET_CODE\";\n}\n",
    )
    .unwrap();

    let (_, _, owner) = init_ket_workspace_in(store.path(), "owner", Some(home.path())).unwrap();
    let owner_enc = ActorEncryptionKeyPair::generate_bound(&owner).unwrap();
    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Agent,
    )
    .unwrap()
    .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let restricted = ActorKeyPair::generate("restricted").unwrap();
    ws.enroll_actor(&alice, ActorRole::Agent).unwrap();
    ws.enroll_actor(&bob, ActorRole::Agent).unwrap();
    ws.enroll_actor(&restricted, ActorRole::Agent).unwrap();
    ws.policies.insert(
        "restricted".to_string(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["vault".into()],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_module_confidentiality(
        "secrets/vault",
        "vault",
        ConfidentialityMode::OpaqueScope,
        Some(&owner),
        Some(&owner_enc),
        None,
    )
    .unwrap();

    assert_eq!(
        ws.call_tool(
            "ket_read",
            &sign_read(&alice, json!({ "symbol": "pricing::calcTax" }))
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(
        ws.call_tool(
            "ket_read",
            &sign_read(&bob, json!({ "symbol": "pricing::calcTax" }))
        )
        .unwrap()["ok"],
        true
    );

    let land_a = signed_land(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "intent": "Raise tax rate to 9%",
            "edits": [{ "old": "0.08", "new": "0.09" }],
            "witnesses": [{
                "id": "w_tax_9",
                "description": "9% tax check",
                "code": "if (calcTax(100) !== 9) throw new Error('expected 9');",
                "targetNodes": ["fn_pricing_calcTax"]
            }]
        }),
        &alice,
    );
    assert_eq!(land_a["ok"], true, "{land_a}");
    assert_eq!(land_a["status"], "collapsed");

    let land_b = signed_land(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "intent": "Raise tax rate to 10%",
            "edits": [{ "old": "0.08", "new": "0.10" }],
            "witnesses": [{
                "id": "w_tax_10",
                "description": "10% tax check",
                "code": "if (calcTax(100) !== 10) throw new Error('expected 10');",
                "targetNodes": ["fn_pricing_calcTax"]
            }]
        }),
        &bob,
    );
    assert_eq!(land_b["ok"], false, "{land_b}");
    assert_eq!(land_b["status"], "superposition");
    let land_sups = land_b["activeSuperpositions"].as_array().unwrap();
    assert_eq!(land_sups.len(), 1);
    assert_rendered_superposition(&land_sups[0], "pricing::calcTax", "pricing.ts");
    assert!(land_sups[0]["variants"][0]["code"]
        .as_str()
        .unwrap()
        .contains("0.09"));
    assert!(land_sups[0]["variants"][1]["code"]
        .as_str()
        .unwrap()
        .contains("0.10"));
    assert_eq!(
        land_sups[0]["variants"][1]["witnessStatus"],
        "1 attached (unverified)"
    );

    let explore = ws
        .call_tool("ket_explore", &json!({ "actorId": "alice" }))
        .unwrap();
    let explore_sups = explore["activeSuperpositions"].as_array().unwrap();
    assert_eq!(explore_sups.len(), 1);
    assert_rendered_superposition(&explore_sups[0], "pricing::calcTax", "pricing.ts");

    let explore_raw = ws
        .call_tool("ket_explore", &json!({ "actorId": "alice", "raw": true }))
        .unwrap();
    let raw_sup = &explore_raw["activeSuperpositions"][0];
    assert!(
        raw_sup["base"].is_object(),
        "raw: true should return raw SemanticNode base: {raw_sup}"
    );

    let check_on_demand = ws
        .call_tool("ket_check", &json!({ "actorId": "alice" }))
        .unwrap();
    let check_sups = check_on_demand["activeSuperpositions"].as_array().unwrap();
    assert_eq!(check_sups.len(), 1);
    assert_rendered_superposition(&check_sups[0], "pricing::calcTax", "pricing.ts");

    let read_sym = ws
        .call_tool(
            "ket_read",
            &sign_read(&alice, json!({ "symbol": "pricing::calcTax" })),
        )
        .unwrap();
    assert_eq!(read_sym["hasActiveSuperposition"], true);
    assert_rendered_superposition(
        &read_sym["context"]["superposition"],
        "pricing::calcTax",
        "pricing.ts",
    );

    let read_file = ws
        .call_tool(
            "ket_read",
            &sign_read(&alice, json!({ "file": "pricing.ts" })),
        )
        .unwrap();
    assert_eq!(read_file["hasActiveSuperposition"], true);
    assert_rendered_superposition(
        &read_file["activeSuperpositions"][0],
        "pricing::calcTax",
        "pricing.ts",
    );

    let restricted_explore = ws
        .call_tool("ket_explore", &json!({ "actorId": "restricted" }))
        .unwrap();
    assert!(
        restricted_explore["activeSuperpositions"]
            .as_array()
            .unwrap()
            .is_empty(),
        "restricted actor must not see superpositions from unauthorized modules: {restricted_explore}"
    );
    let restricted_wire = restricted_explore.to_string();
    assert!(!restricted_wire.contains("calcTax"));
    assert!(!restricted_wire.contains("VAULT_SECRET_CODE"));
    assert!(!restricted_wire.contains("vaultSecret"));
}

#[test]
fn direct_ket_resolve_supports_take_and_base_variant_surgical_edits_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("pricing.ts"),
        "export function calcTax(amount: number): number {\n  return amount * 0.08;\n}\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.enroll_actor(&alice, ActorRole::Agent).unwrap();
    ws.enroll_actor(&bob, ActorRole::Agent).unwrap();

    let open_conflict = |ws: &mut KetWorkspaceServer, a_val: &str, b_val: &str| {
        ws.call_tool(
            "ket_read",
            &sign_read(&alice, json!({ "symbol": "pricing::calcTax" })),
        )
        .unwrap();
        ws.call_tool(
            "ket_read",
            &sign_read(&bob, json!({ "symbol": "pricing::calcTax" })),
        )
        .unwrap();
        let l1 = signed_land(
            ws,
            json!({
                "symbol": "pricing::calcTax",
                "intent": format!("Set rate to {a_val}"),
                "code": format!("export function calcTax(amount: number): number {{\n  const rate = {a_val};\n  return amount * rate;\n}}")
            }),
            &alice,
        );
        assert_eq!(l1["ok"], true, "{l1}");
        let l2 = signed_land(
            ws,
            json!({
                "symbol": "pricing::calcTax",
                "intent": format!("Set rate to {b_val} with rounding"),
                "code": format!("export function calcTax(amount: number): number {{\n  return Math.round(amount * {b_val});\n}}")
            }),
            &bob,
        );
        assert_eq!(l2["status"], "superposition", "{l2}");
    };

    open_conflict(&mut ws, "0.09", "0.10");

    let err_zero = signed_resolve(
        &mut ws,
        json!({ "symbol": "pricing::calcTax", "take": 0 }),
        &alice,
    )
    .unwrap_err();
    assert!(err_zero.contains("positive 1-indexed"), "{err_zero}");

    let err_oob = signed_resolve(
        &mut ws,
        json!({ "symbol": "pricing::calcTax", "take": 3 }),
        &alice,
    )
    .unwrap_err();
    assert!(err_oob.contains("out of range"), "{err_oob}");

    let err_conflict = signed_resolve(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "take": 1,
            "code": "export function calcTax(amount: number): number { return 0; }"
        }),
        &alice,
    )
    .unwrap_err();
    assert!(err_conflict.contains("only one of"), "{err_conflict}");

    let err_edits_only = signed_resolve(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "edits": [{ "old": "0.09", "new": "0.11" }]
        }),
        &alice,
    )
    .unwrap_err();
    assert!(
        err_edits_only.contains("requires `baseVariant`"),
        "{err_edits_only}"
    );

    let err_missing_old = signed_resolve(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "baseVariant": 1,
            "edits": [{ "old": "DOES_NOT_EXIST", "new": "0.11" }]
        }),
        &alice,
    )
    .unwrap_err();
    assert!(err_missing_old.contains("not found"), "{err_missing_old}");

    let resolved_take = signed_resolve(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "take": 2,
            "goalId":"tax", "sessionId":"resolver", "metadata":{"task":"42"},
            "rationale": "Accept variant 2 with Math.round"
        }),
        &alice,
    )
    .unwrap();
    assert_eq!(resolved_take["ok"], true, "{resolved_take}");
    assert_eq!(resolved_take["remainingSuperpositions"], 0);
    let resolution = &ws.log.entries.last().unwrap().patch;
    assert_eq!(resolution.goal_id.as_deref(), Some("tax"));
    assert_eq!(resolution.session_id(), Some("resolver"));
    assert_eq!(resolution.metadata["task"], "42");
    let after_take = ws
        .call_tool("ket_read", &json!({ "symbol": "pricing::calcTax" }))
        .unwrap();
    assert!(
        after_take["code"]
            .as_str()
            .unwrap()
            .contains("Math.round(amount * 0.10)"),
        "{after_take}"
    );

    open_conflict(&mut ws, "0.12", "0.15");
    let resolved_surgical = signed_resolve(
        &mut ws,
        json!({
            "symbol": "pricing::calcTax",
            "baseVariant": 1,
            "edits": [
                { "old": "const rate = 0.12;", "new": "const rate = 0.15;" },
                { "old": "return amount * rate;", "new": "return Math.round(amount * rate);" }
            ],
            "rationale": "Combine variant 1 rate binding with variant 2 rounding and 15% rate"
        }),
        &bob,
    )
    .unwrap();
    assert_eq!(resolved_surgical["ok"], true, "{resolved_surgical}");
    assert_eq!(resolved_surgical["remainingSuperpositions"], 0);
    let after_surgical = ws
        .call_tool("ket_read", &json!({ "symbol": "pricing::calcTax" }))
        .unwrap();
    let code = after_surgical["code"].as_str().unwrap();
    assert!(
        code.contains("const rate = 0.15;") && code.contains("Math.round(amount * rate)"),
        "{code}"
    );
}

#[test]
fn http_mcp_sessions_piggyback_frontier_notice_for_drift_conflicts_excisions_and_acls() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("pricing.ts"),
        "export function calcTax(amount: number): number {\n  return amount * 0.08;\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("public_mod.ts"),
        "export function ping(): number {\n  return 1;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let admin = ActorKeyPair::generate("admin").unwrap();
    let restricted = ActorKeyPair::generate("restricted").unwrap();
    ws.enroll_actor(&alice, ActorRole::Agent).unwrap();
    ws.enroll_actor(&bob, ActorRole::Agent).unwrap();
    ws.enroll_actor(&admin, ActorRole::Human).unwrap();
    ws.enroll_actor(&restricted, ActorRole::Agent).unwrap();
    ws.policies.insert(
        "restricted".to_string(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["public_mod".into()],
            ..CapabilityPolicy::default()
        },
    );

    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());

    let start_session = || -> String {
        let mut resp = client
            .post(&url)
            .header("Authorization", &auth)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .unwrap();
        assert_eq!(resp.status(), 200);
        let sid = resp.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let _body: Value = resp.body_mut().read_json().unwrap();
        sid
    };

    let call_session = |sid: &str, name: &str, arguments: Value| -> Value {
        let resp: Value = client
            .post(&url)
            .header("Authorization", &auth)
            .header("Mcp-Session-Id", sid)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    let land_in_session = |sid: &str, key: &ActorKeyPair, mut args: Value| -> Value {
        args["actorId"] = json!(key.actor_id);
        args["prepareOnly"] = json!(true);
        let prep = call_session(sid, "ket_land", args.clone());
        assert_eq!(prep["ok"], true, "{prep}");
        assert!(
            prep.get("frontierNotice").is_none(),
            "prepareOnly must not emit or consume frontierNotice: {prep}"
        );
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["prepareOnly"] = json!(false);
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
        call_session(sid, "ket_land", args)
    };

    let sess_a = start_session();
    let sess_b = start_session();
    let sess_restricted = start_session();

    let alice_read_initial = call_session(
        &sess_a,
        "ket_read",
        sign_read(&alice, json!({ "symbol": "pricing::calcTax" })),
    );
    assert_eq!(alice_read_initial["ok"], true);
    assert!(
        alice_read_initial.get("frontierNotice").is_none(),
        "unchanged Frontier must omit frontierNotice: {alice_read_initial}"
    );

    let bob_read_initial = call_session(
        &sess_b,
        "ket_read",
        sign_read(&bob, json!({ "symbol": "pricing::calcTax" })),
    );
    assert!(bob_read_initial.get("frontierNotice").is_none());

    let restricted_read_initial = call_session(
        &sess_restricted,
        "ket_read",
        sign_read(&restricted, json!({ "symbol": "public_mod::ping" })),
    );
    assert!(restricted_read_initial.get("frontierNotice").is_none());

    let land_b1 = land_in_session(
        &sess_b,
        &bob,
        json!({
            "symbol": "pricing::calcTax",
            "intent": "Tax 9%",
            "edits": [{ "old": "0.08", "new": "0.09" }]
        }),
    );
    assert_eq!(land_b1["status"], "collapsed", "{land_b1}");
    assert!(
        land_b1.get("frontierNotice").is_none(),
        "self-mutation without external drift must not emit noisy self-notice: {land_b1}"
    );

    let land_b2 = land_in_session(
        &sess_b,
        &bob,
        json!({
            "symbol": "public_mod::ping",
            "intent": "Bump ping to 2",
            "edits": [{ "old": "return 1;", "new": "return 2;" }]
        }),
    );
    assert_eq!(land_b2["status"], "collapsed", "{land_b2}");
    assert!(land_b2.get("frontierNotice").is_none());

    let read_a2 = call_session(
        &sess_a,
        "ket_read",
        sign_read(&alice, json!({ "symbol": "public_mod::ping" })),
    );
    let notice_a2 = read_a2["frontierNotice"]
        .as_str()
        .expect("Session A must receive frontierNotice after Session B advanced F0 -> F2");
    assert!(
        notice_a2.contains("F0 -> F2") && notice_a2.contains("+2 patches"),
        "unexpected notice: {notice_a2}"
    );

    let read_a3 = call_session(
        &sess_a,
        "ket_read",
        sign_read(&alice, json!({ "symbol": "public_mod::ping" })),
    );
    assert!(
        read_a3.get("frontierNotice").is_none(),
        "subsequent call with unchanged Frontier must omit frontierNotice: {read_a3}"
    );

    let restricted_read_after_advance = call_session(
        &sess_restricted,
        "ket_read",
        sign_read(&restricted, json!({ "symbol": "public_mod::ping" })),
    );
    assert!(restricted_read_after_advance["frontierNotice"]
        .as_str()
        .unwrap()
        .contains("F0 -> F2"));

    let land_a_conflict = land_in_session(
        &sess_a,
        &alice,
        json!({
            "symbol": "pricing::calcTax",
            "baseFrontier": "F0",
            "intent": "Tax 10%",
            "edits": [{ "old": "0.08", "new": "0.10" }]
        }),
    );
    assert_eq!(
        land_a_conflict["status"], "superposition",
        "{land_a_conflict}"
    );
    assert!(land_a_conflict.get("frontierNotice").is_none());

    let read_b_conflict = call_session(
        &sess_b,
        "ket_explore",
        json!({ "actorId": "bob", "summaryOnly": true }),
    );
    let notice_b_sup = read_b_conflict["frontierNotice"]
        .as_str()
        .expect("Session B must receive frontierNotice when Session A opens a superposition");
    assert!(
        notice_b_sup.contains("1 active superposition on pricing::calcTax"),
        "unexpected superposition notice: {notice_b_sup}"
    );

    let restricted_read_after_conflict = call_session(
        &sess_restricted,
        "ket_read",
        sign_read(&restricted, json!({ "symbol": "public_mod::ping" })),
    );
    assert!(
        restricted_read_after_conflict
            .get("frontierNotice")
            .is_none(),
        "restricted actor must not receive frontierNotice for superposition in unauthorized module: {restricted_read_after_conflict}"
    );

    let mut resolve_args = json!({
        "actorId": "alice",
        "symbol": "pricing::calcTax",
        "take": 1,
        "rationale": "Take Bob's 9% variant",
        "prepareOnly": true
    });
    let r_prep = call_session(&sess_a, "ket_resolve", resolve_args.clone());
    assert_eq!(r_prep["ok"], true, "{r_prep}");
    let mut r_patch: CausalPatch = serde_json::from_value(r_prep["unsignedPatch"].clone()).unwrap();
    resolve_args["prepareOnly"] = json!(false);
    resolve_args["clientSignature"] = json!(sign_patch(&mut r_patch, &alice).unwrap());
    let resolved = call_session(&sess_a, "ket_resolve", resolve_args);
    assert_eq!(resolved["ok"], true, "{resolved}");

    let read_b_resolved = call_session(
        &sess_b,
        "ket_explore",
        json!({ "actorId": "bob", "summaryOnly": true }),
    );
    let notice_b_res = read_b_resolved["frontierNotice"]
        .as_str()
        .expect("Session B must notice resolution");
    assert!(
        notice_b_res.contains("F2 -> F3") && notice_b_res.contains("resolved"),
        "unexpected resolution notice: {notice_b_res}"
    );

    let exc_prep = call_session(
        &sess_a,
        "ket_excise_actor",
        json!({
            "actorId": "bob",
            "requesterId": "admin",
            "prepareOnly": true
        }),
    );
    assert_eq!(exc_prep["ok"], true, "{exc_prep}");
    let payload_bytes = B64
        .decode(exc_prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    let exc_sig = admin.sign_bytes(&payload_bytes).unwrap();
    let exc_done = call_session(
        &sess_a,
        "ket_excise_actor",
        json!({
            "actorId": "bob",
            "requesterId": "admin",
            "nonce": exc_prep["nonce"],
            "timestamp": exc_prep["timestamp"],
            "requesterSignature": exc_sig
        }),
    );
    assert_eq!(exc_done["ok"], true, "{exc_done}");

    let read_b_excised = call_session(
        &sess_b,
        "ket_explore",
        json!({ "actorId": "bob", "summaryOnly": true }),
    );
    let notice_b_exc = read_b_excised["frontierNotice"]
        .as_str()
        .expect("Session B must receive frontierNotice after actor excision");
    assert!(
        notice_b_exc.contains("excised"),
        "unexpected excision notice: {notice_b_exc}"
    );
    let owner_session = start_session();
    let other_session = start_session();
    for (sid, key) in [(&owner_session, &alice), (&other_session, &admin)] {
        call_session(
            sid,
            "ket_read",
            sign_read(key, json!({"symbol":"public_mod::ping"})),
        );
    }
    let first = land_in_session(
        &other_session,
        &admin,
        json!({"symbol":"public_mod::ping","intent":"first","code":"export function ping(): number { return 11; }"}),
    );
    assert_eq!(first["ok"], true, "{first}");
    let conflict = land_in_session(
        &owner_session,
        &alice,
        json!({"symbol":"public_mod::ping","intent":"second","code":"export function ping(): number { return 12; }"}),
    );
    assert_eq!(conflict["canSelfResolve"], true, "{conflict}");
    let closed = client
        .delete(&url)
        .header("Authorization", &auth)
        .header("Mcp-Session-Id", &owner_session)
        .call()
        .unwrap();
    assert_eq!(closed.status(), 204);
    let status = call_session(&other_session, "ket_status", json!({}));
    assert_eq!(
        status["activeSuperpositions"][0]["escalationReason"], "session_closed",
        "{status}"
    );
}

fn owned_collision(
    policy: Value,
) -> (
    tempfile::TempDir,
    KetWorkspaceServer,
    [ActorKeyPair; 3],
    Value,
) {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("pricing.ts"),
        "export function calcTax(): number { return 0; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    ws.set_webhook_auto_dispatch(false);
    ws.set_superposition_policy(serde_json::from_value(policy).unwrap())
        .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, _| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, &[]).unwrap()
    })));
    let keys = ["alice", "bob", "resolver"].map(|id| ActorKeyPair::generate(id).unwrap());
    for key in &keys {
        ws.enroll_actor(key, ActorRole::Agent).unwrap();
        ws.call_tool(
            "ket_read",
            &sign_read(key, json!({"symbol":"pricing::calcTax"})),
        )
        .unwrap();
    }
    let mut result = Value::Null;
    for (i, key) in keys[..2].iter().enumerate() {
        result = signed_land(
            &mut ws,
            json!({
                "symbol":"pricing::calcTax", "goalId":format!("goal-{i}"),
                "intent":format!("rate {i}"), "code":format!("export function calcTax(): number {{ return {}; }}",i+1),
                "witnesses":[{"id":format!("w{i}"),"description":"rate","code":"true"}]
            }),
            key,
        );
    }
    assert_eq!(result["status"], "superposition", "{result}");
    assert_eq!(result["resolutionOwner"], "bob");
    assert_eq!(
        result["canSelfResolve"],
        result["activeSuperpositions"][0]["canSelfResolve"]
    );
    (root, ws, keys, result["activeSuperpositions"][0].clone())
}

#[test]
fn latest_owner_can_resolve_and_verifies_both_variants() {
    let (_root, mut ws, [_, bob, _], sup) = owned_collision(json!({}));
    assert_eq!(sup["ownerActorId"], "bob", "{sup}");
    assert_eq!(sup["canSelfResolve"], true, "{sup}");
    assert_eq!(sup["attemptCount"], 0);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let captured = seen.clone();
    ws.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
        *captured.lock().unwrap() = witnesses.iter().map(|w| w.id.clone()).collect();
        ket_lang::verify_ts_syntax_and_witnesses(graph, &[]).unwrap()
    })));
    let result = signed_resolve(&mut ws, json!({"nodeId":sup["nodeId"],"take":2}), &bob).unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["resolverActorId"], "bob");
    assert_eq!(result["ownerActorId"], "bob");
    assert_eq!(result["witnessIds"], json!(["w0", "w1"]));
    assert_eq!(result["supersedes"].as_array().unwrap().len(), 2);
    let mut ids = seen.lock().unwrap().clone();
    ids.sort();
    assert_eq!(ids, ["w0", "w1"]);
}

#[test]
fn independent_policy_denies_both_authors_and_survives_reopen() {
    for policy in [
        json!({"independentResolverModules":["pricing"]}),
        json!({"independentResolverTracks":["*"]}),
    ] {
        let (root, ws, [alice, bob, resolver], sup) = owned_collision(policy);
        assert_eq!(sup["canSelfResolve"], false, "{sup}");
        assert_eq!(sup["escalationReason"], "independent_resolver");
        drop(ws);
        let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, _| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, &[]).unwrap()
        })));
        for name in ["ket_status", "ket_explore"] {
            let status = ws.call_tool(name, &json!({})).unwrap();
            assert_eq!(
                status["activeSuperpositions"][0]["createdAt"], sup["createdAt"],
                "{status}"
            );
        }
        let args = json!({"nodeId":sup["nodeId"],"take":1});
        for actor in [&alice, &bob] {
            let denial = signed_resolve(&mut ws, args.clone(), actor).unwrap();
            assert_eq!(denial["status"], "security_rejected", "{denial}");
            assert!(denial.to_string().contains("independent_resolver_required"));
        }
        let result = signed_resolve(&mut ws, args, &resolver).unwrap();
        assert_eq!(result["ok"], true, "{result}");
    }
}

#[test]
fn failed_owner_verification_triggers_retry_cap() {
    let (_root, mut ws, [_, bob, _], sup) = owned_collision(json!({"maxFailedAttempts":1}));
    ws.set_custom_verifier(Some(Arc::new(|graph, _| {
        let mut result = ket_lang::verify_ts_syntax_and_witnesses(graph, &[]).unwrap();
        result.ok = false;
        result.type_errors.push("failed resolution".to_string());
        result
    })));
    let args = json!({"nodeId":sup["nodeId"],"take":2});
    let failed = signed_resolve(&mut ws, args.clone(), &bob).unwrap();
    assert_eq!(failed["attemptCount"], 1, "{failed}");
    assert_eq!(failed["escalationReason"], "retry_limit");
    let denied = signed_resolve(&mut ws, args, &bob).unwrap();
    assert_eq!(denied["status"], "security_rejected");
}

#[test]
fn idle_daemon_escalates_once_to_event_stream_and_resolver_outbox() {
    use std::io::{BufRead, BufReader};
    let (_root, ws, [_, bob, resolver], sup) = owned_collision(
        json!({"escalationTimeoutSecs":2,"webhookUrls":["https://resolver.invalid/receive"]}),
    );
    assert_eq!(sup["escalated"], false);
    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let response = client
        .get(format!("{}/events", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    let mut reader = BufReader::new(response.into_body().into_reader());
    let bundle = loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if let Some(data) = line.strip_prefix("data:") {
            let event: Value = serde_json::from_str(data.trim()).unwrap();
            if event["type"] == "superposition_escalated" {
                break event["payload"].clone();
            }
        }
    };
    assert_eq!(bundle["escalationReason"], "timeout", "{bundle}");
    assert_eq!(bundle["base"], sup["base"]);
    for i in 0..2 {
        let variant = &bundle["variants"][i];
        assert_eq!(variant["goalId"], format!("goal-{i}"));
        assert_eq!(variant["intent"], format!("rate {i}"));
        assert_eq!(variant["witnessIds"], json!([format!("w{i}")]));
        assert!(variant["story"][0]["summary"].is_string());
        assert!(variant["code"].as_str().unwrap().contains("calcTax"));
    }
    let mut ws = shared.lock().unwrap();
    ws.refresh_superpositions().unwrap();
    let outbox = ws.webhook_outbox().unwrap();
    assert_eq!(outbox.entries.len(), 1);
    assert_eq!(outbox.entries[0].event_kind, "superposition_escalated");
    let args = json!({"nodeId":sup["nodeId"],"take":2});
    assert_eq!(
        signed_resolve(&mut ws, args.clone(), &bob).unwrap()["status"],
        "security_rejected"
    );
    assert_eq!(
        signed_resolve(&mut ws, args, &resolver).unwrap()["ok"],
        true
    );
}

#[test]
fn stale_signature_cannot_bypass_policy_and_pileup_requires_an_outsider() {
    let (_root, mut ws, [alice, bob, third], sup) = owned_collision(json!({}));
    let mut args = json!({"nodeId":sup["nodeId"],"take":2,"actorId":"bob","prepareOnly":true});
    let prepared = ws.call_tool("ket_resolve", &args).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, &bob).unwrap());
    let land = signed_land(
        &mut ws,
        json!({
            "symbol":"pricing::calcTax", "baseFrontier":"F0", "intent":"third",
            "code":"export function calcTax(): number { return 3; }"
        }),
        &third,
    );
    assert_eq!(land["canSelfResolve"], false, "{land}");
    let active = &land["activeSuperpositions"][0];
    assert_eq!(active["variantCount"], 3, "{land}");
    assert_eq!(active["escalationReason"], "pileup");
    assert_eq!(active["createdAt"], sup["createdAt"]);
    let denied = ws.call_tool("ket_resolve_superposition", &args).unwrap();
    assert_eq!(
        denied["reason"], "independent_resolver_required",
        "{denied}"
    );
    for key in [&alice, &bob, &third] {
        let result =
            signed_resolve(&mut ws, json!({"nodeId":sup["nodeId"],"take":1}), key).unwrap();
        assert_eq!(result["status"], "security_rejected", "{result}");
    }
}

#[test]
fn losing_read_scope_escalates_without_disclosing_the_conflict() {
    let (_root, mut ws, [_, bob, _], sup) = owned_collision(json!({}));
    ws.policies.get_mut("bob").unwrap().allowed_read_modules = vec!["unrelated".to_string()];
    let status = ws
        .call_tool("ket_status", &json!({"actorId":"bob"}))
        .unwrap();
    assert_eq!(status["activeSuperpositions"], json!([]));
    let state = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(
        state["activeSuperpositions"][0]["escalationReason"],
        "capability"
    );
    let result = signed_resolve(&mut ws, json!({"nodeId":sup["nodeId"],"take":1}), &bob).unwrap();
    assert_eq!(result["status"], "security_rejected");
}

#[test]
fn source_merge_rejects_double_discount_and_keeps_signed_variants() {
    let root = tempfile::tempdir().unwrap();
    let base = "export function total(): number {\n  const n = 100;\n  const subtotal = n;\n  return subtotal;\n}";
    fs::write(root.path().join("pricing.ts"), base).unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let keys = ["alice", "bob"].map(|id| ActorKeyPair::generate(id).unwrap());
    for key in &keys {
        ws.enroll_actor(key, ActorRole::Agent).unwrap();
        ws.call_tool(
            "ket_read",
            &sign_read(key, json!({"symbol":"pricing::total"})),
        )
        .unwrap();
    }
    for (key, code) in keys.iter().zip([
        base.replace("100;", "100 - 10;"),
        base.replace("return subtotal;", "return subtotal - 10;"),
    ]) {
        let result = signed_land(
            &mut ws,
            json!({
                "symbol":"pricing::total","intent":"discount once","code":code,
                "witnesses":[{"id":key.actor_id,"description":"single discount","code":"if (total() !== 90) throw Error('discount applied twice');"}]
            }),
            key,
        );
        assert!(
            result["ok"] == true || result["status"] == "superposition",
            "{result}"
        );
    }
    let sup = ws.repo.active_superpositions[0].clone();
    let candidate = ws.source_merge(&sup).unwrap();
    assert_eq!(candidate.matches("- 10").count(), 2);
    let parents: Vec<_> = sup.variants.iter().map(|v| &v.patch_id).collect();
    let request = json!({"nodeId":sup.node_id,"sourceMerge":true,"parents":parents});
    let result = signed_resolve(&mut ws, request, &keys[1]).unwrap();
    assert_eq!(result["ok"], false, "{result}");
    assert_eq!(result["witnessIds"], json!(["alice", "bob"]), "{result}");
    assert_eq!(ws.repo.active_superpositions[0].variants, sup.variants);
    assert_eq!(
        ws.repo.active_superpositions[0]
            .resolution
            .as_ref()
            .unwrap()
            .attempt_count,
        1
    );
    assert_eq!(ws.log.entries.len(), 1);
}

#[test]
fn source_merge_three_writers_reject_stale_signatures_in_every_order() {
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let root = tempfile::tempdir().unwrap();
        let base = "export function total() { const a = 1; const b = 2; return a + b + 3; }";
        fs::write(root.path().join("pricing.ts"), base).unwrap();
        let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let keys =
            ["alice", "bob", "carol", "resolver"].map(|id| ActorKeyPair::generate(id).unwrap());
        for key in &keys {
            ws.enroll_actor(key, ActorRole::Agent).unwrap();
            ws.call_tool(
                "ket_read",
                &sign_read(key, json!({"symbol":"pricing::total"})),
            )
            .unwrap();
        }
        let mut request = json!({"actorId":"resolver","symbol":"pricing::total","sourceMerge":true,"prepareOnly":true});
        for (index, i) in order.into_iter().enumerate() {
            let code = base.replace(&(i + 1).to_string(), &((i + 1) * 10).to_string());
            signed_land(
                &mut ws,
                json!({"symbol":"pricing::total","baseFrontier":"F0","intent":"scale","code":code}),
                &keys[i],
            );
            if index == 1 {
                request["parents"] = json!(ws.repo.active_superpositions[0]
                    .variants
                    .iter()
                    .map(|v| &v.patch_id)
                    .collect::<Vec<_>>());
                let prep = ws.call_tool("ket_resolve", &request).unwrap();
                let mut patch: CausalPatch =
                    serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
                request["clientSignature"] = json!(sign_patch(&mut patch, &keys[3]).unwrap());
                request["prepareOnly"] = json!(false);
            }
        }
        assert!(ws
            .call_tool("ket_resolve", &request)
            .unwrap_err()
            .contains("exact active parents"));
        let sup = &ws.repo.active_superpositions[0];
        assert_eq!(sup.variants.len(), 3);
        assert!(sup.resolution.as_ref().unwrap().escalated);
        let parents: Vec<_> = sup.variants.iter().map(|v| v.patch_id.clone()).collect();
        let result = signed_resolve(
            &mut ws,
            json!({"symbol":"pricing::total","sourceMerge":true,"parents":parents}),
            &keys[3],
        )
        .unwrap();
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(
            ws.repo.graph.get_node("fn_pricing_total").unwrap().body,
            "export function total() { const a = 10; const b = 20; return a + b + 30; }"
        );
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    }
}
