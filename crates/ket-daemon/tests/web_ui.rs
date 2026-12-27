use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, LandingAuthorization};
use ket_crypto::{sign_landing_approval, sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    canonical_excise_payload, canonical_preview_approval_payload, canonical_promote_payload,
    KetHttpDaemon, KetWorkspaceServer, McpProfile,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn oxc_workspace() -> (tempfile::TempDir, KetWorkspaceServer) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("m.ts"),
        "export function f(): number { return 0; }\nexport function g(): number { return 10; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    (dir, ws)
}

fn rpc_call(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    let resp: Value = agent()
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(request)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert!(resp.get("error").is_none(), "{resp}");
    serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn ui_post(daemon: &KetHttpDaemon, path: &str, body: &Value) -> (u16, Value) {
    let mut resp = agent()
        .post(format!("{}{path}", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(body)
        .unwrap();
    let status = resp.status().as_u16();
    let json_body: Value = resp.body_mut().read_json().unwrap();
    (status, json_body)
}

fn open_sse(daemon: &KetHttpDaemon) -> impl BufRead {
    let resp = agent()
        .get(format!("{}/events", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    BufReader::new(resp.into_body().into_reader())
}

fn next_sse(reader: &mut impl BufRead) -> String {
    let mut buf = String::new();
    while !buf.ends_with("\n\n") {
        assert!(reader.read_line(&mut buf).unwrap() > 0, "SSE stream closed");
    }
    buf
}

fn next_sse_matching(reader: &mut impl BufRead, mut pred: impl FnMut(&str) -> bool) -> String {
    for _ in 0..16 {
        let ev = next_sse(reader);
        if pred(&ev) {
            return ev;
        }
    }
    panic!("Did not receive matching SSE event within 16 events");
}

#[test]
fn web_ui_serves_offline_html_and_live_state_with_sse_updates() {
    let (_dir, mut ws) = oxc_workspace();
    ws.ensure_agent("agent-a").unwrap();
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    let unauth = agent().get(format!("{}/", daemon.addr)).call().unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let mut html_resp = agent()
        .get(format!("{}/", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(html_resp.status().as_u16(), 200);
    let content_type = html_resp.headers()["content-type"].to_str().unwrap();
    assert!(content_type.contains("text/html"), "{content_type}");
    let html = html_resp.body_mut().read_to_string().unwrap();
    assert!(html.contains("/events"), "missing SSE stream wiring");
    assert!(html.contains("/api/ui/state"), "missing UI state wiring");
    assert!(
        html.contains("/api/ui/prepare-resolve"),
        "missing superposition collapse prepare endpoint"
    );
    assert!(
        html.contains("/api/ui/submit-signed"),
        "missing zero-trust signed submit endpoint"
    );
    assert!(html.contains("Causal DAG"), "missing DAG/audit explorer");
    assert!(
        html.contains("Cryptographic Approvals"),
        "missing approvals UI"
    );
    assert!(
        !html.contains("<script src=\"http") && !html.contains("<link href=\"http"),
        "UI must be 100% offline with zero external CDN links"
    );

    let mut sse = open_sse(&daemon);
    assert!(next_sse(&mut sse).contains("event: connected"));

    let land = rpc_call(
        &daemon,
        "ket_land",
        &json!({
            "actorId": "agent-a",
            "symbol": "f",
            "module": "m",
            "goalId": "goal-ui-1",
            "intent": "Return 42 from f",
            "code": "export function f(): number { return 42; }"
        }),
    );
    assert_eq!(land["status"], "collapsed");
    let ev = next_sse(&mut sse);
    assert!(ev.contains("event: frontier") && ev.contains("data: F1"), "{ev}");

    let state: Value = agent()
        .get(format!("{}/api/ui/state", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(state["frontier"], "F1");
    assert!(!state["merkleRoot"].as_str().unwrap().is_empty());
    assert_eq!(state["auditLog"]["integrity"]["ok"], true);
    assert_eq!(state["auditLog"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(state["auditLog"]["entries"][0]["signatureVerified"], true);
    assert_eq!(state["narrative"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(state["narrative"]["entries"][0]["goalId"], "goal-ui-1");

    let story: Value = agent()
        .get(format!("{}/api/ui/story/goal-ui-1", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(story["ok"], true);
    assert_eq!(story["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn end_to_end_signed_superposition_collapse_fails_closed_and_lands_with_ml_dsa_87() {
    let (_dir, mut ws) = oxc_workspace();
    ws.ensure_agent("agent-a").unwrap();
    ws.ensure_agent("agent-b").unwrap();

    let synth_key = ActorKeyPair::generate("synth-reviewer").unwrap();
    ws.register_public_key_agent(
        "synth-reviewer",
        &synth_key.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );

    let scoped_key = ActorKeyPair::generate("scoped-bot").unwrap();
    let scoped_policy = CapabilityPolicy {
        allowed_nodes: vec!["fn_m_g".to_string()],
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("scoped-bot", &scoped_key.public_key_b64, scoped_policy);

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let mut sse = open_sse(&daemon);
    assert!(next_sse(&mut sse).contains("event: connected"));

    let _ = rpc_call(&daemon, "ket_read", &json!({"actorId": "agent-a", "symbol": "f"}));
    let _ = rpc_call(&daemon, "ket_read", &json!({"actorId": "agent-b", "symbol": "f"}));
    assert_eq!(
        rpc_call(
            &daemon,
            "ket_land",
            &json!({
                "actorId": "agent-a",
                "symbol": "f",
                "module": "m",
                "intent": "Variant A",
                "code": "export function f(): number { return 1; }"
            })
        )["status"],
        "collapsed"
    );
    assert!(next_sse(&mut sse).contains("data: F1"));
    assert!(next_sse(&mut sse).contains("event: finality"));

    assert_eq!(
        rpc_call(
            &daemon,
            "ket_land",
            &json!({
                "actorId": "agent-b",
                "symbol": "f",
                "module": "m",
                "intent": "Variant B",
                "code": "export function f(): number { return 2; }"
            })
        )["status"],
        "superposition"
    );
    let sup_ev = next_sse(&mut sse);
    assert!(sup_ev.contains("event: superposition"), "{sup_ev}");

    let sups: Value = agent()
        .get(format!("{}/api/ui/superpositions", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(sups["superpositions"].as_array().unwrap().len(), 1);
    let node_id = sups["superpositions"][0]["nodeId"].as_str().unwrap().to_string();

    let unified_code = "export function f(): number { return 3; }";
    let (check_status, check_body) = ui_post(
        &daemon,
        "/api/ui/check",
        &json!({
            "actorId": "synth-reviewer",
            "nodeId": node_id,
            "code": unified_code,
        }),
    );
    assert_eq!(check_status, 200, "{check_body}");
    assert_eq!(check_body["ok"], true, "{check_body}");
    assert_eq!(check_body["dryRun"], true);

    let (prep_status, prepared) = ui_post(
        &daemon,
        "/api/ui/prepare-resolve",
        &json!({
            "actorId": "synth-reviewer",
            "nodeId": node_id,
            "code": unified_code,
            "rationale": "Combine variants A and B",
        }),
    );
    assert_eq!(prep_status, 200, "{prepared}");
    assert!(prepared["signingCommand"]
        .as_str()
        .unwrap()
        .starts_with("ket sign --payload-b64 "));
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let payload_b64 = prepared["canonicalPayloadB64"].as_str().unwrap();
    let payload_bytes = B64.decode(payload_b64).unwrap();
    let sig_from_payload = synth_key.sign_bytes(&payload_bytes).unwrap();
    let sig_from_patch = sign_patch(&mut patch, &synth_key).unwrap();
    assert!(synth_key.verify_bytes(&payload_bytes, &sig_from_patch));

    let unauth_submit = agent()
        .post(format!("{}/api/ui/submit-signed", daemon.addr))
        .send_json(json!({
            "kind": "resolve_superposition",
            "actorId": "synth-reviewer",
            "nodeId": node_id,
            "code": unified_code,
            "clientSignature": sig_from_payload,
        }))
        .unwrap();
    assert_eq!(unauth_submit.status().as_u16(), 401);

    let (missing_sig_code, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "resolve_superposition",
            "actorId": "agent-a",
            "nodeId": node_id,
            "code": unified_code,
        }),
    );
    assert_eq!(missing_sig_code, 403);

    let (bad_sig_code, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "resolve_superposition",
            "actorId": "synth-reviewer",
            "nodeId": node_id,
            "code": unified_code,
            "clientSignature": "invalid-signature",
        }),
    );
    assert_eq!(bad_sig_code, 403);

    let (unauth_actor_code, _) = ui_post(
        &daemon,
        "/api/ui/prepare-resolve",
        &json!({
            "actorId": "scoped-bot",
            "nodeId": node_id,
            "code": unified_code,
        }),
    );
    assert_eq!(unauth_actor_code, 403);

    let (ok_code, ok_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "resolve_superposition",
            "actorId": "synth-reviewer",
            "nodeId": node_id,
            "code": unified_code,
            "rationale": "Combine variants A and B",
            "clientSignature": sig_from_payload,
        }),
    );
    assert_eq!(ok_code, 200, "{ok_body}");
    assert_eq!(ok_body["ok"], true);
    assert_eq!(ok_body["frontier"], "F2");
    assert_eq!(ok_body["remainingSuperpositions"], 0);

    let resolved_ev = next_sse_matching(&mut sse, |ev| {
        ev.contains("event: frontier") && ev.contains("data: F2")
    });
    assert!(resolved_ev.contains("data: F2"), "{resolved_ev}");
}

#[test]
fn end_to_end_signed_prod_preview_approval_effect_cosign_and_excision_by_authorized_agents() {
    let (_dir, mut ws) = oxc_workspace();
    ws.set_env_require_approval("prod", true).unwrap();

    let coder_key = ActorKeyPair::generate("coding-agent").unwrap();
    ws.register_public_key_agent(
        "coding-agent",
        &coder_key.public_key_b64,
        CapabilityPolicy::default(),
    );

    let release_agent_key = ActorKeyPair::generate("release-agent").unwrap();
    let release_policy = CapabilityPolicy {
        can_approve_previews: true,
        can_approve_envs: vec!["prod".to_string()],
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent(
        "release-agent",
        &release_agent_key.public_key_b64,
        release_policy,
    );

    let sec_agent_key = ActorKeyPair::generate("security-agent").unwrap();
    let sec_policy = CapabilityPolicy {
        can_approve_effects: true,
        can_excise_actors: true,
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("security-agent", &sec_agent_key.public_key_b64, sec_policy);

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    let prep_edit = rpc_call(
        &daemon,
        "ket_land",
        &json!({
            "actorId": "coding-agent",
            "symbol": "f",
            "module": "m",
            "code": "export function f(): number { return 7; }",
            "prepareOnly": true,
        }),
    );
    let mut edit_patch: CausalPatch =
        serde_json::from_value(prep_edit["unsignedPatch"].clone()).unwrap();
    let edit_sig = sign_patch(&mut edit_patch, &coder_key).unwrap();
    let landed = rpc_call(
        &daemon,
        "ket_land",
        &json!({
            "actorId": "coding-agent",
            "symbol": "f",
            "module": "m",
            "code": "export function f(): number { return 7; }",
            "prepareOnly": false,
            "clientSignature": edit_sig,
        }),
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let patch_id = landed["patchId"].as_str().unwrap().to_string();

    let pv = rpc_call(
        &daemon,
        "ket_preview_create",
        &json!({
            "slug": "checkout-v2",
            "author": "coding-agent",
            "baseEnv": "prod",
            "patchIds": [patch_id],
        }),
    );
    assert_eq!(pv["ok"], true, "{pv}");

    let (self_apr_code, _) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "preview_approve",
            "slug": "checkout-v2",
            "approverId": "coding-agent",
        }),
    );
    assert_eq!(self_apr_code, 403);

    let (unpriv_code, _) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "preview_approve",
            "slug": "checkout-v2",
            "approverId": "security-agent",
        }),
    );
    assert_eq!(unpriv_code, 403);

    let (prep_apr_code, prep_apr) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "preview_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "targetEnv": "prod",
        }),
    );
    assert_eq!(prep_apr_code, 200, "{prep_apr}");
    let apr_payload = B64
        .decode(prep_apr["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        apr_payload,
        canonical_preview_approval_payload("checkout-v2", "release-agent")
    );

    let (missing_apr_sig, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "preview_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
        }),
    );
    assert_eq!(missing_apr_sig, 403);

    let wrong_sig = coder_key.sign_bytes(&apr_payload).unwrap();
    let (forged_apr, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "preview_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "approverSignature": wrong_sig,
        }),
    );
    assert_eq!(forged_apr, 403);

    let prom_payload = canonical_promote_payload("checkout-v2", "prod", "release-agent");
    let prom_sig = release_agent_key.sign_bytes(&prom_payload).unwrap();
    let (pre_apr_prom, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "promote_preview",
            "slug": "checkout-v2",
            "toEnv": "prod",
            "actorId": "release-agent",
            "signature": prom_sig,
        }),
    );
    assert_eq!(pre_apr_prom, 403);

    let valid_apr_sig = release_agent_key.sign_bytes(&apr_payload).unwrap();
    let (apr_ok, apr_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "preview_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "approverSignature": valid_apr_sig,
            "targetEnv": "prod",
        }),
    );
    assert_eq!(apr_ok, 200, "{apr_body}");
    assert_eq!(apr_body["ok"], true);

    let (prom_ok, prom_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "promote_preview",
            "slug": "checkout-v2",
            "toEnv": "prod",
            "actorId": "release-agent",
            "signature": prom_sig,
        }),
    );
    assert_eq!(prom_ok, 200, "{prom_body}");
    assert_eq!(prom_body["ok"], true);
    assert_eq!(prom_body["target"]["frontierLabel"], "prod@F1");

    let net_code = "export function g(): number { void fetch('https://example.invalid'); return 11; }";
    let (prep_cos_code, prep_cos) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "effect_cosign",
            "actorId": "coding-agent",
            "cosignerId": "security-agent",
            "symbol": "g",
            "module": "m",
            "targetEnv": "dev",
            "code": net_code,
        }),
    );
    assert_eq!(prep_cos_code, 200, "{prep_cos}");
    let mut net_patch: CausalPatch =
        serde_json::from_value(prep_cos["unsignedPatch"].clone()).unwrap();
    let mut net_auth: LandingAuthorization =
        serde_json::from_value(prep_cos["authorization"].clone()).unwrap();
    let author_sig = sign_patch(&mut net_patch, &coder_key).unwrap();
    let cosigner_sig = sign_landing_approval(&mut net_auth, &sec_agent_key).unwrap();

    let (missing_cosig, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "land_cosigned",
            "actorId": "coding-agent",
            "cosignerId": "security-agent",
            "symbol": "g",
            "module": "m",
            "targetEnv": "dev",
            "code": net_code,
            "clientSignature": author_sig,
        }),
    );
    assert_eq!(missing_cosig, 403);

    let (cos_ok, cos_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "land_cosigned",
            "actorId": "coding-agent",
            "cosignerId": "security-agent",
            "symbol": "g",
            "module": "m",
            "targetEnv": "dev",
            "code": net_code,
            "clientSignature": author_sig,
            "cosignature": cosigner_sig,
        }),
    );
    assert_eq!(cos_ok, 200, "{cos_body}");
    assert_eq!(cos_body["ok"], true);

    let (taint_ok, taint_body) = ui_post(
        &daemon,
        "/api/ui/taint-preview",
        &json!({ "actorId": "coding-agent" }),
    );
    assert_eq!(taint_ok, 200, "{taint_body}");
    assert_eq!(taint_body["partition"]["malicious"].as_array().unwrap().len(), 2);

    let excise_payload = canonical_excise_payload("coding-agent", "security-agent");
    let excise_sig = sec_agent_key.sign_bytes(&excise_payload).unwrap();
    let (excise_unauth, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "excise_actor",
            "badActorId": "coding-agent",
            "requesterId": "release-agent",
            "signature": release_agent_key.sign_bytes(&canonical_excise_payload("coding-agent", "release-agent")).unwrap(),
        }),
    );
    assert_eq!(excise_unauth, 403);

    let (excise_ok, excise_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "excise_actor",
            "badActorId": "coding-agent",
            "requesterId": "security-agent",
            "signature": excise_sig,
        }),
    );
    assert_eq!(excise_ok, 200, "{excise_body}");
    assert_eq!(excise_body["ok"], true);
    assert_eq!(excise_body["excisedCount"], 2);
}
