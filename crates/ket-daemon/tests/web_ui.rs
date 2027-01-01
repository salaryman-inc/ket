use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, LandingAuthorization};
use ket_crypto::{sign_landing_approval, sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    canonical_proposal_approval_payload, canonical_rpc_action_payload, generate_action_nonce,
    sign_read_args, KetHttpDaemon, KetWorkspaceServer, McpProfile,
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

fn signed_rpc_call(daemon: &KetHttpDaemon, name: &str, mut args: Value, key: &ActorKeyPair) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = rpc_call(daemon, name, &args);
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(key.sign_bytes(&payload).unwrap());
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    rpc_call(daemon, name, &args)
}

#[test]
fn web_ui_serves_offline_html_and_live_state_with_sse_updates() {
    let (_dir, mut ws) = oxc_workspace();
    let agent_a = ActorKeyPair::generate("agent-a").unwrap();
    ws.register_public_key_agent("agent-a", &agent_a.public_key_b64, CapabilityPolicy::default());
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    let assert_strict_ui_headers = |resp: &ureq::http::Response<ureq::Body>, path: &str| {
        let csp = resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("missing Content-Security-Policy on {path}"));
        assert!(csp.contains("default-src 'self'"), "{path}: {csp}");
        assert!(csp.contains("script-src 'self'"), "{path}: {csp}");
        assert!(csp.contains("style-src 'self'"), "{path}: {csp}");
        assert!(csp.contains("object-src 'none'"), "{path}: {csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{path}: {csp}");
        assert!(
            !csp.contains("unsafe-inline"),
            "{path}: CSP must not allow unsafe-inline: {csp}"
        );
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "{path}"
        );
        assert_eq!(
            resp.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "{path}"
        );
    };

    let mut html_resp = agent().get(format!("{}/", daemon.addr)).call().unwrap();
    assert_eq!(html_resp.status().as_u16(), 200);
    assert_strict_ui_headers(&html_resp, "/");
    let content_type = html_resp.headers()["content-type"].to_str().unwrap();
    assert!(content_type.contains("text/html"), "{content_type}");
    let html = html_resp.body_mut().read_to_string().unwrap();
    assert!(
        html.contains(r#"<link rel="stylesheet" href="/ui/style.css">"#),
        "missing stylesheet link"
    );
    assert!(
        html.contains(r#"<script src="/ui/app.js" defer></script>"#),
        "missing external script link"
    );
    assert!(
        !html.contains("<style>") && !html.contains("<script>"),
        "HTML must not rely on inline styles or scripts under strict CSP"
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

    let mut css_resp = agent()
        .get(format!("{}/ui/style.css", daemon.addr))
        .call()
        .unwrap();
    assert_eq!(css_resp.status().as_u16(), 200);
    assert_strict_ui_headers(&css_resp, "/ui/style.css");
    assert!(
        css_resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("text/css")
    );
    let css = css_resp.body_mut().read_to_string().unwrap();
    assert!(css.contains(".topbar"), "missing stylesheet rules");

    let mut js_resp = agent()
        .get(format!("{}/ui/app.js", daemon.addr))
        .call()
        .unwrap();
    assert_eq!(js_resp.status().as_u16(), 200);
    assert_strict_ui_headers(&js_resp, "/ui/app.js");
    assert!(
        js_resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    let js = js_resp.body_mut().read_to_string().unwrap();
    assert!(js.contains("/events"), "missing SSE stream wiring");
    assert!(js.contains("/api/ui/state"), "missing UI state wiring");
    assert!(
        js.contains("/api/ui/prepare-resolve"),
        "missing superposition collapse prepare endpoint"
    );
    assert!(
        js.contains("/api/ui/submit-signed"),
        "missing zero-trust signed submit endpoint"
    );
    assert!(
        !js.contains("style=\""),
        "app.js must not emit inline style attributes under strict style-src 'self'"
    );

    for path in ["/", "/ui/app.js", "/ui/style.css"] {
        let head_resp = agent().head(format!("{}{path}", daemon.addr)).call().unwrap();
        assert_eq!(head_resp.status().as_u16(), 200, "HEAD {path}");
        assert_strict_ui_headers(&head_resp, path);

        let post_resp = agent()
            .post(format!("{}{path}", daemon.addr))
            .send_empty()
            .unwrap();
        assert_eq!(post_resp.status().as_u16(), 401, "POST {path}");
    }

    for path in [
        "/api/ui/state",
        "/api/ui/superpositions",
        "/api/ui/story/goal-ui-1",
        "/api/snapshot",
        "/events",
        "/mcp",
    ] {
        let unauth = agent()
            .get(format!("{}{path}", daemon.addr))
            .call()
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401, "GET {path}");
    }
    for path in [
        "/rpc",
        "/mcp",
        "/api/ui/check",
        "/api/ui/taint-preview",
        "/api/ui/prepare-resolve",
        "/api/ui/prepare-approve",
        "/api/ui/submit-signed",
    ] {
        let unauth = agent()
            .post(format!("{}{path}", daemon.addr))
            .send_json(json!({}))
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401, "POST {path}");
    }

    assert_eq!(
        agent()
            .get(format!("{}/", daemon.addr))
            .header("Host", "rebind.attacker.example:8080")
            .call()
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        agent()
            .get(format!("{}/ui/app.js", daemon.addr))
            .header("Origin", "https://evil.example")
            .call()
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        agent()
            .get(format!("{}/api/ui/state", daemon.addr))
            .header("Authorization", format!("Bearer {}", daemon.token()))
            .header("Host", "rebind.attacker.example:8080")
            .call()
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    let mut sse = open_sse(&daemon);
    assert!(next_sse(&mut sse).contains("event: stream.connected"));

    let land = signed_rpc_call(
        &daemon,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "f",
            "module": "m",
            "goalId": "goal-ui-1",
            "intent": "Return 42 from f",
            "code": "export function f(): number { return 42; }"
        }),
        &agent_a,
    );
    assert_eq!(land["status"], "collapsed");
    let ev = next_sse(&mut sse);
    assert!(
        ev.contains("event: frontier.advanced")
            && ev.contains(r#""frontier":"F1""#)
            && ev.contains(r#""actorId":"agent-a""#)
            && ev.contains(r#""goalId":"goal-ui-1""#),
        "{ev}"
    );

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
    let agent_a = ActorKeyPair::generate("agent-a").unwrap();
    let agent_b = ActorKeyPair::generate("agent-b").unwrap();
    ws.register_public_key_agent("agent-a", &agent_a.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("agent-b", &agent_b.public_key_b64, CapabilityPolicy::default());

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
    assert!(next_sse(&mut sse).contains("event: stream.connected"));

    let _ = rpc_call(
        &daemon,
        "ket_read",
        &sign_read_args(&agent_a, json!({"symbol": "f"}), None).unwrap(),
    );
    let _ = rpc_call(
        &daemon,
        "ket_read",
        &sign_read_args(&agent_b, json!({"symbol": "f"}), None).unwrap(),
    );
    assert_eq!(
        signed_rpc_call(
            &daemon,
            "ket_land",
            json!({
                "actorId": "agent-a",
                "symbol": "f",
                "module": "m",
                "intent": "Variant A",
                "code": "export function f(): number { return 1; }"
            }),
            &agent_a,
        )["status"],
        "collapsed"
    );
    let f1_ev = next_sse(&mut sse);
    assert!(
        f1_ev.contains("event: frontier.advanced") && f1_ev.contains(r#""frontier":"F1""#),
        "{f1_ev}"
    );
    let fin_ev = next_sse(&mut sse);
    assert!(fin_ev.contains("event: finality.settled"), "{fin_ev}");

    assert_eq!(
        signed_rpc_call(
            &daemon,
            "ket_land",
            json!({
                "actorId": "agent-b",
                "symbol": "f",
                "module": "m",
                "intent": "Variant B",
                "code": "export function f(): number { return 2; }"
            }),
            &agent_b,
        )["status"],
        "superposition"
    );
    let sup_ev = next_sse(&mut sse);
    assert!(sup_ev.contains("event: superposition.opened"), "{sup_ev}");

    let sups: Value = agent()
        .get(format!("{}/api/ui/superpositions", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(sups["superpositions"].as_array().unwrap().len(), 1);
    let active = &sups["superpositions"][0];
    assert_eq!(active["ownerActorId"], "agent-b");
    assert_eq!(active["canSelfResolve"], true);
    assert_eq!(active["attemptCount"], 0);
    assert_eq!(active["escalated"], false);
    assert!(active["createdAt"].is_u64());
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
        ev.contains("event: frontier.advanced") && ev.contains(r#""frontier":"F2""#)
    });
    assert!(resolved_ev.contains(r#""frontier":"F2""#), "{resolved_ev}");
}

#[test]
fn end_to_end_signed_prod_proposal_approval_effect_cosign_and_excision_by_authorized_agents() {
    let (_dir, mut ws) = oxc_workspace();
    ws.set_track_require_approval("prod", true).unwrap();

    let coder_key = ActorKeyPair::generate("coding-agent").unwrap();
    ws.register_public_key_agent(
        "coding-agent",
        &coder_key.public_key_b64,
        CapabilityPolicy::default(),
    );

    let release_agent_key = ActorKeyPair::generate("release-agent").unwrap();
    let release_policy = CapabilityPolicy {
        can_approve_proposals: true,
        can_approve_tracks: vec!["prod".to_string()],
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

    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();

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

    let pv = signed_rpc_call(
        &daemon,
        "ket_proposal_create",
        json!({
            "slug": "checkout-v2",
            "author": "coding-agent",
            "baseTrack": "prod",
            "patchIds": [patch_id],
        }),
        &coder_key,
    );
    assert_eq!(pv["ok"], true, "{pv}");

    let (self_apr_code, _) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "proposal_approve",
            "slug": "checkout-v2",
            "approverId": "coding-agent",
        }),
    );
    assert_eq!(self_apr_code, 403);

    let (unpriv_code, _) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "proposal_approve",
            "slug": "checkout-v2",
            "approverId": "security-agent",
        }),
    );
    assert_eq!(unpriv_code, 403);

    let (prep_apr_code, prep_apr) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "proposal_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "targetTrack": "prod",
        }),
    );
    assert_eq!(prep_apr_code, 200, "{prep_apr}");
    let apr_payload = B64
        .decode(prep_apr["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        apr_payload,
        canonical_proposal_approval_payload(
            prep_apr["workspaceId"].as_str().unwrap(),
            "checkout-v2",
            "prod",
            prep_apr["baseFrontier"].as_str().unwrap(),
            prep_apr["patchIdsDigest"].as_str().unwrap(),
            "release-agent",
            None,
            prep_apr["nonce"].as_str().unwrap(),
            prep_apr["timestamp"].as_u64().unwrap(),
        )
        .unwrap()
    );

    let (missing_apr_sig, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "proposal_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "nonce": prep_apr["nonce"],
            "timestamp": prep_apr["timestamp"],
        }),
    );
    assert_eq!(missing_apr_sig, 403);

    let wrong_sig = coder_key.sign_bytes(&apr_payload).unwrap();
    let (forged_apr, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "proposal_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "approverSignature": wrong_sig,
            "nonce": prep_apr["nonce"],
            "timestamp": prep_apr["timestamp"],
        }),
    );
    assert_eq!(forged_apr, 403);

    let (prep_int_code, prep_int) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "integrate_proposal",
            "slug": "checkout-v2",
            "toTrack": "prod",
            "actorId": "release-agent",
        }),
    );
    assert_eq!(prep_int_code, 200, "{prep_int}");
    let int_payload = B64
        .decode(prep_int["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    let int_sig = release_agent_key.sign_bytes(&int_payload).unwrap();
    let (pre_apr_int, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "integrate_proposal",
            "slug": "checkout-v2",
            "toTrack": "prod",
            "actorId": "release-agent",
            "signature": int_sig,
            "nonce": prep_int["nonce"],
            "timestamp": prep_int["timestamp"],
        }),
    );
    assert_eq!(pre_apr_int, 403);

    let valid_apr_sig = release_agent_key.sign_bytes(&apr_payload).unwrap();
    let (apr_ok, apr_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "proposal_approve",
            "slug": "checkout-v2",
            "approverId": "release-agent",
            "approverSignature": valid_apr_sig,
            "targetTrack": "prod",
            "nonce": prep_apr["nonce"],
            "timestamp": prep_apr["timestamp"],
        }),
    );
    assert_eq!(apr_ok, 200, "{apr_body}");
    assert_eq!(apr_body["ok"], true);

    let (prep_second_int_code, prep_second_int) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "integrate_proposal",
            "slug": "checkout-v2",
            "toTrack": "prod",
            "actorId": "release-agent",
        }),
    );
    assert_eq!(prep_second_int_code, 404, "{prep_second_int}");
    assert_eq!(
        shared.lock().unwrap().tracks.tracks["prod"].frontier_label(),
        "prod@F1"
    );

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
            "targetTrack": "dev",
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
            "targetTrack": "dev",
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
            "targetTrack": "dev",
            "code": net_code,
            "clientSignature": author_sig,
            "cosignature": cosigner_sig,
        }),
    );
    assert_eq!(cos_ok, 200, "{cos_body}");
    assert_eq!(cos_body["ok"], true);

    let path = "/api/ui/taint-preview";
    let mut preview = json!({"actorId":"coding-agent","requesterId":"security-agent"});
    assert_eq!(ui_post(&daemon, path, &preview).0, 403);
    preview["prepareOnly"] = json!(true);
    let (_, prep) = ui_post(&daemon, path, &preview);
    preview["prepareOnly"] = json!(false);
    preview["nonce"] = prep["nonce"].clone();
    preview["timestamp"] = prep["timestamp"].clone();
    preview["signature"] = json!(sec_agent_key
        .sign_bytes(
            &B64.decode(prep["canonicalPayloadB64"].as_str().unwrap())
                .unwrap()
        )
        .unwrap());
    let (taint_ok, taint_body) = ui_post(&daemon, path, &preview);
    assert_eq!(taint_ok, 200, "{taint_body}");
    assert_eq!(taint_body["malicious"].as_array().unwrap().len(), 2);
    assert_eq!(ui_post(&daemon, path, &preview).0, 403);

    let (prep_ex_code, prep_ex) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "excise_actor",
            "badActorId": "coding-agent",
            "requesterId": "security-agent",
        }),
    );
    assert_eq!(prep_ex_code, 200, "{prep_ex}");
    let excise_sig = sec_agent_key
        .sign_bytes(&B64.decode(prep_ex["canonicalPayloadB64"].as_str().unwrap()).unwrap())
        .unwrap();
    let unauth_nonce = generate_action_nonce().unwrap();
    let unauth_ts = prep_ex["timestamp"].as_u64().unwrap();
    let (excise_unauth, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "excise_actor",
            "badActorId": "coding-agent",
            "requesterId": "release-agent",
            "nonce": unauth_nonce,
            "timestamp": unauth_ts,
            "signature": release_agent_key.sign_bytes(&canonical_rpc_action_payload(
                "ket_excise_actor",
                prep_ex["workspaceId"].as_str().unwrap(),
                prep_ex["frontier"].as_str().unwrap(),
                "release-agent",
                &json!({"actorId": "coding-agent"}),
                &unauth_nonce,
                unauth_ts,
            ).unwrap()).unwrap(),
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
            "nonce": prep_ex["nonce"],
            "timestamp": prep_ex["timestamp"],
        }),
    );
    assert_eq!(excise_ok, 200, "{excise_body}");
    assert_eq!(excise_body["ok"], true);
    assert_eq!(excise_body["excisedCount"], 2);
}

#[test]
fn web_ui_proposal_approval_binds_target_track_and_prevents_staging_to_prod_integration() {
    let (_dir, mut ws) = oxc_workspace();
    ws.set_track_require_approval("prod", true).unwrap();

    let coder = ActorKeyPair::generate("coder-ui").unwrap();
    ws.register_public_key_agent("coder-ui", &coder.public_key_b64, CapabilityPolicy::default());

    let staging_approver = ActorKeyPair::generate("staging-approver").unwrap();
    ws.register_public_key_agent(
        "staging-approver",
        &staging_approver.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["staging".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let prod_integrator = ActorKeyPair::generate("prod-integrator").unwrap();
    ws.register_public_key_agent(
        "prod-integrator",
        &prod_integrator.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".to_string(), "staging".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    let prep_edit = rpc_call(
        &daemon,
        "ket_land",
        &json!({
            "actorId": "coder-ui",
            "symbol": "f",
            "module": "m",
            "code": "export function f(): number { return 12; }",
            "prepareOnly": true,
        }),
    );
    let mut patch: CausalPatch =
        serde_json::from_value(prep_edit["unsignedPatch"].clone()).unwrap();
    let edit_sig = sign_patch(&mut patch, &coder).unwrap();
    let landed = rpc_call(
        &daemon,
        "ket_land",
        &json!({
            "actorId": "coder-ui",
            "symbol": "f",
            "module": "m",
            "code": "export function f(): number { return 12; }",
            "prepareOnly": false,
            "clientSignature": edit_sig,
        }),
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let pid = landed["patchId"].as_str().unwrap().to_string();

    let pv = signed_rpc_call(
        &daemon,
        "ket_proposal_create",
        json!({
            "slug": "track-bound-ui",
            "actorId": "coder-ui",
            "baseTrack": "prod",
            "patchIds": [pid],
        }),
        &coder,
    );
    assert_eq!(pv["ok"], true, "{pv}");

    let (stale_code, stale) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "proposal_approve",
            "slug": "track-bound-ui",
            "approverId": "staging-approver",
            "targetTrack": "staging",
            "expectedRevision": 2,
        }),
    );
    assert_eq!(stale_code, 400, "{stale}");
    assert_eq!(stale["status"], "bad_request");
    assert!(stale["reason"].as_str().unwrap().contains("Stale proposal revision"));

    let (prep_staging_code, prep_staging) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "proposal_approve",
            "slug": "track-bound-ui",
            "approverId": "staging-approver",
            "targetTrack": "staging",
        }),
    );
    assert_eq!(prep_staging_code, 200, "{prep_staging}");
    assert_eq!(prep_staging["targetTrack"], "staging");

    let staging_payload = B64
        .decode(prep_staging["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    let staging_sig = staging_approver.sign_bytes(&staging_payload).unwrap();

    let (wrong_track_submit, _) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "proposal_approve",
            "slug": "track-bound-ui",
            "approverId": "staging-approver",
            "approverSignature": staging_sig,
            "targetTrack": "prod",
            "nonce": prep_staging["nonce"],
            "timestamp": prep_staging["timestamp"],
        }),
    );
    assert_eq!(wrong_track_submit, 403);

    let (ok_staging_submit, ok_staging_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "proposal_approve",
            "slug": "track-bound-ui",
            "approverId": "staging-approver",
            "approverSignature": staging_sig,
            "targetTrack": "staging",
            "nonce": prep_staging["nonce"],
            "timestamp": prep_staging["timestamp"],
        }),
    );
    assert_eq!(ok_staging_submit, 200, "{ok_staging_body}");

    let (prep_int_code, prep_int) = ui_post(
        &daemon,
        "/api/ui/prepare-approve",
        &json!({
            "kind": "integrate_proposal",
            "slug": "track-bound-ui",
            "toTrack": "prod",
            "actorId": "prod-integrator",
        }),
    );
    assert_eq!(prep_int_code, 200, "{prep_int}");
    let int_sig = prod_integrator
        .sign_bytes(
            &B64.decode(prep_int["canonicalPayloadB64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
    let (blocked_prod, blocked_body) = ui_post(
        &daemon,
        "/api/ui/submit-signed",
        &json!({
            "kind": "integrate_proposal",
            "slug": "track-bound-ui",
            "toTrack": "prod",
            "actorId": "prod-integrator",
            "signature": int_sig,
            "nonce": prep_int["nonce"],
            "timestamp": prep_int["timestamp"],
        }),
    );
    assert_eq!(
        blocked_prod, 403,
        "staging approval must not allow prod integration: {blocked_body}"
    );
}

#[path = "web_ui/media.rs"]
mod media;

#[path = "web_ui/resource_summaries.rs"]
mod resource_summaries;
