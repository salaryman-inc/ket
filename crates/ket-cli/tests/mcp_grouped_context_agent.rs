//! End-to-end zero-trust `ket_agent::AgentClient` + `AgentSigner` test for Issue #300:
//! grouped multi-symbol `ket_read` signing, snapshot-pinned stale cursor handling, and
//! atomic `changes` `ket_check` / `ket_land` including invalid edit and stale base rejections.

use ket_agent::{AgentClient, AgentSigner};
use ket_crypto::{sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn agent_client_grouped_read_signs_tracks_and_lands_atomic_changes_with_fail_closed_errors() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/orders.ts"),
        "import { computeTax } from './pricing';\n\
         export function orderTotal(amount: number): number {\n\
           return amount + computeTax(amount);\n\
         }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        let mut res = ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap();
        let tax_requires_two = graph
            .find_by_module_and_name("src__pricing", "computeTax")
            .is_some_and(|n| {
                n.contract.signature.contains("rate:")
                    && !n.contract.signature.contains("rate?:")
                    && !n.contract.signature.contains("= 0.08")
            });
        if tax_requires_two {
            if let Some(order) = graph.find_by_module_and_name("src__orders", "orderTotal") {
                if order.body.contains("computeTax(amount)") {
                    res.ok = false;
                    res.type_errors
                        .push("TS2554: Expected 2 arguments, but got 1".into());
                }
            }
        }
        res
    })));

    let ca = ActorKeyPair::generate("ca").unwrap();
    ws.add_trusted_ca(&ca);
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let now = now_unix();
    let make_cert = |kp: &ActorKeyPair, id: &str| {
        sign_cert(
            &ca,
            ShortLivedCert {
                cert_id: id.to_string(),
                actor_id: kp.actor_id.clone(),
                issuer_id: ca.actor_id.clone(),
                not_before: now - 10,
                not_after: now + 3600,
                allowed_nodes: vec!["*".to_string()],
                subject_public_key_b64: kp.public_key_b64.clone(),
                scope: Some(CertScope::default()),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap()
    };
    let alice_cert = make_cert(&alice, "cert-alice-agent-300");
    let bob_cert = make_cert(&bob, "cert-bob-agent-300");

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_auth(shared.clone(), 0, None).unwrap();

    let connect = |kp: ActorKeyPair, cert: ShortLivedCert| {
        let signer = AgentSigner::new(kp, cert).unwrap();
        let mut client = AgentClient::new(&daemon.addr, daemon.token(), signer, |_| {}).unwrap();
        client
            .request(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "agent-300", "version": "0.2.0" }
                }
            }))
            .unwrap();
        client
            .request(json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .unwrap();
        client
    };

    let call = |client: &mut AgentClient, id: u64, name: &str, args: Value| -> (Value, bool) {
        let resp = client
            .request(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
            .unwrap();
        let is_err = !resp["error"].is_null() || resp["result"]["isError"] == true;
        let body = resp["result"]["content"][0]["text"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or_else(|| json!({ "ok": false, "raw": resp }));
        (body, is_err)
    };

    let mut alice_client = connect(alice, alice_cert);
    let mut bob_client = connect(bob, bob_cert);

    let tools_resp = alice_client
        .request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    let read_tool = tools.iter().find(|t| t["name"] == "ket_read").unwrap();
    let read_props = read_tool["inputSchema"]["properties"].as_object().unwrap();
    for expected in [
        "symbols",
        "nodeIds",
        "depth",
        "direction",
        "codeMode",
        "limit",
        "maxBytes",
        "cursor",
        "pinSnapshot",
    ] {
        assert!(read_props.contains_key(expected), "missing {expected}");
    }
    assert!(!read_props.contains_key("readSignature"));

    let (page1, err1) = call(
        &mut alice_client,
        3,
        "ket_read",
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "callees",
            "limit": 1
        }),
    );
    assert!(!err1 && page1["ok"] == true, "{page1}");
    assert_eq!(page1["readTracked"], true);
    assert_eq!(page1["frontier"], "F0");
    let cursor_f0 = page1["nextCursor"].as_str().unwrap().to_string();

    let (page2, err2) = call(
        &mut alice_client,
        4,
        "ket_read",
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "callees",
            "limit": 4,
            "cursor": cursor_f0
        }),
    );
    assert!(!err2 && page2["ok"] == true, "{page2}");
    assert_eq!(page2["readTracked"], true);
    assert_eq!(page2["frontier"], "F0");

    let (invalid_check, invalid_check_err) = call(
        &mut alice_client,
        5,
        "ket_check",
        json!({
            "changes": [
                {
                    "symbol": "src__pricing::computeTax",
                    "code": "export function computeTax(amount: number, rate: number): number { return Math.floor(amount * rate); }"
                },
                {
                    "symbol": "src__orders::orderTotal",
                    "code": "export function orderTotal(amount: number): number { return amount + computeTax(amount) + 5; }"
                }
            ]
        }),
    );
    assert!(
        invalid_check_err || invalid_check["ok"] != true,
        "{invalid_check}"
    );

    let (bob_land, bob_err) = call(
        &mut bob_client,
        2,
        "ket_land",
        json!({
            "symbol": "src__pricing::computeTax",
            "intent": "Bob extends computeTax contract with optional rate parameter",
            "code": "export function computeTax(amount: number, rate?: number): number { return Math.floor(amount * (rate ?? 0.08)); }"
        }),
    );
    assert!(!bob_err && bob_land["status"] == "collapsed", "{bob_land}");

    let (stale_cursor, _) = call(
        &mut alice_client,
        6,
        "ket_read",
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "callees",
            "limit": 4,
            "cursor": cursor_f0
        }),
    );
    assert_eq!(stale_cursor["ok"], false, "{stale_cursor}");
    assert_eq!(stale_cursor["status"], "stale_cursor");

    let (stale_land, _) = call(
        &mut alice_client,
        7,
        "ket_land",
        json!({
            "intent": "Alice attempts edit against stale F0 read assumptions",
            "changes": [
                {
                    "symbol": "src__orders::orderTotal",
                    "code": "export function orderTotal(amount: number): number { return amount + computeTax(amount) + 1; }"
                }
            ]
        }),
    );
    assert_eq!(
        stale_land["status"], "held",
        "stale read assumption from grouped AgentClient read must hold with causal conflict: {stale_land}"
    );
    assert!(
        !stale_land["activeCausalConflicts"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{stale_land}"
    );
    shared.lock().unwrap().repo.pending_patches.clear();
    shared.lock().unwrap().repo.active_causal_conflicts.clear();

    let (fresh, fresh_err) = call(
        &mut alice_client,
        8,
        "ket_read",
        json!({
            "symbols": ["src__pricing::computeTax", "src__orders::orderTotal"]
        }),
    );
    assert!(!fresh_err && fresh["ok"] == true, "{fresh}");
    assert_eq!(fresh["frontier"], "F1");

    let valid_batch = json!({
        "baseFrontier": "F1",
        "intent": "Align orderTotal with computeTax(amount, rate) atomically",
        "changes": [
            {
                "symbol": "src__pricing::computeTax",
                "code": "export function computeTax(amount: number, rate: number): number { return Math.floor(amount * rate) + 1; }"
            },
            {
                "symbol": "src__orders::orderTotal",
                "code": "export function orderTotal(amount: number): number { return amount + computeTax(amount, 0.09); }"
            }
        ]
    });
    let (ok_check, ok_check_err) = call(&mut alice_client, 9, "ket_check", valid_batch.clone());
    assert!(!ok_check_err && ok_check["ok"] == true, "{ok_check}");
    let (ok_land, ok_land_err) = call(&mut alice_client, 10, "ket_land", valid_batch);
    assert!(
        !ok_land_err && ok_land["status"] == "collapsed",
        "{ok_land}"
    );

    daemon.stop();
}
