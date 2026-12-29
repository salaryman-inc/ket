//! Integration tests for Issue #300: bounded multi-symbol and dependency-expanded
//! `ket_read` at one consistent Frontier, snapshot-pinned stale-safe pagination across
//! `ket_read` and `ket_search`, per-item permissions and confidentiality preservation,
//! equivalent causal read assumptions under concurrent edits, and grouped read through
//! atomic `changes` `ket_check` / `ket_land` including invalid and stale failures.

use ket_core::{
    ConfidentialityMode, SecretValueKind, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::{
    canonical_read_payload, sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
};
use ket_daemon::{sign_read_args, KetHttpDaemon, KetWorkspaceServer, McpProfile, SetSecretRequest};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

fn attach_arity_aware_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        let mut res = ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap();
        let tax_requires_two = graph
            .find_by_module_and_name("src__pricing", "computeTax")
            .is_some_and(|n| n.contract.signature.contains("rate:"));
        if tax_requires_two {
            if let Some(order) = graph.find_by_module_and_name("src__orders", "orderTotal") {
                if order.body.contains("computeTax(amount)") {
                    res.ok = false;
                    res.type_errors
                        .push("TS2554: Expected 2 arguments, but got 1 in src/orders.ts".into());
                }
            }
        }
        res
    })));
}

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    if prepared["ok"] != true {
        return prepared;
    }
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

fn write_multi_module_fixture(root: &std::path::Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("src/types.ts"),
        "export type Currency = 'USD' | 'EUR';\n",
    )
    .unwrap();
    fs::write(
        root.join("src/pricing.ts"),
        "import type { Currency } from './types';\n\
         export function formatMoney(amount: number, currency: Currency): string {\n\
           return `${currency}:${amount}`;\n\
         }\n\
         export function computeTax(amount: number): number {\n\
           return Math.floor(amount * 0.08);\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/orders.ts"),
        "import type { Currency } from './types';\n\
         import { computeTax, formatMoney } from './pricing';\n\
         export function orderTotal(amount: number, currency: Currency): string {\n\
           return formatMoney(amount + computeTax(amount), currency);\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/billing.ts"),
        "import type { Currency } from './types';\n\
         import { orderTotal } from './orders';\n\
         export function renderInvoice(amount: number, currency: Currency): string {\n\
           return `INV:${orderTotal(amount, currency)}`;\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/orders.test.ts"),
        "import { orderTotal } from '../src/orders';\n\
         test('orderTotal', () => { expect(orderTotal(100, 'USD')).toBe('USD:108'); });\n",
    )
    .unwrap();
}

#[test]
fn grouped_ket_read_supports_explicit_lists_bounded_expansion_contracts_callers_verification_and_truncation(
) {
    let root = tempfile::tempdir().unwrap();
    write_multi_module_fixture(root.path());

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let order_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__orders", "orderTotal")
        .unwrap()
        .id
        .clone();
    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__pricing", "computeTax")
        .unwrap()
        .id
        .clone();

    ws.repo.registered_witnesses.register(Witness {
        id: "w_order_total".to_string(),
        description: "orderTotal includes computed tax".to_string(),
        code: "assert(true)".to_string(),
        target_nodes: vec![order_id.clone()],
    });

    let grouped_ab = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["src__orders::orderTotal", "src__pricing::computeTax"]
            }),
        )
        .unwrap();
    let grouped_ba = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["src__pricing::computeTax", "src__orders::orderTotal"]
            }),
        )
        .unwrap();
    assert_eq!(grouped_ab["ok"], true, "{grouped_ab}");
    assert_eq!(grouped_ab["view"], "group");
    assert_eq!(grouped_ab["frontier"], "F0");
    assert_eq!(grouped_ab["baseFrontier"], "F0");
    assert_eq!(grouped_ab["merkleRoot"].as_str().unwrap().len(), 128);
    assert_eq!(grouped_ab["items"], grouped_ba["items"]);
    assert_eq!(grouped_ab["count"], 2);
    assert_eq!(grouped_ab["totalMatching"], 2);
    assert_eq!(grouped_ab["truncated"], false);
    assert!(grouped_ab["nextCursor"].is_null());

    let item_syms: Vec<&str> = grouped_ab["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["symbol"].as_str().unwrap())
        .collect();
    assert_eq!(
        item_syms,
        vec!["src__orders::orderTotal", "src__pricing::computeTax"]
    );

    let callers = grouped_ab["callers"].as_array().unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c["symbol"] == "src__billing::renderInvoice"),
        "expected caller renderInvoice in grouped context: {grouped_ab}"
    );
    let contracts = grouped_ab["contracts"].as_array().unwrap();
    assert!(
        contracts
            .iter()
            .any(|c| c["symbol"] == "src__pricing::formatMoney"),
        "expected referenced callee contract formatMoney: {grouped_ab}"
    );
    let witness_ids = grouped_ab["verification"]["witnessIds"].as_array().unwrap();
    assert!(witness_ids.iter().any(|w| w == "w_order_total"));
    assert!(
        witness_ids
            .iter()
            .any(|w| w.as_str().unwrap().contains("orders.test.ts")),
        "expected discovered test suite witness: {grouped_ab}"
    );

    let by_node_ids = ws
        .call_tool("ket_read", &json!({ "nodeIds": [order_id, tax_id] }))
        .unwrap();
    assert_eq!(by_node_ids["items"], grouped_ab["items"]);

    let outgoing_only = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "src__orders::orderTotal",
                "depth": 1,
                "direction": "callees"
            }),
        )
        .unwrap();
    let outgoing_syms: Vec<&str> = outgoing_only["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["symbol"].as_str().unwrap())
        .collect();
    assert_eq!(outgoing_syms[0], "src__orders::orderTotal");
    assert!(outgoing_syms.contains(&"src__pricing::computeTax"));
    assert!(outgoing_syms.contains(&"src__pricing::formatMoney"));
    assert!(!outgoing_syms.contains(&"src__billing::renderInvoice"));

    let incoming_only = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "src__orders::orderTotal",
                "depth": 1,
                "direction": "callers"
            }),
        )
        .unwrap();
    let incoming_syms: Vec<&str> = incoming_only["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["symbol"].as_str().unwrap())
        .collect();
    assert_eq!(incoming_syms[0], "src__orders::orderTotal");
    assert!(incoming_syms.contains(&"src__billing::renderInvoice"));
    assert!(!incoming_syms.contains(&"src__pricing::computeTax"));

    let seeds_code_only = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "src__orders::orderTotal",
                "depth": 1,
                "direction": "both",
                "codeMode": "seeds"
            }),
        )
        .unwrap();
    for item in seeds_code_only["items"].as_array().unwrap() {
        if item["distance"] == 0 {
            assert!(item["code"].is_string(), "seed must include code: {item}");
        } else {
            assert!(
                item.get("code").is_none(),
                "expanded neighbor must omit code in codeMode=seeds: {item}"
            );
        }
    }

    let no_code = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["src__orders::orderTotal", "src__pricing::computeTax"],
                "codeMode": "none",
                "includeContext": false
            }),
        )
        .unwrap();
    assert!(no_code.get("contracts").is_none());
    assert!(no_code.get("callers").is_none());
    assert!(no_code.get("verification").is_none());
    for item in no_code["items"].as_array().unwrap() {
        assert!(item.get("code").is_none());
    }

    let mut collected_limit: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        pages += 1;
        let mut req = json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "both",
            "limit": 2
        });
        if let Some(ref c) = cursor {
            req["cursor"] = json!(c);
        }
        let page = ws.call_tool("ket_read", &req).unwrap();
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["frontier"], "F0");
        for item in page["items"].as_array().unwrap() {
            collected_limit.push(item["nodeId"].as_str().unwrap().to_string());
        }
        if page["truncated"] == true {
            assert_eq!(page["truncationReason"], "limit");
            cursor = page["nextCursor"].as_str().map(String::from);
            assert!(cursor.is_some());
        } else {
            assert!(page["nextCursor"].is_null());
            break;
        }
    }
    assert!(pages >= 2);
    let unique_limit: BTreeSet<String> = collected_limit.iter().cloned().collect();
    assert_eq!(collected_limit.len(), unique_limit.len());
    assert!(unique_limit.len() >= 4);

    let byte_capped = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "src__orders::orderTotal",
                "depth": 1,
                "direction": "both",
                "limit": 16,
                "maxBytes": 512
            }),
        )
        .unwrap();
    assert_eq!(byte_capped["ok"], true, "{byte_capped}");
    assert_eq!(byte_capped["truncated"], true, "{byte_capped}");
    assert_eq!(byte_capped["truncationReason"], "maxBytes");
    assert!(byte_capped["nextCursor"].is_string());
    assert_eq!(byte_capped["count"], 1);

    assert!(ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "src__orders::orderTotal", "depth": 4 })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_read",
            &json!({ "symbols": ["src__orders::orderTotal"], "maxBytes": 128 })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_read",
            &json!({ "symbols": ["src__orders::orderTotal"], "file": "src/orders.ts" })
        )
        .is_err());

    let f0 = ws.repo.frontier_id();
    let land1 = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "baseFrontier": f0,
            "intent": "Rate 9%",
            "code": "export function computeTax(amount: number): number { return Math.floor(amount * 0.09); }"
        }),
        &alice,
    );
    assert_eq!(land1["status"], "collapsed", "{land1}");
    let land2 = signed_land(
        &mut ws,
        json!({
            "actorId": "bob",
            "symbol": "src__pricing::computeTax",
            "baseFrontier": f0,
            "intent": "Rate 10%",
            "code": "export function computeTax(amount: number): number { return Math.floor(amount * 0.10); }"
        }),
        &bob,
    );
    assert_eq!(land2["status"], "superposition", "{land2}");

    let sup_group = ws
        .call_tool(
            "ket_read",
            &json!({ "symbols": ["src__pricing::computeTax", "src__orders::orderTotal"] }),
        )
        .unwrap();
    assert_eq!(sup_group["hasActiveSuperposition"], true, "{sup_group}");
    assert_eq!(
        sup_group["verification"]["activeSuperpositions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn grouped_ket_read_and_ket_search_pin_continuations_and_report_stale_cursors() {
    let root = tempfile::tempdir().unwrap();
    write_multi_module_fixture(root.path());

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let read_p1_args = sign_read_args(
        &bob,
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "both",
            "limit": 2
        }),
        None,
    )
    .unwrap();
    let read_p1 = ws.call_tool("ket_read", &read_p1_args).unwrap();
    assert_eq!(read_p1["ok"], true, "{read_p1}");
    assert_eq!(read_p1["frontier"], "F0");
    assert_eq!(read_p1["readTracked"], true);
    assert_eq!(read_p1["trackedCount"], 2);
    let read_cursor_f0 = read_p1["nextCursor"].as_str().unwrap().to_string();
    assert!(
        read_cursor_f0.starts_with("snap:v1:F0:"),
        "{read_cursor_f0}"
    );

    let search_p1 = ws
        .call_tool("ket_search", &json!({ "query": "amount", "limit": 2 }))
        .unwrap();
    assert_eq!(search_p1["ok"], true, "{search_p1}");
    assert_eq!(search_p1["frontier"], "F0");
    assert_eq!(search_p1["truncated"], true);
    let search_cursor_f0 = search_p1["nextCursor"].as_str().unwrap().to_string();
    assert!(
        search_cursor_f0.starts_with("snap:v1:F0:"),
        "{search_cursor_f0}"
    );

    let landed = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "intent": "Advance frontier to F1",
            "code": "export function computeTax(amount: number): number { return Math.floor(amount * 0.12); }"
        }),
        &alice,
    );
    assert_eq!(landed["status"], "collapsed", "{landed}");
    assert_eq!(landed["frontier"], "F1");

    let tracked_before_stale = ws.tracked_read_node_count("bob");
    let stale_read_args = sign_read_args(
        &bob,
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "both",
            "limit": 2,
            "cursor": read_cursor_f0
        }),
        None,
    )
    .unwrap();
    let stale_read = ws.call_tool("ket_read", &stale_read_args).unwrap();
    assert_eq!(stale_read["ok"], false, "{stale_read}");
    assert_eq!(stale_read["status"], "stale_cursor");
    assert_eq!(stale_read["staleCursor"], true);
    assert_eq!(stale_read["cursorFrontier"], "F0");
    assert_eq!(stale_read["currentFrontier"], "F1");
    assert_eq!(
        ws.tracked_read_node_count("bob"),
        tracked_before_stale,
        "stale cursor rejection must not record new tracked reads"
    );

    let stale_search = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "amount", "limit": 2, "cursor": search_cursor_f0 }),
        )
        .unwrap();
    assert_eq!(stale_search["ok"], false, "{stale_search}");
    assert_eq!(stale_search["status"], "stale_cursor");
    assert_eq!(stale_search["cursorFrontier"], "F0");
    assert_eq!(stale_search["currentFrontier"], "F1");

    let pinned_read_args = sign_read_args(
        &bob,
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "both",
            "limit": 4,
            "cursor": read_cursor_f0,
            "pinSnapshot": true
        }),
        None,
    )
    .unwrap();
    let pinned_read = ws.call_tool("ket_read", &pinned_read_args).unwrap();
    assert_eq!(pinned_read["ok"], true, "{pinned_read}");
    assert_eq!(pinned_read["frontier"], "F0");
    assert_eq!(pinned_read["currentFrontier"], "F1");
    assert_eq!(pinned_read["pinnedSnapshot"], true);
    assert_eq!(pinned_read["readTracked"], true);
    assert!(
        !pinned_read.to_string().contains("0.12"),
        "pinned snapshot F0 must not leak F1 code: {pinned_read}"
    );

    let pinned_search = ws
        .call_tool(
            "ket_search",
            &json!({
                "query": "amount",
                "limit": 2,
                "cursor": search_cursor_f0,
                "pinSnapshot": true
            }),
        )
        .unwrap();
    assert_eq!(pinned_search["ok"], true, "{pinned_search}");
    assert_eq!(pinned_search["frontier"], "F0");
    assert_eq!(pinned_search["currentFrontier"], "F1");
    assert_eq!(pinned_search["pinnedSnapshot"], true);

    assert!(ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "src__orders::orderTotal",
                "depth": 1,
                "direction": "callees",
                "limit": 2,
                "cursor": read_cursor_f0
            })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_search",
            &json!({ "query": "different", "limit": 2, "cursor": search_cursor_f0 })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "src__orders::orderTotal",
                "depth": 1,
                "cursor": "snap:v1:F0:nothex:nothex:0"
            })
        )
        .is_err());
}

fn setup_restricted_workspace(
    root: &std::path::Path,
) -> (KetWorkspaceServer, ActorKeyPair, ActorKeyPair, String) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/secret_margin.ts"),
        "export function secretMargin(amount: number): number {\n  return Math.floor(amount * 0.421337);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/orders.ts"),
        "import { computeTax } from './pricing';\n\
         import { secretMargin } from './secret_margin';\n\
         export function orderTotal(amount: number): number {\n\
           return amount + computeTax(amount) + secretMargin(amount);\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/internal_admin.ts"),
        "import { computeTax } from './pricing';\n\
         export function internalAudit(amount: number): number {\n\
           return computeTax(amount) + 999111;\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/opaque_vault.ts"),
        "export function vaultKernel(x: number): number {\n  return x * 888777;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/internal_admin.test.ts"),
        "import { computeTax } from '../src/pricing';\n\
         import { internalAudit } from '../src/internal_admin';\n\
         test('audit', () => { expect(internalAudit(100)).toBe(computeTax(100) + 999111); });\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();

    ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy {
            can_manage_scopes: true,
            allowed_secret_scopes: vec!["*".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_actor_encryption_key(&alice_enc, Some(&alice))
        .unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec![
                "src__pricing".to_string(),
                "src__orders".to_string(),
                "src__secret_margin".to_string(),
            ],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_module_confidentiality(
        "code/margin",
        "src__secret_margin",
        ConfidentialityMode::BodyOnly,
        Some(&alice),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    let opaque_rep = ws
        .set_module_confidentiality(
            "code/opaque-vault",
            "src__opaque_vault",
            ConfidentialityMode::OpaqueScope,
            Some(&alice),
            Some(&alice_enc),
            None,
        )
        .unwrap();
    let opaque_id = opaque_rep.encrypted_node_ids[0].clone();

    ws.set_secret(
        SetSecretRequest {
            key_name: "STRIPE_PROD_KEY".to_string(),
            env_name: "prod".to_string(),
            scope_id: "secrets/prod".to_string(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: b"sk_live_NEVER_LEAK_ME".to_vec(),
            description: None,
            required_envs: vec!["prod".to_string()],
            default_value: None,
            client_exposed: false,
            rotation_ttl_secs: None,
        },
        Some(&alice),
        Some(&alice_enc),
    )
    .unwrap();

    let tax_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__pricing", "computeTax")
        .unwrap()
        .id
        .clone();
    ws.repo.registered_witnesses.register(Witness {
        id: "w_tax_ok".to_string(),
        description: "computeTax public witness".to_string(),
        code: "assert(true)".to_string(),
        target_nodes: vec![tax_id],
    });

    (ws, alice, bob, opaque_id)
}

#[test]
fn grouped_ket_read_enforces_permissions_confidentiality_and_equivalent_causal_assumptions_under_concurrent_edit(
) {
    let dir_grouped = tempfile::tempdir().unwrap();
    let dir_single = tempfile::tempdir().unwrap();

    let (mut ws_grouped, alice_g, bob_g, opaque_id_g) =
        setup_restricted_workspace(dir_grouped.path());
    let (mut ws_single, alice_s, bob_s, opaque_id_s) =
        setup_restricted_workspace(dir_single.path());

    let unauth = ws_grouped
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "src__pricing::computeTax",
                "depth": 2,
                "direction": "both"
            }),
        )
        .unwrap();
    assert_eq!(unauth["ok"], true, "{unauth}");
    assert_eq!(unauth["readTracked"], false);
    assert_eq!(ws_grouped.tracked_read_node_count("bob"), 0);
    let unauth_text = unauth.to_string();
    assert!(
        !unauth_text.contains("internalAudit"),
        "restricted caller leaked: {unauth_text}"
    );
    assert!(
        !unauth_text.contains("999111"),
        "restricted module body leaked: {unauth_text}"
    );
    assert!(
        !unauth_text.contains("0.421337"),
        "BodyOnly secret body leaked: {unauth_text}"
    );
    assert!(
        !unauth_text.contains(&opaque_id_g),
        "OpaqueScope node leaked: {unauth_text}"
    );
    assert!(
        !unauth_text.contains("vaultKernel"),
        "OpaqueScope name leaked: {unauth_text}"
    );
    assert!(
        !unauth_text.contains("STRIPE_PROD_KEY"),
        "Secret node leaked: {unauth_text}"
    );
    assert!(
        !unauth_text.contains("internal_admin.test.ts"),
        "denied test suite witness leaked: {unauth_text}"
    );

    let margin_item = unauth["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["symbol"] == "src__secret_margin::secretMargin")
        .expect("BodyOnly neighbor should appear as contract stub");
    assert_eq!(margin_item["redacted"], true);
    assert_eq!(margin_item["confidentialityMode"], "body_only");
    assert!(margin_item["code"]
        .as_str()
        .unwrap()
        .contains("secretMargin"));
    assert!(!margin_item["code"].as_str().unwrap().contains("0.421337"));

    let all_denied = ws_grouped
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbols": ["src__internal_admin::internalAudit", opaque_id_g]
            }),
        )
        .unwrap();
    assert_eq!(all_denied["ok"], false, "{all_denied}");
    assert_eq!(all_denied["status"], "security_rejected");
    assert_eq!(all_denied["reason"], "read_module_denied");

    let alice_reader = ActorKeyPair::generate("alice-reader").unwrap();
    ws_grouped.register_public_key_agent(
        "alice-reader",
        &alice_reader.public_key_b64,
        CapabilityPolicy {
            allowed_secret_scopes: vec!["*".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    let alice_opaque = ws_grouped
        .call_tool(
            "ket_read",
            &sign_read_args(
                &alice_reader,
                json!({ "nodeIds": [opaque_id_g, "secret_STRIPE_PROD_KEY"] }),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(alice_opaque["ok"], true, "{alice_opaque}");
    assert_eq!(alice_opaque["count"], 2);
    let opaque_entry = alice_opaque["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["nodeId"] == opaque_id_g)
        .unwrap();
    assert_eq!(opaque_entry["redacted"], true);
    assert_eq!(opaque_entry["confidentialityMode"], "opaque_scope");
    assert!(opaque_entry["code"]
        .as_str()
        .unwrap()
        .starts_with("/* opaque_scope:"));
    let tainted_public_edit = ws_grouped
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "alice-reader",
                "symbol": "src__pricing::computeTax",
                "prepareOnly": true,
                "code": "export function computeTax(amount: number): number { return amount; }"
            }),
        )
        .unwrap();
    assert_eq!(tainted_public_edit["status"], "security_rejected");
    assert_eq!(tainted_public_edit["reason"], "information_flow_violation");

    let ts = now_unix();
    let wrong_target = ket_crypto::canonical_read_target(&json!({
        "symbols": ["src__pricing::computeTax"]
    }))
    .unwrap();
    let forged_sig = bob_g
        .sign_bytes(&canonical_read_payload("bob", &wrong_target, ts).unwrap())
        .unwrap();
    let forged = ws_grouped
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbols": ["src__orders::orderTotal", "src__pricing::computeTax"],
                "timestamp": ts,
                "readSignature": forged_sig
            }),
        )
        .unwrap();
    assert_eq!(forged["ok"], false);
    assert_eq!(forged["status"], "security_rejected");
    assert_eq!(ws_grouped.tracked_read_node_count("bob"), 0);

    let grouped_read = ws_grouped
        .call_tool(
            "ket_read",
            &sign_read_args(
                &bob_g,
                json!({
                    "symbols": [
                        "src__orders::orderTotal",
                        "src__pricing::computeTax",
                        "src__secret_margin::secretMargin",
                        "src__internal_admin::internalAudit",
                        opaque_id_g
                    ]
                }),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(grouped_read["ok"], true, "{grouped_read}");
    assert_eq!(grouped_read["readTracked"], true);
    assert_eq!(grouped_read["trackedCount"], 3);
    assert_eq!(grouped_read["filtered"], true);
    assert_eq!(grouped_read["denied"].as_array().unwrap().len(), 2);

    for sym in [
        "src__orders::orderTotal",
        "src__pricing::computeTax",
        "src__secret_margin::secretMargin",
    ] {
        let single_ok = ws_single
            .call_tool(
                "ket_read",
                &sign_read_args(&bob_s, json!({ "symbol": sym }), None).unwrap(),
            )
            .unwrap();
        assert_eq!(single_ok["ok"], true, "{single_ok}");
        assert_eq!(single_ok["readTracked"], true);
    }
    for denied_ref in ["src__internal_admin::internalAudit", opaque_id_s.as_str()] {
        let single_denied = ws_single
            .call_tool(
                "ket_read",
                &sign_read_args(&bob_s, json!({ "symbol": denied_ref }), None).unwrap(),
            )
            .unwrap();
        assert_eq!(single_denied["ok"], false);
        assert_eq!(single_denied["status"], "security_rejected");
    }

    assert_eq!(
        ws_grouped.tracked_read_node_count("bob"),
        ws_single.tracked_read_node_count("bob")
    );

    let bob_edit_code = "export function orderTotal(amount: number): number { return amount + computeTax(amount) + secretMargin(amount) + 1; }";
    let prep_g = ws_grouped
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "bob",
                "symbol": "src__orders::orderTotal",
                "prepareOnly": true,
                "code": bob_edit_code
            }),
        )
        .unwrap();
    let prep_s = ws_single
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "bob",
                "symbol": "src__orders::orderTotal",
                "prepareOnly": true,
                "code": bob_edit_code
            }),
        )
        .unwrap();
    assert_eq!(
        prep_g["unsignedPatch"]["readDeps"], prep_s["unsignedPatch"]["readDeps"],
        "grouped read must produce identical permitted readDeps to single-item reads"
    );
    assert_eq!(
        prep_g["unsignedPatch"]["assumes"], prep_s["unsignedPatch"]["assumes"],
        "grouped read must produce identical causal assumptions to single-item reads"
    );

    let carol_g = ActorKeyPair::generate("carol").unwrap();
    let carol_s = ActorKeyPair::generate("carol").unwrap();
    ws_grouped.register_public_key_agent(
        "carol",
        &carol_g.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws_single.register_public_key_agent(
        "carol",
        &carol_s.public_key_b64,
        CapabilityPolicy::default(),
    );

    let concurrent_contract_change = json!({
        "actorId": "carol",
        "symbol": "src__pricing::computeTax",
        "intent": "Require explicit tax rate parameter",
        "code": "export function computeTax(amount: number, rate: number): number { return Math.floor(amount * rate); }"
    });
    let adv_g = signed_land(
        &mut ws_grouped,
        concurrent_contract_change.clone(),
        &carol_g,
    );
    let adv_s = signed_land(&mut ws_single, concurrent_contract_change, &carol_s);
    let _ = (&alice_g, &alice_s);
    assert_eq!(adv_g["status"], "collapsed", "{adv_g}");
    assert_eq!(adv_s["status"], "collapsed", "{adv_s}");

    let bob_land_args = json!({
        "actorId": "bob",
        "symbol": "src__orders::orderTotal",
        "intent": "Add flat fee based on F0 read",
        "code": bob_edit_code
    });
    let res_g = signed_land(&mut ws_grouped, bob_land_args.clone(), &bob_g);
    let res_s = signed_land(&mut ws_single, bob_land_args, &bob_s);
    assert_eq!(res_g["status"], res_s["status"], "g={res_g} s={res_s}");
    assert_eq!(
        res_g["status"], "held",
        "concurrent contract change on a read dependency must hold the patch with causal conflict: {res_g}"
    );
    assert!(
        !res_g["activeCausalConflicts"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{res_g}"
    );
    assert_eq!(
        res_g["activeCausalConflicts"], res_s["activeCausalConflicts"],
        "grouped and single-item reads must yield identical causal conflict reports"
    );
    assert_eq!(
        ws_grouped.repo.active_causal_conflicts.len(),
        ws_single.repo.active_causal_conflicts.len()
    );
    assert_eq!(
        ws_grouped.repo.active_causal_conflicts[0].assumption,
        ws_single.repo.active_causal_conflicts[0].assumption
    );
}

fn http_mcp_session(daemon: &KetHttpDaemon) -> (ureq::Agent, String, String, String) {
    let client = ureq::Agent::new_with_defaults();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let init = client
        .post(&url)
        .header("Authorization", &auth)
        .header("Accept", "application/json, text/event-stream")
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-300", "version": "0.2.0" }
            }
        }))
        .unwrap();
    let session = init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    client
        .post(&url)
        .header("Authorization", &auth)
        .header("Mcp-Session-Id", &session)
        .header("MCP-Protocol-Version", "2025-06-18")
        .send_json(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .unwrap();
    (client, url, auth, session)
}

fn http_call_tool(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    tool: &str,
    args: &Value,
) -> (Value, bool) {
    let resp: Value = client
        .post(url)
        .header("Authorization", auth)
        .header("Mcp-Session-Id", session)
        .header("MCP-Protocol-Version", "2025-06-18")
        .header("Accept", "application/json, text/event-stream")
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let is_err = !resp["error"].is_null() || resp["result"]["isError"] == true;
    let body = resp["result"]["content"][0]["text"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| json!({ "ok": false, "raw": resp }));
    (body, is_err)
}

fn http_signed_land(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id_base: u64,
    mut args: Value,
    signer: &ActorKeyPair,
) -> (Value, bool) {
    args["actorId"] = json!(signer.actor_id);
    args["prepareOnly"] = json!(true);
    let (prep, prep_err) = http_call_tool(client, url, auth, session, id_base, "ket_land", &args);
    if prep_err || prep["ok"] != true {
        return (prep, true);
    }
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sig);
    http_call_tool(client, url, auth, session, id_base + 1, "ket_land", &args)
}

#[test]
fn grouped_context_read_to_atomic_check_and_land_handles_valid_invalid_and_stale_base_atomically() {
    let root = tempfile::tempdir().unwrap();
    write_multi_module_fixture(root.path());

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_arity_aware_ts_verifier(&mut ws);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_auth(shared, 0, None).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);

    let read_args = sign_read_args(
        &alice,
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "callees",
            "limit": 8
        }),
        None,
    )
    .unwrap();
    let (grouped, grouped_err) =
        http_call_tool(&client, &url, &auth, &session, 2, "ket_read", &read_args);
    assert!(!grouped_err, "{grouped}");
    assert_eq!(grouped["ok"], true, "{grouped}");
    assert_eq!(grouped["view"], "group");
    assert_eq!(grouped["frontier"], "F0");
    assert_eq!(grouped["readTracked"], true);
    assert!(grouped["trackedCount"].as_u64().unwrap() >= 3);

    let invalid_changes = json!({
        "actorId": "alice",
        "changes": [
            {
                "symbol": "src__pricing::computeTax",
                "code": "export function computeTax(amount: number, rate: number): number { return Math.floor(amount * rate); }"
            },
            {
                "symbol": "src__orders::orderTotal",
                "code": "export function orderTotal(amount: number, currency: Currency): string { return formatMoney(amount + computeTax(amount) + 5, currency); }"
            }
        ],
        "baseFrontier": "F0",
        "intent": "Invalid second change (wrong arity) must not partially apply"
    });

    let (invalid_check, invalid_check_err) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        3,
        "ket_check",
        &invalid_changes,
    );
    assert!(
        invalid_check_err || invalid_check["ok"] != true,
        "invalid atomic batch must fail ket_check: {invalid_check}"
    );

    let (invalid_land, invalid_land_err) =
        http_signed_land(&client, &url, &auth, &session, 4, invalid_changes, &alice);
    assert!(
        invalid_land_err || invalid_land["ok"] != true,
        "invalid atomic batch must fail ket_land: {invalid_land}"
    );

    let (after_invalid, _) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        6,
        "ket_read",
        &json!({ "symbols": ["src__pricing::computeTax", "src__orders::orderTotal"] }),
    );
    assert_eq!(after_invalid["frontier"], "F0");
    let after_invalid_str = after_invalid.to_string();
    assert!(
        after_invalid_str.contains("0.08") && !after_invalid_str.contains("amount * rate"),
        "invalid edit must not partially apply computeTax: {after_invalid_str}"
    );
    daemon.stop();

    let root_stale = tempfile::tempdir().unwrap();
    write_multi_module_fixture(root_stale.path());
    let mut ws2 = KetWorkspaceServer::new(root_stale.path(), None, McpProfile::Agent).unwrap();
    attach_arity_aware_ts_verifier(&mut ws2);
    ws2.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws2.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());
    let shared = Arc::new(Mutex::new(ws2));
    let mut daemon = KetHttpDaemon::start_with_auth(shared.clone(), 0, None).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);

    let read_args_2 = sign_read_args(
        &alice,
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "callees",
            "limit": 8
        }),
        None,
    )
    .unwrap();
    let (grouped_2, grouped_2_err) =
        http_call_tool(&client, &url, &auth, &session, 2, "ket_read", &read_args_2);
    assert!(!grouped_2_err && grouped_2["ok"] == true, "{grouped_2}");
    assert_eq!(grouped_2["frontier"], "F0");

    let (bob_concurrent, bob_err) = http_signed_land(
        &client,
        &url,
        &auth,
        &session,
        7,
        json!({
            "symbol": "src__pricing::computeTax",
            "intent": "Bob updates tax rate concurrently to 7%",
            "code": "export function computeTax(amount: number): number { return Math.floor(amount * 0.07); }"
        }),
        &bob,
    );
    assert!(!bob_err, "{bob_concurrent}");
    assert_eq!(bob_concurrent["status"], "collapsed");
    assert_eq!(bob_concurrent["frontier"], "F1");

    let (stale_batch, _) = http_signed_land(
        &client,
        &url,
        &auth,
        &session,
        9,
        json!({
            "baseFrontier": "F0",
            "intent": "Alice attempts stale-base atomic refactor",
            "changes": [
                {
                    "symbol": "src__pricing::computeTax",
                    "code": "export function computeTax(amount: number): number { return Math.floor(amount * 0.11); }"
                },
                {
                    "symbol": "src__orders::orderTotal",
                    "code": "export function orderTotal(amount: number, currency: Currency): string { return formatMoney(amount + computeTax(amount) + 1, currency); }"
                }
            ]
        }),
        &alice,
    );
    assert_eq!(
        stale_batch["status"], "superposition",
        "stale-base atomic batch colliding with concurrent edit must be held atomically: {stale_batch}"
    );

    let (after_stale, _) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        11,
        "ket_read",
        &json!({ "symbols": ["src__pricing::computeTax", "src__orders::orderTotal"] }),
    );
    assert_eq!(after_stale["frontier"], "F1");
    let order_after_stale = after_stale["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["symbol"] == "src__orders::orderTotal")
        .unwrap();
    assert!(
        !order_after_stale["code"].as_str().unwrap().contains("+ 1"),
        "stale-base atomic batch must not partially apply orderTotal: {order_after_stale}"
    );

    let (prep_res, _) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        12,
        "ket_resolve",
        &json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "take": 1,
            "rationale": "Keep Bob's 7% baseline before fresh atomic refactor",
            "prepareOnly": true
        }),
    );
    assert_eq!(prep_res["ok"], true, "{prep_res}");
    let mut res_patch: ket_core::CausalPatch =
        serde_json::from_value(prep_res["unsignedPatch"].clone()).unwrap();
    let res_sig = sign_patch(&mut res_patch, &alice).unwrap();
    let (resolved, res_err) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        13,
        "ket_resolve",
        &json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "take": 1,
            "rationale": "Keep Bob's 7% baseline before fresh atomic refactor",
            "prepareOnly": false,
            "clientSignature": res_sig
        }),
    );
    assert!(!res_err && resolved["ok"] == true, "{resolved}");

    let fresh_read_args = sign_read_args(
        &alice,
        json!({
            "symbol": "src__orders::orderTotal",
            "depth": 1,
            "direction": "both",
            "limit": 8
        }),
        None,
    )
    .unwrap();
    let (fresh_ctx, _) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        14,
        "ket_read",
        &fresh_read_args,
    );
    assert_eq!(fresh_ctx["ok"], true, "{fresh_ctx}");
    let fresh_frontier = fresh_ctx["frontier"].as_str().unwrap().to_string();

    let valid_changes = json!({
        "actorId": "alice",
        "baseFrontier": fresh_frontier,
        "intent": "Atomic refactor adding explicit tax rate across pricing, orders, and billing",
        "changes": [
            {
                "symbol": "src__pricing::computeTax",
                "code": "export function computeTax(amount: number, rate: number): number { return Math.floor(amount * rate); }"
            },
            {
                "symbol": "src__orders::orderTotal",
                "code": "export function orderTotal(amount: number, currency: Currency): string { return formatMoney(amount + computeTax(amount, 0.09), currency); }"
            },
            {
                "symbol": "src__billing::renderInvoice",
                "edits": [{ "old": "INV:", "new": "INVOICE:" }]
            }
        ]
    });

    let (valid_check, check_err) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        15,
        "ket_check",
        &valid_changes,
    );
    assert!(!check_err && valid_check["ok"] == true, "{valid_check}");
    assert_eq!(valid_check["opCount"], 3);

    let entries_before = shared.lock().unwrap().log.entries.len();
    let (valid_land, land_err) =
        http_signed_land(&client, &url, &auth, &session, 16, valid_changes, &alice);
    assert!(!land_err && valid_land["ok"] == true, "{valid_land}");
    assert_eq!(valid_land["status"], "collapsed");
    assert_eq!(
        shared.lock().unwrap().log.entries.len(),
        entries_before + 1,
        "valid atomic batch must commit as one CausalPatch"
    );

    let (final_read, _) = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        18,
        "ket_read",
        &json!({
            "symbols": [
                "src__pricing::computeTax",
                "src__orders::orderTotal",
                "src__billing::renderInvoice"
            ]
        }),
    );
    assert_eq!(final_read["ok"], true, "{final_read}");
    let final_text = final_read.to_string();
    assert!(final_text.contains("amount * rate"), "{final_text}");
    assert!(
        final_text.contains("computeTax(amount, 0.09)"),
        "{final_text}"
    );
    assert!(final_text.contains("INVOICE:"), "{final_text}");

    daemon.stop();
}
