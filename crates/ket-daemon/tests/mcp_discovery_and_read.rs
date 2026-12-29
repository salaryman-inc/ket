use ket_core::{ConfidentialityMode, VerificationResult, VerificationTimings, Witness};
use ket_crypto::{
    canonical_read_payload, sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
};
use ket_daemon::{sign_read_args, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

fn http_mcp_session(daemon: &KetHttpDaemon) -> (ureq::Agent, String, String, String) {
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let init = client
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .unwrap();
    assert_eq!(init.status(), 200);
    let session = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    (client, url, auth, session)
}

fn http_call_tool(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Value {
    let mut resp = client
        .post(url)
        .header("Authorization", auth)
        .header("Mcp-Session-Id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.body_mut().read_json().unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text)
        .unwrap_or_else(|_| json!({ "rawError": text, "isError": body["result"]["isError"] }))
}

#[test]
fn filtered_and_paginated_ket_explore_direct_and_http() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::create_dir_all(root.path().join("tests")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export type MoneyCents = number;\n\
         export function computeTax(amount: MoneyCents): MoneyCents { return Math.floor(amount * 0.0825); }\n\
         export function computeTotal(amount: MoneyCents): MoneyCents { return amount + computeTax(amount); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/orders.ts"),
        "import { computeTotal } from './pricing';\n\
         export class OrderBuilder { build(amount: number): number { return computeTotal(amount); } }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/engine.rs"),
        "pub struct Quote { pub cents: i64 }\n\
         pub fn build_quote(cents: i64) -> Quote { Quote { cents } }\n\
         #[test]\n\
         fn test_build_quote() { assert_eq!(build_quote(10).cents, 10); }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["src__pricing".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let full = ws.call_tool("ket_explore", &json!({})).unwrap();
    assert_eq!(full["ok"], true);
    let total_all = full["totalMatching"].as_u64().unwrap() as usize;
    assert!(total_all >= 6, "{full}");
    assert_eq!(full["truncated"], false);

    let mod_filtered = ws
        .call_tool("ket_explore", &json!({ "module": "src/pricing" }))
        .unwrap();
    assert_eq!(mod_filtered["ok"], true);
    let mod_nodes = mod_filtered["nodes"].as_array().unwrap();
    assert_eq!(mod_nodes.len(), 3, "{mod_filtered}");
    assert!(mod_nodes.iter().all(|n| n["module"] == "src__pricing"));
    assert!(mod_filtered.get("finality").is_none());

    let file_glob = ws
        .call_tool("ket_explore", &json!({ "file": "src/*.rs" }))
        .unwrap();
    let rs_nodes = file_glob["nodes"].as_array().unwrap();
    assert!(rs_nodes.len() >= 2, "{file_glob}");
    assert!(rs_nodes.iter().all(|n| n["language"] == "rs"));

    let structs_only = ws
        .call_tool("ket_explore", &json!({ "kind": "struct" }))
        .unwrap();
    let struct_nodes = structs_only["nodes"].as_array().unwrap();
    assert_eq!(struct_nodes.len(), 1, "{structs_only}");
    assert_eq!(struct_nodes[0]["name"], "Quote");

    let tests_only = ws
        .call_tool("ket_explore", &json!({ "kind": "test" }))
        .unwrap();
    let test_nodes = tests_only["nodes"].as_array().unwrap();
    assert!(
        test_nodes.iter().any(|n| n["name"] == "test_build_quote"),
        "{tests_only}"
    );

    let queried = ws
        .call_tool("ket_explore", &json!({ "query": "COMPUTETAX" }))
        .unwrap();
    let q_nodes = queried["nodes"].as_array().unwrap();
    assert_eq!(q_nodes.len(), 1, "{queried}");
    assert_eq!(q_nodes[0]["name"], "computeTax");

    let mut seen_ids = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let mut args = json!({ "limit": 2 });
        if let Some(ref c) = cursor {
            args["cursor"] = json!(c);
        }
        let page = ws.call_tool("ket_explore", &args).unwrap();
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["totalMatching"], json!(total_all));
        let arr = page["nodes"].as_array().unwrap();
        assert!(arr.len() <= 2);
        for item in arr {
            let id = item["id"].as_str().unwrap().to_string();
            assert!(seen_ids.insert(id), "duplicate node across pages");
        }
        pages += 1;
        if page["truncated"] == true {
            cursor = page["nextCursor"].as_str().map(String::from);
            assert!(cursor.is_some());
        } else {
            assert!(page["nextCursor"].is_null());
            break;
        }
    }
    assert_eq!(seen_ids.len(), total_all);
    assert!(pages >= 3);

    assert!(ws.call_tool("ket_explore", &json!({ "limit": 0 })).is_err());
    assert!(ws
        .call_tool("ket_explore", &json!({ "cursor": "offset:not-a-num" }))
        .is_err());

    let summary = ws
        .call_tool("ket_explore", &json!({ "summaryOnly": true }))
        .unwrap();
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["summaryOnly"], true);
    assert!(
        summary.get("nodes").is_none(),
        "summaryOnly must not dump nodes"
    );
    assert_eq!(summary["nodeCount"], json!(total_all));
    assert!(summary["modules"].as_array().unwrap().len() >= 3);
    assert!(summary["byKind"]["function"].as_u64().unwrap() >= 3);
    assert_eq!(summary["activeSuperpositionCount"], 0);

    let bob_summary = ws
        .call_tool(
            "ket_explore",
            &json!({ "actorId": "bob", "summaryOnly": true }),
        )
        .unwrap();
    assert_eq!(bob_summary["ok"], true);
    assert_eq!(bob_summary["filtered"], true);
    let bob_mods = bob_summary["modules"].as_array().unwrap();
    assert_eq!(bob_mods.len(), 1, "{bob_summary}");
    assert_eq!(bob_mods[0]["module"], "src__pricing");

    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);

    let http_summary = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_explore",
        &json!({ "summaryOnly": true }),
    );
    assert_eq!(http_summary["ok"], true);
    assert_eq!(http_summary["summaryOnly"], true);
    assert!(http_summary.get("nodes").is_none());

    let http_page = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        3,
        "ket_explore",
        &json!({ "module": "src/pricing", "limit": 2 }),
    );
    assert_eq!(http_page["ok"], true);
    assert_eq!(http_page["nodeCount"], 2);
    assert_eq!(http_page["totalMatching"], 3);
    assert_eq!(http_page["truncated"], true);
    assert_eq!(http_page["nextCursor"], "offset:2");
}

#[test]
fn semantic_ket_search_substring_regex_polyglot_and_confidentiality() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("pricing.ts"),
        "export function computeTax(cents: number): number {\n\
           return Math.floor(cents * 0.0825);\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("checkout.ts"),
        "import { computeTax } from './pricing';\n\
         import { invoke } from '@tauri-apps/api/core';\n\
         export async function runCheckout(cents: number): Promise<number> {\n\
           const tax = computeTax(cents);\n\
           return await invoke('compute_quote', { cents: cents + tax });\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("backend.rs"),
        "#[tauri::command]\n\
         pub fn compute_quote(cents: i64) -> i64 {\n\
           cents + 42\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("secret_algo.ts"),
        "export function secretFormula(x: number): number {\n\
           return Math.floor(x * 0.421337);\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("opaque_vault.ts"),
        "export function vaultKernel(): number {\n\
           return 999888777;\n\
         }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    let alice_kp = ActorKeyPair::generate("alice").unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice_kp.public_key_b64,
        CapabilityPolicy {
            can_manage_scopes: true,
            allowed_secret_scopes: vec!["*".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_actor_encryption_key(&alice_enc, Some(&alice_kp))
        .unwrap();

    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec![
                "pricing".to_string(),
                "checkout".to_string(),
                "backend".to_string(),
                "secret_algo".to_string(),
            ],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_module_confidentiality(
        "code/body-secret",
        "secret_algo",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    let opaque_rep = ws
        .set_module_confidentiality(
            "code/opaque-vault",
            "opaque_vault",
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
            None,
        )
        .unwrap();
    let opaque_node_id = opaque_rep.encrypted_node_ids[0].clone();

    let sub = ws
        .call_tool("ket_search", &json!({ "query": "0.0825" }))
        .unwrap();
    assert_eq!(sub["ok"], true, "{sub}");
    let matches = sub["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "{sub}");
    assert_eq!(matches[0]["symbol"], "pricing::computeTax");
    assert_eq!(matches[0]["file"], "pricing.ts");
    assert_eq!(matches[0]["kind"], "function");
    assert!(matches[0]["matchedLines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l == 2));
    assert!(!matches[0]["contextLines"].as_array().unwrap().is_empty());

    let cs_miss = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "COMPUTETAX", "caseSensitive": true }),
        )
        .unwrap();
    assert_eq!(cs_miss["count"], 0);

    let regex_res = ws
        .call_tool(
            "ket_search",
            &json!({ "query": r"cents\s*\*\s*0\.08\d+", "regex": true }),
        )
        .unwrap();
    assert_eq!(regex_res["ok"], true);
    assert_eq!(regex_res["count"], 1, "{regex_res}");
    assert_eq!(regex_res["matches"][0]["name"], "computeTax");

    assert!(ws
        .call_tool(
            "ket_search",
            &json!({ "query": "[unclosed", "regex": true })
        )
        .is_err());
    let oversized = "a".repeat(2048);
    assert!(ws
        .call_tool("ket_search", &json!({ "query": oversized, "regex": true }))
        .is_err());

    let incoming = ws
        .call_tool("ket_search", &json!({ "callersOf": "pricing::computeTax" }))
        .unwrap();
    assert_eq!(incoming["ok"], true, "{incoming}");
    assert!(
        incoming["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["symbol"] == "checkout::runCheckout"),
        "expected checkout::runCheckout in callers: {incoming}"
    );

    let outgoing = ws
        .call_tool(
            "ket_search",
            &json!({ "calleesOf": "checkout::runCheckout" }),
        )
        .unwrap();
    assert_eq!(outgoing["ok"], true, "{outgoing}");
    let outgoing_syms: Vec<&str> = outgoing["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["symbol"].as_str().unwrap())
        .collect();
    assert!(
        outgoing_syms.contains(&"pricing::computeTax"),
        "expected pricing::computeTax in callees: {outgoing}"
    );
    assert!(
        outgoing_syms.contains(&"backend::compute_quote"),
        "expected cross-language Tauri Rust handler backend::compute_quote in callees: {outgoing}"
    );

    let rust_callers = ws
        .call_tool(
            "ket_search",
            &json!({ "callersOf": "backend::compute_quote" }),
        )
        .unwrap();
    assert_eq!(rust_callers["ok"], true, "{rust_callers}");
    assert!(
        rust_callers["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["symbol"] == "checkout::runCheckout" && m["viaResource"].is_string()),
        "expected cross-language Tauri TS caller checkout::runCheckout: {rust_callers}"
    );

    let leak_body_only = ws
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "0.421337" }),
        )
        .unwrap();
    assert_eq!(leak_body_only["ok"], true);
    assert_eq!(
        leak_body_only["count"], 0,
        "BodyOnly encrypted body constant must never match ket_search: {leak_body_only}"
    );

    let pub_stub_match = ws
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "secretFormula" }),
        )
        .unwrap();
    assert_eq!(pub_stub_match["count"], 1, "{pub_stub_match}");
    assert_eq!(pub_stub_match["matches"][0]["redacted"], true);
    assert_eq!(
        pub_stub_match["matches"][0]["confidentialityMode"],
        "body_only"
    );

    let leak_opaque = ws
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "query": "vaultKernel" }),
        )
        .unwrap();
    assert_eq!(leak_opaque["ok"], true);
    assert_eq!(
        leak_opaque["count"], 0,
        "OpaqueScope node must never appear in ket_search: {leak_opaque}"
    );

    let opaque_callers_denied = ws
        .call_tool(
            "ket_search",
            &json!({ "actorId": "bob", "callersOf": opaque_node_id }),
        )
        .unwrap();
    assert_eq!(opaque_callers_denied["ok"], false);
    assert_eq!(opaque_callers_denied["status"], "security_rejected");
    assert_eq!(opaque_callers_denied["reason"], "opaque_scope_read_denied");

    for profile in [McpProfile::Agent, McpProfile::Full] {
        let ws_http = KetWorkspaceServer::new(root.path(), None, profile).unwrap();
        let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws_http)), 0).unwrap();
        let (client, url, auth, session) = http_mcp_session(&daemon);
        let res = http_call_tool(
            &client,
            &url,
            &auth,
            &session,
            2,
            "ket_search",
            &json!({ "query": "computeTax", "module": "pricing" }),
        );
        assert_eq!(res["ok"], true, "{profile:?}: {res}");
        assert_eq!(res["count"], 1, "{profile:?}: {res}");
    }
}

#[test]
fn ket_read_neighborhood_context_projected_files_and_signed_read_deps() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::create_dir_all(root.path().join("tests")).unwrap();
    fs::write(
        root.path().join("src/types.ts"),
        "export type Currency = 'USD' | 'EUR';\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "import type { Currency } from './types';\n\
         import { round } from 'lodash';\n\
         export type MoneyCents = number;\n\
         export function formatLabel(c: Currency): string { return c; }\n\
         export function computeTax(amount: MoneyCents): MoneyCents {\n\
           return round(amount * 0.0825);\n\
         }\n\
         export function checkout(amount: MoneyCents, c: Currency): string {\n\
           return `${formatLabel(c)}:${amount + computeTax(amount)}`;\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/internal_admin.ts"),
        "import { computeTax } from './pricing';\n\
         export function internalAuditTax(amount: number): number {\n\
           return computeTax(amount) + 1;\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/secret_margin.ts"),
        "export function secretMargin(amount: number): number {\n\
           return Math.floor(amount * 0.421337);\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("tests/pricing.test.ts"),
        "import { computeTax } from '../src/pricing';\n\
         test('tax', () => { expect(computeTax(100)).toBe(8); });\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    ws.set_read_tracking_limits(16, 2);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();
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
                "src__types".to_string(),
                "src__secret_margin".to_string(),
            ],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "charlie",
        &charlie.public_key_b64,
        CapabilityPolicy::default(),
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

    let tax_node_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__pricing", "computeTax")
        .unwrap()
        .id
        .clone();
    ws.repo.registered_witnesses.register(Witness {
        id: "w_tax_nonneg".to_string(),
        description: "computeTax returns non-negative cents".to_string(),
        code: "assert(true)".to_string(),
        target_nodes: vec![tax_node_id],
    });

    let read_ctx = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "symbol": "src__pricing::computeTax" }),
        )
        .unwrap();
    assert_eq!(read_ctx["ok"], true, "{read_ctx}");
    assert_eq!(read_ctx["hasActiveSuperposition"], false);
    let ctx = &read_ctx["context"];
    assert!(
        ctx["callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "checkout"),
        "expected visible caller checkout: {ctx}"
    );
    assert!(
        !ctx["callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "internalAuditTax"),
        "read-denied caller internalAuditTax must be hidden from bob's context: {ctx}"
    );
    assert!(
        ctx["types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "MoneyCents"),
        "expected sibling type MoneyCents: {ctx}"
    );
    assert!(
        ctx["imports"]["external"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["specifier"] == "lodash"),
        "expected external import lodash: {ctx}"
    );
    assert!(
        ctx["imports"]["internal"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["name"] == "Currency"),
        "expected internal module import Currency: {ctx}"
    );
    let witnesses = ctx["witnesses"].as_array().unwrap();
    assert!(
        witnesses.iter().any(|w| w["id"] == "w_tax_nonneg"),
        "expected registered witness: {ctx}"
    );
    assert!(
        !witnesses
            .iter()
            .any(|w| w["id"].as_str().unwrap().contains("pricing.test.ts")),
        "denied test asset witness must be hidden from restricted bob: {ctx}"
    );

    let full_ctx_read = ws
        .call_tool("ket_read", &json!({ "symbol": "src__pricing::computeTax" }))
        .unwrap();
    let full_witnesses = full_ctx_read["context"]["witnesses"].as_array().unwrap();
    assert!(
        full_witnesses
            .iter()
            .any(|w| w["id"].as_str().unwrap().contains("pricing.test.ts")),
        "expected discovered test witness for unrestricted read: {full_ctx_read}"
    );

    let read_no_ctx = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "src__pricing::computeTax", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(read_no_ctx["ok"], true);
    assert!(read_no_ctx.get("context").is_none());

    let f0 = ws.repo.frontier_id();
    let land1 = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "baseFrontier": f0,
            "intent": "Rate 9%",
            "code": "export function computeTax(amount: MoneyCents): MoneyCents { return round(amount * 0.09); }"
        }),
        &alice,
    );
    assert_eq!(land1["ok"], true, "{land1}");
    let land2 = signed_land(
        &mut ws,
        json!({
            "actorId": "charlie",
            "symbol": "src__pricing::computeTax",
            "baseFrontier": f0,
            "intent": "Rate 10%",
            "code": "export function computeTax(amount: MoneyCents): MoneyCents { return round(amount * 0.10); }"
        }),
        &charlie,
    );
    assert_eq!(land2["status"], "superposition", "{land2}");

    let sup_read = ws
        .call_tool("ket_read", &json!({ "symbol": "src__pricing::computeTax" }))
        .unwrap();
    assert_eq!(sup_read["hasActiveSuperposition"], true, "{sup_read}");
    assert_eq!(sup_read["context"]["hasActiveSuperposition"], true);
    assert_eq!(sup_read["context"]["superposition"]["variantCount"], 2);
    assert!(sup_read["context"]["conflictSummary"]
        .as_str()
        .unwrap()
        .contains("superposition"));

    let unauth_file = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "file": "src/pricing.ts" }),
        )
        .unwrap();
    assert_eq!(unauth_file["ok"], true, "{unauth_file}");
    assert_eq!(unauth_file["view"], "file");
    assert_eq!(unauth_file["readTracked"], false);
    assert_eq!(ws.tracked_read_node_count("bob"), 0);
    let numbered = unauth_file["code"].as_str().unwrap();
    assert!(numbered.starts_with("1: "), "{numbered}");
    let syms = unauth_file["symbols"].as_array().unwrap();
    assert_eq!(syms.len(), 4, "{unauth_file}");
    let numbered_lines: Vec<&str> = numbered.lines().collect();
    for sym in syms {
        let start = sym["startLine"].as_u64().unwrap() as usize;
        let end = sym["endLine"].as_u64().unwrap() as usize;
        assert!(start >= 1 && start <= end && end <= numbered_lines.len());
        let name = sym["name"].as_str().unwrap();
        let slice = numbered_lines[start - 1..end].join("\n");
        assert!(
            slice.contains(name),
            "symbol {name} lines {start}..={end} did not contain declaration:\n{slice}"
        );
    }

    let denied_file = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "file": "src/internal_admin.ts" }),
        )
        .unwrap();
    assert_eq!(denied_file["ok"], false);
    assert_eq!(denied_file["status"], "security_rejected");
    assert_eq!(denied_file["reason"], "read_module_denied");

    let masked_mod = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "module": "src/secret_margin" }),
        )
        .unwrap();
    assert_eq!(masked_mod["ok"], true, "{masked_mod}");
    assert_eq!(masked_mod["view"], "module");
    assert_eq!(masked_mod["redacted"], true);
    let masked_code = masked_mod["code"].as_str().unwrap();
    assert!(masked_code.contains("secretMargin"), "{masked_code}");
    assert!(
        !masked_code.contains("0.421337"),
        "BodyOnly secret body leaked in projected module view: {masked_code}"
    );

    let forged_ts = now_unix();
    let forged_sig = alice
        .sign_bytes(&canonical_read_payload("bob", "file:src/pricing.ts", forged_ts).unwrap())
        .unwrap();
    let forged = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "file": "src/pricing.ts",
                "timestamp": forged_ts,
                "readSignature": forged_sig
            }),
        )
        .unwrap();
    assert_eq!(forged["status"], "security_rejected", "{forged}");
    assert_eq!(ws.tracked_read_node_count("bob"), 0);

    let signed_file_args = sign_read_args(&bob, json!({ "file": "src/pricing.ts" }), None).unwrap();
    let signed_file = ws.call_tool("ket_read", &signed_file_args).unwrap();
    assert_eq!(signed_file["ok"], true, "{signed_file}");
    assert_eq!(signed_file["readTracked"], true);
    assert_eq!(signed_file["trackedCount"], 2);
    assert_eq!(signed_file["readTrackingTruncated"], true);
    assert_eq!(ws.tracked_read_node_count("bob"), 2);

    let tracked_first = signed_file["trackedNodeIds"][0]
        .as_str()
        .unwrap()
        .to_string();
    let prep = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "bob",
                "symbol": "src__pricing::formatLabel",
                "prepareOnly": true,
                "code": "export function formatLabel(c: Currency): string { return `[${c}]`; }"
            }),
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let read_deps = prep["unsignedPatch"]["readDeps"].as_array().unwrap();
    assert!(
        read_deps.iter().any(|d| d == &tracked_first),
        "expected signed file read dep {tracked_first} in prepared patch: {prep}"
    );
}

#[test]
fn reopened_rust_workspace_reads_discover_tests_accurately_with_acl_and_freshness() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/math.rs"),
        "pub fn compute(x: i64) -> i64 { x + 1 }\n\
         pub fn unrelated(x: i64) -> i64 { x * 3 }\n\
         /// Allows `#[test]` functions where return type implements Termination.\n\
         pub fn doc_mentions_test() -> &'static str { \"#[test] fn fake() {}\" }\n\
         macro_rules! mk_test { ($n:ident) => { #[test] fn $n() { assert_eq!(compute(1), 2); } }; }\n\
         #[test]\n\
         fn test_compute_top() { assert_eq!(compute(4), 5); }\n\
         #[cfg(test)]\n\
         mod tests {\n\
             use super::compute;\n\
             #[test]\n\
             fn test_compute_nested() { assert_eq!(compute(9), 10); }\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/internal_only.rs"),
        "use crate::math::compute;\n\
         #[test]\n\
         fn test_internal_compute() { assert_eq!(compute(2), 3); }\n",
    )
    .unwrap();

    {
        let mut initial = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let bob = ActorKeyPair::generate("bob").unwrap();
        initial.register_public_key_agent(
            "bob",
            &bob.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["math".to_string()],
                ..CapabilityPolicy::default()
            },
        );
        initial.persist_all().unwrap();
    }

    let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut reopened);

    let full_read = reopened
        .call_tool("ket_read", &json!({ "symbol": "math::compute" }))
        .unwrap();
    assert_eq!(full_read["ok"], true, "{full_read}");
    let full_ids: BTreeSet<&str> = full_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        full_ids,
        BTreeSet::from([
            "suite:src/internal_only.rs:test_internal_compute",
            "suite:src/math.rs:test_compute_top",
            "suite:src/math.rs:tests::test_compute_nested",
        ]),
        "expected exact top-level + nested Rust test witnesses without doc/macro false positives: {full_read}"
    );

    let bob_read = reopened
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "symbol": "math::compute" }),
        )
        .unwrap();
    let bob_ids: BTreeSet<&str> = bob_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        bob_ids,
        BTreeSet::from([
            "suite:src/math.rs:test_compute_top",
            "suite:src/math.rs:tests::test_compute_nested",
        ]),
        "restricted actor must not see witnesses from denied Rust module: {bob_read}"
    );

    let unrelated_read = reopened
        .call_tool("ket_read", &json!({ "symbol": "math::unrelated" }))
        .unwrap();
    assert_eq!(unrelated_read["ok"], true);
    assert_eq!(
        unrelated_read["context"]["witnesses"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let grouped = reopened
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbols": ["math::compute", "math::unrelated"],
                "depth": 0
            }),
        )
        .unwrap();
    assert_eq!(grouped["ok"], true, "{grouped}");
    let grouped_ids: Vec<&str> = grouped["verification"]["witnessIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        grouped_ids,
        vec![
            "suite:src/math.rs:test_compute_top",
            "suite:src/math.rs:tests::test_compute_nested",
        ]
    );

    let alice = ActorKeyPair::generate("alice").unwrap();
    reopened.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    let f0 = reopened.repo.frontier_id();
    let land = signed_land(
        &mut reopened,
        json!({
            "actorId": "alice",
            "symbol": "math::test_compute_top",
            "baseFrontier": f0,
            "intent": "Cover unrelated helper in Rust test",
            "code": "fn test_compute_top() { assert_eq!(compute(4), 5); assert_eq!(unrelated(2), 6); }"
        }),
        &alice,
    );
    assert_eq!(land["ok"], true, "{land}");

    let fresh_unrelated = reopened
        .call_tool("ket_read", &json!({ "symbol": "math::unrelated" }))
        .unwrap();
    let fresh_ids: Vec<&str> = fresh_unrelated["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(fresh_ids, vec!["suite:src/math.rs:test_compute_top"]);

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(reopened)), 0).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);
    let http_read = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_read",
        &json!({ "actorId": "bob", "symbol": "math::compute" }),
    );
    let http_ids: BTreeSet<&str> = http_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        http_ids,
        BTreeSet::from([
            "suite:src/math.rs:test_compute_top",
            "suite:src/math.rs:tests::test_compute_nested",
        ]),
        "HTTP Snapshot read must preserve Rust witnesses and ACL filtering: {http_read}"
    );
}
