use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, MigrationStatus, NodeKind, SemanticGraph, VerificationResult, VerificationTimings,
    Witness,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;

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
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(key.sign_bytes(&payload).unwrap());
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

fn attach_fast_ok_verifier(ws: &mut KetWorkspaceServer) {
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

#[test]
fn tauri_command_edit_via_ket_land_updates_contract_and_flags_stale_svelte_caller_until_updated() {
    let src_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = src_dir.path();

    fs::create_dir_all(root.join("src-tauri/src")).unwrap();
    fs::create_dir_all(root.join("src/routes")).unwrap();

    fs::write(
        root.join("src-tauri/src/commands.rs"),
        "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64) -> i64 {\n    let _ = order_id;\n    subtotal + subtotal * 8 / 100\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/routes/OrderPanel.svelte"),
        "<script lang=\"ts\">\nimport { invoke } from \"@tauri-apps/api/core\";\n\nexport async function submitOrder(orderId: string, subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { order_id: orderId, subtotal });\n}\n</script>\n\n<div>Order Panel</div>\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    let key_rust = ActorKeyPair::generate("agent-rust").unwrap();
    let key_svelte = ActorKeyPair::generate("agent-svelte").unwrap();
    ws.register_public_key_agent("agent-rust", &key_rust.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("agent-svelte", &key_svelte.public_key_b64, CapabilityPolicy::default());

    let tauri_before = ws.repo.graph.get_node("tauri_cmd_quote_order").unwrap().clone();
    assert_eq!(tauri_before.kind, NodeKind::TauriCommand);
    assert!(!tauri_before.contract.signature.contains("currency"));

    let rs_cmd_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.language == "rs" && n.name == "quote_order")
        .unwrap()
        .id
        .clone();
    let sv_submit_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.language == "svelte" && n.name == "submitOrder")
        .unwrap()
        .id
        .clone();
    assert!(
        !ws.repo.graph.node_assumptions(&sv_submit_id).is_empty(),
        "initial ingest must wire TauriCommand assumption onto Svelte invoke() caller"
    );

    let new_rust_code = "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64, currency: String) -> i64 {\n    let _ = (order_id, currency);\n    subtotal + subtotal * 8 / 100\n}";

    let check_res = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-rust",
                "nodeId": rs_cmd_id,
                "code": new_rust_code,
            }),
        )
        .unwrap();
    assert_eq!(check_res["ok"], false);
    let check_conflicts = check_res["causalConflicts"].as_array().unwrap();
    assert!(
        check_conflicts
            .iter()
            .any(|c| c["patchId"].as_str().is_some_and(|p| p.contains(&sv_submit_id))),
        "ket_check must flag stale Svelte invoke() caller: {check_res}"
    );

    let land_rs = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-rust",
            "nodeId": rs_cmd_id,
            "intent": "Add currency parameter to quote_order Tauri command",
            "code": new_rust_code,
        }),
        &key_rust,
    );
    assert_eq!(land_rs["ok"], true, "expected Rust edit to land: {land_rs}");

    let tauri_after = ws.repo.graph.get_node("tauri_cmd_quote_order").unwrap();
    assert!(
        tauri_after.contract.signature.contains("currency: String"),
        "expected TauriCommand contract updated, got: {}",
        tauri_after.contract.signature
    );

    let land_conflicts = land_rs["activeCausalConflicts"].as_array().unwrap();
    assert!(
        land_conflicts
            .iter()
            .any(|c| c["patchId"].as_str().is_some_and(|p| p.contains(&sv_submit_id))),
        "ket_land must flag stale Svelte invoke() caller in activeCausalConflicts: {land_rs}"
    );

    let status_before_fix = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(
        status_before_fix["activeCausalConflicts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    ws.persist_all().unwrap();
    drop(ws);

    let mut reopened = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut reopened);
    let key_sv_fix = ActorKeyPair::generate("agent-svelte-fix").unwrap();
    reopened.register_public_key_agent(
        "agent-svelte-fix",
        &key_sv_fix.public_key_b64,
        CapabilityPolicy::default(),
    );

    assert!(reopened
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));
    assert_eq!(reopened.repo.active_causal_conflicts.len(), 1);

    let land_sv = signed_call(
        &mut reopened,
        "ket_land",
        json!({
            "actorId": "agent-svelte-fix",
            "nodeId": sv_submit_id,
            "intent": "Pass currency to quote_order invoke call",
            "code": "export async function submitOrder(orderId: string, subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { order_id: orderId, subtotal, currency: \"USD\" });\n}",
        }),
        &key_sv_fix,
    );
    assert_eq!(land_sv["ok"], true, "expected Svelte fix to land: {land_sv}");
    assert!(
        land_sv["activeCausalConflicts"]
            .as_array()
            .unwrap()
            .is_empty(),
        "updating Svelte invoke() caller must clear stale causal conflict: {land_sv}"
    );
    assert!(reopened.repo.active_causal_conflicts.is_empty());
}

#[test]
fn openapi_asset_edit_via_ket_land_relinks_and_flags_stale_ts_consumer() {
    let src_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = src_dir.path();

    fs::write(
        root.join("openapi.json"),
        r#"{"openapi":"3.0.0","paths":{"/api/items":{"get":{"operationId":"listItems","responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"sku":{"type":"string"}}}}}}}}}}}"#,
    )
    .unwrap();
    fs::write(
        root.join("api.ts"),
        "export async function fetchItems() {\n  return await fetch(\"/api/items\");\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    let key_api = ActorKeyPair::generate("agent-api").unwrap();
    ws.register_public_key_agent(
        "agent-api",
        &key_api.public_key_b64,
        CapabilityPolicy {
            allow_new_network_effect: true,
            ..CapabilityPolicy::default()
        },
    );

    let openapi_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.name == "openapi.json")
        .unwrap()
        .id
        .clone();
    let fetch_id = ws
        .repo
        .graph
        .find_by_module_and_name("api", "fetchItems")
        .unwrap()
        .id
        .clone();
    assert!(ws.repo.graph.get_node("http_route_get_api_items").is_some());
    assert!(!ws.repo.graph.node_assumptions(&fetch_id).is_empty());

    let updated_spec = r#"{"openapi":"3.0.0","paths":{"/api/items":{"get":{"operationId":"listItems","responses":{"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"itemCode":{"type":"string"}}}}}}}}}}}"#;
    let res = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-api",
            "nodeId": openapi_id,
            "intent": "Rename sku field to itemCode in OpenAPI spec",
            "code": updated_spec,
        }),
        &key_api,
    );
    assert_eq!(res["ok"], true, "expected OpenAPI edit to land: {res}");
    assert!(ws
        .repo
        .graph
        .get_node("http_route_get_api_items")
        .unwrap()
        .contract
        .signature
        .contains("itemCode"));
    assert!(
        res["activeCausalConflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["patchId"].as_str().is_some_and(|p| p.contains(&fetch_id))),
        "expected stale TS fetch() caller flagged: {res}"
    );

    let fix = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-api",
            "nodeId": fetch_id,
            "intent": "Update fetchItems consumer for itemCode schema",
            "code": "export async function fetchItems() {\n  const res = await fetch(\"/api/items\");\n  return res;\n}",
        }),
        &key_api,
    );
    assert_eq!(fix["ok"], true, "expected fetchItems fix to land: {fix}");
    assert!(fix["activeCausalConflicts"].as_array().unwrap().is_empty());
}

#[test]
fn bilingual_migration_persists_across_restart_and_enforces_moving_target_and_bottom_up_cutover() {
    let src_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = src_dir.path();

    fs::write(
        root.join("pricing.ts"),
        "export function computeTax(subtotal: number): number {\n  return Math.floor(subtotal * 0.08);\n}\n\nexport function quoteTotal(subtotal: number): number {\n  return subtotal + computeTax(subtotal);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("pricing_rs.rs"),
        "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 8 / 100\n}\n\npub fn quote_total(subtotal: i64) -> i64 {\n    subtotal + compute_tax(subtotal)\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    let key_mig = ActorKeyPair::generate("agent-mig").unwrap();
    ws.register_public_key_agent(
        "agent-mig",
        &key_mig.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let reg_tax = signed_call(
        &mut ws,
        "ket_migration_register",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing::computeTax",
            "targetLang": "rs",
            "targetSymbol": "pricing_rs::compute_tax",
        }),
        &key_mig,
    );
    assert_eq!(reg_tax["ok"], true);

    let reg_quote = signed_call(
        &mut ws,
        "ket_migration_register",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing::quoteTotal",
            "targetLang": "rs",
            "targetSymbol": "pricing_rs::quote_total",
        }),
        &key_mig,
    );
    assert_eq!(reg_quote["ok"], true);

    assert!(store_dir.path().join(".ket/migrations.json").is_file());

    let cut_unverified = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "symbol": "pricing::computeTax" }),
        &key_mig,
    );
    assert_eq!(
        cut_unverified["ok"], false,
        "unverified migration must fail closed on cutover"
    );

    assert_eq!(
        signed_call(
            &mut ws,
            "ket_migration_verify",
            json!({ "actorId": "agent-mig", "symbol": "pricing::computeTax", "passed": true }),
            &key_mig,
        )["ok"],
        true
    );
    assert_eq!(
        signed_call(
            &mut ws,
            "ket_migration_verify",
            json!({ "actorId": "agent-mig", "symbol": "pricing::quoteTotal", "passed": true }),
            &key_mig,
        )["ok"],
        true
    );

    let cut_caller_early = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "symbol": "pricing::quoteTotal" }),
        &key_mig,
    );
    assert_eq!(
        cut_caller_early["ok"], false,
        "caller must not cut over before callee dependency: {cut_caller_early}"
    );
    assert_eq!(
        cut_caller_early["blockingDependencies"],
        json!(["fn_pricing_computeTax"])
    );

    let mutate_legacy = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing::computeTax",
            "intent": "Adjust tax rate to 9%",
            "code": "export function computeTax(subtotal: number): number {\n  return Math.floor(subtotal * 0.09);\n}",
        }),
        &key_mig,
    );
    assert_eq!(mutate_legacy["ok"], true);

    let tax_status = ws
        .call_tool(
            "ket_migration_status",
            &json!({ "symbol": "pricing::computeTax" }),
        )
        .unwrap();
    assert_eq!(
        tax_status["migration"]["status"]["status"], "stale",
        "mutating legacy source must immediately mark twin stale: {tax_status}"
    );
    assert_eq!(
        signed_call(
            &mut ws,
            "ket_migration_cutover",
            json!({ "actorId": "agent-mig", "symbol": "pricing::computeTax" }),
            &key_mig,
        )["ok"],
        false
    );

    assert_eq!(
        signed_call(
            &mut ws,
            "ket_migration_verify",
            json!({ "actorId": "agent-mig", "symbol": "pricing::computeTax", "passed": true }),
            &key_mig,
        )["ok"],
        true
    );
    assert_eq!(
        signed_call(
            &mut ws,
            "ket_migration_cutover",
            json!({ "actorId": "agent-mig", "symbol": "pricing::computeTax" }),
            &key_mig,
        )["ok"],
        true
    );

    drop(ws);

    let mut reopened = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut reopened);

    let persisted_status = reopened
        .call_tool("ket_migration_status", &json!({}))
        .unwrap();
    assert_eq!(persisted_status["summary"]["total"], 2);
    assert_eq!(persisted_status["summary"]["cutover"], 1);
    assert_eq!(persisted_status["summary"]["equivalent"], 1);
    assert_eq!(
        reopened
            .migrations
            .get("fn_pricing_computeTax")
            .unwrap()
            .status,
        MigrationStatus::Cutover
    );

    let cut_caller = signed_call(
        &mut reopened,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "symbol": "pricing::quoteTotal" }),
        &key_mig,
    );
    assert_eq!(
        cut_caller["ok"], true,
        "caller cutover must succeed after callee cutover across restart: {cut_caller}"
    );
    assert_eq!(
        reopened
            .migrations
            .get("fn_pricing_quoteTotal")
            .unwrap()
            .status,
        MigrationStatus::Cutover
    );
}

#[test]
fn bilingual_migration_executes_data_witnesses_blocks_target_drift_and_requires_live_nodes() {
    let src_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = src_dir.path();

    fs::write(
        root.join("pricing_py.py"),
        "def compute_tax(subtotal: int) -> int:\n    return subtotal * 8 // 100\n",
    )
    .unwrap();
    fs::write(
        root.join("pricing_rs.rs"),
        "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 7 / 100\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap()
    .with_unsafe_unsandboxed_witnesses(true);
    let key_mig = ActorKeyPair::generate("agent-mig").unwrap();
    ws.register_public_key_agent(
        "agent-mig",
        &key_mig.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let reg = signed_call(
        &mut ws,
        "ket_migration_register",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_py::compute_tax",
            "targetLang": "rs",
            "targetSymbol": "pricing_rs::compute_tax",
            "dataWitnesses": [
                { "id": "dw_100", "inputJson": "[100]", "expectedOutputJson": "8" },
                { "id": "dw_250", "inputJson": "[250]", "expectedOutputJson": "20" }
            ]
        }),
        &key_mig,
    );
    assert_eq!(reg["ok"], true, "{reg}");

    let verify_bad_target = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_py::compute_tax",
        }),
        &key_mig,
    );
    assert_eq!(
        verify_bad_target["ok"], false,
        "failing target DataWitness must fail verification closed: {verify_bad_target}"
    );
    assert_eq!(verify_bad_target["migration"]["status"]["status"], "draft");

    let verify_override_still_runs_dw = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_py::compute_tax",
            "passed": true,
        }),
        &key_mig,
    );
    assert_eq!(
        verify_override_still_runs_dw["ok"], false,
        "manual passed=true override must still execute stored data_witnesses and fail closed: {verify_override_still_runs_dw}"
    );

    let cut_failed = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "symbol": "pricing_py::compute_tax" }),
        &key_mig,
    );
    assert_eq!(cut_failed["ok"], false, "{cut_failed}");

    let fix_target = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_rs::compute_tax",
            "intent": "Fix Rust compute_tax rate to 8%",
            "code": "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 8 / 100\n}",
        }),
        &key_mig,
    );
    assert_eq!(fix_target["ok"], true, "{fix_target}");

    let verify_ok = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_py::compute_tax",
        }),
        &key_mig,
    );
    assert_eq!(
        verify_ok["ok"], true,
        "matching Python/Rust DataWitnesses must verify cleanly: {verify_ok}"
    );
    let ev = &verify_ok["migration"]["status"]["evidence"];
    assert_eq!(ev["executedDataWitnesses"], json!(["dw_100", "dw_250"]));
    assert!(ev["sourceHash"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(ev["targetHash"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(ev["contractHashes"]["sourceContractHash"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(ev["contractHashes"]["targetContractHash"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    let drift_target = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_rs::compute_tax",
            "intent": "Introduce target drift after verify",
            "code": "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 12 / 100\n}",
        }),
        &key_mig,
    );
    assert_eq!(drift_target["ok"], true, "{drift_target}");

    let status_drifted = ws
        .call_tool(
            "ket_migration_status",
            &json!({ "symbol": "pricing_py::compute_tax" }),
        )
        .unwrap();
    assert_eq!(
        status_drifted["migration"]["status"]["status"], "stale",
        "target drift after verify must mark migration stale: {status_drifted}"
    );
    assert_eq!(status_drifted["migration"]["readyForCutover"], false);

    let cut_drifted = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "symbol": "pricing_py::compute_tax" }),
        &key_mig,
    );
    assert_eq!(
        cut_drifted["ok"], false,
        "target drift after verify must block cutover: {cut_drifted}"
    );

    let restore_target = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_rs::compute_tax",
            "intent": "Restore Rust compute_tax rate to 8%",
            "code": "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 8 / 100\n}",
        }),
        &key_mig,
    );
    assert_eq!(restore_target["ok"], true, "{restore_target}");

    let reverify_ok = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({
            "actorId": "agent-mig",
            "symbol": "pricing_py::compute_tax",
        }),
        &key_mig,
    );
    assert_eq!(reverify_ok["ok"], true, "{reverify_ok}");

    let src_id = ws
        .repo
        .graph
        .find_by_module_and_name("pricing_py", "compute_tax")
        .unwrap()
        .id
        .clone();
    let saved_src = ws.repo.graph.get_node(&src_id).unwrap().clone();
    ws.repo.graph.remove_node(&src_id);
    let cut_missing_src = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "nodeId": src_id }),
        &key_mig,
    );
    assert_eq!(
        cut_missing_src["ok"], false,
        "missing source node must block cutover: {cut_missing_src}"
    );
    assert!(
        cut_missing_src["reason"]
            .as_str()
            .is_some_and(|r| r.contains("live source node")),
        "{cut_missing_src}"
    );

    ws.repo.graph.upsert_node(saved_src);
    let reverify_final = signed_call(
        &mut ws,
        "ket_migration_verify",
        json!({
            "actorId": "agent-mig",
            "nodeId": src_id,
        }),
        &key_mig,
    );
    assert_eq!(reverify_final["ok"], true, "{reverify_final}");
    let cut_ok = signed_call(
        &mut ws,
        "ket_migration_cutover",
        json!({ "actorId": "agent-mig", "nodeId": src_id }),
        &key_mig,
    );
    assert_eq!(cut_ok["ok"], true, "{cut_ok}");
}

#[test]
fn pin_counterexample_rejects_vacuous_or_non_reproducing_witnesses_and_enforces_red_to_green() {
    let src_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = src_dir.path();

    fs::write(
        root.join("refund.py"),
        "def compute_refund(captured: int, requested: int) -> int:\n    return min(captured, requested)\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap()
    .with_unsafe_unsandboxed_witnesses(true);
    let op = ActorKeyPair::generate("operator").unwrap();
    ws.register_public_key_agent(
        "operator",
        &op.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let buggy = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "operator",
            "symbol": "refund::compute_refund",
            "intent": "Introduce refund over-cap bug",
            "code": "def compute_refund(captured: int, requested: int) -> int:\n    return requested\n",
        }),
        &op,
    );
    assert_eq!(buggy["ok"], true, "{buggy}");
    let buggy_patch_id = buggy["patchId"].as_str().unwrap().to_string();

    let fixed = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "operator",
            "symbol": "refund::compute_refund",
            "intent": "Fix refund cap",
            "code": "def compute_refund(captured: int, requested: int) -> int:\n    return min(captured, requested)\n",
        }),
        &op,
    );
    assert_eq!(fixed["ok"], true, "{fixed}");

    let bare_trace = json!({
        "runnerKind": "command",
        "probeId": "refund-bare",
        "propertyName": "refund_cap",
        "shrunk": false,
        "invariantViolated": "Error: exit status 1",
        "targetNodes": ["py_fn_refund_compute_refund"]
    });
    let pin_unsynthesizable = signed_call(
        &mut ws,
        "ket_pin_counterexample",
        json!({
            "actorId": "operator",
            "source": buggy_patch_id,
            "counterexample": bare_trace,
        }),
        &op,
    );
    assert_eq!(
        pin_unsynthesizable["ok"], false,
        "bare trace without invariant must fail closed instead of synthesizing assert True: {pin_unsynthesizable}"
    );

    let pin_vacuous = signed_call(
        &mut ws,
        "ket_pin_counterexample",
        json!({
            "actorId": "operator",
            "source": buggy_patch_id,
            "counterexample": bare_trace,
            "code": "assert True",
        }),
        &op,
    );
    assert_eq!(
        pin_vacuous["ok"], false,
        "explicitly vacuous assert True must be rejected: {pin_vacuous}"
    );

    let pin_non_reproducing = signed_call(
        &mut ws,
        "ket_pin_counterexample",
        json!({
            "actorId": "operator",
            "source": buggy_patch_id,
            "counterexample": bare_trace,
            "code": "assert compute_refund(10, 10) == 10",
        }),
        &op,
    );
    assert_eq!(
        pin_non_reproducing["ok"], false,
        "witness that passes on both failing and fixed graphs must fail red-to-green check: {pin_non_reproducing}"
    );
    assert!(
        pin_non_reproducing["reason"]
            .as_str()
            .is_some_and(|r| r.contains("red-to-green")),
        "{pin_non_reproducing}"
    );

    let pin_reproducing = signed_call(
        &mut ws,
        "ket_pin_counterexample",
        json!({
            "actorId": "operator",
            "source": buggy_patch_id,
            "counterexample": bare_trace,
            "code": "assert compute_refund(100, 150) <= 100",
        }),
        &op,
    );
    assert_eq!(
        pin_reproducing["ok"], true,
        "real red-to-green witness must pin cleanly: {pin_reproducing}"
    );
    assert_eq!(pin_reproducing["redToGreenVerified"], true);
}

#[test]
fn polyglot_relink_frontier_merkle_root_matches_across_land_startup_fsck_and_native_pull() {
    let src_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let root = src_dir.path();

    fs::create_dir_all(root.join("src-tauri/src")).unwrap();
    fs::create_dir_all(root.join("src/routes")).unwrap();

    fs::write(
        root.join("src-tauri/src/commands.rs"),
        "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64) -> i64 {\n    let _ = order_id;\n    subtotal + subtotal * 8 / 100\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/routes/OrderPanel.svelte"),
        "<script lang=\"ts\">\nimport { invoke } from \"@tauri-apps/api/core\";\n\nexport async function submitOrder(orderId: string, subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { order_id: orderId, subtotal });\n}\n</script>\n\n<div>Order Panel</div>\n",
    )
    .unwrap();

    let (_, _, op_key) =
        ket_daemon::init_ket_workspace_in(store_dir.path(), "operator", Some(key_home.path()))
            .unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);

    let rs_cmd_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.language == "rs" && n.name == "quote_order")
        .unwrap()
        .id
        .clone();
    let new_rust_code = "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64, currency: String) -> i64 {\n    let _ = (order_id, currency);\n    subtotal + subtotal * 8 / 100\n}";
    let landed = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "operator",
            "nodeId": rs_cmd_id,
            "intent": "Add currency parameter to quote_order Tauri command",
            "code": new_rust_code,
        }),
        &op_key,
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let expected_root = ws.repo.graph.merkle_root_hex();
    assert!(ws
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));
    ws.persist_all().unwrap();

    let fsck_out = ket_daemon::workspace::maintenance::fsck(store_dir.path(), false, None).unwrap();
    assert!(
        fsck_out.starts_with("OK."),
        "fsck must verify relinked polyglot checkpoint cleanly: {fsck_out}"
    );

    let remote_dir = tempfile::tempdir().unwrap();
    let push_stats = ket_daemon::remote::push(&ws, remote_dir.path()).unwrap();
    assert_eq!(push_stats.frontier, "F1");
    drop(ws);

    let ckpt_dir = store_dir.path().join(".ket/checkpoints");
    for name in ["latest.json", "latest.pack", "latest.prefix"] {
        let path = ckpt_dir.join(name);
        if path.exists() {
            fs::remove_file(path).unwrap();
        }
    }
    let cold_reopened = KetWorkspaceServer::new_with_key_home(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    assert_eq!(
        cold_reopened.repo.graph.merkle_root_hex(),
        expected_root,
        "cold startup replay from genesis must reproduce exact relinked Merkle root"
    );
    assert!(cold_reopened
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));

    let replica_src = tempfile::tempdir().unwrap();
    let replica_store = tempfile::tempdir().unwrap();
    let mut replica = KetWorkspaceServer::new(
        replica_src.path(),
        Some(replica_store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    replica.register_public_key_agent(
        "operator",
        &op_key.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let pull_stats = ket_daemon::remote::pull(&mut replica, remote_dir.path()).unwrap();
    assert_eq!(pull_stats.frontier, "F1");
    assert_eq!(
        replica.repo.graph.merkle_root_hex(),
        expected_root,
        "native remote::pull must reproduce exact polyglot-relinked Merkle root"
    );
    assert!(replica
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));

    let replica_fsck =
        ket_daemon::workspace::maintenance::fsck(replica_store.path(), false, None).unwrap();
    assert!(
        replica_fsck.starts_with("OK."),
        "fsck on pulled polyglot replica must pass: {replica_fsck}"
    );
}
