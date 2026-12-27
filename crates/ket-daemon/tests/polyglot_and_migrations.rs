use ket_core::{MigrationStatus, NodeKind, SemanticGraph, VerificationResult, VerificationTimings, Witness};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::json;
use std::fs;
use std::sync::Arc;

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
    ws.ensure_agent("agent-rust").unwrap();
    ws.ensure_agent("agent-svelte").unwrap();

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

    let land_rs = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-rust",
                "nodeId": rs_cmd_id,
                "intent": "Add currency parameter to quote_order Tauri command",
                "code": new_rust_code,
            }),
        )
        .unwrap();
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
    reopened.ensure_agent("agent-svelte-fix").unwrap();

    assert!(reopened
        .repo
        .graph
        .get_node("tauri_cmd_quote_order")
        .unwrap()
        .contract
        .signature
        .contains("currency: String"));
    assert_eq!(reopened.repo.active_causal_conflicts.len(), 1);

    let land_sv = reopened
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-svelte-fix",
                "nodeId": sv_submit_id,
                "intent": "Pass currency to quote_order invoke call",
                "code": "export async function submitOrder(orderId: string, subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { order_id: orderId, subtotal, currency: \"USD\" });\n}",
            }),
        )
        .unwrap();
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
    ws.ensure_agent("agent-api").unwrap();
    ws.policies
        .get_mut("agent-api")
        .unwrap()
        .allow_new_network_effect = true;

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
    let res = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-api",
                "nodeId": openapi_id,
                "intent": "Rename sku field to itemCode in OpenAPI spec",
                "code": updated_spec,
            }),
        )
        .unwrap();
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

    let fix = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-api",
                "nodeId": fetch_id,
                "intent": "Update fetchItems consumer for itemCode schema",
                "code": "export async function fetchItems() {\n  const res = await fetch(\"/api/items\");\n  return res;\n}",
            }),
        )
        .unwrap();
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

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    ws.ensure_agent("agent-mig").unwrap();

    let reg_tax = ws
        .call_tool(
            "ket_migration_register",
            &json!({
                "symbol": "pricing::computeTax",
                "targetLang": "rs",
                "targetNodeId": "rs_fn_pricing_compute_tax",
            }),
        )
        .unwrap();
    assert_eq!(reg_tax["ok"], true);

    let reg_quote = ws
        .call_tool(
            "ket_migration_register",
            &json!({
                "symbol": "pricing::quoteTotal",
                "targetLang": "rs",
                "targetNodeId": "rs_fn_pricing_quote_total",
            }),
        )
        .unwrap();
    assert_eq!(reg_quote["ok"], true);

    assert!(store_dir.path().join(".ket/migrations.json").is_file());

    let cut_unverified = ws
        .call_tool(
            "ket_migration_cutover",
            &json!({ "symbol": "pricing::computeTax" }),
        )
        .unwrap();
    assert_eq!(
        cut_unverified["ok"], false,
        "unverified migration must fail closed on cutover"
    );

    assert_eq!(
        ws.call_tool(
            "ket_migration_verify",
            &json!({ "symbol": "pricing::computeTax", "passed": true }),
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(
        ws.call_tool(
            "ket_migration_verify",
            &json!({ "symbol": "pricing::quoteTotal", "passed": true }),
        )
        .unwrap()["ok"],
        true
    );

    let cut_caller_early = ws
        .call_tool(
            "ket_migration_cutover",
            &json!({ "symbol": "pricing::quoteTotal" }),
        )
        .unwrap();
    assert_eq!(
        cut_caller_early["ok"], false,
        "caller must not cut over before callee dependency: {cut_caller_early}"
    );
    assert_eq!(
        cut_caller_early["blockingDependencies"],
        json!(["fn_pricing_computeTax"])
    );

    let mutate_legacy = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-mig",
                "symbol": "pricing::computeTax",
                "intent": "Adjust tax rate to 9%",
                "code": "export function computeTax(subtotal: number): number {\n  return Math.floor(subtotal * 0.09);\n}",
            }),
        )
        .unwrap();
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
        ws.call_tool(
            "ket_migration_cutover",
            &json!({ "symbol": "pricing::computeTax" }),
        )
        .unwrap()["ok"],
        false
    );

    assert_eq!(
        ws.call_tool(
            "ket_migration_verify",
            &json!({ "symbol": "pricing::computeTax", "passed": true }),
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(
        ws.call_tool(
            "ket_migration_cutover",
            &json!({ "symbol": "pricing::computeTax" }),
        )
        .unwrap()["ok"],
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

    let cut_caller = reopened
        .call_tool(
            "ket_migration_cutover",
            &json!({ "symbol": "pricing::quoteTotal" }),
        )
        .unwrap();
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
