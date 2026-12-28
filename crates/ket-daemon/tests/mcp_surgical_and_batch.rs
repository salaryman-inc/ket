//! Integration tests for Issue #188: surgical `edits`, strict unified `patch`,
//! projected `file` targeting, same-file disjoint commutation, atomic `changes` batches,
//! and fail-closed policy enforcement in `ket_check` and `ket_land`.

use ket_core::{ConfidentialityMode, VerificationResult, VerificationTimings};
use ket_crypto::{sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{sign_read_args, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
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

#[test]
fn surgical_edits_and_unified_patch_on_symbol_and_file_with_fail_closed_validation() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n\nexport function computeTotal(amount: number): number {\n  const subtotal = amount;\n  const fee = amount;\n  return subtotal + computeTax(fee);\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());

    let check_edits = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "src__pricing::computeTax",
                "edits": [
                    { "old": "0.08", "new": "0.09" }
                ]
            }),
        )
        .unwrap();
    assert_eq!(check_edits["ok"], true, "{check_edits}");
    assert_eq!(check_edits["opCount"], 1);

    let missing_err = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "src__pricing::computeTax",
                "edits": [
                    { "old": "0.99999", "new": "0.09" }
                ]
            }),
        )
        .unwrap_err();
    assert!(missing_err.contains("not found"), "{missing_err}");
    assert!(missing_err.contains("Nearest snippet"), "{missing_err}");

    let ambiguous_err = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "src__pricing::computeTotal",
                "edits": [
                    { "old": "= amount;", "new": "= amount + 1;" }
                ]
            }),
        )
        .unwrap_err();
    assert!(ambiguous_err.contains("matched 2 times"), "{ambiguous_err}");

    let land_sym = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "src__pricing::computeTax",
            "intent": "Bump tax rate to 9%",
            "edits": [
                { "old": "return Math.floor(amount * 0.08);", "new": "return Math.floor(amount * 0.09);" }
            ]
        }),
        &alice,
    );
    assert_eq!(land_sym["status"], "collapsed", "{land_sym}");

    let read_file = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "alice", "file": "src/pricing.ts" }),
        )
        .unwrap();
    let numbered = read_file["code"].as_str().unwrap();
    assert!(numbered.contains("0.09"), "{numbered}");

    let good_patch = "--- a/src/pricing.ts\n+++ b/src/pricing.ts\n@@ -1,3 +1,3 @@\n export function computeTax(amount: number): number {\n-  return Math.floor(amount * 0.09);\n+  return Math.floor(amount * 0.10);\n }\n";
    let check_patch = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "file": "src/pricing.ts",
                "patch": good_patch
            }),
        )
        .unwrap();
    assert_eq!(check_patch["ok"], true, "{check_patch}");
    assert_eq!(
        check_patch["opCount"], 1,
        "file patch must emit only the changed declaration: {check_patch}"
    );

    let bad_patch = "--- a/src/pricing.ts\n+++ b/src/pricing.ts\n@@ -1,3 +1,3 @@\n export function computeTax(amount: number): number {\n-  return Math.floor(amount * 0.55);\n+  return Math.floor(amount * 0.10);\n }\n";
    let patch_err = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "file": "src/pricing.ts",
                "patch": bad_patch
            }),
        )
        .unwrap_err();
    assert!(patch_err.contains("mismatch"), "{patch_err}");

    let land_patch = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "file": "src/pricing.ts",
            "intent": "Bump tax rate to 10% via unified patch",
            "patch": good_patch
        }),
        &alice,
    );
    assert_eq!(land_patch["status"], "collapsed", "{land_patch}");

    let created_file = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "file": "src/discounts.ts",
            "intent": "Add discounts module via file path",
            "code": "export function discount(amount: number): number {\n  return Math.floor(amount * 0.05);\n}\n"
        }),
        &alice,
    );
    assert_eq!(created_file["status"], "collapsed", "{created_file}");
    let read_new = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "alice", "file": "src/discounts.ts" }),
        )
        .unwrap();
    assert_eq!(read_new["ok"], true, "{read_new}");
    assert!(read_new["code"].as_str().unwrap().contains("discount"));
}

#[test]
fn concurrent_surgical_file_edits_to_different_symbols_commute_cleanly() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n\nexport function computeShipping(amount: number): number {\n  return amount > 5000 ? 0 : 500;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let read_a = sign_read_args(&alice, json!({ "file": "src/pricing.ts" }), None).unwrap();
    let res_a = ws.call_tool("ket_read", &read_a).unwrap();
    assert_eq!(res_a["baseFrontier"], "F0");
    assert_eq!(res_a["readTracked"], true);

    let read_b = sign_read_args(&bob, json!({ "file": "src/pricing.ts" }), None).unwrap();
    let res_b = ws.call_tool("ket_read", &read_b).unwrap();
    assert_eq!(res_b["baseFrontier"], "F0");
    assert_eq!(res_b["readTracked"], true);

    let land_a = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "file": "src/pricing.ts",
            "intent": "Update tax rate",
            "edits": [{ "old": "0.08", "new": "0.09" }]
        }),
        &alice,
    );
    assert_eq!(land_a["status"], "collapsed", "{land_a}");
    assert_eq!(land_a["frontier"], "F1");

    let land_b = signed_land(
        &mut ws,
        json!({
            "actorId": "bob",
            "file": "src/pricing.ts",
            "intent": "Update free shipping threshold",
            "edits": [{ "old": "5000 ? 0 : 500", "new": "4000 ? 0 : 600" }]
        }),
        &bob,
    );
    assert_eq!(
        land_b["status"], "collapsed",
        "disjoint surgical edits to different symbols in the same projected file must commute: {land_b}"
    );
    assert_eq!(land_b["frontier"], "F2");
    assert!(ws.repo.active_superpositions.is_empty());

    let final_file = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "alice", "file": "src/pricing.ts" }),
        )
        .unwrap();
    let code = final_file["code"].as_str().unwrap();
    assert!(code.contains("0.09"), "missing alice's edit: {code}");
    assert!(
        code.contains("4000 ? 0 : 600"),
        "missing bob's edit: {code}"
    );
}

#[test]
fn atomic_batch_changes_enforces_policy_and_prevents_snippet_leakage() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function computeTax(amount: number): number {\n  return Math.floor(amount * 0.08);\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/orders.ts"),
        "import { computeTax } from './pricing';\n\nexport function orderTotal(amount: number): number {\n  return amount + computeTax(amount);\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/vault.ts"),
        "export function secretFormula(): string {\n  return 'SUPER_SECRET_FORMULA_TOKEN';\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/margin.ts"),
        "export function marginSecret(x: number): number {\n  return x * 42;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let full_actor = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent(
        "alice",
        &full_actor.public_key_b64,
        CapabilityPolicy::default(),
    );

    let limited = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &limited.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec![
                "src__pricing".into(),
                "src__orders".into(),
                "src__margin".into(),
            ],
            ..CapabilityPolicy::default()
        },
    );

    let denied_check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "bob",
                "symbol": "src__vault::secretFormula",
                "edits": [{ "old": "WRONG_GUESS", "new": "x" }]
            }),
        )
        .unwrap();
    assert_eq!(denied_check["ok"], false, "{denied_check}");
    assert_eq!(denied_check["status"], "security_rejected");
    assert!(
        !denied_check
            .to_string()
            .contains("SUPER_SECRET_FORMULA_TOKEN"),
        "denied surgical check must never leak target body snippet: {denied_check}"
    );

    let denied_batch = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "bob",
                "changes": [
                    { "symbol": "src__pricing::computeTax", "edits": [{ "old": "0.08", "new": "0.09" }] },
                    { "file": "src/vault.ts", "edits": [{ "old": "WRONG_GUESS", "new": "x" }] }
                ]
            }),
        )
        .unwrap();
    assert_eq!(denied_batch["ok"], false, "{denied_batch}");
    assert_eq!(denied_batch["status"], "security_rejected");
    assert!(
        !denied_batch
            .to_string()
            .contains("SUPER_SECRET_FORMULA_TOKEN"),
        "denied batch must fail closed without leaking snippets: {denied_batch}"
    );

    let admin = ActorKeyPair::generate("admin").unwrap();
    let admin_enc = ActorEncryptionKeyPair::generate_bound(&admin).unwrap();
    let mut admin_pol = CapabilityPolicy::default();
    admin_pol.grant_operator_capabilities();
    ws.register_public_key_agent("admin", &admin.public_key_b64, admin_pol);
    ws.register_actor_encryption_key(&admin_enc.public_only(), Some(&admin))
        .unwrap();
    ws.set_module_confidentiality(
        "code/margin",
        "src__margin",
        ConfidentialityMode::BodyOnly,
        Some(&admin),
        Some(&admin_enc),
        None,
    )
    .unwrap();

    let conf_denied = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "bob",
                "file": "src/margin.ts",
                "edits": [{ "old": "WRONG", "new": "RIGHT" }]
            }),
        )
        .unwrap();
    assert_eq!(conf_denied["ok"], false, "{conf_denied}");
    assert_eq!(conf_denied["status"], "security_rejected");
    assert!(
        conf_denied["reason"]
            .as_str()
            .is_some_and(|r| r.contains("confidentiality")),
        "{conf_denied}"
    );

    let entries_before = ws.log.entries.len();
    let refactor_batch = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "intent": "Add tax rate param and update caller + new test file atomically",
            "changes": [
                {
                    "symbol": "src__pricing::computeTax",
                    "edits": [
                        { "old": "computeTax(amount: number): number", "new": "computeTax(amount: number, rate: number): number" },
                        { "old": "0.08", "new": "rate" }
                    ]
                },
                {
                    "file": "src/orders.ts",
                    "edits": [
                        { "old": "computeTax(amount)", "new": "computeTax(amount, 0.09)" }
                    ]
                },
                {
                    "file": "tests/pricing.test.ts",
                    "code": "import { orderTotal } from '../src/orders';\nexport function testOrder() { return orderTotal(100); }\n"
                }
            ]
        }),
        &full_actor,
    );
    assert_eq!(refactor_batch["status"], "collapsed", "{refactor_batch}");
    assert_eq!(
        ws.log.entries.len(),
        entries_before + 1,
        "atomic batch must land as one CausalPatch"
    );
    assert_eq!(ws.log.entries.last().unwrap().patch.mutates.len(), 3);
}
