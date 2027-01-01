//! Deterministic end-to-end tests for bounded asset context reads (#379):
//! - Markdown links, image references, schema references, schema consumers, locale siblings,
//!   and safe fallback for opaque/unsupported assets.
//! - Cycles, missing targets, authorization changes, and zero leakage of denied targets through
//!   names, counts, or truncation flags.
//! - Preserved source-symbol context, witnesses, and active superpositions.
//! - Strictly bounded metadata/body I/O counters on file-backed packed workspaces as unrelated
//!   assets grow.

use ket_core::{VerificationResult, VerificationTimings, Witness};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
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

fn create_packed_asset_scaling_fixture(root: &Path, unrelated_assets: usize) {
    fs::create_dir_all(root.join(".github/ISSUE_TEMPLATE")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("images")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("unrelated")).unwrap();

    fs::write(
        root.join(".github/ISSUE_TEMPLATE/rustdoc.md"),
        "# Rustdoc Issue\n\nRead [Guide](../../docs/guide.md) and see ![Diagram](../../images/diagram.png).\nAlso ignore [Missing](../../docs/nope.md).\n",
    )
    .unwrap();
    fs::write(
        root.join("docs/guide.md"),
        "# Guide\n\nBack to [Rustdoc](../.github/ISSUE_TEMPLATE/rustdoc.md).\n",
    )
    .unwrap();
    fs::write(
        root.join("images/diagram.png"),
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn compute_total(x: i64) -> i64 { x + 1 }\n\
         #[test]\n\
         fn test_compute_total() { assert_eq!(compute_total(1), 2); }\n",
    )
    .unwrap();

    for i in 0..unrelated_assets {
        let subdir = root.join(format!("unrelated/b{:02}", i % 20));
        if i < 20 {
            fs::create_dir_all(&subdir).unwrap();
        }
        let body = format!(
            "# Unrelated Asset {i}\n\nIndependent document {i} with [self](./doc_{i:05}.md).\n"
        );
        fs::write(subdir.join(format!("doc_{i:05}.md")), body).unwrap();
    }
}

#[test]
fn asset_context_references_cycles_missing_targets_and_opaque_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("images")).unwrap();
    fs::create_dir_all(root.join("config")).unwrap();
    fs::create_dir_all(root.join("locales")).unwrap();
    fs::create_dir_all(root.join("blobs")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("docs/guide.md"),
        "# Guide\n\nSee [Install](./install.md), ![Arch](../images/arch.png), \
         <img src=\"../images/logo.svg\" />, and [Missing](./missing.md).\n\
         Mentions `compute_price`.\n",
    )
    .unwrap();
    fs::write(
        root.join("docs/install.md"),
        "# Install\n\nReturn to [Guide](./guide.md).\n",
    )
    .unwrap();
    fs::write(
        root.join("images/arch.png"),
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0",
    )
    .unwrap();
    fs::write(root.join("images/logo.svg"), "<svg viewBox=\"0 0 1 1\"/>").unwrap();
    fs::write(
        root.join("config/app.schema.json"),
        r#"{"type":"object","required":["port"],"properties":{"port":{"type":"integer"}}}"#,
    )
    .unwrap();
    fs::write(
        root.join("config/app.json"),
        r#"{"$schema":"./app.schema.json","port":8080}"#,
    )
    .unwrap();
    fs::write(root.join("locales/en.json"), r#"{"ok":"OK"}"#).unwrap();
    fs::write(root.join("locales/fr.json"), r#"{"ok":"D'accord"}"#).unwrap();
    fs::write(root.join("blobs/weights.bin"), [0u8, 1, 2, 3, 255, 0, 9]).unwrap();
    fs::write(root.join("blobs/notes.customext"), "opaque text note\n").unwrap();
    fs::write(
        root.join("src/pricing.rs"),
        "pub struct PriceCents(pub i64);\n\
         pub fn compute_price(base: PriceCents) -> i64 { base.0 * 2 }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();

    let md_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::docs/guide.md", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(md_read["ok"], true, "{md_read}");
    let md_ctx = &md_read["context"];
    assert_eq!(md_ctx["resourceContext"]["provider"], "markdown");
    assert_eq!(md_ctx["relationshipsTruncated"], false);
    assert!(md_ctx["truncationReason"].is_null());
    assert!(md_ctx["imports"]["internal"].as_array().unwrap().is_empty());
    assert!(md_ctx["types"].as_array().unwrap().is_empty());

    let rels = md_ctx["relationships"].as_array().unwrap();
    assert!(
        rels.iter().any(|r| {
            r["name"] == "docs/install.md"
                && r["relation"] == "markdown_link"
                && r["direction"] == "outgoing"
        }),
        "expected markdown_link to docs/install.md: {md_ctx}"
    );
    assert!(
        rels.iter().any(|r| {
            r["name"] == "images/arch.png"
                && r["relation"] == "image_reference"
                && r["direction"] == "outgoing"
        }),
        "expected image_reference to images/arch.png: {md_ctx}"
    );
    assert!(
        rels.iter().any(|r| {
            r["name"] == "images/logo.svg"
                && r["relation"] == "image_reference"
                && r["direction"] == "outgoing"
        }),
        "expected image_reference to images/logo.svg: {md_ctx}"
    );
    assert!(
        rels.iter().any(|r| {
            r["name"] == "compute_price"
                && r["relation"] == "symbol_reference"
                && r["direction"] == "outgoing"
        }),
        "expected symbol_reference to compute_price: {md_ctx}"
    );
    assert!(
        !rels.iter().any(|r| r["name"] == "blobs/weights.bin"),
        "unrelated opaque assets must not appear in markdown context: {md_ctx}"
    );

    let cfg_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::config/app.json", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(cfg_read["ok"], true, "{cfg_read}");
    assert_eq!(cfg_read["context"]["resourceContext"]["provider"], "structured");
    assert!(
        cfg_read["context"]["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| {
                r["name"] == "config/app.schema.json" && r["relation"] == "schema_reference"
            }),
        "expected schema_reference on config/app.json: {cfg_read}"
    );

    let schema_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::config/app.schema.json", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(schema_read["ok"], true, "{schema_read}");
    assert!(
        schema_read["context"]["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| {
                r["name"] == "config/app.json"
                    && r["relation"] == "schema_consumer"
                    && r["direction"] == "incoming"
            }),
        "expected schema_consumer on config/app.schema.json: {schema_read}"
    );

    let img_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::images/arch.png", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(img_read["ok"], true, "{img_read}");
    assert_eq!(img_read["context"]["resourceContext"]["provider"], "media");
    assert!(
        img_read["context"]["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| {
                r["name"] == "docs/guide.md"
                    && r["direction"] == "incoming"
                    && r["relation"] == "image_reference"
            }),
        "expected image_reference consumer on images/arch.png: {img_read}"
    );

    let bin_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::blobs/weights.bin", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(bin_read["ok"], true, "{bin_read}");
    assert_eq!(bin_read["context"]["resourceContext"]["provider"], "fallback");
    assert!(bin_read["context"]["relationships"]
        .as_array()
        .unwrap()
        .is_empty());

    let unknown_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::blobs/notes.customext", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(unknown_read["ok"], true, "{unknown_read}");
    assert_eq!(
        unknown_read["context"]["resourceContext"]["provider"],
        "fallback"
    );

    let src_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "pricing::compute_price", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(src_read["ok"], true, "{src_read}");
    assert!(
        src_read["context"].get("resourceContext").is_none(),
        "source symbols must preserve standard source-symbol context shape"
    );
    assert!(
        src_read["context"]["types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "PriceCents"),
        "source symbol context must preserve sibling types: {src_read}"
    );
}

#[test]
fn asset_context_authorization_changes_and_zero_denied_target_leakage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("docs/with_secret_link.md"),
        "# Doc\n\nSee [Public](./public_ref.md) and [Secret](../src/restricted_mod.rs).\n",
    )
    .unwrap();
    fs::write(
        root.join("docs/with_missing_link.md"),
        "# Doc\n\nSee [Public](./public_ref.md) and [Missing](../src/nonexistent_mod.rs).\n",
    )
    .unwrap();
    fs::write(root.join("docs/public_ref.md"), "# Public Ref\n").unwrap();
    fs::write(
        root.join("src/restricted_mod.rs"),
        "pub fn top_secret_internal_fn() -> i64 { 42 }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let mut bob_denied = CapabilityPolicy::operator_full();
    bob_denied.allowed_read_modules = vec!["__assets__".into()];
    ws.register_public_key_agent("bob", &bob.public_key_b64, bob_denied);

    let alice_read = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "alice",
                "symbol": "__assets__::docs/with_secret_link.md",
                "includeContext": true
            }),
        )
        .unwrap();
    assert_eq!(alice_read["ok"], true, "{alice_read}");
    assert!(
        alice_read["context"]["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "top_secret_internal_fn"),
        "alice should see linked restricted_mod symbol: {alice_read}"
    );

    let bob_secret_read = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "__assets__::docs/with_secret_link.md",
                "includeContext": true
            }),
        )
        .unwrap();
    assert_eq!(bob_secret_read["ok"], true, "{bob_secret_read}");
    let bob_ctx_serialized = serde_json::to_string(&bob_secret_read["context"]).unwrap();
    assert!(
        !bob_ctx_serialized.contains("top_secret_internal_fn")
            && !bob_ctx_serialized.contains("restricted_mod"),
        "denied target must not leak into bob's context: {bob_ctx_serialized}"
    );
    assert_eq!(bob_secret_read["context"]["relationshipsTruncated"], false);
    assert!(bob_secret_read["context"]["truncationReason"].is_null());

    let bob_missing_read = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "__assets__::docs/with_missing_link.md",
                "includeContext": true
            }),
        )
        .unwrap();
    assert_eq!(bob_missing_read["ok"], true, "{bob_missing_read}");
    assert_eq!(
        bob_secret_read["context"]["relationships"],
        bob_missing_read["context"]["relationships"],
        "denied target must be indistinguishable from a missing target"
    );
    assert_eq!(
        bob_secret_read["context"]["resourceContext"],
        bob_missing_read["context"]["resourceContext"],
        "resourceContext metadata must not create an existence oracle"
    );

    let mut bob_granted = CapabilityPolicy::operator_full();
    bob_granted.allowed_read_modules = vec!["__assets__".into(), "restricted_mod".into()];
    ws.register_public_key_agent("bob", &bob.public_key_b64, bob_granted);

    let bob_after_grant = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "__assets__::docs/with_secret_link.md",
                "includeContext": true
            }),
        )
        .unwrap();
    assert!(
        bob_after_grant["context"]["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "top_secret_internal_fn"),
        "after granting read access, target must appear in context: {bob_after_grant}"
    );

    let mut bob_revoked = CapabilityPolicy::operator_full();
    bob_revoked.allowed_read_modules = vec!["__assets__".into()];
    ws.register_public_key_agent("bob", &bob.public_key_b64, bob_revoked);

    let bob_after_revoke = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "__assets__::docs/with_secret_link.md",
                "includeContext": true
            }),
        )
        .unwrap();
    let revoked_ctx = serde_json::to_string(&bob_after_revoke["context"]).unwrap();
    assert!(
        !revoked_ctx.contains("top_secret_internal_fn")
            && !revoked_ctx.contains("restricted_mod"),
        "after revoking read access, target must disappear immediately: {revoked_ctx}"
    );

    let denied_caller_id = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "restricted_mod::top_secret_internal_fn", "includeContext": false }),
        )
        .unwrap()["nodeId"]
        .as_str()
        .unwrap()
        .to_owned();
    let public_ref_id = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::docs/public_ref.md", "includeContext": false }),
        )
        .unwrap()["nodeId"]
        .as_str()
        .unwrap()
        .to_owned();
    ws.repo.graph.add_edge(
        &denied_caller_id,
        ket_core::Edge {
            to: public_ref_id.as_str().into(),
            kind: ket_core::EdgeKind::UsesResource,
        },
    );

    let alice_incoming = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "alice",
                "symbol": "__assets__::docs/public_ref.md",
                "includeContext": true
            }),
        )
        .unwrap();
    assert!(
        alice_incoming["context"]["callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "top_secret_internal_fn"),
        "alice should see incoming caller from restricted_mod: {alice_incoming}"
    );

    let bob_incoming = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "__assets__::docs/public_ref.md",
                "includeContext": true
            }),
        )
        .unwrap();
    let bob_incoming_str = serde_json::to_string(&bob_incoming["context"]).unwrap();
    assert!(
        !bob_incoming_str.contains("top_secret_internal_fn")
            && !bob_incoming_str.contains("restricted_mod"),
        "denied incoming caller must never leak into bob's asset context: {bob_incoming_str}"
    );
    assert_eq!(bob_incoming["context"]["callersTruncated"], false);
    assert_eq!(bob_incoming["context"]["relationshipsTruncated"], false);
}

#[test]
fn asset_context_bounded_work_counters_stay_invariant_as_unrelated_assets_grow() {
    let mut cold_meta_lookups = Vec::new();
    let mut warm_meta_lookups = Vec::new();
    let mut returned_rel_names = Vec::new();

    for unrelated_assets in [2200usize, 4400usize] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let home = tmp.path().join("ket-home");
        create_packed_asset_scaling_fixture(&root, unrelated_assets);

        init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                .unwrap();
        assert!(
            ws.repo.graph.is_file_backed(),
            "scaling fixture with {unrelated_assets} assets must use file-backed graph storage"
        );

        let before_cold = ws.repo.graph.read_telemetry();
        let cold = ws
            .call_tool(
                "ket_read",
                &json!({
                    "symbol": "__assets__::.github/ISSUE_TEMPLATE/rustdoc.md",
                    "includeContext": true
                }),
            )
            .unwrap();
        let cold_delta = ws.repo.graph.read_telemetry().delta_since(&before_cold);
        assert_eq!(cold["ok"], true, "{cold}");
        assert_eq!(cold_delta.full_materializations, 0);
        assert!(
            cold_delta.meta_lookups <= 24,
            "cold asset context meta_lookups ({}) must stay strictly bounded on {unrelated_assets} unrelated assets",
            cold_delta.meta_lookups
        );
        assert!(
            cold_delta.meta_disk_loads <= 12,
            "cold asset context meta_disk_loads ({}) must stay strictly bounded on {unrelated_assets} unrelated assets",
            cold_delta.meta_disk_loads
        );

        let before_warm = ws.repo.graph.read_telemetry();
        let warm = ws
            .call_tool(
                "ket_read",
                &json!({
                    "symbol": "__assets__::.github/ISSUE_TEMPLATE/rustdoc.md",
                    "includeContext": true
                }),
            )
            .unwrap();
        let warm_delta = ws.repo.graph.read_telemetry().delta_since(&before_warm);
        assert_eq!(warm["ok"], true, "{warm}");
        assert_eq!(warm_delta.full_materializations, 0);
        assert_eq!(
            warm_delta.meta_disk_loads, 0,
            "warm asset context must not thrash metadata block cache on {unrelated_assets} unrelated assets"
        );
        assert_eq!(
            warm_delta.body_disk_loads, 0,
            "warm asset context must not reload bodies from disk"
        );

        let mut names: Vec<String> = warm["context"]["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        assert_eq!(names, vec!["docs/guide.md", "images/diagram.png"]);

        cold_meta_lookups.push(cold_delta.meta_lookups);
        warm_meta_lookups.push(warm_delta.meta_lookups);
        returned_rel_names.push(names);
    }

    assert_eq!(
        cold_meta_lookups[0], cold_meta_lookups[1],
        "cold meta_lookups must be invariant as unrelated assets double from 2200 to 4400"
    );
    assert_eq!(
        warm_meta_lookups[0], warm_meta_lookups[1],
        "warm meta_lookups must be invariant as unrelated assets double from 2200 to 4400"
    );
    assert_eq!(returned_rel_names[0], returned_rel_names[1]);
}

#[test]
fn asset_context_truncation_consistency_and_witness_superposition_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("docs")).unwrap();

    let mut hub_md = String::from("# Hub\n\n");
    for i in 0..45 {
        let name = format!("target_{i:02}.md");
        fs::write(root.join("docs").join(&name), format!("# Target {i}\n")).unwrap();
        let _ = writeln!(hub_md, "- [Target {i}](./{name})");
    }
    fs::write(root.join("docs/hub.md"), &hub_md).unwrap();

    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full).unwrap();
    attach_fast_verifier(&mut ws);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::operator_full());

    let hub_node_id = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::docs/hub.md", "includeContext": false }),
        )
        .unwrap()["nodeId"]
        .as_str()
        .unwrap()
        .to_owned();

    ws.repo.registered_witnesses.register(Witness {
        id: "w_hub_docs".to_string(),
        description: "hub markdown integrity".to_string(),
        code: "assert(true)".to_string(),
        target_nodes: vec![hub_node_id],
    });

    let read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::docs/hub.md", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(read["ok"], true, "{read}");
    let ctx = &read["context"];
    assert_eq!(ctx["relationships"].as_array().unwrap().len(), 32);
    assert_eq!(ctx["relationshipsTruncated"], true);
    assert_eq!(ctx["truncationReason"], "maxReferences");
    assert_eq!(ctx["calleesTruncated"], true);
    assert_eq!(ctx["callersTruncated"], false);
    assert_eq!(ctx["resourceContext"]["truncated"], true);
    assert_eq!(ctx["resourceContext"]["truncationReason"], "maxReferences");
    assert!(
        ctx["witnesses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["id"] == "w_hub_docs"),
        "registered witness on asset must be preserved: {ctx}"
    );

    let f0 = ws.repo.frontier_id();
    let land1 = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "__assets__::docs/target_00.md",
            "baseFrontier": f0,
            "intent": "alice edit",
            "code": "# Target 0\n\nAlice update.\n"
        }),
        &alice,
    );
    assert_eq!(land1["ok"], true, "{land1}");
    let land2 = signed_land(
        &mut ws,
        json!({
            "actorId": "bob",
            "symbol": "__assets__::docs/target_00.md",
            "baseFrontier": f0,
            "intent": "bob edit",
            "code": "# Target 0\n\nBob update.\n"
        }),
        &bob,
    );
    assert_eq!(land2["status"], "superposition", "{land2}");

    let sup_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "__assets__::docs/target_00.md", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(sup_read["hasActiveSuperposition"], true, "{sup_read}");
    assert_eq!(sup_read["context"]["hasActiveSuperposition"], true);
    assert_eq!(sup_read["context"]["superposition"]["variantCount"], 2);
    assert!(sup_read["context"]["conflictSummary"]
        .as_str()
        .unwrap()
        .contains("superposition"));
}
