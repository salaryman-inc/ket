//! Local daemon tests for Issue #304: speculative vs confirmed proposal refresh separation,
//! verification cache reuse vs incompatible-evidence invalidation, incomplete refresh surfacing,
//! and exactly-once integration.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    CausalPatch, GraphOp, RefreshStateKind, SemanticGraph, VerificationResult, VerificationTimings,
    Witness, WitnessResult,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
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

fn make_py_workspace() -> (
    tempfile::TempDir,
    KetWorkspaceServer,
    ActorKeyPair,
    ActorKeyPair,
    ActorKeyPair,
) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pricing.py"),
        "def rate() -> int:\n    return 10\n\ndef compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 100\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("shipping.py"),
        "def estimate_shipping(weight: int) -> int:\n    return weight * 5\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
    let key_a = ActorKeyPair::generate("agent-a").unwrap();
    let key_b = ActorKeyPair::generate("agent-b").unwrap();
    let key_op = ActorKeyPair::generate("operator").unwrap();
    ws.register_public_key_agent(
        "agent-a",
        &key_a.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "agent-b",
        &key_b.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "operator",
        &key_op.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    (dir, ws, key_a, key_b, key_op)
}

#[test]
fn speculative_preview_vs_confirmed_state_and_cache_reuse_vs_invalidation() {
    let (_dir, mut ws, key_a, key_b, key_op) = make_py_workspace();

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    ws.set_custom_verifier(Some(Arc::new(
        move |graph: &SemanticGraph, witnesses: &[Witness]| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            let ok = graph
                .nodes
                .values()
                .all(|n| !n.body.contains("BROKEN_MARKER"));
            VerificationResult {
                ok,
                type_errors: if ok {
                    vec![]
                } else {
                    vec!["broken marker detected".into()]
                },
                witness_results: witnesses
                    .iter()
                    .map(|w| WitnessResult {
                        witness_id: w.id.clone(),
                        description: w.description.clone(),
                        passed: ok,
                        error: None,
                        sandbox: None,
                        counterexample: None,
                    })
                    .collect(),
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        },
    )));

    let land_tax = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "pricing::compute_tax",
            "code": "def compute_tax(subtotal: int) -> int:\n    return (subtotal * rate() + 50) // 100\n",
        }),
        &key_a,
    );
    assert_eq!(land_tax["ok"], true, "{land_tax}");
    let tax_pid = land_tax["patchId"].as_str().unwrap().to_owned();

    let create_tax = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "tax-opt",
            "author": "agent-a",
            "baseTrack": "staging",
            "patchIds": [tax_pid],
        }),
        &key_a,
    );
    assert_eq!(create_tax["ok"], true, "{create_tax}");

    let inspect_confirmed = signed_call(
        &mut ws,
        "ket_proposal_inspect",
        json!({"slug": "tax-opt", "actorId": "agent-a"}),
        &key_a,
    );
    assert_eq!(inspect_confirmed["ok"], true, "{inspect_confirmed}");
    assert_eq!(inspect_confirmed["stateKind"], "confirmed");
    assert_eq!(inspect_confirmed["refreshComplete"], true);

    let ship_node_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "estimate_shipping")
        .unwrap()
        .id
        .clone();
    let candidate_disjoint = CausalPatch {
        metadata: BTreeMap::new(),
        id: "cand_ship_spec".into(),
        author: "agent-b".into(),
        intent: "speculative-preview".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: ship_node_id,
            new_body: "def estimate_shipping(weight: int) -> int:\n    return weight * 9\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };

    let confirmed_frontier_before = ws.tracks.proposals["tax-opt"].base_frontier.clone();
    let confirmed_rebase_before = ws.tracks.proposals["tax-opt"].rebase_count;
    let spec = ws.preview_proposal_refresh("staging", &[candidate_disjoint]);
    assert_eq!(spec.state_kind, RefreshStateKind::Speculative);
    assert!(spec.complete);
    assert_eq!(spec.results.len(), 1);
    assert_eq!(spec.results[0].slug, "tax-opt");
    assert_eq!(spec.results[0].state_kind, RefreshStateKind::Speculative);
    assert!(spec.results[0].clean);
    assert!(spec.results[0].dependency_reused);
    assert_eq!(
        ws.tracks.proposals["tax-opt"].base_frontier, confirmed_frontier_before,
        "speculative preview must not mutate confirmed base_frontier"
    );
    assert_eq!(
        ws.tracks.proposals["tax-opt"].rebase_count, confirmed_rebase_before,
        "speculative preview must not increment confirmed rebase_count"
    );

    let land_tax_v2 = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "pricing::compute_tax",
            "code": "def compute_tax(subtotal: int) -> int:\n    return (subtotal * rate() + 99) // 100\n",
        }),
        &key_a,
    );
    assert_eq!(land_tax_v2["ok"], true, "{land_tax_v2}");

    let initial_ver = ws.verify_proposal("tax-opt").unwrap();
    assert!(initial_ver.ok);

    let land_ship = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-b",
            "symbol": "shipping::estimate_shipping",
            "code": "def estimate_shipping(weight: int) -> int:\n    return weight * 7\n",
        }),
        &key_b,
    );
    assert_eq!(land_ship["ok"], true, "{land_ship}");
    let ship_pid = land_ship["patchId"].as_str().unwrap().to_owned();
    let create_ship = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "ship-up",
            "author": "agent-b",
            "baseTrack": "staging",
            "patchIds": [ship_pid],
        }),
        &key_b,
    );
    assert_eq!(create_ship["ok"], true, "{create_ship}");
    let calls_before_disjoint_int = calls.load(Ordering::SeqCst);
    let int_ship = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "ship-up",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(int_ship["ok"], true, "{int_ship}");
    assert_eq!(ws.tracks.proposals["tax-opt"].rebase_count, 1);

    let disjoint_ver = ws.verify_proposal("tax-opt").unwrap();
    assert!(disjoint_ver.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before_disjoint_int,
        "compatible disjoint rebase and verify_proposal must reuse verification cache with zero re-executions"
    );
    assert!(disjoint_ver.timings.cache_hits >= 1);

    let land_leaf = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-b",
            "symbol": "pricing::rate",
            "code": "def rate() -> int:\n    return 25\n",
        }),
        &key_b,
    );
    assert_eq!(land_leaf["ok"], true, "{land_leaf}");
    let leaf_pid = land_leaf["patchId"].as_str().unwrap().to_owned();
    let create_leaf = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "leaf-rate",
            "author": "agent-b",
            "baseTrack": "staging",
            "patchIds": [leaf_pid],
        }),
        &key_b,
    );
    assert_eq!(create_leaf["ok"], true, "{create_leaf}");
    let calls_before_dep_int = calls.load(Ordering::SeqCst);
    let misses_before_dep_int = ws.verification_cache.stats().misses;
    let int_leaf = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "leaf-rate",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(int_leaf["ok"], true, "{int_leaf}");
    assert_eq!(ws.tracks.proposals["tax-opt"].rebase_count, 2);

    let dep_ver = ws.verify_proposal("tax-opt").unwrap();
    assert!(dep_ver.ok);
    assert!(
        calls.load(Ordering::SeqCst) > calls_before_dep_int
            && ws.verification_cache.stats().misses > misses_before_dep_int,
        "overlapping dependency edit in pricing::rate must invalidate verification cache and re-execute"
    );

    let int_tax_first = signed_call(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "tax-opt",
            "toTrack": "staging",
            "integratedBy": "operator",
        }),
        &key_op,
    );
    assert_eq!(int_tax_first["ok"], true, "{int_tax_first}");
    let int_tax_second = ws.call_tool(
        "ket_integrate",
        &json!({
            "proposalSlug": "tax-opt",
            "toTrack": "staging",
            "integratedBy": "operator",
            "prepareOnly": true,
        }),
    );
    assert!(
        int_tax_second.is_err() || int_tax_second.as_ref().is_ok_and(|v| v["ok"] == false),
        "exactly-once integration must reject second integration attempt: {int_tax_second:?}"
    );
}

#[test]
fn incomplete_refresh_is_surfaced_in_inspect_and_blocks_integration() {
    let (_dir, mut ws, key_a, _key_b, key_op) = make_py_workspace();

    let land_tax = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "agent-a",
            "symbol": "pricing::compute_tax",
            "code": "def compute_tax(subtotal: int) -> int:\n    return subtotal * rate() // 99\n",
        }),
        &key_a,
    );
    assert_eq!(land_tax["ok"], true, "{land_tax}");
    let tax_pid = land_tax["patchId"].as_str().unwrap().to_owned();

    let create_tax = signed_call(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "tax-stale",
            "author": "agent-a",
            "baseTrack": "staging",
            "patchIds": [tax_pid],
        }),
        &key_a,
    );
    assert_eq!(create_tax["ok"], true, "{create_tax}");

    let corrupt_patch = CausalPatch {
        metadata: BTreeMap::new(),
        id: "p_corrupt_staging".into(),
        author: "operator".into(),
        intent: "corrupt-base".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: "nonexistent_node_id".into(),
            new_body: "def ghost(): pass\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: true,
        authorization: None,
    };
    ws.tracks.record_patch(corrupt_patch.clone());
    let staging = ws.tracks.tracks.get_mut("staging").unwrap();
    staging.patch_ids.push(corrupt_patch.id);
    staging.frontier_index += 1;

    let report = ws.tracks.refresh_all_proposals_report();
    assert!(!report.complete);
    assert_eq!(report.incomplete_proposals.len(), 1);
    assert_eq!(report.incomplete_proposals[0].slug, "tax-stale");

    let inspect = signed_call(
        &mut ws,
        "ket_proposal_inspect",
        json!({"slug": "tax-stale", "actorId": "agent-a"}),
        &key_a,
    );
    assert_eq!(inspect["ok"], true, "{inspect}");
    assert_eq!(inspect["stateKind"], "confirmed");
    assert_eq!(inspect["refreshComplete"], false);
    assert_eq!(inspect["state"], "blocked");
    assert!(
        inspect["incompleteRefresh"]["slug"] == "tax-stale",
        "incompleteRefresh details must be surfaced explicitly: {inspect}"
    );
    assert!(
        inspect["outstandingGates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "compatibility"),
        "{inspect}"
    );

    let blocked_prep = ws
        .call_tool(
            "ket_integrate",
            &json!({
                "proposalSlug": "tax-stale",
                "toTrack": "staging",
                "integratedBy": "operator",
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(blocked_prep["ok"], true, "{blocked_prep}");
    let payload = B64
        .decode(blocked_prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    let blocked = ws.call_tool(
        "ket_integrate",
        &json!({
            "proposalSlug": "tax-stale",
            "toTrack": "staging",
            "integratedBy": "operator",
            "prepareOnly": false,
            "nonce": blocked_prep["nonce"],
            "timestamp": blocked_prep["timestamp"],
            "signature": key_op.sign_bytes(&payload).unwrap(),
        }),
    );
    assert!(
        blocked.is_err() || blocked.as_ref().is_ok_and(|v| v["ok"] == false),
        "incompletely refreshed proposal must fail closed on integration: {blocked:?}"
    );
}
