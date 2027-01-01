//! Comprehensive integration tests for `#393`: surgical excision of selected patch IDs
//! and change sets while preserving independent siblings, signed audit evidence,
//! persistent invariants, protected witnesses, approval invalidation, quarantine vs.
//! explicit additional-removals blocking, sync convergence, `KETL2` compaction, crash
//! recovery, and `#403` execution-model separation.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    ActorType, Edge, EdgeKind, FinalityState, GraphOp, Principal, VerificationResult,
    VerificationTimings, Witness,
};
use ket_crypto::change_set::{
    cosign_change_set, sign_change_set, sign_format_activation, verify_inclusion_proof,
    ApplicationConstraints, AuthorizationContext, ChangeSetBuildParams, ChangeSetReplayGuard,
    ChangeSetWriteGate, FormatActivationPayload, MemberPatchPayload, PersistentInvariant,
    PersistentInvariantKind, SignedChangeSet, MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{ActorKeyPair, CapabilityPolicy};
use ket_workspace::gc::{run_local_gc, GcOptions};
use ket_workspace::log_pack_v2::LogPackV2Index;
use ket_workspace::remote::{self, verify_excision_sync_records_mixed};
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{
    init_ket_workspace_in, recover_workspace_transaction, KetWorkspaceServer, McpProfile,
    WorkspaceChangeSetPublishOptions,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn write_py_repo(src: &Path) {
    fs::create_dir_all(src).unwrap();
    fs::write(src.join("mod_a.py"), "def alpha():\n    return 1\n").unwrap();
    fs::write(src.join("mod_b.py"), "def beta():\n    return 2\n").unwrap();
    fs::write(src.join("mod_c.py"), "def gamma():\n    return 3\n").unwrap();
    fs::write(src.join("mod_d.py"), "def delta():\n    return 4\n").unwrap();
    fs::write(src.join("mod_e.py"), "def epsilon():\n    return 5\n").unwrap();
    fs::write(src.join("mod_f.py"), "def zeta():\n    return 6\n").unwrap();
}

struct TestEnv {
    _dir: tempfile::TempDir,
    src: PathBuf,
    store: PathBuf,
    ws: KetWorkspaceServer,
    operator: ActorKeyPair,
    alice: ActorKeyPair,
    bob: ActorKeyPair,
    carol: ActorKeyPair,
    reviewer: ActorKeyPair,
}

fn setup_v2_env() -> TestEnv {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let store = src.clone();
    let key_home = dir.path().join("ket-home");
    write_py_repo(&src);

    let (_, _, operator) = init_ket_workspace_in(&src, "operator", Some(&key_home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&src, None, McpProfile::Full, Some(key_home)).unwrap();
    assert!(
        !ws.change_set_write_gate().is_enabled(),
        "production default write gate must stay disabled"
    );
    assert!(
        !ws.change_set_publication_active(),
        "fresh workspace must remain on v1 by default"
    );

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let carol = ActorKeyPair::generate("carol").unwrap();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();

    for (kp, policy) in [
        (&alice, CapabilityPolicy::operator_full()),
        (&bob, CapabilityPolicy::operator_full()),
        (&carol, CapabilityPolicy::operator_full()),
        (&reviewer, CapabilityPolicy::operator_full()),
    ] {
        ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
        ws.policies.insert(kp.actor_id.clone(), policy);
        ws.human_actors.insert(kp.actor_id.clone());
    }
    ws.persist_all().unwrap();

    let activation = sign_format_activation(
        &operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: operator.actor_id.clone(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: 1_767_225_600,
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        Some(1_767_225_600),
    )
    .unwrap();

    TestEnv {
        _dir: dir,
        src,
        store,
        ws,
        operator,
        alice,
        bob,
        carol,
        reviewer,
    }
}

fn find_node(ws: &KetWorkspaceServer, module: &str, name: &str) -> String {
    ws.repo
        .graph
        .nodes
        .values()
        .find(|n| n.module == module && n.name == name)
        .unwrap_or_else(|| panic!("missing node {module}::{name}"))
        .id
        .clone()
}

#[allow(clippy::too_many_arguments)]
fn member_mutate(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
    node_id: &str,
    new_body: &str,
    read_deps: Vec<String>,
    new_edges: Vec<Edge>,
    witnesses: Vec<Witness>,
    co_signed: bool,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: vec![],
        author: author.into(),
        base_frontier: base_frontier.into(),
        co_signed,
        goal_id: None,
        intent: format!("edit {patch_id}"),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.into(),
            new_body: new_body.into(),
            new_edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents,
        patch_id: patch_id.into(),
        principal: Some(Principal {
            actor_id: author.into(),
            actor_type: ActorType::Human,
            delegated_by: author.into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps,
        removed_witnesses: vec![],
        witnesses,
    }
}

fn publish_cs(
    ws: &mut KetWorkspaceServer,
    author: &ActorKeyPair,
    cosigner: Option<&ActorKeyPair>,
    members: Vec<MemberPatchPayload>,
    persistent_invariants: Vec<PersistentInvariant>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let requires_cosign = cosigner.is_some() || members.iter().any(|m| m.co_signed);
    let mut constraints = ApplicationConstraints::atomic_default(requires_cosign);
    constraints.persistent_invariants = persistent_invariants;

    let params = ChangeSetBuildParams {
        author: author.actor_id.clone(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: "dev".into(),
        },
        application_constraints: constraints,
        base_frontier: base_frontier.clone(),
        goal_id: None,
        intent: format!("change set by {}", author.actor_id),
        metadata: BTreeMap::new(),
        parents: vec![],
        principal: Some(Principal {
            actor_id: author.actor_id.clone(),
            actor_type: ActorType::Human,
            delegated_by: author.actor_id.clone(),
            session_id: None,
        }),
        repository: ws.repository_binding().unwrap(),
    };
    let mut signed = sign_change_set(author, &params, members).unwrap();
    if let Some(cosig) = cosigner {
        let csig = cosign_change_set(
            cosig,
            &signed.envelope,
            None,
            &["actor_approval", "track_landing"],
        )
        .unwrap();
        signed.envelope.cosignatures.push(csig);
    }

    let cosigner_certs = BTreeMap::new();
    let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    opts.verify.expected_target_track = Some("dev");
    opts.verify.expected_base_frontier = Some(&base_frontier);
    let replay_guard = ChangeSetReplayGuard::default();
    ws.publish_signed_change_set_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        &signed,
        &opts,
        &replay_guard,
        None,
    )
    .unwrap();
    signed
}

fn signed_rpc(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    signer: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    let payload = B64
        .decode(prep["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    let sig = signer.sign_bytes(&payload).unwrap();
    args["nonce"] = prep["nonce"].clone();
    args["timestamp"] = prep["timestamp"].clone();
    match tool {
        "ket_excise_actor" => args["requesterSignature"] = json!(sig),
        "ket_proposal_approve" => args["approverSignature"] = json!(sig),
        _ => args["signature"] = json!(sig),
    }
    ws.call_tool(tool, &args).unwrap()
}

fn signed_land_v1(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_land", &prep_args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = ket_crypto::sign_patch(&mut patch, signer).unwrap();
    let mut commit = args;
    commit["prepareOnly"] = json!(false);
    commit["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit).unwrap()
}

#[test]
fn selected_patch_excision_preserves_independent_siblings_and_signed_audit_evidence() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let id_c = find_node(&env.ws, "mod_c", "gamma");
    let f0 = env.ws.repo.frontier_id();

    let cs1 = publish_cs(
        &mut env.ws,
        &env.alice,
        Some(&env.reviewer),
        vec![
            member_mutate(
                "p_cs1_0",
                "alice",
                &f0,
                vec![],
                &id_a,
                "def alpha():\n    return 101\n",
                vec![id_a.clone()],
                vec![],
                vec![],
                true,
            ),
            member_mutate(
                "p_cs1_1_bad",
                "alice",
                &f0,
                vec![],
                &id_b,
                "def beta():\n    return 999\n",
                vec![id_b.clone()],
                vec![],
                vec![],
                true,
            ),
            member_mutate(
                "p_cs1_2",
                "alice",
                &f0,
                vec![],
                &id_c,
                "def gamma():\n    return 303\n",
                vec![id_c.clone()],
                vec![],
                vec![],
                true,
            ),
        ],
        vec![],
    );

    let before_root = env.ws.repo.graph.merkle_root_hex();
    let preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_cs1_1_bad"],
            "reason": "Remove compromised beta handler",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(preview["ok"], true, "{preview}");
    assert_eq!(preview["scope"], "selected_patches");
    assert_eq!(preview["directlySelected"], json!(["p_cs1_1_bad"]));
    assert_eq!(preview["causalDependents"], json!([]));
    assert_eq!(preview["surviving"], json!(["p_cs1_0", "p_cs1_2"]));
    assert_eq!(preview["invariantConflicts"], json!([]));
    assert_eq!(preview["wouldBlock"], false);
    assert_eq!(
        preview["unaffectedSiblings"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        preview["unaffectedSiblings"][0]["changeSetId"],
        cs1.envelope.change_set_id
    );
    assert_eq!(
        preview["unaffectedSiblings"][0]["survivingSiblingIds"],
        json!(["p_cs1_0", "p_cs1_2"])
    );
    assert_eq!(
        preview["unaffectedSiblings"][0]
            ["survivingSubsetIndependentlyAuthorizedByOriginalAuthor"],
        false
    );
    assert_eq!(
        preview["cosignatureImpact"][0]["preservesOriginalEnvelope"],
        true
    );
    assert_eq!(
        preview["cosignatureImpact"][0]["authorizesSurvivingSubsetIndependently"],
        false
    );
    assert_eq!(
        env.ws.repo.graph.merkle_root_hex(),
        before_root,
        "dry-run must not mutate workspace state"
    );
    assert!(env.ws.excision_records.is_empty());

    let plan_id = preview["planId"].as_str().unwrap().to_string();
    assert!(plan_id.starts_with("plan:"), "{plan_id}");

    let exec = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_cs1_1_bad"],
            "reason": "Remove compromised beta handler",
            "planId": plan_id,
        }),
        &env.operator,
    );
    assert_eq!(exec["ok"], true, "{exec}");
    assert_eq!(exec["epoch"], 1);
    assert_eq!(exec["scope"], "selected_patches");
    assert_eq!(exec["reason"], "Remove compromised beta handler");
    assert_eq!(
        exec["provenance"]["survivingSubsetIndependentlyAuthorizedByOriginalAuthor"],
        false
    );
    assert_eq!(exec["provenance"]["preservesOriginalEnvelopes"], true);

    assert!(env.ws.repo.graph.get_node(&id_a).unwrap().body.contains("101"));
    assert!(env.ws.repo.graph.get_node(&id_b).unwrap().body.contains("return 2"));
    assert!(env.ws.repo.graph.get_node(&id_c).unwrap().body.contains("303"));
    assert_eq!(
        env.ws.finality.records["p_cs1_1_bad"].state,
        FinalityState::Excised
    );
    assert_eq!(
        env.ws.finality.records["p_cs1_0"].state,
        FinalityState::Settled
    );
    assert_eq!(
        env.ws.finality.records["p_cs1_2"].state,
        FinalityState::Settled
    );

    let stored_entry = env
        .ws
        .lookup_change_set(&cs1.envelope.change_set_id)
        .unwrap()
        .expect("original change set preserved");
    let stored_env = stored_entry.envelope().unwrap();
    assert_eq!(stored_env, &cs1.envelope);
    assert_eq!(stored_env.header.member_count, 3);

    let (env0, m0, proof0) = env
        .ws
        .generate_member_inclusion_proof("p_cs1_0")
        .unwrap();
    let (env2, m2, proof2) = env
        .ws
        .generate_member_inclusion_proof("p_cs1_2")
        .unwrap();
    assert_eq!(env0, cs1.envelope);
    assert_eq!(env2, cs1.envelope);
    verify_inclusion_proof(
        &m0,
        &proof0,
        stored_env.header.member_count,
        &stored_env.header.members_root_sha512,
    )
    .unwrap();
    verify_inclusion_proof(
        &m2,
        &proof2,
        stored_env.header.member_count,
        &stored_env.header.members_root_sha512,
    )
    .unwrap();

    let checkout = env
        .ws
        .checkout_verified_historical_frontier(&env.ws.repo.frontier_id())
        .unwrap();
    assert_eq!(checkout.change_set_evidence.len(), 1);
    let ev = &checkout.change_set_evidence[0];
    assert_eq!(ev.envelope, cs1.envelope);
    assert_eq!(ev.excised_patch_ids, vec!["p_cs1_1_bad".to_string()]);
    assert!(!ev.surviving_subset_independently_authorized_by_original_author);
    assert_eq!(ev.authorizing_excision_epochs, vec![1]);

    let entries = env.ws.audit_entries().unwrap();
    let verified = verify_excision_sync_records_mixed(
        &env.ws.genesis_graph,
        &entries,
        1,
        &env.ws.excision_records,
        &env.ws.keys,
        |s| s == "operator",
    )
    .unwrap();
    assert_eq!(verified, BTreeSet::from(["p_cs1_1_bad".to_string()]));
    assert!(fsck(&env.store, false, None).unwrap().starts_with("OK."));
}

#[test]
fn whole_change_set_excision_and_transitive_dependencies_across_actors() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let id_c = find_node(&env.ws, "mod_c", "gamma");
    let id_d = find_node(&env.ws, "mod_d", "delta");
    let id_e = find_node(&env.ws, "mod_e", "epsilon");
    let id_f = find_node(&env.ws, "mod_f", "zeta");

    let f0 = env.ws.repo.frontier_id();
    let cs_alice = publish_cs(
        &mut env.ws,
        &env.alice,
        None,
        vec![
            member_mutate(
                "p_a_clean",
                "alice",
                &f0,
                vec![],
                &id_a,
                "def alpha():\n    return 10\n",
                vec![id_a.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_a_bad",
                "alice",
                &f0,
                vec![],
                &id_b,
                "def beta():\n    return 20\n",
                vec![id_b.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![],
    );

    let f1 = env.ws.repo.frontier_id();
    let cs_bob = publish_cs(
        &mut env.ws,
        &env.bob,
        None,
        vec![
            member_mutate(
                "p_b_dep",
                "bob",
                &f1,
                vec!["p_a_bad".into()],
                &id_c,
                "def gamma():\n    return 30\n",
                vec![id_b.clone(), id_c.clone()],
                vec![Edge {
                    to: id_b.clone().into(),
                    kind: EdgeKind::Calls,
                }],
                vec![],
                false,
            ),
            member_mutate(
                "p_b_clean",
                "bob",
                &f1,
                vec![],
                &id_d,
                "def delta():\n    return 40\n",
                vec![id_d.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![],
    );

    let f2 = env.ws.repo.frontier_id();
    let cs_carol = publish_cs(
        &mut env.ws,
        &env.carol,
        None,
        vec![
            member_mutate(
                "p_c_dep",
                "carol",
                &f2,
                vec!["p_b_dep".into()],
                &id_e,
                "def epsilon():\n    return 50\n",
                vec![id_c.clone(), id_e.clone()],
                vec![Edge {
                    to: id_c.clone().into(),
                    kind: EdgeKind::Calls,
                }],
                vec![],
                false,
            ),
            member_mutate(
                "p_c_clean",
                "carol",
                &f2,
                vec![],
                &id_f,
                "def zeta():\n    return 60\n",
                vec![id_f.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![],
    );

    let staging = env.ws.tracks.tracks.get_mut("staging").unwrap();
    staging.require_approval = true;
    staging.allowed_builder_ids = vec!["pending-builder".into()];
    env.ws.persist_all().unwrap();
    let prop_create = signed_rpc(
        &mut env.ws,
        "ket_proposal_create",
        json!({
            "slug": "ship-bob",
            "actorId": "bob",
            "baseTrack": "staging",
            "patchIds": ["p_b_dep", "p_b_clean"],
        }),
        &env.bob,
    );
    assert_eq!(prop_create["ok"], true, "{prop_create}");
    let prop_approve = signed_rpc(
        &mut env.ws,
        "ket_proposal_approve",
        json!({
            "slug": "ship-bob",
            "approverId": "reviewer",
            "targetTrack": "staging",
        }),
        &env.reviewer,
    );
    assert_eq!(prop_approve["ok"], true, "{prop_approve}");
    assert_eq!(env.ws.tracks.proposals["ship-bob"].approvals.len(), 1);

    let preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_a_bad"],
            "reason": "Cross-actor transitive taint from p_a_bad",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(preview["ok"], true, "{preview}");
    assert_eq!(preview["directlySelected"], json!(["p_a_bad"]));
    assert_eq!(preview["causalDependents"], json!(["p_b_dep", "p_c_dep"]));
    assert_eq!(
        preview["surviving"],
        json!(["p_a_clean", "p_b_clean", "p_c_clean"])
    );
    let sibling_cs_ids: BTreeSet<&str> = preview["unaffectedSiblings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["changeSetId"].as_str().unwrap())
        .collect();
    assert_eq!(
        sibling_cs_ids,
        BTreeSet::from([
            cs_alice.envelope.change_set_id.as_str(),
            cs_bob.envelope.change_set_id.as_str(),
            cs_carol.envelope.change_set_id.as_str(),
        ])
    );
    assert_eq!(preview["approvalImpact"].as_array().unwrap().len(), 1);
    assert_eq!(preview["approvalImpact"][0]["slug"], "ship-bob");
    assert_eq!(
        preview["approvalImpact"][0]["invalidatedApprovers"],
        json!(["reviewer"])
    );
    assert_eq!(preview["approvalImpact"][0]["requiresReapproval"], true);

    let plan1 = preview["planId"].as_str().unwrap().to_string();
    let exec1 = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_a_bad"],
            "reason": "Cross-actor transitive taint from p_a_bad",
            "planId": plan1,
        }),
        &env.operator,
    );
    assert_eq!(exec1["ok"], true, "{exec1}");
    assert!(env.ws.tracks.proposals["ship-bob"].approvals.is_empty());
    assert!(env.ws.repo.graph.get_node(&id_a).unwrap().body.contains("10"));
    assert!(env.ws.repo.graph.get_node(&id_b).unwrap().body.contains("return 2"));
    assert!(env.ws.repo.graph.get_node(&id_c).unwrap().body.contains("return 3"));
    assert!(env.ws.repo.graph.get_node(&id_d).unwrap().body.contains("40"));
    assert!(env.ws.repo.graph.get_node(&id_e).unwrap().body.contains("return 5"));
    assert!(env.ws.repo.graph.get_node(&id_f).unwrap().body.contains("60"));

    let cs_preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "changeSetIds": [cs_carol.envelope.change_set_id],
            "reason": "Excise entire Carol change set",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(cs_preview["ok"], true, "{cs_preview}");
    assert_eq!(cs_preview["scope"], "change_sets");
    let plan2 = cs_preview["planId"].as_str().unwrap().to_string();
    let exec2 = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "changeSetIds": [cs_carol.envelope.change_set_id],
            "reason": "Excise entire Carol change set",
            "planId": plan2,
        }),
        &env.operator,
    );
    assert_eq!(exec2["ok"], true, "{exec2}");
    assert_eq!(exec2["epoch"], 2);
    assert!(env.ws.repo.graph.get_node(&id_f).unwrap().body.contains("return 6"));
    assert!(env.ws.repo.graph.get_node(&id_a).unwrap().body.contains("10"));
    assert!(env.ws.repo.graph.get_node(&id_d).unwrap().body.contains("40"));
    assert!(fsck(&env.store, false, None).unwrap().starts_with("OK."));
}

#[test]
fn persistent_invariants_and_protected_witness_block_or_quarantine_unsafe_dependents() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let id_c = find_node(&env.ws, "mod_c", "gamma");
    let f0 = env.ws.repo.frontier_id();

    let _cs = publish_cs(
        &mut env.ws,
        &env.alice,
        None,
        vec![
            member_mutate(
                "p_api_a",
                "alice",
                &f0,
                vec![],
                &id_a,
                "def alpha():\n    return 11\n",
                vec![id_a.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_api_b",
                "alice",
                &f0,
                vec![],
                &id_b,
                "def beta():\n    return 22\n",
                vec![id_b.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_unrelated_c",
                "alice",
                &f0,
                vec![],
                &id_c,
                "def gamma():\n    return 33\n",
                vec![id_c.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![PersistentInvariant {
            description: Some("alpha and beta must stay migrated together".into()),
            id: "api-mig-ab".into(),
            kind: PersistentInvariantKind::ApiMigration,
            target_nodes: vec![id_a.clone(), id_b.clone()],
        }],
    );

    let unrelated_preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_unrelated_c"],
            "reason": "Remove unrelated gamma sibling",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(unrelated_preview["ok"], true, "{unrelated_preview}");
    assert_eq!(unrelated_preview["invariantConflicts"], json!([]));
    assert_eq!(unrelated_preview["wouldBlock"], false);

    let block_preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_api_a"],
            "reason": "Excise half of API migration",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(block_preview["ok"], true, "{block_preview}");
    assert_eq!(block_preview["wouldBlock"], true);
    assert_eq!(
        block_preview["invariantConflicts"][0]["kind"],
        "persistent_invariant"
    );
    assert_eq!(block_preview["invariantConflicts"][0]["id"], "api-mig-ab");
    assert_eq!(block_preview["unsafeDependents"], json!(["p_api_b"]));
    assert_eq!(
        block_preview["additionalRemovalsPlan"]["recommendedAdditionalPatchIds"],
        json!(["p_api_b"])
    );
    assert_eq!(
        block_preview["additionalRemovalsPlan"]["wouldVerifyCleanly"],
        true
    );
    assert_eq!(
        block_preview["additionalRemovalsPlan"]["quarantineAlternativeSupported"],
        true
    );

    let before_root = env.ws.repo.graph.merkle_root_hex();
    let blocked = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_api_a"],
            "reason": "Excise half of API migration",
            "planId": block_preview["planId"],
        }),
        &env.operator,
    );
    assert_eq!(blocked["ok"], false, "{blocked}");
    assert_eq!(blocked["status"], "excision_blocked");
    assert_eq!(blocked["code"], "INVARIANT_CONFLICT");
    assert_eq!(
        env.ws.repo.graph.merkle_root_hex(),
        before_root,
        "blocked excision must perform zero writes"
    );
    assert!(env.ws.excision_records.is_empty());

    let q_preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_api_a"],
            "reason": "Quarantine unsafe API migration partner",
            "unsafeDependentPolicy": "quarantine",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(q_preview["ok"], true, "{q_preview}");
    assert_eq!(q_preview["wouldBlock"], false);
    let q_exec = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_api_a"],
            "reason": "Quarantine unsafe API migration partner",
            "unsafeDependentPolicy": "quarantine",
            "planId": q_preview["planId"],
        }),
        &env.operator,
    );
    assert_eq!(q_exec["ok"], true, "{q_exec}");
    assert_eq!(q_exec["quarantinedDependents"], json!(["p_api_b"]));
    assert!(env
        .ws
        .quarantined_patches
        .iter()
        .any(|q| q.patch_id == "p_api_b"));
    assert!(env
        .ws
        .excision_records
        .last()
        .unwrap()
        .quarantined_dependent_ids
        .contains("p_api_b"));
    assert!(env.ws.repo.graph.get_node(&id_a).unwrap().body.contains("return 1"));
    assert!(env.ws.repo.graph.get_node(&id_b).unwrap().body.contains("return 2"));
    assert!(env.ws.repo.graph.get_node(&id_c).unwrap().body.contains("33"));

    let mut env2 = setup_v2_env();
    let node_alpha_two = find_node(&env2.ws, "mod_a", "alpha");
    let node_beta_two = find_node(&env2.ws, "mod_b", "beta");
    let node_gamma_two = find_node(&env2.ws, "mod_c", "gamma");
    let f0_2 = env2.ws.repo.frontier_id();
    let _cs2 = publish_cs(
        &mut env2.ws,
        &env2.alice,
        None,
        vec![
            member_mutate(
                "p_api_a",
                "alice",
                &f0_2,
                vec![],
                &node_alpha_two,
                "def alpha():\n    return 11\n",
                vec![node_alpha_two.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_api_b",
                "alice",
                &f0_2,
                vec![],
                &node_beta_two,
                "def beta():\n    return 22\n",
                vec![node_beta_two.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_unrelated_c",
                "alice",
                &f0_2,
                vec![],
                &node_gamma_two,
                "def gamma():\n    return 33\n",
                vec![node_gamma_two.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![PersistentInvariant {
            description: Some("alpha and beta must stay migrated together".into()),
            id: "api-mig-ab".into(),
            kind: PersistentInvariantKind::ApiMigration,
            target_nodes: vec![node_alpha_two, node_beta_two],
        }],
    );

    let add_preview = signed_rpc(
        &mut env2.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_api_a"],
            "additionalPatchIds": ["p_api_b"],
            "reason": "Remove full API migration pair per plan",
            "dryRun": true,
        }),
        &env2.operator,
    );
    assert_eq!(add_preview["ok"], true, "{add_preview}");
    assert_eq!(add_preview["wouldBlock"], false);
    assert_eq!(add_preview["additionalSelected"], json!(["p_api_b"]));
    let add_exec = signed_rpc(
        &mut env2.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_api_a"],
            "additionalPatchIds": ["p_api_b"],
            "reason": "Remove full API migration pair per plan",
            "planId": add_preview["planId"],
        }),
        &env2.operator,
    );
    assert_eq!(add_exec["ok"], true, "{add_exec}");
    assert_eq!(
        env2.ws.repo.graph.merkle_root_hex(),
        env.ws.repo.graph.merkle_root_hex(),
        "quarantine and explicit additional removal must converge to identical clean frontier"
    );

    let mut env3 = setup_v2_env();
    let id_a3 = find_node(&env3.ws, "mod_a", "alpha");
    env3.ws.policies.get_mut("operator").unwrap().protected_witnesses =
        vec!["w_protected_alpha".into()];
    env3.ws.repo.registered_witnesses.register(Witness {
        id: "w_protected_alpha".into(),
        description: "alpha must return at least 10".into(),
        code: "assert alpha() >= 10".into(),
        target_nodes: vec![id_a3.clone()],
    });
    env3.ws.set_custom_verifier(Some(Arc::new(
        |graph: &ket_core::SemanticGraph, witnesses: &[Witness]| {
            let alpha_ok = graph.find_by_name("alpha")[0].body.contains("return 10");
            let witness_results = witnesses
                .iter()
                .map(|w| ket_core::WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: w.id != "w_protected_alpha" || alpha_ok,
                    error: if w.id == "w_protected_alpha" && !alpha_ok {
                        Some("protected invariant alpha >= 10 violated".into())
                    } else {
                        None
                    },
                    sandbox: None,
                    counterexample: None,
                })
                .collect::<Vec<_>>();
            let ok = witness_results.iter().all(|r| r.passed);
            VerificationResult {
                ok,
                type_errors: vec![],
                witness_results,
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        },
    )));
    let f0_3 = env3.ws.repo.frontier_id();
    let _cs3 = publish_cs(
        &mut env3.ws,
        &env3.alice,
        None,
        vec![member_mutate(
            "p_fix_alpha",
            "alice",
            &f0_3,
            vec![],
            &id_a3,
            "def alpha():\n    return 10\n",
            vec![id_a3.clone()],
            vec![],
            vec![],
            false,
        )],
        vec![],
    );
    let prot_preview = signed_rpc(
        &mut env3.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_fix_alpha"],
            "reason": "Attempt removing patch needed by protected witness",
            "dryRun": true,
        }),
        &env3.operator,
    );
    assert_eq!(prot_preview["ok"], true, "{prot_preview}");
    assert_eq!(prot_preview["wouldBlock"], true);
    assert_eq!(
        prot_preview["invariantConflicts"][0]["kind"],
        "protected_witness"
    );
    let prot_q_preview = signed_rpc(
        &mut env3.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_fix_alpha"],
            "reason": "Attempt removing patch needed by protected witness",
            "unsafeDependentPolicy": "quarantine",
            "dryRun": true,
        }),
        &env3.operator,
    );
    assert_eq!(prot_q_preview["ok"], true, "{prot_q_preview}");
    assert_eq!(prot_q_preview["wouldBlock"], true);
    let prot_blocked = signed_rpc(
        &mut env3.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_fix_alpha"],
            "reason": "Attempt removing patch needed by protected witness",
            "unsafeDependentPolicy": "quarantine",
            "planId": prot_q_preview["planId"],
        }),
        &env3.operator,
    );
    assert_eq!(prot_blocked["ok"], false, "{prot_blocked}");
    assert_eq!(prot_blocked["status"], "excision_blocked");
    assert!(env3.ws.excision_records.is_empty());
}

#[test]
fn rejects_unauthorized_self_key_alias_missing_reason_tampered_and_stale_plans() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let f0 = env.ws.repo.frontier_id();

    let _cs = publish_cs(
        &mut env.ws,
        &env.alice,
        None,
        vec![member_mutate(
            "p_sel_1",
            "alice",
            &f0,
            vec![],
            &id_a,
            "def alpha():\n    return 42\n",
            vec![id_a.clone()],
            vec![],
            vec![],
            false,
        )],
        vec![],
    );

    let unpriv = ActorKeyPair::generate("unpriv").unwrap();
    env.ws
        .keys
        .register_public_key("unpriv", &unpriv.public_key_b64);
    env.ws
        .policies
        .insert("unpriv".into(), CapabilityPolicy::default());

    env.ws
        .keys
        .register_public_key("alice-alias", &env.alice.public_key_b64);
    env.ws
        .policies
        .insert("alice-alias".into(), CapabilityPolicy::operator_full());
    let mut alice_alias_kp = env.alice.clone();
    alice_alias_kp.actor_id = "alice-alias".into();

    let missing_reason = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_sel_1"],
        }),
        &env.operator,
    );
    assert_eq!(missing_reason["status"], "security_rejected");

    let unpriv_rej = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "unpriv",
            "patchIds": ["p_sel_1"],
            "reason": "unauthorized attempt",
        }),
        &unpriv,
    );
    assert_eq!(unpriv_rej["status"], "security_rejected");

    let self_rej = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "alice",
            "patchIds": ["p_sel_1"],
            "reason": "self excision attempt",
        }),
        &env.alice,
    );
    assert_eq!(self_rej["status"], "security_rejected");

    let alias_rej = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "alice-alias",
            "patchIds": ["p_sel_1"],
            "reason": "key alias self excision",
        }),
        &alice_alias_kp,
    );
    assert_eq!(alias_rej["status"], "security_rejected");

    let preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_sel_1"],
            "reason": "valid reason",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(preview["ok"], true, "{preview}");
    let stale_plan_id = preview["planId"].as_str().unwrap().to_string();

    let f1 = env.ws.repo.frontier_id();
    let _cs2 = publish_cs(
        &mut env.ws,
        &env.bob,
        None,
        vec![member_mutate(
            "p_bob_advance",
            "bob",
            &f1,
            vec![],
            &id_b,
            "def beta():\n    return 88\n",
            vec![id_b.clone()],
            vec![],
            vec![],
            false,
        )],
        vec![],
    );

    let stale_res = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_sel_1"],
            "reason": "valid reason",
            "planId": stale_plan_id,
        }),
        &env.operator,
    );
    assert_eq!(stale_res["ok"], false, "{stale_res}");
    assert_eq!(stale_res["status"], "stale_plan");
    assert_eq!(stale_res["code"], "STALE_PLAN");
    assert!(env.ws.excision_records.is_empty());

    let fresh_preview = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_sel_1"],
            "reason": "valid reason",
            "dryRun": true,
        }),
        &env.operator,
    );
    let fresh_plan = fresh_preview["planId"].as_str().unwrap().to_string();
    let prep = env
        .ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "requesterId": "operator",
                "patchIds": ["p_sel_1"],
                "reason": "valid reason",
                "planId": fresh_plan,
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let tampered_sig = env.bob.sign_bytes(b"forged").unwrap();
    let bad_sig_res = env
        .ws
        .call_tool(
            "ket_excise_actor",
            &json!({
                "requesterId": "operator",
                "patchIds": ["p_sel_1"],
                "reason": "valid reason",
                "planId": fresh_plan,
                "nonce": prep["nonce"],
                "timestamp": prep["timestamp"],
                "requesterSignature": tampered_sig,
            }),
        )
        .unwrap();
    assert_eq!(bad_sig_res["status"], "security_rejected");
    assert!(env.ws.excision_records.is_empty());
}

#[test]
fn sync_compaction_crash_recovery_and_deterministic_convergence() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let id_c = find_node(&env.ws, "mod_c", "gamma");
    let id_d = find_node(&env.ws, "mod_d", "delta");
    let id_e = find_node(&env.ws, "mod_e", "epsilon");

    let f0 = env.ws.repo.frontier_id();
    let cs1 = publish_cs(
        &mut env.ws,
        &env.alice,
        None,
        vec![
            member_mutate(
                "p_keep_a",
                "alice",
                &f0,
                vec![],
                &id_a,
                "def alpha():\n    return 100\n",
                vec![id_a.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_bad_b",
                "alice",
                &f0,
                vec![],
                &id_b,
                "def beta():\n    return 200\n",
                vec![id_b.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![],
    );
    let f1 = env.ws.repo.frontier_id();
    let _cs2 = publish_cs(
        &mut env.ws,
        &env.bob,
        None,
        vec![
            member_mutate(
                "p_mig_c",
                "bob",
                &f1,
                vec![],
                &id_c,
                "def gamma():\n    return 300\n",
                vec![id_c.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_mig_d",
                "bob",
                &f1,
                vec![],
                &id_d,
                "def delta():\n    return 400\n",
                vec![id_d.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_dep_e",
                "bob",
                &f1,
                vec!["p_bad_b".into()],
                &id_e,
                "def epsilon():\n    return 500\n",
                vec![id_b.clone(), id_e.clone()],
                vec![Edge {
                    to: id_b.into(),
                    kind: EdgeKind::Calls,
                }],
                vec![],
                false,
            ),
        ],
        vec![PersistentInvariant {
            description: Some("gamma and delta migration pair".into()),
            id: "mig-cd".into(),
            kind: PersistentInvariantKind::ApiMigration,
            target_nodes: vec![id_c.clone(), id_d.clone()],
        }],
    );

    let remote_dir = tempfile::tempdir().unwrap();
    env.ws.persist_all().unwrap();
    remote::push(&env.ws, remote_dir.path()).unwrap();

    let existing_peer_dir = tempfile::tempdir().unwrap();
    let existing_peer_src = existing_peer_dir.path().join("src");
    let existing_peer_store = existing_peer_dir.path().join("store");
    write_py_repo(&existing_peer_src);
    let mut existing_peer = KetWorkspaceServer::new(
        &existing_peer_src,
        Some(existing_peer_store),
        McpProfile::Full,
    )
    .unwrap();
    for kp in [&env.operator, &env.alice, &env.bob, &env.carol, &env.reviewer] {
        existing_peer
            .keys
            .register_public_key(&kp.actor_id, &kp.public_key_b64);
        existing_peer
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        existing_peer.human_actors.insert(kp.actor_id.clone());
    }
    remote::pull(&mut existing_peer, remote_dir.path()).unwrap();

    let prev1 = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_bad_b"],
            "reason": "Excise p_bad_b and its cross-actor dependent p_dep_e",
            "dryRun": true,
        }),
        &env.operator,
    );
    let exec1 = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_bad_b"],
            "reason": "Excise p_bad_b and its cross-actor dependent p_dep_e",
            "planId": prev1["planId"],
        }),
        &env.operator,
    );
    assert_eq!(exec1["ok"], true, "{exec1}");

    let prev2 = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_mig_c"],
            "reason": "Excise p_mig_c and quarantine invariant partner p_mig_d",
            "unsafeDependentPolicy": "quarantine",
            "dryRun": true,
        }),
        &env.operator,
    );
    let exec2 = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_mig_c"],
            "reason": "Excise p_mig_c and quarantine invariant partner p_mig_d",
            "unsafeDependentPolicy": "quarantine",
            "planId": prev2["planId"],
        }),
        &env.operator,
    );
    assert_eq!(exec2["ok"], true, "{exec2}");
    assert_eq!(exec2["quarantinedDependents"], json!(["p_mig_d"]));

    let entries = env.ws.audit_entries().unwrap();
    let mut tampered = env.ws.excision_records.clone();
    tampered[0]
        .excised_patch_digests
        .insert("p_bad_b".into(), "00".repeat(64));
    assert!(
        verify_excision_sync_records_mixed(
            &env.ws.genesis_graph,
            &entries,
            2,
            &tampered,
            &env.ws.keys,
            |s| s == "operator",
        )
        .is_err(),
        "tampered patch digest in ExcisionSyncRecord must fail verification"
    );

    remote::push(&env.ws, remote_dir.path()).unwrap();

    let peer_b_dir = tempfile::tempdir().unwrap();
    let peer_b_src = peer_b_dir.path().join("src");
    let peer_b_store = peer_b_dir.path().join("store");
    write_py_repo(&peer_b_src);
    let mut peer_b =
        KetWorkspaceServer::new(&peer_b_src, Some(peer_b_store.clone()), McpProfile::Full).unwrap();
    for kp in [&env.operator, &env.alice, &env.bob, &env.carol, &env.reviewer] {
        peer_b.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
        peer_b
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        peer_b.human_actors.insert(kp.actor_id.clone());
    }
    remote::pull(&mut peer_b, remote_dir.path()).unwrap();
    remote::pull(&mut existing_peer, remote_dir.path()).unwrap();

    let expected_root = env.ws.repo.graph.merkle_root_hex();
    assert_eq!(peer_b.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(existing_peer.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(peer_b.excised_patch_ids, env.ws.excised_patch_ids);
    assert_eq!(existing_peer.excised_patch_ids, env.ws.excised_patch_ids);
    assert_eq!(peer_b.excision_records, env.ws.excision_records);
    assert_eq!(existing_peer.excision_records, env.ws.excision_records);
    assert!(peer_b.quarantined_patches.iter().any(|q| q.patch_id == "p_mig_d"));
    assert!(existing_peer.quarantined_patches.iter().any(|q| q.patch_id == "p_mig_d"));

    let gc_report = run_local_gc(
        &env.store,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(gc_report.sealed_log_entries > 0);
    let klog = env.store.join(".ket/log.klog");
    assert!(klog.is_file());
    let _idx = LogPackV2Index::open(&klog).unwrap();

    let reopened =
        KetWorkspaceServer::new(&env.src, Some(env.store.clone()), McpProfile::Full).unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    let checkout = reopened
        .checkout_verified_historical_frontier(&reopened.repo.frontier_id())
        .unwrap();
    assert_eq!(checkout.merkle_root_hex, expected_root);
    let ev = checkout
        .change_set_evidence
        .iter()
        .find(|e| e.change_set_id == cs1.envelope.change_set_id)
        .unwrap();
    assert_eq!(ev.envelope, cs1.envelope);
    assert!(!ev.surviving_subset_independently_authorized_by_original_author);
    assert!(fsck(&env.store, false, None).unwrap().starts_with("OK."));

    let ket_b = peer_b_store.join(".ket");
    let config_str = fs::read_to_string(ket_b.join("config.json")).unwrap();
    let state_str = fs::read_to_string(ket_b.join("state.json")).unwrap();
    let log_str = fs::read_to_string(ket_b.join("log.jsonl")).unwrap();
    let metrics_str = fs::read_to_string(ket_b.join("metrics.jsonl")).unwrap_or_default();
    let _ = fs::remove_file(ket_b.join("checkpoints/latest.json"));
    let _ = fs::remove_file(ket_b.join("checkpoints/latest.pack"));
    let _ = fs::remove_file(ket_b.join("checkpoints/latest.prefix"));
    let tx_json = json!({
        "schemaVersion": 1,
        "config": config_str,
        "state": state_str,
        "log": log_str,
        "metrics": metrics_str,
    });
    fs::write(
        ket_b.join("transaction.json"),
        serde_json::to_vec(&tx_json).unwrap(),
    )
    .unwrap();
    drop(peer_b);

    recover_workspace_transaction(&peer_b_store, None).unwrap();
    let recovered =
        KetWorkspaceServer::new(&peer_b_src, Some(peer_b_store.clone()), McpProfile::Full).unwrap();
    assert_eq!(recovered.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(recovered.excised_patch_ids, env.ws.excised_patch_ids);
    recovered.persist_all().unwrap();
    assert!(fsck(&peer_b_store, false, None).unwrap().starts_with("OK."));
}

#[test]
fn execution_model_rejected_candidate_legacy_tentative_recovery_actor_excision_and_revert_distinctness() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let store = dir.path().join("store");
    write_py_repo(&src);

    let mut ws = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    let operator = ActorKeyPair::generate("operator").unwrap();
    let mallory = ActorKeyPair::generate("mallory").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    for kp in [&operator, &mallory, &bob] {
        ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
        ws.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws.human_actors.insert(kp.actor_id.clone());
    }
    ws.persist_all().unwrap();

    let bad_candidate = signed_land_v1(
        &mut ws,
        json!({
            "actorId": "bob",
            "module": "mod_a",
            "symbol": "alpha",
            "code": "def alpha(:\n    return 1\n",
        }),
        &bob,
    );
    assert_ne!(bad_candidate["ok"], true, "invalid syntax must fail before landing");
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(ws.audit_entry_count(), 0);
    assert!(ws.excised_patch_ids.is_empty());
    assert!(ws.excision_records.is_empty());

    let p_legacy = signed_land_v1(
        &mut ws,
        json!({
            "actorId": "bob",
            "module": "mod_a",
            "symbol": "alpha",
            "code": "def alpha():\n    return 666\n",
        }),
        &bob,
    );
    assert_eq!(p_legacy["ok"], true, "{p_legacy}");
    let legacy_pid = p_legacy["patchId"].as_str().unwrap().to_string();

    let activation = sign_format_activation(
        &operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: operator.actor_id.clone(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: 1_767_225_600,
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        Some(1_767_225_600),
    )
    .unwrap();

    let id_b = find_node(&ws, "mod_b", "beta");
    let id_c = find_node(&ws, "mod_c", "gamma");
    let id_d = find_node(&ws, "mod_d", "delta");
    let f1 = ws.repo.frontier_id();
    let _cs_settled = publish_cs(
        &mut ws,
        &bob,
        None,
        vec![member_mutate(
            "p_v2_indep",
            "bob",
            &f1,
            vec![],
            &id_b,
            "def beta():\n    return 222\n",
            vec![id_b.clone()],
            vec![],
            vec![],
            false,
        )],
        vec![],
    );

    ws.finality.mark_tentative(&legacy_pid);
    ws.tests.behavioral_probes.push(ket_lang::BehavioralProbeConfig {
        id: "alpha-not-666".into(),
        kind: ket_lang::ProbeRunnerKind::Command,
        command: vec![
            "python3".into(),
            "-c".into(),
            "import mod_a; assert mod_a.alpha() != 666".into(),
        ],
        run_as_background_probe: true,
        ..ket_lang::BehavioralProbeConfig::default()
    });
    ws.persist_all().unwrap();

    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");
    ws.resolve_legacy_tentative_records().unwrap();
    assert!(
        ws.excised_patch_ids.contains(&legacy_pid),
        "failing legacy tentative probe record must roll back safely"
    );
    assert!(ws.repo.graph.find_by_name("alpha")[0].body.contains("return 1"));
    assert!(
        ws.repo.graph.get_node(&id_b).unwrap().body.contains("222"),
        "independent settled v2 change set must survive legacy tentative rollback"
    );
    assert_eq!(ws.finality.records["p_v2_indep"].state, FinalityState::Settled);
    ws.tests.behavioral_probes.clear();
    ws.persist_all().unwrap();

    let f_now = ws.repo.frontier_id();
    let _cs_mallory = publish_cs(
        &mut ws,
        &mallory,
        None,
        vec![member_mutate(
            "p_mallory_1",
            "mallory",
            &f_now,
            vec![],
            &id_c,
            "def gamma():\n    return 999\n",
            vec![id_c.clone()],
            vec![],
            vec![],
            false,
        )],
        vec![],
    );
    let f_after_m = ws.repo.frontier_id();
    let _cs_dep = publish_cs(
        &mut ws,
        &bob,
        None,
        vec![
            member_mutate(
                "p_bob_on_mallory",
                "bob",
                &f_after_m,
                vec!["p_mallory_1".into()],
                &id_d,
                "def delta():\n    return 888\n",
                vec![id_c.clone(), id_d.clone()],
                vec![Edge {
                    to: id_c.clone().into(),
                    kind: EdgeKind::Calls,
                }],
                vec![],
                false,
            ),
        ],
        vec![],
    );

    let actor_exc = signed_rpc(
        &mut ws,
        "ket_excise_actor",
        json!({
            "actorId": "mallory",
            "requesterId": "operator",
        }),
        &operator,
    );
    assert_eq!(actor_exc["ok"], true, "{actor_exc}");
    assert!(ws.excised_patch_ids.contains("p_mallory_1"));
    assert!(ws.excised_patch_ids.contains("p_bob_on_mallory"));
    assert!(ws.repo.graph.get_node(&id_b).unwrap().body.contains("222"));
    assert!(ws.repo.graph.get_node(&id_c).unwrap().body.contains("return 3"));
    assert!(ws.repo.graph.get_node(&id_d).unwrap().body.contains("return 4"));

    let exc_count_before_revert = ws.excision_records.len();
    let f_pre_rev = ws.repo.frontier_id();
    let _cs_revert = publish_cs(
        &mut ws,
        &bob,
        None,
        vec![member_mutate(
            "p_revert_beta",
            "bob",
            &f_pre_rev,
            vec!["p_v2_indep".into()],
            &id_b,
            "def beta():\n    return 2\n",
            vec![id_b.clone()],
            vec![],
            vec![],
            false,
        )],
        vec![],
    );
    assert_eq!(
        ws.excision_records.len(),
        exc_count_before_revert,
        "ordinary inverse revert must remain distinct from security excision"
    );
    assert_eq!(ws.finality.records["p_v2_indep"].state, FinalityState::Settled);
    assert_eq!(
        ws.finality.records["p_revert_beta"].state,
        FinalityState::Settled
    );
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));
}

#[test]
fn rejects_unrelated_sibling_quarantine_and_missing_digests_on_replicas_while_keeping_legacy_compatible() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let id_c = find_node(&env.ws, "mod_c", "gamma");
    let id_d = find_node(&env.ws, "mod_d", "delta");
    let id_e = find_node(&env.ws, "mod_e", "epsilon");
    let id_f = find_node(&env.ws, "mod_f", "zeta");
    let f0 = env.ws.repo.frontier_id();

    let _cs1 = publish_cs(
        &mut env.ws,
        &env.alice,
        None,
        vec![
            member_mutate(
                "p_keep_a",
                "alice",
                &f0,
                vec![],
                &id_a,
                "def alpha():\n    return 11\n",
                vec![id_a.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_bad_b",
                "alice",
                &f0,
                vec![],
                &id_b,
                "def beta():\n    return 22\n",
                vec![id_b.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_unrelated_c",
                "alice",
                &f0,
                vec![],
                &id_c,
                "def gamma():\n    return 33\n",
                vec![id_c.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![],
    );

    let f1 = env.ws.repo.frontier_id();
    let _cs2 = publish_cs(
        &mut env.ws,
        &env.bob,
        None,
        vec![
            member_mutate(
                "p_mig_d",
                "bob",
                &f1,
                vec![],
                &id_d,
                "def delta():\n    return 44\n",
                vec![id_d.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_mig_e",
                "bob",
                &f1,
                vec![],
                &id_e,
                "def epsilon():\n    return 55\n",
                vec![id_e.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_unrelated_f",
                "bob",
                &f1,
                vec![],
                &id_f,
                "def zeta():\n    return 66\n",
                vec![id_f.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![PersistentInvariant {
            description: Some("delta and epsilon stay coupled".into()),
            id: "mig-de".into(),
            kind: PersistentInvariantKind::ApiMigration,
            target_nodes: vec![id_d, id_e],
        }],
    );

    let entries = env.ws.audit_entries().unwrap();
    let digests_by_id: BTreeMap<String, String> = entries
        .iter()
        .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
        .map(|p| {
            let d = ket_crypto::patch_digest_sha512(&p).unwrap();
            (p.id, d)
        })
        .collect();

    let sign_record = |mut rec: remote::ExcisionSyncRecord| -> remote::ExcisionSyncRecord {
        let target = rec.canonical_rpc_target();
        let payload = ket_crypto::canonical_rpc_action_payload(
            "ket_excise_actor",
            &rec.workspace_id,
            &rec.pre_excision_frontier,
            &rec.signer_id,
            &target,
            &rec.nonce,
            rec.timestamp,
        )
        .unwrap();
        rec.signature = env.operator.sign_bytes(&payload).unwrap();
        rec
    };

    let unrelated_q_rec = sign_record(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: env.ws.workspace_id(),
        pre_excision_frontier: env.ws.repo.frontier_id(),
        excised_actor: "@selected".into(),
        excised_patch_ids: BTreeSet::from(["p_bad_b".to_string()]),
        audit_entry_count: entries.len(),
        audit_tip_hash: env.ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "forged-unrelated-q-1".into(),
        timestamp: 1_767_225_700,
        scope: Some("selected_patches".into()),
        reason: Some("Attempt smuggling unrelated sibling via quarantine".into()),
        selected_patch_ids: BTreeSet::from(["p_bad_b".to_string()]),
        excised_patch_digests: BTreeMap::from([
            ("p_bad_b".into(), digests_by_id["p_bad_b"].clone()),
            (
                "p_unrelated_c".into(),
                digests_by_id["p_unrelated_c"].clone(),
            ),
        ]),
        unsafe_dependent_policy: Some("quarantine".into()),
        quarantined_dependent_ids: BTreeSet::from(["p_unrelated_c".to_string()]),
        ..Default::default()
    });
    let err1 = verify_excision_sync_records_mixed(
        &env.ws.genesis_graph,
        &entries,
        1,
        &[unrelated_q_rec],
        &env.ws.keys,
        |s| s == "operator",
    )
    .unwrap_err();
    assert!(
        err1.contains("ineligible patch 'p_unrelated_c'"),
        "unexpected error: {err1}"
    );

    let smuggled_alongside_valid = sign_record(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: env.ws.workspace_id(),
        pre_excision_frontier: env.ws.repo.frontier_id(),
        excised_actor: "@selected".into(),
        excised_patch_ids: BTreeSet::from(["p_mig_d".to_string()]),
        audit_entry_count: entries.len(),
        audit_tip_hash: env.ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "forged-unrelated-q-2".into(),
        timestamp: 1_767_225_701,
        scope: Some("selected_patches".into()),
        reason: Some("Smuggle unrelated zeta alongside valid mig partner".into()),
        selected_patch_ids: BTreeSet::from(["p_mig_d".to_string()]),
        excised_patch_digests: BTreeMap::from([
            ("p_mig_d".into(), digests_by_id["p_mig_d"].clone()),
            ("p_mig_e".into(), digests_by_id["p_mig_e"].clone()),
            (
                "p_unrelated_f".into(),
                digests_by_id["p_unrelated_f"].clone(),
            ),
        ]),
        unsafe_dependent_policy: Some("quarantine".into()),
        quarantined_dependent_ids: BTreeSet::from([
            "p_mig_e".to_string(),
            "p_unrelated_f".to_string(),
        ]),
        ..Default::default()
    });
    let err2 = verify_excision_sync_records_mixed(
        &env.ws.genesis_graph,
        &entries,
        1,
        &[smuggled_alongside_valid],
        &env.ws.keys,
        |s| s == "operator",
    )
    .unwrap_err();
    assert!(
        err2.contains("ineligible patch 'p_unrelated_f'"),
        "unexpected error: {err2}"
    );

    let missing_digests_rec = sign_record(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: env.ws.workspace_id(),
        pre_excision_frontier: env.ws.repo.frontier_id(),
        excised_actor: "@selected".into(),
        excised_patch_ids: BTreeSet::from(["p_bad_b".to_string()]),
        audit_entry_count: entries.len(),
        audit_tip_hash: env.ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "missing-digests-1".into(),
        timestamp: 1_767_225_702,
        scope: Some("selected_patches".into()),
        reason: Some("Selected excision missing digest map".into()),
        selected_patch_ids: BTreeSet::from(["p_bad_b".to_string()]),
        excised_patch_digests: BTreeMap::new(),
        ..Default::default()
    });
    let err3 = verify_excision_sync_records_mixed(
        &env.ws.genesis_graph,
        &entries,
        1,
        &[missing_digests_rec],
        &env.ws.keys,
        |s| s == "operator",
    )
    .unwrap_err();
    assert!(
        err3.contains("missing required excised_patch_digests"),
        "unexpected error: {err3}"
    );

    let legacy_actor_rec = sign_record(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: env.ws.workspace_id(),
        pre_excision_frontier: env.ws.repo.frontier_id(),
        excised_actor: "alice".into(),
        excised_patch_ids: BTreeSet::from([
            "p_keep_a".to_string(),
            "p_bad_b".to_string(),
            "p_unrelated_c".to_string(),
        ]),
        audit_entry_count: entries.len(),
        audit_tip_hash: env.ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "legacy-actor-1".into(),
        timestamp: 1_767_225_703,
        ..Default::default()
    });
    let legacy_ok = verify_excision_sync_records_mixed(
        &env.ws.genesis_graph,
        &entries,
        1,
        &[legacy_actor_rec],
        &env.ws.keys,
        |s| s == "operator",
    )
    .unwrap();
    assert_eq!(legacy_ok.len(), 3);

    let prev = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_bad_b"],
            "reason": "Check server-side digest and quarantine mismatch rejection",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(prev["ok"], true, "{prev}");
    let mismatched_q = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_bad_b"],
            "reason": "Check server-side digest and quarantine mismatch rejection",
            "planId": prev["planId"],
            "quarantinedDependentIds": ["p_unrelated_c"],
        }),
        &env.operator,
    );
    assert_eq!(mismatched_q["status"], "stale_plan", "{mismatched_q}");
    let mismatched_digest = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_bad_b"],
            "reason": "Check server-side digest and quarantine mismatch rejection",
            "planId": prev["planId"],
            "excisedPatchDigests": { "p_bad_b": "11".repeat(64) },
        }),
        &env.operator,
    );
    assert_eq!(mismatched_digest["status"], "stale_plan", "{mismatched_digest}");
    assert!(env.ws.excision_records.is_empty());

    let v1_dir = tempfile::tempdir().unwrap();
    let v1_src = v1_dir.path().join("src");
    let v1_home = v1_dir.path().join("home");
    write_py_repo(&v1_src);
    let (_, _, v1_op) = init_ket_workspace_in(&v1_src, "operator", Some(&v1_home)).unwrap();
    let mut v1_ws =
        KetWorkspaceServer::new_with_key_home(&v1_src, None, McpProfile::Full, Some(v1_home))
            .unwrap();
    let v1_alice = ActorKeyPair::generate("alice").unwrap();
    v1_ws
        .keys
        .register_public_key("alice", &v1_alice.public_key_b64);
    v1_ws
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    v1_ws.human_actors.insert("alice".into());
    v1_ws.persist_all().unwrap();

    let l1 = signed_land_v1(
        &mut v1_ws,
        json!({ "actorId": "alice", "module": "mod_a", "symbol": "alpha", "code": "def alpha():\n    return 71\n" }),
        &v1_alice,
    );
    let l2 = signed_land_v1(
        &mut v1_ws,
        json!({ "actorId": "alice", "module": "mod_b", "symbol": "beta", "code": "def beta():\n    return 72\n" }),
        &v1_alice,
    );
    let p1 = l1["patchId"].as_str().unwrap().to_string();
    let p2 = l2["patchId"].as_str().unwrap().to_string();
    let v1_entries = v1_ws.log.entries.try_as_slice().unwrap();
    let d1 = ket_crypto::patch_digest_sha512(&v1_entries[0].patch).unwrap();
    let d2 = ket_crypto::patch_digest_sha512(&v1_entries[1].patch).unwrap();

    let sign_v1 = |mut rec: remote::ExcisionSyncRecord| -> remote::ExcisionSyncRecord {
        let target = rec.canonical_rpc_target();
        let payload = ket_crypto::canonical_rpc_action_payload(
            "ket_excise_actor",
            &rec.workspace_id,
            &rec.pre_excision_frontier,
            &rec.signer_id,
            &target,
            &rec.nonce,
            rec.timestamp,
        )
        .unwrap();
        rec.signature = v1_op.sign_bytes(&payload).unwrap();
        rec
    };

    let v1_bad_q = sign_v1(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: v1_ws.workspace_id(),
        pre_excision_frontier: v1_ws.repo.frontier_id(),
        excised_actor: "@selected".into(),
        excised_patch_ids: BTreeSet::from([p2.clone()]),
        audit_entry_count: v1_entries.len(),
        audit_tip_hash: v1_ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "v1-bad-q".into(),
        timestamp: 1_767_225_710,
        scope: Some("selected_patches".into()),
        reason: Some("Attempt v1 unrelated quarantine".into()),
        selected_patch_ids: BTreeSet::from([p2.clone()]),
        excised_patch_digests: BTreeMap::from([(p1.clone(), d1), (p2.clone(), d2)]),
        unsafe_dependent_policy: Some("quarantine".into()),
        quarantined_dependent_ids: BTreeSet::from([p1.clone()]),
        ..Default::default()
    });
    assert!(
        remote::verify_excision_sync_records(
            &v1_ws.genesis_graph,
            v1_entries,
            1,
            &[v1_bad_q],
            &v1_ws.keys,
            |s| s == "operator",
        )
        .unwrap_err()
        .contains("ineligible patch"),
        "v1 replica verification must reject unrelated quarantine"
    );

    let v1_missing_digests = sign_v1(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: v1_ws.workspace_id(),
        pre_excision_frontier: v1_ws.repo.frontier_id(),
        excised_actor: "@selected".into(),
        excised_patch_ids: BTreeSet::from([p2.clone()]),
        audit_entry_count: v1_entries.len(),
        audit_tip_hash: v1_ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "v1-no-digests".into(),
        timestamp: 1_767_225_711,
        scope: Some("selected_patches".into()),
        reason: Some("Missing v1 digests".into()),
        selected_patch_ids: BTreeSet::from([p2.clone()]),
        ..Default::default()
    });
    assert!(
        remote::verify_excision_sync_records(
            &v1_ws.genesis_graph,
            v1_entries,
            1,
            &[v1_missing_digests],
            &v1_ws.keys,
            |s| s == "operator",
        )
        .unwrap_err()
        .contains("missing required excised_patch_digests"),
        "v1 replica verification must require digests for selected excision"
    );

    let v1_legacy = sign_v1(remote::ExcisionSyncRecord {
        epoch: 1,
        workspace_id: v1_ws.workspace_id(),
        pre_excision_frontier: v1_ws.repo.frontier_id(),
        excised_actor: "alice".into(),
        excised_patch_ids: BTreeSet::from([p1, p2]),
        audit_entry_count: v1_entries.len(),
        audit_tip_hash: v1_ws.audit_tip_hash(),
        signer_id: "operator".into(),
        nonce: "v1-legacy-ok".into(),
        timestamp: 1_767_225_712,
        ..Default::default()
    });
    assert_eq!(
        remote::verify_excision_sync_records(
            &v1_ws.genesis_graph,
            v1_entries,
            1,
            &[v1_legacy],
            &v1_ws.keys,
            |s| s == "operator",
        )
        .unwrap()
        .len(),
        2
    );
}

#[test]
fn external_verifier_only_failure_blocks_quarantine_requires_explicit_additional_patch_ids_and_converges() {
    let mut env = setup_v2_env();
    let id_a = find_node(&env.ws, "mod_a", "alpha");
    let id_b = find_node(&env.ws, "mod_b", "beta");
    let id_c = find_node(&env.ws, "mod_c", "gamma");

    env.ws.set_custom_verifier(Some(Arc::new(
        |graph: &ket_core::SemanticGraph, _witnesses: &[Witness]| {
            let alpha_upgraded = graph.find_by_name("alpha")[0].body.contains("return 100");
            let beta_needs_alpha = graph.find_by_name("beta")[0].body.contains("return 200");
            let failed = beta_needs_alpha && !alpha_upgraded;
            VerificationResult {
                ok: !failed,
                type_errors: if failed {
                    vec!["mod_b::beta requires upgraded alpha".into()]
                } else {
                    vec![]
                },
                witness_results: vec![],
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        },
    )));

    let f0 = env.ws.repo.frontier_id();
    let _cs = publish_cs(
        &mut env.ws,
        &env.alice,
        None,
        vec![
            member_mutate(
                "p_provider",
                "alice",
                &f0,
                vec![],
                &id_a,
                "def alpha():\n    return 100\n",
                vec![id_a.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_consumer",
                "alice",
                &f0,
                vec![],
                &id_b,
                "def beta():\n    return 200\n",
                vec![id_b.clone()],
                vec![],
                vec![],
                false,
            ),
            member_mutate(
                "p_indep",
                "alice",
                &f0,
                vec![],
                &id_c,
                "def gamma():\n    return 300\n",
                vec![id_c.clone()],
                vec![],
                vec![],
                false,
            ),
        ],
        vec![],
    );

    let q_prev = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_provider"],
            "reason": "Attempt quarantine on external-verifier-only failure",
            "unsafeDependentPolicy": "quarantine",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(q_prev["ok"], true, "{q_prev}");
    assert_eq!(q_prev["wouldBlock"], true);
    assert_eq!(q_prev["unsafeDependents"], json!(["p_consumer"]));
    assert_eq!(q_prev["plannedQuarantinedDependentIds"], json!([]));
    assert_eq!(
        q_prev["additionalRemovalsPlan"]["quarantineAlternativeSupported"],
        false
    );
    assert_eq!(
        q_prev["additionalRemovalsPlan"]["recommendedAdditionalPatchIds"],
        json!(["p_consumer"])
    );

    let q_blocked = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_provider"],
            "reason": "Attempt quarantine on external-verifier-only failure",
            "unsafeDependentPolicy": "quarantine",
            "planId": q_prev["planId"],
        }),
        &env.operator,
    );
    assert_eq!(q_blocked["ok"], false, "{q_blocked}");
    assert_eq!(q_blocked["status"], "excision_blocked");
    assert!(env.ws.excision_records.is_empty());

    let explicit_prev = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_provider"],
            "additionalPatchIds": ["p_consumer"],
            "reason": "Explicitly authorize removing external-verifier dependent",
            "dryRun": true,
        }),
        &env.operator,
    );
    assert_eq!(explicit_prev["ok"], true, "{explicit_prev}");
    assert_eq!(explicit_prev["wouldBlock"], false);
    assert_eq!(explicit_prev["additionalSelected"], json!(["p_consumer"]));
    let explicit_exec = signed_rpc(
        &mut env.ws,
        "ket_excise_actor",
        json!({
            "requesterId": "operator",
            "patchIds": ["p_provider"],
            "additionalPatchIds": ["p_consumer"],
            "reason": "Explicitly authorize removing external-verifier dependent",
            "planId": explicit_prev["planId"],
            "auditTipHash": explicit_prev["auditTipHash"],
            "excisedPatchDigests": explicit_prev["excisedPatchDigests"],
        }),
        &env.operator,
    );
    assert_eq!(explicit_exec["ok"], true, "{explicit_exec}");
    assert_eq!(env.ws.excision_records[0].excised_patch_digests.len(), 2);

    let remote_dir = tempfile::tempdir().unwrap();
    env.ws.persist_all().unwrap();
    remote::push(&env.ws, remote_dir.path()).unwrap();

    let replica_dir = tempfile::tempdir().unwrap();
    let replica_src = replica_dir.path().join("src");
    let replica_store = replica_dir.path().join("store");
    write_py_repo(&replica_src);
    let mut replica =
        KetWorkspaceServer::new(&replica_src, Some(replica_store), McpProfile::Full).unwrap();
    for kp in [&env.operator, &env.alice, &env.bob, &env.carol, &env.reviewer] {
        replica
            .keys
            .register_public_key(&kp.actor_id, &kp.public_key_b64);
        replica
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        replica.human_actors.insert(kp.actor_id.clone());
    }
    remote::pull(&mut replica, remote_dir.path()).unwrap();

    assert_eq!(
        replica.repo.graph.merkle_root_hex(),
        env.ws.repo.graph.merkle_root_hex()
    );
    assert_eq!(replica.excised_patch_ids, env.ws.excised_patch_ids);
    assert!(replica.repo.graph.get_node(&id_c).unwrap().body.contains("300"));
    assert!(replica
        .repo
        .graph
        .get_node(&id_a)
        .unwrap()
        .body
        .contains("return 1"));
    assert!(replica
        .repo
        .graph
        .get_node(&id_b)
        .unwrap()
        .body
        .contains("return 2"));
}
