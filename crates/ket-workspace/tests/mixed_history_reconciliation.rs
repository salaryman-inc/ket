//! Integration tests for `salaryman-inc/ket#527`:
//! - Implicit `pull` and `sync` stop safely on diverged mixed v1/v2 histories (`MIXED_HISTORY_DIVERGED`)
//!   with actionable guidance (`--reconcile`) and zero local mutation or history loss.
//! - Explicit reconciliation (`MixedReconcileMode::Explicit`) preserves original ML-DSA-87 author
//!   signatures, independent co-signatures, `changeSetId` commitments, causal dependencies
//!   (`parents`, `baseFrontier`, `assumes`, `readDeps`, intra-change-set order), and `atomic_all`
//!   multi-member groups across both v2-activated and pre-activation mixed v1/v2 histories.
//! - Conflicts (concurrent same-symbol edits, partial atomic group conflicts, structural conflicts,
//!   forward and reverse `assumes` conflicts, forward and reverse `read_deps` conflicts, custom
//!   verifier failures) fail closed with zero partial commits and zero history loss on both sides.
//! - Unsupported conditions (local diverged v1 after remote v2 `FormatActivationRecord`, conflicting
//!   `FormatActivationRecord`s, local diverged `V2Shredded` entry, excised causal parent, colliding
//!   duplicate patch ID, divergent goals) fail closed with zero history loss.
//! - Interrupted retries (missing remote object staging failure, interrupted push before remote
//!   update, interrupted push with concurrent remote advance, lost push response idempotency,
//!   exact duplicate delivery) converge cleanly without duplicating or losing entries.
//! - Authorization changes (local/CRL actor revocation, co-signer revocation, tightened capability
//!   policy, remote track `require_approval` upgrade, expired/revoked short-lived certificate,
//!   revoked co-signer approval capability, information-flow violation) fail closed with zero
//!   history loss.

use ket_core::{
    hash_contract, ActorType, Assumption, Contract, GraphOp, Principal, VerificationResult,
    VerificationTimings,
};
use ket_crypto::change_set::{
    cosign_change_set, member_patch_digest, merkle_leaf_hash, sign_change_set,
    sign_format_activation, verify_mixed_audit_log_integrity, ApplicationConstraints,
    AuditLogEntry, AuthorizationContext, ChangeSetBuildParams, ChangeSetReplayGuard,
    ChangeSetWriteGate, ExcisedLeafTombstone, FormatActivationPayload, MemberPatchPayload,
    PersistentInvariant, PersistentInvariantKind, ReplayPolicy, ShreddedLogEntryV2,
    SignedChangeSet, AUDIT_LOG_SCHEMA_VERSION_V2, MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{
    cert_digest_sha256, sign_cert, sign_crl, ActorKeyPair, CapabilityPolicy, CertScope, CrlEntry,
    ShortLivedCert,
};
use ket_workspace::remote::{self, MixedReconcileMode, SyncHead, SyncInventory};
use ket_workspace::workspace::ActorRole;
use ket_workspace::{
    init_ket_workspace_in, KetWorkspaceServer, McpProfile, WorkspaceChangeSetPublishOptions,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

fn activate_v2(ws: &mut KetWorkspaceServer, operator: &ActorKeyPair) {
    let activation = sign_format_activation(
        operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: operator.actor_id.clone(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: unix_now(),
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        None,
    )
    .unwrap();
    ws.persist_all().unwrap();
}

#[allow(clippy::too_many_arguments)]
fn make_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
    read_deps: Vec<String>,
    assumes: Vec<Assumption>,
    mutates: Vec<GraphOp>,
    co_signed: bool,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes,
        author: author.into(),
        base_frontier: base_frontier.into(),
        co_signed,
        goal_id: None,
        intent: format!("member {patch_id}"),
        metadata: BTreeMap::new(),
        mutates,
        parents,
        patch_id: patch_id.into(),
        principal: Some(Principal {
            actor_id: author.into(),
            actor_type: ActorType::Human,
            delegated_by: "ket-operator".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps,
        removed_witnesses: vec![],
        witnesses: vec![],
    }
}

fn make_body_op(node_id: &str, body: &str) -> GraphOp {
    GraphOp::MutateBody {
        node_id: node_id.into(),
        new_body: body.into(),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_signed_cs_full(
    ws: &KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    members: Vec<MemberPatchPayload>,
    cosigner: Option<&ActorKeyPair>,
    author_cert: Option<&ShortLivedCert>,
    cosigner_cert: Option<&ShortLivedCert>,
    persistent_invariants: Vec<PersistentInvariant>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let parents = ws.repo.causal_heads_at(&base_frontier);
    let any_cosign = members.iter().any(|m| m.co_signed) || cosigner.is_some();
    let mut constraints = ApplicationConstraints::atomic_default(any_cosign);
    constraints.persistent_invariants = persistent_invariants;
    let (cert_id, cert_digest_sha256_val) = match author_cert {
        Some(c) => (Some(c.cert_id.clone()), Some(cert_digest_sha256(c))),
        None => (None, None),
    };
    let params = ChangeSetBuildParams {
        application_constraints: constraints,
        author: author.actor_id.clone(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: cert_digest_sha256_val,
            cert_id,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: ws.default_landing_track(),
        },
        base_frontier,
        goal_id: None,
        intent: intent.into(),
        metadata: BTreeMap::new(),
        parents,
        principal: Some(Principal {
            actor_id: author.actor_id.clone(),
            actor_type: ActorType::Human,
            delegated_by: "ket-operator".into(),
            session_id: None,
        }),
        repository: ws.repository_binding().unwrap(),
    };
    let mut signed = sign_change_set(author, &params, members).unwrap();
    if let Some(co) = cosigner {
        let cosig = cosign_change_set(
            co,
            &signed.envelope,
            cosigner_cert,
            &["effects", "track_landing"],
        )
        .unwrap();
        signed.envelope.cosignatures.push(cosig);
    }
    signed
}

fn publish_cs(
    ws: &mut KetWorkspaceServer,
    signed: &SignedChangeSet,
    author_cert: Option<&ShortLivedCert>,
    cosigner_certs: &BTreeMap<String, ShortLivedCert>,
) {
    let mut opts = WorkspaceChangeSetPublishOptions::new(cosigner_certs);
    opts.verify.author_cert = author_cert;
    opts.verify.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
    let guard = ChangeSetReplayGuard::default();
    ws.publish_signed_change_set_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        signed,
        &opts,
        &guard,
        None,
    )
    .unwrap();
    ws.persist_all().unwrap();
}

struct MixedFixture {
    dir: tempfile::TempDir,
    remote_dir: std::path::PathBuf,
    ws_a: KetWorkspaceServer,
    ws_b: KetWorkspaceServer,
    alice: ActorKeyPair,
    bob: ActorKeyPair,
    charlie: ActorKeyPair,
    alpha_id: String,
    beta_id: String,
    gamma_id: String,
    delta_id: String,
    common_tip_patch: String,
}

fn install_local_signer(ws: &mut KetWorkspaceServer, kp: &ActorKeyPair) {
    let ket_dir = ws.store_root.join(".ket");
    fs::create_dir_all(&ket_dir).unwrap();
    let encoded = ket_crypto::schema::encode(kp).unwrap();
    fs::write(ket_dir.join("signer-key.json"), encoded).unwrap();
    ws.keys.keys.insert(kp.actor_id.clone(), kp.clone());
}

fn enroll_all_actors(
    ws: &mut KetWorkspaceServer,
    alice: &ActorKeyPair,
    bob: &ActorKeyPair,
    charlie: &ActorKeyPair,
) {
    for kp in [alice, bob, charlie] {
        ws.keys
            .keys
            .entry(kp.actor_id.clone())
            .or_insert_with(|| kp.public_only());
        ws.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws.human_actors.insert(kp.actor_id.clone());
    }
}

fn setup_shared_mixed_fixture() -> MixedFixture {
    let dir = tempfile::tempdir().unwrap();
    let src_a = dir.path().join("alice_ws");
    let home_a = dir.path().join("alice_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(
        src_a.join("mod_alpha.py"),
        "def alpha_fn():\n    return 'a0'\n",
    )
    .unwrap();
    fs::write(
        src_a.join("mod_beta.py"),
        "def beta_fn():\n    return 'b0'\n",
    )
    .unwrap();
    fs::write(
        src_a.join("mod_gamma.py"),
        "def gamma_fn():\n    return 'g0'\n",
    )
    .unwrap();
    fs::write(
        src_a.join("mod_delta.py"),
        "def delta_fn():\n    return 'd0'\n",
    )
    .unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    enroll_all_actors(&mut ws_a, &alice, &bob, &charlie);
    ws_a.persist_all().unwrap();

    let alpha_id = find_node(&ws_a, "mod_alpha", "alpha_fn");
    let beta_id = find_node(&ws_a, "mod_beta", "beta_fn");
    let gamma_id = find_node(&ws_a, "mod_gamma", "gamma_fn");
    let delta_id = find_node(&ws_a, "mod_delta", "delta_fn");

    let v1_pid = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "common legacy v1 commit",
            ws_a.repo.frontier_id(),
            vec![],
            vec![make_body_op(&alpha_id, "def alpha_fn():\n    return 'v1'\n")],
            Some(&alice),
        )
        .unwrap()
        .unwrap();
    ws_a.persist_all().unwrap();

    activate_v2(&mut ws_a, &alice);
    let base_f = ws_a.repo.frontier_id();
    let common_v2_member = make_member(
        "p_common_v2",
        "alice",
        &base_f,
        vec![v1_pid],
        vec![],
        vec![],
        vec![make_body_op(&beta_id, "def beta_fn():\n    return 'v2_common'\n")],
        false,
    );
    let common_cs = build_signed_cs_full(
        &ws_a,
        &alice,
        "common v2 commit",
        vec![common_v2_member],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_a, &common_cs, None, &BTreeMap::new());

    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws_a, &remote_dir).unwrap();

    let src_b = dir.path().join("bob_ws");
    let home_b = dir.path().join("bob_home");
    fs::create_dir_all(&src_b).unwrap();
    let mut ws_b =
        KetWorkspaceServer::new_with_key_home(&src_b, None, McpProfile::Full, Some(home_b))
            .unwrap();
    install_local_signer(&mut ws_b, &bob);
    enroll_all_actors(&mut ws_b, &alice, &bob, &charlie);
    ws_b.persist_all().unwrap();

    remote::pull(&mut ws_b, &remote_dir).unwrap();
    assert_eq!(
        ws_b.repo.graph.merkle_root_hex(),
        ws_a.repo.graph.merkle_root_hex()
    );

    MixedFixture {
        dir,
        remote_dir,
        ws_a,
        ws_b,
        alice,
        bob,
        charlie,
        alpha_id,
        beta_id,
        gamma_id,
        delta_id,
        common_tip_patch: "p_common_v2".into(),
    }
}

fn reopen_fresh_replica(
    dir: &Path,
    name: &str,
    remote_dir: &Path,
    alice: &ActorKeyPair,
    bob: &ActorKeyPair,
    charlie: &ActorKeyPair,
) -> KetWorkspaceServer {
    let replica_dir = dir.join(name);
    fs::create_dir_all(&replica_dir).unwrap();
    let mut replica = KetWorkspaceServer::new(&replica_dir, None, McpProfile::Full).unwrap();
    enroll_all_actors(&mut replica, alice, bob, charlie);
    remote::pull(&mut replica, remote_dir).unwrap();
    replica
}

#[test]
fn implicit_pull_and_sync_stop_safely_on_diverged_mixed_history_without_history_loss() {
    let mut fx = setup_shared_mixed_fixture();

    let base_a = fx.ws_a.repo.frontier_id();
    let cs_a = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "alice diverged alpha",
        vec![make_member(
            "p_alice_div_1",
            "alice",
            &base_a,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.alpha_id,
                "def alpha_fn():\n    return 'alice_div'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &cs_a, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();

    let base_b = fx.ws_b.repo.frontier_id();
    let cs_b = build_signed_cs_full(
        &fx.ws_b,
        &fx.bob,
        "bob diverged gamma",
        vec![make_member(
            "p_bob_div_1",
            "bob",
            &base_b,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.gamma_id,
                "def gamma_fn():\n    return 'bob_div'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_b, &cs_b, None, &BTreeMap::new());

    let before_entries = fx.ws_b.audit_entries().unwrap();
    let before_tip = fx.ws_b.audit_tip_hash();
    let before_root = fx.ws_b.repo.graph.merkle_root_hex();
    let before_frontier = fx.ws_b.repo.frontier_id();

    let pull_err = remote::pull(&mut fx.ws_b, &fx.remote_dir).unwrap_err();
    assert!(
        pull_err.contains("MIXED_HISTORY_DIVERGED") && pull_err.contains("--reconcile"),
        "implicit pull must fail closed with reconciliation guidance: {pull_err}"
    );
    let sync_err = remote::sync(&mut fx.ws_b, &fx.remote_dir).unwrap_err();
    assert!(
        sync_err.contains("MIXED_HISTORY_DIVERGED") && sync_err.contains("--reconcile"),
        "implicit sync must fail closed with reconciliation guidance: {sync_err}"
    );

    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    assert_eq!(fx.ws_b.audit_tip_hash(), before_tip);
    assert_eq!(fx.ws_b.repo.graph.merkle_root_hex(), before_root);
    assert_eq!(fx.ws_b.repo.frontier_id(), before_frontier);
}

#[test]
fn explicit_reconciliation_preserves_signatures_cosignatures_dependencies_and_atomic_groups() {
    let mut fx = setup_shared_mixed_fixture();

    let base_a = fx.ws_a.repo.frontier_id();
    let cs_a = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "alice 2-member cosigned change set",
        vec![
            make_member(
                "p_alice_m0",
                "alice",
                &base_a,
                vec![fx.common_tip_patch.clone()],
                vec![],
                vec![],
                vec![make_body_op(
                    &fx.alpha_id,
                    "def alpha_fn():\n    return 'alice_m0'\n",
                )],
                false,
            ),
            make_member(
                "p_alice_m1",
                "alice",
                &base_a,
                vec!["p_alice_m0".into()],
                vec![fx.alpha_id.clone()],
                vec![],
                vec![make_body_op(
                    &fx.beta_id,
                    "def beta_fn():\n    return 'alice_m1'\n",
                )],
                true,
            ),
        ],
        Some(&fx.charlie),
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &cs_a, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();

    let base_b1 = fx.ws_b.repo.frontier_id();
    let cs_b1 = build_signed_cs_full(
        &fx.ws_b,
        &fx.bob,
        "bob 2-member cosigned atomic group",
        vec![
            make_member(
                "p_bob_m0",
                "bob",
                &base_b1,
                vec![fx.common_tip_patch.clone()],
                vec![],
                vec![],
                vec![make_body_op(
                    &fx.gamma_id,
                    "def gamma_fn():\n    return 'bob_m0'\n",
                )],
                false,
            ),
            make_member(
                "p_bob_m1",
                "bob",
                &base_b1,
                vec!["p_bob_m0".into()],
                vec![fx.gamma_id.clone()],
                vec![],
                vec![make_body_op(
                    &fx.delta_id,
                    "def delta_fn():\n    return 'bob_m1'\n",
                )],
                true,
            ),
        ],
        Some(&fx.charlie),
        None,
        None,
        vec![PersistentInvariant {
            description: Some("gamma and delta remain present".into()),
            id: "inv-gamma-delta".into(),
            kind: PersistentInvariantKind::Contract,
            target_nodes: vec![fx.gamma_id.clone(), fx.delta_id.clone()],
        }],
    );
    publish_cs(&mut fx.ws_b, &cs_b1, None, &BTreeMap::new());

    let base_b2 = fx.ws_b.repo.frontier_id();
    let cs_b2 = build_signed_cs_full(
        &fx.ws_b,
        &fx.bob,
        "bob chained follow-up change set",
        vec![make_member(
            "p_bob_m2",
            "bob",
            &base_b2,
            vec!["p_bob_m1".into()],
            vec![fx.delta_id.clone()],
            vec![],
            vec![make_body_op(
                &fx.delta_id,
                "def delta_fn():\n    return 'bob_m2'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_b, &cs_b2, None, &BTreeMap::new());

    let orig_b1_env = cs_b1.envelope.clone();
    let orig_b1_members = cs_b1.members.clone();
    let orig_b2_env = cs_b2.envelope.clone();
    let orig_b2_members = cs_b2.members.clone();

    let stats =
        remote::sync_with_reconcile(&mut fx.ws_b, &fx.remote_dir, 4, MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(stats.new_entries, 1);
    assert_eq!(stats.reconciled_entries, 2);
    assert_eq!(stats.rebased_patches, 0);
    assert_eq!(stats.pushed_entries, 2);
    assert_eq!(stats.superpositions, 0);
    assert_eq!(stats.conflicts, 0);
    assert_eq!(stats.frontier, "F5");

    let entries_b = fx.ws_b.audit_entries().unwrap();
    assert_eq!(entries_b.len(), 5);
    let repo_binding = fx.ws_b.repository_binding().unwrap();
    let report = verify_mixed_audit_log_integrity(
        &entries_b,
        Some(&repo_binding),
        Some(&fx.ws_b.keys),
        Some(&fx.ws_b.access.issued_certs),
        fx.ws_b.format_activation.as_ref(),
    );
    assert!(report.ok, "reconciled integrity failed: {:?}", report.errors);

    match &entries_b[2] {
        AuditLogEntry::V2(v2) => {
            assert_eq!(v2.envelope, cs_a.envelope);
            assert_eq!(v2.members, cs_a.members);
        }
        other => panic!("expected remote V2 entry at index 2, got {other:?}"),
    }
    match &entries_b[3] {
        AuditLogEntry::V2(v2) => {
            assert_eq!(v2.envelope, orig_b1_env);
            assert_eq!(v2.members, orig_b1_members);
        }
        other => panic!("expected preserved V2 entry CS_B1 at index 3, got {other:?}"),
    }
    match &entries_b[4] {
        AuditLogEntry::V2(v2) => {
            assert_eq!(v2.envelope, orig_b2_env);
            assert_eq!(v2.members, orig_b2_members);
        }
        other => panic!("expected preserved V2 entry CS_B2 at index 4, got {other:?}"),
    }

    assert_eq!(
        fx.ws_b.repo.tip_patch_ids_at("F3"),
        vec!["p_alice_m0".to_string(), "p_alice_m1".to_string()]
    );
    assert_eq!(
        fx.ws_b.repo.tip_patch_ids_at("F4"),
        vec!["p_bob_m0".to_string(), "p_bob_m1".to_string()]
    );
    assert_eq!(
        fx.ws_b.repo.tip_patch_ids_at("F5"),
        vec!["p_bob_m2".to_string()]
    );

    let pull_a = remote::pull(&mut fx.ws_a, &fx.remote_dir).unwrap();
    assert_eq!(pull_a.new_entries, 2);
    assert_eq!(
        fx.ws_a.repo.graph.merkle_root_hex(),
        fx.ws_b.repo.graph.merkle_root_hex()
    );

    let fresh = reopen_fresh_replica(
        fx.dir.path(),
        "fresh_replica",
        &fx.remote_dir,
        &fx.alice,
        &fx.bob,
        &fx.charlie,
    );
    assert_eq!(
        fresh.repo.graph.merkle_root_hex(),
        fx.ws_b.repo.graph.merkle_root_hex()
    );
    assert_eq!(fresh.audit_entries().unwrap(), entries_b);
    assert!(fresh
        .repo
        .graph
        .get_node(&fx.alpha_id)
        .unwrap()
        .body
        .contains("alice_m0"));
    assert!(fresh
        .repo
        .graph
        .get_node(&fx.beta_id)
        .unwrap()
        .body
        .contains("alice_m1"));
    assert!(fresh
        .repo
        .graph
        .get_node(&fx.gamma_id)
        .unwrap()
        .body
        .contains("bob_m0"));
    assert!(fresh
        .repo
        .graph
        .get_node(&fx.delta_id)
        .unwrap()
        .body
        .contains("bob_m2"));

    let reopened_b = KetWorkspaceServer::new_with_key_home(
        &fx.ws_b.source_dir,
        None,
        McpProfile::Full,
        Some(fx.dir.path().join("bob_home")),
    )
    .unwrap();
    assert_eq!(
        reopened_b.repo.graph.merkle_root_hex(),
        fx.ws_b.repo.graph.merkle_root_hex()
    );
    assert_eq!(reopened_b.audit_entries().unwrap(), entries_b);
}

type ConflictMemberBuilder = Box<dyn Fn(&KetWorkspaceServer, &str) -> Vec<MemberPatchPayload>>;

#[test]
fn conflicts_fail_closed_preserving_atomic_groups_and_both_sides() {
    let mut fx = setup_shared_mixed_fixture();

    let base_a = fx.ws_a.repo.frontier_id();
    let beta_contract = fx.ws_a.repo.graph.get_node(&fx.beta_id).unwrap().contract.clone();
    let cs_a = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "alice edits delta and changes alpha contract",
        vec![
            make_member(
                "p_alice_delta",
                "alice",
                &base_a,
                vec![fx.common_tip_patch.clone()],
                vec![fx.gamma_id.clone()],
                vec![Assumption::Contract {
                    node_id: fx.beta_id.clone(),
                    expected_contract_hash: hash_contract(&beta_contract),
                    expected_summary: beta_contract.signature,
                }],
                vec![make_body_op(
                    &fx.delta_id,
                    "def delta_fn():\n    return 'alice_delta'\n",
                )],
                false,
            ),
            make_member(
                "p_alice_alpha_contract",
                "alice",
                &base_a,
                vec![fx.common_tip_patch.clone()],
                vec![],
                vec![],
                vec![GraphOp::ChangeContract {
                    node_id: fx.alpha_id.clone(),
                    new_contract: Contract {
                        signature: "def alpha_fn(x: int) -> str".into(),
                        behavior_tags: vec![],
                        signature_spans: vec![],
                    },
                    new_body: "def alpha_fn(x: int) -> str:\n    return str(x)\n".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                false,
            ),
        ],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &cs_a, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();
    let remote_head_before = fs::read(fx.remote_dir.join("HEAD")).unwrap();

    let check_fail_closed = |label: &str, member_builder: ConflictMemberBuilder| {
        let clone_dir = fx.dir.path().join(format!("conflict_{label}"));
        fs::create_dir_all(&clone_dir).unwrap();
        let mut ws = KetWorkspaceServer::new(&clone_dir, None, McpProfile::Full).unwrap();
        install_local_signer(&mut ws, &fx.bob);
        enroll_all_actors(&mut ws, &fx.alice, &fx.bob, &fx.charlie);

        let common_remote = fx.dir.path().join(format!("common_remote_{label}.ket"));
        let seed = KetWorkspaceServer::new_with_key_home(
            &fx.ws_b.source_dir,
            None,
            McpProfile::Full,
            Some(fx.dir.path().join("bob_home")),
        )
        .unwrap();
        remote::push(&seed, &common_remote).unwrap();
        remote::pull(&mut ws, &common_remote).unwrap();
        drop(seed);

        let base = ws.repo.frontier_id();
        let members = member_builder(&ws, &base);
        let cs = build_signed_cs_full(&ws, &fx.bob, label, members, None, None, None, vec![]);
        publish_cs(&mut ws, &cs, None, &BTreeMap::new());

        let before_entries = ws.audit_entries().unwrap();
        let before_root = ws.repo.graph.merkle_root_hex();
        let before_frontier = ws.repo.frontier_id();

        let err = remote::sync_with_reconcile(&mut ws, &fx.remote_dir, 3, MixedReconcileMode::Explicit)
            .unwrap_err();
        assert!(
            err.contains("MIXED_RECONCILIATION_CONFLICT"),
            "[{label}] expected MIXED_RECONCILIATION_CONFLICT, got: {err}"
        );
        assert_eq!(ws.audit_entries().unwrap(), before_entries, "[{label}] local audit mutated");
        assert_eq!(ws.repo.graph.merkle_root_hex(), before_root, "[{label}] local graph mutated");
        assert_eq!(ws.repo.frontier_id(), before_frontier, "[{label}] local frontier mutated");
        assert_eq!(
            fs::read(fx.remote_dir.join("HEAD")).unwrap(),
            remote_head_before,
            "[{label}] remote HEAD must remain untouched"
        );
    };

    let gamma_id = fx.gamma_id.clone();
    let delta_id = fx.delta_id.clone();
    let alpha_id = fx.alpha_id.clone();
    let beta_id = fx.beta_id.clone();
    let common_tip = fx.common_tip_patch.clone();

    check_fail_closed(
        "atomic_group_partial_body_collision",
        Box::new({
            let gamma_id = gamma_id.clone();
            let delta_id = delta_id.clone();
            let common_tip = common_tip.clone();
            move |_ws, base| {
                vec![
                    make_member(
                        "p_bob_commute_m0",
                        "bob",
                        base,
                        vec![common_tip.clone()],
                        vec![],
                        vec![],
                        vec![make_body_op(
                            &gamma_id,
                            "def gamma_fn():\n    return 'clean_sibling'\n",
                        )],
                        false,
                    ),
                    make_member(
                        "p_bob_collide_m1",
                        "bob",
                        base,
                        vec![common_tip.clone()],
                        vec![],
                        vec![],
                        vec![make_body_op(
                            &delta_id,
                            "def delta_fn():\n    return 'bob_collides'\n",
                        )],
                        false,
                    ),
                ]
            }
        }),
    );

    check_fail_closed(
        "forward_assumption_broken",
        Box::new({
            let beta_id = beta_id.clone();
            let common_tip = common_tip.clone();
            move |ws, base| {
                let expected_alpha_contract = ws.repo.graph.get_node(&alpha_id).unwrap().contract.clone();
                vec![make_member(
                    "p_bob_stale_assume",
                    "bob",
                    base,
                    vec![common_tip.clone()],
                    vec![],
                    vec![Assumption::Contract {
                        node_id: alpha_id.clone(),
                        expected_contract_hash: hash_contract(&expected_alpha_contract),
                        expected_summary: expected_alpha_contract.signature,
                    }],
                    vec![make_body_op(
                        &beta_id,
                        "def beta_fn():\n    return 'depends_on_alpha_contract'\n",
                    )],
                    false,
                )]
            }
        }),
    );

    check_fail_closed(
        "reverse_remote_assumption_broken",
        Box::new({
            let beta_id = beta_id.clone();
            let common_tip = common_tip.clone();
            move |_ws, base| {
                vec![make_member(
                    "p_bob_breaks_remote_assume",
                    "bob",
                    base,
                    vec![common_tip.clone()],
                    vec![],
                    vec![],
                    vec![GraphOp::ChangeContract {
                        node_id: beta_id.clone(),
                        new_contract: Contract {
                            signature: "def beta_fn(flag: bool) -> str".into(),
                            behavior_tags: vec![],
                            signature_spans: vec![],
                        },
                        new_body: "def beta_fn(flag: bool) -> str:\n    return str(flag)\n".into(),
                        new_edges: vec![],
                        new_symbol_spans: None,
                        new_blob_ref: None,
                    }],
                    false,
                )]
            }
        }),
    );

    check_fail_closed(
        "forward_read_dep_stale",
        Box::new({
            let common_tip = common_tip.clone();
            move |_ws, base| {
                vec![make_member(
                    "p_bob_stale_read_dep",
                    "bob",
                    base,
                    vec![common_tip.clone()],
                    vec![delta_id.clone()],
                    vec![],
                    vec![make_body_op(
                        &beta_id,
                        "def beta_fn():\n    return 'read_delta'\n",
                    )],
                    false,
                )]
            }
        }),
    );

    check_fail_closed(
        "reverse_remote_read_dep_mutated",
        Box::new(move |_ws, base| {
            vec![make_member(
                "p_bob_mutates_remote_read_dep",
                "bob",
                base,
                vec![common_tip.clone()],
                vec![],
                vec![],
                vec![make_body_op(
                    &gamma_id,
                    "def gamma_fn():\n    return 'mutates_gamma'\n",
                )],
                false,
            )]
        }),
    );

    let custom_dir = fx.dir.path().join("custom_verifier_fail");
    fs::create_dir_all(&custom_dir).unwrap();
    let mut ws_ver = KetWorkspaceServer::new(&custom_dir, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_ver, &fx.bob);
    enroll_all_actors(&mut ws_ver, &fx.alice, &fx.bob, &fx.charlie);
    let seed_remote = fx.dir.path().join("seed_ver.ket");
    remote::push(&fx.ws_b, &seed_remote).unwrap();
    remote::pull(&mut ws_ver, &seed_remote).unwrap();
    let base = ws_ver.repo.frontier_id();
    let cs_clean = build_signed_cs_full(
        &ws_ver,
        &fx.bob,
        "bob clean edit failing combined verifier",
        vec![make_member(
            "p_bob_ver_fail",
            "bob",
            &base,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.beta_id,
                "def beta_fn():\n    return 'fails_combined_check'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_ver, &cs_clean, None, &BTreeMap::new());
    let before_ver_entries = ws_ver.audit_entries().unwrap();
    ws_ver.set_custom_verifier(Some(Arc::new(|_graph, _witnesses| VerificationResult {
        ok: false,
        type_errors: vec!["combined invariant failed".into()],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
    let ver_err =
        remote::pull_with_reconcile(&mut ws_ver, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        ver_err.contains("MIXED_RECONCILIATION_VERIFICATION_FAILED"),
        "expected verifier failure, got: {ver_err}"
    );
    assert_eq!(ws_ver.audit_entries().unwrap(), before_ver_entries);
}

#[test]
fn unsupported_mixed_divergence_conditions_fail_closed_with_zero_history_loss() {
    let dir = tempfile::tempdir().unwrap();
    let src_a = dir.path().join("a");
    let home_a = dir.path().join("a_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("m1.py"), "def f1():\n    return 1\n").unwrap();
    fs::write(src_a.join("m2.py"), "def f2():\n    return 2\n").unwrap();
    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();
    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    enroll_all_actors(&mut ws_a, &alice, &bob, &charlie);
    let f1 = find_node(&ws_a, "m1", "f1");
    let f2 = find_node(&ws_a, "m2", "f2");
    ws_a.land_ops_patch_with_signer(
        "alice",
        "common v1",
        ws_a.repo.frontier_id(),
        vec![],
        vec![make_body_op(&f1, "def f1():\n    return 10\n")],
        Some(&alice),
    )
    .unwrap()
    .unwrap();
    ws_a.persist_all().unwrap();
    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws_a, &remote_dir).unwrap();

    let src_b_v1 = dir.path().join("b_v1");
    fs::create_dir_all(&src_b_v1).unwrap();
    let mut ws_b_v1 = KetWorkspaceServer::new(&src_b_v1, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_b_v1, &bob);
    enroll_all_actors(&mut ws_b_v1, &alice, &bob, &charlie);
    remote::pull(&mut ws_b_v1, &remote_dir).unwrap();

    let src_b_conflict_act = dir.path().join("b_act");
    fs::create_dir_all(&src_b_conflict_act).unwrap();
    let mut ws_b_act =
        KetWorkspaceServer::new(&src_b_conflict_act, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_b_act, &bob);
    enroll_all_actors(&mut ws_b_act, &alice, &bob, &charlie);
    remote::pull(&mut ws_b_act, &remote_dir).unwrap();

    activate_v2(&mut ws_a, &alice);
    let base_a = ws_a.repo.frontier_id();
    let cs_a = build_signed_cs_full(
        &ws_a,
        &alice,
        "remote post-activation v2",
        vec![make_member(
            "p_remote_v2",
            "alice",
            &base_a,
            vec![],
            vec![],
            vec![],
            vec![make_body_op(&f1, "def f1():\n    return 20\n")],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_a, &cs_a, None, &BTreeMap::new());
    remote::push(&ws_a, &remote_dir).unwrap();

    ws_b_v1
        .land_ops_patch_with_signer(
            "bob",
            "diverged local v1 patch",
            ws_b_v1.repo.frontier_id(),
            vec![],
            vec![make_body_op(&f2, "def f2():\n    return 200\n")],
            Some(&bob),
        )
        .unwrap()
        .unwrap();
    ws_b_v1.persist_all().unwrap();
    let v1_before = ws_b_v1.audit_entries().unwrap();
    let downgrade_err =
        remote::pull_with_reconcile(&mut ws_b_v1, &remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        downgrade_err.contains("PROTOCOL_DOWNGRADE_FORBIDDEN"),
        "local v1 after remote v2 activation must fail closed: {downgrade_err}"
    );
    assert_eq!(ws_b_v1.audit_entries().unwrap(), v1_before);

    activate_v2(&mut ws_b_act, &bob);
    let base_b_act = ws_b_act.repo.frontier_id();
    let cs_b_act = build_signed_cs_full(
        &ws_b_act,
        &bob,
        "local conflicting activation v2",
        vec![make_member(
            "p_bob_act_v2",
            "bob",
            &base_b_act,
            vec![],
            vec![],
            vec![],
            vec![make_body_op(&f2, "def f2():\n    return 300\n")],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_b_act, &cs_b_act, None, &BTreeMap::new());
    let act_before = ws_b_act.audit_entries().unwrap();
    let act_err =
        remote::pull_with_reconcile(&mut ws_b_act, &remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        act_err.contains("CONFLICTING_FORMAT_ACTIVATION"),
        "conflicting FormatActivationRecords must fail closed: {act_err}"
    );
    assert_eq!(ws_b_act.audit_entries().unwrap(), act_before);

    let mut fx = setup_shared_mixed_fixture();
    let base_a = fx.ws_a.repo.frontier_id();
    let remote_dup_cs = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "remote patch with colliding id",
        vec![make_member(
            "p_colliding_id",
            "alice",
            &base_a,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(&fx.alpha_id, "def alpha_fn():\n    return 'a_dup'\n")],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &remote_dup_cs, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();

    let base_b = fx.ws_b.repo.frontier_id();
    let local_dup_cs = build_signed_cs_full(
        &fx.ws_b,
        &fx.bob,
        "local patch with same id different content",
        vec![make_member(
            "p_colliding_id",
            "bob",
            &base_b,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(&fx.gamma_id, "def gamma_fn():\n    return 'b_dup'\n")],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_b, &local_dup_cs, None, &BTreeMap::new());
    let dup_before = fx.ws_b.audit_entries().unwrap();
    let dup_err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        dup_err.contains("DUPLICATE_PATCH_ID"),
        "colliding patch ID with different content must fail closed: {dup_err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), dup_before);

    let mut fx_shred = setup_shared_mixed_fixture();
    let shred_remote_base = fx_shred.ws_a.repo.frontier_id();
    let shred_remote_cs = build_signed_cs_full(
        &fx_shred.ws_a,
        &fx_shred.alice,
        "remote advance before shredded check",
        vec![make_member(
            "p_sa_1",
            "alice",
            &shred_remote_base,
            vec![fx_shred.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx_shred.alpha_id,
                "def alpha_fn():\n    return 'sa'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx_shred.ws_a, &shred_remote_cs, None, &BTreeMap::new());
    remote::push(&fx_shred.ws_a, &fx_shred.remote_dir).unwrap();

    let shred_local_base = fx_shred.ws_b.repo.frontier_id();
    let m0 = make_member(
        "p_sb_keep",
        "bob",
        &shred_local_base,
        vec![fx_shred.common_tip_patch.clone()],
        vec![],
        vec![],
        vec![make_body_op(
            &fx_shred.gamma_id,
            "def gamma_fn():\n    return 'sb_keep'\n",
        )],
        false,
    );
    let m1 = make_member(
        "p_sb_shred",
        "bob",
        &shred_local_base,
        vec![fx_shred.common_tip_patch.clone()],
        vec![],
        vec![],
        vec![make_body_op(
            &fx_shred.delta_id,
            "def delta_fn():\n    return 'sb_shred'\n",
        )],
        false,
    );
    let cs_sb = build_signed_cs_full(
        &fx_shred.ws_b,
        &fx_shred.bob,
        "local shredded entry",
        vec![m0.clone(), m1.clone()],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx_shred.ws_b, &cs_sb, None, &BTreeMap::new());
    let mut entries_shred = fx_shred.ws_b.audit_entries().unwrap();
    let last_v2 = match entries_shred.pop().unwrap() {
        AuditLogEntry::V2(v2) => v2,
        other => panic!("expected V2, got {other:?}"),
    };
    let m1_digest = member_patch_digest(&m1).unwrap();
    let leaf_hash = hex::encode(merkle_leaf_hash(1, &m1.patch_id, &m1_digest));
    let shredded_entry = AuditLogEntry::V2Shredded(ShreddedLogEntryV2 {
        schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
        index: last_v2.index,
        prev_hash: last_v2.prev_hash,
        entry_hash: last_v2.entry_hash,
        envelope: last_v2.envelope,
        retained_members: vec![(0, m0)],
        tombstones: vec![ExcisedLeafTombstone {
            index: 1,
            leaf_hash_sha512: leaf_hash,
            reason: Some("crypto_shredded".into()),
            shredded_scope_id: Some("scope-shred".into()),
        }],
    });
    entries_shred.push(shredded_entry);
    let pack_path = ket_workspace::log_pack::log_pack_path(&fx_shred.ws_b.store_root.join(".ket"));
    ket_workspace::log_pack_v2::write_log_pack_v2(&pack_path, &entries_shred).unwrap();
    fs::write(fx_shred.ws_b.store_root.join(".ket").join("log.jsonl"), b"").unwrap();
    let mut ws_b_shred = KetWorkspaceServer::new_with_key_home(
        &fx_shred.ws_b.source_dir,
        None,
        McpProfile::Full,
        Some(fx_shred.dir.path().join("bob_home")),
    )
    .unwrap();
    let shred_err = remote::pull_with_reconcile(
        &mut ws_b_shred,
        &fx_shred.remote_dir,
        MixedReconcileMode::Explicit,
    )
    .unwrap_err();
    assert!(
        shred_err.contains("MIXED_RECONCILIATION_UNSUPPORTED"),
        "local diverged shredded entry must fail closed: {shred_err}"
    );
    assert_eq!(ws_b_shred.audit_entries().unwrap(), entries_shred);
}

#[test]
fn interrupted_retries_and_idempotent_duplicate_convergence() {
    let mut fx = setup_shared_mixed_fixture();

    let base_a = fx.ws_a.repo.frontier_id();
    let cs_a = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "alice remote change 1",
        vec![make_member(
            "p_alice_retry_1",
            "alice",
            &base_a,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.alpha_id,
                "def alpha_fn():\n    return 'a_retry_1'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &cs_a, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();

    let base_b = fx.ws_b.repo.frontier_id();
    let cs_b = build_signed_cs_full(
        &fx.ws_b,
        &fx.bob,
        "bob diverged change",
        vec![make_member(
            "p_bob_retry_1",
            "bob",
            &base_b,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.gamma_id,
                "def gamma_fn():\n    return 'b_retry_1'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_b, &cs_b, None, &BTreeMap::new());
    let orig_b_env = cs_b.envelope.clone();

    let head: SyncHead =
        serde_json::from_slice(&fs::read(fx.remote_dir.join("HEAD")).unwrap()).unwrap();
    let inv_path = fx
        .remote_dir
        .join("objects")
        .join(&head.manifest[..2])
        .join(format!("{}.json", head.manifest));
    let inv: SyncInventory = serde_json::from_slice(&fs::read(&inv_path).unwrap()).unwrap();
    let missing_hash = inv.audit[2].clone();
    let missing_obj_path = fx
        .remote_dir
        .join("objects")
        .join(&missing_hash[..2])
        .join(format!("{missing_hash}.json"));
    let saved_obj = fs::read(&missing_obj_path).unwrap();
    fs::remove_file(&missing_obj_path).unwrap();

    let before_entries = fx.ws_b.audit_entries().unwrap();
    let interrupted_err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        interrupted_err.contains(&missing_hash) || interrupted_err.contains("remote object"),
        "expected missing object failure, got: {interrupted_err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);

    fs::write(&missing_obj_path, &saved_obj).unwrap();
    let pulled =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(pulled.new_entries, 1);
    assert_eq!(pulled.reconciled_entries, 1);
    assert_eq!(fx.ws_b.audit_entry_count(), 4);

    let base_a2 = fx.ws_a.repo.frontier_id();
    let cs_a2 = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "alice concurrent advance before bob pushes",
        vec![make_member(
            "p_alice_retry_2",
            "alice",
            &base_a2,
            vec!["p_alice_retry_1".into()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.beta_id,
                "def beta_fn():\n    return 'a_retry_2'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &cs_a2, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();

    let synced =
        remote::sync_with_reconcile(&mut fx.ws_b, &fx.remote_dir, 4, MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(synced.new_entries, 1);
    assert_eq!(synced.reconciled_entries, 1);
    assert_eq!(synced.pushed_entries, 1);

    let final_entries = fx.ws_b.audit_entries().unwrap();
    assert_eq!(final_entries.len(), 5);
    match &final_entries[4] {
        AuditLogEntry::V2(v2) => assert_eq!(v2.envelope, orig_b_env),
        other => panic!("expected preserved Bob V2 entry at index 4, got {other:?}"),
    }

    let idempotent =
        remote::sync_with_reconcile(&mut fx.ws_b, &fx.remote_dir, 4, MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(idempotent.new_entries, 0);
    assert_eq!(idempotent.reconciled_entries, 0);
    assert_eq!(idempotent.pushed_entries, 0);
    assert_eq!(fx.ws_b.audit_entries().unwrap().len(), 5);

    let fresh = reopen_fresh_replica(
        fx.dir.path(),
        "retry_fresh",
        &fx.remote_dir,
        &fx.alice,
        &fx.bob,
        &fx.charlie,
    );
    assert_eq!(fresh.audit_entries().unwrap(), final_entries);
}

#[test]
fn authorization_changes_fail_closed_during_mixed_reconciliation() {
    let mut fx = setup_shared_mixed_fixture();

    let ca_key = ActorKeyPair::generate("ca-root").unwrap();
    let now = unix_now();
    let bob_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-bob-reconcile".into(),
            actor_id: "bob".into(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: fx.bob.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_tracks: vec!["*".into()],
                allowed_modules: vec!["*".into()],
                can_sync_remote: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    for ws in [&mut fx.ws_a, &mut fx.ws_b] {
        ws.add_trusted_ca(&ca_key.public_only());
        ws.access
            .issued_certs
            .insert(bob_cert.cert_id.clone(), bob_cert.clone());
        ws.access
            .active_certs
            .insert("bob".into(), bob_cert.cert_id.clone());
        ws.persist_all().unwrap();
    }

    let base_a = fx.ws_a.repo.frontier_id();
    let cs_a = build_signed_cs_full(
        &fx.ws_a,
        &fx.alice,
        "alice remote update",
        vec![make_member(
            "p_alice_auth_1",
            "alice",
            &base_a,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.alpha_id,
                "def alpha_fn():\n    return 'alice_auth'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_a, &cs_a, None, &BTreeMap::new());
    remote::push(&fx.ws_a, &fx.remote_dir).unwrap();

    let base_b = fx.ws_b.repo.frontier_id();
    let cs_b_cert = build_signed_cs_full(
        &fx.ws_b,
        &fx.bob,
        "bob cert-bound cosigned change",
        vec![make_member(
            "p_bob_auth_1",
            "bob",
            &base_b,
            vec![fx.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx.gamma_id,
                "def gamma_fn():\n    return 'bob_auth'\n",
            )],
            true,
        )],
        Some(&fx.charlie),
        Some(&bob_cert),
        None,
        vec![],
    );
    publish_cs(&mut fx.ws_b, &cs_b_cert, Some(&bob_cert), &BTreeMap::new());
    let before_entries = fx.ws_b.audit_entries().unwrap();

    let src_b = fx.ws_b.source_dir.clone();
    let home_b = fx.dir.path().join("bob_home");
    let mutate_bob = |ws: &mut KetWorkspaceServer, f: &dyn Fn(&mut KetWorkspaceServer)| {
        *ws = KetWorkspaceServer::new_with_key_home(
            &src_b,
            None,
            McpProfile::Full,
            Some(home_b.clone()),
        )
        .unwrap();
        f(ws);
        ws.persist_all().unwrap();
    };

    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.access
            .revoked_actors
            .insert("bob".into(), ActorRole::Human);
    });
    let err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "revoked author must fail closed: {err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.access.revoked_actors.remove("bob");
    });

    let crl_charlie = sign_crl(
        &ca_key,
        ket_crypto::SignedCrl {
            version: 1,
            issuer_id: ca_key.actor_id.clone(),
            sequence: 1,
            issued_at: now,
            next_update: now + 3600,
            entries: vec![CrlEntry {
                cert_id: "cert-charlie".into(),
                actor_id: Some("charlie".into()),
                revoked_at: now.saturating_sub(1),
                expires_at: None,
                reason: "cosigner revoked".into(),
                excise_history: false,
            }],
            issuer_signature: None,
        },
    )
    .unwrap();
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.signed_crls.push(crl_charlie.clone());
    });
    let err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "revoked co-signer via CRL must fail closed: {err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.signed_crls.clear();
    });

    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.revoked_cert_ids.push(bob_cert.cert_id.clone());
    });
    let err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "revoked cert_id must fail closed: {err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.revoked_cert_ids.clear();
    });

    let mut expired_cert = bob_cert.clone();
    expired_cert.not_before = now.saturating_sub(7200);
    expired_cert.not_after = now.saturating_sub(60);
    let expired_cert = sign_cert(&ca_key, expired_cert).unwrap();
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.access
            .issued_certs
            .insert(expired_cert.cert_id.clone(), expired_cert.clone());
    });
    let err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "expired cert must fail closed: {err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.access
            .issued_certs
            .insert(bob_cert.cert_id.clone(), bob_cert.clone());
    });

    let tightened = CapabilityPolicy {
        allowed_nodes: vec!["fn_unrelated_only".into()],
        ..CapabilityPolicy::operator_full()
    };
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.policies.insert("bob".into(), tightened.clone());
    });
    let err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "tightened author policy must fail closed: {err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.policies
            .insert("bob".into(), CapabilityPolicy::operator_full());
    });

    let no_approve = CapabilityPolicy {
        can_approve_tracks: vec![],
        can_approve_effects: false,
        can_approve_proposals: false,
        can_approve_protected_witnesses: false,
        ..CapabilityPolicy::operator_full()
    };
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.policies.insert("charlie".into(), no_approve.clone());
    });
    let err =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "revoked co-signer can_approve must fail closed: {err}"
    );
    assert_eq!(fx.ws_b.audit_entries().unwrap(), before_entries);
    mutate_bob(&mut fx.ws_b, &|ws| {
        ws.policies
            .insert("charlie".into(), CapabilityPolicy::operator_full());
    });

    let mut fx_track = setup_shared_mixed_fixture();
    let default_track = fx_track.ws_a.default_landing_track();
    fx_track
        .ws_a
        .tracks
        .tracks
        .get_mut(&default_track)
        .unwrap()
        .require_approval = true;
    fx_track.ws_a.tracks_config = Some(fx_track.ws_a.tracks.to_config());
    let track_remote_base = fx_track.ws_a.repo.frontier_id();
    let track_remote_cs = build_signed_cs_full(
        &fx_track.ws_a,
        &fx_track.alice,
        "alice cosigned commit on approval-gated track",
        vec![make_member(
            "p_alice_track_gate",
            "alice",
            &track_remote_base,
            vec![fx_track.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx_track.alpha_id,
                "def alpha_fn():\n    return 'gated'\n",
            )],
            true,
        )],
        Some(&fx_track.charlie),
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx_track.ws_a, &track_remote_cs, None, &BTreeMap::new());
    remote::push(&fx_track.ws_a, &fx_track.remote_dir).unwrap();

    let track_local_base = fx_track.ws_b.repo.frontier_id();
    let cs_tb_uncosigned = build_signed_cs_full(
        &fx_track.ws_b,
        &fx_track.bob,
        "bob uncosigned change before track approval gate",
        vec![make_member(
            "p_bob_uncosigned",
            "bob",
            &track_local_base,
            vec![fx_track.common_tip_patch.clone()],
            vec![],
            vec![],
            vec![make_body_op(
                &fx_track.gamma_id,
                "def gamma_fn():\n    return 'uncosigned'\n",
            )],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut fx_track.ws_b, &cs_tb_uncosigned, None, &BTreeMap::new());
    let track_before = fx_track.ws_b.audit_entries().unwrap();
    let track_err = remote::pull_with_reconcile(
        &mut fx_track.ws_b,
        &fx_track.remote_dir,
        MixedReconcileMode::Explicit,
    )
    .unwrap_err();
    assert!(
        track_err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED"),
        "remote track require_approval upgrade must deny un-cosigned diverged change set: {track_err}"
    );
    assert_eq!(fx_track.ws_b.audit_entries().unwrap(), track_before);

    let ok =
        remote::pull_with_reconcile(&mut fx.ws_b, &fx.remote_dir, MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(ok.reconciled_entries, 1);
    assert_eq!(fx.ws_b.audit_entry_count(), 4);
    match fx.ws_b.audit_entries().unwrap().last().unwrap() {
        AuditLogEntry::V2(v2) => assert_eq!(v2.envelope, cs_b_cert.envelope),
        other => panic!("expected preserved Bob cert-bound envelope, got {other:?}"),
    }
}

#[test]
fn multi_v1_prefix_structural_conflicts_and_dependency_preservation_in_mixed_history() {
    let dir = tempfile::tempdir().unwrap();
    let src_a = dir.path().join("a");
    let home_a = dir.path().join("a_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("m1.py"), "def f1():\n    return 1\n").unwrap();
    fs::write(src_a.join("m2.py"), "def f2():\n    return 2\n").unwrap();
    fs::write(src_a.join("m3.py"), "def f3():\n    return 3\n").unwrap();
    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();
    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    enroll_all_actors(&mut ws_a, &alice, &bob, &charlie);
    let f1 = find_node(&ws_a, "m1", "f1");
    let f2 = find_node(&ws_a, "m2", "f2");
    let f3 = find_node(&ws_a, "m3", "f3");

    let p_v1_0 = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "prefix v1 commit 0",
            ws_a.repo.frontier_id(),
            vec![],
            vec![make_body_op(&f1, "def f1():\n    return 11\n")],
            Some(&alice),
        )
        .unwrap()
        .unwrap();
    let p_v1_1 = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "prefix v1 commit 1",
            ws_a.repo.frontier_id(),
            vec![],
            vec![make_body_op(&f2, "def f2():\n    return 22\n")],
            Some(&alice),
        )
        .unwrap()
        .unwrap();
    ws_a.persist_all().unwrap();
    activate_v2(&mut ws_a, &alice);
    let orig_v1_entries = ws_a.audit_entries().unwrap();
    assert_eq!(orig_v1_entries.len(), 2);

    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws_a, &remote_dir).unwrap();

    let src_b = dir.path().join("b");
    fs::create_dir_all(&src_b).unwrap();
    let mut ws_b = KetWorkspaceServer::new(&src_b, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_b, &bob);
    enroll_all_actors(&mut ws_b, &alice, &bob, &charlie);
    remote::pull(&mut ws_b, &remote_dir).unwrap();

    let mut new_node = ws_a.repo.graph.get_node(&f3).unwrap().clone();
    new_node.id = "py_fn_m3_shared_added".into();
    new_node.name = "shared_added".into();
    new_node.contract = Contract {
        signature: "def shared_added()".into(),
        behavior_tags: vec![],
        signature_spans: vec![],
    };
    new_node.body = "def shared_added():\n    return 99\n".into();
    new_node.edges.clear();
    new_node.symbol_spans.clear();
    new_node.assumptions.clear();

    let base_a = ws_a.repo.frontier_id();
    let cs_a_add = build_signed_cs_full(
        &ws_a,
        &alice,
        "alice adds shared_added",
        vec![make_member(
            "p_alice_add_node",
            "alice",
            &base_a,
            vec![p_v1_0.clone(), p_v1_1.clone()],
            vec![],
            vec![],
            vec![GraphOp::AddNode {
                node: new_node.clone(),
            }],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_a, &cs_a_add, None, &BTreeMap::new());
    remote::push(&ws_a, &remote_dir).unwrap();

    let src_b_clash = dir.path().join("b_clash");
    fs::create_dir_all(&src_b_clash).unwrap();
    let mut ws_b_clash = KetWorkspaceServer::new(&src_b_clash, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_b_clash, &bob);
    enroll_all_actors(&mut ws_b_clash, &alice, &bob, &charlie);
    let seed_remote = dir.path().join("seed_prefix.ket");
    remote::push(&ws_b, &seed_remote).unwrap();
    remote::pull(&mut ws_b_clash, &seed_remote).unwrap();

    let base_clash = ws_b_clash.repo.frontier_id();
    let cs_b_clash = build_signed_cs_full(
        &ws_b_clash,
        &bob,
        "bob adds same symbol concurrently",
        vec![make_member(
            "p_bob_add_clash",
            "bob",
            &base_clash,
            vec![p_v1_1.clone()],
            vec![],
            vec![],
            vec![GraphOp::AddNode { node: new_node }],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_b_clash, &cs_b_clash, None, &BTreeMap::new());
    let clash_before = ws_b_clash.audit_entries().unwrap();
    let clash_err =
        remote::pull_with_reconcile(&mut ws_b_clash, &remote_dir, MixedReconcileMode::Explicit)
            .unwrap_err();
    assert!(
        clash_err.contains("MIXED_RECONCILIATION_CONFLICT"),
        "duplicate AddNode structural conflict must fail closed: {clash_err}"
    );
    assert_eq!(ws_b_clash.audit_entries().unwrap(), clash_before);

    let base_b = ws_b.repo.frontier_id();
    let cs_b_ok = build_signed_cs_full(
        &ws_b,
        &bob,
        "bob edits f3 after two-entry v1 prefix",
        vec![make_member(
            "p_bob_f3_ok",
            "bob",
            &base_b,
            vec![p_v1_0, p_v1_1],
            vec![],
            vec![],
            vec![make_body_op(&f3, "def f3():\n    return 333\n")],
            false,
        )],
        None,
        None,
        None,
        vec![],
    );
    publish_cs(&mut ws_b, &cs_b_ok, None, &BTreeMap::new());
    let orig_b_env = cs_b_ok.envelope.clone();

    let stats =
        remote::sync_with_reconcile(&mut ws_b, &remote_dir, 4, MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(stats.new_entries, 1);
    assert_eq!(stats.reconciled_entries, 1);
    assert_eq!(stats.pushed_entries, 1);

    let entries = ws_b.audit_entries().unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0], orig_v1_entries[0]);
    assert_eq!(entries[1], orig_v1_entries[1]);
    match &entries[3] {
        AuditLogEntry::V2(v2) => assert_eq!(v2.envelope, orig_b_env),
        other => panic!("expected preserved V2 entry at index 3, got {other:?}"),
    }
    let repo_binding = ws_b.repository_binding().unwrap();
    let report = verify_mixed_audit_log_integrity(
        &entries,
        Some(&repo_binding),
        Some(&ws_b.keys),
        Some(&ws_b.access.issued_certs),
        ws_b.format_activation.as_ref(),
    );
    assert!(report.ok, "{:?}", report.errors);
}
