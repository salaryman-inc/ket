//! Integration tests for `salaryman-inc/ket#395`:
//! - Settled local publication requirement (`#403`) before sync & default v2 write gate intact.
//! - Mixed v1/v2 filesystem sync (`ket-sync-v2:`), `KETL2` compaction/shredding preservation,
//!   monotonic `FormatActivationRecord` downgrade protection, duplicate delivery, and interrupted
//!   transfer recovery.
//! - Authenticated restricted-visibility partial sync & partial clones with zero leakage of
//!   restricted sibling names/patchIds/payloads/secrets, header privacy hygiene enforcement, and
//!   explicit unavoidable disclosure reporting.
//! - Separation of membership from permission to apply: strict subset rejection without explicit
//!   authorization, independent `ProposalApprovalV3`, dependency closure, and atomicity.
//! - Offline change-set sync bundles: full & partial export/verify, tamper/corruption/missing-proof
//!   rejection, stale/expired certs, revoked actors & CRLs, unsupported protocol versions,
//!   non-canonical encoding, and preserved signed excision + selective revert evidence.
//! - Full vs partial authorized state parity and deterministic `#388` proof overhead sweep
//!   (`N = 1, 5, 10, 20, 100`).

use ket_core::{
    ActorType, CausalPatch, ConfidentialityMode, Contract, FinalityState, GraphOp, NodeKind,
    Principal, SecretValueKind, SemanticNode,
};
use ket_crypto::change_set::{
    cosign_change_set, generate_inclusion_proof, jcs_encode, member_patch_digest,
    member_patch_digest_hex, merkle_leaf_hash, proposal_selection_digest, sign_change_set,
    sign_format_activation, sign_proposal_approval_v3, verify_mixed_audit_log_integrity,
    ApplicationConstraints, AuthorizationContext, ChangeSetBuildParams, ChangeSetErrorCode,
    ChangeSetReplayGuard, ChangeSetWriteGate, ExcisedLeafTombstone, FormatActivationPayload,
    MemberPatchPayload, MerkleSide, PersistentInvariant, PersistentInvariantKind,
    ProposalApprovalV3Payload, ProposalSelection, ProposalSelectionMember, ReplayPolicy,
    SignedChangeSet, MIN_WRITE_PROTOCOL_VERSION_V2, PROPOSAL_APPROVAL_V3_VERSION, PROTOCOL_VERSION,
};
use ket_crypto::{
    sign_cert, sign_crl, sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
    CertScope, CrlEntry, ShortLivedCert, SignedCrl,
};
use ket_workspace::remote::change_set::{
    apply_verified_change_set_entry_with_gate, compare_full_and_partial_authorized_state,
    export_offline_change_set_bundle, materialize_partial_clone, pull_partial_fs,
    read_offline_change_set_bundle_bytes, verify_offline_change_set_bundle_bytes,
    write_offline_change_set_bundle, PartialSyncDisclosurePolicy, PartialSyncEntry,
    SubsetApplyAuthorization, SubsetApplyMode,
};
use ket_workspace::remote::{self, ExcisionSyncRecord, SyncHead, SyncInventory};
use ket_workspace::{
    init_ket_workspace_in, KetWorkspaceServer, McpProfile, SetSecretRequest,
    WorkspaceChangeSetPublishOptions,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn setup_multi_module_workspace() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    KetWorkspaceServer,
    ActorKeyPair,
    ActorKeyPair,
    ActorKeyPair,
) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("project");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("public_api.py"),
        "def public_greet():\n    return 'hello'\n",
    )
    .unwrap();
    fs::write(
        src.join("billing_secret.py"),
        "def internal_billing_secret():\n    return 424242\n",
    )
    .unwrap();
    fs::write(
        src.join("proprietary_algo.py"),
        "def secret_formula():\n    return 99999\n",
    )
    .unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src, "alice", Some(&home)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let reader = ActorKeyPair::generate("reader").unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(&src, None, McpProfile::Full, Some(home.clone()))
        .unwrap();
    ws.keys.register_public_key("bob", &bob.public_key_b64);
    ws.keys.register_public_key("reader", &reader.public_key_b64);
    ws.policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    let reader_pol = CapabilityPolicy {
        allowed_read_modules: vec!["public_api".into(), "proprietary_algo".into()],
        allowed_secret_scopes: vec![],
        ..CapabilityPolicy::default()
    };
    ws.policies.insert("reader".into(), reader_pol);
    ws.human_actors.insert("alice".into());
    ws.human_actors.insert("bob".into());
    ws.human_actors.insert("reader".into());
    ws.persist_all().unwrap();

    (dir, src, home, ws, alice, bob, reader)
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
}

#[allow(clippy::too_many_arguments)]
fn make_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
    read_deps: Vec<String>,
    node_id: &str,
    new_body: &str,
    co_signed: bool,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: vec![],
        author: author.into(),
        base_frontier: base_frontier.into(),
        co_signed,
        goal_id: None,
        intent: format!("member {patch_id}"),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.into(),
            new_body: new_body.into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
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

fn build_signed_cs_with_parents(
    ws: &KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    metadata: BTreeMap<String, String>,
    parents: Vec<String>,
    members: Vec<MemberPatchPayload>,
    cosigner: Option<&ActorKeyPair>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let any_cosign = members.iter().any(|m| m.co_signed) || cosigner.is_some();
    let params = ChangeSetBuildParams {
        application_constraints: ApplicationConstraints::atomic_default(any_cosign),
        author: author.actor_id.clone(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: ws.default_landing_track(),
        },
        base_frontier,
        goal_id: None,
        intent: intent.into(),
        metadata,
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
            None,
            &["effects", "track_landing"],
        )
        .unwrap();
        signed.envelope.cosignatures.push(cosig);
    }
    signed
}

fn build_signed_cs(
    ws: &KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    metadata: BTreeMap<String, String>,
    members: Vec<MemberPatchPayload>,
    cosigner: Option<&ActorKeyPair>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let parents = ws.repo.causal_heads_at(&base_frontier);
    build_signed_cs_with_parents(ws, author, intent, metadata, parents, members, cosigner)
}

fn publish_cs(ws: &mut KetWorkspaceServer, signed: &SignedChangeSet) {
    let cosigner_certs = BTreeMap::new();
    let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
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
}

#[test]
fn default_write_gate_remains_disabled_and_settled_publication_required_before_sync() {
    let (dir, _src, _home, mut ws, alice, _bob, _reader) = setup_multi_module_workspace();
    assert!(
        !ws.change_set_write_gate().is_enabled(),
        "default v2 writes must remain gated"
    );

    let pub_id = find_node(&ws, "public_api", "public_greet");
    let m0 = make_member(
        "p_gated_1",
        "alice",
        &ws.repo.frontier_id(),
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'gated'\n",
        false,
    );
    let cs = build_signed_cs(&ws, &alice, "gated write attempt", BTreeMap::new(), vec![m0], None);
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();
    let err = ws
        .publish_signed_change_set(&cs, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::WriteGated);

    // Unsettled pending patch blocks push and offline export (#403).
    let mut pending_patch = CausalPatch {
        metadata: BTreeMap::new(),
        id: "p_unsettled_pending".into(),
        author: "alice".into(),
        intent: "pending".into(),
        goal_id: None,
        base_frontier: ws.repo.frontier_id(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: pub_id,
            new_body: "def public_greet():\n    return 'pending'\n".into(),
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
    sign_patch(&mut pending_patch, &alice).unwrap();
    ws.repo.pending_patches.push(pending_patch);

    let remote_dir = dir.path().join("remote.ket");
    let push_err = remote::push(&ws, &remote_dir).unwrap_err();
    assert!(push_err.contains("settled history"), "{push_err}");

    let export_err = export_offline_change_set_bundle(
        &ws,
        &alice,
        &CapabilityPolicy::operator_full(),
        &PartialSyncDisclosurePolicy::default(),
        vec![],
    )
    .unwrap_err();
    assert!(export_err.contains("settled history"), "{export_err}");

    // Clear pending patch but mark a tentative finality record -> still blocked (#403)!
    ws.repo.pending_patches.clear();
    ws.finality
        .records
        .insert("p_legacy_tentative".into(), ket_core::FinalityRecord {
            patch_id: "p_legacy_tentative".into(),
            state: FinalityState::Tentative,
            reason: Some("awaiting probes".into()),
            counterexample: None,
        });
    let tent_err = remote::push(&ws, &remote_dir).unwrap_err();
    assert!(tent_err.contains("tentative"), "{tent_err}");
}

#[test]
fn mixed_v1_v2_filesystem_sync_preserves_envelopes_and_blocks_downgrade_and_interruption() {
    let (dir, _src, _home, mut ws, alice, bob, reader) = setup_multi_module_workspace();
    let pub_id = find_node(&ws, "public_api", "public_greet");
    let bill_id = find_node(&ws, "billing_secret", "internal_billing_secret");

    // 1. Legacy v1 patch before format activation.
    let v1_pid = ws
        .land_ops_patch_with_signer(
            "alice",
            "legacy v1 update",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: pub_id.clone(),
                new_body: "def public_greet():\n    return 'v1'\n".into(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            Some(&alice),
        )
        .unwrap()
        .unwrap();
    assert!(!v1_pid.is_empty());

    // 2. Signed FormatActivationRecord + multi-patch v2 change set with co-sign.
    activate_v2(&mut ws, &alice);
    let base_f = ws.repo.frontier_id();
    let m0 = make_member(
        "p_v2_pub_1",
        "alice",
        &base_f,
        vec![v1_pid],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'v2_pub'\n",
        false,
    );
    let m1 = make_member(
        "p_v2_bill_1",
        "alice",
        &base_f,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 55555\n",
        true,
    );
    let cs = build_signed_cs(
        &ws,
        &alice,
        "Mixed v2 multi-patch update",
        BTreeMap::new(),
        vec![m0, m1],
        Some(&bob),
    );
    publish_cs(&mut ws, &cs);

    // 3. Push mixed v1+v2 history to filesystem remote (uses ket-sync-v2:).
    let remote_dir = dir.path().join("remote.ket");
    let pushed = remote::push(&ws, &remote_dir).unwrap();
    assert_eq!(pushed.new_entries, 2);

    // Duplicate push is idempotent.
    let pushed_dup = remote::push(&ws, &remote_dir).unwrap();
    assert_eq!(pushed_dup.new_entries, 0);

    // Verify HEAD on disk uses protocol version 2 with FormatActivationRecord.
    let head: SyncHead = serde_json::from_slice(&fs::read(remote_dir.join("HEAD")).unwrap()).unwrap();
    let inv_path = remote_dir
        .join("objects")
        .join(&head.manifest[..2])
        .join(format!("{}.json", head.manifest));
    let inv: SyncInventory = serde_json::from_slice(&fs::read(&inv_path).unwrap()).unwrap();
    assert_eq!(inv.version, 2);
    assert!(inv.format_activation.is_some());

    // 4. Pull into a fresh replica and verify mixed integrity + inclusion proofs + checkout.
    let replica_dir = dir.path().join("replica");
    fs::create_dir_all(&replica_dir).unwrap();
    let mut replica = KetWorkspaceServer::new(&replica_dir, None, McpProfile::Full).unwrap();
    replica.keys.register_public_key("alice", &alice.public_key_b64);
    replica.keys.register_public_key("bob", &bob.public_key_b64);
    replica
        .keys
        .register_public_key("reader", &reader.public_key_b64);
    replica
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    replica
        .policies
        .insert("bob".into(), CapabilityPolicy::operator_full());

    let pulled = remote::pull(&mut replica, &remote_dir).unwrap();
    assert_eq!(pulled.new_entries, 2);
    assert_eq!(replica.repo.graph.merkle_root_hex(), ws.repo.graph.merkle_root_hex());
    assert!(replica.format_activation.is_some());
    assert!(replica.lookup_change_set(&cs.envelope.change_set_id).unwrap().is_some());

    let entries = replica.audit_entries().unwrap();
    let repo_binding = replica.repository_binding().unwrap();
    let report = verify_mixed_audit_log_integrity(
        &entries,
        Some(&repo_binding),
        Some(&replica.keys),
        Some(&replica.access.issued_certs),
        replica.format_activation.as_ref(),
    );
    assert!(report.ok, "mixed integrity errors: {:?}", report.errors);

    // Duplicate pull is idempotent.
    let pulled_dup = remote::pull(&mut replica, &remote_dir).unwrap();
    assert_eq!(pulled_dup.new_entries, 0);

    // 5. Interrupted transfer: delete one remote audit object before pulling into replica2 ->
    // fails closed and leaves replica2 completely untouched, then recovers when restored.
    let target_obj_hash = inv.audit[1].clone();
    let target_obj_path = remote_dir
        .join("objects")
        .join(&target_obj_hash[..2])
        .join(format!("{target_obj_hash}.json"));
    let saved_obj = fs::read(&target_obj_path).unwrap();
    fs::remove_file(&target_obj_path).unwrap();

    let retry_replica_dir = dir.path().join("retry_replica");
    fs::create_dir_all(&retry_replica_dir).unwrap();
    let mut retry_replica =
        KetWorkspaceServer::new(&retry_replica_dir, None, McpProfile::Full).unwrap();
    retry_replica
        .keys
        .register_public_key("alice", &alice.public_key_b64);
    retry_replica
        .keys
        .register_public_key("bob", &bob.public_key_b64);
    retry_replica
        .keys
        .register_public_key("reader", &reader.public_key_b64);
    retry_replica
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    retry_replica
        .policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    let interrupted_err = remote::pull(&mut retry_replica, &remote_dir).unwrap_err();
    assert!(
        interrupted_err.contains(&target_obj_hash) || interrupted_err.contains("remote object"),
        "{interrupted_err}"
    );
    assert_eq!(retry_replica.audit_entry_count(), 0);
    assert_eq!(retry_replica.repo.frontier_id(), "F0");

    // Restore object -> retry succeeds cleanly.
    fs::write(&target_obj_path, &saved_obj).unwrap();
    let recovered = remote::pull(&mut retry_replica, &remote_dir).unwrap();
    assert_eq!(recovered.new_entries, 2);
    assert_eq!(
        retry_replica.repo.graph.merkle_root_hex(),
        ws.repo.graph.merkle_root_hex()
    );

    // 6. Protocol downgrade & unsupported version rejection on anchored replica:
    let mut downgraded_inv = inv.clone();
    downgraded_inv.version = 1;
    downgraded_inv.format_activation = None;
    let dg_bytes = serde_json::to_vec(&downgraded_inv).unwrap();
    let dg_manifest = hex::encode(sha2::Sha384::digest(&dg_bytes));
    let dg_obj_path = remote_dir
        .join("objects")
        .join(&dg_manifest[..2])
        .join(format!("{dg_manifest}.json"));
    fs::create_dir_all(dg_obj_path.parent().unwrap()).unwrap();
    fs::write(&dg_obj_path, &dg_bytes).unwrap();
    let dg_sig = alice
        .sign_bytes(format!("ket-sync-v1:{dg_manifest}").as_bytes())
        .unwrap();
    let dg_head = SyncHead {
        manifest: dg_manifest,
        signer: "alice".into(),
        signature: dg_sig,
    };
    fs::write(remote_dir.join("HEAD"), serde_json::to_vec(&dg_head).unwrap()).unwrap();
    let dg_err = remote::pull(&mut replica, &remote_dir).unwrap_err();
    assert!(
        dg_err.contains("PROTOCOL_DOWNGRADE_FORBIDDEN"),
        "expected downgrade rejection, got: {dg_err}"
    );

    // Unsupported version 99 fails closed.
    let mut bad_ver_inv = inv;
    bad_ver_inv.version = 99;
    let bv_bytes = serde_json::to_vec(&bad_ver_inv).unwrap();
    let bv_manifest = hex::encode(sha2::Sha384::digest(&bv_bytes));
    let bv_obj_path = remote_dir
        .join("objects")
        .join(&bv_manifest[..2])
        .join(format!("{bv_manifest}.json"));
    fs::create_dir_all(bv_obj_path.parent().unwrap()).unwrap();
    fs::write(&bv_obj_path, &bv_bytes).unwrap();
    let bv_head = SyncHead {
        manifest: bv_manifest,
        signer: "alice".into(),
        signature: "AAAA".into(),
    };
    fs::write(remote_dir.join("HEAD"), serde_json::to_vec(&bv_head).unwrap()).unwrap();
    let bv_err = remote::pull(&mut replica, &remote_dir).unwrap_err();
    assert!(
        bv_err.contains("UNSUPPORTED_PROTOCOL_VERSION"),
        "expected unsupported version rejection, got: {bv_err}"
    );
}

use sha2::Digest;

#[test]
fn partial_fs_sync_and_clone_enforces_visibility_header_hygiene_and_zero_leakage() {
    let (dir, _src, _home, mut ws, alice, _bob, _reader) = setup_multi_module_workspace();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();

    // Mark proprietary_algo BodyOnly, add a Secret node, and add an OpaqueScope node.
    ws.set_module_confidentiality(
        "code/proprietary",
        "proprietary_algo",
        ConfidentialityMode::BodyOnly,
        Some(&alice),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_secret(
        SetSecretRequest {
            key_name: "STRIPE_LIVE_SECRET".into(),
            env_name: "prod".into(),
            scope_id: "secrets/prod".into(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: b"sk_live_ultra_sensitive_999".to_vec(),
            description: None,
            required_envs: vec!["prod".into()],
            default_value: None,
            client_exposed: false,
            rotation_ttl_secs: None,
        },
        Some(&alice),
        Some(&alice_enc),
    )
    .unwrap();
    let stealth = SemanticNode {
        id: "fn_stealth_kernel".into(),
        kind: NodeKind::Function,
        module: "stealth_ops".into(),
        name: "hiddenStealthKernel".into(),
        previous_names: vec![],
        language: "python".into(),
        file_path: Some("stealth_ops.py".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "def hiddenStealthKernel()".into(),
            behavior_tags: vec!["classified".into()],
            signature_spans: vec![],
        },
        body: "def hiddenStealthKernel():\n    return 777777\n".into(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };
    ws.add_confidential_node(
        "code/stealth",
        &stealth,
        ConfidentialityMode::OpaqueScope,
        Some(&alice),
        Some(&alice_enc),
    )
    .unwrap();

    activate_v2(&mut ws, &alice);

    let pub_id = find_node(&ws, "public_api", "public_greet");
    let bill_id = find_node(&ws, "billing_secret", "internal_billing_secret");
    let base_f = ws.repo.frontier_id();
    let m_pub = make_member(
        "p_pub_visible_1",
        "alice",
        &base_f,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'hello_partial'\n",
        false,
    );
    let m_restricted = make_member(
        "p_restricted_billing_1",
        "alice",
        &base_f,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 888888\n",
        false,
    );
    // Clean shared header (no restricted sibling name/path/symbol/patchId!).
    let cs_clean = build_signed_cs_with_parents(
        &ws,
        &alice,
        "Routine service update",
        BTreeMap::new(),
        vec![],
        vec![m_pub, m_restricted],
        None,
    );
    publish_cs(&mut ws, &cs_clean);

    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws, &remote_dir).unwrap();

    // Restricted reader pulls partial view from filesystem remote.
    let (resp, verified) = pull_partial_fs(
        &ws,
        &remote_dir,
        "reader",
        None,
        &PartialSyncDisclosurePolicy::default(),
    )
    .unwrap();

    assert!(
        !verified.history_status.complete_history,
        "partial replica must explicitly report complete_history = false (#386 coordination)"
    );
    assert!(verified.history_status.omitted_members_restricted >= 1);
    assert!(verified.history_status.contract_stub_nodes >= 1);

    // Zero leakage check across the entire serialized wire response and materialized partial clone!
    let raw_resp = serde_json::to_string(&resp).unwrap();
    for forbidden in [
        "p_restricted_billing_1",
        "billing_secret",
        "internal_billing_secret",
        "888888",
        "STRIPE_LIVE_SECRET",
        "sk_live_ultra_sensitive_999",
        "hiddenStealthKernel",
        "stealth_ops",
        "777777",
        "99999",
    ] {
        assert!(
            !raw_resp.contains(forbidden),
            "restricted token '{forbidden}' leaked into partial sync response!"
        );
    }
    assert!(raw_resp.contains("p_pub_visible_1"));

    // Materialize partial clone and verify duplicate delivery is idempotent.
    let partial_clone_dir = dir.path().join("partial-clone");
    let materialized1 = materialize_partial_clone(&partial_clone_dir, &verified).unwrap();
    assert!(!materialized1.history_status.complete_history);
    let materialized2 = materialize_partial_clone(&partial_clone_dir, &verified).unwrap();
    assert!(materialized2.duplicate_entries_ignored >= 1);
    assert_eq!(materialized1.verified_entries, materialized2.verified_entries);

    // Strict disclosure policy forbidding shared header disclosure fails closed!
    let strict_err = pull_partial_fs(
        &ws,
        &remote_dir,
        "reader",
        None,
        &PartialSyncDisclosurePolicy {
            allow_partial_header_disclosure: false,
            forbid_restricted_names_in_header: true,
            allow_partial_excision_metadata: true,
        },
    )
    .unwrap_err();
    assert!(
        strict_err.contains("UNAUTHORIZED_PARTIAL_READ"),
        "expected fail-closed policy rejection, got: {strict_err}"
    );

    // Now publish a mixed change set whose shared header.intent leaks a restricted sibling name ->
    // header privacy hygiene MUST fail closed rather than stripping or forging the header!
    let base_f2 = ws.repo.frontier_id();
    let m_pub2 = make_member(
        "p_pub_visible_2",
        "alice",
        &base_f2,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'hello_2'\n",
        false,
    );
    let m_res2 = make_member(
        "p_restricted_billing_2",
        "alice",
        &base_f2,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 123456\n",
        false,
    );
    let cs_leaky = build_signed_cs(
        &ws,
        &alice,
        "Update public_api and internal_billing_secret calculations",
        BTreeMap::new(),
        vec![m_pub2, m_res2],
        None,
    );
    publish_cs(&mut ws, &cs_leaky);
    remote::push(&ws, &remote_dir).unwrap();

    let leak_err = pull_partial_fs(
        &ws,
        &remote_dir,
        "reader",
        None,
        &PartialSyncDisclosurePolicy::default(),
    )
    .unwrap_err();
    assert!(
        leak_err.contains("UNAUTHORIZED_PARTIAL_READ")
            && leak_err.contains("ChangeSetHeader.intent"),
        "expected header hygiene rejection, got: {leak_err}"
    );

    // Also test header.metadata leaking a restricted sibling module/patchId -> fails closed!
    let mut leaky_meta = BTreeMap::new();
    leaky_meta.insert("audit.note".into(), "touched billing_secret".into());
    let base_f3 = ws.repo.frontier_id();
    let m_pub3 = make_member(
        "p_pub_visible_3",
        "alice",
        &base_f3,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'hello_3'\n",
        false,
    );
    let m_res3 = make_member(
        "p_restricted_billing_3",
        "alice",
        &base_f3,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 654321\n",
        false,
    );
    let cs_meta_leaky = build_signed_cs(
        &ws,
        &alice,
        "Clean summary intent",
        leaky_meta,
        vec![m_pub3, m_res3],
        None,
    );
    let meta_entry = ket_crypto::change_set::AuditLogEntry::from_signed_change_set(
        0,
        ket_crypto::PatchLogStore::genesis_hash(),
        cs_meta_leaky,
    )
    .unwrap();
    let meta_err = ket_workspace::remote::change_set::build_partial_sync_entries(
        std::slice::from_ref(&meta_entry),
        &ws.repo.graph,
        |_| None,
        ws.policies.get("reader").unwrap(),
        &PartialSyncDisclosurePolicy::default(),
        &ws.redaction_snapshot(),
        &BTreeSet::new(),
        &[],
    )
    .unwrap_err();
    assert!(
        meta_err.contains("UNAUTHORIZED_PARTIAL_READ")
            && meta_err.contains("ChangeSetHeader.metadata"),
        "expected header.metadata hygiene rejection, got: {meta_err}"
    );
}

#[test]
fn membership_does_not_authorize_subset_application_and_enforces_closure_and_atomicity() {
    let (dir, _src, _home, mut src_ws, alice, bob, _reader) = setup_multi_module_workspace();
    activate_v2(&mut src_ws, &alice);

    // Clone clean genesis workspace as the independent target workspace where subsets will be tested.
    let target_src = dir.path().join("target");
    fs::create_dir_all(&target_src).unwrap();
    fs::write(
        target_src.join("public_api.py"),
        "def public_greet():\n    return 'hello'\n",
    )
    .unwrap();
    fs::write(
        target_src.join("billing_secret.py"),
        "def internal_billing_secret():\n    return 424242\n",
    )
    .unwrap();
    fs::write(
        target_src.join("proprietary_algo.py"),
        "def secret_formula():\n    return 99999\n",
    )
    .unwrap();
    let mut target_ws = KetWorkspaceServer::new(&target_src, None, McpProfile::Full).unwrap();
    target_ws.keys.register_public_key("alice", &alice.public_key_b64);
    target_ws.keys.register_public_key("bob", &bob.public_key_b64);
    target_ws
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    target_ws
        .policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    target_ws.human_actors.insert("alice".into());
    target_ws.human_actors.insert("bob".into());
    activate_v2(&mut target_ws, &alice);

    let pub_id = find_node(&src_ws, "public_api", "public_greet");
    let bill_id = find_node(&src_ws, "billing_secret", "internal_billing_secret");
    let base_f = src_ws.repo.frontier_id();

    // Change set with 2 members: m0 (independent public_api) and m1 (billing_secret),
    // PLUS a 3rd member m2 that causally depends on m1 (parent = p_sub_m1).
    let m0 = make_member(
        "p_sub_m0",
        "alice",
        &base_f,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'subset_m0'\n",
        false,
    );
    let m1 = make_member(
        "p_sub_m1",
        "alice",
        &base_f,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 777\n",
        false,
    );
    let m2_dep = make_member(
        "p_sub_m2_dep",
        "alice",
        &base_f,
        vec!["p_sub_m1".into()],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'depends_on_m1'\n",
        false,
    );
    let cs = build_signed_cs(
        &src_ws,
        &alice,
        "Three-member subset test",
        BTreeMap::new(),
        vec![m0.clone(), m1.clone(), m2_dep.clone()],
        None,
    );

    let proof0 = generate_inclusion_proof(&cs.members, 0).unwrap();
    let proof2 = generate_inclusion_proof(&cs.members, 2).unwrap();
    let partial_m0 = PartialSyncEntry::V2Partial {
        index: 0,
        prev_hash: "0".repeat(128),
        entry_hash: "1".repeat(128),
        envelope: cs.envelope.clone(),
        retained_members: vec![ket_crypto::change_set::RetainedMember {
            inclusion_proof: proof0,
            index: 0,
            member: m0.clone(),
        }],
        tombstones: vec![],
        omitted_slots: vec![],
        unavoidable_disclosures: ket_workspace::remote::change_set::UnavoidableDisclosureManifest::for_partial(2),
    };

    // 1. Membership proof alone MUST NOT authorize applying a strict subset!
    let err_no_auth = apply_verified_change_set_entry_with_gate(
        &mut target_ws,
        ChangeSetWriteGate::with_writes_enabled(true),
        &partial_m0,
        SubsetApplyMode::FullAtomicLanding,
        None,
    )
    .unwrap_err();
    assert_eq!(err_no_auth.code, ChangeSetErrorCode::AtomicLandingIncomplete);
    assert_eq!(target_ws.repo.frontier_id(), "F0");

    // 2. Self-approval by author fails separation of duties!
    let sel_m0 = ProposalSelection {
        members: vec![ProposalSelectionMember {
            change_set_id: cs.envelope.change_set_id.clone(),
            member_index: 0,
            patch_digest_sha512: member_patch_digest_hex(&m0).unwrap(),
            patch_id: m0.patch_id.clone(),
        }],
        protocol_version: PROTOCOL_VERSION,
    };
    let sel_m0_digest = proposal_selection_digest(&sel_m0).unwrap();
    let self_approval = sign_proposal_approval_v3(
        &alice,
        ProposalApprovalV3Payload {
            approver_cert_digest_sha256: None,
            approver_cert_id: None,
            approver_id: "alice".into(),
            base_frontier: target_ws.repo.frontier_id(),
            genesis_merkle_root_sha512: target_ws.genesis_graph.merkle_root_hex(),
            nonce: "nonce-self-1".into(),
            protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
            revision: 1,
            selection_digest_sha512: sel_m0_digest.clone(),
            slug: "subset-m0".into(),
            target_track: target_ws.default_landing_track(),
            timestamp: unix_now(),
            workspace_id: target_ws.workspace_id(),
        },
    )
    .unwrap();
    let self_auth = SubsetApplyAuthorization {
        slug: "subset-m0".into(),
        revision: 1,
        target_track: target_ws.default_landing_track(),
        base_frontier: target_ws.repo.frontier_id(),
        selection: sel_m0.clone(),
        approval: self_approval,
    };
    let err_self = apply_verified_change_set_entry_with_gate(
        &mut target_ws,
        ChangeSetWriteGate::with_writes_enabled(true),
        &partial_m0,
        SubsetApplyMode::AuthorizedProposalSubset {
            authorization: &self_auth,
            replay_guard: None,
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err_self.code, ChangeSetErrorCode::SelfCosignForbidden);
    assert_eq!(target_ws.repo.frontier_id(), "F0");

    // 3. Independent approval for m2_dep WITHOUT its causal parent m1 fails dependency closure!
    let partial_m2_missing_dep = PartialSyncEntry::V2Partial {
        index: 0,
        prev_hash: "0".repeat(128),
        entry_hash: "1".repeat(128),
        envelope: cs.envelope.clone(),
        retained_members: vec![ket_crypto::change_set::RetainedMember {
            inclusion_proof: proof2,
            index: 2,
            member: m2_dep.clone(),
        }],
        tombstones: vec![],
        omitted_slots: vec![],
        unavoidable_disclosures: ket_workspace::remote::change_set::UnavoidableDisclosureManifest::for_partial(2),
    };
    let sel_m2 = ProposalSelection {
        members: vec![ProposalSelectionMember {
            change_set_id: cs.envelope.change_set_id.clone(),
            member_index: 2,
            patch_digest_sha512: member_patch_digest_hex(&m2_dep).unwrap(),
            patch_id: m2_dep.patch_id.clone(),
        }],
        protocol_version: PROTOCOL_VERSION,
    };
    let sel_m2_digest = proposal_selection_digest(&sel_m2).unwrap();
    let bob_approval_m2 = sign_proposal_approval_v3(
        &bob,
        ProposalApprovalV3Payload {
            approver_cert_digest_sha256: None,
            approver_cert_id: None,
            approver_id: "bob".into(),
            base_frontier: target_ws.repo.frontier_id(),
            genesis_merkle_root_sha512: target_ws.genesis_graph.merkle_root_hex(),
            nonce: "nonce-dep-1".into(),
            protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
            revision: 1,
            selection_digest_sha512: sel_m2_digest,
            slug: "subset-m2".into(),
            target_track: target_ws.default_landing_track(),
            timestamp: unix_now(),
            workspace_id: target_ws.workspace_id(),
        },
    )
    .unwrap();
    let auth_m2 = SubsetApplyAuthorization {
        slug: "subset-m2".into(),
        revision: 1,
        target_track: target_ws.default_landing_track(),
        base_frontier: target_ws.repo.frontier_id(),
        selection: sel_m2,
        approval: bob_approval_m2,
    };
    let err_dep = apply_verified_change_set_entry_with_gate(
        &mut target_ws,
        ChangeSetWriteGate::with_writes_enabled(true),
        &partial_m2_missing_dep,
        SubsetApplyMode::AuthorizedProposalSubset {
            authorization: &auth_m2,
            replay_guard: None,
        },
        None,
    )
    .unwrap_err();
    assert!(
        err_dep.detail.contains("DEPENDENCY_CLOSURE_MISSING"),
        "expected missing dependency closure rejection, got: {err_dep}"
    );
    assert_eq!(target_ws.repo.frontier_id(), "F0");

    // 4a. Missing tombstone evidence for a 3-member strict subset MUST fail closed and NEVER
    //     publish unaudited state or increment patch_counter!
    let bob_approval_m0 = sign_proposal_approval_v3(
        &bob,
        ProposalApprovalV3Payload {
            approver_cert_digest_sha256: None,
            approver_cert_id: None,
            approver_id: "bob".into(),
            base_frontier: target_ws.repo.frontier_id(),
            genesis_merkle_root_sha512: target_ws.genesis_graph.merkle_root_hex(),
            nonce: "nonce-m0-ok".into(),
            protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
            revision: 1,
            selection_digest_sha512: sel_m0_digest,
            slug: "subset-m0".into(),
            target_track: target_ws.default_landing_track(),
            timestamp: unix_now(),
            workspace_id: target_ws.workspace_id(),
        },
    )
    .unwrap();
    let auth_m0 = SubsetApplyAuthorization {
        slug: "subset-m0".into(),
        revision: 1,
        target_track: target_ws.default_landing_track(),
        base_frontier: target_ws.repo.frontier_id(),
        selection: sel_m0,
        approval: bob_approval_m0,
    };
    let err_missing_tomb = apply_verified_change_set_entry_with_gate(
        &mut target_ws,
        ChangeSetWriteGate::with_writes_enabled(true),
        &partial_m0,
        SubsetApplyMode::AuthorizedProposalSubset {
            authorization: &auth_m0,
            replay_guard: None,
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err_missing_tomb.code, ChangeSetErrorCode::InvalidMerkleProof);
    assert_eq!(target_ws.repo.frontier_id(), "F0");
    assert_eq!(target_ws.audit_entry_count(), 0);

    // 4b. Tampered leaf-hash tombstones MUST fail closed without publishing unaudited state!
    let tomb_m1 = ExcisedLeafTombstone {
        index: 1,
        leaf_hash_sha512: hex::encode(merkle_leaf_hash(
            1,
            &m1.patch_id,
            &member_patch_digest(&m1).unwrap(),
        )),
        reason: Some("proposal_subset_omitted".into()),
        shredded_scope_id: Some("proposal-subset-omitted".into()),
    };
    let tomb_m2 = ExcisedLeafTombstone {
        index: 2,
        leaf_hash_sha512: hex::encode(merkle_leaf_hash(
            2,
            &m2_dep.patch_id,
            &member_patch_digest(&m2_dep).unwrap(),
        )),
        reason: Some("proposal_subset_omitted".into()),
        shredded_scope_id: Some("proposal-subset-omitted".into()),
    };
    let mut bad_tomb_m2 = tomb_m2.clone();
    bad_tomb_m2.leaf_hash_sha512 = "0".repeat(128);
    let mut partial_m0_tampered = partial_m0.clone();
    if let PartialSyncEntry::V2Partial {
        ref mut tombstones, ..
    } = partial_m0_tampered
    {
        *tombstones = vec![tomb_m1.clone(), bad_tomb_m2];
    }
    let err_bad_tomb = apply_verified_change_set_entry_with_gate(
        &mut target_ws,
        ChangeSetWriteGate::with_writes_enabled(true),
        &partial_m0_tampered,
        SubsetApplyMode::AuthorizedProposalSubset {
            authorization: &auth_m0,
            replay_guard: None,
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err_bad_tomb.code, ChangeSetErrorCode::MembersRootMismatch);
    assert_eq!(target_ws.repo.frontier_id(), "F0");
    assert_eq!(target_ws.audit_entry_count(), 0);

    // 4c. Complete authentic leaf tombstones + independent Bob approval SUCCEEDS atomically
    //     and preserves verified shredded history across workspace reopen!
    let mut partial_m0_verified = partial_m0;
    if let PartialSyncEntry::V2Partial {
        ref mut tombstones, ..
    } = partial_m0_verified
    {
        *tombstones = vec![tomb_m1, tomb_m2];
    }
    let applied = apply_verified_change_set_entry_with_gate(
        &mut target_ws,
        ChangeSetWriteGate::with_writes_enabled(true),
        &partial_m0_verified,
        SubsetApplyMode::AuthorizedProposalSubset {
            authorization: &auth_m0,
            replay_guard: None,
        },
        None,
    )
    .unwrap();
    assert!(applied.was_strict_subset);
    assert_eq!(applied.applied_patch_ids, vec!["p_sub_m0".to_string()]);
    assert_eq!(target_ws.repo.frontier_id(), "F1");
    assert_eq!(target_ws.audit_entry_count(), 1);
    assert!(target_ws
        .repo
        .graph
        .get_node(&pub_id)
        .unwrap()
        .body
        .contains("subset_m0"));

    // Reopen workspace from disk and verify authenticated subset history survives intact!
    drop(target_ws);
    let reopened = KetWorkspaceServer::new(&target_src, None, McpProfile::Full).unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F1");
    assert_eq!(reopened.audit_entry_count(), 1);
    assert!(reopened
        .repo
        .graph
        .get_node(&pub_id)
        .unwrap()
        .body
        .contains("subset_m0"));
    let reopened_entry = reopened
        .lookup_change_set(&cs.envelope.change_set_id)
        .unwrap()
        .expect("subset change set must remain indexed across reopen");
    assert!(reopened_entry.is_shredded());
    let reopened_entries = reopened.audit_entries().unwrap();
    let reopened_integrity = verify_mixed_audit_log_integrity(
        &reopened_entries,
        Some(&reopened.repository_binding().unwrap()),
        Some(&reopened.keys),
        Some(&reopened.access.issued_certs),
        reopened.format_activation.as_ref(),
    );
    assert!(
        reopened_integrity.ok,
        "reopened subset audit history failed verification: {:?}",
        reopened_integrity.errors
    );
}

#[test]
fn subset_apply_revalidates_after_lock_refresh_and_rolls_back_on_commit_failure() {
    let (dir, _src, _home, mut src_ws, alice, bob, _reader) = setup_multi_module_workspace();
    activate_v2(&mut src_ws, &alice);
    let pub_id = find_node(&src_ws, "public_api", "public_greet");
    let bill_id = find_node(&src_ws, "billing_secret", "internal_billing_secret");

    let make_target = |label: &str| {
        let target_src = dir.path().join(label);
        fs::create_dir_all(&target_src).unwrap();
        fs::write(
            target_src.join("public_api.py"),
            "def public_greet():\n    return 'hello'\n",
        )
        .unwrap();
        fs::write(
            target_src.join("billing_secret.py"),
            "def internal_billing_secret():\n    return 424242\n",
        )
        .unwrap();
        fs::write(
            target_src.join("proprietary_algo.py"),
            "def secret_formula():\n    return 99999\n",
        )
        .unwrap();
        let mut ws = KetWorkspaceServer::new(&target_src, None, McpProfile::Full).unwrap();
        ws.keys.register_public_key("alice", &alice.public_key_b64);
        ws.keys.register_public_key("bob", &bob.public_key_b64);
        ws.policies
            .insert("alice".into(), CapabilityPolicy::operator_full());
        ws.policies
            .insert("bob".into(), CapabilityPolicy::operator_full());
        ws.human_actors.insert("alice".into());
        ws.human_actors.insert("bob".into());
        ws.persist_all().unwrap();
        activate_v2(&mut ws, &alice);
        (target_src, ws)
    };

    // Build a 2-member change set where slot 0 is public_api and slot 1 is billing_secret.
    let build_subset_fixture = |ws: &KetWorkspaceServer, tag: &str| {
        let base_f = ws.repo.frontier_id();
        let m0 = make_member(
            &format!("p_{tag}_m0"),
            "alice",
            &base_f,
            vec![],
            vec![],
            &pub_id,
            &format!("def public_greet():\n    return '{tag}'\n"),
            false,
        );
        let m1 = make_member(
            &format!("p_{tag}_m1"),
            "alice",
            &base_f,
            vec![],
            vec![],
            &bill_id,
            "def internal_billing_secret():\n    return 11111\n",
            false,
        );
        let cs = build_signed_cs(
            ws,
            &alice,
            &format!("Multi-writer {tag}"),
            BTreeMap::new(),
            vec![m0.clone(), m1.clone()],
            None,
        );
        let proof0 = generate_inclusion_proof(&cs.members, 0).unwrap();
        let tomb1 = ExcisedLeafTombstone {
            index: 1,
            leaf_hash_sha512: hex::encode(merkle_leaf_hash(
                1,
                &m1.patch_id,
                &member_patch_digest(&m1).unwrap(),
            )),
            reason: Some("proposal_subset_omitted".into()),
            shredded_scope_id: Some("proposal-subset-omitted".into()),
        };
        let partial = PartialSyncEntry::V2Partial {
            index: 0,
            prev_hash: "0".repeat(128),
            entry_hash: "1".repeat(128),
            envelope: cs.envelope.clone(),
            retained_members: vec![ket_crypto::change_set::RetainedMember {
                inclusion_proof: proof0,
                index: 0,
                member: m0.clone(),
            }],
            tombstones: vec![tomb1],
            omitted_slots: vec![],
            unavoidable_disclosures:
                ket_workspace::remote::change_set::UnavoidableDisclosureManifest::for_partial(1),
        };
        let sel = ProposalSelection {
            members: vec![ProposalSelectionMember {
                change_set_id: cs.envelope.change_set_id.clone(),
                member_index: 0,
                patch_digest_sha512: member_patch_digest_hex(&m0).unwrap(),
                patch_id: m0.patch_id,
            }],
            protocol_version: PROTOCOL_VERSION,
        };
        let sel_digest = proposal_selection_digest(&sel).unwrap();
        let approval = sign_proposal_approval_v3(
            &bob,
            ProposalApprovalV3Payload {
                approver_cert_digest_sha256: None,
                approver_cert_id: None,
                approver_id: "bob".into(),
                base_frontier: base_f.clone(),
                genesis_merkle_root_sha512: ws.genesis_graph.merkle_root_hex(),
                nonce: format!("nonce-{tag}"),
                protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
                revision: 1,
                selection_digest_sha512: sel_digest,
                slug: format!("slug-{tag}"),
                target_track: ws.default_landing_track(),
                timestamp: unix_now(),
                workspace_id: ws.workspace_id(),
            },
        )
        .unwrap();
        let auth = SubsetApplyAuthorization {
            slug: format!("slug-{tag}"),
            revision: 1,
            target_track: ws.default_landing_track(),
            base_frontier: base_f,
            selection: sel,
            approval,
        };
        (cs, partial, auth)
    };

    // Case A: Multi-writer revocation — writer_b revokes approver `bob` on disk AFTER writer_a
    // opened and candidate/approval were prepared. writer_a's resident memory still sees bob as
    // active, so only lock-first refresh catches the revocation!
    {
        let (target_src, mut writer_a) = make_target("multi_rev");
        let (_cs, partial, auth) = build_subset_fixture(&writer_a, "rev");

        let mut writer_b = KetWorkspaceServer::new(&target_src, None, McpProfile::Full).unwrap();
        writer_b
            .access
            .revoked_actors
            .insert("bob".into(), ket_workspace::workspace::ActorRole::Human);
        writer_b.persist_all().unwrap();
        drop(writer_b);

        // Resident writer_a STILL has empty revoked_actors before calling apply!
        assert!(!writer_a.access.revoked_actors.contains_key("bob"));
        let err = apply_verified_change_set_entry_with_gate(
            &mut writer_a,
            ChangeSetWriteGate::with_writes_enabled(true),
            &partial,
            SubsetApplyMode::AuthorizedProposalSubset {
                authorization: &auth,
                replay_guard: None,
            },
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, ChangeSetErrorCode::CredentialRejected);
        assert_eq!(writer_a.repo.frontier_id(), "F0");
        assert_eq!(writer_a.audit_entry_count(), 0);
    }

    // Case B: Multi-writer stale candidate — writer_b advances the workspace to F1 on disk
    // AFTER writer_a opened and approval was pinned to F0. lock_current refresh MUST reject!
    {
        let (target_src, mut writer_a) = make_target("multi_stale");
        let (_cs, partial, auth) = build_subset_fixture(&writer_a, "stale");

        let mut writer_b = KetWorkspaceServer::new(&target_src, None, McpProfile::Full).unwrap();
        let other_m = make_member(
            "p_writer_b_concurrent",
            "alice",
            "F0",
            vec![],
            vec![],
            &bill_id,
            "def internal_billing_secret():\n    return 54321\n",
            false,
        );
        let cs_b = build_signed_cs(
            &writer_b,
            &alice,
            "Concurrent writer_b landing",
            BTreeMap::new(),
            vec![other_m],
            None,
        );
        publish_cs(&mut writer_b, &cs_b);
        assert_eq!(writer_b.repo.frontier_id(), "F1");
        drop(writer_b);

        // Resident writer_a STILL sees F0 before calling apply!
        assert_eq!(writer_a.repo.frontier_id(), "F0");
        let err = apply_verified_change_set_entry_with_gate(
            &mut writer_a,
            ChangeSetWriteGate::with_writes_enabled(true),
            &partial,
            SubsetApplyMode::AuthorizedProposalSubset {
                authorization: &auth,
                replay_guard: None,
            },
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, ChangeSetErrorCode::MemberBaseFrontierMismatch);
        assert_eq!(writer_a.repo.frontier_id(), "F1");
        assert_eq!(writer_a.audit_entry_count(), 1);
    }

    {
        let (target_src, mut ws) = make_target("unreadable_index");
        let (_, partial, auth) = build_subset_fixture(&ws, "idx");
        let index = target_src.join(".ket/history/change-sets.idx");
        if index.is_file() {
            fs::remove_file(&index).unwrap();
        }
        fs::create_dir_all(&index).unwrap();
        let err = apply_verified_change_set_entry_with_gate(
            &mut ws,
            ChangeSetWriteGate::with_writes_enabled(true),
            &partial,
            SubsetApplyMode::AuthorizedProposalSubset {
                authorization: &auth,
                replay_guard: None,
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Cannot snapshot sync state"), "{err}");
        assert!(index.is_dir());
        assert_eq!(ws.audit_entry_count(), 0);
        assert!(!target_src.join(".ket/log.klog").exists());
    }

    // Case C: Mid-commit persistence failure rollback — force publish_locked() to fail AFTER
    // tracks.land_in_track_with and install_synced_mixed_history (KETL2 write) run, and assert
    // BOTH resident state and on-disk log.klog are completely restored!
    {
        let (target_src, mut rb_ws) = make_target("mid_commit_rollback");
        let (cs, partial, auth) = build_subset_fixture(&rb_ws, "rb");
        let pre_root = rb_ws.repo.graph.merkle_root_hex();
        let ket_dir = target_src.join(".ket");
        let pack_path = ket_dir.join("log.klog");
        assert!(!pack_path.exists());

        // Creating a directory at `.ket/state.json.tmp` or obstructing `.ket/checkpoints`
        // causes persist_checkpoint() inside publish_locked() to fail AFTER install_synced_mixed_history!
        let cp_dir = ket_dir.join("checkpoints");
        let cp_backup = ket_dir.join("checkpoints.bak");
        if cp_dir.exists() {
            fs::rename(&cp_dir, &cp_backup).unwrap();
        }
        // Place a regular file where `.ket/checkpoints` directory must be created/written.
        fs::write(&cp_dir, b"obstruct-checkpoints").unwrap();

        let err = apply_verified_change_set_entry_with_gate(
            &mut rb_ws,
            ChangeSetWriteGate::with_writes_enabled(true),
            &partial,
            SubsetApplyMode::AuthorizedProposalSubset {
                authorization: &auth,
                replay_guard: None,
            },
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, ChangeSetErrorCode::ConstraintViolation);

        // Resident state MUST be 100% restored to pre-commit values!
        assert_eq!(rb_ws.repo.frontier_id(), "F0");
        assert_eq!(rb_ws.repo.graph.merkle_root_hex(), pre_root);
        assert_eq!(rb_ws.audit_entry_count(), 0);
        assert!(!rb_ws.finality.records.contains_key("p_rb_m0"));
        assert!(rb_ws
            .lookup_change_set(&cs.envelope.change_set_id)
            .unwrap()
            .is_none());
        // Auxiliary KETL2 file written mid-commit MUST also be rolled back!
        assert!(!pack_path.exists());

        // Restore checkpoints directory, verify clean reopen at F0, and confirm retry succeeds!
        fs::remove_file(&cp_dir).unwrap();
        if cp_backup.exists() {
            fs::rename(&cp_backup, &cp_dir).unwrap();
        }
        let mut reopened = KetWorkspaceServer::new(&target_src, None, McpProfile::Full).unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F0");
        assert_eq!(reopened.repo.graph.merkle_root_hex(), pre_root);
        assert_eq!(reopened.audit_entry_count(), 0);
        let retry_ok = apply_verified_change_set_entry_with_gate(
            &mut reopened,
            ChangeSetWriteGate::with_writes_enabled(true),
            &partial,
            SubsetApplyMode::AuthorizedProposalSubset {
                authorization: &auth,
                replay_guard: None,
            },
            None,
        )
        .unwrap();
        assert_eq!(retry_ok.frontier, "F1");
        assert_eq!(reopened.audit_entry_count(), 1);
    }
}

#[test]
fn header_privacy_hygiene_blocks_short_tokens_persistent_invariants_and_never_leaks_in_errors() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let home = dir.path().join("ket-home");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("public_api.py"),
        "def public_greet():\n    return 'hello'\n",
    )
    .unwrap();
    // Short restricted module `db` with short symbols `k1` (2 chars) and `x` (1 char).
    fs::write(
        src.join("db.py"),
        "def k1():\n    return 77\n\ndef x():\n    return 88\n",
    )
    .unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src, "alice", Some(&home)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&src, None, McpProfile::Full, Some(home)).unwrap();
    ws.keys.register_public_key("bob", &bob.public_key_b64);
    ws.policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    let reader_pol = CapabilityPolicy {
        allowed_read_modules: vec!["public_api".into()],
        allowed_secret_scopes: vec![],
        ..CapabilityPolicy::default()
    };
    ws.policies.insert("reader".into(), reader_pol.clone());
    ws.human_actors.insert("bob".into());
    ws.persist_all().unwrap();
    activate_v2(&mut ws, &alice);

    let pub_id = find_node(&ws, "public_api", "public_greet");
    let k1_id = find_node(&ws, "db", "k1");
    let x_id = find_node(&ws, "db", "x");
    let base_f = ws.repo.frontier_id();

    let m_pub = make_member(
        "p_short_pub",
        "alice",
        &base_f,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'ok'\n",
        false,
    );
    let m_k1 = make_member(
        "p_short_k1",
        "alice",
        &base_f,
        vec![],
        vec![],
        &k1_id,
        "def k1():\n    return 78\n",
        false,
    );
    let m_x = make_member(
        "p_short_x",
        "alice",
        &base_f,
        vec![],
        vec![],
        &x_id,
        "def x():\n    return 89\n",
        false,
    );

    let make_custom_entry = |intent: &str,
                             goal_id: Option<&str>,
                             metadata: BTreeMap<String, String>,
                             session_id: Option<&str>,
                             target_track: Option<&str>,
                             invariants: Vec<PersistentInvariant>| {
        let mut constraints = ApplicationConstraints::atomic_default(false);
        constraints.persistent_invariants = invariants;
        let params = ChangeSetBuildParams {
            application_constraints: constraints,
            author: alice.actor_id.clone(),
            authorization_context: AuthorizationContext {
                cert_digest_sha256: None,
                cert_id: None,
                policy_context_digest_sha512: None,
                solve_mode: "immediate".into(),
                target_track: target_track
                    .map_or_else(|| ws.default_landing_track(), str::to_owned),
            },
            base_frontier: base_f.clone(),
            goal_id: goal_id.map(str::to_owned),
            intent: intent.into(),
            metadata,
            parents: vec![],
            principal: Some(Principal {
                actor_id: alice.actor_id.clone(),
                actor_type: ActorType::Human,
                delegated_by: "ket-operator".into(),
                session_id: session_id.map(str::to_owned),
            }),
            repository: ws.repository_binding().unwrap(),
        };
        let mut members = vec![m_pub.clone(), m_k1.clone(), m_x.clone()];
        for m in &mut members {
            if let Some(gid) = goal_id {
                m.goal_id = Some(gid.to_owned());
            }
            m.principal = params.principal.clone();
        }
        let signed = sign_change_set(&alice, &params, members).unwrap();
        ket_crypto::change_set::AuditLogEntry::from_signed_change_set(
            0,
            ket_crypto::PatchLogStore::genesis_hash(),
            signed,
        )
        .unwrap()
    };

    let run_filter = |entry: &ket_crypto::change_set::AuditLogEntry| {
        ket_workspace::remote::change_set::build_partial_sync_entries(
            std::slice::from_ref(entry),
            &ws.repo.graph,
            |_| None,
            &reader_pol,
            &PartialSyncDisclosurePolicy::default(),
            &ws.redaction_snapshot(),
            &BTreeSet::new(),
            &[],
        )
    };

    // 1. Clean neutral header succeeds (no false positives on unrelated words).
    let clean = make_custom_entry("Routine public service update", None, BTreeMap::new(), None, None, vec![]);
    assert!(run_filter(&clean).is_ok());

    // 2. Short tokens (`db`, CamelCase `updateDb`, `k1`, 1-char `x`) in intent/goalId/metadata,
    //    persistentInvariants, principal.sessionId, and authorizationContext.targetTrack
    //    MUST fail closed and NEVER echo the restricted token in the returned error!
    let k1_node_leaks = [k1_id.as_str(), "k1", "db"];
    let leaky_cases: Vec<(&str, ket_crypto::change_set::AuditLogEntry, &[&str])> = vec![
        (
            "short module db in intent",
            make_custom_entry("Refactor db config", None, BTreeMap::new(), None, None, vec![]),
            &["db"],
        ),
        (
            "CamelCase short module db in intent",
            make_custom_entry("Run updateDb migration", None, BTreeMap::new(), None, None, vec![]),
            &["db", "updateDb"],
        ),
        (
            "short symbol k1 in intent",
            make_custom_entry("Rotate k1 handler", None, BTreeMap::new(), None, None, vec![]),
            &["k1"],
        ),
        (
            "single-char symbol x in intent",
            make_custom_entry("Adjust x threshold", None, BTreeMap::new(), None, None, vec![]),
            &["Adjust x"],
        ),
        (
            "short symbol k1 in goalId",
            make_custom_entry("Routine update", Some("goal-k1"), BTreeMap::new(), None, None, vec![]),
            &["k1", "goal-k1"],
        ),
        (
            "short module db in metadata value",
            make_custom_entry(
                "Routine update",
                None,
                BTreeMap::from([("scope".into(), "db-primary".into())]),
                None,
                None,
                vec![],
            ),
            &["db", "db-primary"],
        ),
        (
            "persistentInvariant.id referencing short module db",
            make_custom_entry(
                "Routine update",
                None,
                BTreeMap::new(),
                None,
                None,
                vec![PersistentInvariant {
                    id: "inv-db-consistency".into(),
                    kind: PersistentInvariantKind::Schema,
                    description: None,
                    target_nodes: vec![],
                }],
            ),
            &["db", "inv-db-consistency"],
        ),
        (
            "persistentInvariant.description referencing short symbol k1",
            make_custom_entry(
                "Routine update",
                None,
                BTreeMap::new(),
                None,
                None,
                vec![PersistentInvariant {
                    id: "inv-public-1".into(),
                    kind: PersistentInvariantKind::Contract,
                    description: Some("Must preserve k1 return range".into()),
                    target_nodes: vec![],
                }],
            ),
            &["k1"],
        ),
        (
            "persistentInvariant.targetNodes referencing restricted node ID",
            make_custom_entry(
                "Routine update",
                None,
                BTreeMap::new(),
                None,
                None,
                vec![PersistentInvariant {
                    id: "inv-public-2".into(),
                    kind: PersistentInvariantKind::Witness,
                    description: Some("Routine check".into()),
                    target_nodes: vec![k1_id.clone()],
                }],
            ),
            &k1_node_leaks,
        ),
        (
            "principal.sessionId referencing short symbol k1",
            make_custom_entry(
                "Routine update",
                None,
                BTreeMap::new(),
                Some("session-k1-ops"),
                None,
                vec![],
            ),
            &["k1", "session-k1-ops"],
        ),
        (
            "authorizationContext.targetTrack referencing short module db",
            make_custom_entry(
                "Routine update",
                None,
                BTreeMap::new(),
                None,
                Some("release-db-hotfix"),
                vec![],
            ),
            &["db", "release-db-hotfix"],
        ),
    ];

    for (label, entry, forbidden_leaks) in leaky_cases {
        let err = run_filter(&entry)
            .expect_err(&format!("expected hygiene rejection for case: {label}"));
        assert!(
            err.contains("UNAUTHORIZED_PARTIAL_READ"),
            "case '{label}' missing UNAUTHORIZED_PARTIAL_READ: {err}"
        );
        for tok in forbidden_leaks {
            assert!(
                !err.contains(tok),
                "case '{label}' leaked restricted token '{tok}' in denied error: {err}"
            );
        }
    }
}

#[test]
fn offline_bundles_verify_excision_revert_and_reject_tamper_stale_creds_and_revoked_actors() {
    let (dir, _src, _home, mut ws, alice, bob, _reader) = setup_multi_module_workspace();
    let ca = ActorKeyPair::generate("test-ca").unwrap();
    ws.add_trusted_ca(&ca);

    activate_v2(&mut ws, &alice);
    let pub_id = find_node(&ws, "public_api", "public_greet");
    let bill_id = find_node(&ws, "billing_secret", "internal_billing_secret");

    // 1. Land multi-member change set + selective revert change set (ket.revertOf metadata).
    let base_f1 = ws.repo.frontier_id();
    let m0 = make_member(
        "p_off_pub_1",
        "alice",
        &base_f1,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'v1_pub'\n",
        false,
    );
    let m1 = make_member(
        "p_off_bill_1",
        "alice",
        &base_f1,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 333\n",
        false,
    );
    let cs1 = build_signed_cs(
        &ws,
        &alice,
        "Initial v2 change set",
        BTreeMap::new(),
        vec![m0.clone(), m1],
        None,
    );
    publish_cs(&mut ws, &cs1);

    // Selective revert of p_off_pub_1 leaving p_off_bill_1 active, preserving ket.revertOf metadata!
    let base_f2 = ws.repo.frontier_id();
    let mut rev_meta = BTreeMap::new();
    rev_meta.insert("ket.revertOf".into(), m0.patch_id.clone());
    rev_meta.insert(
        "ket.revertDigest".into(),
        member_patch_digest_hex(&m0).unwrap(),
    );
    rev_meta.insert(
        "ket.revertOriginChangeSet".into(),
        cs1.envelope.change_set_id.clone(),
    );
    let m_rev = make_member(
        "p_off_pub_revert",
        "bob",
        &base_f2,
        vec!["p_off_pub_1".into()],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'hello'\n",
        false,
    );
    let cs_rev = build_signed_cs_with_parents(
        &ws,
        &bob,
        "Revert public greeting",
        rev_meta,
        vec!["p_off_pub_1".into()],
        vec![m_rev],
        None,
    );
    publish_cs(&mut ws, &cs_rev);

    // Add a signed ExcisionSyncRecord for a compromised actor "mallory" (no patches by mallory yet
    // -> empty excised set still tests signed excision preservation across offline bundles!).
    let mallory = ActorKeyPair::generate("mallory").unwrap();
    ws.keys
        .register_public_key("mallory", &mallory.public_key_b64);
    let now = unix_now();
    let exc_payload = ket_crypto::canonical_rpc_action_payload(
        "ket_excise_actor",
        &ws.workspace_id(),
        &ws.repo.frontier_id(),
        "bob",
        &serde_json::json!({ "actorId": "mallory" }),
        "exc-nonce-1",
        now,
    )
    .unwrap();
    let exc_sig = bob.sign_bytes(&exc_payload).unwrap();
    ws.excision_records.push(ExcisionSyncRecord {
        goal_id: None,
        whole_goals: false,
        epoch: 1,
        workspace_id: ws.workspace_id(),
        pre_excision_frontier: ws.repo.frontier_id(),
        excised_actor: "mallory".into(),
        excised_patch_ids: BTreeSet::new(),
        audit_entry_count: ws.audit_entry_count(),
        audit_tip_hash: ws.audit_tip_hash(),
        signer_id: "bob".into(),
        nonce: "exc-nonce-1".into(),
        timestamp: now,
        signature: exc_sig,
    });

    let reader_pol = CapabilityPolicy {
        allowed_read_modules: vec!["public_api".into()],
        ..CapabilityPolicy::default()
    };
    let bundle = export_offline_change_set_bundle(
        &ws,
        &alice,
        &reader_pol,
        &PartialSyncDisclosurePolicy::default(),
        vec![],
    )
    .unwrap();
    let bundle_path = dir.path().join("partial.ketbundle");
    let canonical_bytes = write_offline_change_set_bundle(&bundle_path, &bundle).unwrap();
    let read_back = read_offline_change_set_bundle_bytes(&bundle_path).unwrap();
    assert_eq!(canonical_bytes, read_back);

    let trusted_keys: BTreeMap<String, String> = ws
        .keys
        .keys
        .iter()
        .map(|(k, v)| (k.clone(), v.public_key_b64.clone()))
        .collect();
    let repo_binding = ws.repository_binding().unwrap();

    // Happy path offline verification.
    let verified = verify_offline_change_set_bundle_bytes(
        &read_back,
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap();
    assert_eq!(verified.verified_entries.len(), 2);
    assert_eq!(verified.excision_records.len(), 1);
    // Revert metadata preserved intact!
    assert!(verified.verified_entries[1]
        .envelope()
        .unwrap()
        .header
        .metadata
        .contains_key("ket.revertOf"));

    // Negative 1: Tampered Merkle inclusion proof sibling side fails closed.
    let mut bad_proof_bundle = bundle.clone();
    if let PartialSyncEntry::V2Partial {
        ref mut retained_members,
        ..
    } = bad_proof_bundle.body.entries[0]
    {
        retained_members[0].inclusion_proof.siblings[0].side =
            match retained_members[0].inclusion_proof.siblings[0].side {
                MerkleSide::Left => MerkleSide::Right,
                MerkleSide::Right => MerkleSide::Left,
            };
    }
    let bad_body = jcs_encode(&bad_proof_bundle.body).unwrap();
    bad_proof_bundle.manifest_sha384 = hex::encode(sha2::Sha384::digest(&bad_body));
    let mut sp = ket_workspace::remote::change_set::DOMAIN_OFFLINE_BUNDLE_V1.to_vec();
    sp.extend_from_slice(bad_proof_bundle.manifest_sha384.as_bytes());
    bad_proof_bundle.signature = alice.sign_bytes(&sp).unwrap();
    let bad_proof_bytes = jcs_encode(&bad_proof_bundle).unwrap();
    let proof_err = verify_offline_change_set_bundle_bytes(
        &bad_proof_bytes,
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap_err();
    assert!(
        proof_err.contains("INVALID_MERKLE_PROOF") || proof_err.contains("MEMBERS_ROOT_MISMATCH"),
        "{proof_err}"
    );

    // Negative 2: Non-canonical JSON (pretty-printed) fails closed.
    let pretty_bytes = serde_json::to_vec_pretty(&bundle).unwrap();
    let nc_err = verify_offline_change_set_bundle_bytes(
        &pretty_bytes,
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap_err();
    assert!(nc_err.contains("NON_CANONICAL_ENCODING"), "{nc_err}");

    // Negative 3: Truncated bundle (interrupted offline transfer) fails closed.
    let trunc_err = verify_offline_change_set_bundle_bytes(
        &read_back[..read_back.len() / 2],
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap_err();
    assert!(!trunc_err.is_empty());

    // Negative 4: Unsupported protocolVersion (99) fails closed.
    let mut bad_ver = bundle.clone();
    bad_ver.body.protocol_version = 99;
    let bad_ver_bytes = jcs_encode(&bad_ver).unwrap();
    let ver_err = verify_offline_change_set_bundle_bytes(
        &bad_ver_bytes,
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap_err();
    assert!(ver_err.contains("UNSUPPORTED_PROTOCOL_VERSION"), "{ver_err}");

    // Negative 5: Revoked author/exporter via CRL fails closed on offline replay!
    let crl = sign_crl(
        &ca,
        SignedCrl {
            version: 1,
            issuer_id: ca.actor_id.clone(),
            sequence: 1,
            issued_at: now.saturating_sub(10),
            next_update: now + 3600,
            entries: vec![CrlEntry {
                cert_id: "cert-bob-revoked".into(),
                actor_id: Some("bob".into()),
                revoked_at: now.saturating_sub(5),
                expires_at: Some(now + 3600),
                reason: "compromised".into(),
                excise_history: true,
            }],
            issuer_signature: None,
        },
    )
    .unwrap();
    let rev_err = verify_offline_change_set_bundle_bytes(
        &read_back,
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[crl],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap_err();
    assert!(rev_err.contains("revoked"), "{rev_err}");

    // Negative 6: Stale/expired certificate bound to envelope fails closed!
    let expired_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "cert-expired-1".into(),
            actor_id: "alice".into(),
            issuer_id: ca.actor_id.clone(),
            issuer_cert_id: None,
            subject_public_key_b64: alice.public_key_b64.clone(),
            not_before: now.saturating_sub(7200),
            not_after: now.saturating_sub(3600),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope::default()),
            issuer_signature: None,
        },
    )
    .unwrap();
    let mut cert_bundle = bundle;
    if let PartialSyncEntry::V2Partial {
        ref mut envelope, ..
    } = cert_bundle.body.entries[0]
    {
        envelope.header.authorization_context.cert_id = Some(expired_cert.cert_id.clone());
    }
    cert_bundle.body.certs = vec![expired_cert];
    let cb_body = jcs_encode(&cert_bundle.body).unwrap();
    cert_bundle.manifest_sha384 = hex::encode(sha2::Sha384::digest(&cb_body));
    let mut sp2 = ket_workspace::remote::change_set::DOMAIN_OFFLINE_BUNDLE_V1.to_vec();
    sp2.extend_from_slice(cert_bundle.manifest_sha384.as_bytes());
    cert_bundle.signature = alice.sign_bytes(&sp2).unwrap();
    let cb_bytes = jcs_encode(&cert_bundle).unwrap();
    let stale_err = verify_offline_change_set_bundle_bytes(
        &cb_bytes,
        &repo_binding,
        &trusted_keys,
        &ws.trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
        Some(now),
    )
    .unwrap_err();
    assert!(
        stale_err.contains("CREDENTIAL_REJECTED") || stale_err.contains("expired"),
        "{stale_err}"
    );
}

#[test]
fn full_vs_partial_authorized_state_parity_and_388_proof_overhead_sweep() {
    let (dir, _src, _home, mut ws, alice, bob, reader) = setup_multi_module_workspace();
    activate_v2(&mut ws, &alice);

    let pub_id = find_node(&ws, "public_api", "public_greet");
    let bill_id = find_node(&ws, "billing_secret", "internal_billing_secret");

    // Create a multi-patch change set, sync full & partial, and assert exact authorized parity.
    let base_f = ws.repo.frontier_id();
    let m0 = make_member(
        "p_par_pub",
        "alice",
        &base_f,
        vec![],
        vec![],
        &pub_id,
        "def public_greet():\n    return 'parity_ok'\n",
        false,
    );
    let m1 = make_member(
        "p_par_bill",
        "alice",
        &base_f,
        vec![],
        vec![],
        &bill_id,
        "def internal_billing_secret():\n    return 98765\n",
        false,
    );
    let cs = build_signed_cs(&ws, &alice, "Parity test", BTreeMap::new(), vec![m0, m1], None);
    publish_cs(&mut ws, &cs);

    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws, &remote_dir).unwrap();

    // Full replica
    let full_dir = dir.path().join("full-replica");
    fs::create_dir_all(&full_dir).unwrap();
    let mut full_ws = KetWorkspaceServer::new(&full_dir, None, McpProfile::Full).unwrap();
    full_ws.keys.register_public_key("alice", &alice.public_key_b64);
    full_ws.keys.register_public_key("bob", &bob.public_key_b64);
    full_ws
        .keys
        .register_public_key("reader", &reader.public_key_b64);
    full_ws
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    remote::pull(&mut full_ws, &remote_dir).unwrap();

    // Partial replica for reader (only public_api + proprietary_algo)
    let (_resp, partial_state) = pull_partial_fs(
        &ws,
        &remote_dir,
        "reader",
        None,
        &PartialSyncDisclosurePolicy::default(),
    )
    .unwrap();

    let reader_pol = ws.policies.get("reader").unwrap();
    let full_entries = full_ws.audit_entries().unwrap();
    let parity = compare_full_and_partial_authorized_state(
        &full_ws.repo.graph,
        &full_entries,
        &partial_state,
        reader_pol,
        &PartialSyncDisclosurePolicy::default(),
        &full_ws.excised_patch_ids,
    )
    .unwrap();
    assert!(
        parity.equivalent,
        "full vs partial authorized state diverged: {:?}",
        parity.mismatches
    );
    assert_eq!(parity.authorized_patch_count, 1);
    assert_eq!(parity.verified_envelope_count, 1);

    // Deterministic #388 proof overhead sweep across N = 1, 5, 10, 20, 100 members (1 visible).
    for n in [1usize, 5, 10, 20, 100] {
        let mut members = Vec::with_capacity(n);
        for i in 0..n {
            let (target_id, body) = if i == 0 {
                (pub_id.as_str(), "def public_greet():\n    return 'sweep'\n".to_string())
            } else {
                (
                    bill_id.as_str(),
                    format!("def internal_billing_secret():\n    return {i}\n"),
                )
            };
            members.push(make_member(
                &format!("p_sweep_{n}_{i}"),
                "alice",
                &ws.repo.frontier_id(),
                vec![],
                vec![],
                target_id,
                &body,
                false,
            ));
        }
        let sweep_cs = build_signed_cs(
            &ws,
            &alice,
            "Sweep measurement",
            BTreeMap::new(),
            members,
            None,
        );
        let entry = ket_crypto::change_set::AuditLogEntry::from_signed_change_set(
            0,
            ket_crypto::PatchLogStore::genesis_hash(),
            sweep_cs,
        )
        .unwrap();
        let (partial_entries, _status, _, _) =
            ket_workspace::remote::change_set::build_partial_sync_entries(
                std::slice::from_ref(&entry),
                &ws.repo.graph,
                |_| None,
                reader_pol,
                &PartialSyncDisclosurePolicy::default(),
                &ket_core::RedactionRegistry::default(),
                &BTreeSet::new(),
                &[],
            )
            .unwrap();
        let metrics = ket_workspace::remote::change_set::compute_proof_metrics(
            std::slice::from_ref(&entry),
            &partial_entries,
        )
        .unwrap();
        assert_eq!(metrics.total_members_across_sets, n);
        assert_eq!(metrics.retained_members_total, 1);
        assert_eq!(metrics.omitted_members_total, n - 1);
        assert_eq!(
            metrics.merkle_sibling_raw_bytes,
            (metrics.merkle_sibling_hash_count as u64) * 64
        );
        let expected_max_depth = if n <= 1 {
            0
        } else {
            (n - 1).bit_width() as usize
        };
        assert!(
            metrics.merkle_sibling_hash_count <= expected_max_depth,
            "N={n}: sibling count {} exceeded O(log2 N) bound {expected_max_depth}",
            metrics.merkle_sibling_hash_count
        );
        println!(
            "proof_overhead N={n:>3}: full_bytes={:>6}, partial_bytes={:>5}, envelope_bytes={:>4}, proof_json_bytes={:>4}, siblings={:>2} ({:>3} raw B), saved={:>6} B",
            metrics.full_wire_bytes,
            metrics.partial_wire_bytes,
            metrics.envelope_wire_bytes,
            metrics.merkle_proof_json_bytes,
            metrics.merkle_sibling_hash_count,
            metrics.merkle_sibling_raw_bytes,
            metrics.bytes_saved_vs_full,
        );
        if n >= 5 {
            assert!(
                metrics.bytes_saved_vs_full > 0,
                "N={n}: expected partial sync to save wire bytes vs full sync (full={}, partial={})",
                metrics.full_wire_bytes,
                metrics.partial_wire_bytes
            );
        }
    }
}
