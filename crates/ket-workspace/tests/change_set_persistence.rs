//! Integration tests for `#390`: atomic signed change-set persistence, crash-consistent
//! journal recovery, concurrent writers, idempotent retries, mixed legacy v1/v2 history,
//! downgrade protection, `KETL2` compaction, GC, index rebuild, revocation, selective excision,
//! crypto-shredding tombstones, verified historical checkout, authenticated historical partial
//! reads, and `#388` byte accounting.

use ket_core::{ActorType, CausalPatch, FinalityState, GraphOp, Principal, Witness};
use ket_crypto::change_set::{
    cosign_change_set, parse_audit_log_line, sign_change_set, sign_format_activation,
    verify_inclusion_proof, ApplicationConstraints, AuthorizationContext, ChangeSetBuildParams,
    ChangeSetErrorCode, ChangeSetReplayGuard, ChangeSetWriteGate, FormatActivationPayload,
    MemberPatchPayload, MemberReadScope, ReplayPolicy, SignedChangeSet,
    MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{
    encrypt_body_only_node, schema, sign_patch, ActorEncryptionKeyPair, ActorKeyPair,
    CapabilityPolicy, KeyRegistry, KeyringManifest,
};
use ket_workspace::change_set_index::change_set_index_path;
use ket_workspace::gc::{run_local_gc, GcOptions};
use ket_workspace::log_pack::{log_pack_path, LogPackIndex};
use ket_workspace::log_pack_v2::LogPackV2Index;
use ket_workspace::workspace::maintenance::{
    backup_workspace, fsck, restore_workspace, verify_backup, BackupOptions, RestoreOptions,
};
use ket_workspace::{
    recover_workspace_transaction, CommitRetryPolicy, KetWorkspaceServer, McpProfile,
    ReadOnlyWorkspaceSnapshot, WorkspaceChangeSetPublishOptions,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

fn write_initial_repo(src: &Path) {
    fs::create_dir_all(src).unwrap();
    fs::write(src.join("mod_a.py"), "def alpha():\n    return 1\n").unwrap();
    fs::write(src.join("mod_b.py"), "def beta():\n    return 2\n").unwrap();
    fs::write(src.join("mod_c.py"), "def gamma():\n    return 3\n").unwrap();
}

fn setup_workspace() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    KetWorkspaceServer,
    ActorKeyPair,
    ActorKeyPair,
) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let store = dir.path().join("store");
    write_initial_repo(&src);

    let mut ws = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();

    ws.keys.register_public_key("alice", &alice.public_key_b64);
    ws.keys.register_public_key("bob", &bob.public_key_b64);
    ws.policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    ws.policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    ws.human_actors.insert("alice".into());
    ws.human_actors.insert("bob".into());
    ws.persist_all().unwrap();

    (dir, src, store, ws, alice, bob)
}

fn activate_v2_format(ws: &mut KetWorkspaceServer, operator: &ActorKeyPair) {
    let activation = sign_format_activation(
        operator,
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
}

fn find_node_id(ws: &KetWorkspaceServer, module: &str, name: &str) -> String {
    ws.repo
        .graph
        .nodes
        .values()
        .find(|n| n.module == module && n.name == name)
        .unwrap_or_else(|| panic!("missing node {module}::{name}"))
        .id
        .clone()
}

fn make_mutate_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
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
        intent: format!("update {patch_id}"),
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
            delegated_by: author.into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![node_id.into()],
        removed_witnesses: vec![],
        witnesses: vec![],
    }
}

fn sign_member_set(
    ws: &KetWorkspaceServer,
    author_kp: &ActorKeyPair,
    cosigner_kp: Option<&ActorKeyPair>,
    base_frontier: &str,
    external_parents: Vec<String>,
    operation_id: Option<&str>,
    members: Vec<MemberPatchPayload>,
) -> SignedChangeSet {
    let requires_cosign = cosigner_kp.is_some() || members.iter().any(|m| m.co_signed);
    let mut metadata = BTreeMap::new();
    if let Some(op_id) = operation_id {
        metadata.insert(
            ket_core::OPERATION_ID_METADATA_KEY.to_string(),
            op_id.to_string(),
        );
    }
    let params = ChangeSetBuildParams {
        repository: ws.repository_binding().unwrap(),
        author: author_kp.actor_id.clone(),
        principal: Some(Principal {
            actor_id: author_kp.actor_id.clone(),
            actor_type: ActorType::Human,
            delegated_by: author_kp.actor_id.clone(),
            session_id: None,
        }),
        base_frontier: base_frontier.into(),
        parents: external_parents,
        intent: format!("change set at {base_frontier}"),
        goal_id: None,
        metadata,
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: ws.default_landing_track(),
        },
        application_constraints: ApplicationConstraints::atomic_default(requires_cosign),
    };
    let mut signed = sign_change_set(author_kp, &params, members).unwrap();
    if let Some(ckp) = cosigner_kp {
        let cosig = cosign_change_set(
            ckp,
            &signed.envelope,
            None,
            &[
                "actor_approval",
                "effects",
                "protected_witnesses",
                "track_landing",
            ],
        )
        .unwrap();
        signed.envelope.cosignatures.push(cosig);
    }
    signed
}

#[test]
fn atomic_change_set_persistence_lookup_idempotency_and_write_gate() {
    let (_dir, src, store, mut ws, alice, bob) = setup_workspace();
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");

    let cosigner_certs = BTreeMap::new();
    let mut pub_opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    pub_opts.verify.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
    let replay_guard = ChangeSetReplayGuard::default();

    let singleton = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_singleton_1"),
        vec![make_mutate_member(
            "p_cs1_0_alice",
            "alice",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 10\n",
            false,
        )],
    );

    let gated_err = ws
        .publish_signed_change_set(&singleton, &pub_opts, &replay_guard, None)
        .unwrap_err();
    assert_eq!(gated_err.code, ChangeSetErrorCode::WriteGated);
    assert_eq!(ws.audit_entry_count(), 0);
    assert_eq!(ws.repo.frontier_id(), "F0");

    let enabled_gate = ChangeSetWriteGate::with_writes_enabled(true);
    let missing_act_err = ws
        .publish_signed_change_set_with_gate(
            enabled_gate,
            &singleton,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap_err();
    assert_eq!(
        missing_act_err.code,
        ChangeSetErrorCode::ProtocolDowngradeForbidden
    );
    assert_eq!(ws.audit_entry_count(), 0);

    activate_v2_format(&mut ws, &alice);

    let r1 = ws
        .publish_signed_change_set_with_gate(
            enabled_gate,
            &singleton,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap();
    assert!(!r1.deduplicated);
    assert_eq!(r1.log_index, 0);
    assert_eq!(r1.frontier, "F1");
    assert_eq!(r1.member_patch_ids, vec!["p_cs1_0_alice"]);

    let retry_r1 = ws
        .publish_signed_change_set_with_gate(
            enabled_gate,
            &singleton,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap();
    assert!(retry_r1.deduplicated);
    assert_eq!(retry_r1.change_set_id, r1.change_set_id);
    assert_eq!(ws.audit_entry_count(), 1);
    assert_eq!(ws.repo.frontier_id(), "F1");

    let conflicting_op = sign_member_set(
        &ws,
        &alice,
        None,
        "F1",
        vec!["p_cs1_0_alice".into()],
        Some("op_singleton_1"),
        vec![make_mutate_member(
            "p_cs_conflict_alice",
            "alice",
            "F1",
            vec!["p_cs1_0_alice".into()],
            &beta_id,
            "def beta():\n    return 99\n",
            false,
        )],
    );
    let conflict_err = ws
        .publish_signed_change_set_with_gate(
            enabled_gate,
            &conflicting_op,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap_err();
    assert_eq!(conflict_err.code, ChangeSetErrorCode::ReplayRejected);
    assert_eq!(ws.audit_entry_count(), 1);

    let mut incomplete = sign_member_set(
        &ws,
        &alice,
        Some(&bob),
        "F1",
        vec!["p_cs1_0_alice".into()],
        Some("op_multi_2"),
        vec![
            make_mutate_member(
                "p_cs2_0_alice",
                "alice",
                "F1",
                vec!["p_cs1_0_alice".into()],
                &alpha_id,
                "def alpha():\n    return 20\n",
                false,
            ),
            make_mutate_member(
                "p_cs2_1_alice",
                "alice",
                "F1",
                vec![],
                &beta_id,
                "def beta():\n    return 21\n",
                true,
            ),
            make_mutate_member(
                "p_cs2_2_alice",
                "alice",
                "F1",
                vec!["p_cs2_0_alice".into()],
                &gamma_id,
                "def gamma():\n    return 22\n",
                false,
            ),
        ],
    );
    let full_multi = incomplete.clone();
    incomplete.members.pop();
    let inc_err = ws
        .publish_signed_change_set_with_gate(
            enabled_gate,
            &incomplete,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap_err();
    assert_eq!(inc_err.code, ChangeSetErrorCode::AtomicLandingIncomplete);
    assert_eq!(ws.audit_entry_count(), 1);

    let r2 = ws
        .publish_signed_change_set_with_gate(
            enabled_gate,
            &full_multi,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap();
    assert!(!r2.deduplicated);
    assert_eq!(r2.log_index, 1);
    assert_eq!(r2.frontier, "F2");
    assert_eq!(
        r2.member_patch_ids,
        vec!["p_cs2_0_alice", "p_cs2_1_alice", "p_cs2_2_alice"]
    );

    for pid in &r2.member_patch_ids {
        assert_eq!(
            ws.finality.records.get(pid).map(|r| &r.state),
            Some(&FinalityState::Settled)
        );
    }

    let raw_log = fs::read_to_string(store.join(".ket/log.jsonl")).unwrap();
    assert_eq!(raw_log.lines().count(), 2);
    assert!(!raw_log.contains("inclusionProof"));
    assert!(!raw_log.contains("siblings"));

    let found_cs = ws.lookup_change_set(&r2.change_set_id).unwrap().unwrap();
    assert_eq!(found_cs.envelope(), Some(&full_multi.envelope));
    assert_eq!(found_cs.member_count(), 3);

    let (loc, member_entry) = ws.lookup_patch_membership("p_cs2_2_alice").unwrap().unwrap();
    assert_eq!(loc.change_set_id.as_deref(), Some(r2.change_set_id.as_str()));
    assert_eq!(loc.member_index, 2);
    assert_eq!(loc.log_index, 1);
    assert_eq!(member_entry.envelope(), Some(&full_multi.envelope));

    let (env, member, proof) = ws.generate_member_inclusion_proof("p_cs2_1_alice").unwrap();
    assert_eq!(env.change_set_id, r2.change_set_id);
    assert_eq!(member.patch_id, "p_cs2_1_alice");
    verify_inclusion_proof(
        &member,
        &proof,
        env.header.member_count,
        &env.header.members_root_sha512,
    )
    .unwrap();

    let reopened =
        KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F2");
    assert_eq!(reopened.audit_entry_count(), 2);
    assert_eq!(
        reopened.repo.graph.merkle_root_hex(),
        ws.repo.graph.merkle_root_hex()
    );
    let fsck_out = fsck(&store, false, None).unwrap();
    assert!(fsck_out.starts_with("OK."), "{fsck_out}");
}

#[test]
fn pre_publication_verification_failure_blocks_publish_and_hides_speculative_state() {
    let (_dir, _src, store, mut ws, alice, _bob) = setup_workspace();
    activate_v2_format(&mut ws, &alice);
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");

    let mut bad_member = make_mutate_member(
        "p_bad_1_alice",
        "alice",
        "F0",
        vec![],
        &beta_id,
        "def beta():\n    return 2\n",
        false,
    );
    bad_member.witnesses.push(Witness {
        id: "w_failing_change_set".into(),
        description: "intentional failing witness".into(),
        code: "assert beta() == 999".into(),
        target_nodes: vec![beta_id],
    });

    let signed = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_fail_verify"),
        vec![
            make_mutate_member(
                "p_bad_0_alice",
                "alice",
                "F0",
                vec![],
                &alpha_id,
                "def alpha():\n    return 42\n",
                false,
            ),
            bad_member,
        ],
    );

    let cosigner_certs = BTreeMap::new();
    let pub_opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let replay_guard = ChangeSetReplayGuard::default();
    let err = ws
        .publish_signed_change_set_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &signed,
            &pub_opts,
            &replay_guard,
            None,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::ConstraintViolation);
    assert!(
        err.detail.contains("Pre-publication verification failed"),
        "{}",
        err.detail
    );

    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(ws.audit_entry_count(), 0);
    assert!(!ws.has_committed_patch("p_bad_0_alice"));
    assert!(!ws.has_committed_patch("p_bad_1_alice"));

    let ro = ReadOnlyWorkspaceSnapshot::load(&store).unwrap();
    assert_eq!(ro.frontier, "F0");
    assert!(ro.audit_entries.is_empty());

    let blocked = ws.load_blocked_landings();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].patch_id, "p_bad_0_alice");

    let fsck_out = fsck(&store, false, None).unwrap();
    assert!(fsck_out.starts_with("OK."), "{fsck_out}");
}

#[test]
fn interrupted_writes_journal_recovery_and_corrupt_rejection() {
    let (_dir, src, store, mut ws, alice, _bob) = setup_workspace();
    activate_v2_format(&mut ws, &alice);
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    let cosigner_certs = BTreeMap::new();
    let pub_opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let replay_guard = ChangeSetReplayGuard::default();

    let cs1 = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_crash_1"),
        vec![make_mutate_member(
            "p_crash1_0_alice",
            "alice",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 101\n",
            false,
        )],
    );
    ws.publish_signed_change_set_with_gate(gate, &cs1, &pub_opts, &replay_guard, None)
        .unwrap();

    let ket_dir = store.join(".ket");
    let cfg_before = fs::read_to_string(ket_dir.join("config.json")).unwrap();
    let state_before = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let log_before = fs::read_to_string(ket_dir.join("log.jsonl")).unwrap();
    let metrics_before = fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap_or_default();

    let cs2 = sign_member_set(
        &ws,
        &alice,
        None,
        "F1",
        vec!["p_crash1_0_alice".into()],
        Some("op_crash_2"),
        vec![
            make_mutate_member(
                "p_crash2_0_alice",
                "alice",
                "F1",
                vec!["p_crash1_0_alice".into()],
                &alpha_id,
                "def alpha():\n    return 202\n",
                false,
            ),
            make_mutate_member(
                "p_crash2_1_alice",
                "alice",
                "F1",
                vec![],
                &beta_id,
                "def beta():\n    return 203\n",
                false,
            ),
        ],
    );
    ws.publish_signed_change_set_with_gate(gate, &cs2, &pub_opts, &replay_guard, None)
        .unwrap();

    let cfg_after = fs::read_to_string(ket_dir.join("config.json")).unwrap();
    let state_after = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let log_after = fs::read_to_string(ket_dir.join("log.jsonl")).unwrap();
    let metrics_after = fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap_or_default();
    let log_suffix = log_after.strip_prefix(&log_before).unwrap().to_string();
    let metrics_suffix = metrics_after
        .strip_prefix(&metrics_before)
        .unwrap_or(&metrics_after)
        .to_string();

    let journal_json = schema::encode(&json!({
        "config": cfg_after,
        "state": state_after,
        "log": {
            "prev_len": log_before.len() as u64,
            "prev_sha512": hex::encode(Sha512::digest(log_before.as_bytes())),
            "new_sha512": hex::encode(Sha512::digest(log_after.as_bytes())),
            "appended_suffix": log_suffix,
        },
        "metrics": {
            "prev_len": metrics_before.len() as u64,
            "prev_sha512": hex::encode(Sha512::digest(metrics_before.as_bytes())),
            "new_sha512": hex::encode(Sha512::digest(metrics_after.as_bytes())),
            "appended_suffix": metrics_suffix,
        },
    }))
    .unwrap();

    fs::write(ket_dir.join("config.json"), &cfg_before).unwrap();
    fs::write(ket_dir.join("state.json"), &state_before).unwrap();
    fs::write(ket_dir.join("log.jsonl"), &log_before).unwrap();
    fs::write(ket_dir.join("metrics.jsonl"), &metrics_before).unwrap();
    fs::write(ket_dir.join("transaction.json"), journal_json.as_bytes()).unwrap();
    recover_workspace_transaction(&store, None).unwrap();
    assert!(!ket_dir.join("transaction.json").exists());
    assert_eq!(fs::read_to_string(ket_dir.join("log.jsonl")).unwrap(), log_after);
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));

    let mut torn_log = log_before;
    torn_log.push_str(&log_suffix[..log_suffix.len() / 2]);
    fs::write(ket_dir.join("state.json"), &state_before).unwrap();
    fs::write(ket_dir.join("log.jsonl"), &torn_log).unwrap();
    fs::write(ket_dir.join("metrics.jsonl"), &metrics_before).unwrap();
    fs::write(ket_dir.join("transaction.json"), journal_json.as_bytes()).unwrap();
    recover_workspace_transaction(&store, None).unwrap();
    assert!(!ket_dir.join("transaction.json").exists());
    assert_eq!(fs::read_to_string(ket_dir.join("log.jsonl")).unwrap(), log_after);
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));

    fs::write(ket_dir.join("state.json"), &state_before).unwrap();
    fs::write(ket_dir.join("log.jsonl"), &log_after).unwrap();
    fs::write(ket_dir.join("transaction.json"), journal_json.as_bytes()).unwrap();
    recover_workspace_transaction(&store, None).unwrap();
    assert!(!ket_dir.join("transaction.json").exists());
    assert_eq!(fs::read_to_string(ket_dir.join("state.json")).unwrap(), state_after);

    fs::write(ket_dir.join("transaction.json"), journal_json.as_bytes()).unwrap();
    recover_workspace_transaction(&store, None).unwrap();
    assert!(!ket_dir.join("transaction.json").exists());

    let mut partial_state: Value = serde_json::from_str(&state_after).unwrap();
    partial_state["finality"]["records"]
        .as_object_mut()
        .unwrap()
        .remove("p_crash2_1_alice");
    let bad_journal = schema::encode(&json!({
        "config": cfg_after,
        "state": serde_json::to_string(&partial_state).unwrap(),
        "log": log_after,
        "metrics": metrics_after,
    }))
    .unwrap();
    fs::write(ket_dir.join("transaction.json"), bad_journal.as_bytes()).unwrap();
    let partial_err = recover_workspace_transaction(&store, None).unwrap_err();
    assert!(
        partial_err.contains("partially settled"),
        "expected partial settled rejection, got: {partial_err}"
    );
    fs::remove_file(ket_dir.join("transaction.json")).unwrap();

    let reopened =
        KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F2");
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));
}

#[test]
fn concurrent_writers_publish_disjoint_change_sets_and_reject_conflicts() {
    let (_dir, src, store, mut ws, alice, bob) = setup_workspace();
    activate_v2_format(&mut ws, &alice);
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");

    let cs_alice = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_conc_alice"),
        vec![make_mutate_member(
            "p_conc_alice_0",
            "alice",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 501\n",
            false,
        )],
    );
    let cs_bob = sign_member_set(
        &ws,
        &bob,
        None,
        "F0",
        vec![],
        Some("op_conc_bob"),
        vec![make_mutate_member(
            "p_conc_bob_0",
            "bob",
            "F0",
            vec![],
            &beta_id,
            "def beta():\n    return 502\n",
            false,
        )],
    );
    drop(ws);

    let barrier = Arc::new(Barrier::new(2));
    let src_a = src.clone();
    let store_a = store.clone();
    let barrier_a = barrier.clone();
    let handle_a = thread::spawn(move || {
        let mut ws_a =
            KetWorkspaceServer::new(&src_a, Some(store_a), McpProfile::Full).unwrap();
        let cosigner_certs = BTreeMap::new();
        let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
        opts.retry_policy = CommitRetryPolicy {
            max_retries: 8,
            initial_backoff_ms: 5,
            max_backoff_ms: 50,
            lock_timeout_ms: 10_000,
        };
        let guard = ChangeSetReplayGuard::default();
        barrier_a.wait();
        ws_a.publish_signed_change_set_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &cs_alice,
            &opts,
            &guard,
            None,
        )
    });

    let src_b = src.clone();
    let store_b = store.clone();
    let barrier_b = barrier;
    let handle_b = thread::spawn(move || {
        let mut ws_b =
            KetWorkspaceServer::new(&src_b, Some(store_b), McpProfile::Full).unwrap();
        let cosigner_certs = BTreeMap::new();
        let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
        opts.retry_policy = CommitRetryPolicy {
            max_retries: 8,
            initial_backoff_ms: 5,
            max_backoff_ms: 50,
            lock_timeout_ms: 10_000,
        };
        let guard = ChangeSetReplayGuard::default();
        barrier_b.wait();
        ws_b.publish_signed_change_set_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &cs_bob,
            &opts,
            &guard,
            None,
        )
    });

    let res_a = handle_a.join().unwrap().unwrap();
    let res_b = handle_b.join().unwrap().unwrap();
    assert_ne!(res_a.log_index, res_b.log_index);
    assert_ne!(res_a.frontier, res_b.frontier);

    let mut ws_final =
        KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    assert_eq!(ws_final.audit_entry_count(), 2);
    assert_eq!(ws_final.repo.frontier_id(), "F2");
    assert!(ws_final.has_committed_patch("p_conc_alice_0"));
    assert!(ws_final.has_committed_patch("p_conc_bob_0"));

    let conflicting_stale = sign_member_set(
        &ws_final,
        &bob,
        None,
        "F0",
        vec![],
        Some("op_conc_conflict"),
        vec![make_mutate_member(
            "p_conc_conflict_0",
            "bob",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 999\n",
            false,
        )],
    );
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();
    let conflict_err = ws_final
        .publish_signed_change_set_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &conflicting_stale,
            &opts,
            &guard,
            None,
        )
        .unwrap_err();
    assert_eq!(conflict_err.code, ChangeSetErrorCode::ConstraintViolation);
    assert!(
        conflict_err.detail.contains("Concurrent modification conflict"),
        "{}",
        conflict_err.detail
    );

    let fsck_out = fsck(&store, false, None).unwrap();
    assert!(fsck_out.starts_with("OK."), "{fsck_out}");
}

#[test]
fn legacy_tentative_history_blocks_new_change_set_until_safely_resolved() {
    let (_dir, src, store, mut ws, alice, _bob) = setup_workspace();
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");

    let mut legacy_patch = CausalPatch {
        id: "p_legacy_v1_tentative".into(),
        author: "alice".into(),
        intent: "legacy v1 commit".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: alpha_id,
            new_body: "def alpha():\n    return 77\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    sign_patch(&mut legacy_patch, &alice).unwrap();
    let default_track = ws.default_landing_track();
    ws.tracks
        .land_in_track_with(&default_track, legacy_patch.clone(), |_, _| Ok(()))
        .unwrap();
    ket_lang::replay_frontier_batch_on_repo(
        &ws.registry,
        &mut ws.repo,
        std::slice::from_ref(&legacy_patch),
    )
    .unwrap();
    ws.log.stage(legacy_patch.clone()).unwrap();
    ws.finality.mark_tentative(&legacy_patch.id);
    ws.tests.probes.push(vec!["true".into()]);
    ws.persist_all().unwrap();
    activate_v2_format(&mut ws, &alice);

    let cs_next = sign_member_set(
        &ws,
        &alice,
        None,
        "F1",
        vec![legacy_patch.id.clone()],
        Some("op_after_tentative"),
        vec![make_mutate_member(
            "p_after_tentative_0",
            "alice",
            "F1",
            vec![legacy_patch.id.clone()],
            &beta_id,
            "def beta():\n    return 78\n",
            false,
        )],
    );
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();
    let blocked_err = ws
        .publish_signed_change_set_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &cs_next,
            &opts,
            &guard,
            None,
        )
        .unwrap_err();
    assert_eq!(blocked_err.code, ChangeSetErrorCode::ConstraintViolation);
    assert!(
        blocked_err.detail.contains("legacy tentative"),
        "{}",
        blocked_err.detail
    );

    ws.tests.probes.clear();
    ws.persist_all().unwrap();
    drop(ws);

    let mut reopened =
        KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    assert!(reopened.unresolved_legacy_tentative_ids().is_empty());
    assert_eq!(
        reopened
            .finality
            .records
            .get("p_legacy_v1_tentative")
            .map(|r| &r.state),
        Some(&FinalityState::Settled)
    );
    let published = reopened
        .publish_signed_change_set_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &cs_next,
            &opts,
            &guard,
            None,
        )
        .unwrap();
    assert_eq!(published.frontier, "F2");
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));
}

#[test]
fn mixed_legacy_v1_v2_history_format_activation_downgrade_guard_and_incompatible_clients() {
    let (_dir, src, store, mut ws, alice, bob) = setup_workspace();
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");
    let default_track = ws.default_landing_track();

    let mut v1_p1 = CausalPatch {
        id: "p_v1_1_alice".into(),
        author: "alice".into(),
        intent: "legacy v1 step 1".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: alpha_id.clone(),
            new_body: "def alpha():\n    return 11\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    sign_patch(&mut v1_p1, &alice).unwrap();
    ws.tracks
        .land_in_track_with(&default_track, v1_p1.clone(), |_, _| Ok(()))
        .unwrap();
    ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut ws.repo, &[v1_p1.clone()]).unwrap();
    ws.log.stage(v1_p1.clone()).unwrap();
    ws.finality.settle_with_reason(&v1_p1.id, "v1 settled");
    ws.persist_all().unwrap();

    let v1_line_before = fs::read_to_string(store.join(".ket/log.jsonl")).unwrap();
    let activation = sign_format_activation(
        &alice,
        FormatActivationPayload {
            activation_log_index: 1,
            authorized_by: "alice".into(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: 1_767_225_600,
        },
    )
    .unwrap();
    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    ws.activate_change_set_format_with_gate(gate, activation, Some(1_767_225_600))
        .unwrap();

    let cs2 = sign_member_set(
        &ws,
        &alice,
        Some(&bob),
        "F1",
        vec![v1_p1.id.clone()],
        Some("op_mixed_cs2"),
        vec![
            make_mutate_member(
                "p_v2_2_0_alice",
                "alice",
                "F1",
                vec![v1_p1.id.clone()],
                &alpha_id,
                "def alpha():\n    return 12\n",
                false,
            ),
            make_mutate_member(
                "p_v2_2_1_alice",
                "alice",
                "F1",
                vec![],
                &beta_id,
                "def beta():\n    return 22\n",
                true,
            ),
        ],
    );
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();
    let r2 = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap();
    assert_eq!(r2.log_index, 1);
    assert_eq!(r2.frontier, "F2");

    let cs3 = sign_member_set(
        &ws,
        &bob,
        None,
        "F2",
        vec!["p_v2_2_1_alice".into()],
        Some("op_mixed_cs3"),
        vec![make_mutate_member(
            "p_v2_3_0_bob",
            "bob",
            "F2",
            vec!["p_v2_2_1_alice".into()],
            &gamma_id,
            "def gamma():\n    return 33\n",
            false,
        )],
    );
    let r3 = ws
        .publish_signed_change_set_with_gate(gate, &cs3, &opts, &guard, None)
        .unwrap();
    assert_eq!(r3.log_index, 2);
    assert_eq!(r3.frontier, "F3");

    let log_text = fs::read_to_string(store.join(".ket/log.jsonl")).unwrap();
    assert!(
        log_text.starts_with(&v1_line_before),
        "legacy v1 log entry must never be rewritten"
    );
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(schema::current(lines[0].as_bytes()).is_ok());
    let old_client_err = schema::current(lines[1].as_bytes()).unwrap_err().to_string();
    assert!(
        old_client_err.contains("Unsupported schemaVersion 2"),
        "{old_client_err}"
    );
    let future_err = parse_audit_log_line(br#"{"schemaVersion":3,"index":0}"#).unwrap_err();
    assert!(
        future_err.contains("Unsupported schemaVersion 3"),
        "{future_err}"
    );

    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));

    let backup_dir = tempfile::tempdir().unwrap();
    let backup_target = backup_dir.path().join("bk");
    let bk = backup_workspace(&store, &backup_target, &BackupOptions::default()).unwrap();
    assert_eq!(bk.manifest.log_entry_count, 3);
    let vb = verify_backup(&backup_target, None).unwrap();
    assert_eq!(vb.frontier_id, "F3");
    let restore_target = backup_dir.path().join("restored");
    let rr = restore_workspace(
        &backup_target,
        &restore_target,
        &RestoreOptions {
            checkout: true,
            tip: None,
        },
    )
    .unwrap();
    assert_eq!(rr.frontier_id, "F3");
    assert!(fsck(&restore_target, false, None).unwrap().starts_with("OK."));

    let downgrade_dir = tempfile::tempdir().unwrap();
    let downgrade_store = downgrade_dir.path().join("downgraded");
    restore_workspace(
        &backup_target,
        &downgrade_store,
        &RestoreOptions {
            checkout: false,
            tip: None,
        },
    )
    .unwrap();
    let mut forged_v1 = CausalPatch {
        id: "p_forged_downgrade".into(),
        author: "alice".into(),
        intent: "illegal post-activation v1".into(),
        goal_id: None,
        base_frontier: "F3".into(),
        parents: vec!["p_v2_3_0_bob".into()],
        assumes: vec![],
        mutates: vec![],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    sign_patch(&mut forged_v1, &alice).unwrap();
    let prev_tip = r3.entry_hash;
    let forged_entry = ket_crypto::LogEntry {
        index: 3,
        prev_hash: prev_tip.clone(),
        entry_hash: ket_crypto::PatchLogStore::compute_entry_hash(&prev_tip, &forged_v1).unwrap(),
        patch: forged_v1,
    };
    let mut tampered_log = fs::read_to_string(downgrade_store.join(".ket/log.jsonl")).unwrap();
    tampered_log.push_str(&schema::encode(&forged_entry).unwrap());
    tampered_log.push('\n');
    fs::write(downgrade_store.join(".ket/log.jsonl"), tampered_log).unwrap();

    let fsck_downgrade = fsck(&downgrade_store, false, None).unwrap_err();
    assert!(
        fsck_downgrade.contains("PROTOCOL_DOWNGRADE_FORBIDDEN"),
        "{fsck_downgrade}"
    );
    let open_downgrade =
        KetWorkspaceServer::new(&src, Some(downgrade_store), McpProfile::Full).unwrap_err();
    assert!(
        open_downgrade.contains("PROTOCOL_DOWNGRADE_FORBIDDEN"),
        "{open_downgrade}"
    );
}

#[test]
fn ketl2_compaction_gc_index_rebuild_overlap_recovery_and_byte_accounting() {
    let (_dir, src, store, mut ws, alice, bob) = setup_workspace();
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");
    let default_track = ws.default_landing_track();
    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();

    let mut v1_patch = CausalPatch {
        id: "p_v1_0_alice".into(),
        author: "alice".into(),
        intent: "v1 prefix".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: alpha_id.clone(),
            new_body: "def alpha():\n    return 5\n".into(),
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
        metadata: BTreeMap::new(),
    };
    sign_patch(&mut v1_patch, &alice).unwrap();
    ws.tracks
        .land_in_track_with(&default_track, v1_patch.clone(), |_, _| Ok(()))
        .unwrap();
    ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut ws.repo, &[v1_patch.clone()]).unwrap();
    ws.log.stage(v1_patch.clone()).unwrap();
    ws.finality.settle_with_reason(&v1_patch.id, "v1");
    ws.persist_all().unwrap();
    activate_v2_format(&mut ws, &alice);

    let cs1 = sign_member_set(
        &ws,
        &alice,
        Some(&bob),
        "F1",
        vec!["p_v1_0_alice".into()],
        Some("op_compact_1"),
        vec![
            make_mutate_member(
                "p_c1_0_alice",
                "alice",
                "F1",
                vec!["p_v1_0_alice".into()],
                &alpha_id,
                "def alpha():\n    return 15\n",
                false,
            ),
            make_mutate_member(
                "p_c1_1_alice",
                "alice",
                "F1",
                vec![],
                &beta_id,
                "def beta():\n    return 25\n",
                true,
            ),
            make_mutate_member(
                "p_c1_2_alice",
                "alice",
                "F1",
                vec!["p_c1_0_alice".into()],
                &gamma_id,
                "def gamma():\n    return 35\n",
                false,
            ),
        ],
    );
    let r1 = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap();

    let cs2 = sign_member_set(
        &ws,
        &bob,
        None,
        "F2",
        vec!["p_c1_2_alice".into()],
        Some("op_compact_2"),
        vec![
            make_mutate_member(
                "p_c2_0_bob",
                "bob",
                "F2",
                vec!["p_c1_2_alice".into()],
                &gamma_id,
                "def gamma():\n    return 45\n",
                false,
            ),
            make_mutate_member(
                "p_c2_1_bob",
                "bob",
                "F2",
                vec![],
                &beta_id,
                "def beta():\n    return 55\n",
                false,
            ),
        ],
    );
    let r2 = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap();

    let mut pre_compact_checkouts = Vec::new();
    for f in ["F0", "F1", "F2", "F3"] {
        pre_compact_checkouts.push(ws.checkout_verified_historical_frontier(f).unwrap());
    }
    let pre_acct = ws.change_set_storage_accounting().unwrap();
    assert!(pre_acct.log_jsonl_bytes > 0);
    assert_eq!(pre_acct.log_klog_bytes, 0);
    assert_eq!(pre_acct.stored_merkle_proof_bytes, 0);
    assert!(pre_acct.on_demand_proof_compact_bytes_total > 0);
    let pre_jsonl_backup = fs::read(store.join(".ket/log.jsonl")).unwrap();

    let gc_report = ws
        .run_gc(
            &GcOptions {
                compact: true,
                ..GcOptions::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(gc_report.sealed_log_entries, 3);

    let klog_path = log_pack_path(&store.join(".ket"));
    let klog_bytes = fs::read(&klog_path).unwrap();
    assert_eq!(&klog_bytes[0..8], b"KETL2\0\0\0");
    assert_eq!(fs::read_to_string(store.join(".ket/log.jsonl")).unwrap(), "");

    assert!(
        LogPackIndex::open(&klog_path).is_err(),
        "incompatible KETL1-only client must fail closed on KETL2"
    );

    let v2_pack = LogPackV2Index::open(&klog_path).unwrap();
    assert_eq!(v2_pack.v1_entry_count, 1);
    assert_eq!(v2_pack.v2_entry_count, 2);
    assert_eq!(v2_pack.total_member_patches, 5);

    let post_acct = ws.change_set_storage_accounting().unwrap();
    assert_eq!(post_acct.log_jsonl_bytes, 0);
    assert_eq!(post_acct.stored_merkle_proof_bytes, 0);
    assert!(
        post_acct.log_klog_bytes < pre_acct.log_jsonl_bytes,
        "KETL2 ({}) should be smaller than Base64 JSONL ({})",
        post_acct.log_klog_bytes,
        pre_acct.log_jsonl_bytes
    );
    let ketl2_acct = post_acct.ketl2_archive.as_ref().unwrap();
    assert_eq!(
        ketl2_acct.envelope_total_bytes + ketl2_acct.member_total_bytes_excluding_envelope,
        ketl2_acct.total_bytes
    );
    assert_eq!(ketl2_acct.raw_envelope_signature_bytes, 4 * 4_627);

    let idx_entry = v2_pack.lookup_by_change_set_id(&r1.change_set_id).unwrap().unwrap();
    assert_eq!(idx_entry.envelope(), Some(&cs1.envelope));
    let (p_entry, m_idx) = v2_pack.lookup_by_patch_id("p_c1_2_alice").unwrap().unwrap();
    assert_eq!(m_idx, 2);
    assert_eq!(p_entry.envelope(), Some(&cs1.envelope));

    for (idx, f) in ["F0", "F1", "F2", "F3"].iter().enumerate() {
        let post_co = ws.checkout_verified_historical_frontier(f).unwrap();
        assert_eq!(post_co.merkle_root_hex, pre_compact_checkouts[idx].merkle_root_hex);
        assert_eq!(post_co.projected_files, pre_compact_checkouts[idx].projected_files);
        assert_eq!(
            post_co.change_set_evidence,
            pre_compact_checkouts[idx].change_set_evidence
        );
    }

    fs::write(store.join(".ket/log.jsonl"), &pre_jsonl_backup).unwrap();
    assert!(
        fsck(&store, false, None).unwrap().starts_with("OK."),
        "crash-overlap between KETL2 and untruncated log.jsonl must verify cleanly"
    );
    fs::write(store.join(".ket/log.jsonl"), b"").unwrap();

    let cs3_post_compact = sign_member_set(
        &ws,
        &alice,
        None,
        "F3",
        vec!["p_c2_0_bob".into()],
        Some("op_post_compact_3"),
        vec![make_mutate_member(
            "p_c3_0_alice",
            "alice",
            "F3",
            vec!["p_c2_0_bob".into()],
            &alpha_id,
            "def alpha():\n    return 65\n",
            false,
        )],
    );
    let r3 = ws
        .publish_signed_change_set_with_gate(gate, &cs3_post_compact, &opts, &guard, None)
        .unwrap();
    assert_eq!(r3.log_index, 3);
    assert_eq!(r3.frontier, "F4");

    let idx_file = change_set_index_path(&store);
    fs::write(&idx_file, b"{corrupt derived index").unwrap();
    let repair_out = fsck(&store, true, None).unwrap();
    assert!(repair_out.starts_with("OK."), "{repair_out}");

    let reopened =
        KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F4");
    assert_eq!(reopened.audit_entry_count(), 4);
    assert_eq!(
        reopened.lookup_change_set(&r2.change_set_id).unwrap().unwrap().envelope(),
        Some(&cs2.envelope)
    );
    let (env_tail, mem_tail, proof_tail) = reopened
        .generate_member_inclusion_proof("p_c3_0_alice")
        .unwrap();
    verify_inclusion_proof(
        &mem_tail,
        &proof_tail,
        env_tail.header.member_count,
        &env_tail.header.members_root_sha512,
    )
    .unwrap();

    let mut tampered_klog = fs::read(&klog_path).unwrap();
    tampered_klog[80] ^= 0xFF;
    let bad_klog = store.join(".ket/tampered.klog");
    fs::write(&bad_klog, tampered_klog).unwrap();
    assert!(LogPackV2Index::open(&bad_klog)
        .unwrap_err()
        .contains("SHA-512"));
    let _ = fs::remove_file(&bad_klog);
}

#[test]
fn revocation_selective_excision_and_crypto_shredding_preserve_evidence() {
    let (_dir, src, store, mut ws, alice, bob) = setup_workspace();
    activate_v2_format(&mut ws, &alice);
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");
    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();

    let now_unix = 1_767_225_700u64;
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let mut keyring = KeyringManifest::new(ws.workspace_id(), now_unix);
    keyring
        .register_encryption_key(&alice_enc.public_only(), &alice)
        .unwrap();
    let (epoch, dek) = keyring
        .create_or_rotate_scope(
            "scope-pci",
            &["alice".into()],
            vec![],
            "alice",
            now_unix,
            &ws.keys,
        )
        .unwrap();
    keyring.sign(&alice).unwrap();
    ket_workspace::write_atomic(
        &store.join(".ket/keyring.json"),
        schema::encode(&keyring).unwrap().as_bytes(),
    )
    .unwrap();

    let mut plain_node = ws.repo.graph.get_node(&alpha_id).unwrap().clone();
    plain_node.id = "fn_secrets_pci".into();
    plain_node.module = "secrets".into();
    plain_node.name = "pci_charge".into();
    plain_node.file_path = Some("secrets.py".into());
    plain_node.body = "def pci_charge():\n    return 1\n".into();
    plain_node.edges.clear();
    let encrypted_node = encrypt_body_only_node(
        &plain_node,
        &dek,
        &ws.workspace_id(),
        "p_shred_1_secret",
        "scope-pci",
        epoch,
        &alice,
        now_unix,
    )
    .unwrap();
    let secret_member = MemberPatchPayload {
        assumes: vec![],
        author: "alice".into(),
        base_frontier: "F0".into(),
        co_signed: false,
        goal_id: None,
        intent: "add confidential body-only node".into(),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::AddNode {
            node: encrypted_node,
        }],
        parents: vec![],
        patch_id: "p_shred_1_secret".into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![],
        removed_witnesses: vec![],
        witnesses: vec![],
    };

    let cs_alice = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_rev_shred_1"),
        vec![
            make_mutate_member(
                "p_shred_0_public",
                "alice",
                "F0",
                vec![],
                &alpha_id,
                "def alpha():\n    return 88\n",
                false,
            ),
            secret_member,
            make_mutate_member(
                "p_shred_2_public",
                "alice",
                "F0",
                vec![],
                &beta_id,
                "def beta():\n    return 89\n",
                false,
            ),
        ],
    );
    let r_alice = ws
        .publish_signed_change_set_with_gate(gate, &cs_alice, &opts, &guard, None)
        .unwrap();

    let cs_bob = sign_member_set(
        &ws,
        &bob,
        None,
        "F1",
        vec![],
        Some("op_bob_excise"),
        vec![make_mutate_member(
            "p_bob_bad_0",
            "bob",
            "F1",
            vec![],
            &gamma_id,
            "def gamma():\n    return 666\n",
            false,
        )],
    );
    ws.publish_signed_change_set_with_gate(gate, &cs_bob, &opts, &guard, None)
        .unwrap();

    ws.access
        .revoked_actors
        .insert("alice".into(), ket_workspace::workspace::ActorRole::Human);
    ws.persist_all().unwrap();

    let cs_alice_after_revoke = sign_member_set(
        &ws,
        &alice,
        None,
        "F2",
        vec!["p_shred_0_public".into()],
        Some("op_after_revoke"),
        vec![make_mutate_member(
            "p_alice_revoked_0",
            "alice",
            "F2",
            vec!["p_shred_0_public".into()],
            &alpha_id,
            "def alpha():\n    return 999\n",
            false,
        )],
    );
    let rev_err = ws
        .publish_signed_change_set_with_gate(
            gate,
            &cs_alice_after_revoke,
            &opts,
            &guard,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(
            rev_err.code,
            ChangeSetErrorCode::CredentialRejected | ChangeSetErrorCode::PolicyViolation
        ),
        "{rev_err}"
    );
    assert!(
        fsck(&store, false, None).unwrap().starts_with("OK."),
        "revoking Alice must not break verification of Alice's historical signed change sets"
    );

    ws.access.revoked_actors.remove("alice");
    let excise_nonce = ket_workspace::generate_action_nonce().unwrap();
    let excise_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let target = json!({"actorId": "bob"});
    let sig_payload = ket_workspace::canonical_rpc_action_payload(
        "ket_excise_actor",
        &ws.workspace_id(),
        &ws.repo.frontier_id(),
        "alice",
        &target,
        &excise_nonce,
        excise_ts,
    )
    .unwrap();
    let excise_sig = alice.sign_bytes(&sig_payload).unwrap();
    let signed_excise_args = json!({
        "actorId": "bob",
        "requesterId": "alice",
        "nonce": excise_nonce,
        "timestamp": excise_ts,
        "signature": excise_sig,
    });
    let excise_res = ws
        .call_tool("ket_excise_actor", &signed_excise_args)
        .unwrap();
    assert_eq!(excise_res["ok"], Value::Bool(true), "{excise_res}");
    ws.persist_all().unwrap();
    assert!(ws.excised_patch_ids.contains("p_bob_bad_0"));
    assert!(!ws.excised_patch_ids.contains("p_shred_0_public"));
    assert!(!ws.excised_patch_ids.contains("p_shred_2_public"));
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));

    keyring
        .shred_scope("scope-pci", "alice", Some("compliance".into()), now_unix + 50)
        .unwrap();
    keyring.sign(&alice).unwrap();
    ket_workspace::write_atomic(
        &store.join(".ket/keyring.json"),
        schema::encode(&keyring).unwrap().as_bytes(),
    )
    .unwrap();

    ws.excised_patch_ids.insert("p_shred_1_secret".into());
    ws.finality
        .excise_compromised("p_shred_1_secret", "crypto-shredded scope-pci");
    let surviving_f1: Vec<CausalPatch> = ws
        .audit_entries()
        .unwrap()
        .into_iter()
        .flat_map(|e| e.causal_patches())
        .filter(|p| !ws.excised_patch_ids.contains(&p.id))
        .collect();
    let mut rebuilt = ket_core::KetRepo::new(ws.genesis_graph.clone(), vec![]);
    ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut rebuilt, &surviving_f1).unwrap();
    ws.repo = rebuilt;
    ws.tracks.excise_patches(&ws.excised_patch_ids);
    ws.persist_all().unwrap();

    let gc_rep = run_local_gc(
        &store,
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert_eq!(gc_rep.sealed_log_entries, 2);

    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));

    let reopened =
        KetWorkspaceServer::new(&src, Some(store), McpProfile::Full).unwrap();
    let sealed_entry = reopened
        .lookup_change_set(&r_alice.change_set_id)
        .unwrap()
        .unwrap();
    assert!(sealed_entry.is_shredded());
    assert_eq!(sealed_entry.envelope(), Some(&cs_alice.envelope));
    assert_eq!(sealed_entry.tombstones().len(), 1);
    assert_eq!(sealed_entry.tombstones()[0].index, 1);
    assert_eq!(
        sealed_entry.tombstones()[0].shredded_scope_id.as_deref(),
        Some("scope-pci")
    );
    assert!(sealed_entry.member_at(1).is_none());

    for surviving_pid in ["p_shred_0_public", "p_shred_2_public"] {
        let (env, member, proof) = reopened
            .generate_member_inclusion_proof(surviving_pid)
            .unwrap();
        assert_eq!(env, cs_alice.envelope);
        verify_inclusion_proof(
            &member,
            &proof,
            env.header.member_count,
            &env.header.members_root_sha512,
        )
        .unwrap();
    }

    let co = reopened.checkout_verified_historical_frontier("F1").unwrap();
    assert_eq!(co.v2_shredded_entries_verified, 1);
    assert_eq!(co.change_set_evidence.len(), 1);
    assert_eq!(co.change_set_evidence[0].envelope, cs_alice.envelope);
    assert_eq!(co.change_set_evidence[0].tombstones.len(), 1);
    assert_eq!(co.change_set_evidence[0].active_members.len(), 2);
}

#[test]
fn historical_partial_read_derives_scope_from_authenticated_graph_and_live_permissions() {
    let (_dir, _src, _store, mut ws, alice, _bob) = setup_workspace();
    activate_v2_format(&mut ws, &alice);
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");

    let reader_kp = ActorKeyPair::generate("reader-b").unwrap();
    ws.keys
        .register_public_key("reader-b", &reader_kp.public_key_b64);
    let reader_policy = CapabilityPolicy {
        allowed_read_modules: vec!["mod_b".into()],
        ..CapabilityPolicy::default()
    };
    ws.policies.insert("reader-b".into(), reader_policy);
    ws.persist_all().unwrap();

    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();

    let cs1 = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_hist_read_1"),
        vec![
            make_mutate_member(
                "p_hr1_0_mod_a",
                "alice",
                "F0",
                vec![],
                &alpha_id,
                "def alpha():\n    return 300\n",
                false,
            ),
            make_mutate_member(
                "p_hr1_1_mod_b",
                "alice",
                "F0",
                vec![],
                &beta_id,
                "def beta():\n    return 400\n",
                false,
            ),
        ],
    );
    let r1 = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap();

    let move_alpha = MemberPatchPayload {
        assumes: vec![],
        author: "alice".into(),
        base_frontier: "F1".into(),
        co_signed: false,
        goal_id: None,
        intent: "move alpha into mod_b later".into(),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MoveNode {
            node_id: alpha_id.clone(),
            target_module: "mod_b".into(),
            target_file_path: Some("mod_b.py".into()),
        }],
        parents: vec!["p_hr1_0_mod_a".into()],
        patch_id: "p_hr2_0_move".into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![alpha_id],
        removed_witnesses: vec![],
        witnesses: vec![],
    };
    let cs2 = sign_member_set(
        &ws,
        &alice,
        None,
        "F1",
        vec!["p_hr1_0_mod_a".into()],
        Some("op_hist_read_2"),
        vec![move_alpha],
    );
    ws.publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap();

    let bundle = ws
        .generate_historical_partial_change_set_read(&r1.change_set_id, "reader-b", None)
        .unwrap();
    assert_eq!(bundle.total_member_count, 2);
    assert_eq!(bundle.omitted_member_count, 1);
    assert_eq!(bundle.retained_members.len(), 1);
    assert_eq!(bundle.retained_members[0].member.patch_id, "p_hr1_1_mod_b");

    let verified = ws
        .verify_historical_partial_change_set_read(
            &bundle,
            "reader-b",
            None,
            None,
            &cosigner_certs,
            None,
        )
        .unwrap();
    assert_eq!(verified.verified_members.len(), 1);
    assert_eq!(verified.verified_members[0].patch_id, "p_hr1_1_mod_b");

    let spoofed_scopes = vec![
        MemberReadScope {
            modules: vec!["mod_b".into()],
            secret_scopes: vec![],
        },
        MemberReadScope {
            modules: vec!["mod_b".into()],
            secret_scopes: vec![],
        },
    ];
    let spoof_err = ws
        .generate_authorized_partial_change_set_read(&cs1, "reader-b", None, &spoofed_scopes)
        .unwrap_err();
    assert_eq!(spoof_err.code, ChangeSetErrorCode::UnauthorizedPartialRead);

    ws.policies.get_mut("reader-b").unwrap().allowed_read_modules = vec!["mod_c".into()];
    let narrowed_err = ws
        .verify_historical_partial_change_set_read(
            &bundle,
            "reader-b",
            None,
            None,
            &cosigner_certs,
            None,
        )
        .unwrap_err();
    assert_eq!(
        narrowed_err.code,
        ChangeSetErrorCode::UnauthorizedPartialRead
    );

    let mut reg = KeyRegistry::default();
    reg.register_public_key("alice", &alice.public_key_b64);
    assert!(reg.get("alice").is_some());
}

#[test]
fn idempotency_enforces_full_payload_live_authority_and_exact_historical_root() {
    let (_dir, src, store, mut ws, alice, bob) = setup_workspace();
    activate_v2_format(&mut ws, &alice);
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");

    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    let cosigner_certs = BTreeMap::new();
    let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    opts.verify.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
    let guard = ChangeSetReplayGuard::default();

    let cs1 = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        ws.repo.causal_heads_at("F0"),
        None,
        vec![
            make_mutate_member(
                "p_idem_1_0_alice",
                "alice",
                "F0",
                vec![],
                &alpha_id,
                "def alpha():\n    return 111\n",
                false,
            ),
            make_mutate_member(
                "p_idem_1_1_alice",
                "alice",
                "F0",
                vec![],
                &beta_id,
                "def beta():\n    return 222\n",
                false,
            ),
        ],
    );
    let r1 = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap();
    assert_eq!(r1.frontier, "F1");
    assert!(!r1.deduplicated);
    let f1_cp_snapshot = fs::read(store.join(".ket/checkpoints/latest.json")).unwrap();

    let f1_heads = ws.repo.causal_heads_at("F1");
    assert_eq!(f1_heads.len(), 2);
    let cs2 = sign_member_set(
        &ws,
        &bob,
        None,
        "F1",
        f1_heads.clone(),
        Some("op_idem_2"),
        vec![make_mutate_member(
            "p_idem_2_0_bob",
            "bob",
            "F1",
            f1_heads,
            &gamma_id,
            "def gamma():\n    return 333\n",
            false,
        )],
    );
    let r2 = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap();
    assert_eq!(r2.frontier, "F2");
    assert_ne!(r2.merkle_root_hex, r1.merkle_root_hex);

    let retry_same_guard = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap();
    assert!(retry_same_guard.deduplicated);
    assert_eq!(retry_same_guard.frontier, "F1");
    assert_eq!(retry_same_guard.merkle_root_hex, r1.merkle_root_hex);
    assert_ne!(retry_same_guard.merkle_root_hex, r2.merkle_root_hex);
    assert_eq!(ws.audit_entry_count(), 2);

    let fresh_guard = ChangeSetReplayGuard::default();
    let retry_fresh_guard = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &fresh_guard, None)
        .unwrap();
    assert!(retry_fresh_guard.deduplicated);
    assert_eq!(retry_fresh_guard.frontier, "F1");
    assert_eq!(retry_fresh_guard.merkle_root_hex, r1.merkle_root_hex);

    let mut substituted = cs1.clone();
    substituted.members[0].mutates = vec![GraphOp::MutateBody {
        node_id: alpha_id,
        new_body: "def alpha():\n    return 999999\n".into(),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }];
    let sub_err = ws
        .publish_signed_change_set_with_gate(gate, &substituted, &opts, &guard, None)
        .unwrap_err();
    assert!(
        matches!(
            sub_err.code,
            ChangeSetErrorCode::PatchDigestMismatch
                | ChangeSetErrorCode::MembersRootMismatch
                | ChangeSetErrorCode::ReplayRejected
        ),
        "expected substituted payload rejection, got: {sub_err}"
    );

    ws.access
        .revoked_actors
        .insert("alice".into(), ket_workspace::workspace::ActorRole::Human);
    let revoked_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert!(
        matches!(
            revoked_err.code,
            ChangeSetErrorCode::CredentialRejected | ChangeSetErrorCode::PolicyViolation
        ),
        "expected stale/revoked authority rejection, got: {revoked_err}"
    );
    ws.access.revoked_actors.remove("alice");

    let saved_policy = ws.policies.get("alice").cloned().unwrap();
    let mut narrowed = saved_policy.clone();
    narrowed.allowed_nodes = vec!["mod_c".into()];
    ws.policies.insert("alice".into(), narrowed);
    let policy_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(policy_err.code, ChangeSetErrorCode::PolicyViolation);
    ws.policies.insert("alice".into(), saved_policy);

    let f1_cp_path = store.join(".ket/checkpoints/F1.json");
    let mut tampered_cp: Value = serde_json::from_slice(&f1_cp_snapshot).unwrap();
    tampered_cp["merkleRootHex"] = Value::String("0".repeat(128));
    fs::write(&f1_cp_path, serde_json::to_vec(&tampered_cp).unwrap()).unwrap();
    let corrupt_root_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(corrupt_root_err.code, ChangeSetErrorCode::ConstraintViolation);

    fs::write(&f1_cp_path, b"{not valid json").unwrap();
    let corrupt_json_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(corrupt_json_err.code, ChangeSetErrorCode::ConstraintViolation);
    fs::remove_file(&f1_cp_path).unwrap();

    let latest_cp_path = store.join(".ket/checkpoints/latest.json");
    let orig_latest_cp = fs::read(&latest_cp_path).unwrap();
    let mut tampered_latest: Value = serde_json::from_slice(&orig_latest_cp).unwrap();
    tampered_latest["merkleRootHex"] = Value::String("1".repeat(128));
    fs::write(&latest_cp_path, serde_json::to_vec(&tampered_latest).unwrap()).unwrap();
    let corrupt_latest_err = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(
        corrupt_latest_err.code,
        ChangeSetErrorCode::ConstraintViolation
    );
    fs::write(&latest_cp_path, &orig_latest_cp).unwrap();

    let saved_f1_tips = ws.repo.frontier_tips.remove("F1").unwrap();
    let missing_frontier_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(
        missing_frontier_err.code,
        ChangeSetErrorCode::ConstraintViolation
    );
    ws.repo.frontier_tips.insert("F1".into(), saved_f1_tips);

    let recovered_retry = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap();
    assert!(recovered_retry.deduplicated);
    assert_eq!(recovered_retry.frontier, "F1");
    assert_eq!(recovered_retry.merkle_root_hex, r1.merkle_root_hex);

    let mut other = KetWorkspaceServer::new(&src, Some(store), McpProfile::Full).unwrap();
    other.access.revoked_actors.insert(
        "alice".into(),
        ket_workspace::workspace::ActorRole::Human,
    );
    other.persist_all().unwrap();
    let stale = ws.publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None);
    assert!(stale.is_err(), "resident retry ignored another writer's revocation");
    assert_eq!(ws.audit_entry_count(), 2);
}

#[test]
fn format_activation_enforcement_sealed_pack_error_and_read_tracking_rollback() {
    let (_dir, _src, store, mut ws, alice, bob) = setup_workspace();
    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gate = ChangeSetWriteGate::with_writes_enabled(true);
    let cosigner_certs = BTreeMap::new();
    let opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    let guard = ChangeSetReplayGuard::default();

    let cs1 = sign_member_set(
        &ws,
        &alice,
        None,
        "F0",
        vec![],
        Some("op_act_1"),
        vec![make_mutate_member(
            "p_act_1_0_alice",
            "alice",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 401\n",
            false,
        )],
    );

    let missing_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(
        missing_err.code,
        ChangeSetErrorCode::ProtocolDowngradeForbidden
    );
    assert_eq!(ws.tracked_read_node_count("alice"), 0);

    let mut wrong_prev = sign_format_activation(
        &alice,
        FormatActivationPayload {
            activation_log_index: 0,
            authorized_by: "alice".into(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: "f".repeat(128),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: 1_767_225_600,
        },
    )
    .unwrap();
    ws.format_activation = Some(wrong_prev.clone());
    let prev_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(prev_err.code, ChangeSetErrorCode::ProtocolDowngradeForbidden);

    wrong_prev.payload.prev_tip_hash_sha512 = ws.audit_tip_hash();
    ws.format_activation = Some(wrong_prev);
    let sig_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(sig_err.code, ChangeSetErrorCode::InvalidAuthorSignature);

    let wrong_repo = sign_format_activation(
        &alice,
        FormatActivationPayload {
            activation_log_index: 0,
            authorized_by: "alice".into(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: format!("ket-ws-v1:{}", "a".repeat(128)),
            timestamp: 1_767_225_600,
        },
    )
    .unwrap();
    ws.format_activation = Some(wrong_repo);
    let repo_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(repo_err.code, ChangeSetErrorCode::RepositoryMismatch);

    let future_idx = sign_format_activation(
        &alice,
        FormatActivationPayload {
            activation_log_index: 5,
            authorized_by: "alice".into(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: 1_767_225_600,
        },
    )
    .unwrap();
    ws.format_activation = Some(future_idx);
    let future_err = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(
        future_err.code,
        ChangeSetErrorCode::ProtocolDowngradeForbidden
    );

    ws.format_activation = None;
    activate_v2_format(&mut ws, &alice);

    let r1 = ws
        .publish_signed_change_set_with_gate(gate, &cs1, &opts, &guard, None)
        .unwrap();
    assert_eq!(r1.frontier, "F1");
    assert_eq!(ws.tracked_read_node_count("alice"), 1);

    ws.run_gc(
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
        None,
    )
    .unwrap();

    let cs2 = sign_member_set(
        &ws,
        &bob,
        None,
        "F1",
        ws.repo.causal_heads_at("F1"),
        Some("op_act_2"),
        vec![make_mutate_member(
            "p_act_2_0_bob",
            "bob",
            "F1",
            ws.repo.causal_heads_at("F1"),
            &beta_id,
            "def beta():\n    return 402\n",
            false,
        )],
    );

    let klog_path = log_pack_path(&store.join(".ket"));
    let orig_klog = fs::read(&klog_path).unwrap();
    let mut bad_klog = orig_klog.clone();
    bad_klog[64] ^= 0xFF;
    fs::write(&klog_path, &bad_klog).unwrap();

    let metrics_before = ws.metrics.events.len();
    let pack_err = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(pack_err.code, ChangeSetErrorCode::ConstraintViolation);
    assert_eq!(ws.tracked_read_node_count("bob"), 0);
    assert_eq!(ws.metrics.events.len(), metrics_before);
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.audit_entry_count(), 1);
    assert!(!ws.has_committed_patch("p_act_2_0_bob"));
    fs::write(&klog_path, &orig_klog).unwrap();

    let tx_dir = store.join(".ket/transaction.json");
    fs::create_dir_all(&tx_dir).unwrap();
    let persist_err = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap_err();
    assert_eq!(persist_err.code, ChangeSetErrorCode::ConstraintViolation);
    assert_eq!(
        ws.tracked_read_node_count("bob"),
        0,
        "failed publication must not leave speculative read_tracking entries"
    );
    assert_eq!(ws.metrics.events.len(), metrics_before);
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.audit_entry_count(), 1);
    assert!(!ws.has_committed_patch("p_act_2_0_bob"));
    fs::remove_dir_all(&tx_dir).unwrap();

    let r2 = ws
        .publish_signed_change_set_with_gate(gate, &cs2, &opts, &guard, None)
        .unwrap();
    assert_eq!(r2.frontier, "F2");
    assert_eq!(ws.tracked_read_node_count("bob"), 1);
    assert!(fsck(&store, false, None).unwrap().starts_with("OK."));
}
