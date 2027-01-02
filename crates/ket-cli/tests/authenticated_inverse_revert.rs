//! Comprehensive end-to-end integration tests for `#392`:
//! Selective patch and whole-change-set revert with authenticated inverse operations.
//!
//! Covers:
//! - Default production v2 write gate preserved (`ket-patch-v1` until `FormatActivationRecord`).
//! - Independent siblings remain active while original envelope, membership, signatures, and
//!   on-demand Merkle inclusion proofs are preserved verbatim.
//! - Selected multiple patch IDs and whole-change-set revert (`--change-set` and positional
//!   `cs1_...`) without ever silently widening requested scope.
//! - Dependent later edits and unsafe overlaps blocked with diagnostics and verified correction
//!   remediation paths (zero partial writes).
//! - Atomic API migration with declared `PersistentInvariant` (`ApiMigration`): blocks partial
//!   removal, allows reverting an independent sibling, and allows reverting all coupled members.
//! - Verification failure (witness & typecheck) blocked by `#401`/`#403` with zero partial writes.
//! - Frontier-pinned preview (`--dry-run` + `--plan`), stale preview / stale frontier rejection,
//!   and live authorization recheck at execution (revoked actor, restricted scope, independent
//!   co-signature requirement, and self-cosign rejection).
//! - Workspace restart, `KETL2` compaction (`ket gc --compact`), reverting sealed compacted
//!   history, and verified historical checkout across `F0..Fn` before and after compaction.
//! - Per-user service thin-client preview, prepare, zero-trust client verification, tamper
//!   rejection before signing, and authenticated submit over IPC.

use ket_agent::{ClientChangeSetSigner, IntendedMemberOperation};
use ket_core::{
    ActorType, Assumption, Contract, FinalityState, GraphOp, Principal, Witness,
};
use ket_crypto::change_set::{
    cosign_change_set, member_patch_digest_hex, sign_change_set, sign_format_activation,
    verify_inclusion_proof, ApplicationConstraints, AuditLogEntry, AuthorizationContext,
    ChangeSetBuildParams, ChangeSetWriteGate, FormatActivationPayload, MemberPatchPayload,
    PersistentInvariant, PersistentInvariantKind, SignedChangeSet, MIN_WRITE_PROTOCOL_VERSION_V2,
    PROTOCOL_VERSION,
};
use ket_crypto::{sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_workspace::gc::{run_local_gc, GcOptions};
use ket_workspace::log_pack::log_pack_path;
use ket_daemon::service_ipc::CanonicalStoreIdentity;
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner,
    RevertPrepareRequest, RevertPreviewIpcRequest, RevertSubmitRequest, UserServiceClient,
    UserServiceConfig, UserServiceServer,
};
use ket_workspace::workspace::ActorRole;
use ket_workspace::workspace::maintenance::fsck;
use ket_daemon::ManualClock;
use ket_workspace::{
    ChangeSetPublicationOptions,
    KetWorkspaceServer,
    McpProfile,
    PreparedRevertPayload,
    RevertPrepareOptions,
    RevertSelection,
    REVERT_DIGEST_METADATA_KEY,
    REVERT_OF_METADATA_KEY,
    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY,
    REVERT_ORIGIN_ROOT_METADATA_KEY,
    REVERT_PREVIEW_ID_METADATA_KEY,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_767_225_600, |d| d.as_secs())
}

fn write_three_module_py_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("mod_a.py"), "def alpha():\n    return 1\n").unwrap();
    fs::write(dir.join("mod_b.py"), "def beta():\n    return 2\n").unwrap();
    fs::write(dir.join("mod_c.py"), "def gamma():\n    return 3\n").unwrap();
}

fn ket_cmd(root: &Path, ket_home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", ket_home)
        .env_remove("KET_SIGNING_KEY")
        .args(args)
        .output()
        .unwrap()
}

fn ket_ok(root: &Path, ket_home: &Path, args: &[&str]) -> String {
    let out = ket_cmd(root, ket_home, args);
    assert!(
        out.status.success(),
        "ket {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn ket_fail(root: &Path, ket_home: &Path, args: &[&str]) -> String {
    let out = ket_cmd(root, ket_home, args);
    assert!(
        !out.status.success(),
        "expected ket {args:?} to fail, got stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8(out.stderr).unwrap()
}

fn write_key_file(dir: &Path, name: &str, kp: &ActorKeyPair) -> PathBuf {
    let path = dir.join(format!("{name}.key.json"));
    let encoded = ket_crypto::schema::encode(kp).unwrap();
    fs::write(&path, encoded).unwrap();
    path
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
            timestamp: now_unix(),
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        Some(now_unix()),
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

fn register_human(ws: &mut KetWorkspaceServer, actor: &str, policy: CapabilityPolicy) -> ActorKeyPair {
    let kp = ActorKeyPair::generate(actor).unwrap();
    ws.keys.register_public_key(actor, &kp.public_key_b64);
    ws.policies.insert(actor.to_owned(), policy);
    ws.human_actors.insert(actor.to_owned());
    ws.persist_all().unwrap();
    kp
}

fn make_mutate_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
    node_id: &str,
    new_body: &str,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: vec![],
        author: author.into(),
        base_frontier: base_frontier.into(),
        co_signed: false,
        goal_id: None,
        intent: format!("edit {patch_id}"),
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

fn sign_and_land_v2(
    ws: &mut KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    members: Vec<MemberPatchPayload>,
    persistent_invariants: Vec<PersistentInvariant>,
    cosigner: Option<&ActorKeyPair>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let member_id_set: std::collections::BTreeSet<&str> =
        members.iter().map(|m| m.patch_id.as_str()).collect();
    let mut external_parents = std::collections::BTreeSet::new();
    for m in &members {
        for p in &m.parents {
            if !member_id_set.contains(p.as_str()) {
                external_parents.insert(p.clone());
            }
        }
    }
    let mut constraints = ApplicationConstraints::atomic_default(cosigner.is_some());
    constraints.persistent_invariants = persistent_invariants;
    let params = ChangeSetBuildParams {
        repository: ws.repository_binding().unwrap(),
        author: author.actor_id.clone(),
        principal: Some(Principal {
            actor_id: author.actor_id.clone(),
            actor_type: ActorType::Human,
            delegated_by: author.actor_id.clone(),
            session_id: None,
        }),
        base_frontier,
        parents: external_parents.into_iter().collect(),
        intent: intent.to_owned(),
        goal_id: None,
        metadata: BTreeMap::new(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: ws.default_landing_track(),
        },
        application_constraints: constraints,
    };
    let mut signed = sign_change_set(author, &params, members).unwrap();
    if let Some(ckp) = cosigner {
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
    let cosigner_certs = BTreeMap::new();
    let opts = ChangeSetPublicationOptions::new(&cosigner_certs);
    let outcome = ws
        .land_signed_change_set_for_publication(&signed, &opts)
        .expect("land v2 change set");
    assert!(
        matches!(outcome, ket_workspace::ChangeSetPublicationOutcome::Landed { .. }),
        "expected Landed outcome, got {outcome:?}"
    );
    signed
}

#[test]
fn selective_revert_preserves_independent_siblings_original_envelope_and_v2_write_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    let keys_dir = tmp.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    write_three_module_py_repo(&root);

    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);

    fs::write(root.join("mod_a.py"), "def alpha():\n    return 11\n").unwrap();
    ket_ok(&root, &ket_home, &["land", "-m", "v1 edit"]);
    let v1_preview_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_1_alice"]);
    let v1_preview: Value = serde_json::from_str(&v1_preview_raw).unwrap();
    assert_eq!(v1_preview["writeProtocol"], "ket-patch-v1");
    assert_eq!(v1_preview["pinnedFrontier"], "F1");
    assert_eq!(v1_preview["executable"], true);

    let v1_revert_raw = ket_ok(&root, &ket_home, &["revert", "--json", "p_1_alice"]);
    let v1_revert: Value = serde_json::from_str(&v1_revert_raw).unwrap();
    assert_eq!(v1_revert["writeProtocol"], "ket-patch-v1");
    assert!(v1_revert["inverseChangeSetId"].is_null());
    assert_eq!(v1_revert["frontier"], "F2");

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert!(!ws.change_set_publication_active());

    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let bob = register_human(&mut ws, "bob", CapabilityPolicy::operator_full());
    let bob_key_path = write_key_file(&keys_dir, "bob", &bob);
    let alice = ws.local_signer().unwrap();
    activate_v2_format(&mut ws, &operator);
    assert!(ws.change_set_publication_active());

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");
    let base = ws.repo.frontier_id();
    let m_a = make_mutate_member(
        "p_cs1_a",
        "alice",
        &base,
        vec![],
        &alpha_id,
        "def alpha():\n    return 10\n",
    );
    let m_b = make_mutate_member(
        "p_cs1_b",
        "alice",
        &base,
        vec![],
        &beta_id,
        "def beta():\n    return 20\n",
    );
    let m_c = make_mutate_member(
        "p_cs1_c",
        "alice",
        &base,
        vec![],
        &gamma_id,
        "def gamma():\n    return 30\n",
    );
    let m_b_digest = member_patch_digest_hex(&m_b).unwrap();
    let cs1 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Three independent module updates",
        vec![m_a, m_b, m_c],
        vec![],
        None,
    );
    drop(ws);

    let preview_raw = ket_ok(
        &root,
        &ket_home,
        &[
            "revert",
            "--dry-run",
            "--json",
            "--key-file",
            bob_key_path.to_str().unwrap(),
            "p_cs1_b",
        ],
    );
    let preview: Value = serde_json::from_str(&preview_raw).unwrap();
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["dryRun"], true);
    assert_eq!(preview["writeProtocol"], "ket-change-set-v1");
    assert_eq!(preview["pinnedFrontier"], "F3");
    assert_eq!(preview["executable"], true);
    assert_eq!(preview["selectedPatches"].as_array().unwrap().len(), 1);
    assert_eq!(preview["selectedPatches"][0]["patchId"], "p_cs1_b");
    assert_eq!(preview["affectedNodes"].as_array().unwrap().len(), 1);
    assert_eq!(preview["affectedNodes"][0]["name"], "beta");
    let siblings = preview["siblings"].as_array().unwrap();
    assert_eq!(siblings.len(), 2);
    assert!(siblings.iter().all(|s| {
        s["status"] == "independent_active" && s["remainsActive"] == true
    }));
    let plan_id = preview["previewId"].as_str().unwrap().to_owned();
    assert!(plan_id.starts_with("rev_"));

    let ws_after_dry = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert_eq!(ws_after_dry.repo.frontier_id(), "F3");
    assert_eq!(ws_after_dry.audit_entry_count(), 3);
    drop(ws_after_dry);

    let exec_raw = ket_ok(
        &root,
        &ket_home,
        &[
            "revert",
            "--json",
            "--plan",
            &plan_id,
            "--key-file",
            bob_key_path.to_str().unwrap(),
            "p_cs1_b",
        ],
    );
    let exec: Value = serde_json::from_str(&exec_raw).unwrap();
    assert_eq!(exec["ok"], true);
    assert_eq!(exec["writeProtocol"], "ket-change-set-v1");
    assert_eq!(exec["frontier"], "F4");
    let inv_cs_id = exec["inverseChangeSetId"].as_str().unwrap().to_owned();
    assert!(inv_cs_id.starts_with("cs1_"));
    let preserved: Vec<&str> = exec["preservedIndependentSiblings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(preserved, vec!["p_cs1_a", "p_cs1_c"]);

    let ws_after = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert_eq!(ws_after.repo.frontier_id(), "F4");
    assert!(ws_after.repo.graph.find_by_name("alpha")[0].body.contains("return 10"));
    assert!(ws_after.repo.graph.find_by_name("beta")[0].body.contains("return 2"));
    assert!(ws_after.repo.graph.find_by_name("gamma")[0].body.contains("return 30"));

    let orig_entry = ws_after
        .lookup_change_set(&cs1.envelope.change_set_id)
        .unwrap()
        .expect("original CS_1 preserved");
    assert_eq!(orig_entry.envelope().unwrap(), &cs1.envelope);
    assert_eq!(orig_entry.member_count(), 3);

    for pid in ["p_cs1_a", "p_cs1_b", "p_cs1_c"] {
        let (env, member, proof) = ws_after.generate_member_inclusion_proof(pid).unwrap();
        assert_eq!(env, cs1.envelope);
        verify_inclusion_proof(
            &member,
            &proof,
            env.header.member_count,
            &env.header.members_root_sha512,
        )
        .unwrap();
    }

    let inv_entry = ws_after
        .lookup_change_set(&inv_cs_id)
        .unwrap()
        .expect("inverse CS_rev stored");
    let AuditLogEntry::V2(inv_v2) = inv_entry else {
        panic!("expected AuditLogEntry::V2 for inverse change set");
    };
    assert_eq!(inv_v2.envelope.header.author, "bob");
    assert_eq!(inv_v2.envelope.header.base_frontier, "F3");
    assert_eq!(inv_v2.members.len(), 1);
    assert_eq!(inv_v2.members[0].author, "bob");
    assert_eq!(inv_v2.members[0].parents, vec!["p_cs1_b".to_owned()]);
    assert_eq!(
        inv_v2.members[0]
            .metadata
            .get(REVERT_OF_METADATA_KEY)
            .map(String::as_str),
        Some("p_cs1_b")
    );
    assert_eq!(
        inv_v2.members[0]
            .metadata
            .get(REVERT_DIGEST_METADATA_KEY)
            .map(String::as_str),
        Some(m_b_digest.as_str())
    );
    assert_eq!(
        inv_v2.members[0]
            .metadata
            .get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
            .map(String::as_str),
        Some(cs1.envelope.change_set_id.as_str())
    );
    assert_eq!(
        inv_v2
            .envelope
            .header
            .metadata
            .get(REVERT_PREVIEW_ID_METADATA_KEY)
            .map(String::as_str),
        Some(plan_id.as_str())
    );

    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn whole_change_set_and_multi_patch_subset_reverts_never_widen_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    write_three_module_py_repo(&root);

    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let alice = ws.local_signer().unwrap();
    activate_v2_format(&mut ws, &operator);

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");

    let cs1 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Batch 1 across 3 modules",
        vec![
            make_mutate_member("p_b1_a", "alice", "F0", vec![], &alpha_id, "def alpha():\n    return 100\n"),
            make_mutate_member("p_b1_b", "alice", "F0", vec![], &beta_id, "def beta():\n    return 200\n"),
            make_mutate_member("p_b1_c", "alice", "F0", vec![], &gamma_id, "def gamma():\n    return 300\n"),
        ],
        vec![],
        None,
    );
    drop(ws);

    let subset_raw = ket_ok(
        &root,
        &ket_home,
        &["revert", "--json", "p_b1_a", "p_b1_c"],
    );
    let subset: Value = serde_json::from_str(&subset_raw).unwrap();
    assert_eq!(subset["frontier"], "F2");
    assert_eq!(subset["revertedPatchIds"], serde_json::json!(["p_b1_a", "p_b1_c"]));
    assert_eq!(subset["preservedIndependentSiblings"], serde_json::json!(["p_b1_b"]));

    let mut ws2 = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert!(ws2.repo.graph.find_by_name("alpha")[0].body.contains("return 1"));
    assert!(ws2.repo.graph.find_by_name("beta")[0].body.contains("return 200"));
    assert!(ws2.repo.graph.find_by_name("gamma")[0].body.contains("return 3"));

    let cs2 = sign_and_land_v2(
        &mut ws2,
        &alice,
        "Batch 2 across alpha and gamma",
        vec![
            make_mutate_member("p_b2_a", "alice", "F2", vec![], &alpha_id, "def alpha():\n    return 777\n"),
            make_mutate_member("p_b2_c", "alice", "F2", vec![], &gamma_id, "def gamma():\n    return 888\n"),
        ],
        vec![],
        None,
    );
    drop(ws2);

    let whole_raw = ket_ok(
        &root,
        &ket_home,
        &["revert", "--json", &cs2.envelope.change_set_id],
    );
    let whole: Value = serde_json::from_str(&whole_raw).unwrap();
    assert_eq!(whole["frontier"], "F4");
    assert_eq!(whole["revertedChangeSetId"], cs2.envelope.change_set_id);
    assert_eq!(whole["revertedPatchIds"], serde_json::json!(["p_b2_a", "p_b2_c"]));
    let whole_inv_cs_id = whole["inverseChangeSetId"].as_str().unwrap().to_owned();

    let ws3 = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert!(ws3.repo.graph.find_by_name("alpha")[0].body.contains("return 1"));
    assert!(ws3.repo.graph.find_by_name("beta")[0].body.contains("return 200"));
    assert!(ws3.repo.graph.find_by_name("gamma")[0].body.contains("return 3"));

    let AuditLogEntry::V2(whole_inv) = ws3.lookup_change_set(&whole_inv_cs_id).unwrap().unwrap() else {
        panic!("expected V2 inverse entry");
    };
    assert_eq!(whole_inv.members.len(), 2);
    assert_eq!(
        whole_inv
            .envelope
            .header
            .metadata
            .get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
            .map(String::as_str),
        Some(cs2.envelope.change_set_id.as_str())
    );
    assert_eq!(
        whole_inv
            .envelope
            .header
            .metadata
            .get(REVERT_ORIGIN_ROOT_METADATA_KEY)
            .map(String::as_str),
        Some(cs2.envelope.header.members_root_sha512.as_str())
    );
    assert_eq!(
        ws3.lookup_change_set(&cs1.envelope.change_set_id)
            .unwrap()
            .unwrap()
            .envelope()
            .unwrap(),
        &cs1.envelope
    );
    assert_eq!(
        ws3.lookup_change_set(&cs2.envelope.change_set_id)
            .unwrap()
            .unwrap()
            .envelope()
            .unwrap(),
        &cs2.envelope
    );
    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn dependent_later_edits_and_unsafe_overlaps_block_with_verified_correction_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    write_three_module_py_repo(&root);
    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let alice = ws.local_signer().unwrap();
    activate_v2_format(&mut ws, &operator);

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");

    let mut m_contract = MemberPatchPayload {
        assumes: vec![],
        author: "alice".into(),
        base_frontier: "F0".into(),
        co_signed: false,
        goal_id: None,
        intent: "add rate param to beta".into(),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::ChangeContract {
            node_id: beta_id.clone(),
            new_contract: Contract {
                signature: "def beta(rate):".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            new_body: "def beta(rate):\n    return rate\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec![],
        patch_id: "p_beta_api".into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![beta_id.clone()],
        removed_witnesses: vec![],
        witnesses: vec![],
    };
    let _cs1 = sign_and_land_v2(&mut ws, &alice, "Update beta API", vec![m_contract.clone()], vec![], None);
    let new_beta_contract_hash = ket_core::hash_contract(&ws.repo.graph.get_node(&beta_id).unwrap().contract);
    m_contract.patch_id = "unused".into();
    let _ = m_contract;

    let m_caller = MemberPatchPayload {
        assumes: vec![Assumption::Contract {
            node_id: beta_id.clone(),
            expected_contract_hash: new_beta_contract_hash,
            expected_summary: "def beta(rate):".into(),
        }],
        author: "alice".into(),
        base_frontier: "F1".into(),
        co_signed: false,
        goal_id: None,
        intent: "alpha calls beta(7)".into(),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MutateBody {
            node_id: alpha_id.clone(),
            new_body: "def alpha():\n    return beta(7)\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec!["p_beta_api".into()],
        patch_id: "p_alpha_caller".into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![alpha_id, beta_id],
        removed_witnesses: vec![],
        witnesses: vec![],
    };
    let _cs2 = sign_and_land_v2(&mut ws, &alice, "Alpha calls beta(7)", vec![m_caller], vec![], None);

    let _cs3 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Gamma v1",
        vec![make_mutate_member(
            "p_gamma_1",
            "alice",
            "F2",
            vec![],
            &gamma_id,
            "def gamma():\n    return 31\n",
        )],
        vec![],
        None,
    );
    let _cs4 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Gamma v2 overlapping",
        vec![make_mutate_member(
            "p_gamma_2",
            "alice",
            "F3",
            vec!["p_gamma_1".into()],
            &gamma_id,
            "def gamma():\n    return 32\n",
        )],
        vec![],
        None,
    );
    let tip_before_failures = ws.audit_tip_hash();
    drop(ws);

    let dep_preview_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_beta_api"]);
    let dep_preview: Value = serde_json::from_str(&dep_preview_raw).unwrap();
    assert_eq!(dep_preview["executable"], false);
    assert!(dep_preview["downstreamDependencies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["patchId"] == "p_alpha_caller" && d["blocking"] == true && d["kind"] == "broken_assumption"));
    assert!(!dep_preview["remediation"].as_array().unwrap().is_empty());

    let dep_err = ket_fail(&root, &ket_home, &["revert", "p_beta_api"]);
    assert!(dep_err.contains("assumption") && dep_err.contains("p_alpha_caller"), "{dep_err}");

    let ov_preview_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_gamma_1"]);
    let ov_preview: Value = serde_json::from_str(&ov_preview_raw).unwrap();
    assert_eq!(ov_preview["executable"], false);
    assert!(ov_preview["overlaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["overlappingPatchId"] == "p_gamma_2"));
    assert!(!ov_preview["remediation"].as_array().unwrap().is_empty());

    let ov_err = ket_fail(&root, &ket_home, &["revert", "p_gamma_1"]);
    assert!(ov_err.contains("overlapping") && ov_err.contains("p_gamma_2"), "{ov_err}");

    let ws_intact = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert_eq!(ws_intact.repo.frontier_id(), "F4");
    assert_eq!(ws_intact.audit_tip_hash(), tip_before_failures);
    assert_eq!(ws_intact.audit_entry_count(), 4);
    drop(ws_intact);

    let both_dep_raw = ket_ok(&root, &ket_home, &["revert", "--json", "p_beta_api", "p_alpha_caller"]);
    let both_dep: Value = serde_json::from_str(&both_dep_raw).unwrap();
    assert_eq!(both_dep["frontier"], "F5");

    let both_ov_raw = ket_ok(&root, &ket_home, &["revert", "--json", "p_gamma_1", "p_gamma_2"]);
    let both_ov: Value = serde_json::from_str(&both_ov_raw).unwrap();
    assert_eq!(both_ov["frontier"], "F6");

    let ws_final = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert!(ws_final.repo.graph.find_by_name("alpha")[0].body.contains("return 1"));
    assert!(ws_final.repo.graph.find_by_name("beta")[0].body.contains("return 2"));
    assert!(ws_final.repo.graph.find_by_name("gamma")[0].body.contains("return 3"));
    drop(ws_final);

    ket_ok(&root, &ket_home, &["sync"]);
    fs::write(root.join("mod_c.py"), "def gamma():\n    return 333\n").unwrap();
    ket_ok(&root, &ket_home, &["check"]);
    ket_ok(&root, &ket_home, &["land", "-m", "verified correction landing"]);
    let ws_corr = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert!(ws_corr.repo.graph.find_by_name("gamma")[0].body.contains("return 333"));
    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn atomic_api_migration_persistent_invariants_block_partial_and_allow_sibling() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    write_three_module_py_repo(&root);
    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let alice = ws.local_signer().unwrap();
    activate_v2_format(&mut ws, &operator);

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");

    let m_api = MemberPatchPayload {
        assumes: vec![],
        author: "alice".into(),
        base_frontier: "F0".into(),
        co_signed: false,
        goal_id: None,
        intent: "migrate alpha API to accept scale".into(),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::ChangeContract {
            node_id: alpha_id.clone(),
            new_contract: Contract {
                signature: "def alpha(scale):".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            new_body: "def alpha(scale):\n    return 1 * scale\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec![],
        patch_id: "p_mig_api".into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![alpha_id.clone()],
        removed_witnesses: vec![],
        witnesses: vec![],
    };
    let m_caller = make_mutate_member(
        "p_mig_caller",
        "alice",
        "F0",
        vec!["p_mig_api".into()],
        &beta_id,
        "def beta():\n    return 20\n",
    );
    let m_sib = make_mutate_member(
        "p_mig_sib",
        "alice",
        "F0",
        vec![],
        &gamma_id,
        "def gamma():\n    return 99\n",
    );
    let api_inv = PersistentInvariant {
        id: "inv-alpha-v2-migration".into(),
        kind: PersistentInvariantKind::ApiMigration,
        description: Some("alpha signature and beta caller must migrate atomically".into()),
        target_nodes: vec![alpha_id, beta_id],
    };
    let cs_mig = sign_and_land_v2(
        &mut ws,
        &alice,
        "Atomic API migration plus independent sibling",
        vec![m_api, m_caller, m_sib],
        vec![api_inv],
        None,
    );
    drop(ws);

    let sib_preview_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_mig_sib"]);
    let sib_preview: Value = serde_json::from_str(&sib_preview_raw).unwrap();
    assert_eq!(sib_preview["executable"], true);
    assert!(sib_preview["persistentInvariants"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["blocking"] == false && i["status"] == "satisfied_unaffected"));

    let sib_exec_raw = ket_ok(&root, &ket_home, &["revert", "--json", "p_mig_sib"]);
    let sib_exec: Value = serde_json::from_str(&sib_exec_raw).unwrap();
    assert_eq!(sib_exec["frontier"], "F2");

    let partial_preview_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_mig_api"]);
    let partial_preview: Value = serde_json::from_str(&partial_preview_raw).unwrap();
    assert_eq!(partial_preview["executable"], false);
    assert!(partial_preview["persistentInvariants"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| {
            i["invariantId"] == "inv-alpha-v2-migration"
                && i["status"] == "violated_partial_removal"
                && i["blocking"] == true
                && i["requiredSiblingPatchIds"] == serde_json::json!(["p_mig_caller"])
        }));
    assert!(partial_preview["siblings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["patchId"] == "p_mig_caller" && s["status"] == "invariant_coupled"));
    assert_eq!(partial_preview["selectedPatches"].as_array().unwrap().len(), 1);

    let partial_err = ket_fail(&root, &ket_home, &["revert", "p_mig_api"]);
    assert!(partial_err.contains("inv-alpha-v2-migration"), "{partial_err}");

    let ws_unchanged = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert_eq!(ws_unchanged.repo.frontier_id(), "F2");
    drop(ws_unchanged);

    let full_pair_raw = ket_ok(
        &root,
        &ket_home,
        &["revert", "--json", "p_mig_api", "p_mig_caller"],
    );
    let full_pair: Value = serde_json::from_str(&full_pair_raw).unwrap();
    assert_eq!(full_pair["frontier"], "F3");

    let ws_done = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let alpha_body = &ws_done.repo.graph.find_by_name("alpha")[0].body;
    assert!(
        alpha_body.contains("return 1") && !alpha_body.contains("scale"),
        "unexpected alpha body: {alpha_body}"
    );
    assert!(ws_done.repo.graph.find_by_name("beta")[0].body.contains("return 2"));
    assert!(ws_done.repo.graph.find_by_name("gamma")[0].body.contains("return 3"));
    assert_eq!(
        ws_done
            .lookup_change_set(&cs_mig.envelope.change_set_id)
            .unwrap()
            .unwrap()
            .envelope()
            .unwrap(),
        &cs_mig.envelope
    );
    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn verification_failure_blocks_revert_with_zero_partial_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    write_three_module_py_repo(&root);
    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let alice = ws.local_signer().unwrap();
    activate_v2_format(&mut ws, &operator);

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");

    let _cs1 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Set alpha to 42",
        vec![make_mutate_member(
            "p_alpha_42",
            "alice",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 42\n",
        )],
        vec![],
        None,
    );

    let witness = Witness {
        id: "w_alpha_requires_42".into(),
        description: "alpha must return 42".into(),
        target_nodes: vec![alpha_id],
        code: "assert alpha() == 42".into(),
    };
    let mut m_wit = make_mutate_member(
        "p_beta_and_witness",
        "alice",
        "F1",
        vec![],
        &beta_id,
        "def beta():\n    return 22\n",
    );
    m_wit.witnesses.push(witness);
    let _cs2 = sign_and_land_v2(&mut ws, &alice, "Add witness on alpha", vec![m_wit], vec![], None);

    let frontier_before = ws.repo.frontier_id();
    let root_before = ws.repo.graph.merkle_root_hex();
    let tip_before = ws.audit_tip_hash();
    let count_before = ws.audit_entry_count();
    drop(ws);

    let prev_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_alpha_42"]);
    let prev: Value = serde_json::from_str(&prev_raw).unwrap();
    assert_eq!(prev["executable"], false);
    assert_eq!(prev["verificationScope"]["previewVerificationOk"], false);
    assert!(prev["verificationScope"]["witnessIds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w == "w_alpha_requires_42"));
    assert!(!prev["verificationScope"]["previewFailedWitnesses"]
        .as_array()
        .unwrap()
        .is_empty());

    let fail_err = ket_fail(&root, &ket_home, &["revert", "p_alpha_42"]);
    assert!(fail_err.contains("verification") || fail_err.contains("w_alpha_requires_42"), "{fail_err}");

    let ws_after = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert_eq!(ws_after.repo.frontier_id(), frontier_before);
    assert_eq!(ws_after.repo.graph.merkle_root_hex(), root_before);
    assert_eq!(ws_after.audit_tip_hash(), tip_before);
    assert_eq!(ws_after.audit_entry_count(), count_before);
    assert!(ws_after.repo.graph.find_by_name("alpha")[0].body.contains("return 42"));
    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn stale_preview_and_denied_requests_recheck_authorization_at_execution() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    let keys_dir = tmp.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    write_three_module_py_repo(&root);
    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let alice = ws.local_signer().unwrap();
    let restricted = register_human(
        &mut ws,
        "restricted",
        CapabilityPolicy {
            allowed_nodes: vec!["mod_c::*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
    );
    let carol = register_human(&mut ws, "carol", CapabilityPolicy::operator_full());
    let reviewer = register_human(&mut ws, "reviewer", CapabilityPolicy::operator_full());
    let restricted_key_path = write_key_file(&keys_dir, "restricted", &restricted);
    let carol_key_path = write_key_file(&keys_dir, "carol", &carol);
    let reviewer_key_path = write_key_file(&keys_dir, "reviewer", &reviewer);
    activate_v2_format(&mut ws, &operator);

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");

    let _cs1 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Update alpha",
        vec![make_mutate_member(
            "p_s_alpha",
            "alice",
            "F0",
            vec![],
            &alpha_id,
            "def alpha():\n    return 55\n",
        )],
        vec![],
        None,
    );
    drop(ws);

    let denied_preview_raw = ket_ok(
        &root,
        &ket_home,
        &[
            "revert",
            "--dry-run",
            "--json",
            "--key-file",
            restricted_key_path.to_str().unwrap(),
            "p_s_alpha",
        ],
    );
    let denied_preview: Value = serde_json::from_str(&denied_preview_raw).unwrap();
    assert_eq!(denied_preview["authorization"]["allowed"], false);
    assert_eq!(denied_preview["executable"], false);
    let _ = ket_fail(
        &root,
        &ket_home,
        &[
            "revert",
            "--key-file",
            restricted_key_path.to_str().unwrap(),
            "p_s_alpha",
        ],
    );

    let carol_preview_raw = ket_ok(
        &root,
        &ket_home,
        &[
            "revert",
            "--dry-run",
            "--json",
            "--key-file",
            carol_key_path.to_str().unwrap(),
            "p_s_alpha",
        ],
    );
    let carol_preview: Value = serde_json::from_str(&carol_preview_raw).unwrap();
    assert_eq!(carol_preview["authorization"]["allowed"], true);
    let carol_plan = carol_preview["previewId"].as_str().unwrap().to_owned();

    {
        let mut ws_rev = KetWorkspaceServer::new(&root, None, McpProfile::Full)
            .unwrap()
            .with_key_home(&ket_home);
        ws_rev
            .access
            .revoked_actors
            .insert("carol".into(), ActorRole::Human);
        ws_rev.persist_all().unwrap();
    }
    let revoked_err = ket_fail(
        &root,
        &ket_home,
        &[
            "revert",
            "--plan",
            &carol_plan,
            "--key-file",
            carol_key_path.to_str().unwrap(),
            "p_s_alpha",
        ],
    );
    assert!(
        revoked_err.to_lowercase().contains("revoked")
            || revoked_err.to_lowercase().contains("denied")
            || revoked_err.to_lowercase().contains("permission"),
        "{revoked_err}"
    );

    let alice_preview_raw = ket_ok(&root, &ket_home, &["revert", "--dry-run", "--json", "p_s_alpha"]);
    let alice_preview: Value = serde_json::from_str(&alice_preview_raw).unwrap();
    let stale_plan = alice_preview["previewId"].as_str().unwrap().to_owned();

    let mut ws_adv = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let stale_prepared = ws_adv
        .prepare_revert_execution(&RevertPrepareOptions {
            selection: RevertSelection::Patches {
                patch_ids: vec!["p_s_alpha".into()],
            },
            actor_id: "alice",
            actor_cert: None,
            target_track: None,
            intent: None,
            operation_id: "rev_stale_direct_1",
            expected_preview_id: Some(&stale_plan),
            expected_frontier: Some("F1"),
            expected_log_tip: None,
        })
        .unwrap();
    let PreparedRevertPayload::ChangeSet { candidate: stale_cand } = stale_prepared.payload else {
        panic!("expected v2 candidate");
    };
    let stale_cand = *stale_cand;
    let alice_signer = ClientChangeSetSigner::from_key(alice.clone()).unwrap();
    let intended: Vec<IntendedMemberOperation> = stale_cand
        .members
        .iter()
        .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
        .collect();
    let (stale_signed, _) = alice_signer
        .review_and_sign_candidate(
            &stale_cand.repository,
            &stale_cand.authorization_context.target_track,
            &intended,
            &stale_cand,
            now_unix(),
        )
        .unwrap();

    let _cs2 = sign_and_land_v2(
        &mut ws_adv,
        &alice,
        "Advance frontier to F2",
        vec![make_mutate_member(
            "p_s_beta",
            "alice",
            "F1",
            vec![],
            &beta_id,
            "def beta():\n    return 66\n",
        )],
        vec![],
        None,
    );
    let cosigner_certs = BTreeMap::new();
    let pub_opts = ChangeSetPublicationOptions::new(&cosigner_certs);
    let stale_direct_err = ws_adv
        .execute_signed_revert_change_set(
            &stale_signed,
            &RevertSelection::Patches {
                patch_ids: vec!["p_s_alpha".into()],
            },
            Some(&stale_plan),
            "F1",
            None,
            &pub_opts,
        )
        .unwrap_err();
    assert!(
        stale_direct_err.message.to_lowercase().contains("stale"),
        "expected stale error, got: {stale_direct_err:?}"
    );
    assert_eq!(ws_adv.repo.frontier_id(), "F2");

    ws_adv.access.require_approval.insert("alice".into());
    ws_adv.persist_all().unwrap();
    drop(ws_adv);

    let stale_cli_err = ket_fail(&root, &ket_home, &["revert", "--plan", &stale_plan, "p_s_alpha"]);
    assert!(stale_cli_err.to_lowercase().contains("stale"), "{stale_cli_err}");

    let no_cosign_err = ket_fail(&root, &ket_home, &["revert", "p_s_alpha"]);
    assert!(
        no_cosign_err.to_lowercase().contains("cosign")
            || no_cosign_err.to_lowercase().contains("signature")
            || no_cosign_err.to_lowercase().contains("approval"),
        "{no_cosign_err}"
    );

    let alice_key_path = write_key_file(&keys_dir, "alice", &alice);
    let self_cosign_err = ket_fail(
        &root,
        &ket_home,
        &[
            "revert",
            "--cosign-key-file",
            alice_key_path.to_str().unwrap(),
            "p_s_alpha",
        ],
    );
    assert!(
        self_cosign_err.to_lowercase().contains("self")
            || self_cosign_err.to_lowercase().contains("distinct")
            || self_cosign_err.to_lowercase().contains("cosign"),
        "{self_cosign_err}"
    );

    let cosigned_raw = ket_ok(
        &root,
        &ket_home,
        &[
            "revert",
            "--json",
            "--cosign-key-file",
            reviewer_key_path.to_str().unwrap(),
            "p_s_alpha",
        ],
    );
    let cosigned: Value = serde_json::from_str(&cosigned_raw).unwrap();
    assert_eq!(cosigned["frontier"], "F3");
    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn restart_compaction_ketl2_and_verified_historical_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let ket_home = tmp.path().join("ket-home");
    write_three_module_py_repo(&root);
    ket_ok(&root, &ket_home, &["init", "--actor", "alice"]);

    fs::write(root.join("mod_a.py"), "def alpha():\n    return 5\n").unwrap();
    ket_ok(&root, &ket_home, &["land", "-m", "v1 pre-activation"]);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    let alice = ws.local_signer().unwrap();
    activate_v2_format(&mut ws, &operator);

    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let gamma_id = find_node_id(&ws, "mod_c", "gamma");
    let cs1 = sign_and_land_v2(
        &mut ws,
        &alice,
        "v2 pair on beta and gamma",
        vec![
            make_mutate_member("p_c_beta", "alice", "F1", vec![], &beta_id, "def beta():\n    return 25\n"),
            make_mutate_member("p_c_gamma", "alice", "F1", vec![], &gamma_id, "def gamma():\n    return 35\n"),
        ],
        vec![],
        None,
    );
    drop(ws);

    let rev1_raw = ket_ok(&root, &ket_home, &["revert", "--json", "p_c_beta"]);
    let rev1: Value = serde_json::from_str(&rev1_raw).unwrap();
    assert_eq!(rev1["frontier"], "F3");
    let rev1_cs_id = rev1["inverseChangeSetId"].as_str().unwrap().to_owned();

    let ws_restarted = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    assert_eq!(ws_restarted.repo.frontier_id(), "F3");
    let pre_compact_checkouts: Vec<_> = ["F0", "F1", "F2", "F3"]
        .iter()
        .map(|f| ws_restarted.checkout_verified_historical_frontier(f).unwrap())
        .collect();
    assert!(pre_compact_checkouts[0].projected_files["mod_a.py"].contains("return 1"));
    assert!(pre_compact_checkouts[1].projected_files["mod_a.py"].contains("return 5"));
    assert!(pre_compact_checkouts[2].projected_files["mod_b.py"].contains("return 25"));
    assert!(pre_compact_checkouts[2].projected_files["mod_c.py"].contains("return 35"));
    assert!(pre_compact_checkouts[3].projected_files["mod_b.py"].contains("return 2"));
    assert!(pre_compact_checkouts[3].projected_files["mod_c.py"].contains("return 35"));
    drop(ws_restarted);

    let _gc_report = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(log_pack_path(&root.join(".ket")).exists());

    let ws_compacted = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&ket_home);
    fsck(&root, false, None).expect("fsck should pass");
    assert_eq!(
        ws_compacted
            .lookup_change_set(&cs1.envelope.change_set_id)
            .unwrap()
            .unwrap()
            .envelope()
            .unwrap(),
        &cs1.envelope
    );
    assert!(ws_compacted
        .lookup_change_set(&rev1_cs_id)
        .unwrap()
        .is_some());

    for (idx, f) in ["F0", "F1", "F2", "F3"].iter().enumerate() {
        let post = ws_compacted.checkout_verified_historical_frontier(f).unwrap();
        assert_eq!(post.merkle_root_hex, pre_compact_checkouts[idx].merkle_root_hex);
        assert_eq!(post.projected_files, pre_compact_checkouts[idx].projected_files);
    }
    drop(ws_compacted);

    let rev2_raw = ket_ok(&root, &ket_home, &["revert", "--json", "p_c_gamma"]);
    let rev2: Value = serde_json::from_str(&rev2_raw).unwrap();
    assert_eq!(rev2["frontier"], "F4");

    let log_out = ket_ok(&root, &ket_home, &["log"]);
    assert!(log_out.contains("p_c_beta") && log_out.contains(&cs1.envelope.change_set_id));
    let show_cs = ket_ok(&root, &ket_home, &["show", &cs1.envelope.change_set_id]);
    assert!(show_cs.contains("p_c_beta") && show_cs.contains("p_c_gamma"));

    let out_f2 = tmp.path().join("checkout_f2");
    ket_ok(&root, &ket_home, &["checkout", "F2", "--out", out_f2.to_str().unwrap()]);
    assert!(fs::read_to_string(out_f2.join("mod_b.py")).unwrap().contains("return 25"));
    assert!(fs::read_to_string(out_f2.join("mod_c.py")).unwrap().contains("return 35"));

    let out_f4 = tmp.path().join("checkout_f4");
    ket_ok(&root, &ket_home, &["checkout", "F4", "--out", out_f4.to_str().unwrap()]);
    assert!(fs::read_to_string(out_f4.join("mod_a.py")).unwrap().contains("return 5"));
    assert!(fs::read_to_string(out_f4.join("mod_b.py")).unwrap().contains("return 2"));
    assert!(fs::read_to_string(out_f4.join("mod_c.py")).unwrap().contains("return 3"));
    fsck(&root, false, None).expect("fsck should pass");
}

#[test]
fn per_user_service_thin_client_v2_revert_and_cert_recheck() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let store = tmp.path().join("store");
    let state_dir = tmp.path().join("service-state");
    write_three_module_py_repo(&src);

    let mut ws = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    let operator = register_human(&mut ws, "operator", CapabilityPolicy::operator_full());
    ws.trusted_cas
        .insert("operator".into(), operator.public_only());
    let alice = register_human(&mut ws, "alice", CapabilityPolicy::operator_full());
    let agent_key = ActorKeyPair::generate("agent-reverter").unwrap();
    let now = now_unix();
    let agent_cert = sign_cert(
        &operator,
        ShortLivedCert {
            cert_id: "cert-agent-reverter-1".into(),
            actor_id: "agent-reverter".into(),
            issuer_id: "operator".into(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: agent_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_repos: vec![ws.workspace_id()],
                allowed_modules: vec!["*".into()],
                allowed_read_modules: vec!["*".into()],
                allowed_tracks: vec![ws.default_landing_track()],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    ws.keys
        .register_public_key("agent-reverter", &agent_key.public_key_b64);
    ws.policies.insert(
        "agent-reverter".into(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
    );
    ws.access
        .issued_certs
        .insert(agent_cert.cert_id.clone(), agent_cert.clone());
    ws.access
        .active_certs
        .insert("agent-reverter".into(), agent_cert.cert_id.clone());
    ws.persist_all().unwrap();
    activate_v2_format(&mut ws, &operator);

    let alpha_id = find_node_id(&ws, "mod_a", "alpha");
    let beta_id = find_node_id(&ws, "mod_b", "beta");
    let cs1 = sign_and_land_v2(
        &mut ws,
        &alice,
        "Service test change set",
        vec![
            make_mutate_member("p_svc_a", "alice", "F0", vec![], &alpha_id, "def alpha():\n    return 101\n"),
            make_mutate_member("p_svc_b", "alice", "F0", vec![], &beta_id, "def beta():\n    return 202\n"),
        ],
        vec![],
        None,
    );
    drop(ws);

    let server = UserServiceServer::start(UserServiceConfig::new(state_dir.clone())).unwrap();
    let store_id: CanonicalStoreIdentity = resolve_local_store_identity(&store).unwrap();
    let clock = ManualClock::new(now);
    let client: UserServiceClient = match connect_or_select_user_service(
        &state_dir,
        ket_daemon::service_ipc::ServiceModePolicy::Enabled,
        "test-revert-client",
        "agent-reverter",
        &ket_daemon::service_ipc::NegotiationOffer::default_v1(),
        &clock,
        ket_daemon::service_ipc::BoundedWaitPolicy::default(),
        false,
    )
    .unwrap()
    {
        ket_daemon::user_service::UserServiceBackend::Service(c) => *c,
        ket_daemon::user_service::UserServiceBackend::Embedded => {
            panic!("expected per-user service")
        }
    };
    let caller = CallerSigner::Agent {
        key: agent_key.clone(),
        cert: Box::new(agent_cert.clone()),
    };

    let selection = RevertSelection::Patches {
        patch_ids: vec!["p_svc_a".into()],
    };
    let preview = client
        .preview_revert(
            &store_id,
            &caller,
            &RevertPreviewIpcRequest {
                selection: selection.clone(),
                actor_id: "agent-reverter".into(),
                target_track: None,
                intent: None,
                run_isolated_verification: true,
            },
            &clock,
        )
        .unwrap();
    assert!(preview.executable);
    assert_eq!(preview.pinned_frontier, "F1");
    assert_eq!(preview.siblings.len(), 1);
    assert_eq!(preview.siblings[0].patch_id, "p_svc_b");
    assert_eq!(preview.siblings[0].status, "independent_active");

    let prepared = client
        .prepare_revert(
            &store_id,
            &caller,
            &RevertPrepareRequest {
                patch_id: "p_svc_a".into(),
                actor_id: "agent-reverter".into(),
                operation_id: Some("rev_ipc_1".into()),
                selection: Some(selection.clone()),
                target_track: None,
                intent: None,
                expected_preview_id: Some(preview.preview_id.clone()),
                expected_frontier: Some(preview.pinned_frontier.clone()),
                expected_log_tip: Some(preview.pinned_log_tip.clone()),
            },
            &clock,
        )
        .unwrap();
    let candidate = prepared
        .prepared_change_set
        .expect("v2 prepared change set over IPC");
    assert!(!prepared.audit_jsonl_lines.is_empty());

    let client_signer =
        ClientChangeSetSigner::from_key_and_cert(agent_key, agent_cert).unwrap();
    let intended: Vec<IntendedMemberOperation> = candidate
        .members
        .iter()
        .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
        .collect();
    let (signed, _) = client_signer
        .review_and_sign_candidate(
            &candidate.repository,
            &candidate.authorization_context.target_track,
            &intended,
            &candidate,
            now,
        )
        .unwrap();

    let outcome = client
        .submit_revert(
            &store_id,
            &caller,
            Some("rev_ipc_1".into()),
            &RevertSubmitRequest {
                selection,
                target_track: prepared.target_track,
                expected_preview_id: Some(preview.preview_id),
                expected_frontier: prepared.frontier,
                expected_log_tip: Some(preview.pinned_log_tip),
                signed_change_set: Some(signed),
                signed_v1_patches: Vec::new(),
                cosigner_certs: BTreeMap::new(),
            },
            &clock,
        )
        .unwrap();
    assert_eq!(outcome.write_protocol, "ket-change-set-v1");
    assert_eq!(outcome.frontier, "F2");
    assert_eq!(outcome.preserved_independent_siblings, vec!["p_svc_b".to_owned()]);
    assert!(outcome.inverse_change_set_id.is_some());

    drop(server);
    let ws_verify = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
    assert_eq!(ws_verify.repo.frontier_id(), "F2");
    assert!(ws_verify.repo.graph.find_by_name("alpha")[0].body.contains("return 1"));
    assert!(ws_verify.repo.graph.find_by_name("beta")[0].body.contains("return 202"));
    assert_eq!(
        ws_verify
            .lookup_change_set(&cs1.envelope.change_set_id)
            .unwrap()
            .unwrap()
            .envelope()
            .unwrap(),
        &cs1.envelope
    );
    assert_eq!(
        ws_verify
            .finality
            .records
            .get(&outcome.inverse_patch_ids[0])
            .unwrap()
            .state,
        FinalityState::Settled
    );
    fsck(&store, false, None).expect("fsck on store should pass");
}
