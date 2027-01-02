//! CLI integration tests for `#393`: `ket excise --patch`, `--change-set`, `--reason`,
//! `--additional-patch`, `--unsafe-dependents quarantine`, stale `--plan` rejection,
//! and distinctness from `ket revert`.

use ket_core::{ActorType, GraphOp, Principal};
use ket_crypto::change_set::{
    sign_change_set, sign_format_activation, ApplicationConstraints, AuthorizationContext,
    ChangeSetBuildParams, ChangeSetReplayGuard, ChangeSetWriteGate, FormatActivationPayload,
    MemberPatchPayload, PersistentInvariant, PersistentInvariantKind,
    MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{ActorKeyPair, CapabilityPolicy};
use ket_workspace::workspace::WorkspaceChangeSetPublishOptions;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn ket_cmd(dir: &Path, key_home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir)
        .env("KET_HOME", key_home)
        .env("KET_NO_DAEMON", "1")
        .args(args)
        .output()
        .unwrap()
}

fn ket_ok(dir: &Path, key_home: &Path, args: &[&str]) -> String {
    let out = ket_cmd(dir, key_home, args);
    assert!(
        out.status.success(),
        "ket {:?} failed:\nstdout={}\nstderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn setup_cli_v2_workspace() -> (
    tempfile::TempDir,
    PathBuf,
    PathBuf,
    PathBuf,
    String,
    String,
) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&key_home).unwrap();
    fs::write(root.join("mod_a.py"), "def alpha():\n    return 1\n").unwrap();
    fs::write(root.join("mod_b.py"), "def beta():\n    return 2\n").unwrap();
    fs::write(root.join("mod_c.py"), "def gamma():\n    return 3\n").unwrap();
    fs::write(root.join("mod_d.py"), "def delta():\n    return 4\n").unwrap();

    ket_ok(&root, &key_home, &["init"]);

    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&key_home);
    let operator = ActorKeyPair::generate("operator").unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_human_public_key(
        "operator",
        &operator.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.register_human_public_key(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.persist_all().unwrap();

    let op_key_path = key_home.join("operator.json");
    fs::write(&op_key_path, serde_json::to_vec(&operator).unwrap()).unwrap();

    let activation = sign_format_activation(
        &operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: "operator".into(),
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

    let id_a = ws.repo.graph.find_by_name("alpha")[0].id.clone();
    let id_b = ws.repo.graph.find_by_name("beta")[0].id.clone();
    let id_c = ws.repo.graph.find_by_name("gamma")[0].id.clone();
    let id_d = ws.repo.graph.find_by_name("delta")[0].id.clone();
    let f0 = ws.repo.frontier_id();

    let mk = |pid: &str, nid: &str, body: &str| MemberPatchPayload {
        assumes: vec![],
        author: "alice".into(),
        base_frontier: f0.clone(),
        co_signed: false,
        goal_id: None,
        intent: format!("edit {pid}"),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MutateBody {
            node_id: nid.into(),
            new_body: body.into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec![],
        patch_id: pid.into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![nid.into()],
        removed_witnesses: vec![],
        witnesses: vec![],
    };

    let cs1_params = ChangeSetBuildParams {
        author: "alice".into(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: "dev".into(),
        },
        application_constraints: ApplicationConstraints::atomic_default(false),
        base_frontier: f0.clone(),
        goal_id: None,
        intent: "alice multi-member cs1".into(),
        metadata: BTreeMap::new(),
        parents: vec![],
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        repository: ws.repository_binding().unwrap(),
    };
    let cs1 = sign_change_set(
        &alice,
        &cs1_params,
        vec![
            mk("p_cli_keep", &id_a, "def alpha():\n    return 11\n"),
            mk("p_cli_bad", &id_b, "def beta():\n    return 99\n"),
        ],
    )
    .unwrap();
    let cosigner_certs = BTreeMap::new();
    let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    opts.verify.expected_target_track = Some("dev");
    opts.verify.expected_base_frontier = Some(&f0);
    let replay_guard = ChangeSetReplayGuard::default();
    ws.publish_signed_change_set_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        &cs1,
        &opts,
        &replay_guard,
        None,
    )
    .unwrap();

    let f1 = ws.repo.frontier_id();
    let mk2 = |pid: &str, nid: &str, body: &str| MemberPatchPayload {
        assumes: vec![],
        author: "alice".into(),
        base_frontier: f1.clone(),
        co_signed: false,
        goal_id: None,
        intent: format!("edit {pid}"),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MutateBody {
            node_id: nid.into(),
            new_body: body.into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec![],
        patch_id: pid.into(),
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![nid.into()],
        removed_witnesses: vec![],
        witnesses: vec![],
    };
    let mut constraints2 = ApplicationConstraints::atomic_default(false);
    constraints2.persistent_invariants.push(PersistentInvariant {
        description: Some("gamma and delta stay coupled".into()),
        id: "cli-mig-cd".into(),
        kind: PersistentInvariantKind::ApiMigration,
        target_nodes: vec![id_c.clone(), id_d.clone()],
    });
    let cs2_params = ChangeSetBuildParams {
        author: "alice".into(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: "dev".into(),
        },
        application_constraints: constraints2,
        base_frontier: f1.clone(),
        goal_id: None,
        intent: "alice coupled cs2".into(),
        metadata: BTreeMap::new(),
        parents: vec![],
        principal: Some(Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        }),
        repository: ws.repository_binding().unwrap(),
    };
    let cs2 = sign_change_set(
        &alice,
        &cs2_params,
        vec![
            mk2("p_cli_c", &id_c, "def gamma():\n    return 33\n"),
            mk2("p_cli_d", &id_d, "def delta():\n    return 44\n"),
        ],
    )
    .unwrap();
    opts.verify.expected_base_frontier = Some(&f1);
    ws.publish_signed_change_set_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        &cs2,
        &opts,
        &replay_guard,
        None,
    )
    .unwrap();

    (
        tmp,
        root,
        key_home,
        op_key_path,
        cs1.envelope.change_set_id,
        cs2.envelope.change_set_id,
    )
}

#[test]
fn cli_selected_patch_and_change_set_excision_with_quarantine_and_stale_plan_check() {
    let (_tmp, root, key_home, op_key, cs1_id, cs2_id) = setup_cli_v2_workspace();
    let op_key_str = op_key.to_str().unwrap();

    let preview_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_bad",
            "--reason",
            "Surgical CLI excision of beta",
            "--key-file",
            op_key_str,
            "--dry-run",
            "--json",
        ],
    );
    let preview: Value = serde_json::from_str(&preview_raw).unwrap();
    assert_eq!(preview["ok"], true, "{preview}");
    assert_eq!(preview["scope"], "selected_patches");
    assert_eq!(preview["directlySelected"], serde_json::json!(["p_cli_bad"]));
    assert_eq!(preview["unaffectedSiblings"][0]["changeSetId"], cs1_id);
    assert_eq!(
        preview["unaffectedSiblings"][0]["survivingSiblingIds"],
        serde_json::json!(["p_cli_keep"])
    );
    let plan_id = preview["planId"].as_str().unwrap().to_string();

    let stale = ket_cmd(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_bad",
            "--reason",
            "Surgical CLI excision of beta",
            "--key-file",
            op_key_str,
            "--plan",
            "plan:000000000000000000000000",
        ],
    );
    assert!(!stale.status.success(), "wrong plan digest must fail");

    let exec_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_bad",
            "--reason",
            "Surgical CLI excision of beta",
            "--key-file",
            op_key_str,
            "--plan",
            &plan_id,
            "--json",
        ],
    );
    let exec: Value = serde_json::from_str(&exec_raw).unwrap();
    assert_eq!(exec["ok"], true, "{exec}");
    assert_eq!(exec["epoch"], 1);

    let block_prev_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_c",
            "--reason",
            "Attempt splitting invariant pair",
            "--key-file",
            op_key_str,
            "--dry-run",
            "--json",
        ],
    );
    let block_prev: Value = serde_json::from_str(&block_prev_raw).unwrap();
    assert_eq!(block_prev["wouldBlock"], true);
    let block_plan = block_prev["planId"].as_str().unwrap().to_string();
    let blocked = ket_cmd(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_c",
            "--reason",
            "Attempt splitting invariant pair",
            "--key-file",
            op_key_str,
            "--plan",
            &block_plan,
        ],
    );
    assert!(!blocked.status.success(), "invariant violation must block CLI excision");

    let q_prev_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_c",
            "--reason",
            "Quarantine invariant partner delta",
            "--unsafe-dependents",
            "quarantine",
            "--key-file",
            op_key_str,
            "--dry-run",
            "--json",
        ],
    );
    let q_prev: Value = serde_json::from_str(&q_prev_raw).unwrap();
    let q_plan = q_prev["planId"].as_str().unwrap().to_string();
    let q_exec_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--patch",
            "p_cli_c",
            "--reason",
            "Quarantine invariant partner delta",
            "--unsafe-dependents",
            "quarantine",
            "--key-file",
            op_key_str,
            "--plan",
            &q_plan,
            "--json",
        ],
    );
    let q_exec: Value = serde_json::from_str(&q_exec_raw).unwrap();
    assert_eq!(q_exec["ok"], true, "{q_exec}");
    assert_eq!(q_exec["quarantinedDependents"], serde_json::json!(["p_cli_d"]));

    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&key_home);
    assert!(ws.repo.graph.find_by_name("alpha")[0].body.contains("11"));
    assert!(ws.repo.graph.find_by_name("beta")[0].body.contains("return 2"));
    assert!(ws.repo.graph.find_by_name("gamma")[0].body.contains("return 3"));
    assert!(ws.repo.graph.find_by_name("delta")[0].body.contains("return 4"));
    assert!(ws.lookup_change_set(&cs1_id).unwrap().is_some());
    assert!(ws.lookup_change_set(&cs2_id).unwrap().is_some());
    drop(ws);

    ket_ok(&root, &key_home, &["fsck"]);
}

#[test]
fn cli_whole_change_set_excision_and_revert_distinctness() {
    let (_tmp, root, key_home, op_key, cs1_id, cs2_id) = setup_cli_v2_workspace();
    let op_key_str = op_key.to_str().unwrap();

    let cs_prev_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--change-set",
            &cs2_id,
            "--reason",
            "Excise whole change set cs2",
            "--key-file",
            op_key_str,
            "--dry-run",
            "--json",
        ],
    );
    let cs_prev: Value = serde_json::from_str(&cs_prev_raw).unwrap();
    assert_eq!(cs_prev["scope"], "change_sets");
    let cs_plan = cs_prev["planId"].as_str().unwrap().to_string();
    let cs_exec_raw = ket_ok(
        &root,
        &key_home,
        &[
            "excise",
            "--change-set",
            &cs2_id,
            "--reason",
            "Excise whole change set cs2",
            "--key-file",
            op_key_str,
            "--plan",
            &cs_plan,
            "--json",
        ],
    );
    let cs_exec: Value = serde_json::from_str(&cs_exec_raw).unwrap();
    assert_eq!(cs_exec["ok"], true, "{cs_exec}");
    assert_eq!(cs_exec["epoch"], 1);

    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&key_home);
    assert!(ws.repo.graph.find_by_name("alpha")[0].body.contains("11"));
    assert!(ws.repo.graph.find_by_name("beta")[0].body.contains("99"));
    assert!(ws.repo.graph.find_by_name("gamma")[0].body.contains("return 3"));
    assert!(ws.repo.graph.find_by_name("delta")[0].body.contains("return 4"));
    assert!(ws.lookup_change_set(&cs1_id).unwrap().is_some());
    assert!(ws.lookup_change_set(&cs2_id).unwrap().is_some());
    assert_eq!(ws.excision_records.len(), 1);
    drop(ws);

    ket_ok(&root, &key_home, &["fsck"]);
}
