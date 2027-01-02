//! CLI integration tests for `salaryman-inc/ket#527`:
//! - Verifies real `ket pull` and `ket sync` fail closed on diverged mixed v1/v2 history with
//!   explicit `--reconcile` guidance and zero local mutation.
//! - Verifies `ket pull --reconcile`, `ket push`, and `ket sync --reconcile` preserve original
//!   ML-DSA-87 signatures, co-signatures, dependencies, and atomic multi-member groups, followed
//!   by reopen and fresh replica verification.

use ket_core::{ActorType, GraphOp, Principal};
use ket_crypto::change_set::{
    cosign_change_set, sign_change_set, sign_format_activation, verify_mixed_audit_log_integrity,
    ApplicationConstraints, AuditLogEntry, AuthorizationContext, ChangeSetBuildParams,
    ChangeSetReplayGuard, ChangeSetWriteGate, FormatActivationPayload, MemberPatchPayload,
    ReplayPolicy, SignedChangeSet, MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_workspace::remote::{self, RemoteAuth};
use ket_daemon::server::SystemClock;
use ket_daemon::user_service::{UserServiceConfig, UserServiceServer};
use ket_workspace::{
    init_ket_workspace_in, KetWorkspaceServer, McpProfile, WorkspaceChangeSetPublishOptions,
};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const fn ket_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ket")
}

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

fn make_member(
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
        read_deps: vec![],
        removed_witnesses: vec![],
        witnesses: vec![],
    }
}

fn build_signed_cs(
    ws: &KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    members: Vec<MemberPatchPayload>,
    cosigner: Option<&ActorKeyPair>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let parents = ws.repo.causal_heads_at(&base_frontier);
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
        let cosig =
            cosign_change_set(co, &signed.envelope, None, &["effects", "track_landing"]).unwrap();
        signed.envelope.cosignatures.push(cosig);
    }
    signed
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
    ws.persist_all().unwrap();
}

fn run_ket(args: &[&str], ket_home: &Path) -> std::process::Output {
    Command::new(ket_bin())
        .args(args)
        .env("KET_HOME", ket_home)
        .env("KET_SERVICE_AUTOSTART", "0")
        .output()
        .expect("run ket binary")
}

fn run_ket_with_service(
    args: &[&str],
    ket_home: &Path,
    service_state_dir: &Path,
) -> std::process::Output {
    Command::new(ket_bin())
        .args(args)
        .env("KET_HOME", ket_home)
        .env("KET_SERVICE_MODE", "service")
        .env("KET_SERVICE_STATE_DIR", service_state_dir)
        .env("KET_SERVICE_AUTOSTART", "0")
        .output()
        .expect("run ket binary with per-user service")
}

#[test]
fn cli_pull_and_sync_reconcile_diverged_mixed_history_push_reopen_and_verify_fresh_replica() {
    let dir = tempfile::tempdir().unwrap();
    let src_a = dir.path().join("alice_ws");
    let home_a = dir.path().join("alice_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("mod_a.py"), "def fn_a():\n    return 'a0'\n").unwrap();
    fs::write(src_a.join("mod_b.py"), "def fn_b():\n    return 'b0'\n").unwrap();
    fs::write(src_a.join("mod_c.py"), "def fn_c():\n    return 'c0'\n").unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    for kp in [&alice, &bob, &charlie] {
        ws_a.keys
            .keys
            .entry(kp.actor_id.clone())
            .or_insert_with(|| kp.public_only());
        ws_a.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws_a.human_actors.insert(kp.actor_id.clone());
    }
    let id_a = find_node(&ws_a, "mod_a", "fn_a");
    let id_b = find_node(&ws_a, "mod_b", "fn_b");
    let id_c = find_node(&ws_a, "mod_c", "fn_c");

    let v1_pid = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "common v1",
            ws_a.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: id_a.clone(),
                new_body: "def fn_a():\n    return 'v1'\n".into(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            Some(&alice),
        )
        .unwrap()
        .unwrap();
    ws_a.persist_all().unwrap();
    activate_v2(&mut ws_a, &alice);
    let base_f = ws_a.repo.frontier_id();
    let cs_common = build_signed_cs(
        &ws_a,
        &alice,
        "common v2",
        vec![make_member(
            "p_cli_common_v2",
            "alice",
            &base_f,
            vec![v1_pid],
            &id_c,
            "def fn_c():\n    return 'common_v2'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_common);

    let remote_dir = dir.path().join("remote.ket");
    remote::push(&ws_a, &remote_dir).unwrap();

    let src_b = dir.path().join("bob_ws");
    let home_b = dir.path().join("bob_home");
    fs::create_dir_all(&src_b).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    let mut ws_b =
        KetWorkspaceServer::new_with_key_home(&src_b, None, McpProfile::Full, Some(home_b.clone()))
            .unwrap();
    fs::create_dir_all(src_b.join(".ket")).unwrap();
    fs::write(
        src_b.join(".ket/signer-key.json"),
        ket_crypto::schema::encode(&bob).unwrap(),
    )
    .unwrap();
    ws_b.keys.keys.insert(bob.actor_id.clone(), bob.clone());
    for kp in [&alice, &bob, &charlie] {
        ws_b.keys
            .keys
            .entry(kp.actor_id.clone())
            .or_insert_with(|| kp.public_only());
        ws_b.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws_b.human_actors.insert(kp.actor_id.clone());
    }
    ws_b.persist_all().unwrap();
    remote::pull(&mut ws_b, &remote_dir).unwrap();

    let src_b_sync = dir.path().join("bob_sync_ws");
    let home_b_sync = dir.path().join("bob_sync_home");
    fs::create_dir_all(&src_b_sync).unwrap();
    fs::create_dir_all(&home_b_sync).unwrap();
    let mut ws_b_sync = KetWorkspaceServer::new_with_key_home(
        &src_b_sync,
        None,
        McpProfile::Full,
        Some(home_b_sync.clone()),
    )
    .unwrap();
    fs::create_dir_all(src_b_sync.join(".ket")).unwrap();
    fs::write(
        src_b_sync.join(".ket/signer-key.json"),
        ket_crypto::schema::encode(&bob).unwrap(),
    )
    .unwrap();
    ws_b_sync
        .keys
        .keys
        .insert(bob.actor_id.clone(), bob.clone());
    for kp in [&alice, &bob, &charlie] {
        ws_b_sync
            .keys
            .keys
            .entry(kp.actor_id.clone())
            .or_insert_with(|| kp.public_only());
        ws_b_sync
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws_b_sync.human_actors.insert(kp.actor_id.clone());
    }
    ws_b_sync.persist_all().unwrap();
    remote::pull(&mut ws_b_sync, &remote_dir).unwrap();

    let fa = ws_a.repo.frontier_id();
    let cs_a = build_signed_cs(
        &ws_a,
        &alice,
        "alice diverged via remote",
        vec![make_member(
            "p_cli_alice_1",
            "alice",
            &fa,
            vec!["p_cli_common_v2".into()],
            &id_a,
            "def fn_a():\n    return 'cli_alice'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_a);
    remote::push(&ws_a, &remote_dir).unwrap();

    let fb = ws_b.repo.frontier_id();
    let cs_b = build_signed_cs(
        &ws_b,
        &bob,
        "bob diverged 2-member atomic group for CLI pull",
        vec![
            make_member(
                "p_cli_bob_0",
                "bob",
                &fb,
                vec!["p_cli_common_v2".into()],
                &id_b,
                "def fn_b():\n    return 'cli_bob_0'\n",
                false,
            ),
            make_member(
                "p_cli_bob_1",
                "bob",
                &fb,
                vec!["p_cli_bob_0".into()],
                &id_c,
                "def fn_c():\n    return 'cli_bob_1'\n",
                true,
            ),
        ],
        Some(&charlie),
    );
    publish_cs(&mut ws_b, &cs_b);
    let orig_b_env = cs_b.envelope.clone();
    drop(ws_b);

    let src_b_str = src_b.to_string_lossy().to_string();
    let remote_str = remote_dir.to_string_lossy().to_string();

    let implicit_pull = run_ket(&["pull", &src_b_str, &remote_str], &home_b);
    assert!(
        !implicit_pull.status.success(),
        "implicit ket pull must fail closed on diverged mixed history"
    );
    let pull_stderr = String::from_utf8_lossy(&implicit_pull.stderr);
    assert!(
        pull_stderr.contains("MIXED_HISTORY_DIVERGED") && pull_stderr.contains("--reconcile"),
        "implicit ket pull error must guide user to --reconcile: {pull_stderr}"
    );

    let implicit_sync = run_ket(
        &["sync", &src_b_str, "--remote", &remote_str],
        &home_b,
    );
    assert!(
        !implicit_sync.status.success(),
        "implicit ket sync must fail closed on diverged mixed history"
    );
    let sync_stderr = String::from_utf8_lossy(&implicit_sync.stderr);
    assert!(
        sync_stderr.contains("MIXED_HISTORY_DIVERGED") && sync_stderr.contains("--reconcile"),
        "implicit ket sync error must guide user to --reconcile: {sync_stderr}"
    );

    let explicit_pull = run_ket(&["pull", &src_b_str, &remote_str, "--reconcile"], &home_b);
    assert!(
        explicit_pull.status.success(),
        "explicit ket pull --reconcile failed: stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_pull.stdout),
        String::from_utf8_lossy(&explicit_pull.stderr)
    );
    let pull_json: Value = serde_json::from_slice(&explicit_pull.stdout).unwrap();
    assert_eq!(pull_json["new_entries"], 1);
    assert_eq!(pull_json["reconciled_entries"], 1);
    assert_eq!(pull_json["frontier"], "F4");

    let push_out = run_ket(&["push", &src_b_str, &remote_str], &home_b);
    assert!(
        push_out.status.success(),
        "ket push after pull --reconcile failed: stdout={} stderr={}",
        String::from_utf8_lossy(&push_out.stdout),
        String::from_utf8_lossy(&push_out.stderr)
    );

    let reopened_b =
        KetWorkspaceServer::new_with_key_home(&src_b, None, McpProfile::Full, Some(home_b))
            .unwrap();
    let entries_after_pull_push = reopened_b.audit_entries().unwrap();
    assert_eq!(entries_after_pull_push.len(), 4);
    match &entries_after_pull_push[3] {
        AuditLogEntry::V2(v2) => assert_eq!(v2.envelope, orig_b_env),
        other => panic!("expected preserved Bob envelope at index 3, got {other:?}"),
    }

    let remote_sync_dir = dir.path().join("remote_sync.ket");
    remote::push(&ws_a, &remote_sync_dir).unwrap();

    let f_bs = ws_b_sync.repo.frontier_id();
    let cs_bs = build_signed_cs(
        &ws_b_sync,
        &bob,
        "bob diverged for CLI sync --reconcile",
        vec![make_member(
            "p_cli_sync_bob",
            "bob",
            &f_bs,
            vec!["p_cli_common_v2".into()],
            &id_b,
            "def fn_b():\n    return 'cli_sync_bob'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_b_sync, &cs_bs);
    let expected_sync_env = cs_bs.envelope.clone();
    drop(ws_b_sync);

    let sync_ws_arg = src_b_sync.to_string_lossy().to_string();
    let remote_sync_str = remote_sync_dir.to_string_lossy().to_string();
    let explicit_sync = run_ket(
        &[
            "--json",
            "sync",
            &sync_ws_arg,
            "--remote",
            &remote_sync_str,
            "--reconcile",
        ],
        &home_b_sync,
    );
    assert!(
        explicit_sync.status.success(),
        "explicit ket sync --reconcile failed: stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_sync.stdout),
        String::from_utf8_lossy(&explicit_sync.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&explicit_sync.stdout).unwrap();
    assert_eq!(sync_json["new_entries"], 1);
    assert_eq!(sync_json["reconciled_entries"], 1);
    assert_eq!(sync_json["pushed_entries"], 1);
    assert_eq!(sync_json["frontier"], "F4");

    let fresh_dir = dir.path().join("fresh_cli_replica");
    fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh = KetWorkspaceServer::new(&fresh_dir, None, McpProfile::Full).unwrap();
    for kp in [&alice, &bob, &charlie] {
        fresh
            .keys
            .register_public_key(&kp.actor_id, &kp.public_key_b64);
        fresh
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        fresh.human_actors.insert(kp.actor_id.clone());
    }
    remote::pull(&mut fresh, &remote_sync_dir).unwrap();
    let fresh_entries = fresh.audit_entries().unwrap();
    assert_eq!(fresh_entries.len(), 4);
    match &fresh_entries[3] {
        AuditLogEntry::V2(v2) => assert_eq!(v2.envelope, expected_sync_env),
        other => panic!("expected preserved CLI sync Bob envelope, got {other:?}"),
    }
    let repo_binding = fresh.repository_binding().unwrap();
    let report = verify_mixed_audit_log_integrity(
        &fresh_entries,
        Some(&repo_binding),
        Some(&fresh.keys),
        Some(&fresh.access.issued_certs),
        fresh.format_activation.as_ref(),
    );
    assert!(report.ok, "{:?}", report.errors);
}

#[test]
fn cli_warm_per_user_service_mixed_v2_sync_reconcile_denials_and_fresh_replica() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("ketkeep"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    server
        .manager
        .create_or_update_org(
            "org",
            "Org",
            OrgCapabilityPolicy::new("org", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("org", "mixed", RepoCapabilityOverride::default())
        .unwrap();
    let repo_url = format!("{}/v1/repos/org/mixed", server.addr);

    let src_a = root.join("alice_ws");
    let home_a = root.join("alice_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("mod_a.py"), "def fn_a():\n    return 'a0'\n").unwrap();
    fs::write(src_a.join("mod_b.py"), "def fn_b():\n    return 'b0'\n").unwrap();
    fs::write(src_a.join("mod_c.py"), "def fn_c():\n    return 'c0'\n").unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let src_b = root.join("bob_ws");
    let home_b = root.join("bob_home");
    fs::create_dir_all(&src_b).unwrap();
    let (_, _, bob) = init_ket_workspace_in(&src_b, "bob", Some(&home_b)).unwrap();
    let src_conflict = root.join("conflict_ws");
    let home_conflict = root.join("conflict_home");
    fs::create_dir_all(&src_conflict).unwrap();
    let (_, _, charlie) =
        init_ket_workspace_in(&src_conflict, "charlie", Some(&home_conflict)).unwrap();

    for kp in [&alice, &bob, &charlie] {
        server
            .manager
            .enroll_repo_actor(
                "org",
                "mixed",
                &kp.actor_id,
                &kp.public_key_b64,
                Some(CapabilityPolicy::operator_full()),
            )
            .unwrap();
    }
    let alice_token = server
        .manager
        .issue_tenant_token("org", "mixed", "alice", true)
        .unwrap();
    let bob_token = server
        .manager
        .issue_tenant_token("org", "mixed", "bob", true)
        .unwrap();

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a.clone()))
            .unwrap();
    for kp in [&alice, &bob, &charlie] {
        ws_a.keys
            .keys
            .entry(kp.actor_id.clone())
            .or_insert_with(|| kp.public_only());
        ws_a.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws_a.human_actors.insert(kp.actor_id.clone());
    }
    let id_a = find_node(&ws_a, "mod_a", "fn_a");
    let id_b = find_node(&ws_a, "mod_b", "fn_b");
    let id_c = find_node(&ws_a, "mod_c", "fn_c");

    let v1_pid = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "common v1",
            ws_a.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: id_a.clone(),
                new_body: "def fn_a():\n    return 'v1'\n".into(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            Some(&alice),
        )
        .unwrap()
        .unwrap();
    ws_a.persist_all().unwrap();
    activate_v2(&mut ws_a, &alice);
    let base_f = ws_a.repo.frontier_id();
    let cs_common = build_signed_cs(
        &ws_a,
        &alice,
        "common v2",
        vec![make_member(
            "p_svc_common_v2",
            "alice",
            &base_f,
            vec![v1_pid],
            &id_c,
            "def fn_c():\n    return 'common_v2'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_common);
    drop(ws_a);

    let alice_svc_state = root.join("alice_service_state");
    let clock = Arc::new(SystemClock::new());
    let mut alice_cfg = UserServiceConfig::new(&alice_svc_state);
    alice_cfg.open_options.key_home_override = Some(home_a.clone());
    alice_cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    alice_cfg.respect_env_offline = false;
    let _alice_svc = UserServiceServer::start(alice_cfg).unwrap();

    let src_a_str = src_a.to_string_lossy().to_string();
    let dead_svc_state = root.join("not_running_service_state");
    let no_fallback = run_ket_with_service(
        &[
            "sync",
            &src_a_str,
            "--remote",
            &repo_url,
            "--token",
            &alice_token,
            "--reconcile",
        ],
        &home_a,
        &dead_svc_state,
    );
    assert!(
        !no_fallback.status.success(),
        "KET_SERVICE_MODE=service must fail closed when no service is running instead of falling back"
    );

    let pure_push_sync = run_ket_with_service(
        &[
            "--json",
            "sync",
            &src_a_str,
            "--remote",
            &repo_url,
            "--token",
            &alice_token,
        ],
        &home_a,
        &alice_svc_state,
    );
    assert!(
        pure_push_sync.status.success(),
        "warm-service pure mixed v1/v2 push failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pure_push_sync.stdout),
        String::from_utf8_lossy(&pure_push_sync.stderr)
    );
    let pure_json: Value = serde_json::from_slice(&pure_push_sync.stdout).unwrap();
    assert_eq!(pure_json["pushed_entries"], 2);
    assert_eq!(pure_json["frontier"], "F2");

    let mut ws_b =
        KetWorkspaceServer::new_with_key_home(&src_b, None, McpProfile::Full, Some(home_b.clone()))
            .unwrap();
    for kp in [&alice, &bob, &charlie] {
        ws_b.keys
            .keys
            .insert(kp.actor_id.clone(), kp.public_only());
        ws_b.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws_b.human_actors.insert(kp.actor_id.clone());
    }
    ws_b.persist_all().unwrap();
    remote::pull_url(&mut ws_b, &repo_url, Some(&RemoteAuth::bearer(&bob_token))).unwrap();

    let mut ws_a_reopen =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a.clone()))
            .unwrap();
    let fa = ws_a_reopen.repo.frontier_id();
    let cs_a = build_signed_cs(
        &ws_a_reopen,
        &alice,
        "alice remote diverged v2",
        vec![make_member(
            "p_svc_alice_1",
            "alice",
            &fa,
            vec!["p_svc_common_v2".into()],
            &id_a,
            "def fn_a():\n    return 'svc_alice'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a_reopen, &cs_a);
    remote::push_url(
        &ws_a_reopen,
        &repo_url,
        Some(&RemoteAuth::bearer(&alice_token)),
    )
    .unwrap();
    drop(ws_a_reopen);

    let fb = ws_b.repo.frontier_id();
    let cs_b = build_signed_cs(
        &ws_b,
        &bob,
        "bob diverged 2-member co-signed atomic group",
        vec![
            make_member(
                "p_svc_bob_0",
                "bob",
                &fb,
                vec!["p_svc_common_v2".into()],
                &id_b,
                "def fn_b():\n    return 'svc_bob_0'\n",
                false,
            ),
            make_member(
                "p_svc_bob_1",
                "bob",
                &fb,
                vec!["p_svc_bob_0".into()],
                &id_c,
                "def fn_c():\n    return 'svc_bob_1'\n",
                true,
            ),
        ],
        Some(&charlie),
    );
    publish_cs(&mut ws_b, &cs_b);
    let expected_bob_env = cs_b.envelope.clone();
    let pre_sync_bob_tip = ws_b.audit_tip_hash();
    let pre_sync_bob_count = ws_b.audit_entry_count();
    drop(ws_b);

    let bob_svc_state = root.join("bob_service_state");
    let mut bob_cfg = UserServiceConfig::new(&bob_svc_state);
    bob_cfg.open_options.key_home_override = Some(home_b.clone());
    bob_cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    bob_cfg.respect_env_offline = false;
    let _bob_svc = UserServiceServer::start(bob_cfg).unwrap();

    let bob_ws_arg = src_b.to_string_lossy().to_string();
    let implicit_svc_sync = run_ket_with_service(
        &[
            "sync",
            &bob_ws_arg,
            "--remote",
            &repo_url,
            "--token",
            &bob_token,
        ],
        &home_b,
        &bob_svc_state,
    );
    assert!(
        !implicit_svc_sync.status.success(),
        "warm-service ket sync without --reconcile must fail closed on diverged mixed history"
    );
    let implicit_stderr = String::from_utf8_lossy(&implicit_svc_sync.stderr);
    assert!(
        implicit_stderr.contains("MIXED_HISTORY_DIVERGED")
            && implicit_stderr.contains("--reconcile"),
        "expected MIXED_HISTORY_DIVERGED + --reconcile guidance, got: {implicit_stderr}"
    );
    let bob_after_implicit = KetWorkspaceServer::new_with_key_home(
        &src_b,
        None,
        McpProfile::Full,
        Some(home_b.clone()),
    )
    .unwrap();
    assert_eq!(bob_after_implicit.audit_entry_count(), pre_sync_bob_count);
    assert_eq!(bob_after_implicit.audit_tip_hash(), pre_sync_bob_tip);
    drop(bob_after_implicit);

    let explicit_svc_sync = run_ket_with_service(
        &[
            "--json",
            "sync",
            &bob_ws_arg,
            "--remote",
            &repo_url,
            "--token",
            &bob_token,
            "--reconcile",
        ],
        &home_b,
        &bob_svc_state,
    );
    assert!(
        explicit_svc_sync.status.success(),
        "warm-service ket sync --reconcile failed: stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_svc_sync.stdout),
        String::from_utf8_lossy(&explicit_svc_sync.stderr)
    );
    let rec_json: Value = serde_json::from_slice(&explicit_svc_sync.stdout).unwrap();
    assert_eq!(rec_json["new_entries"], 1);
    assert_eq!(rec_json["reconciled_entries"], 1);
    assert_eq!(rec_json["pushed_entries"], 1);
    assert_eq!(rec_json["frontier"], "F4");

    let fresh_dir = root.join("fresh_svc_replica");
    fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh = KetWorkspaceServer::new(&fresh_dir, None, McpProfile::Full).unwrap();
    for kp in [&alice, &bob, &charlie] {
        fresh
            .keys
            .register_public_key(&kp.actor_id, &kp.public_key_b64);
        fresh
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        fresh.human_actors.insert(kp.actor_id.clone());
    }
    remote::pull_url(&mut fresh, &repo_url, Some(&RemoteAuth::bearer(&bob_token))).unwrap();
    let fresh_entries = fresh.audit_entries().unwrap();
    assert_eq!(fresh_entries.len(), 4);
    match &fresh_entries[3] {
        AuditLogEntry::V2(v2) => {
            assert_eq!(v2.envelope, expected_bob_env);
            assert_eq!(v2.members.len(), 2);
        }
        other => panic!("expected preserved Bob v2 atomic entry at index 3, got {other:?}"),
    }
    assert_eq!(
        fresh.repo.frontier_tips.get("F4"),
        Some(&vec!["p_svc_bob_0".to_string(), "p_svc_bob_1".to_string()])
    );
    let repo_binding = fresh.repository_binding().unwrap();
    let report = verify_mixed_audit_log_integrity(
        &fresh_entries,
        Some(&repo_binding),
        Some(&fresh.keys),
        Some(&fresh.access.issued_certs),
        fresh.format_activation.as_ref(),
    );
    assert!(report.ok, "{:?}", report.errors);

    let charlie_token = server
        .manager
        .issue_tenant_token("org", "mixed", "charlie", true)
        .unwrap();
    let mut ws_conflict = KetWorkspaceServer::new_with_key_home(
        &src_conflict,
        None,
        McpProfile::Full,
        Some(home_conflict.clone()),
    )
    .unwrap();
    for kp in [&alice, &bob, &charlie] {
        ws_conflict
            .keys
            .keys
            .insert(kp.actor_id.clone(), kp.public_only());
        ws_conflict
            .policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws_conflict.human_actors.insert(kp.actor_id.clone());
    }
    ws_conflict.persist_all().unwrap();
    remote::pull_url(
        &mut ws_conflict,
        &repo_url,
        Some(&RemoteAuth::bearer(&charlie_token)),
    )
    .unwrap();

    let mut ws_a_advance =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    remote::pull_url(
        &mut ws_a_advance,
        &repo_url,
        Some(&RemoteAuth::bearer(&alice_token)),
    )
    .unwrap();
    let fa2 = ws_a_advance.repo.frontier_id();
    let cs_a_conflict = build_signed_cs(
        &ws_a_advance,
        &alice,
        "alice conflicting edit on mod_a",
        vec![make_member(
            "p_svc_alice_conflict",
            "alice",
            &fa2,
            vec!["p_svc_bob_1".into()],
            &id_a,
            "def fn_a():\n    return 'alice_wins'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a_advance, &cs_a_conflict);
    remote::push_url(
        &ws_a_advance,
        &repo_url,
        Some(&RemoteAuth::bearer(&alice_token)),
    )
    .unwrap();
    drop(ws_a_advance);

    let fc = ws_conflict.repo.frontier_id();
    let charlie_conflict_cs = build_signed_cs(
        &ws_conflict,
        &charlie,
        "charlie conflicting edit on mod_a",
        vec![make_member(
            "p_svc_charlie_conflict",
            "charlie",
            &fc,
            vec!["p_svc_bob_1".into()],
            &id_a,
            "def fn_a():\n    return 'charlie_local'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_conflict, &charlie_conflict_cs);
    let pre_conflict_tip = ws_conflict.audit_tip_hash();
    let pre_conflict_count = ws_conflict.audit_entry_count();
    drop(ws_conflict);

    let charlie_svc_state = root.join("charlie_service_state");
    let mut charlie_cfg = UserServiceConfig::new(&charlie_svc_state);
    charlie_cfg.open_options.key_home_override = Some(home_conflict.clone());
    charlie_cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    charlie_cfg.respect_env_offline = false;
    let _charlie_svc = UserServiceServer::start(charlie_cfg).unwrap();

    let conflict_str = src_conflict.to_string_lossy().to_string();
    let denied_conflict = run_ket_with_service(
        &[
            "sync",
            &conflict_str,
            "--remote",
            &repo_url,
            "--token",
            &charlie_token,
            "--reconcile",
        ],
        &home_conflict,
        &charlie_svc_state,
    );
    assert!(
        !denied_conflict.status.success(),
        "warm-service ket sync --reconcile must fail closed on conflicting edits"
    );
    let conflict_reopen = KetWorkspaceServer::new_with_key_home(
        &src_conflict,
        None,
        McpProfile::Full,
        Some(home_conflict),
    )
    .unwrap();
    assert_eq!(conflict_reopen.audit_entry_count(), pre_conflict_count);
    assert_eq!(conflict_reopen.audit_tip_hash(), pre_conflict_tip);
}

#[test]
fn cli_warm_per_user_service_preserves_v1_automatic_reconcile_parity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let src_a = root.join("v1_alice");
    let home_a = root.join("v1_alice_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("mod_a.py"), "def fn_a():\n    return 'a0'\n").unwrap();
    fs::write(src_a.join("mod_b.py"), "def fn_b():\n    return 'b0'\n").unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let src_b = root.join("v1_bob");
    let home_b = root.join("v1_bob_home");
    fs::create_dir_all(&src_b).unwrap();
    let (_, _, bob) = init_ket_workspace_in(&src_b, "bob", Some(&home_b)).unwrap();

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    ws_a.keys
        .keys
        .insert(bob.actor_id.clone(), bob.public_only());
    ws_a.policies
        .insert(bob.actor_id.clone(), CapabilityPolicy::operator_full());
    ws_a.human_actors.insert(bob.actor_id.clone());
    let id_a = find_node(&ws_a, "mod_a", "fn_a");
    let id_b = find_node(&ws_a, "mod_b", "fn_b");

    ws_a.land_ops_patch_with_signer(
        "alice",
        "common v1 base",
        ws_a.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: id_a.clone(),
            new_body: "def fn_a():\n    return 'v1_base'\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice),
    )
    .unwrap();
    ws_a.persist_all().unwrap();

    let remote_dir = root.join("v1_remote.ket");
    remote::push(&ws_a, &remote_dir).unwrap();

    let mut ws_b =
        KetWorkspaceServer::new_with_key_home(&src_b, None, McpProfile::Full, Some(home_b.clone()))
            .unwrap();
    ws_b.keys
        .keys
        .insert(alice.actor_id.clone(), alice.public_only());
    ws_b.keys
        .keys
        .insert(bob.actor_id.clone(), bob.public_only());
    ws_b.policies
        .insert(alice.actor_id.clone(), CapabilityPolicy::operator_full());
    ws_b.policies
        .insert(bob.actor_id.clone(), CapabilityPolicy::operator_full());
    ws_b.human_actors.insert(alice.actor_id.clone());
    ws_b.human_actors.insert(bob.actor_id.clone());
    ws_b.persist_all().unwrap();
    remote::pull(&mut ws_b, &remote_dir).unwrap();

    ws_a.land_ops_patch_with_signer(
        "alice",
        "alice v1 diverged",
        ws_a.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: id_a,
            new_body: "def fn_a():\n    return 'v1_alice'\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice),
    )
    .unwrap();
    ws_a.persist_all().unwrap();
    remote::push(&ws_a, &remote_dir).unwrap();
    drop(ws_a);

    ws_b.land_ops_patch_with_signer(
        "bob",
        "bob v1 diverged",
        ws_b.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: id_b,
            new_body: "def fn_b():\n    return 'v1_bob'\n".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&bob),
    )
    .unwrap();
    ws_b.persist_all().unwrap();
    drop(ws_b);

    let service_state_dir = root.join("v1_service_state");
    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&service_state_dir);
    cfg.open_options.key_home_override = Some(home_b.clone());
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let _svc = UserServiceServer::start(cfg).unwrap();

    let src_b_str = src_b.to_string_lossy().to_string();
    let remote_str = remote_dir.to_string_lossy().to_string();
    let v1_auto_sync = run_ket_with_service(
        &["--json", "sync", &src_b_str, "--remote", &remote_str],
        &home_b,
        &service_state_dir,
    );
    assert!(
        v1_auto_sync.status.success(),
        "warm-service v1 automatic diverged sync must preserve parity without --reconcile: stdout={} stderr={}",
        String::from_utf8_lossy(&v1_auto_sync.stdout),
        String::from_utf8_lossy(&v1_auto_sync.stderr)
    );
    let sync_json: Value = serde_json::from_slice(&v1_auto_sync.stdout).unwrap();
    assert_eq!(sync_json["new_entries"], 1);
    assert_eq!(sync_json["rebased_patches"], 1);
    assert_eq!(sync_json["pushed_entries"], 1);
    assert_eq!(sync_json["frontier"], "F3");
}
