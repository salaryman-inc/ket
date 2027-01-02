//! End-to-end HTTP integration tests for `salaryman-inc/ket#527` against `KetKeep` (`ket-server`):
//! - Three-replica concurrent mixed v1/v2 divergence with real HTTP 409 CAS retry loops,
//!   preserving original ML-DSA-87 author signatures, co-signatures, causal dependencies,
//!   and atomic multi-member change-set groups across all replicas and fresh clones.
//! - Background fast-forward sync (`#416`) continues returning `BackgroundPullOutcome::Diverged`
//!   untouched, and implicit `pull_url`/`sync_url` stop safely (`MIXED_HISTORY_DIVERGED`).
//! - Conflicts fail closed with zero partial commits and zero history loss on both client and server.
//! - Interrupted push retry with concurrent remote advance converges cleanly without duplication.
//! - Authorization changes (CA CRL revocation and tightened `KetKeep` repository policy) deny
//!   reconciliation and/or hosted push fail-closed.

use ket_core::{ActorType, GraphOp, Principal};
use ket_crypto::change_set::{
    cosign_change_set, sign_change_set, sign_format_activation, verify_mixed_audit_log_integrity,
    ApplicationConstraints, AuditLogEntry, AuthorizationContext, ChangeSetBuildParams,
    ChangeSetReplayGuard, ChangeSetWriteGate, FormatActivationPayload, MemberPatchPayload,
    ReplayPolicy, SignedChangeSet, MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy};
use ket_workspace::remote::{
    self, apply_background_refs_fast_forward, fetch_sync_refs_classified, BackgroundPullOutcome,
    MixedReconcileMode, RemoteAuth, DEFAULT_REMOTE_CONNECT_TIMEOUT, DEFAULT_REMOTE_REQUEST_TIMEOUT,
};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_server::{KetServerConfig, KetServerHandle};
use ket_workspace::WorkspaceChangeSetPublishOptions;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

fn start_server_with_repo(
    admin_token: &str,
    org: &str,
    repo: &str,
) -> (tempfile::TempDir, KetServerHandle, ActorKeyPair, String) {
    let srv_dir = tempdir().unwrap();
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let ca_kp = cfg.ca_keys.clone();
    let server = KetServerHandle::start(cfg).unwrap();
    let base_url = server.addr.clone();
    let agent = http_agent();

    let org_policy = OrgCapabilityPolicy::new(org, CapabilityPolicy::operator_full());
    let resp = agent
        .post(format!("{base_url}/v1/orgs"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": org,
            "displayName": org,
            "policy": org_policy,
        }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let resp = agent
        .post(format!("{base_url}/v1/orgs/{org}/repos"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": repo }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    (srv_dir, server, ca_kp, base_url)
}

fn enroll_actor(
    agent: &ureq::Agent,
    base_url: &str,
    admin_token: &str,
    org: &str,
    repo: &str,
    kp: &ActorKeyPair,
    policy: &CapabilityPolicy,
) {
    let resp = agent
        .post(format!("{base_url}/v1/repos/{org}/{repo}/actors"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": kp.actor_id,
            "publicKeyB64": kp.public_key_b64,
            "policy": policy,
        }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

fn issue_token(
    agent: &ureq::Agent,
    base_url: &str,
    admin_token: &str,
    org: &str,
    repo: &str,
    actor_id: &str,
) -> String {
    let mut resp = agent
        .post(format!("{base_url}/v1/repos/{org}/{repo}/tokens"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": actor_id,
            "canWrite": true,
            "canManagePolicy": true,
        }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.body_mut().read_json().unwrap();
    body["token"].as_str().unwrap().to_string()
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

fn install_local_signer(ws: &mut KetWorkspaceServer, kp: &ActorKeyPair) {
    let ket_dir = ws.store_root.join(".ket");
    fs::create_dir_all(&ket_dir).unwrap();
    let encoded = ket_crypto::schema::encode(kp).unwrap();
    fs::write(ket_dir.join("signer-key.json"), encoded).unwrap();
    ws.keys.keys.insert(kp.actor_id.clone(), kp.clone());
}

fn configure_replica_trust(
    ws: &mut KetWorkspaceServer,
    ca_kp: &ActorKeyPair,
    actors: &[&ActorKeyPair],
) {
    ws.add_trusted_ca(&ca_kp.public_only());
    for kp in actors {
        ws.keys
            .keys
            .entry(kp.actor_id.clone())
            .or_insert_with(|| kp.public_only());
        ws.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        ws.human_actors.insert(kp.actor_id.clone());
    }
    ws.persist_all().unwrap();
}

#[test]
fn ketkeep_concurrent_three_replica_mixed_divergence_and_cas_retry_converge() {
    let admin = "adm-527-e2e-cas";
    let (_srv_dir, mut server, ca_kp, base_url) = start_server_with_repo(admin, "acme", "mixed527");
    let repo_url = format!("{base_url}/v1/repos/acme/mixed527");
    let agent = http_agent();

    let dir = tempdir().unwrap();
    let src_a = dir.path().join("alice");
    let home_a = dir.path().join("alice_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("svc_a.py"), "def fn_a():\n    return 'a0'\n").unwrap();
    fs::write(src_a.join("svc_b.py"), "def fn_b():\n    return 'b0'\n").unwrap();
    fs::write(src_a.join("svc_c.py"), "def fn_c():\n    return 'c0'\n").unwrap();
    fs::write(src_a.join("svc_d.py"), "def fn_d():\n    return 'd0'\n").unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();
    let dave = ActorKeyPair::generate("dave").unwrap();

    let full_policy = CapabilityPolicy::operator_full();
    for kp in [&alice, &bob, &charlie, &dave] {
        enroll_actor(&agent, &base_url, admin, "acme", "mixed527", kp, &full_policy);
    }
    let auth_a = RemoteAuth::bearer(issue_token(&agent, &base_url, admin, "acme", "mixed527", "alice"));
    let auth_b = RemoteAuth::bearer(issue_token(&agent, &base_url, admin, "acme", "mixed527", "bob"));
    let auth_c =
        RemoteAuth::bearer(issue_token(&agent, &base_url, admin, "acme", "mixed527", "charlie"));

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    configure_replica_trust(&mut ws_a, &ca_kp, &[&alice, &bob, &charlie, &dave]);

    let id_a = find_node(&ws_a, "svc_a", "fn_a");
    let id_b = find_node(&ws_a, "svc_b", "fn_b");
    let id_c = find_node(&ws_a, "svc_c", "fn_c");
    let id_d = find_node(&ws_a, "svc_d", "fn_d");

    let v1_pid = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "shared v1 base",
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
    let cs_base = build_signed_cs(
        &ws_a,
        &alice,
        "shared v2 base",
        vec![make_member(
            "p_shared_v2",
            "alice",
            &base_f,
            vec![v1_pid],
            &id_d,
            "def fn_d():\n    return 'v2_shared'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_base);
    remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();

    let src_b = dir.path().join("bob");
    fs::create_dir_all(&src_b).unwrap();
    let mut ws_b = KetWorkspaceServer::new(&src_b, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_b, &bob);
    configure_replica_trust(&mut ws_b, &ca_kp, &[&alice, &bob, &charlie, &dave]);
    remote::pull_url(&mut ws_b, &repo_url, Some(&auth_b)).unwrap();

    let src_c = dir.path().join("charlie");
    fs::create_dir_all(&src_c).unwrap();
    let mut ws_c = KetWorkspaceServer::new(&src_c, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_c, &charlie);
    configure_replica_trust(&mut ws_c, &ca_kp, &[&alice, &bob, &charlie, &dave]);
    remote::pull_url(&mut ws_c, &repo_url, Some(&auth_c)).unwrap();

    let f_a = ws_a.repo.frontier_id();
    let cs_a = build_signed_cs(
        &ws_a,
        &alice,
        "alice diverged edit",
        vec![make_member(
            "p_alice_e2e",
            "alice",
            &f_a,
            vec!["p_shared_v2".into()],
            &id_a,
            "def fn_a():\n    return 'alice_e2e'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_a);
    remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();

    let f_b = ws_b.repo.frontier_id();
    let cs_b = build_signed_cs(
        &ws_b,
        &bob,
        "bob cosigned 2-member diverged edit",
        vec![
            make_member(
                "p_bob_e2e_0",
                "bob",
                &f_b,
                vec!["p_shared_v2".into()],
                &id_b,
                "def fn_b():\n    return 'bob_e2e_0'\n",
                false,
            ),
            make_member(
                "p_bob_e2e_1",
                "bob",
                &f_b,
                vec!["p_bob_e2e_0".into()],
                &id_d,
                "def fn_d():\n    return 'bob_e2e_1'\n",
                true,
            ),
        ],
        Some(&dave),
    );
    publish_cs(&mut ws_b, &cs_b);

    let f_c = ws_c.repo.frontier_id();
    let cs_c = build_signed_cs(
        &ws_c,
        &charlie,
        "charlie cosigned diverged edit",
        vec![make_member(
            "p_charlie_e2e",
            "charlie",
            &f_c,
            vec!["p_shared_v2".into()],
            &id_c,
            "def fn_c():\n    return 'charlie_e2e'\n",
            true,
        )],
        Some(&dave),
    );
    publish_cs(&mut ws_c, &cs_c);

    let refs_b = fetch_sync_refs_classified(
        &repo_url,
        Some(&auth_b),
        true,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    )
    .unwrap();
    let bg_outcome = apply_background_refs_fast_forward(
        &mut ws_b,
        &repo_url,
        Some(&auth_b),
        refs_b,
        true,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    )
    .unwrap();
    assert!(
        matches!(bg_outcome, BackgroundPullOutcome::Diverged { .. }),
        "background sync must remain fast-forward-only and report Diverged: {bg_outcome:?}"
    );

    let implicit_err = remote::sync_url(&mut ws_b, &repo_url, Some(&auth_b)).unwrap_err();
    assert!(
        implicit_err.contains("MIXED_HISTORY_DIVERGED"),
        "implicit sync_url must fail closed: {implicit_err}"
    );

    let expected_bob_env = cs_b.envelope.clone();
    let expected_charlie_env = cs_c.envelope.clone();
    let barrier = Arc::new(Barrier::new(2));
    let url_b = repo_url.clone();
    let url_c = repo_url.clone();
    let bob_thread_auth = auth_b.clone();
    let charlie_thread_auth = auth_c.clone();
    let barrier_b = Arc::clone(&barrier);
    let barrier_c = Arc::clone(&barrier);

    let t_b = thread::spawn(move || {
        barrier_b.wait();
        let stats = remote::sync_url_with_reconcile(
            &mut ws_b,
            &url_b,
            Some(&bob_thread_auth),
            DEFAULT_REMOTE_CONNECT_TIMEOUT,
            DEFAULT_REMOTE_REQUEST_TIMEOUT,
            8,
            MixedReconcileMode::Explicit,
        )
        .unwrap();
        (ws_b, stats)
    });
    let t_c = thread::spawn(move || {
        barrier_c.wait();
        let stats = remote::sync_url_with_reconcile(
            &mut ws_c,
            &url_c,
            Some(&charlie_thread_auth),
            DEFAULT_REMOTE_CONNECT_TIMEOUT,
            DEFAULT_REMOTE_REQUEST_TIMEOUT,
            8,
            MixedReconcileMode::Explicit,
        )
        .unwrap();
        (ws_c, stats)
    });

    let (mut ws_b, stats_b) = t_b.join().unwrap();
    let (mut ws_c, stats_c) = t_c.join().unwrap();
    assert!(stats_b.reconciled_entries >= 1);
    assert!(stats_c.reconciled_entries >= 1);

    remote::pull_url(&mut ws_a, &repo_url, Some(&auth_a)).unwrap();
    remote::pull_url(&mut ws_b, &repo_url, Some(&auth_b)).unwrap();
    remote::pull_url(&mut ws_c, &repo_url, Some(&auth_c)).unwrap();

    assert_eq!(ws_a.repo.graph.merkle_root_hex(), ws_b.repo.graph.merkle_root_hex());
    assert_eq!(ws_b.repo.graph.merkle_root_hex(), ws_c.repo.graph.merkle_root_hex());

    let entries = ws_a.audit_entries().unwrap();
    assert_eq!(entries.len(), 5);
    assert!(entries
        .iter()
        .any(|e| matches!(e, AuditLogEntry::V2(v2) if v2.envelope == expected_bob_env)));
    assert!(entries
        .iter()
        .any(|e| matches!(e, AuditLogEntry::V2(v2) if v2.envelope == expected_charlie_env)));

    let repo_binding = ws_a.repository_binding().unwrap();
    let report = verify_mixed_audit_log_integrity(
        &entries,
        Some(&repo_binding),
        Some(&ws_a.keys),
        Some(&ws_a.access.issued_certs),
        ws_a.format_activation.as_ref(),
    );
    assert!(report.ok, "{:?}", report.errors);

    let fresh_dir = dir.path().join("fresh_clone");
    fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh = KetWorkspaceServer::new(&fresh_dir, None, McpProfile::Full).unwrap();
    configure_replica_trust(&mut fresh, &ca_kp, &[&alice, &bob, &charlie, &dave]);
    remote::pull_url(&mut fresh, &repo_url, Some(&auth_a)).unwrap();
    assert_eq!(
        fresh.repo.graph.merkle_root_hex(),
        ws_a.repo.graph.merkle_root_hex()
    );
    assert_eq!(fresh.audit_entries().unwrap(), entries);

    server.stop();
}

#[test]
fn ketkeep_authorization_changes_conflicts_and_interrupted_retry() {
    let admin = "adm-527-e2e-auth";
    let (_srv_dir, mut server, ca_kp, base_url) = start_server_with_repo(admin, "acme", "auth527");
    let repo_url = format!("{base_url}/v1/repos/acme/auth527");
    let agent = http_agent();

    let dir = tempdir().unwrap();
    let src_a = dir.path().join("alice");
    let home_a = dir.path().join("alice_home");
    fs::create_dir_all(&src_a).unwrap();
    fs::write(src_a.join("svc_a.py"), "def fn_a():\n    return 'a0'\n").unwrap();
    fs::write(src_a.join("svc_b.py"), "def fn_b():\n    return 'b0'\n").unwrap();
    fs::write(src_a.join("svc_c.py"), "def fn_c():\n    return 'c0'\n").unwrap();

    let (_, _, alice) = init_ket_workspace_in(&src_a, "alice", Some(&home_a)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();

    let full_policy = CapabilityPolicy::operator_full();
    for kp in [&alice, &bob, &charlie] {
        enroll_actor(&agent, &base_url, admin, "acme", "auth527", kp, &full_policy);
    }
    let auth_a = RemoteAuth::bearer(issue_token(&agent, &base_url, admin, "acme", "auth527", "alice"));
    let auth_b = RemoteAuth::bearer(issue_token(&agent, &base_url, admin, "acme", "auth527", "bob"));
    let auth_c =
        RemoteAuth::bearer(issue_token(&agent, &base_url, admin, "acme", "auth527", "charlie"));

    let mut ws_a =
        KetWorkspaceServer::new_with_key_home(&src_a, None, McpProfile::Full, Some(home_a))
            .unwrap();
    configure_replica_trust(&mut ws_a, &ca_kp, &[&alice, &bob, &charlie]);
    let id_a = find_node(&ws_a, "svc_a", "fn_a");
    let id_b = find_node(&ws_a, "svc_b", "fn_b");
    let id_c = find_node(&ws_a, "svc_c", "fn_c");

    let v1_pid = ws_a
        .land_ops_patch_with_signer(
            "alice",
            "v1 base",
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
    let cs_base = build_signed_cs(
        &ws_a,
        &alice,
        "v2 base",
        vec![make_member(
            "p_auth_v2_base",
            "alice",
            &base_f,
            vec![v1_pid],
            &id_c,
            "def fn_c():\n    return 'base'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_base);
    remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();

    let src_b = dir.path().join("bob");
    fs::create_dir_all(&src_b).unwrap();
    let mut ws_b = KetWorkspaceServer::new(&src_b, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_b, &bob);
    configure_replica_trust(&mut ws_b, &ca_kp, &[&alice, &bob, &charlie]);
    remote::pull_url(&mut ws_b, &repo_url, Some(&auth_b)).unwrap();

    let src_c = dir.path().join("charlie");
    fs::create_dir_all(&src_c).unwrap();
    let mut ws_c = KetWorkspaceServer::new(&src_c, None, McpProfile::Full).unwrap();
    install_local_signer(&mut ws_c, &charlie);
    configure_replica_trust(&mut ws_c, &ca_kp, &[&alice, &bob, &charlie]);
    remote::pull_url(&mut ws_c, &repo_url, Some(&auth_c)).unwrap();

    let fa = ws_a.repo.frontier_id();
    let cs_a1 = build_signed_cs(
        &ws_a,
        &alice,
        "alice edits fn_a",
        vec![make_member(
            "p_alice_a1",
            "alice",
            &fa,
            vec!["p_auth_v2_base".into()],
            &id_a,
            "def fn_a():\n    return 'alice_1'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_a1);
    remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();

    let fc = ws_c.repo.frontier_id();
    let cs_c_conflict = build_signed_cs(
        &ws_c,
        &charlie,
        "charlie collides on fn_a inside 2-member atomic group",
        vec![
            make_member(
                "p_charlie_clean",
                "charlie",
                &fc,
                vec!["p_auth_v2_base".into()],
                &id_c,
                "def fn_c():\n    return 'clean_c'\n",
                false,
            ),
            make_member(
                "p_charlie_clash",
                "charlie",
                &fc,
                vec!["p_auth_v2_base".into()],
                &id_a,
                "def fn_a():\n    return 'clash_c'\n",
                false,
            ),
        ],
        None,
    );
    publish_cs(&mut ws_c, &cs_c_conflict);
    let c_before = ws_c.audit_entries().unwrap();
    let clash_err = remote::sync_url_with_reconcile(
        &mut ws_c,
        &repo_url,
        Some(&auth_c),
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
        3,
        MixedReconcileMode::Explicit,
    )
    .unwrap_err();
    assert!(
        clash_err.contains("MIXED_RECONCILIATION_CONFLICT"),
        "hosted conflict must fail closed: {clash_err}"
    );
    assert_eq!(ws_c.audit_entries().unwrap(), c_before);

    let fb = ws_b.repo.frontier_id();
    let bob_offline_cs = build_signed_cs(
        &ws_b,
        &bob,
        "bob edits fn_b offline",
        vec![make_member(
            "p_bob_b1",
            "bob",
            &fb,
            vec!["p_auth_v2_base".into()],
            &id_b,
            "def fn_b():\n    return 'bob_1'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_b, &bob_offline_cs);
    let orig_b_env = bob_offline_cs.envelope.clone();

    let pulled_b =
        remote::pull_url_with_reconcile(&mut ws_b, &repo_url, Some(&auth_b), MixedReconcileMode::Explicit)
            .unwrap();
    assert_eq!(pulled_b.reconciled_entries, 1);

    let fa2 = ws_a.repo.frontier_id();
    let cs_a2 = build_signed_cs(
        &ws_a,
        &alice,
        "alice advances before bob retries push",
        vec![make_member(
            "p_alice_a2",
            "alice",
            &fa2,
            vec!["p_alice_a1".into()],
            &id_c,
            "def fn_c():\n    return 'alice_2'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_a2);
    remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();

    let tightened = CapabilityPolicy {
        allowed_nodes: vec!["fn_unrelated_only".into()],
        ..CapabilityPolicy::operator_full()
    };
    enroll_actor(&agent, &base_url, admin, "acme", "auth527", &bob, &tightened);
    let denied_push_err = remote::sync_url_with_reconcile(
        &mut ws_b,
        &repo_url,
        Some(&auth_b),
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
        3,
        MixedReconcileMode::Explicit,
    )
    .unwrap_err();
    assert!(
        denied_push_err.contains("403") || denied_push_err.contains("Denied") || denied_push_err.contains("policy"),
        "KetKeep must independently reject reconciled push after actor policy tightening: {denied_push_err}"
    );

    enroll_actor(&agent, &base_url, admin, "acme", "auth527", &bob, &full_policy);
    let converged = remote::sync_url_with_reconcile(
        &mut ws_b,
        &repo_url,
        Some(&auth_b),
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
        4,
        MixedReconcileMode::Explicit,
    )
    .unwrap();
    assert_eq!(converged.pushed_entries, 1);
    let final_entries = ws_b.audit_entries().unwrap();
    assert_eq!(final_entries.len(), 5);
    match &final_entries[4] {
        AuditLogEntry::V2(v2) => assert_eq!(v2.envelope, orig_b_env),
        other => panic!("expected preserved Bob envelope after interrupted retry, got {other:?}"),
    }

    let revoke_resp = agent
        .post(format!("{base_url}/v1/ca/revoke"))
        .header("Authorization", format!("Bearer {admin}"))
        .send_json(json!({
            "certId": "cert-bob-revoked",
            "actorId": "bob",
            "reason": "key compromise",
            "exciseHistory": false,
        }))
        .unwrap();
    assert!(
        matches!(revoke_resp.status().as_u16(), 200 | 201),
        "revoke status: {}",
        revoke_resp.status().as_u16()
    );

    let fa3 = ws_a.repo.frontier_id();
    let cs_a3 = build_signed_cs(
        &ws_a,
        &alice,
        "alice post-revocation commit",
        vec![make_member(
            "p_alice_a3",
            "alice",
            &fa3,
            vec!["p_alice_a2".into()],
            &id_a,
            "def fn_a():\n    return 'alice_3'\n",
            false,
        )],
        None,
    );
    remote::pull_url(&mut ws_a, &repo_url, Some(&auth_a)).unwrap();
    let _ = cs_a3;
    let fa3_latest = ws_a.repo.frontier_id();
    let cs_a3_real = build_signed_cs(
        &ws_a,
        &alice,
        "alice post-revocation commit",
        vec![make_member(
            "p_alice_a3_real",
            "alice",
            &fa3_latest,
            vec!["p_bob_b1".into()],
            &id_a,
            "def fn_a():\n    return 'alice_3'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_a, &cs_a3_real);
    remote::push_url(&ws_a, &repo_url, Some(&auth_a)).unwrap();

    let fb2 = ws_b.repo.frontier_id();
    let bob_post_crl_cs = build_signed_cs(
        &ws_b,
        &bob,
        "bob diverged after CA CRL revocation",
        vec![make_member(
            "p_bob_after_crl",
            "bob",
            &fb2,
            vec!["p_bob_b1".into()],
            &id_b,
            "def fn_b():\n    return 'bob_after_crl'\n",
            false,
        )],
        None,
    );
    publish_cs(&mut ws_b, &bob_post_crl_cs);
    let b_before_crl = ws_b.audit_entries().unwrap();
    let crl_err = remote::pull_url_with_reconcile(
        &mut ws_b,
        &repo_url,
        Some(&auth_a),
        MixedReconcileMode::Explicit,
    )
    .unwrap_err();
    assert!(
        crl_err.contains("MIXED_RECONCILIATION_AUTHORIZATION_DENIED") || crl_err.contains("revoked"),
        "revoked author via remote CRL must fail closed during reconciliation: {crl_err}"
    );
    assert_eq!(ws_b.audit_entries().unwrap(), b_before_crl);

    server.stop();
}
