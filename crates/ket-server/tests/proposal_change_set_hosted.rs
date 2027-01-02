//! Hosted `ket-server` (`KetKeep`) integration test for `#394`:
//! Multi-actor v2 change-set proposals without signature consolidation, independent
//! `ket-proposal-approve-v3:` authorization, key-alias rejection, and strict separation
//! between local verified finality and hosted `KetKeep` review/verifier gates.

use ket_core::{ActorType, CausalPatch, GraphOp, Principal};
use ket_crypto::change_set::{
    member_patch_digest_hex, proposal_approval_v3_signing_payload, proposal_selection_digest,
    sign_format_activation, ChangeSetWriteGate, FormatActivationPayload, IntendedMemberOperation,
    ProposalApprovalV3Payload, ProposalSelection, ProposalSelectionMember, RepositoryBinding,
    MIN_WRITE_PROTOCOL_VERSION_V2, PROPOSAL_APPROVAL_V3_VERSION, PROTOCOL_VERSION,
};
use ket_crypto::{
    sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, OrgCapabilityPolicy, ShortLivedCert,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::workspace::{ChangeSetPublicationOptions, ChangeSetPublicationOutcome};
use ket_workspace::{init_ket_workspace_with_options, InitKeyMode, KetWorkspaceServer, McpProfile};
use ket_server::tenant::{ApproveProposalRequest, CreateProposalRequest, TenantCaller};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

static HOSTED_PATCH_SEQ: AtomicUsize = AtomicUsize::new(1);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_767_225_600, |d| d.as_secs())
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

fn land_v2_member(
    ws: &mut KetWorkspaceServer,
    actor_key: &ActorKeyPair,
    actor_cert: &ShortLivedCert,
    symbol: &str,
    new_body: &str,
    intent: &str,
) -> (String, String, String) {
    let base_frontier = ws.repo.frontier_id();
    let node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == symbol)
        .unwrap()
        .clone();
    let seq = HOSTED_PATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = format!("p_{}_{}", seq, actor_key.actor_id);
    let patch = CausalPatch {
        id: pid.clone(),
        author: actor_key.actor_id.clone(),
        intent: intent.to_owned(),
        goal_id: None,
        base_frontier: base_frontier.clone(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: node.id.clone(),
            new_body: new_body.to_owned(),
            new_edges: node.edges.clone(),
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: actor_key.actor_id.clone(),
            actor_type: ActorType::Agent,
            delegated_by: actor_cert.issuer_id.clone(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![node.id],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    let candidate = ws
        .build_change_set_candidate(
            &actor_key.actor_id,
            intent,
            None,
            BTreeMap::new(),
            &base_frontier,
            "dev",
            "immediate",
            Some(actor_cert),
            std::slice::from_ref(&patch),
            false,
        )
        .unwrap();
    let digest = member_patch_digest_hex(&candidate.members[0]).unwrap();
    let intended = vec![IntendedMemberOperation::from_causal_patch(&patch)];
    let repo_binding = ws.repository_binding().unwrap();
    let (signed, binding) = candidate
        .review_and_sign_with_key(
            actor_key,
            Some(actor_cert),
            &repo_binding,
            "dev",
            &intended,
            unix_now(),
        )
        .unwrap();

    let empty_cosigners = BTreeMap::new();
    let mut opts = ChangeSetPublicationOptions::new(&empty_cosigners);
    opts.verify.expected_target_track = Some("dev");
    opts.verify.author_cert = Some(actor_cert);
    opts.verify.expected_candidate_binding = Some(&binding);
    opts.verify.now_unix = Some(unix_now());
    let outcome = ws
        .land_signed_change_set_for_publication_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &signed,
            &opts,
        )
        .unwrap();
    match outcome {
        ChangeSetPublicationOutcome::Landed { report, .. } => {
            (report.change_set_id, pid, digest)
        }
        other => panic!("expected Landed, got {other:?}"),
    }
}

#[test]
fn hosted_ketkeep_multi_actor_v2_proposal_verifies_v3_approval_and_keeps_local_finality_distinct()
{
    let server_dir = tempdir().unwrap();
    let admin_token = "admin-secret-394";
    let cfg = KetServerConfig::local(server_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let server = KetServerHandle::start(cfg).unwrap();
    let agent = http_agent();
    let base = server.addr.clone();

    let org_policy = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    assert_eq!(
        agent
            .post(&format!("{base}/v1/orgs"))
            .header("Authorization", &format!("Bearer {admin_token}"))
            .send_json(json!({
                "orgId": "acme",
                "displayName": "Acme",
                "policy": org_policy
            }))
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        agent
            .post(&format!("{base}/v1/orgs/acme/repos"))
            .header("Authorization", &format!("Bearer {admin_token}"))
            .send_json(json!({
                "repo": "app",
                "description": "ket-394 hosted change-set proposal test"
            }))
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    let ws_dir = tempdir().unwrap();
    let src_dir = ws_dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(
        src_dir.join("app.ts"),
        "export function alpha(): number { return 1; }\nexport function beta(): number { return 2; }\n",
    )
    .unwrap();

    let key_home = tempdir().unwrap();
    let (_, _, operator) = init_ket_workspace_with_options(
        &src_dir,
        Some("operator"),
        Some(key_home.path()),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        &src_dir,
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws.keys
        .register_public_key("operator", &operator.public_key_b64);
    ws.policies
        .insert("operator".to_owned(), CapabilityPolicy::operator_full());
    ws.human_actors.insert("operator".to_owned());
    ws.trusted_cas
        .insert("operator".to_owned(), operator.public_only());

    let alice_kp = ActorKeyPair::generate("alice").unwrap();
    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    let reviewer_kp = ActorKeyPair::generate("reviewer").unwrap();
    let alias_kp = ActorKeyPair {
        actor_id: "alice-alias".to_owned(),
        algorithm: alice_kp.algorithm.clone(),
        public_key_b64: alice_kp.public_key_b64.clone(),
        private_key_b64: alice_kp.private_key_b64.clone(),
    };
    let now = unix_now();
    let make_cert = |kp: &ActorKeyPair, ws_id: &str| {
        sign_cert(
            &operator,
            ShortLivedCert {
                cert_id: format!("cert-{}-1", kp.actor_id),
                actor_id: kp.actor_id.clone(),
                issuer_id: operator.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now + 3600,
                subject_public_key_b64: kp.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_owned()],
                scope: Some(CertScope {
                    allowed_repos: vec![ws_id.to_owned()],
                    allowed_modules: vec!["*".to_owned()],
                    allowed_read_modules: vec!["*".to_owned()],
                    allowed_tracks: vec!["*".to_owned()],
                    can_land_lens: true,
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap()
    };
    let ws_id = ws.workspace_id();
    let alice_cert = make_cert(&alice_kp, &ws_id);
    let bob_cert = make_cert(&bob_kp, &ws_id);

    for kp in [&operator, &alice_kp, &bob_kp, &reviewer_kp, &alias_kp] {
        ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
        ws.policies
            .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
        let mut enroll_policy = CapabilityPolicy::operator_full();
        let can_approve = kp.actor_id == "reviewer" || kp.actor_id == "alice-alias";
        enroll_policy.can_approve_proposals = can_approve;
        if can_approve {
            enroll_policy.can_approve_tracks = vec!["*".to_owned()];
        }
        let resp = agent
            .post(&format!("{base}/v1/repos/acme/app/actors"))
            .header("Authorization", &format!("Bearer {admin_token}"))
            .send_json(json!({
                "actorId": kp.actor_id,
                "publicKeyB64": kp.public_key_b64,
                "policy": enroll_policy,
            }))
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    let tok_resp = agent
        .post(&format!("{base}/v1/repos/acme/app/tokens"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": "operator",
            "canWrite": true,
            "canManagePolicy": true,
            "ttlSecs": 3600
        }))
        .unwrap();
    assert!(tok_resp.status().is_success());
    let tok_json: serde_json::Value = tok_resp.into_body().read_json().unwrap();
    let alice_token = tok_json["token"].as_str().unwrap().to_owned();
    ws.access
        .issued_certs
        .insert(alice_cert.cert_id.clone(), alice_cert.clone());
    ws.access
        .issued_certs
        .insert(bob_cert.cert_id.clone(), bob_cert.clone());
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
            timestamp: now,
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        Some(now),
    )
    .unwrap();

    let (cs_alice, pid_alice, digest_alice) = land_v2_member(
        &mut ws,
        &alice_kp,
        &alice_cert,
        "alpha",
        "export function alpha(): number { return 10; }",
        "Alice updates alpha",
    );
    let (cs_bob, pid_bob, digest_bob) = land_v2_member(
        &mut ws,
        &bob_kp,
        &bob_cert,
        "beta",
        "export function beta(): number { return 20; }",
        "Bob updates beta",
    );
    assert_ne!(cs_alice, cs_bob);

    ws.persist_all().unwrap();
    let remote_url = format!("{base}/v1/repos/acme/app");
    let auth = RemoteAuth::bearer(alice_token);
    remote::push_url(&ws, &remote_url, Some(&auth)).unwrap();

    let caller_alice = TenantCaller {
        org: "acme".to_owned(),
        repo: "app".to_owned(),
        actor_id: "alice".to_owned(),
        is_admin: false,
        can_write: true,
        can_manage_policy: false,
        cert: None,
        cert_chain: vec![],
    };
    let prop = server
        .manager
        .create_proposal(
            &caller_alice,
            CreateProposalRequest {
                slug: "hosted-multi-cs".to_owned(),
                author: "alice".to_owned(),
                base_track: Some("prod".to_owned()),
                patch_ids: vec![pid_alice.clone(), pid_bob.clone()],
            },
        )
        .unwrap();
    assert!(prop.all_authors().contains("alice"));
    assert!(prop.all_authors().contains("bob"));

    let selection = ProposalSelection {
        members: vec![
            ProposalSelectionMember {
                change_set_id: cs_alice,
                member_index: 0,
                patch_digest_sha512: digest_alice,
                patch_id: pid_alice,
            },
            ProposalSelectionMember {
                change_set_id: cs_bob,
                member_index: 0,
                patch_digest_sha512: digest_bob,
                patch_id: pid_bob,
            },
        ],
        protocol_version: PROTOCOL_VERSION,
    };
    let sel_digest = proposal_selection_digest(&selection).unwrap();
    let genesis_root = ws.genesis_graph.merkle_root_hex();
    let repo_binding = RepositoryBinding::from_genesis_root(genesis_root.clone()).unwrap();

    let alias_ts = unix_now();
    let alias_payload = ProposalApprovalV3Payload {
        approver_cert_digest_sha256: None,
        approver_cert_id: None,
        approver_id: "alice-alias".to_owned(),
        base_frontier: prop.base_frontier.clone(),
        genesis_merkle_root_sha512: genesis_root.clone(),
        nonce: "nonce-alias-1".to_owned(),
        protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
        revision: prop.revision.unwrap_or(1),
        selection_digest_sha512: sel_digest.clone(),
        slug: "hosted-multi-cs".to_owned(),
        target_track: "prod".to_owned(),
        timestamp: alias_ts,
        workspace_id: repo_binding.workspace_id.clone(),
    };
    let alias_sig = alias_kp
        .sign_bytes(&proposal_approval_v3_signing_payload(&alias_payload).unwrap())
        .unwrap();
    let caller_alias = TenantCaller {
        actor_id: "alice-alias".to_owned(),
        ..caller_alice.clone()
    };
    let alias_res = server.manager.approve_proposal(
        &caller_alias,
        "hosted-multi-cs",
        &ApproveProposalRequest {
            approver_id: "alice-alias".to_owned(),
            approver_signature: alias_sig,
            target_track: Some("prod".to_owned()),
            nonce: "nonce-alias-1".to_owned(),
            timestamp: alias_ts,
            approver_cert: None,
            approver_cert_chain: vec![],
        },
    );
    assert!(
        alias_res.is_err(),
        "key-alias approver must be rejected on hosted ket-server"
    );

    let rev_ts = unix_now();
    let v3_payload = ProposalApprovalV3Payload {
        approver_cert_digest_sha256: None,
        approver_cert_id: None,
        approver_id: "reviewer".to_owned(),
        base_frontier: prop.base_frontier.clone(),
        genesis_merkle_root_sha512: genesis_root,
        nonce: "nonce-rev-v3-1".to_owned(),
        protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
        revision: prop.revision.unwrap_or(1),
        selection_digest_sha512: sel_digest.clone(),
        slug: "hosted-multi-cs".to_owned(),
        target_track: "prod".to_owned(),
        timestamp: rev_ts,
        workspace_id: repo_binding.workspace_id,
    };
    let v3_sig = reviewer_kp
        .sign_bytes(&proposal_approval_v3_signing_payload(&v3_payload).unwrap())
        .unwrap();
    let caller_reviewer = TenantCaller {
        actor_id: "reviewer".to_owned(),
        ..caller_alice
    };
    let approved = server
        .manager
        .approve_proposal(
            &caller_reviewer,
            "hosted-multi-cs",
            &ApproveProposalRequest {
                approver_id: "reviewer".to_owned(),
                approver_signature: v3_sig,
                target_track: Some("prod".to_owned()),
                nonce: "nonce-rev-v3-1".to_owned(),
                timestamp: rev_ts,
                approver_cert: None,
                approver_cert_chain: vec![],
            },
        )
        .unwrap();
    assert_eq!(approved.approvals.len(), 1);
    assert_eq!(approved.approvals[0].approval_version, Some(3));
    assert_eq!(
        approved.approvals[0].selection_digest_sha512.as_deref(),
        Some(sel_digest.as_str())
    );
    assert!(
        ws.finality.records.contains_key(&approved.patch_ids[0])
            && ws.finality.records.contains_key(&approved.patch_ids[1]),
        "local verified finality must remain settled on the local workspace"
    );
    let (_, track_state) = server.manager.get_repo_tracks("acme", "app").unwrap();
    let prod_track_patches = track_state
        .tracks
        .get("prod")
        .map_or_default(|t| t.patch_ids.clone());
    assert!(
        !prod_track_patches.contains(&approved.patch_ids[0])
            && !prod_track_patches.contains(&approved.patch_ids[1]),
        "hosted proposal review approval must remain distinct from hosted track integration"
    );

    drop(server);
}
