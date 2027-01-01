//! Tests for the shared zero-trust `ket-change-set-v1` client signer contract (`#389`).

use ket_agent::{
    AgentSigner, ClientChangeSetSigner, IntendedMemberOperation, PreparedChangeSetCandidate,
};
use ket_core::{ActorType, Assumption, Edge, EdgeKind, GraphOp, Principal, Witness};
use ket_crypto::change_set::{
    verify_atomic_change_set_crypto, ApplicationConstraints, AuthorizationContext,
    ChangeSetErrorCode, MemberPatchPayload, RepositoryBinding, PROTOCOL_VERSION,
};
use ket_crypto::{cert_digest_sha256, sign_cert, ActorKeyPair, CertScope, KeyRegistry, ShortLivedCert};
use std::collections::BTreeMap;

fn sample_repo() -> RepositoryBinding {
    RepositoryBinding::from_genesis_root("b2".repeat(64)).expect("valid sample repo")
}

fn make_cert(ca: &ActorKeyPair, subject: &ActorKeyPair) -> ShortLivedCert {
    sign_cert(
        ca,
        ShortLivedCert {
            cert_id: format!("cert-{}-1", subject.actor_id),
            actor_id: subject.actor_id.clone(),
            issuer_id: ca.actor_id.clone(),
            not_before: 1_000,
            not_after: 5_000,
            subject_public_key_b64: subject.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                pinned_goal_id: Some("goal-client".to_owned()),
                allowed_tracks: vec!["dev".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap()
}

fn build_intended_and_member(
    patch_id: &str,
    author: &str,
    node_id: &str,
    parents: Vec<String>,
    edges: Vec<Edge>,
    co_signed: bool,
) -> (IntendedMemberOperation, MemberPatchPayload) {
    let principal = Some(Principal {
        actor_id: author.to_owned(),
        actor_type: ActorType::Agent,
        delegated_by: "operator-root".to_owned(),
        session_id: Some("sess-client-1".to_owned()),
    });
    let intended = IntendedMemberOperation {
        author: author.to_owned(),
        principal: principal.clone(),
        intent: format!("Edit {node_id}"),
        goal_id: Some("goal-client".to_owned()),
        parents: parents.clone(),
        assumes: vec![Assumption::BehaviorTag {
            node_id: node_id.to_owned(),
            tag: "verified".to_owned(),
            expected_present: true,
        }],
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.to_owned(),
            new_body: format!("export function {node_id}() {{ return 42; }}"),
            new_edges: edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![Witness {
            id: format!("w_{node_id}"),
            description: "check".to_owned(),
            code: "true".to_owned(),
            target_nodes: vec![node_id.to_owned()],
        }],
        read_deps: vec![node_id.to_owned()],
        removed_witnesses: Vec::new(),
        co_signed,
        metadata: BTreeMap::from([("ket.trace".to_owned(), "client".to_owned())]),
    };
    let member = MemberPatchPayload {
        assumes: intended.assumes.clone(),
        author: intended.author.clone(),
        base_frontier: "F7".to_owned(),
        co_signed,
        goal_id: intended.goal_id.clone(),
        intent: intended.intent.clone(),
        metadata: intended.metadata.clone(),
        mutates: intended.mutates.clone(),
        parents,
        patch_id: patch_id.to_owned(),
        principal,
        protocol_version: PROTOCOL_VERSION,
        read_deps: intended.read_deps.clone(),
        removed_witnesses: intended.removed_witnesses.clone(),
        witnesses: intended.witnesses.clone(),
    };
    (intended, member)
}

#[test]
fn agent_signer_exposes_shared_client_change_set_signer_and_keeps_private_key_local() {
    let repo = sample_repo();
    let ca = ActorKeyPair::generate("root-ca").unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let cert = make_cert(&ca, &alice);

    let agent_signer = AgentSigner::new(alice.clone(), cert.clone()).unwrap();
    let cs_signer = agent_signer.change_set_signer().unwrap();

    assert_eq!(cs_signer.actor_id(), "alice");
    assert!(cs_signer.public_key().private_key_b64.is_none());
    let debug_str = format!("{cs_signer:?}");
    assert!(!debug_str.contains(alice.private_key_b64.as_deref().unwrap()));

    let (intended_0, member_0) =
        build_intended_and_member("p_1_alice", "alice", "fn_a", vec!["p_0_root".to_owned()], Vec::new(), false);
    let (intended_1, member_1) = build_intended_and_member(
        "p_2_alice",
        "alice",
        "fn_b",
        vec!["p_1_alice".to_owned()],
        Vec::new(),
        false,
    );

    let candidate = PreparedChangeSetCandidate::build(
        repo.clone(),
        "alice".to_owned(),
        intended_0.principal.clone(),
        "F7".to_owned(),
        vec!["p_0_root".to_owned()],
        "Client reviewed multi-patch landing".to_owned(),
        Some("goal-client".to_owned()),
        BTreeMap::from([(
            ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
            "op-client-001".to_owned(),
        )]),
        AuthorizationContext {
            cert_digest_sha256: Some(cert_digest_sha256(&cert)),
            cert_id: Some(cert.cert_id.clone()),
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: "dev".to_owned(),
        },
        ApplicationConstraints::atomic_default(false),
        vec![member_0, member_1],
    )
    .unwrap();

    let (signed, binding) = cs_signer
        .review_and_sign_candidate(&repo, "dev", &[intended_0, intended_1], &candidate, 2_000)
        .unwrap();
    assert_eq!(binding, candidate.candidate_binding);
    assert_eq!(signed.members.len(), 2);

    let signed_json = serde_json::to_string(&signed).unwrap();
    assert!(!signed_json.contains(alice.private_key_b64.as_deref().unwrap()));

    let mut reg = KeyRegistry::default();
    reg.register_public_key("alice", &alice.public_key_b64);
    let empty_certs = BTreeMap::new();
    let verified = verify_atomic_change_set_crypto(
        &signed,
        &repo,
        &reg,
        Some(&cert),
        &empty_certs,
        true,
        None,
    )
    .unwrap();
    assert_eq!(verified.candidate_binding, binding);
}

#[test]
fn rejects_daemon_tampered_reordered_omitted_or_wrong_scope_candidates_before_signing() {
    let repo = sample_repo();
    let ca = ActorKeyPair::generate("root-ca").unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let cert = make_cert(&ca, &alice);
    let signer = ClientChangeSetSigner::from_key_and_cert(alice, cert.clone()).unwrap();

    let (intended_0, member_0) =
        build_intended_and_member("p_1_alice", "alice", "fn_a", Vec::new(), Vec::new(), false);
    let (intended_1, member_1) =
        build_intended_and_member("p_2_alice", "alice", "fn_b", Vec::new(), Vec::new(), false);

    let candidate = PreparedChangeSetCandidate::build(
        repo.clone(),
        "alice".to_owned(),
        intended_0.principal.clone(),
        "F7".to_owned(),
        Vec::new(),
        "Two patch set".to_owned(),
        Some("goal-client".to_owned()),
        BTreeMap::new(),
        AuthorizationContext {
            cert_digest_sha256: Some(cert_digest_sha256(&cert)),
            cert_id: Some(cert.cert_id.clone()),
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: "dev".to_owned(),
        },
        ApplicationConstraints::atomic_default(false),
        vec![member_0, member_1],
    )
    .unwrap();

    let mut tampered_op = candidate.clone();
    tampered_op.members[1].intent = "Injected backdoor".to_owned();
    let err = signer
        .review_and_sign_candidate(
            &repo,
            "dev",
            &[intended_0.clone(), intended_1.clone()],
            &tampered_op,
            2_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CandidateBindingMismatch);

    let mut omitted = candidate.clone();
    omitted.members.pop();
    let err = signer
        .review_and_sign_candidate(
            &repo,
            "dev",
            &[intended_0.clone(), intended_1.clone()],
            &omitted,
            2_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::AtomicLandingIncomplete);

    let mut reordered = candidate.clone();
    reordered.members.swap(0, 1);
    let err = signer
        .review_and_sign_candidate(
            &repo,
            "dev",
            &[intended_0.clone(), intended_1.clone()],
            &reordered,
            2_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CandidateBindingMismatch);

    let mut wrong_binding = candidate.clone();
    wrong_binding.candidate_binding.candidate_digest_sha512 = "00".repeat(64);
    let err = signer
        .review_and_sign_candidate(
            &repo,
            "dev",
            &[intended_0.clone(), intended_1.clone()],
            &wrong_binding,
            2_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CandidateBindingMismatch);

    let wrong_repo = RepositoryBinding::from_genesis_root("cc".repeat(64)).unwrap();
    let err = signer
        .review_and_sign_candidate(
            &wrong_repo,
            "dev",
            &[intended_0.clone(), intended_1.clone()],
            &candidate,
            2_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::RepositoryMismatch);

    let err = signer
        .review_and_sign_candidate(
            &repo,
            "dev",
            &[intended_0, intended_1],
            &candidate,
            6_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CredentialRejected);
}

#[test]
fn independent_client_cosigning_reviews_manifest_and_enforces_separation_of_duties() {
    let repo = sample_repo();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let alice_signer = ClientChangeSetSigner::from_key(alice.clone()).unwrap();
    let bob_signer = ClientChangeSetSigner::from_key(bob.clone()).unwrap();

    let net_edge = Edge {
        to: "https://example.com".into(),
        kind: EdgeKind::EffectNet,
    };
    let (intended, member) =
        build_intended_and_member("p_1_alice", "alice", "fn_net", Vec::new(), vec![net_edge], true);
    let candidate = PreparedChangeSetCandidate::build(
        repo.clone(),
        "alice".to_owned(),
        intended.principal.clone(),
        "F7".to_owned(),
        Vec::new(),
        "Net effect edit".to_owned(),
        Some("goal-client".to_owned()),
        BTreeMap::new(),
        AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: "dev".to_owned(),
        },
        ApplicationConstraints::atomic_default(true),
        vec![member],
    )
    .unwrap();

    let (mut signed, _) = alice_signer
        .review_and_sign_candidate(&repo, "dev", &[intended], &candidate, 2_000)
        .unwrap();

    let mut keys = KeyRegistry::default();
    keys.register_public_key("alice", &alice.public_key_b64);
    keys.register_public_key("bob", &bob.public_key_b64);
    let empty_certs = BTreeMap::new();

    let self_err = alice_signer
        .cosign_reviewed_change_set(&signed, &repo, &keys, None, &empty_certs, &["effects"], 2_000)
        .unwrap_err();
    assert_eq!(self_err.code, ChangeSetErrorCode::SelfCosignForbidden);

    let cosig = bob_signer
        .cosign_reviewed_change_set(&signed, &repo, &keys, None, &empty_certs, &["effects"], 2_000)
        .unwrap();
    signed.envelope.cosignatures.push(cosig);

    let verified =
        verify_atomic_change_set_crypto(&signed, &repo, &keys, None, &empty_certs, true, None)
            .unwrap();
    assert_eq!(verified.verified_cosigners, vec!["bob".to_owned()]);
}
