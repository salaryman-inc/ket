//! Interoperable vector, full/partial verification, live authority, policy, replay, and cache tests
//! exercising the production `ket_crypto::change_set` contract (`#389`).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_core::{
    ActorType, Assumption, CausalPatch, Contract, Edge, EdgeKind, GraphOp, NodeKind, Principal,
    SemanticNode, Witness,
};
use ket_crypto::change_set::{
    cosign_change_set, generate_authorized_partial_read, generate_inclusion_proof,
    generate_inclusion_proof_with_tombstones, jcs_encode, log_entry_v2_hash, parse_canonical_json,
    parse_canonical_struct, sign_change_set, sign_format_activation, sign_proposal_approval_v3,
    verify_atomic_change_set_crypto, verify_change_set_for_landing, verify_downgrade_guard,
    verify_format_activation_record, verify_inclusion_proof, verify_partial_change_set,
    verify_proposal_approval_v3, ApplicationConstraints, AuthorizationContext,
    BoundedChangeSetVerificationCache, CandidateContentBinding, ChangeSetBuildParams,
    ChangeSetEnvelope, ChangeSetErrorCode, ChangeSetReplayGuard, ChangeSetWriteGate,
    ExcisedLeafTombstone, FormatActivationPayload, FormatActivationRecord, LiveAuthorityContext,
    LogEntryV2Body, MemberInclusionProof, MemberPatchPayload, MemberReadScope,
    MemberVerificationContext, PartialAuthorizationKind, PartialVerificationAuthorization,
    PersistentInvariant, PersistentInvariantKind, ProposalApprovalV3, ProposalApprovalV3Payload,
    ProposalSelection, ProposalSelectionMember, ReplayPolicy, RepositoryBinding, RetainedMember,
    SignedChangeSet, VerificationOptions, PROTOCOL_VERSION,
};
use ket_crypto::{
    cert_digest_sha256, fast_sha512, issue_signed_cert, sign_cert, sign_crl, sign_patch,
    verify_patch_signature, ActorKeyPair, CapabilityPolicy, CertScope, CrlEntry, KeyRegistry,
    ShortLivedCert, SignedCrl,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn load_vectors_bundle() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/change-sets/vectors/v1/vectors.json");
    let raw = fs::read_to_string(&path).expect("read vectors.json");
    serde_json::from_str(&raw).expect("parse vectors.json")
}

fn build_key_registry_from_vectors(bundle: &Value) -> KeyRegistry {
    let mut registry = KeyRegistry::default();
    for (actor_id, ident) in bundle["identities"].as_object().expect("identities") {
        let pk_b64 = ident["publicKeyB64"].as_str().expect("publicKeyB64");
        registry.register_public_key(actor_id, pk_b64);
    }
    registry
}

fn sample_repo() -> RepositoryBinding {
    RepositoryBinding::from_genesis_root("a1".repeat(64)).expect("valid sample repo")
}

fn sample_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    node_id: &str,
    edges: Vec<Edge>,
    parents: Vec<String>,
    co_signed: bool,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: vec![Assumption::BehaviorTag {
            node_id: node_id.to_owned(),
            tag: "pure".to_owned(),
            expected_present: true,
        }],
        author: author.to_owned(),
        base_frontier: base_frontier.to_owned(),
        co_signed,
        goal_id: Some("goal-389".to_owned()),
        intent: format!("Update {node_id}"),
        metadata: BTreeMap::from([("ket.source".to_owned(), "unit".to_owned())]),
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.to_owned(),
            new_body: format!("pub fn {node_id}() {{}}"),
            new_edges: edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents,
        patch_id: patch_id.to_owned(),
        principal: Some(Principal {
            actor_id: author.to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "operator-root".to_owned(),
            session_id: Some("sess-389".to_owned()),
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![node_id.to_owned()],
        removed_witnesses: Vec::new(),
        witnesses: vec![Witness {
            id: format!("w_{node_id}"),
            description: format!("witness for {node_id}"),
            code: "assert!(true);".to_owned(),
            target_nodes: vec![node_id.to_owned()],
        }],
    }
}

fn default_params(
    repo: &RepositoryBinding,
    author: &str,
    base_frontier: &str,
    target_track: &str,
    requires_cosign: bool,
    cert: Option<&ShortLivedCert>,
) -> ChangeSetBuildParams {
    let (cert_id, cert_digest_sha256) = match cert {
        Some(c) => (Some(c.cert_id.clone()), Some(cert_digest_sha256(c))),
        None => (None, None),
    };
    ChangeSetBuildParams {
        repository: repo.clone(),
        author: author.to_owned(),
        principal: Some(Principal {
            actor_id: author.to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "operator-root".to_owned(),
            session_id: Some("sess-389".to_owned()),
        }),
        base_frontier: base_frontier.to_owned(),
        parents: vec!["p_0_root".to_owned()],
        intent: "Contract test change set".to_owned(),
        goal_id: Some("goal-389".to_owned()),
        metadata: BTreeMap::from([(
            ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
            "op-389-001".to_owned(),
        )]),
        authorization_context: AuthorizationContext {
            cert_digest_sha256,
            cert_id,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: target_track.to_owned(),
        },
        application_constraints: ApplicationConstraints {
            persistent_invariants: vec![PersistentInvariant {
                description: Some("API contract stays aligned".to_owned()),
                id: "inv_api_v1".to_owned(),
                kind: PersistentInvariantKind::Contract,
                target_nodes: vec!["fn_a".to_owned()],
            }],
            ..ApplicationConstraints::atomic_default(requires_cosign)
        },
    }
}

#[test]
fn validates_all_spec_v1_positive_vectors_with_production_verifier() {
    let bundle = load_vectors_bundle();
    let registry = build_key_registry_from_vectors(&bundle);
    let empty_certs = BTreeMap::new();
    let cache = BoundedChangeSetVerificationCache::new(16);

    for vec in bundle["positiveVectors"].as_array().expect("positiveVectors") {
        let id = vec["id"].as_str().expect("vector id");
        let mode = vec["mode"].as_str().expect("vector mode");
        let expected = &vec["expected"];
        let expected_repo: RepositoryBinding =
            serde_json::from_value(vec["expectedRepository"].clone())
                .unwrap_or_else(|e| panic!("repo decode failed for '{id}': {e}"));
        let envelope: ChangeSetEnvelope = serde_json::from_value(vec["envelope"].clone())
            .unwrap_or_else(|e| panic!("envelope decode failed for '{id}': {e}"));

        match mode {
            "atomic_landing" | "selective_revert" => {
                let members: Vec<MemberPatchPayload> =
                    serde_json::from_value(vec["members"].clone())
                        .unwrap_or_else(|e| panic!("members decode failed for '{id}': {e}"));
                let signed = SignedChangeSet {
                    envelope: envelope.clone(),
                    members: members.clone(),
                };
                let verified = verify_atomic_change_set_crypto(
                    &signed,
                    &expected_repo,
                    &registry,
                    None,
                    &empty_certs,
                    true,
                    Some(&cache),
                )
                .unwrap_or_else(|e| panic!("positive vector '{id}' failed: {e}"));

                assert_eq!(verified.change_set_id, expected["changeSetId"].as_str().unwrap());
                assert_eq!(
                    verified.members_root_sha512,
                    expected["membersRootSha512"].as_str().unwrap()
                );
                assert_eq!(
                    verified.canonical_header_sha512,
                    expected["canonicalHeaderSha512"].as_str().unwrap()
                );
                assert_eq!(
                    verified.author_signing_payload_sha512,
                    expected["authorSigningPayloadSha512"].as_str().unwrap()
                );

                let expected_digests: Vec<String> = expected["memberPatchDigestsSha512"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(verified.member_patch_digests_sha512, expected_digests);

                let expected_leaves: Vec<String> = expected["memberLeafHashesSha512"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(verified.member_leaf_hashes_sha512, expected_leaves);

                let expected_proofs: Vec<MemberInclusionProof> =
                    serde_json::from_value(expected["inclusionProofs"].clone()).unwrap();
                assert_eq!(expected_proofs.len(), members.len());
                for (idx, (member, exp_proof)) in
                    members.iter().zip(expected_proofs.iter()).enumerate()
                {
                    let generated = generate_inclusion_proof(&members, idx).unwrap();
                    assert_eq!(&generated, exp_proof, "proof mismatch at {id}[{idx}]");
                    verify_inclusion_proof(
                        member,
                        &generated,
                        envelope.header.member_count,
                        &verified.members_root_sha512,
                    )
                    .unwrap();
                }

                let canonical_env = String::from_utf8(jcs_encode(&envelope).unwrap()).unwrap();
                let round_trip: ChangeSetEnvelope =
                    parse_canonical_struct(&canonical_env).unwrap();
                assert_eq!(round_trip, envelope);
            }
            "partial_retention" => {
                let retained: Vec<RetainedMember> =
                    serde_json::from_value(vec["retainedMembers"].clone()).unwrap();
                let tombstones: Vec<ExcisedLeafTombstone> =
                    serde_json::from_value(vec["excisedLeafTombstones"].clone()).unwrap();
                let auth = PartialVerificationAuthorization::ExcisionRetention {
                    tombstones: &tombstones,
                    excised_actor: "carol",
                    excision_authorized_by: "bob-reviewer",
                    authority: None,
                };
                let verified = verify_partial_change_set(
                    &envelope,
                    &retained,
                    &expected_repo,
                    &registry,
                    None,
                    &empty_certs,
                    &auth,
                    Some(&cache),
                )
                .unwrap_or_else(|e| panic!("partial_retention '{id}' failed: {e}"));
                assert_eq!(verified.change_set_id, expected["changeSetId"].as_str().unwrap());
                assert_eq!(
                    verified.authorization_kind,
                    PartialAuthorizationKind::ExcisionRetentionVerified
                );
                for item in &retained {
                    let regenerated = generate_inclusion_proof_with_tombstones(
                        envelope.header.member_count,
                        &retained,
                        &tombstones,
                        item.index,
                    )
                    .unwrap();
                    assert_eq!(regenerated, item.inclusion_proof);
                }
            }
            "proposal_approval" => {
                let retained: Vec<RetainedMember> =
                    serde_json::from_value(vec["retainedMembers"].clone()).unwrap();
                let selection: ProposalSelection =
                    serde_json::from_value(vec["proposalSelection"].clone()).unwrap();
                let approval: ProposalApprovalV3 =
                    serde_json::from_value(vec["proposalApproval"].clone()).unwrap();
                let auth = PartialVerificationAuthorization::ProposalApproval {
                    selection: &selection,
                    approval: &approval,
                    expected_slug: &approval.payload.slug,
                    expected_revision: approval.payload.revision,
                    expected_target_track: &approval.payload.target_track,
                    expected_base_frontier: &approval.payload.base_frontier,
                    authority: None,
                    replay_guard: None,
                };
                let verified = verify_partial_change_set(
                    &envelope,
                    &retained,
                    &expected_repo,
                    &registry,
                    None,
                    &empty_certs,
                    &auth,
                    Some(&cache),
                )
                .unwrap_or_else(|e| panic!("proposal_approval '{id}' failed: {e}"));
                assert_eq!(verified.change_set_id, expected["changeSetId"].as_str().unwrap());
                assert_eq!(
                    verified.authorization_kind,
                    PartialAuthorizationKind::ProposalSubsetAuthorized
                );
            }
            other => panic!("unexpected mode '{other}'"),
        }
    }

    let act_vec = &bundle["formatActivationVector"];
    let act_record = FormatActivationRecord {
        payload: serde_json::from_value(act_vec["payload"].clone()).unwrap(),
        signature: serde_json::from_value(act_vec["signature"].clone()).unwrap(),
    };
    let repo: RepositoryBinding = serde_json::from_value(bundle["repository"].clone()).unwrap();
    let payload_sha512 =
        verify_format_activation_record(&act_record, &repo, &registry, None).unwrap();
    assert_eq!(
        payload_sha512,
        act_vec["expectedSigningPayloadSha512"].as_str().unwrap()
    );
}

#[test]
fn rejects_all_spec_v1_negative_vectors_with_exact_error_codes() {
    let bundle = load_vectors_bundle();
    let registry = build_key_registry_from_vectors(&bundle);
    let empty_certs = BTreeMap::new();

    for vec in bundle["negativeVectors"].as_array().expect("negativeVectors") {
        let id = vec["id"].as_str().expect("id");
        let kind = vec["kind"].as_str().expect("kind");
        let expected_code = vec["expectedErrorCode"].as_str().expect("expectedErrorCode");

        let err = match kind {
            "atomic_landing" => {
                let expected_repo: RepositoryBinding =
                    serde_json::from_value(vec["expectedRepository"].clone()).unwrap();
                let envelope_res =
                    serde_json::from_value::<ChangeSetEnvelope>(vec["envelope"].clone());
                let members_res =
                    serde_json::from_value::<Vec<MemberPatchPayload>>(vec["members"].clone());
                match (envelope_res, members_res) {
                    (Ok(envelope), Ok(members)) => verify_atomic_change_set_crypto(
                        &SignedChangeSet { envelope, members },
                        &expected_repo,
                        &registry,
                        None,
                        &empty_certs,
                        true,
                        None,
                    )
                    .err(),
                    (Err(e), _) | (_, Err(e)) => {
                        panic!("negative vector '{id}' failed to deserialize into typed structs: {e}")
                    }
                }
            }
            "partial_retention" => {
                let expected_repo: RepositoryBinding =
                    serde_json::from_value(vec["expectedRepository"].clone()).unwrap();
                let envelope: ChangeSetEnvelope =
                    serde_json::from_value(vec["envelope"].clone()).unwrap();
                let retained: Vec<RetainedMember> =
                    serde_json::from_value(vec["retainedMembers"].clone()).unwrap();
                let scopes = vec![
                    MemberReadScope {
                        modules: vec!["auth".to_owned()],
                        secret_scopes: Vec::new(),
                    };
                    retained.len()
                ];
                let reader_policy = CapabilityPolicy::default();
                let auth = PartialVerificationAuthorization::AuthorizedRead {
                    reader_policy: &reader_policy,
                    member_scopes: &scopes,
                };
                verify_partial_change_set(
                    &envelope,
                    &retained,
                    &expected_repo,
                    &registry,
                    None,
                    &empty_certs,
                    &auth,
                    None,
                )
                .err()
            }
            "downgrade_check" => verify_downgrade_guard(
                vec["activationLogIndex"].as_u64().unwrap(),
                vec["minWriteProtocolVersion"].as_u64().unwrap() as u32,
                vec["submittedEntryLogIndex"].as_u64().unwrap(),
                vec["submittedEntryProtocolVersion"].as_u64().unwrap() as u32,
            )
            .err(),
            "canonical_json_check" => parse_canonical_json(vec["rawJson"].as_str().unwrap()).err(),
            other => panic!("unexpected negative kind '{other}'"),
        };

        let failure = err.unwrap_or_else(|| {
            panic!("negative vector '{id}' unexpectedly succeeded (expected {expected_code})")
        });
        assert_eq!(
            failure.code_str(),
            expected_code,
            "negative vector '{id}' returned wrong code: {failure}"
        );
    }
}

#[test]
fn unified_sign_and_verify_path_for_one_and_many_patches_preserves_all_fields() {
    let repo = sample_repo();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let mut keys = KeyRegistry::default();
    keys.register_public_key("alice", &alice.public_key_b64);
    let mut policies = BTreeMap::new();
    policies.insert("alice".to_owned(), CapabilityPolicy::default());
    let empty_cas = BTreeMap::new();
    let empty_revoked = BTreeSet::new();
    let empty_active = BTreeMap::new();
    let empty_issued = BTreeMap::new();
    let empty_req = BTreeSet::new();
    let empty_certs = BTreeMap::new();

    for count in [1usize, 2, 3, 5, 16, 64] {
        let mut members = Vec::with_capacity(count);
        for i in 0..count {
            let parents = if i > 0 && i % 3 == 0 {
                vec![format!("p_{}_alice", i - 1)]
            } else {
                vec!["p_0_root".to_owned()]
            };
            members.push(sample_member(
                &format!("p_{i}_alice"),
                "alice",
                "F10",
                &format!("fn_mod_{i}"),
                Vec::new(),
                parents,
                false,
            ));
        }

        let params = default_params(&repo, "alice", "F10", "dev", false, None);
        let signed = sign_change_set(&alice, &params, members.clone()).unwrap();
        assert_eq!(signed.envelope.header.member_count as usize, count);

        let authority = LiveAuthorityContext {
            keys: &keys,
            policies: &policies,
            trusted_cas: &empty_cas,
            revoked_actors: &empty_revoked,
            revoked_cert_ids: &[],
            active_certs: &empty_active,
            issued_certs: &empty_issued,
            signed_crls: &[],
            require_approval_actors: &empty_req,
            track_requires_approval: false,
            extra_protected_patterns: &[],
            expected_policy_context_digest_sha512: None,
            repo_name: None,
            now_unix: 1_767_225_600,
        };
        let replay_guard = ChangeSetReplayGuard::default();
        let mut opts = VerificationOptions::for_repository(&repo, &empty_certs);
        opts.expected_target_track = Some("dev");
        opts.expected_base_frontier = Some("F10");

        let verified =
            verify_change_set_for_landing(&signed, &opts, &authority, &replay_guard, None)
                .unwrap_or_else(|e| panic!("count={count} failed: {e}"));
        assert_eq!(verified.member_patch_digests_sha512.len(), count);
        assert_eq!(verified.verified_author, "alice");

        for (idx, original) in members.iter().enumerate() {
            let round_tripped = MemberPatchPayload::from_causal_patch(&original.to_causal_patch())
                .expect("lossless causal patch round-trip");
            assert_eq!(&round_tripped, original);
            let proof = generate_inclusion_proof(&signed.members, idx).unwrap();
            let digest = verify_inclusion_proof(
                &signed.members[idx],
                &proof,
                signed.envelope.header.member_count,
                &verified.members_root_sha512,
            )
            .unwrap();
            assert_eq!(digest, verified.member_patch_digests_sha512[idx]);
        }

        let log_body = LogEntryV2Body {
            envelope: signed.envelope.clone(),
            index: 1,
            members: signed.members,
        };
        let entry_hash = log_entry_v2_hash("0".repeat(128).as_str(), &log_body).unwrap();
        assert_eq!(entry_hash.len(), 128);
    }
}

#[test]
fn enforces_per_member_capability_policy_cosigning_and_prevents_smuggling() {
    let repo = sample_repo();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let mut keys = KeyRegistry::default();
    keys.register_public_key("alice", &alice.public_key_b64);
    keys.register_public_key("bob", &bob.public_key_b64);

    let alice_policy = CapabilityPolicy {
        allowed_nodes: vec!["fn_ok".to_owned(), "fn_net".to_owned()],
        protected_witnesses: vec!["w_protected".to_owned()],
        ..CapabilityPolicy::default()
    };
    let mut bob_policy = CapabilityPolicy {
        allowed_nodes: vec!["*".to_owned()],
        can_approve_effects: false,
        can_approve_protected_witnesses: false,
        can_approve_tracks: vec!["dev".to_owned()],
        ..CapabilityPolicy::default()
    };

    let mut policies = BTreeMap::new();
    policies.insert("alice".to_owned(), alice_policy);
    policies.insert("bob".to_owned(), bob_policy.clone());

    let empty_cas = BTreeMap::new();
    let empty_revoked = BTreeSet::new();
    let empty_active = BTreeMap::new();
    let empty_issued = BTreeMap::new();
    let empty_req = BTreeSet::new();
    let empty_certs = BTreeMap::new();
    let replay_guard = ChangeSetReplayGuard::default();

    let out_of_scope_members = vec![
        sample_member("p_1_alice", "alice", "F1", "fn_ok", Vec::new(), Vec::new(), false),
        sample_member("p_2_alice", "alice", "F1", "fn_forbidden", Vec::new(), Vec::new(), false),
    ];
    let params = default_params(&repo, "alice", "F1", "dev", false, None);
    let signed_oos = sign_change_set(&alice, &params, out_of_scope_members).unwrap();
    let authority = LiveAuthorityContext {
        keys: &keys,
        policies: &policies,
        trusted_cas: &empty_cas,
        revoked_actors: &empty_revoked,
        revoked_cert_ids: &[],
        active_certs: &empty_active,
        issued_certs: &empty_issued,
        signed_crls: &[],
        require_approval_actors: &empty_req,
        track_requires_approval: false,
        extra_protected_patterns: &[],
        expected_policy_context_digest_sha512: None,
        repo_name: None,
        now_unix: 1_767_225_600,
    };
    let opts = VerificationOptions::for_repository(&repo, &empty_certs);
    let err = verify_change_set_for_landing(&signed_oos, &opts, &authority, &replay_guard, None)
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::PolicyViolation);

    let net_edge = Edge {
        to: "https://api.example.com".into(),
        kind: EdgeKind::EffectNet,
    };
    let smuggled_net = vec![
        sample_member("p_3_alice", "alice", "F1", "fn_ok", Vec::new(), Vec::new(), false),
        sample_member("p_4_alice", "alice", "F1", "fn_net", vec![net_edge.clone()], Vec::new(), false),
    ];
    let signed_net_uncosigned = sign_change_set(&alice, &params, smuggled_net).unwrap();
    let err = verify_change_set_for_landing(
        &signed_net_uncosigned,
        &opts,
        &authority,
        &replay_guard,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::PolicyViolation);

    let cosigned_members = vec![
        sample_member("p_5_alice", "alice", "F1", "fn_ok", Vec::new(), Vec::new(), false),
        sample_member("p_6_alice", "alice", "F1", "fn_net", vec![net_edge], Vec::new(), true),
    ];
    let cosign_params = default_params(&repo, "alice", "F1", "dev", true, None);
    let mut signed_net = sign_change_set(&alice, &cosign_params, cosigned_members).unwrap();

    let self_err = cosign_change_set(&alice, &signed_net.envelope, None, &["effects"]).unwrap_err();
    assert_eq!(self_err.code, ChangeSetErrorCode::SelfCosignForbidden);

    let mut alias_alice = alice.clone();
    alias_alice.actor_id = "alice-alias".to_owned();
    let alias_err =
        cosign_change_set(&alias_alice, &signed_net.envelope, None, &["effects"]).unwrap_err();
    assert_eq!(alias_err.code, ChangeSetErrorCode::CosignerKeyAliasForbidden);

    let wrong_cap_cosig =
        cosign_change_set(&bob, &signed_net.envelope, None, &["track_landing"]).unwrap();
    signed_net.envelope.cosignatures = vec![wrong_cap_cosig];
    let err = verify_change_set_for_landing(&signed_net, &opts, &authority, &replay_guard, None)
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::PolicyViolation);

    let effects_cosig = cosign_change_set(&bob, &signed_net.envelope, None, &["effects"]).unwrap();
    signed_net.envelope.cosignatures = vec![effects_cosig];
    let err = verify_change_set_for_landing(&signed_net, &opts, &authority, &replay_guard, None)
        .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::PolicyViolation);

    bob_policy.can_approve_effects = true;
    policies.insert("bob".to_owned(), bob_policy);
    let authority_ok = LiveAuthorityContext {
        keys: &keys,
        policies: &policies,
        trusted_cas: &empty_cas,
        revoked_actors: &empty_revoked,
        revoked_cert_ids: &[],
        active_certs: &empty_active,
        issued_certs: &empty_issued,
        signed_crls: &[],
        require_approval_actors: &empty_req,
        track_requires_approval: false,
        extra_protected_patterns: &[],
        expected_policy_context_digest_sha512: None,
        repo_name: None,
        now_unix: 1_767_225_600,
    };
    let verified =
        verify_change_set_for_landing(&signed_net, &opts, &authority_ok, &replay_guard, None)
            .unwrap();
    assert_eq!(verified.verified_cosigners, vec!["bob".to_owned()]);
}

#[test]
fn bounded_verification_cache_evicts_and_never_bypasses_revocation_policy_or_tampering() {
    let repo = sample_repo();
    let ca = ActorKeyPair::generate("root-ca").unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let mut keys = KeyRegistry::default();
    keys.register_public_key("alice", &alice.public_key_b64);

    let alice_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "cert-alice-1".to_owned(),
            actor_id: "alice".to_owned(),
            issuer_id: "root-ca".to_owned(),
            not_before: 1_000,
            not_after: 5_000,
            subject_public_key_b64: alice.public_key_b64.clone(),
            allowed_nodes: vec!["fn_*".to_owned(), "*".to_owned()],
            scope: Some(CertScope {
                pinned_goal_id: Some("goal-389".to_owned()),
                allowed_modules: vec!["auth/*".to_owned()],
                allowed_tracks: vec!["dev".to_owned()],
                allowed_repos: vec!["acme/ket".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let mut trusted_cas = BTreeMap::new();
    trusted_cas.insert("root-ca".to_owned(), ca.public_only());
    let mut policies = BTreeMap::new();
    policies.insert("alice".to_owned(), CapabilityPolicy::default());
    let revoked_actors = BTreeSet::new();
    let mut active_certs = BTreeMap::new();
    active_certs.insert("alice".to_owned(), "cert-alice-1".to_owned());
    let empty_issued = BTreeMap::new();
    let empty_req = BTreeSet::new();
    let empty_certs = BTreeMap::new();

    let cache = BoundedChangeSetVerificationCache::new(2);
    let replay_guard = ChangeSetReplayGuard::default();

    let mut signed_sets = Vec::new();
    for i in 0..3 {
        let mut params = default_params(&repo, "alice", "F5", "dev", false, Some(&alice_cert));
        params.metadata.insert(
            ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
            format!("op-cache-{i}"),
        );
        let members = vec![sample_member(
            &format!("p_c{i}_alice"),
            "alice",
            "F5",
            "fn_auth",
            Vec::new(),
            Vec::new(),
            false,
        )];
        signed_sets.push(sign_change_set(&alice, &params, members).unwrap());
    }

    let member_ctx = [MemberVerificationContext {
        touched_modules: vec!["auth/login".to_owned()],
        touched_witness_targets: Vec::new(),
    }];

    let authority = LiveAuthorityContext {
        keys: &keys,
        policies: &policies,
        trusted_cas: &trusted_cas,
        revoked_actors: &revoked_actors,
        revoked_cert_ids: &[],
        active_certs: &active_certs,
        issued_certs: &empty_issued,
        signed_crls: &[],
        require_approval_actors: &empty_req,
        track_requires_approval: false,
        extra_protected_patterns: &[],
        expected_policy_context_digest_sha512: None,
        repo_name: Some("acme/ket"),
        now_unix: 2_000,
    };

    let mut opts = VerificationOptions::for_repository(&repo, &empty_certs);
    opts.author_cert = Some(&alice_cert);
    opts.member_contexts = &member_ctx;

    for s in &signed_sets {
        let v =
            verify_change_set_for_landing(s, &opts, &authority, &replay_guard, Some(&cache))
                .unwrap();
        assert!(!v.crypto_cache_hit);
    }
    let stats = cache.stats();
    assert_eq!(stats.entry_count, 2);
    assert_eq!(stats.evictions, 1);

    let warm = verify_change_set_for_landing(
        &signed_sets[2],
        &opts,
        &authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap();
    assert!(warm.crypto_cache_hit);

    let mut expired_authority = authority.clone();
    expired_authority.now_unix = 5_001;
    let err = verify_change_set_for_landing(
        &signed_sets[2],
        &opts,
        &expired_authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CredentialRejected);

    let revoked_crl = sign_crl(
        &ca,
        SignedCrl {
            version: 1,
            issuer_id: "root-ca".to_owned(),
            sequence: 1,
            issued_at: 1_500,
            next_update: 4_000,
            entries: vec![CrlEntry {
                cert_id: "cert-alice-1".to_owned(),
                actor_id: None,
                revoked_at: 1_800,
                reason: "compromised".to_owned(),
                expires_at: Some(5_000),
                excise_history: false,
            }],
            issuer_signature: None,
        },
    )
    .unwrap();
    let crls = [revoked_crl];
    let mut crl_authority = authority.clone();
    crl_authority.signed_crls = &crls;
    let err = verify_change_set_for_landing(
        &signed_sets[2],
        &opts,
        &crl_authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CredentialRejected);

    let mut revoked_with_alice = revoked_actors.clone();
    revoked_with_alice.insert("alice".to_owned());
    let revoked_authority = LiveAuthorityContext {
        revoked_actors: &revoked_with_alice,
        ..authority.clone()
    };
    let err = verify_change_set_for_landing(
        &signed_sets[2],
        &opts,
        &revoked_authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CredentialRejected);

    let mut narrowed_policies = policies.clone();
    narrowed_policies.insert(
        "alice".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["fn_other_only".to_owned()],
            ..CapabilityPolicy::default()
        },
    );
    let narrowed_authority = LiveAuthorityContext {
        policies: &narrowed_policies,
        ..authority.clone()
    };
    let err = verify_change_set_for_landing(
        &signed_sets[2],
        &opts,
        &narrowed_authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::PolicyViolation);

    let mut tampered = signed_sets[2].clone();
    tampered.members[0].intent = "Tampered after cache hit".to_owned();
    let err = verify_change_set_for_landing(
        &tampered,
        &opts,
        &authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::MembersRootMismatch);

    let wrong_binding = CandidateContentBinding::compute(
        repo.workspace_id.clone(),
        "F5",
        "dev",
        "alice",
        "ff".repeat(64),
        warm.member_patch_digests_sha512,
    )
    .unwrap();
    let mut binding_opts = opts.clone();
    binding_opts.expected_candidate_binding = Some(&wrong_binding);
    let err = verify_change_set_for_landing(
        &signed_sets[2],
        &binding_opts,
        &authority,
        &replay_guard,
        Some(&cache),
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::CandidateBindingMismatch);
}

#[test]
fn replay_guard_rejects_replayed_change_sets_colliding_patches_and_reused_nonces() {
    let repo = sample_repo();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let mut keys = KeyRegistry::default();
    keys.register_public_key("alice", &alice.public_key_b64);
    keys.register_public_key("bob", &bob.public_key_b64);

    let mut policies = BTreeMap::new();
    policies.insert("alice".to_owned(), CapabilityPolicy::default());
    policies.insert("bob".to_owned(), CapabilityPolicy::operator_enrolled());
    let empty_cas = BTreeMap::new();
    let empty_revoked = BTreeSet::new();
    let empty_active = BTreeMap::new();
    let empty_issued = BTreeMap::new();
    let empty_req = BTreeSet::new();
    let empty_certs = BTreeMap::new();

    let params = default_params(&repo, "alice", "F2", "dev", false, None);
    let members = vec![sample_member(
        "p_10_alice",
        "alice",
        "F2",
        "fn_alpha",
        Vec::new(),
        Vec::new(),
        false,
    )];
    let signed = sign_change_set(&alice, &params, members).unwrap();

    let authority = LiveAuthorityContext {
        keys: &keys,
        policies: &policies,
        trusted_cas: &empty_cas,
        revoked_actors: &empty_revoked,
        revoked_cert_ids: &[],
        active_certs: &empty_active,
        issued_certs: &empty_issued,
        signed_crls: &[],
        require_approval_actors: &empty_req,
        track_requires_approval: false,
        extra_protected_patterns: &[],
        expected_policy_context_digest_sha512: None,
        repo_name: None,
        now_unix: 10_000,
    };
    let guard = ChangeSetReplayGuard::default();
    let opts = VerificationOptions::for_repository(&repo, &empty_certs);

    let verified = verify_change_set_for_landing(&signed, &opts, &authority, &guard, None).unwrap();
    guard.record_committed_landing(
        &verified.change_set_id,
        "alice",
        Some("op-389-001"),
        &["p_10_alice".to_owned()],
    );

    let err = verify_change_set_for_landing(&signed, &opts, &authority, &guard, None).unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::ReplayRejected);

    let mut idempotent_opts = opts.clone();
    idempotent_opts.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
    assert!(
        verify_change_set_for_landing(&signed, &idempotent_opts, &authority, &guard, None).is_ok()
    );

    let different_members = vec![sample_member(
        "p_11_alice",
        "alice",
        "F2",
        "fn_beta",
        Vec::new(),
        Vec::new(),
        false,
    )];
    let conflicting_op = sign_change_set(&alice, &params, different_members).unwrap();
    let err =
        verify_change_set_for_landing(&conflicting_op, &idempotent_opts, &authority, &guard, None)
            .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::ReplayRejected);

    let mut new_op_params = params;
    new_op_params.metadata.insert(
        ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
        "op-389-002".to_owned(),
    );
    let colliding_patch = sign_change_set(
        &alice,
        &new_op_params,
        vec![sample_member(
            "p_10_alice",
            "alice",
            "F2",
            "fn_gamma",
            Vec::new(),
            Vec::new(),
            false,
        )],
    )
    .unwrap();
    let err =
        verify_change_set_for_landing(&colliding_patch, &opts, &authority, &guard, None)
            .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::DuplicatePatchId);

    let selection = ProposalSelection {
        members: vec![ProposalSelectionMember {
            change_set_id: verified.change_set_id.clone(),
            member_index: 0,
            patch_digest_sha512: verified.member_patch_digests_sha512[0].clone(),
            patch_id: "p_10_alice".to_owned(),
        }],
        protocol_version: PROTOCOL_VERSION,
    };
    let sel_digest = ket_crypto::change_set::proposal_selection_digest(&selection).unwrap();
    let approval = sign_proposal_approval_v3(
        &bob,
        ProposalApprovalV3Payload {
            approver_cert_digest_sha256: None,
            approver_cert_id: None,
            approver_id: "bob".to_owned(),
            base_frontier: "F2".to_owned(),
            genesis_merkle_root_sha512: repo.genesis_merkle_root_sha512.clone(),
            nonce: "nonce-prop-1".to_owned(),
            protocol_version: 3,
            revision: 1,
            selection_digest_sha512: sel_digest,
            slug: "prop-alpha".to_owned(),
            target_track: "prod".to_owned(),
            timestamp: 10_000,
            workspace_id: repo.workspace_id.clone(),
        },
    )
    .unwrap();

    let forbidden_authors = BTreeSet::from(["alice".to_owned()]);
    assert!(verify_proposal_approval_v3(
        &selection,
        &approval,
        &repo,
        "prop-alpha",
        1,
        "prod",
        "F2",
        &forbidden_authors,
        &keys,
        None,
        Some(&authority),
        Some(&guard),
    )
    .is_ok());

    let replay_err = verify_proposal_approval_v3(
        &selection,
        &approval,
        &repo,
        "prop-alpha",
        1,
        "prod",
        "F2",
        &forbidden_authors,
        &keys,
        None,
        Some(&authority),
        Some(&guard),
    )
    .unwrap_err();
    assert_eq!(replay_err.code, ChangeSetErrorCode::ReplayRejected);
}

#[test]
fn authorized_partial_read_generates_proofs_hides_restricted_siblings_and_rejects_unauthorized() {
    let repo = sample_repo();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let mut keys = KeyRegistry::default();
    keys.register_public_key("alice", &alice.public_key_b64);
    let empty_certs = BTreeMap::new();

    let members = vec![
        sample_member("p_1_alice", "alice", "F3", "fn_pub_a", Vec::new(), Vec::new(), false),
        sample_member("p_2_alice", "alice", "F3", "fn_sec_b", Vec::new(), Vec::new(), false),
        sample_member("p_3_alice", "alice", "F3", "fn_pub_c", Vec::new(), Vec::new(), false),
    ];
    let params = default_params(&repo, "alice", "F3", "dev", false, None);
    let signed = sign_change_set(&alice, &params, members).unwrap();

    let all_scopes = vec![
        MemberReadScope {
            modules: vec!["public/auth".to_owned()],
            secret_scopes: Vec::new(),
        },
        MemberReadScope {
            modules: vec!["secret/billing".to_owned()],
            secret_scopes: vec!["sec-billing".to_owned()],
        },
        MemberReadScope {
            modules: vec!["public/ui".to_owned()],
            secret_scopes: Vec::new(),
        },
    ];

    let restricted_reader = CapabilityPolicy {
        allowed_read_modules: vec!["public/*".to_owned()],
        allowed_secret_scopes: Vec::new(),
        ..CapabilityPolicy::default()
    };

    let bundle = generate_authorized_partial_read(&signed, &restricted_reader, &all_scopes).unwrap();
    assert_eq!(bundle.total_member_count, 3);
    assert_eq!(bundle.omitted_member_count, 1);
    assert_eq!(bundle.retained_members.len(), 2);
    assert_eq!(bundle.retained_members[0].index, 0);
    assert_eq!(bundle.retained_members[1].index, 2);

    let bundle_json = serde_json::to_string(&bundle).unwrap();
    assert!(!bundle_json.contains("p_2_alice"));
    assert!(!bundle_json.contains("fn_sec_b"));

    let retained_scopes = vec![all_scopes[0].clone(), all_scopes[2].clone()];
    let auth = PartialVerificationAuthorization::AuthorizedRead {
        reader_policy: &restricted_reader,
        member_scopes: &retained_scopes,
    };
    let verified = verify_partial_change_set(
        &bundle.envelope,
        &bundle.retained_members,
        &repo,
        &keys,
        None,
        &empty_certs,
        &auth,
        None,
    )
    .unwrap();
    assert_eq!(verified.authorization_kind, PartialAuthorizationKind::AuthorizedRead);
    assert_eq!(verified.verified_members.len(), 2);

    let secret_proof = generate_inclusion_proof(&signed.members, 1).unwrap();
    let smuggled = vec![RetainedMember {
        inclusion_proof: secret_proof,
        index: 1,
        member: signed.members[1].clone(),
    }];
    let smuggled_scopes = vec![all_scopes[1].clone()];
    let unauthorized_auth = PartialVerificationAuthorization::AuthorizedRead {
        reader_policy: &restricted_reader,
        member_scopes: &smuggled_scopes,
    };
    let err = verify_partial_change_set(
        &bundle.envelope,
        &smuggled,
        &repo,
        &keys,
        None,
        &empty_certs,
        &unauthorized_auth,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::UnauthorizedPartialRead);
}

#[test]
fn production_write_gate_is_disabled_and_existing_v1_signing_unchanged() {
    let gate = ChangeSetWriteGate::disabled();
    assert!(!gate.is_enabled());
    let err = gate.require_writes_enabled().unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::WriteGated);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let mut patch = CausalPatch {
        id: "p_1_alice".to_owned(),
        author: "alice".to_owned(),
        intent: "Legacy v1 signed patch".to_owned(),
        goal_id: None,
        base_frontier: "F0".to_owned(),
        parents: Vec::new(),
        assumes: Vec::new(),
        mutates: vec![GraphOp::AddNode {
            node: SemanticNode {
                id: "fn_legacy".to_owned(),
                module: "app".into(),
                kind: NodeKind::Function,
                name: "legacy".to_owned(),
                language: "ts".into(),
                file_path: Some("app.ts".into()),
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: Vec::new(),
                exported: true,
                is_default_export: false,
                contract: Contract::default(),
                body: "export function legacy() { return 1; }".to_owned(),
                edges: Vec::new(),
                external_imports: ket_core::SharedExternalImports::default(),
                symbol_spans: Vec::new(),
                span_indexed: false,
                assumptions: Vec::new(),
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            },
        }],
        witnesses: Vec::new(),
        principal: None,
        signature: None,
        read_deps: Vec::new(),
        removed_witnesses: Vec::new(),
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    let sig = sign_patch(&mut patch, &alice).unwrap();
    assert!(!sig.is_empty());
    assert!(verify_patch_signature(&patch, &alice.public_only()));

    let ca = ActorKeyPair::generate("ca").unwrap();
    let cert = issue_signed_cert(
        &ca,
        "c1",
        "alice",
        &alice.public_key_b64,
        10,
        100,
        vec!["*".to_owned()],
    )
    .unwrap();
    assert!(!cert_digest_sha256(&cert).is_empty());

    let act = sign_format_activation(
        &ca,
        FormatActivationPayload {
            activation_log_index: 5,
            authorized_by: "ca".to_owned(),
            min_write_protocol_version: 2,
            prev_tip_hash_sha512: hex::encode(fast_sha512(b"tip")),
            protocol_version: 1,
            repository_workspace_id: sample_repo().workspace_id,
            timestamp: 100,
        },
    )
    .unwrap();
    let mut reg = KeyRegistry::default();
    reg.register_public_key("ca", &ca.public_key_b64);
    assert!(verify_format_activation_record(&act, &sample_repo(), &reg, None).is_ok());

    let non_canonical_b64 = B64.encode(b"abc");
    assert_eq!(non_canonical_b64, "YWJj");
}

#[test]
fn rust_signed_change_sets_and_proofs_interoperate_with_independent_python_validator() {
    let repo = sample_repo();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();

    let net_edge = Edge {
        to: "https://interop.example.com".into(),
        kind: EdgeKind::EffectNet,
    };
    let members = vec![
        sample_member("p_1_alice", "alice", "F9", "fn_one", Vec::new(), vec!["p_0_root".to_owned()], false),
        sample_member(
            "p_2_alice",
            "alice",
            "F9",
            "fn_two",
            vec![net_edge],
            vec!["p_1_alice".to_owned()],
            true,
        ),
        sample_member("p_3_alice", "alice", "F9", "fn_three", Vec::new(), Vec::new(), false),
    ];
    let params = default_params(&repo, "alice", "F9", "dev", true, None);
    let mut signed = sign_change_set(&alice, &params, members).unwrap();
    let cosig = cosign_change_set(&bob, &signed.envelope, None, &["effects"]).unwrap();
    signed.envelope.cosignatures.push(cosig);

    let proofs: Vec<MemberInclusionProof> = (0..signed.members.len())
        .map(|i| generate_inclusion_proof(&signed.members, i).unwrap())
        .collect();

    let canonical_header_str = String::from_utf8(jcs_encode(&signed.envelope.header).unwrap()).unwrap();
    let alice_pk_sha = ket_crypto::change_set::public_key_sha512_hex(&alice).unwrap();
    let bob_pk_sha = ket_crypto::change_set::public_key_sha512_hex(&bob).unwrap();

    let payload = serde_json::json!({
        "envelope": signed.envelope,
        "members": signed.members,
        "proofs": proofs,
        "expectedRepository": repo,
        "canonicalHeader": canonical_header_str,
        "identities": {
            "alice": {
                "publicKeyB64": alice.public_key_b64,
                "publicKeySha512": alice_pk_sha,
            },
            "bob": {
                "publicKeyB64": bob.public_key_b64,
                "publicKeySha512": bob_pk_sha,
            },
        },
    });

    let vectors_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/change-sets/vectors/v1");
    let script = r#"
import json, sys
sys.path.insert(0, sys.argv[1])
import test_vectors as tv
data = json.load(sys.stdin)
tv.validate_raw_canonical_json(data["canonicalHeader"])
res = tv.verify_atomic_landing(
    data["envelope"],
    data["members"],
    data["expectedRepository"],
    data["identities"],
)
assert res["changeSetId"] == data["envelope"]["changeSetId"]
assert res["membersRootSha512"] == data["envelope"]["header"]["membersRootSha512"]
for member, proof in zip(data["members"], data["proofs"]):
    tv.verify_inclusion_proof(
        member,
        proof,
        data["envelope"]["header"]["memberCount"],
        res["membersRootSha512"],
    )
print("PYTHON_INTEROP_OK")
"#;

    let mut child = std::process::Command::new("python3")
        .arg("-B")
        .arg("-c")
        .arg(script)
        .arg(&vectors_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3 for cross-client interoperability check");

    {
        use std::io::Write as _;
        let stdin = child.stdin.as_mut().expect("child stdin");
        stdin
            .write_all(&serde_json::to_vec(&payload).unwrap())
            .expect("write payload to python3");
    }
    let output = child.wait_with_output().expect("wait for python3");
    assert!(
        output.status.success(),
        "Python independent validator rejected Rust-signed change set:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("PYTHON_INTEROP_OK"));
}
