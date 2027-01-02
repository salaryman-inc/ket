//! Differential conformance tests verifying real Rust `ket_crypto::change_set` and
//! `ket_crypto::partition_for_excision` / `partition_selected` behavior against the
//! compiled Lean 4 formal specification oracle (`spec/.lake/build/bin/spec-oracle`).

use ket_core::{
    ActorType, Assumption, CausalPatch, Edge, GraphOp, Principal, SemanticGraph,
};
use ket_crypto::change_set::{
    cosign_change_set, derive_change_set_id, expected_proof_sides,
    generate_inclusion_proof, member_patch_digest, merkle_leaf_hash, merkle_root,
    sign_change_set, verify_atomic_change_set_crypto, verify_downgrade_guard,
    verify_inclusion_proof, verify_partial_change_set, ApplicationConstraints,
    AuditLogEntry, AuthorizationContext, ChangeSetBuildParams, ChangeSetEnvelope,
    ChangeSetErrorCode, ExcisedLeafTombstone, MemberPatchPayload, MerkleSide,
    PartialVerificationAuthorization, ProposalApprovalV3, ProposalSelection, RepositoryBinding,
    RetainedMember, SignedChangeSet, PROTOCOL_VERSION,
};
use ket_crypto::{
    partition_for_excision, partition_selected, ActorKeyPair, KeyRegistry,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn lean_oracle_path() -> Option<PathBuf> {
    let oracle = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../spec/.lake/build/bin/spec-oracle{}",
        std::env::consts::EXE_SUFFIX
    ));
    if oracle.exists() {
        Some(oracle)
    } else if std::env::var_os("KET_REQUIRE_LEAN_ORACLE")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        panic!(
            "Compiled Lean 4 oracle missing at {} (KET_REQUIRE_LEAN_ORACLE is set; run `cd spec && lake build`)",
            oracle.display()
        );
    } else {
        eprintln!(
            "Skipping Lean 4 change-set oracle check: {} not built (run `cd spec && lake build`, or set KET_REQUIRE_LEAN_ORACLE=1)",
            oracle.display()
        );
        None
    }
}

fn run_oracle_batch(oracle: &PathBuf, lines: &[String]) -> Vec<String> {
    let mut child = Command::new(oracle)
        .arg("batch-oracle")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn spec-oracle");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(lines.join("\n").as_bytes())
        .expect("write oracle stdin");
    let output = child.wait_with_output().expect("wait spec-oracle");
    assert!(
        output.status.success(),
        "spec-oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 oracle stdout");
    let mut parsed: Vec<String> = stdout.split('\n').map(String::from).collect();
    if parsed.last().is_some_and(String::is_empty) {
        parsed.pop();
    }
    assert_eq!(
        parsed.len(),
        lines.len(),
        "oracle line count mismatch: sent {}, got {}",
        lines.len(),
        parsed.len()
    );
    parsed
}

fn load_vectors_bundle() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/change-sets/vectors/v1/vectors.json");
    let raw = fs::read_to_string(&path).expect("read vectors.json");
    serde_json::from_str(&raw).expect("parse vectors.json")
}

fn build_key_registry(bundle: &Value) -> KeyRegistry {
    let mut registry = KeyRegistry::default();
    for (actor_id, ident) in bundle["identities"].as_object().expect("identities") {
        let pk_b64 = ident["publicKeyB64"].as_str().expect("publicKeyB64");
        registry.register_public_key(actor_id, pk_b64);
    }
    registry
}

fn compute_members_root_hex(members: &[MemberPatchPayload]) -> String {
    if members.is_empty() {
        return String::new();
    }
    let mut leaves = Vec::with_capacity(members.len());
    for (idx, m) in members.iter().enumerate() {
        let Ok(d) = member_patch_digest(m) else {
            return String::new();
        };
        leaves.push(merkle_leaf_hash(idx as u32, &m.patch_id, &d));
    }
    merkle_root(&leaves).map_or_else(|_| String::new(), hex::encode)
}

fn verify_author_sig_only(envelope: &ChangeSetEnvelope, registry: &KeyRegistry) -> bool {
    let Some(kp) = registry.get(&envelope.header.author) else {
        return false;
    };
    let Ok(payload) = ket_crypto::change_set::author_signing_payload(&envelope.header) else {
        return false;
    };
    kp.verify_bytes(&payload, &envelope.author_signature.signature_b64)
}

fn verify_cosig_sig_only(
    cosig: &ket_crypto::change_set::ChangeSetCosignature,
    registry: &KeyRegistry,
) -> bool {
    let Some(kp) = registry.get(&cosig.payload.cosigner_id) else {
        return false;
    };
    let Ok(payload) = ket_crypto::change_set::cosign_signing_payload(&cosig.payload) else {
        return false;
    };
    kp.verify_bytes(&payload, &cosig.signature_b64)
}

fn format_cosigs_for_oracle(envelope: &ChangeSetEnvelope, registry: &KeyRegistry) -> String {
    envelope
        .cosignatures
        .iter()
        .map(|c| {
            let pk = registry
                .get(&c.payload.cosigner_id)
                .map_or("unknown_pk", |k| k.public_key_b64.as_str());
            let sig_ok = verify_cosig_sig_only(c, registry);
            format!(
                "{},{},{},{},{},{},{},{},{}",
                c.payload.cosigner_id,
                pk,
                c.payload.protocol_version,
                c.payload.change_set_id,
                c.payload.members_root_sha512,
                c.payload.member_count,
                c.payload.repository_workspace_id,
                c.payload.base_frontier,
                sig_ok
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn format_members_for_oracle(members: &[MemberPatchPayload]) -> String {
    members
        .iter()
        .map(|m| format!("{}:{}:{}:{}", m.patch_id, m.author, m.parents.join(","), m.co_signed))
        .collect::<Vec<_>>()
        .join(";")
}

fn format_atomic_oracle_cmd(
    expected_repo: &RepositoryBinding,
    envelope: &ChangeSetEnvelope,
    members: &[MemberPatchPayload],
    registry: &KeyRegistry,
    require_pre_pub: bool,
) -> String {
    let expected_cs_id = derive_change_set_id(&envelope.header).unwrap_or_default();
    let author_pk = registry
        .get(&envelope.header.author)
        .map_or("unknown_pk", |k| k.public_key_b64.as_str());
    let author_sig_ok = verify_author_sig_only(envelope, registry);
    let computed_root = compute_members_root_hex(members);
    let ac = &envelope.header.application_constraints;
    format!(
        "cs-admit-atomic|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        expected_repo.workspace_id,
        expected_cs_id,
        require_pre_pub,
        envelope.protocol_version,
        envelope.header.protocol_version,
        envelope.header.repository.workspace_id,
        envelope.header.author,
        envelope.header.base_frontier,
        envelope.header.member_count,
        envelope.header.members_root_sha512,
        ac.landing_mode,
        ac.order_semantics,
        ac.persistent_grouping,
        ac.subset_application,
        ac.pre_publication_verified,
        ac.requires_independent_cosign,
        envelope.change_set_id,
        author_pk,
        author_sig_ok,
        format_cosigs_for_oracle(envelope, registry),
        format_members_for_oracle(members),
        computed_root,
    )
}

fn format_excise_patch_for_oracle(p: &CausalPatch) -> String {
    let mut sups = Vec::new();
    let mut writes = Vec::new();
    let mut edges = Vec::new();
    for op in &p.mutates {
        match op {
            GraphOp::MutateBody {
                node_id, new_edges, ..
            } => {
                writes.push(node_id.clone());
                for e in new_edges {
                    edges.push(e.to.clone());
                }
            }
            GraphOp::ResolveSuperposition {
                node_id,
                unified_edges,
                supersedes,
                ..
            } => {
                writes.push(node_id.clone());
                sups.extend(supersedes.iter().cloned());
                for e in unified_edges {
                    edges.push(e.to.clone());
                }
            }
            GraphOp::AddNode { node } => {
                writes.push(node.id.clone());
                for e in &node.edges {
                    edges.push(e.to.clone());
                }
            }
            _ => {}
        }
    }
    let assumes: Vec<String> = p
        .assumes
        .iter()
        .filter_map(|a| match a {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                Some(node_id.clone())
            }
            Assumption::Query { .. } => None,
        })
        .collect();
    format!(
        "{}:{}:{}:{}:{}:{}:{}:{}",
        p.id,
        p.author,
        p.parents.join(","),
        sups.join(","),
        p.read_deps.join(","),
        writes.join(","),
        edges.join(","),
        assumes.join(","),
    )
}

#[allow(clippy::too_many_arguments)]
fn sample_member(
    patch_id: &str,
    author: &str,
    node_id: &str,
    parents: Vec<String>,
    read_deps: Vec<String>,
    edges: Vec<Edge>,
    assumes: Vec<Assumption>,
    co_signed: bool,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes,
        author: author.to_owned(),
        base_frontier: "F0".to_owned(),
        co_signed,
        goal_id: None,
        intent: format!("Edit {patch_id}"),
        metadata: BTreeMap::new(),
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
            delegated_by: "op".to_owned(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps,
        removed_witnesses: Vec::new(),
        witnesses: Vec::new(),
    }
}

#[test]
fn matches_lean4_oracle_on_merkle_proof_sides_and_downgrade_guard() {
    let Some(oracle) = lean_oracle_path() else {
        return;
    };

    let mut lines = Vec::new();
    let mut rust_ans = Vec::new();

    for count in 0..=17usize {
        for idx in 0..=(count + 1) {
            lines.push(format!("cs-merkle-sides|{idx}|{count}"));
            let ans = match expected_proof_sides(idx, count) {
                Ok(sides) => sides
                    .into_iter()
                    .map(|s| match s {
                        MerkleSide::Left => "left",
                        MerkleSide::Right => "right",
                    })
                    .collect::<Vec<_>>()
                    .join(","),
                Err(_) => "invalid".to_owned(),
            };
            rust_ans.push(ans);
        }
    }

    let downgrade_cases = [
        (0u64, 2u32, 0u64, 1u32),
        (0, 2, 0, 2),
        (10, 2, 0, 1),
        (10, 2, 9, 1),
        (10, 2, 9, 2),
        (10, 2, 10, 1),
        (10, 2, 10, 2),
        (10, 2, 11, 1),
        (10, 2, 11, 2),
        (10, 3, 10, 2),
        (10, 3, 10, 3),
    ];
    for (act_idx, min_ver, entry_idx, entry_ver) in downgrade_cases {
        lines.push(format!("cs-downgrade|{act_idx}|{min_ver}|{entry_idx}|{entry_ver}"));
        let ans = match verify_downgrade_guard(act_idx, min_ver, entry_idx, entry_ver) {
            Ok(()) => "ok".to_owned(),
            Err(e) => format!("error:{}", e.code_str()),
        };
        rust_ans.push(ans);
    }

    let lean_ans = run_oracle_batch(&oracle, &lines);
    for (i, (rust, lean)) in rust_ans.iter().zip(lean_ans.iter()).enumerate() {
        assert_eq!(
            rust, lean,
            "Differential mismatch on line {i} (`{}`): rust={rust:?} vs lean={lean:?}",
            lines[i]
        );
    }
}

#[test]
fn matches_lean4_oracle_on_atomic_landing_and_subset_authorization() {
    let Some(oracle) = lean_oracle_path() else {
        return;
    };

    let bundle = load_vectors_bundle();
    let registry = build_key_registry(&bundle);
    let empty_certs = BTreeMap::new();

    let mut lines = Vec::new();
    let mut rust_ans = Vec::new();

    for vec in bundle["positiveVectors"].as_array().unwrap() {
        let mode = vec["mode"].as_str().unwrap();
        if !matches!(mode, "atomic_landing" | "selective_revert") {
            continue;
        }
        let expected_repo: RepositoryBinding =
            serde_json::from_value(vec["expectedRepository"].clone()).unwrap();
        let envelope: ChangeSetEnvelope = serde_json::from_value(vec["envelope"].clone()).unwrap();
        let members: Vec<MemberPatchPayload> =
            serde_json::from_value(vec["members"].clone()).unwrap();

        lines.push(format_atomic_oracle_cmd(
            &expected_repo,
            &envelope,
            &members,
            &registry,
            true,
        ));
        let signed = SignedChangeSet {
            envelope,
            members: members.clone(),
        };
        let rust = match verify_atomic_change_set_crypto(
            &signed,
            &expected_repo,
            &registry,
            None,
            &empty_certs,
            true,
            None,
        ) {
            Ok(_) => format!(
                "ok:{}",
                members
                    .iter()
                    .map(|m| m.patch_id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Err(e) => format!("error:{}", e.code_str()),
        };
        rust_ans.push(rust);
    }

    let skip_wire_only = BTreeSet::from([
        "reject_principal_mismatch",
        "reject_unsigned_envelope",
        "reject_member_base_frontier_mismatch",
    ]);
    for vec in bundle["negativeVectors"].as_array().unwrap() {
        let id = vec["id"].as_str().unwrap();
        if vec["kind"].as_str() != Some("atomic_landing") || skip_wire_only.contains(id) {
            continue;
        }
        let expected_repo: RepositoryBinding =
            serde_json::from_value(vec["expectedRepository"].clone()).unwrap();
        let envelope: ChangeSetEnvelope = serde_json::from_value(vec["envelope"].clone()).unwrap();
        let members: Vec<MemberPatchPayload> =
            serde_json::from_value(vec["members"].clone()).unwrap();

        lines.push(format_atomic_oracle_cmd(
            &expected_repo,
            &envelope,
            &members,
            &registry,
            true,
        ));
        let signed = SignedChangeSet {
            envelope,
            members: members.clone(),
        };
        let rust = match verify_atomic_change_set_crypto(
            &signed,
            &expected_repo,
            &registry,
            None,
            &empty_certs,
            true,
            None,
        ) {
            Ok(_) => format!(
                "ok:{}",
                members
                    .iter()
                    .map(|m| m.patch_id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Err(e) => format!("error:{}", e.code_str()),
        };
        rust_ans.push(rust);
    }

    let repo = RepositoryBinding::from_genesis_root("b2".repeat(64)).unwrap();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let mut dyn_reg = KeyRegistry::default();
    dyn_reg.register_public_key("alice", &alice.public_key_b64);
    dyn_reg.register_public_key("bob", &bob.public_key_b64);

    let m0 = sample_member("p_reg_0", "alice", "fn_a", vec![], vec![], vec![], vec![], false);
    let m1 = sample_member("p_reg_1", "alice", "fn_b", vec![], vec![], vec![], vec![], true);
    let params = ChangeSetBuildParams {
        repository: repo.clone(),
        author: "alice".to_owned(),
        principal: Some(Principal {
            actor_id: "alice".to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "op".to_owned(),
            session_id: None,
        }),
        base_frontier: "F0".to_owned(),
        parents: vec![],
        intent: "Regression change set".to_owned(),
        goal_id: None,
        metadata: BTreeMap::new(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: "dev".to_owned(),
        },
        application_constraints: ApplicationConstraints::atomic_default(true),
    };
    let signed_missing_cosig = sign_change_set(&alice, &params, vec![m0, m1]).unwrap();
    let mut signed_with_cosig = signed_missing_cosig.clone();
    signed_with_cosig.envelope.cosignatures.push(
        cosign_change_set(&bob, &signed_with_cosig.envelope, None, &["effects"]).unwrap(),
    );
    let mut signed_partial = signed_with_cosig.clone();
    signed_partial.members.pop();
    let mut signed_too_many = signed_with_cosig.clone();
    signed_too_many.envelope.header.member_count = 1025;

    for case in [
        &signed_missing_cosig,
        &signed_with_cosig,
        &signed_partial,
        &signed_too_many,
    ] {
        lines.push(format_atomic_oracle_cmd(
            &repo,
            &case.envelope,
            &case.members,
            &dyn_reg,
            true,
        ));
        let rust = match verify_atomic_change_set_crypto(
            case,
            &repo,
            &dyn_reg,
            None,
            &empty_certs,
            true,
            None,
        ) {
            Ok(_) => format!(
                "ok:{}",
                case.members
                    .iter()
                    .map(|m| m.patch_id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Err(e) => format!("error:{}", e.code_str()),
        };
        rust_ans.push(rust);
    }

    let subset_helper = |expected_repo: &RepositoryBinding,
                         env: &ChangeSetEnvelope,
                         retained: &[RetainedMember],
                         reg: &KeyRegistry,
                         auth_kind: &str,
                         auth_spec: &str|
     -> String {
        let expected_cs_id = derive_change_set_id(&env.header).unwrap_or_default();
        let author_pk = reg
            .get(&env.header.author)
            .map_or("unknown_pk", |k| k.public_key_b64.as_str());
        let author_sig_ok = verify_author_sig_only(env, reg);
        let ac = &env.header.application_constraints;
        let retained_spec = retained
            .iter()
            .map(|r| {
                let proof_ok = r.index == r.inclusion_proof.index
                    && verify_inclusion_proof(
                        &r.member,
                        &r.inclusion_proof,
                        env.header.member_count,
                        &env.header.members_root_sha512,
                    )
                    .is_ok();
                format!("{}:{}:{}:{}", r.index, r.member.patch_id, r.member.author, proof_ok)
            })
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "cs-admit-subset|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            expected_repo.workspace_id,
            expected_cs_id,
            env.protocol_version,
            env.header.protocol_version,
            env.header.repository.workspace_id,
            env.header.author,
            env.header.base_frontier,
            env.header.member_count,
            env.header.members_root_sha512,
            ac.landing_mode,
            ac.order_semantics,
            ac.persistent_grouping,
            ac.subset_application,
            ac.pre_publication_verified,
            ac.requires_independent_cosign,
            env.change_set_id,
            author_pk,
            author_sig_ok,
            format_cosigs_for_oracle(env, reg),
            retained_spec,
            auth_kind,
            auth_spec
        )
    };

    let prop_vec = bundle["positiveVectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "proposal_subset_approval")
        .unwrap();
    let prop_repo: RepositoryBinding =
        serde_json::from_value(prop_vec["expectedRepository"].clone()).unwrap();
    let prop_env: ChangeSetEnvelope = serde_json::from_value(prop_vec["envelope"].clone()).unwrap();
    let prop_retained: Vec<RetainedMember> =
        serde_json::from_value(prop_vec["retainedMembers"].clone()).unwrap();
    let prop_sel: ProposalSelection =
        serde_json::from_value(prop_vec["proposalSelection"].clone()).unwrap();
    let prop_appr: ProposalApprovalV3 =
        serde_json::from_value(prop_vec["proposalApproval"].clone()).unwrap();

    let sel_csv = prop_sel
        .members
        .iter()
        .map(|s| format!("{}:{}:{}", s.change_set_id, s.member_index, s.patch_id))
        .collect::<Vec<_>>()
        .join(",");
    let bob_pk = registry.get(&prop_appr.payload.approver_id).unwrap().public_key_b64.clone();
    let valid_prop_spec = format!(
        "{};{};{};{};{};{};{};{};{};{};{};{};true;{}",
        prop_appr.payload.slug,
        prop_appr.payload.target_track,
        prop_appr.payload.base_frontier,
        prop_appr.payload.revision,
        prop_appr.payload.protocol_version,
        prop_appr.payload.workspace_id,
        prop_appr.payload.slug,
        prop_appr.payload.revision,
        prop_appr.payload.target_track,
        prop_appr.payload.base_frontier,
        prop_appr.payload.approver_id,
        bob_pk,
        sel_csv,
    );
    lines.push(subset_helper(
        &prop_repo,
        &prop_env,
        &prop_retained,
        &registry,
        "proposal",
        &valid_prop_spec,
    ));
    let rust_prop_ok = verify_partial_change_set(
        &prop_env,
        &prop_retained,
        &prop_repo,
        &registry,
        None,
        &empty_certs,
        &PartialVerificationAuthorization::ProposalApproval {
            selection: &prop_sel,
            approval: &prop_appr,
            expected_slug: &prop_appr.payload.slug,
            expected_revision: prop_appr.payload.revision,
            expected_target_track: &prop_appr.payload.target_track,
            expected_base_frontier: &prop_appr.payload.base_frontier,
            authority: None,
            replay_guard: None,
        },
        None,
    )
    .map_or_else(
        |e| format!("error:{}", e.code_str()),
        |v| {
            format!(
                "ok:{}",
                v.verified_members
                    .iter()
                    .map(|m| m.patch_id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        },
    );
    rust_ans.push(rust_prop_ok);

    let mut narrowed_sel = prop_sel;
    narrowed_sel.members.truncate(1);
    let narrowed_csv = narrowed_sel
        .members
        .iter()
        .map(|s| format!("{}:{}:{}", s.change_set_id, s.member_index, s.patch_id))
        .collect::<Vec<_>>()
        .join(",");
    let widened_spec = format!(
        "{};{};{};{};{};{};{};{};{};{};{};{};true;{}",
        prop_appr.payload.slug,
        prop_appr.payload.target_track,
        prop_appr.payload.base_frontier,
        prop_appr.payload.revision,
        prop_appr.payload.protocol_version,
        prop_appr.payload.workspace_id,
        prop_appr.payload.slug,
        prop_appr.payload.revision,
        prop_appr.payload.target_track,
        prop_appr.payload.base_frontier,
        prop_appr.payload.approver_id,
        bob_pk,
        narrowed_csv,
    );
    lines.push(subset_helper(
        &prop_repo,
        &prop_env,
        &prop_retained,
        &registry,
        "proposal",
        &widened_spec,
    ));
    let rust_widened = verify_partial_change_set(
        &prop_env,
        &prop_retained,
        &prop_repo,
        &registry,
        None,
        &empty_certs,
        &PartialVerificationAuthorization::ProposalApproval {
            selection: &narrowed_sel,
            approval: &prop_appr,
            expected_slug: &prop_appr.payload.slug,
            expected_revision: prop_appr.payload.revision,
            expected_target_track: &prop_appr.payload.target_track,
            expected_base_frontier: &prop_appr.payload.base_frontier,
            authority: None,
            replay_guard: None,
        },
        None,
    )
    .map_or_else(|e| format!("error:{}", e.code_str()), |_| "ok".to_owned());
    rust_ans.push(rust_widened);

    let ex_vec = bundle["positiveVectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "partial_retention_after_excision_and_shred")
        .unwrap();
    let ex_repo: RepositoryBinding =
        serde_json::from_value(ex_vec["expectedRepository"].clone()).unwrap();
    let ex_env: ChangeSetEnvelope = serde_json::from_value(ex_vec["envelope"].clone()).unwrap();
    let ex_retained: Vec<RetainedMember> =
        serde_json::from_value(ex_vec["retainedMembers"].clone()).unwrap();
    let ex_tombs: Vec<ExcisedLeafTombstone> =
        serde_json::from_value(ex_vec["excisedLeafTombstones"].clone()).unwrap();
    let tomb_csv = ex_tombs
        .iter()
        .map(|t| t.index.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let carol_pk = registry.get("carol").unwrap().public_key_b64.clone();
    let bob_rev_pk = registry.get("bob-reviewer").unwrap().public_key_b64.clone();
    let valid_ex_spec = format!(
        "carol;{};bob-reviewer;{};true;true;{};{}",
        carol_pk, bob_rev_pk, tomb_csv, ex_env.header.members_root_sha512
    );
    lines.push(subset_helper(
        &ex_repo,
        &ex_env,
        &ex_retained,
        &registry,
        "excision",
        &valid_ex_spec,
    ));
    let rust_ex_ok = verify_partial_change_set(
        &ex_env,
        &ex_retained,
        &ex_repo,
        &registry,
        None,
        &empty_certs,
        &PartialVerificationAuthorization::ExcisionRetention {
            tombstones: &ex_tombs,
            excised_actor: "carol",
            excision_authorized_by: "bob-reviewer",
            authority: None,
        },
        None,
    )
    .map_or_else(
        |e| format!("error:{}", e.code_str()),
        |v| {
            format!(
                "ok:{}",
                v.verified_members
                    .iter()
                    .map(|m| m.patch_id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        },
    );
    rust_ans.push(rust_ex_ok);

    let self_ex_spec = format!(
        "carol;{};carol;{};true;true;{};{}",
        carol_pk, carol_pk, tomb_csv, ex_env.header.members_root_sha512
    );
    lines.push(subset_helper(
        &ex_repo,
        &ex_env,
        &ex_retained,
        &registry,
        "excision",
        &self_ex_spec,
    ));
    let rust_self_ex = verify_partial_change_set(
        &ex_env,
        &ex_retained,
        &ex_repo,
        &registry,
        None,
        &empty_certs,
        &PartialVerificationAuthorization::ExcisionRetention {
            tombstones: &ex_tombs,
            excised_actor: "carol",
            excision_authorized_by: "carol",
            authority: None,
        },
        None,
    )
    .map_or_else(|e| format!("error:{}", e.code_str()), |_| "ok".to_owned());
    rust_ans.push(rust_self_ex);

    let mut mem_alone_proof = generate_inclusion_proof(&signed_with_cosig.members, 0).unwrap();
    let retained_single = vec![RetainedMember {
        index: 0,
        member: signed_with_cosig.members[0].clone(),
        inclusion_proof: mem_alone_proof.clone(),
    }];
    lines.push(subset_helper(
        &repo,
        &signed_with_cosig.envelope,
        &retained_single,
        &dyn_reg,
        "none",
        "",
    ));
    let rust_atomic_reject = verify_atomic_change_set_crypto(
        &SignedChangeSet {
            envelope: signed_with_cosig.envelope.clone(),
            members: vec![signed_with_cosig.members[0].clone()],
        },
        &repo,
        &dyn_reg,
        None,
        &empty_certs,
        true,
        None,
    )
    .unwrap_err();
    assert_eq!(rust_atomic_reject.code, ChangeSetErrorCode::AtomicLandingIncomplete);
    rust_ans.push("error:SUBSET_AUTHORIZATION_REQUIRED".to_owned());

    mem_alone_proof.siblings[0].side = MerkleSide::Left;
    let bad_retained = vec![RetainedMember {
        index: 0,
        member: signed_with_cosig.members[0].clone(),
        inclusion_proof: mem_alone_proof,
    }];
    lines.push(subset_helper(
        &repo,
        &signed_with_cosig.envelope,
        &bad_retained,
        &dyn_reg,
        "none",
        "",
    ));
    let rust_bad_proof = verify_inclusion_proof(
        &bad_retained[0].member,
        &bad_retained[0].inclusion_proof,
        signed_with_cosig.envelope.header.member_count,
        &signed_with_cosig.envelope.header.members_root_sha512,
    )
    .unwrap_err();
    rust_ans.push(format!("error:{}", rust_bad_proof.code_str()));

    let lean_ans = run_oracle_batch(&oracle, &lines);
    for (i, (rust, lean)) in rust_ans.iter().zip(lean_ans.iter()).enumerate() {
        assert_eq!(
            rust, lean,
            "Differential mismatch on case {i} (`{}`): rust={rust:?} vs lean={lean:?}",
            lines[i]
        );
    }
}

#[test]
fn matches_lean4_oracle_on_mixed_excision_non_causality_and_reordering() {
    let Some(oracle) = lean_oracle_path() else {
        return;
    };

    let bundle = load_vectors_bundle();
    let fixture = &bundle["nonCausalityExcisionFixture"];
    let src_id = fixture["sourceVectorId"].as_str().unwrap();
    let src_vec = bundle["positiveVectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"].as_str() == Some(src_id))
        .unwrap();

    let evil_member: MemberPatchPayload =
        serde_json::from_value(fixture["precedingMaliciousPatch"].clone()).unwrap();
    let cs_members: Vec<MemberPatchPayload> =
        serde_json::from_value(src_vec["members"].clone()).unwrap();
    let cs_env: ChangeSetEnvelope = serde_json::from_value(src_vec["envelope"].clone()).unwrap();
    let bad_actor = fixture["compromisedActor"].as_str().unwrap();

    let evil_patch = evil_member.to_causal_patch();
    let orig_cs_patches: Vec<CausalPatch> =
        cs_members.iter().map(MemberPatchPayload::to_causal_patch).collect();

    let log_orig: Vec<CausalPatch> = std::iter::once(evil_patch.clone())
        .chain(orig_cs_patches.iter().cloned())
        .collect();
    let part_orig = partition_for_excision(&log_orig, bad_actor);

    let reordered_cs_patches = vec![
        orig_cs_patches[2].clone(),
        orig_cs_patches[1].clone(),
        orig_cs_patches[0].clone(),
    ];
    let log_reordered: Vec<CausalPatch> = std::iter::once(evil_patch.clone())
        .chain(reordered_cs_patches.iter().cloned())
        .collect();
    let part_reordered = partition_for_excision(&log_reordered, bad_actor);

    assert_eq!(
        part_orig.malicious.iter().collect::<BTreeSet<_>>(),
        part_reordered.malicious.iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        part_orig.tainted.iter().collect::<BTreeSet<_>>(),
        part_reordered.tainted.iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        part_orig.clean.iter().collect::<BTreeSet<_>>(),
        part_reordered.clean.iter().collect::<BTreeSet<_>>()
    );

    let downstream_dep = sample_member(
        "p_20_bob",
        "bob",
        "fn_downstream_dep",
        vec!["p_11_alice".to_owned()],
        vec![],
        vec![],
        vec![],
        false,
    )
    .to_causal_patch();
    let downstream_clean = sample_member(
        "p_21_bob",
        "bob",
        "fn_downstream_clean",
        vec![],
        vec![],
        vec![],
        vec![],
        false,
    )
    .to_causal_patch();
    let selected_log = [
        orig_cs_patches[0].clone(),
        orig_cs_patches[1].clone(),
        orig_cs_patches[2].clone(),
        downstream_dep.clone(),
        downstream_clean.clone(),
    ];
    let selected_refs: Vec<&CausalPatch> = selected_log.iter().collect();
    let seed_set = BTreeSet::from(["p_11_alice".to_owned()]);
    let part_selected = partition_selected(&SemanticGraph::new([]), &selected_refs, &seed_set);

    let entry_v2 = AuditLogEntry::from_signed_change_set(
        1,
        "0".repeat(128),
        SignedChangeSet {
            envelope: cs_env.clone(),
            members: cs_members,
        },
    )
    .unwrap();
    assert_eq!(entry_v2.envelope(), Some(&cs_env));
    assert_eq!(entry_v2.causal_patches().len(), 3);

    let fmt_v1 = |idx: usize, p: &CausalPatch| {
        format!("v1#{idx}#{}", format_excise_patch_for_oracle(p))
    };
    let fmt_v2 = |idx: usize, cs_id: &str, author: &str, ps: &[CausalPatch]| {
        let rows = ps
            .iter()
            .map(format_excise_patch_for_oracle)
            .collect::<Vec<_>>()
            .join(";");
        format!("v2#{idx}#{cs_id}#{author}#{rows}")
    };

    let cmd1 = format!(
        "cs-excise-mixed|actor|{bad_actor}|{}##{}",
        fmt_v1(0, &evil_patch),
        fmt_v2(1, &cs_env.change_set_id, "alice", &orig_cs_patches)
    );
    let cmd2 = format!(
        "cs-excise-mixed|actor|{bad_actor}|{}##{}",
        fmt_v1(0, &evil_patch),
        fmt_v2(1, &cs_env.change_set_id, "alice", &reordered_cs_patches)
    );
    let cmd3 = format!(
        "cs-excise-mixed|selected|p_11_alice|{}##{}",
        fmt_v2(0, &cs_env.change_set_id, "alice", &orig_cs_patches),
        fmt_v2(
            1,
            "cs1_downstream",
            "bob",
            &[downstream_dep, downstream_clean]
        )
    );

    let lean_ans = run_oracle_batch(&oracle, &[cmd1, cmd2, cmd3]);

    assert_eq!(
        lean_ans[0],
        format!(
            "{}|{}|{}|true|{}:0=p_10_alice,2=p_12_alice:1=p_11_alice",
            part_orig.malicious.join(","),
            part_orig.tainted.join(","),
            part_orig.clean.join(","),
            cs_env.change_set_id
        )
    );

    assert_eq!(
        lean_ans[1],
        format!(
            "{}|{}|{}|true|{}:0=p_12_alice,2=p_10_alice:1=p_11_alice",
            part_reordered.malicious.join(","),
            part_reordered.tainted.join(","),
            part_reordered.clean.join(","),
            cs_env.change_set_id
        )
    );

    assert_eq!(
        lean_ans[2],
        format!(
            "{}|{}|{}|true|{}:0=p_10_alice,2=p_12_alice:1=p_11_alice;cs1_downstream:1=p_21_bob:0=p_20_bob",
            part_selected.malicious.join(","),
            part_selected.tainted.join(","),
            part_selected.clean.join(","),
            cs_env.change_set_id
        )
    );
}
