//! Property-based security invariant suites for `ket-crypto`:
//! pattern attenuation soundness, fail-closed org policy merging, co-signer
//! separation of duties, causal taint excision closure, and CRL pruning safety.

use ket_core::{ActorType, Assumption, CausalPatch, Edge, EdgeKind, GraphOp, Principal};
use ket_crypto::{
    allows_pattern, authorize_cosigner, authorize_patch, partition_for_excision,
    patterns_attenuate, prune_expired_crl_entries, verify_cert_attenuation, AuthDecision,
    CapabilityPolicy, CertScope, CrlEntry, OrgCapabilityPolicy, RepoCapabilityOverride,
    ShortLivedCert,
};
use proptest::prelude::*;
use std::collections::BTreeSet;

fn arb_pattern() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*".to_string()),
        Just("a".to_string()),
        Just("b".to_string()),
        Just("a/*".to_string()),
        Just("b/*".to_string()),
        Just("a/x".to_string()),
        Just("a/y".to_string()),
        Just("a/x/*".to_string()),
        Just("a/x/z".to_string()),
        Just("prod".to_string()),
        Just("staging".to_string()),
        Just("dev".to_string()),
    ]
}

fn arb_pattern_list() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(arb_pattern(), 0..=4)
}

fn arb_candidate_value() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("a".to_string()),
        Just("b".to_string()),
        Just("a/x".to_string()),
        Just("a/y".to_string()),
        Just("a/x/z".to_string()),
        Just("a/x/w".to_string()),
        Just("a/".to_string()),
        Just("b/x".to_string()),
        Just("prod".to_string()),
        Just("staging".to_string()),
        Just("dev".to_string()),
        Just("other".to_string()),
    ]
}

fn arb_capability_policy() -> impl Strategy<Value = CapabilityPolicy> {
    (
        arb_pattern_list(),
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(
            prop_oneof![Just("w_auth".to_string()), Just("w_pay".to_string())],
            0..=2,
        ),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        arb_pattern_list(),
        (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
    )
        .prop_map(
            |(
                allowed_nodes,
                allow_new_network_effect,
                allow_new_db_effect,
                protected_witnesses,
                allow_protected_witness_edits,
                can_approve_effects,
                can_approve_protected_witnesses,
                can_approve_previews,
                can_approve_envs,
                (
                    can_issue_certs,
                    can_land_lens,
                    can_sync_remote,
                    can_excise_actors,
                    can_manage_policy,
                ),
            )| CapabilityPolicy {
                allowed_nodes,
                allow_new_network_effect,
                allow_new_db_effect,
                protected_witnesses,
                allow_protected_witness_edits,
                can_approve_effects,
                can_approve_protected_witnesses,
                can_approve_previews,
                can_approve_envs,
                can_issue_certs,
                can_land_lens,
                can_sync_remote,
                can_excise_actors,
                can_manage_policy,
            },
        )
}

fn arb_repo_override() -> impl Strategy<Value = RepoCapabilityOverride> {
    (
        prop::option::of(arb_pattern_list()),
        prop::option::of(any::<bool>()),
        prop::option::of(any::<bool>()),
        prop::collection::vec(Just("w_extra".to_string()), 0..=1),
        (
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            prop::option::of(arb_pattern_list()),
        ),
        (
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
        ),
        (
            prop::option::of(any::<bool>()),
            prop::option::of(arb_pattern_list()),
            prop::option::of(arb_pattern_list()),
        ),
    )
        .prop_map(
            |(
                allowed_nodes,
                allow_new_network_effect,
                allow_new_db_effect,
                extra_protected_witnesses,
                (
                    allow_protected_witness_edits,
                    can_approve_effects,
                    can_approve_protected_witnesses,
                    can_approve_previews,
                    can_approve_envs,
                ),
                (
                    can_issue_certs,
                    can_land_lens,
                    can_sync_remote,
                    can_excise_actors,
                    can_manage_policy,
                ),
                (require_approval, allowed_envs, allowed_modules),
            )| RepoCapabilityOverride {
                allowed_nodes,
                allow_new_network_effect,
                allow_new_db_effect,
                extra_protected_witnesses,
                allow_protected_witness_edits,
                can_approve_effects,
                can_approve_protected_witnesses,
                can_approve_previews,
                can_approve_envs,
                can_issue_certs,
                can_land_lens,
                can_sync_remote,
                can_excise_actors,
                can_manage_policy,
                require_approval,
                allowed_envs,
                allowed_modules,
            },
        )
}

#[derive(Debug, Clone)]
struct PatchSpec {
    actor_idx: u8,
    use_principal: bool,
    target_node: u8,
    edge_target: Option<u8>,
    read_dep: Option<u8>,
    assumes_node: Option<u8>,
    parent_offset: Option<u8>,
}

fn arb_patch_spec() -> impl Strategy<Value = PatchSpec> {
    (
        0u8..3,
        any::<bool>(),
        0u8..4,
        prop::option::of(0u8..4),
        prop::option::of(0u8..4),
        prop::option::of(0u8..4),
        prop::option::of(1u8..=3),
    )
        .prop_map(
            |(
                actor_idx,
                use_principal,
                target_node,
                edge_target,
                read_dep,
                assumes_node,
                parent_offset,
            )| PatchSpec {
                actor_idx,
                use_principal,
                target_node,
                edge_target,
                read_dep,
                assumes_node,
                parent_offset,
            },
        )
}

fn build_patch_log(specs: &[PatchSpec]) -> Vec<CausalPatch> {
    let actors = ["alice", "bob", "mallory"];
    let mut log = Vec::with_capacity(specs.len());
    for (idx, s) in specs.iter().enumerate() {
        let id = format!("p{idx}");
        let actor = actors[usize::from(s.actor_idx)].to_string();
        let principal = if s.use_principal {
            Some(Principal {
                actor_id: actor.clone(),
                actor_type: ActorType::Agent,
                delegated_by: "operator".to_string(),
                session_id: None,
            })
        } else {
            None
        };
        let author = if s.use_principal {
            "spoofed_author".to_string()
        } else {
            actor
        };
        let parents = s
            .parent_offset
            .and_then(|off| idx.checked_sub(usize::from(off)))
            .map_or_default(|p_idx| vec![format!("p{p_idx}")]);
        let edges = s.edge_target.map_or_default(|t| {
            vec![Edge {
                to: format!("n{t}"),
                kind: EdgeKind::Calls,
            }]
        });
        let read_deps = s.read_dep.map_or_default(|r| vec![format!("n{r}")]);
        let assumes = s.assumes_node.map_or_default(|a| {
            vec![Assumption::BehaviorTag {
                node_id: format!("n{a}"),
                tag: "pure".to_string(),
                expected_present: true,
            }]
        });

        log.push(CausalPatch {
            id,
            author,
            intent: format!("edit {idx}"),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents,
            assumes,
            mutates: vec![GraphOp::MutateBody {
                node_id: format!("n{}", s.target_node),
                new_body: format!("fn body_{idx}() {{}}"),
                new_edges: edges,
                new_symbol_spans: None,
            }],
            witnesses: vec![],
            principal,
            signature: None,
            read_deps,
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        });
    }
    log
}

fn arb_crl_entry() -> impl Strategy<Value = CrlEntry> {
    (
        0u8..6,
        prop::option::of(prop_oneof![Just("alice".to_string()), Just("bob".to_string())]),
        0u64..100,
        prop::option::of(0u64..200),
        any::<bool>(),
    )
        .prop_map(|(id, actor_id, revoked_at, expires_at, excise_history)| CrlEntry {
            cert_id: format!("cert_{id}"),
            actor_id,
            revoked_at,
            reason: "revoked".to_string(),
            expires_at,
            excise_history,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn patterns_attenuate_is_sound_against_allows_pattern(
        issuer in arb_pattern_list(),
        child in arb_pattern_list(),
        candidate in arb_candidate_value(),
    ) {
        if patterns_attenuate(&issuer, &child) && allows_pattern(&child, &candidate) {
            prop_assert!(
                allows_pattern(&issuer, &candidate),
                "attenuation escalation! issuer={:?} attenuated to child={:?}, which allows '{}' not allowed by issuer",
                issuer,
                child,
                candidate
            );
        }
    }

    #[test]
    fn patterns_attenuate_is_reflexive_and_transitive(
        a in arb_pattern_list(),
        b in arb_pattern_list(),
        c in arb_pattern_list(),
    ) {
        prop_assert!(
            patterns_attenuate(&a, &a),
            "patterns_attenuate must be reflexive for {:?}",
            a
        );
        if patterns_attenuate(&a, &b) && patterns_attenuate(&b, &c) {
            prop_assert!(
                patterns_attenuate(&a, &c),
                "patterns_attenuate must be transitive: a={:?}, b={:?}, c={:?}",
                a,
                b,
                c
            );
        }
    }

    #[test]
    fn org_policy_merge_never_escalates_capabilities(
        baseline in arb_capability_policy(),
        org_req_approval in any::<bool>(),
        org_envs in arb_pattern_list(),
        org_mods in arb_pattern_list(),
        override_cfg in arb_repo_override(),
    ) {
        let mut org = OrgCapabilityPolicy::new("acme", baseline.clone());
        org.require_approval = org_req_approval;
        org.allowed_envs = org_envs;
        org.allowed_modules = org_mods;

        if let Ok((eff, eff_req_approval)) = org.merge_repo_override("payments", &override_cfg) {
            prop_assert!(patterns_attenuate(&baseline.allowed_nodes, &eff.allowed_nodes));
            prop_assert!(patterns_attenuate(&baseline.can_approve_envs, &eff.can_approve_envs));
            prop_assert!(!eff.allow_new_network_effect || baseline.allow_new_network_effect);
            prop_assert!(!eff.allow_new_db_effect || baseline.allow_new_db_effect);
            prop_assert!(!eff.allow_protected_witness_edits || baseline.allow_protected_witness_edits);
            prop_assert!(!eff.can_approve_effects || baseline.can_approve_effects);
            prop_assert!(!eff.can_approve_protected_witnesses || baseline.can_approve_protected_witnesses);
            prop_assert!(!eff.can_approve_previews || baseline.can_approve_previews);
            prop_assert!(!eff.can_issue_certs || baseline.can_issue_certs);
            prop_assert!(!eff.can_land_lens || baseline.can_land_lens);
            prop_assert!(!eff.can_sync_remote || baseline.can_sync_remote);
            prop_assert!(!eff.can_excise_actors || baseline.can_excise_actors);
            prop_assert!(!eff.can_manage_policy || baseline.can_manage_policy);
            prop_assert!(!org_req_approval || eff_req_approval);
            for w in &baseline.protected_witnesses {
                prop_assert!(eff.protected_witnesses.contains(w));
            }
        }
    }

    #[test]
    fn self_cosign_is_always_denied_and_uncosigned_effect_escalation_is_blocked(
        author_policy in arb_capability_policy(),
        author_req_approval in any::<bool>(),
        env_req_approval in any::<bool>(),
        adds_net in any::<bool>(),
        adds_db in any::<bool>(),
    ) {
        let mut edges = Vec::new();
        if adds_net {
            edges.push(Edge {
                to: "effect::net".to_string(),
                kind: EdgeKind::EffectNet,
            });
        }
        if adds_db {
            edges.push(Edge {
                to: "effect::db".to_string(),
                kind: EdgeKind::EffectDb,
            });
        }
        let patch = CausalPatch {
            id: "p1".to_string(),
            author: "alice".to_string(),
            intent: "edit".to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: "a".to_string(),
                new_body: "fn a() {}".to_string(),
                new_edges: edges,
                new_symbol_spans: None,
            }],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };

        let self_res = authorize_cosigner(
            &author_policy,
            author_req_approval,
            "alice",
            &CapabilityPolicy::operator_full(),
            &patch,
            "prod",
            env_req_approval,
        );
        prop_assert!(self_res.is_err(), "actor must never be allowed to self-cosign");

        let decision = authorize_patch(&author_policy, &patch);
        let in_scope = author_policy
            .allowed_nodes
            .iter()
            .any(|p| p == "*" || p == "a");
        if !in_scope {
            let denied_scope = matches!(decision, AuthDecision::DeniedOutOfScope { .. });
            prop_assert!(denied_scope, "expected DeniedOutOfScope, got {:?}", decision);
        } else if (adds_net && !author_policy.allow_new_network_effect)
            || (adds_db && !author_policy.allow_new_db_effect)
        {
            let denied_esc = matches!(decision, AuthDecision::DeniedEscalation { .. });
            prop_assert!(denied_esc, "expected DeniedEscalation, got {:?}", decision);
        }
    }

    #[test]
    fn excision_partition_is_disjoint_complete_and_causally_closed(
        specs in prop::collection::vec(arb_patch_spec(), 1..=10),
    ) {
        let log = build_patch_log(&specs);
        let part = partition_for_excision(&log, "mallory");

        let mal: BTreeSet<&str> = part.malicious.iter().map(String::as_str).collect();
        let taint: BTreeSet<&str> = part.tainted.iter().map(String::as_str).collect();
        let clean: BTreeSet<&str> = part.clean.iter().map(String::as_str).collect();
        let all: BTreeSet<&str> = log.iter().map(|p| p.id.as_str()).collect();

        prop_assert!(mal.is_disjoint(&taint));
        prop_assert!(mal.is_disjoint(&clean));
        prop_assert!(taint.is_disjoint(&clean));

        let mut union = BTreeSet::new();
        union.extend(&mal);
        union.extend(&taint);
        union.extend(&clean);
        prop_assert_eq!(union, all);

        let mut bad_nodes_so_far: BTreeSet<&str> = BTreeSet::new();
        let removed: BTreeSet<&str> = mal.union(&taint).copied().collect();

        for p in &log {
            let effective_actor = p
                .principal
                .as_ref()
                .map_or(p.author.as_str(), |pr| pr.actor_id.as_str());
            if effective_actor == "mallory" {
                prop_assert!(mal.contains(p.id.as_str()));
            }
            if clean.contains(p.id.as_str()) {
                prop_assert_ne!(effective_actor, "mallory");
                for parent in &p.parents {
                    prop_assert!(!removed.contains(parent.as_str()));
                }
                for rd in &p.read_deps {
                    prop_assert!(!bad_nodes_so_far.contains(rd.as_str()));
                }
                for a in &p.assumes {
                    if let Assumption::BehaviorTag { node_id, .. }
                    | Assumption::Contract { node_id, .. } = a
                    {
                        prop_assert!(!bad_nodes_so_far.contains(node_id.as_str()));
                    }
                }
                for op in &p.mutates {
                    prop_assert!(!bad_nodes_so_far.contains(op.target_node_id()));
                    for e in op.edges() {
                        prop_assert!(!bad_nodes_so_far.contains(e.to.as_str()));
                    }
                }
            } else {
                for op in &p.mutates {
                    bad_nodes_so_far.insert(op.target_node_id());
                }
            }
        }
    }

    #[test]
    fn crl_pruning_preserves_permanent_and_unexpired_entries_and_is_idempotent(
        entries in prop::collection::vec(arb_crl_entry(), 0..=12),
        now in 0u64..200,
    ) {
        let mut pruned = entries.clone();
        let removed_count = prune_expired_crl_entries(&mut pruned, now);
        prop_assert_eq!(removed_count, entries.len() - pruned.len());

        for orig in &entries {
            let must_keep = orig.actor_id.is_some()
                || orig.excise_history
                || orig.expires_at.is_none_or(|exp| now <= exp);
            if must_keep {
                prop_assert!(pruned.contains(orig), "pruning dropped required entry {:?}", orig);
            }
        }
        for kept in &pruned {
            let valid_kept = kept.actor_id.is_some()
                || kept.excise_history
                || kept.expires_at.is_none_or(|exp| now <= exp);
            prop_assert!(valid_kept, "pruning retained expired cert-only entry {:?}", kept);
        }

        let mut second = pruned.clone();
        let second_removed = prune_expired_crl_entries(&mut second, now);
        prop_assert_eq!(second_removed, 0);
        prop_assert_eq!(second, pruned);
    }

    #[test]
    fn patterns_attenuate_is_sound_for_arbitrary_wildcard_strings(
        issuer in prop::collection::vec("[ab*/]{0,6}", 0..=3),
        child in prop::collection::vec("[ab*/]{0,6}", 0..=3),
        candidate in "[ab/]{0,8}",
    ) {
        if patterns_attenuate(&issuer, &child) && allows_pattern(&child, &candidate) {
            prop_assert!(
                allows_pattern(&issuer, &candidate),
                "arbitrary wildcard escalation: issuer={:?}, child={:?}, candidate='{}'",
                issuer,
                child,
                candidate
            );
        }
    }

    #[test]
    fn verify_cert_attenuation_enforces_issuer_approval_gate_and_capabilities(
        issuer_policy in arb_capability_policy(),
        issuer_requires_approval in any::<bool>(),
        child_has_scope in any::<bool>(),
        child_req_approval in any::<bool>(),
        child_net in any::<bool>(),
        child_db in any::<bool>(),
        child_nodes in arb_pattern_list(),
    ) {
        let scope = if child_has_scope {
            Some(CertScope {
                allow_network_effects: child_net,
                allow_db_effects: child_db,
                require_approval: child_req_approval,
                ..CertScope::default()
            })
        } else {
            None
        };
        let child = ShortLivedCert {
            cert_id: "c1".to_string(),
            actor_id: "agent".to_string(),
            issuer_id: "issuer".to_string(),
            not_before: 100,
            not_after: 200,
            subject_public_key_b64: "pub".to_string(),
            allowed_nodes: child_nodes.clone(),
            scope,
            issuer_cert_id: None,
            issuer_signature: None,
        };
        let res = verify_cert_attenuation(&issuer_policy, issuer_requires_approval, None, &child);
        if res.is_ok() {
            prop_assert!(issuer_policy.can_issue_certs);
            prop_assert!(patterns_attenuate(&issuer_policy.allowed_nodes, &child_nodes));
            if issuer_requires_approval {
                prop_assert!(
                    child.scope.as_ref().is_some_and(|s| s.require_approval),
                    "approval-gated issuer minted a child cert without require_approval=true: {:?}",
                    child
                );
            }
        }
    }
}
