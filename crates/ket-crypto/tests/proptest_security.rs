//! Property-based security invariant suites for `ket-crypto`:
//! pattern attenuation soundness, fail-closed org policy merging, co-signer
//! separation of duties, causal taint excision closure, and CRL pruning safety.

use ket_core::{
    visit_graph_op_refs, ActorType, Assumption, CausalPatch, Contract, Edge, EdgeKind, GraphOp,
    NodeKind, Principal, QueryKind, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
};
use ket_crypto::{
    allows_pattern, authorize_cosigner, authorize_dek_rotation, authorize_patch,
    authorize_scope_management, intersect_capability_policies, intersect_patterns,
    partition_for_excision, patterns_attenuate, prune_expired_crl_entries, verify_cert_attenuation,
    AuthDecision, CapabilityPolicy, CertScope, CrlEntry, OrgCapabilityPolicy,
    RepoCapabilityOverride, ShortLivedCert,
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
        (arb_pattern_list(), arb_pattern_list(), arb_pattern_list()),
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
        (
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
        ),
    )
        .prop_map(
            |(
                (allowed_nodes, allowed_read_modules, allowed_secret_scopes),
                allow_new_network_effect,
                allow_new_db_effect,
                protected_witnesses,
                allow_protected_witness_edits,
                can_approve_effects,
                can_approve_protected_witnesses,
                can_approve_proposals,
                can_approve_tracks,
                (
                    can_issue_certs,
                    can_land_lens,
                    can_sync_remote,
                    can_excise_actors,
                    can_manage_policy,
                    can_manage_scopes,
                    can_rotate_deks,
                ),
            )| CapabilityPolicy {
                can_attest_verification: false,
                can_declassify: false,
                allowed_nodes,
                allowed_read_modules,
                allowed_secret_scopes,
                allow_new_network_effect,
                allow_new_db_effect,
                protected_witnesses,
                allow_protected_witness_edits,
                can_approve_effects,
                can_approve_protected_witnesses,
                can_approve_proposals,
                can_approve_tracks,
                can_issue_certs,
                can_land_lens,
                can_sync_remote,
                can_excise_actors,
                can_manage_policy,
                can_manage_scopes,
                can_rotate_deks,
            },
        )
}

fn arb_repo_override() -> impl Strategy<Value = RepoCapabilityOverride> {
    (
        (
            prop::option::of(arb_pattern_list()),
            prop::option::of(arb_pattern_list()),
            prop::option::of(arb_pattern_list()),
        ),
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
                (allowed_nodes, allowed_read_modules, allowed_secret_scopes),
                allow_new_network_effect,
                allow_new_db_effect,
                extra_protected_witnesses,
                (
                    allow_protected_witness_edits,
                    can_approve_effects,
                    can_approve_protected_witnesses,
                    can_approve_proposals,
                    can_approve_tracks,
                ),
                (
                    can_issue_certs,
                    can_land_lens,
                    can_sync_remote,
                    can_excise_actors,
                    can_manage_policy,
                    can_manage_scopes,
                    can_rotate_deks,
                ),
                (require_approval, allowed_tracks, allowed_modules),
            )| RepoCapabilityOverride {
                advisory_lease_globs: Vec::new(),
                can_attest_verification: None,
                can_declassify: None,
                allowed_nodes,
                allowed_read_modules,
                allowed_secret_scopes,
                allow_new_network_effect,
                allow_new_db_effect,
                extra_protected_witnesses,
                allow_protected_witness_edits,
                can_approve_effects,
                can_approve_protected_witnesses,
                can_approve_proposals,
                can_approve_tracks,
                can_issue_certs,
                can_land_lens,
                can_sync_remote,
                can_excise_actors,
                can_manage_policy,
                can_manage_scopes,
                can_rotate_deks,
                require_approval,
                allowed_tracks,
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
                to: format!("n{t}").into(),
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
            metadata: std::collections::BTreeMap::new(),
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
                new_blob_ref: None,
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

#[derive(Debug, Clone)]
struct RichPatchSpec {
    actor_idx: u8,
    op_kind: u8,
    target_node: u8,
    target_mod: u8,
    ref_mode: u8,
    ref_node: u8,
    query_kind: Option<u8>,
    query_target: u8,
    query_expected_node: Option<u8>,
    parent_idx: Option<u8>,
}

fn arb_rich_patch_spec() -> impl Strategy<Value = RichPatchSpec> {
    (
        0u8..3,
        0u8..5,
        0u8..5,
        0u8..3,
        0u8..5,
        0u8..5,
        prop::option::of(0u8..3),
        0u8..5,
        prop::option::of(0u8..5),
        prop::option::of(0u8..12),
    )
        .prop_map(
            |(
                actor_idx,
                op_kind,
                target_node,
                target_mod,
                ref_mode,
                ref_node,
                query_kind,
                query_target,
                query_expected_node,
                parent_idx,
            )| RichPatchSpec {
                actor_idx,
                op_kind,
                target_node,
                target_mod,
                ref_mode,
                ref_node,
                query_kind,
                query_target,
                query_expected_node,
                parent_idx,
            },
        )
}

fn build_rich_patch_log(specs: &[RichPatchSpec]) -> Vec<CausalPatch> {
    let actors = ["alice", "bob", "mallory"];
    let mut log = Vec::with_capacity(specs.len());
    for (idx, s) in specs.iter().enumerate() {
        let id = format!("rp{idx}");
        let actor = actors[usize::from(s.actor_idx)].to_string();
        let node_id = format!("n{}", s.target_node);
        let module = format!("m{}", s.target_mod);
        let ref_id = format!("n{}", s.ref_node);

        let parents = s
            .parent_idx
            .filter(|&pi| usize::from(pi) < specs.len() && usize::from(pi) != idx)
            .map_or_default(|pi| vec![format!("rp{pi}")]);

        let mut assumes = Vec::new();
        if let Some(qk) = s.query_kind {
            let expected = s
                .query_expected_node
                .map_or_default(|n| vec![format!("n{n}")]);
            match qk {
                0 => assumes.push(Assumption::Query {
                    query: QueryKind::ModuleNodes,
                    target: format!("m{}", s.query_target % 3),
                    expected_node_ids: expected,
                }),
                1 => assumes.push(Assumption::Query {
                    query: QueryKind::Implementors,
                    target: format!("n{}", s.query_target),
                    expected_node_ids: expected,
                }),
                _ => assumes.push(Assumption::Query {
                    query: QueryKind::Callers,
                    target: format!("n{}", s.query_target),
                    expected_node_ids: expected,
                }),
            }
        }

        let span = SymbolSpanRef {
            start: 0,
            end: 1,
            target: SymbolRefTarget::Node {
                node_id: ref_id.as_str().into(),
            },
            kind: SymbolSpanKind::TypeReference,
            binding_mode: SpanBindingMode::Direct,
        };

        let (edges, body, spans, contract) = match s.ref_mode {
            0 => (
                vec![Edge {
                    to: ref_id.into(),
                    kind: EdgeKind::Calls,
                }],
                "fn body() {}".to_string(),
                None,
                Contract::default(),
            ),
            1 => (
                vec![Edge {
                    to: ref_id.into(),
                    kind: EdgeKind::Implements,
                }],
                "fn body() {}".to_string(),
                None,
                Contract::default(),
            ),
            2 => (
                vec![],
                "fn body(x: T) {}".to_string(),
                Some(vec![span]),
                Contract::default(),
            ),
            3 => (
                vec![],
                "fn body() {}".to_string(),
                Some(vec![]),
                Contract {
                    signature: "fn body(x: T)".to_string(),
                    behavior_tags: vec![],
                    signature_spans: vec![span],
                },
            ),
            _ => (
                vec![],
                format!("return @{{{ref_id}}}();"),
                None,
                Contract::default(),
            ),
        };

        let op = match s.op_kind {
            0 => GraphOp::AddNode {
                node: SemanticNode {
                    id: node_id,
                    module: module.into(),
                    kind: NodeKind::Function,
                    name: format!("f{idx}"),
                    language: "ts".into(),
                    file_path: None,
                    directive: None,
                    order_rank: None,
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract,
                    body,
                    edges,
                    external_imports: ket_core::SharedExternalImports::default(),
                    span_indexed: spans.is_some(),
                    symbol_spans: spans.unwrap_or_default(),
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    source_layout: None,
                },
            },
            1 => GraphOp::MoveNode {
                node_id,
                target_module: module,
                target_file_path: None,
            },
            2 => GraphOp::RemoveNode { node_id },
            3 => GraphOp::ChangeContract {
                node_id,
                new_contract: contract,
                new_body: body,
                new_edges: edges,
                new_symbol_spans: spans,
                new_blob_ref: None,
            },
            _ => GraphOp::MutateBody {
                node_id,
                new_body: body,
                new_edges: edges,
                new_symbol_spans: spans,
                new_blob_ref: None,
            },
        };

        log.push(CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id,
            author: actor,
            intent: format!("rich {idx}"),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents,
            assumes,
            mutates: vec![op],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        });
    }
    log
}

fn reference_partition_for_excision<'a>(
    log: &'a [CausalPatch],
    bad_actor: &str,
) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut node_mod: std::collections::HashMap<&'a str, Option<&'a str>> =
        std::collections::HashMap::new();
    let mut node_edges: std::collections::HashMap<&'a str, Option<&'a [Edge]>> =
        std::collections::HashMap::new();
    let mut touched_mods: Vec<BTreeSet<&'a str>> = Vec::with_capacity(log.len());
    let mut touched_impls: Vec<BTreeSet<&'a str>> = Vec::with_capacity(log.len());
    let mut touched_callers: Vec<BTreeSet<&'a str>> = Vec::with_capacity(log.len());

    for p in log {
        let mut mods: BTreeSet<&'a str> = BTreeSet::new();
        let mut impls: BTreeSet<&'a str> = BTreeSet::new();
        let mut callers: BTreeSet<&'a str> = BTreeSet::new();
        for op in &p.mutates {
            let tid = op.target_node_id();
            let prev_m = node_mod.get(tid).copied().flatten();
            let prev_e = node_edges.get(tid).copied().flatten();
            let mut add_edges = |es: &'a [Edge]| {
                for e in es {
                    match e.kind {
                        EdgeKind::Implements => {
                            impls.insert(e.to.as_str());
                        }
                        EdgeKind::Calls => {
                            callers.insert(e.to.as_str());
                        }
                        _ => {}
                    }
                }
            };
            match op {
                GraphOp::AddNode { node } => {
                    mods.insert(node.module.as_str());
                    add_edges(&node.edges);
                    node_mod.insert(node.id.as_str(), Some(node.module.as_str()));
                    node_edges.insert(node.id.as_str(), Some(node.edges.as_slice()));
                }
                GraphOp::MoveNode {
                    node_id,
                    target_module,
                    ..
                } => {
                    if let Some(m) = prev_m {
                        mods.insert(m);
                    }
                    mods.insert(target_module.as_str());
                    node_mod.insert(node_id.as_str(), Some(target_module.as_str()));
                }
                GraphOp::RemoveNode { node_id } => {
                    if let Some(m) = prev_m {
                        mods.insert(m);
                    }
                    if let Some(es) = prev_e {
                        add_edges(es);
                    }
                    node_mod.insert(node_id.as_str(), None);
                    node_edges.insert(node_id.as_str(), None);
                }
                GraphOp::MutateBody {
                    node_id, new_edges, ..
                }
                | GraphOp::ChangeContract {
                    node_id, new_edges, ..
                }
                | GraphOp::ResolveSuperposition {
                    node_id,
                    unified_edges: new_edges,
                    ..
                } => {
                    if let Some(m) = prev_m {
                        mods.insert(m);
                    }
                    if let Some(es) = prev_e {
                        add_edges(es);
                    }
                    add_edges(new_edges);
                    node_edges.insert(node_id.as_str(), Some(new_edges.as_slice()));
                }
                GraphOp::RenameSymbol { .. } | GraphOp::SetProjection { .. } => {
                    if let Some(m) = prev_m {
                        mods.insert(m);
                    }
                }
            }
        }
        touched_mods.push(mods);
        touched_impls.push(impls);
        touched_callers.push(callers);
    }

    let mut tainted_positions: BTreeSet<usize> = log
        .iter()
        .enumerate()
        .filter(|(_, p)| p.author == bad_actor)
        .map(|(i, _)| i)
        .collect();
    let mut tainted_ids: BTreeSet<&str> = tainted_positions
        .iter()
        .map(|&i| log[i].id.as_str())
        .collect();

    loop {
        let mut added = Vec::new();
        for (j, p) in log.iter().enumerate() {
            if tainted_positions.contains(&j) {
                continue;
            }
            let dep_parent = p
                .parents
                .iter()
                .any(|pid| tainted_ids.contains(pid.as_str()));
            let mut prior_nodes = BTreeSet::new();
            let mut prior_mods = BTreeSet::new();
            let mut prior_impls = BTreeSet::new();
            let mut prior_callers = BTreeSet::new();
            for &i in &tainted_positions {
                if i < j {
                    for op in &log[i].mutates {
                        prior_nodes.insert(op.target_node_id());
                    }
                    prior_mods.extend(touched_mods[i].iter().copied());
                    prior_impls.extend(touched_impls[i].iter().copied());
                    prior_callers.extend(touched_callers[i].iter().copied());
                }
            }
            let dep_assumes = p.assumes.iter().any(|a| match a {
                Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                    prior_nodes.contains(node_id.as_str())
                }
                Assumption::Query {
                    query,
                    target,
                    expected_node_ids,
                } => {
                    expected_node_ids
                        .iter()
                        .any(|nid| prior_nodes.contains(nid.as_str()))
                        || match query {
                            QueryKind::ModuleNodes => prior_mods.contains(target.as_str()),
                            QueryKind::Implementors => {
                                prior_nodes.contains(target.as_str())
                                    || prior_impls.contains(target.as_str())
                            }
                            QueryKind::Callers => {
                                prior_nodes.contains(target.as_str())
                                    || prior_callers.contains(target.as_str())
                            }
                        }
                }
            });
            let mut dep_op = false;
            for op in &p.mutates {
                if prior_nodes.contains(op.target_node_id()) {
                    dep_op = true;
                }
                visit_graph_op_refs(op, |r| {
                    if prior_nodes.contains(r) {
                        dep_op = true;
                    }
                });
            }
            if dep_parent || dep_assumes || dep_op {
                added.push((j, p.id.as_str()));
            }
        }
        if added.is_empty() {
            break;
        }
        for (j, pid) in added {
            tainted_positions.insert(j);
            tainted_ids.insert(pid);
        }
    }

    let mut mal = BTreeSet::new();
    let mut taint = BTreeSet::new();
    let mut clean = BTreeSet::new();
    for (i, p) in log.iter().enumerate() {
        if p.author == bad_actor {
            mal.insert(p.id.clone());
        } else if tainted_positions.contains(&i) {
            taint.insert(p.id.clone());
        } else {
            clean.insert(p.id.clone());
        }
    }
    (mal, taint, clean)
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
        org.allowed_tracks = org_envs;
        org.allowed_modules = org_mods;

        if let Ok((eff, eff_req_approval)) = org.merge_repo_override("payments", &override_cfg) {
            prop_assert!(patterns_attenuate(&baseline.allowed_nodes, &eff.allowed_nodes));
            prop_assert!(patterns_attenuate(&baseline.can_approve_tracks, &eff.can_approve_tracks));
            prop_assert!(!eff.allow_new_network_effect || baseline.allow_new_network_effect);
            prop_assert!(!eff.allow_new_db_effect || baseline.allow_new_db_effect);
            prop_assert!(!eff.allow_protected_witness_edits || baseline.allow_protected_witness_edits);
            prop_assert!(!eff.can_approve_effects || baseline.can_approve_effects);
            prop_assert!(!eff.can_approve_protected_witnesses || baseline.can_approve_protected_witnesses);
            prop_assert!(!eff.can_approve_proposals || baseline.can_approve_proposals);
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
                to: "effect::net".into(),
                kind: EdgeKind::EffectNet,
            });
        }
        if adds_db {
            edges.push(Edge {
                to: "effect::db".into(),
                kind: EdgeKind::EffectDb,
            });
        }
        let patch = CausalPatch {
            metadata: std::collections::BTreeMap::new(),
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
                new_blob_ref: None,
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
    fn excision_linear_algorithm_matches_naive_fixed_point_across_spans_templates_and_queries(
        specs in prop::collection::vec(arb_rich_patch_spec(), 1..=12),
    ) {
        let log = build_rich_patch_log(&specs);
        let fast = partition_for_excision(&log, "mallory");
        let (ref_mal, ref_taint, ref_clean) = reference_partition_for_excision(&log, "mallory");

        let fast_mal: BTreeSet<String> = fast.malicious.into_iter().collect();
        let fast_taint: BTreeSet<String> = fast.tainted.into_iter().collect();
        let fast_clean: BTreeSet<String> = fast.clean.into_iter().collect();

        prop_assert_eq!(fast_mal, ref_mal);
        prop_assert_eq!(fast_taint, ref_taint);
        prop_assert_eq!(fast_clean, ref_clean);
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

    #[test]
    fn granular_read_and_scope_capabilities_are_strictly_monotonic(
        a in arb_capability_policy(),
        b in arb_capability_policy(),
        override_cfg in arb_repo_override(),
        parent_read in arb_pattern_list(),
        child_read in arb_pattern_list(),
        parent_secret in arb_pattern_list(),
        child_secret in arb_pattern_list(),
        parent_manage_scopes in any::<bool>(),
        child_manage_scopes in any::<bool>(),
        parent_rotate_deks in any::<bool>(),
        child_rotate_deks in any::<bool>(),
        cand in arb_candidate_value(),
    ) {
        let inter = intersect_capability_policies(&a, &b);
        prop_assert!(inter.attenuates_from(&a));
        prop_assert!(inter.attenuates_from(&b));
        if inter.allows_read_module(&cand) {
            prop_assert!(a.allows_read_module(&cand) && b.allows_read_module(&cand));
        }
        if inter.allows_secret_scope(&cand) {
            prop_assert!(a.allows_secret_scope(&cand) && b.allows_secret_scope(&cand));
        }

        let pat_inter = intersect_patterns(&parent_read, &child_read);
        prop_assert!(patterns_attenuate(&parent_read, &pat_inter));
        prop_assert!(patterns_attenuate(&child_read, &pat_inter));

        let org = OrgCapabilityPolicy::new("acme", a.clone());
        if let Ok((merged, _)) = org.merge_repo_override("app", &override_cfg) {
            prop_assert!(patterns_attenuate(
                &a.allowed_read_modules,
                &merged.allowed_read_modules
            ));
            prop_assert!(patterns_attenuate(
                &a.allowed_secret_scopes,
                &merged.allowed_secret_scopes
            ));
            prop_assert!(!merged.can_manage_scopes || a.can_manage_scopes);
            prop_assert!(!merged.can_rotate_deks || a.can_rotate_deks);
        }

        let mut issuer_pol = CapabilityPolicy::operator_full();
        issuer_pol.allowed_read_modules = parent_read.clone();
        issuer_pol.allowed_secret_scopes = parent_secret.clone();
        issuer_pol.can_manage_scopes = parent_manage_scopes;
        issuer_pol.can_rotate_deks = parent_rotate_deks;

        let parent_cert = ShortLivedCert {
            cert_id: "parent-1".to_string(),
            actor_id: "parent".to_string(),
            issuer_id: "ca".to_string(),
            not_before: 100,
            not_after: 500,
            subject_public_key_b64: "pub".to_string(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                can_issue_certs: true,
                allowed_read_modules: parent_read.clone(),
                allowed_secret_scopes: parent_secret.clone(),
                can_manage_scopes: parent_manage_scopes,
                can_rotate_deks: parent_rotate_deks,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        };
        let child_cert = ShortLivedCert {
            cert_id: "child-1".to_string(),
            actor_id: "child".to_string(),
            issuer_id: "parent".to_string(),
            not_before: 100,
            not_after: 400,
            subject_public_key_b64: "pub2".to_string(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                allowed_read_modules: child_read.clone(),
                allowed_secret_scopes: child_secret.clone(),
                can_manage_scopes: child_manage_scopes,
                can_rotate_deks: child_rotate_deks,
                ..CertScope::default()
            }),
            issuer_cert_id: Some("parent-1".to_string()),
            issuer_signature: None,
        };
        let att_res = verify_cert_attenuation(&issuer_pol, false, Some(&parent_cert), &child_cert);
        if att_res.is_ok() {
            prop_assert!(patterns_attenuate(&parent_read, &child_read));
            prop_assert!(patterns_attenuate(&parent_secret, &child_secret));
            prop_assert!(!child_manage_scopes || parent_manage_scopes);
            prop_assert!(!child_rotate_deks || parent_rotate_deks);
        }

        if !a.can_manage_scopes {
            prop_assert!(authorize_scope_management("alice", &a, Some(("alice", &b))).is_err());
        }
        if !a.can_rotate_deks {
            prop_assert!(authorize_dek_rotation("alice", &a, Some(("alice", &b))).is_err());
        }
    }
}
