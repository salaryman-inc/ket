//! Differential parity, determinism, incomplete-refresh, and speculative-vs-confirmed
//! tests for [`TrackManager`] proposal auto-rebase and integration paths.

use ket_core::{
    hash_contract, Assumption, CausalPatch, Contract, Edge, EdgeKind, GraphOp,
    IncompleteRefreshReason, NodeKind, ProposalApprovalRecord, ProposalEvent, ProposalHook,
    QueryKind, RefreshOptions, RefreshStateKind, SemanticGraph, SemanticNode, TrackManager,
    TracksConfig,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

fn make_fn(id: &str, module: &str, name: &str, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "rs".into(),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("pub fn {name}() -> usize"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: body.to_string(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn make_patch(
    id: &str,
    author: &str,
    mutates: Vec<GraphOp>,
    assumes: Vec<Assumption>,
    co_signed: bool,
) -> CausalPatch {
    CausalPatch {
        metadata: BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: "parity-test".to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes,
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed,
        authorization: None,
    }
}

fn mutate_body(node_id: &str, value: usize) -> GraphOp {
    GraphOp::MutateBody {
        node_id: node_id.to_string(),
        new_body: format!("pub fn @{{self}}() -> usize {{ {value} }}"),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }
}

fn change_contract(node_id: &str, sig: &str, tag: Option<&str>, value: usize) -> GraphOp {
    GraphOp::ChangeContract {
        node_id: node_id.to_string(),
        new_contract: Contract {
            signature: sig.to_string(),
            behavior_tags: tag.map_or_default(|t| vec![t.to_string()]),
            signature_spans: vec![],
        },
        new_body: format!("pub fn @{{self}}() -> usize {{ {value} }}"),
        new_edges: vec![],
        new_symbol_spans: None,
        new_blob_ref: None,
    }
}

#[derive(Debug, Default)]
struct RecordingHook {
    events: Arc<Mutex<Vec<ProposalEvent>>>,
}

impl ProposalHook for RecordingHook {
    fn on_proposal_event(&self, event: &ProposalEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

fn assert_managers_equivalent(reference: &TrackManager, candidate: &TrackManager, label: &str) {
    assert_eq!(
        reference.tracks, candidate.tracks,
        "{label}: track states diverged"
    );
    assert_eq!(
        reference.proposals, candidate.proposals,
        "{label}: proposal states diverged"
    );
    assert_eq!(
        reference.emitted_events, candidate.emitted_events,
        "{label}: emitted event stream or order diverged"
    );
    for (slug, ref_prop) in &reference.proposals {
        let cand_prop = &candidate.proposals[slug];
        assert_eq!(
            ref_prop.patch_ids_digest(),
            cand_prop.patch_ids_digest(),
            "{label}: revision digest diverged for {slug}"
        );
    }
}

type ProposalSpec = (String, String, String, Vec<String>);

fn build_rich_fixture() -> (SemanticGraph, Vec<CausalPatch>, Vec<ProposalSpec>) {
    let mut nodes = Vec::new();
    for i in 0..80 {
        let module = format!("mod_{}", i / 10);
        let mut n = make_fn(
            &format!("n{i}"),
            &module,
            &format!("fn_{i}"),
            &format!("pub fn @{{self}}() -> usize {{ {i} }}"),
        );
        if i == 5 {
            n.edges.push(Edge {
                to: "n4".into(),
                kind: EdgeKind::Calls,
            });
            n.body = "pub fn @{self}() -> usize { @{n4}() }".to_string();
        }
        if i == 15 {
            n.edges.push(Edge {
                to: "n14".into(),
                kind: EdgeKind::Implements,
            });
        }
        nodes.push(n);
    }
    let graph = SemanticGraph::new(nodes);
    let mut patches = Vec::new();
    let mut proposals = Vec::new();

    for i in 0..60 {
        let pid = format!("prop_patch_{i}");
        let mut assumes = Vec::new();
        let mutates = match i % 6 {
            0 => vec![mutate_body(&format!("n{}", 20 + i), 1000 + i)],
            1 => {
                assumes.push(Assumption::Contract {
                    node_id: "n1".to_string(),
                    expected_contract_hash: hash_contract(&graph.get_node("n1").unwrap().contract),
                    expected_summary: "pub fn fn_1() -> usize".to_string(),
                });
                vec![mutate_body(&format!("n{}", 20 + i), 2000 + i)]
            }
            2 => {
                assumes.push(graph.assume_query(QueryKind::Callers, "n4"));
                vec![mutate_body(&format!("n{}", 20 + i), 3000 + i)]
            }
            3 => {
                assumes.push(graph.assume_query(QueryKind::Implementors, "n14"));
                vec![mutate_body(&format!("n{}", 20 + i), 4000 + i)]
            }
            4 => {
                assumes.push(graph.assume_query(QueryKind::ModuleNodes, "mod_0"));
                vec![GraphOp::AddNode {
                    node: make_fn(
                        &format!("added_{i}"),
                        "mod_1",
                        &format!("added_fn_{i}"),
                        "pub fn @{self}() -> usize { 1 }",
                    ),
                }]
            }
            _ => vec![GraphOp::RenameSymbol {
                node_id: format!("n{}", 20 + i),
                new_name: format!("renamed_{i}"),
            }],
        };
        patches.push(make_patch(
            &pid,
            &format!("author_{}", i % 5),
            mutates,
            assumes,
            false,
        ));
        let track = if i % 2 == 0 { "prod" } else { "staging" };
        proposals.push((
            format!("slug_{i:04}"),
            format!("author_{}", i % 5),
            track.to_string(),
            vec![pid],
        ));
    }

    let delete_patch = make_patch(
        "prop_delete_n6",
        "author_del",
        vec![GraphOp::RemoveNode {
            node_id: "n6".to_string(),
        }],
        vec![],
        false,
    );
    patches.push(delete_patch);
    proposals.push((
        "slug_del_n6".to_string(),
        "author_del".to_string(),
        "prod".to_string(),
        vec!["prop_delete_n6".to_string()],
    ));

    (graph, patches, proposals)
}

#[test]
fn optimized_refresh_matches_reference_across_all_strategies_and_worker_counts() {
    let (graph, patches, proposals) = build_rich_fixture();
    let modes = [
        ("shared_base_only", RefreshOptions::shared_base_only()),
        (
            "dep_scoped_serial",
            RefreshOptions::dependency_scoped_serial(),
        ),
        (
            "parallel_2",
            RefreshOptions {
                max_parallelism: 2,
                ..RefreshOptions::default()
            },
        ),
        (
            "parallel_4",
            RefreshOptions {
                max_parallelism: 4,
                ..RefreshOptions::default()
            },
        ),
        (
            "parallel_8",
            RefreshOptions {
                max_parallelism: 8,
                ..RefreshOptions::default()
            },
        ),
    ];

    let track_updates = vec![
        (
            "prod",
            make_patch(
                "t_disjoint",
                "ops",
                vec![mutate_body("n0", 999)],
                vec![],
                true,
            ),
        ),
        (
            "prod",
            make_patch(
                "t_contract_n1",
                "ops",
                vec![change_contract(
                    "n1",
                    "pub fn fn_1(x: usize) -> usize",
                    Some("pure"),
                    77,
                )],
                vec![],
                true,
            ),
        ),
        (
            "prod",
            make_patch(
                "t_drop_caller_n5",
                "ops",
                vec![mutate_body("n5", 500)],
                vec![],
                true,
            ),
        ),
        (
            "staging",
            make_patch(
                "t_drop_impl_n15",
                "ops",
                vec![mutate_body("n15", 600)],
                vec![],
                true,
            ),
        ),
        (
            "prod",
            make_patch(
                "t_add_ref_to_n6",
                "ops",
                vec![GraphOp::MutateBody {
                    node_id: "n7".to_string(),
                    new_body: "pub fn @{self}() -> usize { @{n6}() }".to_string(),
                    new_edges: vec![Edge {
                        to: "n6".into(),
                        kind: EdgeKind::Calls,
                    }],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                vec![],
                true,
            ),
        ),
        (
            "prod",
            make_patch(
                "t_add_mod0",
                "ops",
                vec![GraphOp::AddNode {
                    node: make_fn(
                        "n_new_mod0",
                        "mod_0",
                        "extra_m0",
                        "pub fn @{self}() -> usize { 0 }",
                    ),
                }],
                vec![],
                true,
            ),
        ),
        (
            "staging",
            make_patch(
                "t_dup_name_mod1",
                "ops",
                vec![GraphOp::AddNode {
                    node: make_fn(
                        "n_dup_m1",
                        "mod_1",
                        "added_fn_10",
                        "pub fn @{self}() -> usize { 0 }",
                    ),
                }],
                vec![],
                true,
            ),
        ),
    ];

    let build_manager = || {
        let mut mgr = TrackManager::new(graph.clone());
        let hook_events = Arc::new(Mutex::new(Vec::new()));
        mgr.register_proposal_hook(Box::new(RecordingHook {
            events: Arc::clone(&hook_events),
        }));
        for p in &patches {
            mgr.record_patch(p.clone());
        }
        for (slug, author, track, pids) in &proposals {
            mgr.create_proposal(slug, author, track, pids.clone())
                .unwrap();
        }
        mgr.approve_proposal("slug_0000", "reviewer").unwrap();
        mgr.approve_proposal("slug_0001", "reviewer").unwrap();
        (mgr, hook_events)
    };

    let (mut ref_mgr, ref_hook) = build_manager();
    for (track, patch) in &track_updates {
        ref_mgr.record_patch(patch.clone());
        let t = ref_mgr.tracks.get_mut(*track).unwrap();
        t.patch_ids.push(patch.id.clone());
        t.frontier_index += 1;
        let report = ref_mgr.refresh_all_proposals_reference();
        assert!(report.complete);
        assert_eq!(report.state_kind, RefreshStateKind::Confirmed);
    }

    for (label, opts) in modes {
        let (mut opt_mgr, opt_hook) = build_manager();
        let mut total_reused = 0usize;
        let mut total_mats = 0usize;
        for (track, patch) in &track_updates {
            opt_mgr.record_patch(patch.clone());
            let t = opt_mgr.tracks.get_mut(*track).unwrap();
            t.patch_ids.push(patch.id.clone());
            t.frontier_index += 1;
            let report = opt_mgr.refresh_all_proposals_with_options(opts);
            assert!(report.complete, "{label}: expected complete refresh");
            total_reused += report.dependency_reused_count;
            total_mats += report.base_materializations;
        }
        assert_managers_equivalent(&ref_mgr, &opt_mgr, label);
        assert_eq!(
            *ref_hook.lock().unwrap(),
            *opt_hook.lock().unwrap(),
            "{label}: hook events must fire in exact deterministic order"
        );
        if opts.dependency_scoped {
            assert!(
                total_reused > 0,
                "{label}: dependency-scoped mode must reuse unaffected proposals"
            );
        }
        assert!(
            total_mats < proposals.len() * track_updates.len(),
            "{label}: shared base must cut materializations sharply"
        );
    }

    assert!(!ref_mgr.proposals["slug_del_n6"].clean);
    assert!(!ref_mgr.proposals["slug_0002"].clean);
    assert!(!ref_mgr.proposals["slug_0003"].clean);
    assert!(ref_mgr.proposals["slug_0000"].approved_by.is_empty());
}

#[test]
fn speculative_refresh_never_mutates_confirmed_state_and_matches_committed_outcome() {
    let (graph, patches, proposals) = build_rich_fixture();
    let mut mgr = TrackManager::new(graph);
    let hook_events = Arc::new(Mutex::new(Vec::new()));
    mgr.register_proposal_hook(Box::new(RecordingHook {
        events: Arc::clone(&hook_events),
    }));
    for p in &patches {
        mgr.record_patch(p.clone());
    }
    for (slug, author, track, pids) in &proposals {
        mgr.create_proposal(slug, author, track, pids.clone())
            .unwrap();
    }
    mgr.approve_proposal("slug_0000", "reviewer").unwrap();

    let tracks_before = mgr.tracks.clone();
    let proposals_before = mgr.proposals.clone();
    let events_before = mgr.emitted_events.clone();
    let hook_len_before = hook_events.lock().unwrap().len();

    let candidate_patch = make_patch(
        "cand_break_n1",
        "ops",
        vec![change_contract(
            "n1",
            "pub fn fn_1(a: u64) -> usize",
            None,
            42,
        )],
        vec![],
        true,
    );
    let mut candidate_tracks = BTreeMap::new();
    let mut next_prod = mgr.tracks["prod"].patch_ids.clone();
    next_prod.push(candidate_patch.id.clone());
    candidate_tracks.insert("prod".to_string(), next_prod);

    let spec = mgr.speculative_refresh_proposals(
        &candidate_tracks,
        std::slice::from_ref(&candidate_patch),
        RefreshOptions::default(),
    );

    assert_eq!(spec.state_kind, RefreshStateKind::Speculative);
    assert!(spec.complete);
    assert_eq!(
        mgr.tracks, tracks_before,
        "speculative refresh mutated tracks"
    );
    assert_eq!(
        mgr.proposals, proposals_before,
        "speculative refresh mutated confirmed proposals"
    );
    assert_eq!(
        mgr.emitted_events, events_before,
        "speculative refresh emitted confirmed events"
    );
    assert_eq!(
        hook_events.lock().unwrap().len(),
        hook_len_before,
        "speculative refresh invoked confirmed hooks"
    );
    assert!(
        !mgr.proposals["slug_0000"].approved_by.is_empty(),
        "confirmed approval must remain intact after speculative preview"
    );

    let spec_slug0 = spec.results.iter().find(|r| r.slug == "slug_0000").unwrap();
    assert_eq!(spec_slug0.state_kind, RefreshStateKind::Speculative);
    assert_eq!(spec_slug0.confirmed_base_frontier, "prod@F0");
    assert_eq!(spec_slug0.speculative_base_frontier, "prod@F1");
    assert!(spec_slug0.would_invalidate_approvals);
    assert!(spec_slug0.clean);
    assert!(spec_slug0.dependency_reused);

    mgr.land_in_track("prod", candidate_patch).unwrap();
    for spec_item in &spec.results {
        let confirmed = &mgr.proposals[&spec_item.slug];
        assert_eq!(
            spec_item.clean, confirmed.clean,
            "mismatch for {}",
            spec_item.slug
        );
        assert_eq!(
            spec_item.conflict_count, confirmed.conflict_count,
            "conflict_count mismatch for {}",
            spec_item.slug
        );
        assert_eq!(
            spec_item.speculative_base_frontier, confirmed.base_frontier,
            "frontier mismatch for {}",
            spec_item.slug
        );
    }
}

#[test]
fn incomplete_refreshes_are_surfaced_explicitly_for_missing_track_bad_base_and_budget() {
    let graph = SemanticGraph::new([
        make_fn("n1", "m", "f1", "pub fn @{self}() -> usize { 1 }"),
        make_fn("n2", "m", "f2", "pub fn @{self}() -> usize { 2 }"),
        make_fn("n3", "m", "f3", "pub fn @{self}() -> usize { 3 }"),
    ]);
    let mut mgr = TrackManager::new(graph);
    for (i, nid) in ["n1", "n2", "n3"].iter().enumerate() {
        let p = make_patch(
            &format!("p{i}"),
            "alice",
            vec![mutate_body(nid, 10 + i)],
            vec![],
            false,
        );
        mgr.record_patch(p.clone());
        mgr.create_proposal(&format!("prop_{i}"), "alice", "prod", vec![p.id])
            .unwrap();
    }

    let advance = make_patch("p_adv", "ops", vec![mutate_body("n1", 99)], vec![], true);
    mgr.record_patch(advance.clone());
    let prod = mgr.tracks.get_mut("prod").unwrap();
    prod.patch_ids.push(advance.id);
    prod.frontier_index += 1;

    let budgeted = mgr.refresh_all_proposals_with_options(RefreshOptions {
        max_proposals_budget: Some(1),
        ..RefreshOptions::default()
    });
    assert!(!budgeted.complete);
    assert_eq!(budgeted.refreshed_count, 1);
    assert_eq!(budgeted.incomplete_proposals.len(), 2);
    assert!(budgeted
        .incomplete_proposals
        .iter()
        .all(|item| item.reason == IncompleteRefreshReason::BudgetExceeded));
    assert_eq!(mgr.incomplete_proposals().len(), 2);

    let finished = mgr.refresh_all_proposals_report();
    assert!(finished.complete);
    assert_eq!(finished.refreshed_count, 2);
    assert!(mgr.incomplete_proposals().is_empty());

    let corrupt = make_patch(
        "p_corrupt",
        "ops",
        vec![mutate_body("missing_node", 1)],
        vec![],
        true,
    );
    mgr.record_patch(corrupt.clone());
    let prod = mgr.tracks.get_mut("prod").unwrap();
    prod.patch_ids.push(corrupt.id);
    prod.frontier_index += 1;

    let bad_base = mgr.refresh_all_proposals_report();
    assert!(!bad_base.complete);
    assert_eq!(bad_base.incomplete_proposals.len(), 3);
    assert!(bad_base.incomplete_proposals.iter().all(|item| matches!(
        item.reason,
        IncompleteRefreshReason::BaseMaterializationFailed(_)
    )));
    assert_eq!(mgr.incomplete_proposals().len(), 3);

    mgr.proposals.get_mut("prop_0").unwrap().base_track = "deleted_track".to_string();
    let missing = mgr.refresh_all_proposals_report();
    assert!(!missing.complete);
    let unknown = missing
        .incomplete_proposals
        .iter()
        .find(|item| item.slug == "prop_0")
        .unwrap();
    assert_eq!(unknown.reason, IncompleteRefreshReason::UnknownBaseTrack);
}

#[test]
fn revision_identity_approvals_excision_and_exactly_once_integration_match_reference() {
    let graph = SemanticGraph::new([
        make_fn("n1", "m", "f1", "pub fn @{self}() -> usize { 1 }"),
        make_fn("n2", "m", "f2", "pub fn @{self}() -> usize { 2 }"),
        make_fn("n3", "m", "f3", "pub fn @{self}() -> usize { 3 }"),
    ]);

    let run_scenario = |reference: bool| {
        let mut mgr = TrackManager::new(graph.clone());
        let p1 = make_patch("p1", "alice", vec![mutate_body("n1", 11)], vec![], false);
        let p2 = make_patch("p2", "bob", vec![mutate_body("n2", 22)], vec![], false);
        let p3 = make_patch("p3", "carol", vec![mutate_body("n3", 33)], vec![], true);
        let p2_rev = make_patch("p2_rev", "bob", vec![mutate_body("n2", 222)], vec![], false);
        for p in [&p1, &p2, &p3, &p2_rev] {
            mgr.record_patch(p.clone());
        }

        mgr.submit_proposal(
            "prop_a",
            vec!["alice".into()],
            "prod",
            vec!["p1".into()],
            None,
        )
        .unwrap();
        mgr.submit_proposal(
            "prop_b",
            vec!["bob".into()],
            "prod",
            vec!["p2".into()],
            None,
        )
        .unwrap();
        let revised = mgr
            .submit_proposal(
                "prop_b",
                vec!["bob".into()],
                "prod",
                vec!["p2_rev".into()],
                Some(1),
            )
            .unwrap();
        assert_eq!(revised.revision, Some(2));

        let reviewed_base = mgr.tracks["prod"].clone();
        let approval = ProposalApprovalRecord {
            workspace_id: "ws-1".into(),
            slug: "prop_b".into(),
            target_track: "prod".into(),
            base_frontier: reviewed_base.frontier_label(),
            patch_ids_digest: revised.patch_ids_digest(),
            approver_id: "reviewer".into(),
            cert_id: None,
            nonce: "nonce-1".into(),
            timestamp: 100,
            signature: "sig".into(),
            approval_version: None,
            revision: Some(2),
            genesis_merkle_root_sha512: None,
            selection_digest_sha512: None,
            approver_cert_digest_sha256: None,
            approver_public_key_sha512: None,
            integration_context_digest_sha512: None,
        };
        mgr.record_proposal_approval("prop_b", approval.clone())
            .unwrap();

        let prod = mgr.tracks.get_mut("prod").unwrap();
        prod.patch_ids.push(p3.id);
        prod.frontier_index += 1;
        if reference {
            mgr.refresh_all_proposals_reference();
        } else {
            mgr.refresh_all_proposals_report();
        }

        assert!(mgr.proposals["prop_b"].approvals.is_empty());
        assert!(mgr.review_applies(&mgr.proposals["prop_b"], &reviewed_base, &approval));

        let first = mgr.integrate_reviewed_proposal(
            "prop_b",
            "prod",
            "reviewer",
            Some((&reviewed_base, &approval)),
        );
        assert!(first.is_ok());

        let second = mgr.integrate_reviewed_proposal(
            "prop_b",
            "prod",
            "reviewer",
            Some((&reviewed_base, &approval)),
        );
        assert!(
            second.is_err(),
            "exactly-once integration must reject duplicate integration"
        );

        let excised = BTreeSet::from(["p1".to_string()]);
        mgr.excise_patches(&excised);
        mgr
    };

    let ref_mgr = run_scenario(true);
    let opt_mgr = run_scenario(false);
    assert_managers_equivalent(&ref_mgr, &opt_mgr, "lifecycle_parity");
    assert!(ref_mgr.proposals["prop_a"].patch_ids.is_empty());
    assert_eq!(ref_mgr.tracks["prod"].patch_ids, vec!["p3", "p2_rev"]);
}

#[test]
fn multi_track_shared_snapshot_materializes_base_once_per_identical_snapshot() {
    let graph = SemanticGraph::new((0..40).map(|i| {
        make_fn(
            &format!("n{i}"),
            &format!("m{}", i / 10),
            &format!("f{i}"),
            &format!("pub fn @{{self}}() -> usize {{ {i} }}"),
        )
    }));
    let cfg =
        TracksConfig::from_track_names(&["dev", "staging", "prod", "release"], false).unwrap();
    let mut mgr = TrackManager::from_config(graph, &cfg).unwrap();

    for i in 0..40 {
        let p = make_patch(
            &format!("pp_{i}"),
            "alice",
            vec![mutate_body(&format!("n{i}"), i + 100)],
            vec![],
            false,
        );
        let track = match i % 4 {
            0 => "dev",
            1 => "staging",
            2 => "prod",
            _ => "release",
        };
        mgr.record_patch(p.clone());
        mgr.create_proposal(&format!("slug_{i:03}"), "alice", track, vec![p.id])
            .unwrap();
    }

    let shared_patch = make_patch(
        "shared_p1",
        "ops",
        vec![mutate_body("n0", 999)],
        vec![],
        true,
    );
    mgr.record_patch(shared_patch.clone());
    for name in ["dev", "staging", "prod", "release"] {
        let t = mgr.tracks.get_mut(name).unwrap();
        t.patch_ids.push(shared_patch.id.clone());
        t.frontier_index += 1;
    }

    let report = mgr.refresh_all_proposals_with_options(RefreshOptions::shared_base_only());
    assert!(report.complete);
    assert_eq!(report.refreshed_count, 40);
    assert_eq!(
        report.base_materializations, 1,
        "four tracks sharing one identical snapshot must materialize the base exactly once"
    );
    assert_eq!(report.base_cache_hits, 3);
}

#[derive(Debug, Clone)]
enum FuzzStep {
    Land {
        track_idx: usize,
        node_idx: usize,
        val: usize,
        is_contract: bool,
    },
    CreateProp {
        prop_idx: usize,
        track_idx: usize,
        node_idx: usize,
        assume_idx: Option<usize>,
    },
    Approve {
        prop_idx: usize,
    },
    Excise {
        target_idx: usize,
    },
    HydrateRestore,
}

fn fuzz_step_strategy() -> impl Strategy<Value = FuzzStep> {
    prop_oneof![
        (0usize..2, 0usize..12, 1usize..500, any::<bool>()).prop_map(
            |(track_idx, node_idx, val, is_contract)| FuzzStep::Land {
                track_idx,
                node_idx,
                val,
                is_contract,
            }
        ),
        (
            0usize..12,
            0usize..2,
            0usize..12,
            prop::option::of(0usize..12)
        )
            .prop_map(
                |(prop_idx, track_idx, node_idx, assume_idx)| FuzzStep::CreateProp {
                    prop_idx,
                    track_idx,
                    node_idx,
                    assume_idx,
                }
            ),
        (0usize..12).prop_map(|prop_idx| FuzzStep::Approve { prop_idx }),
        (0usize..8).prop_map(|target_idx| FuzzStep::Excise { target_idx }),
        Just(FuzzStep::HydrateRestore),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn proptest_optimized_refresh_always_matches_reference(steps in prop::collection::vec(fuzz_step_strategy(), 1..25)) {
        let base_graph = SemanticGraph::new((0..12).map(|i| {
            make_fn(
                &format!("n{i}"),
                &format!("m{}", i / 4),
                &format!("f{i}"),
                &format!("pub fn @{{self}}() -> usize {{ {i} }}"),
            )
        }));
        let mut ref_mgr = TrackManager::new(base_graph.clone());
        let mut opt_mgr = TrackManager::new(base_graph.clone());
        let tracks = ["staging", "prod"];
        let mut patch_seq = 0usize;
        let mut recorded_ids: Vec<String> = Vec::new();

        for step in steps {
            match step {
                FuzzStep::Land { track_idx, node_idx, val, is_contract } => {
                    patch_seq += 1;
                    let pid = format!("land_{patch_seq}");
                    let op = if is_contract {
                        change_contract(
                            &format!("n{node_idx}"),
                            &format!("pub fn f{node_idx}(v{val}: usize) -> usize"),
                            None,
                            val,
                        )
                    } else {
                        mutate_body(&format!("n{node_idx}"), val)
                    };
                    let patch = make_patch(&pid, "ops", vec![op], vec![], true);
                    recorded_ids.push(pid.clone());
                    let track = tracks[track_idx];

                    ref_mgr.record_patch(patch.clone());
                    opt_mgr.record_patch(patch);
                    let rt = ref_mgr.tracks.get_mut(track).unwrap();
                    rt.patch_ids.push(pid.clone());
                    rt.frontier_index += 1;
                    let ot = opt_mgr.tracks.get_mut(track).unwrap();
                    ot.patch_ids.push(pid);
                    ot.frontier_index += 1;

                    let r_rep = ref_mgr.refresh_all_proposals_reference();
                    let o_rep = opt_mgr.refresh_all_proposals_report();
                    prop_assert_eq!(r_rep.complete, o_rep.complete);
                    prop_assert_eq!(r_rep.refreshed_count, o_rep.refreshed_count);
                    prop_assert_eq!(r_rep.incomplete_proposals, o_rep.incomplete_proposals);
                }
                FuzzStep::CreateProp { prop_idx, track_idx, node_idx, assume_idx } => {
                    let slug = format!("p_{prop_idx}");
                    if ref_mgr.proposals.contains_key(&slug) {
                        continue;
                    }
                    patch_seq += 1;
                    let pid = format!("pp_{patch_seq}");
                    let mut assumes = Vec::new();
                    if let Some(a_idx) = assume_idx {
                        let target = format!("n{a_idx}");
                        if let Some(node) = base_graph.get_node(&target) {
                            assumes.push(Assumption::Contract {
                                node_id: target,
                                expected_contract_hash: hash_contract(&node.contract),
                                expected_summary: node.contract.signature.clone(),
                            });
                        }
                    }
                    let patch = make_patch(
                        &pid,
                        "alice",
                        vec![mutate_body(&format!("n{node_idx}"), 1000 + patch_seq)],
                        assumes,
                        false,
                    );
                    recorded_ids.push(pid.clone());
                    let track = tracks[track_idx];
                    ref_mgr.record_patch(patch.clone());
                    opt_mgr.record_patch(patch);
                    let r = ref_mgr.create_proposal(&slug, "alice", track, vec![pid.clone()]);
                    let o = opt_mgr.create_proposal(&slug, "alice", track, vec![pid]);
                    prop_assert_eq!(r, o);
                }
                FuzzStep::Approve { prop_idx } => {
                    let slug = format!("p_{prop_idx}");
                    let r = ref_mgr.approve_proposal(&slug, "reviewer");
                    let o = opt_mgr.approve_proposal(&slug, "reviewer");
                    prop_assert_eq!(r, o);
                }
                FuzzStep::Excise { target_idx } => {
                    if recorded_ids.is_empty() {
                        continue;
                    }
                    let pid = recorded_ids[target_idx % recorded_ids.len()].clone();
                    let excised = BTreeSet::from([pid]);
                    ref_mgr.excise_patches(&excised);
                    opt_mgr.excise_patches(&excised);
                }
                FuzzStep::HydrateRestore => {
                    let persisted = opt_mgr.export_persisted_state();
                    let events = opt_mgr.emitted_events.clone();
                    let mut restored = TrackManager::new(base_graph.clone());
                    restored.restore_persisted_state(persisted);
                    restored.emitted_events = events;
                    opt_mgr = restored;
                }
            }
            prop_assert_eq!(&ref_mgr.tracks, &opt_mgr.tracks);
            prop_assert_eq!(&ref_mgr.proposals, &opt_mgr.proposals);
            prop_assert_eq!(&ref_mgr.emitted_events, &opt_mgr.emitted_events);
        }
    }
}
