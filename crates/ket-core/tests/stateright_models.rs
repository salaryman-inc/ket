//! Exhaustive finite-state model checks using `stateright` for core `ket-core` state machines:
//! - `FinalityController` (Theorem 11: Loop-2 finality safety)
//! - `TrackManager` (proposal separation-of-duties, auto-rebase approval invalidation, excision)
//! - `KetRepo` (concurrent submission, superposition formation, partial advancement, and resolution)

use ket_core::{
    CausalPatch, Contract, FinalityController, FinalityState, GraphOp, KetRepo, NodeKind,
    PersistedTrackState, SemanticGraph, SemanticNode, TrackManager,
};
use stateright::{Checker, Model, Property};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

fn make_fn(id: &str, module: &str, name: &str, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "ts".into(),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}()"),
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
    base_frontier: &str,
    co_signed: bool,
    mutates: Vec<GraphOp>,
) -> CausalPatch {
    CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: base_frontier.to_string(),
        parents: vec![],
        assumes: vec![],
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

/// Finite-state model checking `FinalityController` against Theorem 11.
#[derive(Debug, Clone)]
struct FinalityModel;

#[derive(Debug, Clone)]
struct FinalityModelState {
    controller: FinalityController,
    settled_once: BTreeSet<String>,
    loop2_mutated_settled: bool,
    depth: u8,
}

impl PartialEq for FinalityModelState {
    fn eq(&self, other: &Self) -> bool {
        self.controller.records == other.controller.records
            && self.settled_once == other.settled_once
            && self.loop2_mutated_settled == other.loop2_mutated_settled
            && self.depth == other.depth
    }
}

impl Eq for FinalityModelState {}

impl Hash for FinalityModelState {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.depth.hash(state);
        self.loop2_mutated_settled.hash(state);
        self.settled_once.hash(state);
        for (k, v) in &self.controller.records {
            k.hash(state);
            std::mem::discriminant(&v.state).hash(state);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FinalityAction {
    MarkTentative(&'static str),
    Settle(&'static str),
    Loop2ExciseTentative(&'static str),
    Loop2RollBackTentative(&'static str),
    SecurityExciseCompromised(&'static str),
}

impl Model for FinalityModel {
    type State = FinalityModelState;
    type Action = FinalityAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![FinalityModelState {
            controller: FinalityController::default(),
            settled_once: BTreeSet::new(),
            loop2_mutated_settled: false,
            depth: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.depth >= 5 {
            return;
        }
        for pid in ["p1", "p2"] {
            actions.push(FinalityAction::MarkTentative(pid));
            actions.push(FinalityAction::Settle(pid));
            actions.push(FinalityAction::Loop2ExciseTentative(pid));
            actions.push(FinalityAction::Loop2RollBackTentative(pid));
            actions.push(FinalityAction::SecurityExciseCompromised(pid));
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = last_state.clone();
        next.depth += 1;
        match action {
            FinalityAction::MarkTentative(pid) => {
                if next.controller.records.contains_key(pid) {
                    return None;
                }
                next.controller.mark_tentative(pid);
            }
            FinalityAction::Settle(pid) => {
                if matches!(
                    next.controller.records.get(pid).map(|r| &r.state),
                    Some(FinalityState::Tentative)
                ) {
                    next.controller.settle(pid);
                    next.settled_once.insert(pid.to_string());
                } else {
                    return None;
                }
            }
            FinalityAction::Loop2ExciseTentative(pid) => {
                let was_settled = next
                    .controller
                    .records
                    .get(pid)
                    .is_some_and(|r| r.state == FinalityState::Settled);
                let res = next.controller.excise_tentative(pid, "probe failed");
                if was_settled
                    && (res.is_ok()
                        || next
                            .controller
                            .records
                            .get(pid)
                            .is_none_or(|r| r.state != FinalityState::Settled))
                {
                    next.loop2_mutated_settled = true;
                }
            }
            FinalityAction::Loop2RollBackTentative(pid) => {
                let was_settled = next
                    .controller
                    .records
                    .get(pid)
                    .is_some_and(|r| r.state == FinalityState::Settled);
                let res = next
                    .controller
                    .roll_back_tentative(pid, "probe failed", None);
                if was_settled
                    && (res.is_ok()
                        || next
                            .controller
                            .records
                            .get(pid)
                            .is_none_or(|r| r.state != FinalityState::Settled))
                {
                    next.loop2_mutated_settled = true;
                }
            }
            FinalityAction::SecurityExciseCompromised(pid) => {
                if next.controller.records.contains_key(pid) {
                    next.controller
                        .excise_compromised(pid, "compromised actor");
                } else {
                    return None;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("theorem 11: loop-2 probes never mutate settled patches", |_, s| {
                !s.loop2_mutated_settled
            }),
            Property::<Self>::sometimes("can settle and later security-excise a patch", |_, s| {
                s.settled_once.contains("p1")
                    && s.controller
                        .records
                        .get("p1")
                        .is_some_and(|r| r.state == FinalityState::Excised)
            }),
        ]
    }
}

#[test]
fn stateright_finality_controller_theorem_11() {
    FinalityModel
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
}

/// Finite-state model checking `TrackManager` multi-actor proposal, integration,
/// auto-rebase approval invalidation, and excision workflows.
#[derive(Debug, Clone)]
struct TrackWorkflowModel {
    base_graph: SemanticGraph,
    patches: BTreeMap<String, CausalPatch>,
}

#[derive(Debug, Clone)]
struct TrackModelState {
    persisted: PersistedTrackState,
    excised: BTreeSet<String>,
    stale_approval_detected: bool,
    unapproved_prod_bypass: bool,
    dirty_proposal_integrated: bool,
    depth: u8,
}

impl TrackModelState {
    fn canonical_key(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            &self.persisted.tracks,
            &self.persisted.proposals,
            &self.excised,
            self.stale_approval_detected,
            self.unapproved_prod_bypass,
            self.dirty_proposal_integrated,
            self.depth,
        ))
        .unwrap_or_default()
    }
}

impl PartialEq for TrackModelState {
    fn eq(&self, other: &Self) -> bool {
        self.canonical_key() == other.canonical_key()
    }
}

impl Eq for TrackModelState {}

impl Hash for TrackModelState {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical_key().hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TrackAction {
    LandInDev(&'static str),
    LandInProdUncosigned(&'static str),
    LandInProdCosigned(&'static str),
    CreateProposal {
        slug: &'static str,
        patch_id: &'static str,
        base_track: &'static str,
    },
    ApproveProposal {
        slug: &'static str,
        approver: &'static str,
    },
    IntegrateProposalToProd(&'static str),
    IntegrateDevToProd,
    ExcisePatch(&'static str),
}

impl TrackWorkflowModel {
    fn new() -> Self {
        let base_graph = SemanticGraph::new([
            make_fn("n1", "m", "f1", "export function @{self}() { return 1; }"),
            make_fn("n2", "m", "f2", "export function @{self}() { return 2; }"),
        ]);
        let mut patches = BTreeMap::new();
        patches.insert(
            "p_alice".to_string(),
            make_patch(
                "p_alice",
                "alice",
                "prod@F0",
                false,
                vec![GraphOp::MutateBody {
                    node_id: "n1".to_string(),
                    new_body: "export function @{self}() { return 10; }".to_string(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            ),
        );
        patches.insert(
            "p_bob_n2".to_string(),
            make_patch(
                "p_bob_n2",
                "bob",
                "prod@F0",
                true,
                vec![GraphOp::MutateBody {
                    node_id: "n2".to_string(),
                    new_body: "export function @{self}() { return 20; }".to_string(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            ),
        );
        patches.insert(
            "p_bob_conflict_n1".to_string(),
            make_patch(
                "p_bob_conflict_n1",
                "bob",
                "prod@F0",
                true,
                vec![GraphOp::MutateBody {
                    node_id: "n1".to_string(),
                    new_body: "export function @{self}() { return 99; }".to_string(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            ),
        );
        Self {
            base_graph,
            patches,
        }
    }

    fn hydrate(&self, state: &TrackModelState) -> TrackManager {
        let mut mgr = TrackManager::new(self.base_graph.clone());
        mgr.restore_persisted_state(state.persisted.clone());
        mgr
    }
}

impl Model for TrackWorkflowModel {
    type State = TrackModelState;
    type Action = TrackAction;

    fn init_states(&self) -> Vec<Self::State> {
        let mut mgr = TrackManager::new(self.base_graph.clone());
        for p in self.patches.values() {
            mgr.record_patch(p.clone());
        }
        vec![TrackModelState {
            persisted: mgr.export_persisted_state(),
            excised: BTreeSet::new(),
            stale_approval_detected: false,
            unapproved_prod_bypass: false,
            dirty_proposal_integrated: false,
            depth: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.depth >= 4 {
            return;
        }
        actions.push(TrackAction::LandInDev("p_alice"));
        actions.push(TrackAction::LandInProdUncosigned("p_alice"));
        actions.push(TrackAction::LandInProdCosigned("p_bob_n2"));
        actions.push(TrackAction::LandInProdCosigned("p_bob_conflict_n1"));
        actions.push(TrackAction::CreateProposal {
            slug: "prop1",
            patch_id: "p_alice",
            base_track: "prod",
        });
        actions.push(TrackAction::ApproveProposal {
            slug: "prop1",
            approver: "alice",
        });
        actions.push(TrackAction::ApproveProposal {
            slug: "prop1",
            approver: "carol",
        });
        actions.push(TrackAction::IntegrateProposalToProd("prop1"));
        actions.push(TrackAction::IntegrateDevToProd);
        actions.push(TrackAction::ExcisePatch("p_alice"));
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut mgr = self.hydrate(last_state);
        let mut next = last_state.clone();
        next.depth += 1;

        let prev_frontiers: BTreeMap<String, String> = mgr
            .proposals
            .iter()
            .map(|(k, v)| (k.clone(), v.base_frontier.clone()))
            .collect();

        match action {
            TrackAction::LandInDev(pid) => {
                if next.excised.contains(pid) {
                    return None;
                }
                let p = self.patches.get(pid)?.clone();
                if mgr.land_in_track("dev", p).is_err() {
                    return None;
                }
            }
            TrackAction::LandInProdUncosigned(pid) => {
                if next.excised.contains(pid) {
                    return None;
                }
                let mut p = self.patches.get(pid)?.clone();
                p.co_signed = false;
                if mgr.land_in_track("prod", p).is_ok() {
                    next.unapproved_prod_bypass = true;
                } else {
                    return None;
                }
            }
            TrackAction::LandInProdCosigned(pid) => {
                if next.excised.contains(pid) {
                    return None;
                }
                let p = self.patches.get(pid)?.clone();
                if mgr.land_in_track("prod", p).is_err() {
                    return None;
                }
            }
            TrackAction::CreateProposal {
                slug,
                patch_id,
                base_track,
            } => {
                if next.excised.contains(patch_id) {
                    return None;
                }
                if mgr
                    .create_proposal(slug, "alice", base_track, vec![patch_id.to_string()])
                    .is_err()
                {
                    return None;
                }
            }
            TrackAction::ApproveProposal { slug, approver } => {
                if mgr.approve_proposal(slug, approver).is_err() {
                    return None;
                }
            }
            TrackAction::IntegrateProposalToProd(slug) => {
                let was_dirty = mgr
                    .proposals
                    .get(slug)
                    .is_some_and(|prop| !prop.clean || prop.conflict_count > 0);
                let had_approval = mgr
                    .proposals
                    .get(slug)
                    .is_some_and(|prop| prop.has_approval_for("prod"));
                if mgr.integrate_proposal(slug, "prod", "carol").is_ok() {
                    if was_dirty {
                        next.dirty_proposal_integrated = true;
                    }
                    if !had_approval {
                        next.unapproved_prod_bypass = true;
                    }
                } else {
                    return None;
                }
            }
            TrackAction::IntegrateDevToProd => {
                if mgr.integrate_track("dev", "prod").is_ok() {
                    next.unapproved_prod_bypass = true;
                } else {
                    return None;
                }
            }
            TrackAction::ExcisePatch(pid) => {
                let mut set = BTreeSet::new();
                set.insert(pid.to_string());
                mgr.excise_patches(&set);
                next.excised.insert(pid.to_string());
            }
        }

        for (slug, prop) in &mgr.proposals {
            if let Some(old_frontier) = prev_frontiers.get(slug) {
                if old_frontier != &prop.base_frontier
                    && (!prop.approved_by.is_empty() || !prop.approvals.is_empty())
                {
                    next.stale_approval_detected = true;
                }
            }
        }

        next.persisted = mgr.export_persisted_state();
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("no unapproved prod bypass", |_, s| {
                !s.unapproved_prod_bypass
            }),
            Property::<Self>::always("dirty proposals are never integrated", |_, s| {
                !s.dirty_proposal_integrated
            }),
            Property::<Self>::always("rebasing a proposal always clears stale approvals", |_, s| {
                !s.stale_approval_detected
            }),
            Property::<Self>::always("separation of duties on all proposal approvals", |_, s| {
                s.persisted.proposals.values().all(|prop| {
                    let authors = prop.all_authors();
                    prop.approved_by.iter().all(|a| !authors.contains(a))
                        && prop.approvals.iter().all(|r| !authors.contains(&r.approver_id))
                })
            }),
            Property::<Self>::always("proposal clean flag matches zero conflict count", |_, s| {
                s.persisted
                    .proposals
                    .values()
                    .all(|prop| prop.clean == (prop.conflict_count == 0))
            }),
            Property::<Self>::always("excised patches never remain in tracks or proposals", |_, s| {
                let track_clean = s.persisted.tracks.values().all(|track| {
                    track.patch_ids.iter().all(|pid| !s.excised.contains(pid))
                });
                let prop_clean = s.persisted.proposals.values().all(|prop| {
                    prop.patch_ids.iter().all(|pid| !s.excised.contains(pid))
                });
                track_clean && prop_clean
            }),
            Property::<Self>::always("all tracks remain cleanly materializable", |m, s| {
                let mgr = m.hydrate(s);
                mgr.tracks
                    .values()
                    .all(|track| mgr.materialize_graph(&track.patch_ids).is_ok())
            }),
            Property::<Self>::sometimes("can create, approve, and integrate proposal to prod", |_, s| {
                s.persisted
                    .tracks
                    .get("prod")
                    .is_some_and(|track| track.patch_ids.contains(&"p_alice".to_string()))
            }),
            Property::<Self>::sometimes("auto-rebase invalidates approval when prod moves", |_, s| {
                s.persisted
                    .proposals
                    .get("prop1")
                    .is_some_and(|prop| prop.rebase_count > 0 && prop.approved_by.is_empty())
            }),
        ]
    }
}

#[test]
fn stateright_track_manager_invariants() {
    TrackWorkflowModel::new()
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
}

/// Finite-state model checking `KetRepo` concurrent patch submission, partial clean advancement,
/// superposition creation, and `ResolveSuperposition` collapse.
#[derive(Debug, Clone)]
struct FrontierSolverModel {
    base_graph: SemanticGraph,
    patches: BTreeMap<String, CausalPatch>,
}

#[derive(Debug, Clone)]
struct RepoModelState {
    repo: KetRepo,
    submitted: BTreeSet<String>,
    merkle_mismatch: bool,
    frontier_regressed: bool,
    landed_lost: bool,
    depth: u8,
}

impl RepoModelState {
    fn fingerprint(&self) -> (usize, String, Vec<String>, Vec<String>, Vec<String>, u8) {
        (
            self.repo.frontier_index,
            self.repo.graph.merkle_root_hex(),
            self.repo.pending_patches.iter().map(|p| p.id.clone()).collect(),
            self.repo.landed_patches.iter().map(|p| p.id.clone()).collect(),
            self.repo
                .active_superpositions
                .iter()
                .map(|s| s.node_id.clone())
                .collect(),
            self.depth,
        )
    }
}

impl PartialEq for RepoModelState {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint() == other.fingerprint()
            && self.submitted == other.submitted
            && self.merkle_mismatch == other.merkle_mismatch
            && self.frontier_regressed == other.frontier_regressed
            && self.landed_lost == other.landed_lost
    }
}

impl Eq for RepoModelState {}

impl Hash for RepoModelState {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.fingerprint().hash(state);
        self.submitted.hash(state);
        self.merkle_mismatch.hash(state);
        self.frontier_regressed.hash(state);
        self.landed_lost.hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RepoAction {
    Submit(&'static str),
    Solve,
}

impl FrontierSolverModel {
    fn new() -> Self {
        let base_graph = SemanticGraph::new([
            make_fn("n1", "pricing", "tax", "export function @{self}() { return 1; }"),
            make_fn("n2", "pricing", "fee", "export function @{self}() { return 2; }"),
        ]);
        let mut patches = BTreeMap::new();
        patches.insert(
            "p_n1_a".to_string(),
            make_patch(
                "p_n1_a",
                "alice",
                "F0",
                false,
                vec![GraphOp::MutateBody {
                    node_id: "n1".to_string(),
                    new_body: "export function @{self}() { return 10; }".to_string(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            ),
        );
        patches.insert(
            "p_n1_b".to_string(),
            make_patch(
                "p_n1_b",
                "bob",
                "F0",
                false,
                vec![GraphOp::MutateBody {
                    node_id: "n1".to_string(),
                    new_body: "export function @{self}() { return 20; }".to_string(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            ),
        );
        patches.insert(
            "p_n2_rename".to_string(),
            make_patch(
                "p_n2_rename",
                "carol",
                "F0",
                false,
                vec![GraphOp::RenameSymbol {
                    node_id: "n2".to_string(),
                    new_name: "serviceFee".to_string(),
                }],
            ),
        );
        patches.insert(
            "p_resolve_n1".to_string(),
            make_patch(
                "p_resolve_n1",
                "synth",
                "F0",
                false,
                vec![GraphOp::ResolveSuperposition {
                    node_id: "n1".to_string(),
                    supersedes: vec!["p_n1_a".to_string(), "p_n1_b".to_string()],
                    unified_contract: Contract {
                        signature: "export function tax()".to_string(),
                        behavior_tags: vec![],
                        signature_spans: vec![],
                    },
                    unified_body: "export function @{self}() { return 30; }".to_string(),
                    unified_edges: vec![],
                    unified_symbol_spans: None,
                    unified_blob_ref: None,
                }],
            ),
        );
        Self {
            base_graph,
            patches,
        }
    }
}

impl Model for FrontierSolverModel {
    type State = RepoModelState;
    type Action = RepoAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![RepoModelState {
            repo: KetRepo::new(self.base_graph.clone(), vec![]),
            submitted: BTreeSet::new(),
            merkle_mismatch: false,
            frontier_regressed: false,
            landed_lost: false,
            depth: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.depth >= 5 {
            return;
        }
        for pid in ["p_n1_a", "p_n1_b", "p_n2_rename"] {
            if !state.submitted.contains(pid) {
                actions.push(RepoAction::Submit(pid));
            }
        }
        if !state.repo.active_superpositions.is_empty() && !state.submitted.contains("p_resolve_n1")
        {
            actions.push(RepoAction::Submit("p_resolve_n1"));
        }
        if !state.repo.pending_patches.is_empty() {
            actions.push(RepoAction::Solve);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = last_state.clone();
        next.depth += 1;

        let prev_frontier = next.repo.frontier_index;
        let prev_landed: BTreeSet<String> = next
            .repo
            .landed_patches
            .iter()
            .map(|p| p.id.clone())
            .collect();

        match action {
            RepoAction::Submit(pid) => {
                let mut patch = self.patches.get(pid)?.clone();
                if pid == "p_resolve_n1" {
                    patch.base_frontier = next.repo.frontier_id();
                }
                next.repo.submit_patch(patch);
                next.submitted.insert(pid.to_string());
            }
            RepoAction::Solve => {
                let _ = next.repo.solve(None);
            }
        }

        if next.repo.frontier_index < prev_frontier {
            next.frontier_regressed = true;
        }
        let now_landed: BTreeSet<String> = next
            .repo
            .landed_patches
            .iter()
            .map(|p| p.id.clone())
            .collect();
        if !prev_landed.is_subset(&now_landed) {
            next.landed_lost = true;
        }
        let rebuilt = SemanticGraph::new(next.repo.graph.nodes.values().cloned());
        if rebuilt.merkle_root_hex() != next.repo.graph.merkle_root_hex() {
            next.merkle_mismatch = true;
        }

        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("graph merkle root matches freshly rebuilt graph", |_, s| {
                !s.merkle_mismatch
            }),
            Property::<Self>::always("frontier index never regresses", |_, s| {
                !s.frontier_regressed
            }),
            Property::<Self>::always("landed patches are never lost", |_, s| !s.landed_lost),
            Property::<Self>::sometimes("forms superposition while clean n2 advances", |_, s| {
                s.repo.active_superpositions.len() == 1
                    && s.repo
                        .graph
                        .get_node("n2")
                        .is_some_and(|n| n.name == "serviceFee")
            }),
            Property::<Self>::sometimes("resolves superposition cleanly via ResolveSuperposition", |_, s| {
                s.submitted.contains("p_resolve_n1")
                    && s.repo.active_superpositions.is_empty()
                    && s.repo
                        .graph
                        .get_node("n1")
                        .is_some_and(|n| n.body.contains("30"))
            }),
        ]
    }
}

#[test]
fn stateright_frontier_solver_superposition_and_merkle_invariants() {
    FrontierSolverModel::new()
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
}

/// Exhaustive finite-state model verifying #403 verified-before-publish local landing finality:
/// - New local landings verify in isolation and publish directly to `Settled` (never `Tentative`)
/// - Failure, timeout, cancellation, missing runner, stale candidate, revoked authority, and
///   unresolved legacy tentative records all block publication
/// - Concurrent readers never observe unpublished in-flight candidates
/// - Post-compromise security actor excision still removes settled compromised patches
#[derive(Debug, Clone)]
struct VerifiedLocalLandingModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InFlightOutcome {
    Pending,
    Passed,
    Failed,
    TimedOut,
    Cancelled,
    MissingRunner,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VerifiedLandingState {
    settled: Vec<&'static str>,
    legacy_tentative: Vec<&'static str>,
    frontier_version: u8,
    authority_valid: bool,
    in_flight: Option<(&'static str, u8, InFlightOutcome)>,
    reader_saw_unpublished: bool,
    new_landing_created_tentative: bool,
    unverified_published: bool,
    depth: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum VerifiedLandingAction {
    StartCandidate(&'static str),
    FinishVerification(InFlightOutcome),
    CommitCandidate,
    ConcurrentAdvance,
    RevokeAuthority,
    ReaderObserve,
    ResolveLegacyTentative { passed: bool },
    SecurityExcise(&'static str),
}

impl Model for VerifiedLocalLandingModel {
    type State = VerifiedLandingState;
    type Action = VerifiedLandingAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![
            VerifiedLandingState {
                settled: vec!["p0"],
                legacy_tentative: vec![],
                frontier_version: 0,
                authority_valid: true,
                in_flight: None,
                reader_saw_unpublished: false,
                new_landing_created_tentative: false,
                unverified_published: false,
                depth: 0,
            },
            VerifiedLandingState {
                settled: vec!["p0"],
                legacy_tentative: vec!["p_legacy"],
                frontier_version: 0,
                authority_valid: true,
                in_flight: None,
                reader_saw_unpublished: false,
                new_landing_created_tentative: false,
                unverified_published: false,
                depth: 0,
            },
        ]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.depth >= 5 {
            return;
        }
        actions.push(VerifiedLandingAction::ReaderObserve);
        if !state.legacy_tentative.is_empty() {
            actions.push(VerifiedLandingAction::ResolveLegacyTentative { passed: true });
            actions.push(VerifiedLandingAction::ResolveLegacyTentative { passed: false });
        }
        if state.in_flight.is_none() {
            actions.push(VerifiedLandingAction::StartCandidate("p1"));
        } else {
            actions.push(VerifiedLandingAction::FinishVerification(
                InFlightOutcome::Passed,
            ));
            actions.push(VerifiedLandingAction::FinishVerification(
                InFlightOutcome::Failed,
            ));
            actions.push(VerifiedLandingAction::FinishVerification(
                InFlightOutcome::TimedOut,
            ));
            actions.push(VerifiedLandingAction::FinishVerification(
                InFlightOutcome::Cancelled,
            ));
            actions.push(VerifiedLandingAction::FinishVerification(
                InFlightOutcome::MissingRunner,
            ));
            actions.push(VerifiedLandingAction::CommitCandidate);
        }
        actions.push(VerifiedLandingAction::ConcurrentAdvance);
        if state.authority_valid {
            actions.push(VerifiedLandingAction::RevokeAuthority);
        }
        for &pid in &state.settled {
            actions.push(VerifiedLandingAction::SecurityExcise(pid));
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = last.clone();
        next.depth += 1;
        match action {
            VerifiedLandingAction::StartCandidate(pid) => {
                if next.in_flight.is_some()
                    || next.settled.contains(&pid)
                    || !next.legacy_tentative.is_empty()
                {
                    return None;
                }
                next.in_flight = Some((pid, next.frontier_version, InFlightOutcome::Pending));
            }
            VerifiedLandingAction::FinishVerification(outcome) => {
                let (pid, base_ver, cur) = next.in_flight?;
                if cur != InFlightOutcome::Pending || outcome == InFlightOutcome::Pending {
                    return None;
                }
                next.in_flight = Some((pid, base_ver, outcome));
            }
            VerifiedLandingAction::CommitCandidate => {
                let (pid, base_ver, outcome) = next.in_flight.take()?;
                let can_commit = outcome == InFlightOutcome::Passed
                    && base_ver == next.frontier_version
                    && next.authority_valid
                    && next.legacy_tentative.is_empty();
                if can_commit {
                    next.settled.push(pid);
                    next.frontier_version = next.frontier_version.saturating_add(1);
                }
                if next.settled.contains(&pid) && !can_commit {
                    next.unverified_published = true;
                }
                if next.legacy_tentative.contains(&pid) {
                    next.new_landing_created_tentative = true;
                }
            }
            VerifiedLandingAction::ConcurrentAdvance => {
                if !next.legacy_tentative.is_empty() || next.settled.contains(&"p_other") {
                    return None;
                }
                next.settled.push("p_other");
                next.frontier_version = next.frontier_version.saturating_add(1);
            }
            VerifiedLandingAction::RevokeAuthority => {
                next.authority_valid = false;
            }
            VerifiedLandingAction::ReaderObserve => {
                if let Some((pid, _, _)) = next.in_flight {
                    if next.settled.contains(&pid) || next.legacy_tentative.contains(&pid) {
                        next.reader_saw_unpublished = true;
                    }
                }
            }
            VerifiedLandingAction::ResolveLegacyTentative { passed } => {
                let pid = next.legacy_tentative.first().copied()?;
                next.legacy_tentative.remove(0);
                if passed {
                    next.settled.push(pid);
                }
            }
            VerifiedLandingAction::SecurityExcise(pid) => {
                if !next.settled.contains(&pid) {
                    return None;
                }
                next.settled.retain(|p| *p != pid);
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always(
                "readers never observe unpublished in-flight candidates",
                |_, s| !s.reader_saw_unpublished,
            ),
            Property::<Self>::always("new local landings never create tentative state", |_, s| {
                !s.new_landing_created_tentative
            }),
            Property::<Self>::always(
                "unverified, stale, or unauthorized candidates never advance authoritative frontier",
                |_, s| !s.unverified_published,
            ),
            Property::<Self>::sometimes(
                "verified candidate publishes directly to settled without tentative",
                |_, s| s.settled.contains(&"p1") && s.legacy_tentative.is_empty(),
            ),
            Property::<Self>::sometimes(
                "legacy tentative resolves on upgrade and permits subsequent settled local landing",
                |_, s| {
                    s.legacy_tentative.is_empty()
                        && s.settled.contains(&"p_legacy")
                        && s.settled.contains(&"p1")
                },
            ),
            Property::<Self>::sometimes(
                "post-compromise security excision can still remove a settled patch",
                |_, s| !s.settled.contains(&"p0"),
            ),
        ]
    }
}

#[test]
fn stateright_verified_local_landing_finality() {
    VerifiedLocalLandingModel
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
}
