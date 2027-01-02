use crate::algebra::{apply_patch_set, has_dangling_target};
use crate::graph::{visit_body_refs, visit_node_refs, SemanticGraph};
use crate::merkle::MerkleNodeMap;
use crate::types::{
    Assumption, CausalConflict, CausalPatch, ComponentOutcome, ComponentReport, FrontierId,
    GraphOp, NodeId, PatchId, SemanticNode, SolveReport, StructuralConflict,
    StructuralConflictKind, SuperpositionNode, SuperpositionVariant, VerificationResult, Witness,
};
use crate::witness::{WitnessIndex, WitnessSelection};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

pub type VerifyFn<'a> = &'a dyn Fn(&SemanticGraph, &[Witness]) -> VerificationResult;

/// Verification with the exact pre-component graph and incoming signed patches.
pub type ComponentVerifier<'a> =
    &'a dyn Fn(&KetRepo, &SemanticGraph, &[Witness], &[CausalPatch]) -> VerificationResult;

/// First-class causal patch DAG tracking parent ancestry and per-dimension head writers.
///
/// Tracks body/contract, symbol name, and module writers so concurrency detection works across
/// cold checkpoint restarts without requiring every historical graph snapshot in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CausalDag {
    pub parents_by_patch: BTreeMap<PatchId, Vec<PatchId>>,
    pub last_body_writer_by_node: BTreeMap<NodeId, CausalPatch>,
    pub last_name_writer_by_node: BTreeMap<NodeId, CausalPatch>,
    pub last_module_writer_by_node: BTreeMap<NodeId, CausalPatch>,
    heads: BTreeSet<PatchId>,
}

impl CausalDag {
    /// Reconstruct a [`CausalDag`] from persisted maps and compute its maximal causal heads.
    pub fn from_restored(
        parents_by_patch: BTreeMap<PatchId, Vec<PatchId>>,
        last_body_writer_by_node: BTreeMap<NodeId, CausalPatch>,
        last_name_writer_by_node: BTreeMap<NodeId, CausalPatch>,
        last_module_writer_by_node: BTreeMap<NodeId, CausalPatch>,
    ) -> Self {
        let mut dag = Self {
            parents_by_patch,
            last_body_writer_by_node,
            last_name_writer_by_node,
            last_module_writer_by_node,
            heads: BTreeSet::new(),
        };
        dag.recompute_heads();
        dag
    }

    fn recompute_heads(&mut self) {
        let mut non_heads: HashSet<&str> = HashSet::new();
        for parents in self.parents_by_patch.values() {
            for parent in parents {
                non_heads.insert(parent.as_str());
            }
        }
        self.heads = self
            .parents_by_patch
            .keys()
            .filter(|pid| !non_heads.contains(pid.as_str()))
            .cloned()
            .collect();
    }

    /// Return all maximal (unreferenced-as-parent) committed patch IDs in deterministic order.
    pub fn heads(&self) -> Vec<PatchId> {
        self.heads.iter().cloned().collect()
    }

    pub fn record_committed(&mut self, patch: &CausalPatch) {
        let replaced = self
            .parents_by_patch
            .insert(patch.id.clone(), patch.parents.clone())
            .is_some();
        if replaced {
            self.recompute_heads();
        } else {
            for parent in &patch.parents {
                self.heads.remove(parent);
            }
            self.heads.insert(patch.id.clone());
        }
        for op in &patch.mutates {
            let nid = op.target_node_id().to_string();
            match op {
                crate::types::GraphOp::MutateBody { .. }
                | crate::types::GraphOp::ChangeContract { .. }
                | crate::types::GraphOp::ResolveSuperposition { .. } => {
                    self.last_body_writer_by_node.insert(nid, patch.clone());
                }
                crate::types::GraphOp::RenameSymbol { .. } => {
                    self.last_name_writer_by_node.insert(nid, patch.clone());
                }
                crate::types::GraphOp::MoveNode { .. }
                | crate::types::GraphOp::SetProjection { .. } => {
                    self.last_module_writer_by_node.insert(nid, patch.clone());
                }
                crate::types::GraphOp::AddNode { .. } | crate::types::GraphOp::RemoveNode { .. } => {
                    self.last_body_writer_by_node.insert(nid.clone(), patch.clone());
                    self.last_name_writer_by_node.insert(nid.clone(), patch.clone());
                    self.last_module_writer_by_node.insert(nid, patch.clone());
                }
            }
        }
    }

    /// Returns `true` iff `ancestor_id` is reachable by walking causal `parents` edges from `from_parents`.
    pub fn is_ancestor(&self, ancestor_id: &str, from_parents: &[PatchId]) -> bool {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        for p in from_parents {
            if p == ancestor_id {
                return true;
            }
            if visited.insert(p.as_str()) {
                queue.push_back(p.as_str());
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(pars) = self.parents_by_patch.get(cur) {
                for par in pars {
                    if par == ancestor_id {
                        return true;
                    }
                    if visited.insert(par.as_str()) {
                        queue.push_back(par.as_str());
                    }
                }
            }
        }
        false
    }

    fn is_concurrent(
        &self,
        head: &CausalPatch,
        patch: &CausalPatch,
        current_frontier: &str,
    ) -> bool {
        if head.id == patch.id {
            return false;
        }
        if !patch.parents.is_empty() {
            return !self.is_ancestor(&head.id, &patch.parents);
        }
        patch.base_frontier != current_frontier
    }

    pub fn concurrent_body_writer(
        &self,
        node_id: &str,
        patch: &CausalPatch,
        current_frontier: &str,
    ) -> Option<&CausalPatch> {
        let head = self.last_body_writer_by_node.get(node_id)?;
        if self.is_concurrent(head, patch, current_frontier) {
            Some(head)
        } else {
            None
        }
    }

    pub fn concurrent_name_writer(
        &self,
        node_id: &str,
        patch: &CausalPatch,
        current_frontier: &str,
    ) -> Option<&CausalPatch> {
        let head = self.last_name_writer_by_node.get(node_id)?;
        if self.is_concurrent(head, patch, current_frontier) {
            Some(head)
        } else {
            None
        }
    }

    pub fn concurrent_module_writer(
        &self,
        node_id: &str,
        patch: &CausalPatch,
        current_frontier: &str,
    ) -> Option<&CausalPatch> {
        let head = self.last_module_writer_by_node.get(node_id)?;
        if self.is_concurrent(head, patch, current_frontier) {
            Some(head)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct KetRepo {
    pub frontier_index: usize,
    pub graph: SemanticGraph,
    pub pending_patches: Vec<CausalPatch>,
    pub landed_patches: Vec<CausalPatch>,
    pub active_superpositions: Vec<SuperpositionNode>,
    pub active_causal_conflicts: Vec<CausalConflict>,
    pub registered_witnesses: WitnessIndex,
    pub frontier_snapshots: BTreeMap<FrontierId, SemanticGraph>,
    pub frontier_tips: BTreeMap<FrontierId, Vec<PatchId>>,
    pub last_writer_by_node: BTreeMap<NodeId, CausalPatch>,
    pub dag: CausalDag,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PartitionKey<'a> {
    Node(&'a str),
    Namespace(&'a str, &'a str),
    QueryMod(&'a str),
    QueryImpl(&'a str),
    QueryCallers(&'a str),
}

struct WriterTable<'a> {
    inline: [(PartitionKey<'a>, usize); 16],
    inline_len: usize,
    map: Option<HashMap<PartitionKey<'a>, usize>>,
}

impl<'a> WriterTable<'a> {
    const fn new() -> Self {
        Self {
            inline: [(PartitionKey::Node(""), 0); 16],
            inline_len: 0,
            map: None,
        }
    }

    fn insert_or_union(
        &mut self,
        key: PartitionKey<'a>,
        idx: usize,
        parent: &mut [usize],
        merged: &mut bool,
    ) {
        if let Some(map) = &mut self.map {
            if let Some(&first_writer) = map.get(&key) {
                if union_idx(parent, first_writer, idx) {
                    *merged = true;
                }
            } else {
                map.insert(key, idx);
            }
            return;
        }
        for &(k, first_writer) in &self.inline[..self.inline_len] {
            if k == key {
                if union_idx(parent, first_writer, idx) {
                    *merged = true;
                }
                return;
            }
        }
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = (key, idx);
            self.inline_len += 1;
            return;
        }
        let mut map = HashMap::with_capacity(self.inline.len() * 2);
        for &(k, v) in &self.inline[..self.inline_len] {
            map.insert(k, v);
        }
        map.insert(key, idx);
        self.map = Some(map);
    }

    fn get(&self, key: PartitionKey<'a>) -> Option<usize> {
        if let Some(map) = &self.map {
            map.get(&key).copied()
        } else {
            self.inline[..self.inline_len]
                .iter()
                .find_map(|&(k, v)| (k == key).then_some(v))
        }
    }
}

const fn find_idx(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

const fn union_idx(parent: &mut [usize], a: usize, b: usize) -> bool {
    let ra = find_idx(parent, a);
    let rb = find_idx(parent, b);
    if ra == rb {
        false
    } else {
        parent[rb] = ra;
        true
    }
}

enum PartitionResult {
    AllSingletons,
    Groups(Vec<Vec<usize>>),
}

impl KetRepo {
    pub fn new(initial_graph: SemanticGraph, baseline_witnesses: Vec<Witness>) -> Self {
        let mut frontier_snapshots = BTreeMap::new();
        frontier_snapshots.insert("F0".to_string(), initial_graph.clone());
        let mut frontier_tips = BTreeMap::new();
        frontier_tips.insert("F0".to_string(), Vec::new());
        Self {
            frontier_index: 0,
            graph: initial_graph,
            pending_patches: Vec::new(),
            landed_patches: Vec::new(),
            active_superpositions: Vec::new(),
            active_causal_conflicts: Vec::new(),
            registered_witnesses: WitnessIndex::from_witnesses(baseline_witnesses),
            frontier_snapshots,
            frontier_tips,
            last_writer_by_node: BTreeMap::new(),
            dag: CausalDag::default(),
        }
    }

    pub fn record_current_snapshot(&mut self) {
        let fid = self.frontier_id();
        self.frontier_snapshots.insert(fid.clone(), self.graph.clone());
        self.frontier_tips.entry(fid).or_default();
    }

    pub fn graph_at_frontier(&self, frontier: &str) -> Option<&SemanticGraph> {
        self.frontier_snapshots.get(frontier)
    }

    pub fn tip_patch_ids_at(&self, frontier: &str) -> Vec<PatchId> {
        self.frontier_tips
            .get(frontier)
            .cloned()
            .unwrap_or_default()
    }

    /// Return the maximal causal DAG head patch IDs present at `frontier`.
    ///
    /// Unlike [`Self::tip_patch_ids_at`], which returns only the batch of patches committed in
    /// that single frontier transition (used for audit log replay boundaries), this includes any
    /// earlier committed heads not yet superseded in the causal parent graph at `frontier`.
    pub fn causal_heads_at(&self, frontier: &str) -> Vec<PatchId> {
        let Some(target_idx) = frontier
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&idx| frontier == format!("F{idx}"))
        else {
            return self.tip_patch_ids_at(frontier);
        };
        if target_idx == 0 {
            return Vec::new();
        }
        if self.dag.parents_by_patch.is_empty() || target_idx > self.frontier_index {
            return self.tip_patch_ids_at(frontier);
        }
        if target_idx == self.frontier_index {
            return self.dag.heads();
        }
        let mut heads: BTreeSet<PatchId> = BTreeSet::new();
        for step in 1..=target_idx {
            let fid = format!("F{step}");
            let Some(batch) = self.frontier_tips.get(&fid).filter(|b| !b.is_empty()) else {
                return self.tip_patch_ids_at(frontier);
            };
            let mut superseded: HashSet<&str> = HashSet::new();
            for pid in batch {
                if let Some(parents) = self.dag.parents_by_patch.get(pid) {
                    for parent in parents {
                        superseded.insert(parent.as_str());
                    }
                }
            }
            if !superseded.is_empty() {
                heads.retain(|head| !superseded.contains(head.as_str()));
            }
            for pid in batch {
                if !superseded.contains(pid.as_str()) {
                    heads.insert(pid.clone());
                }
            }
        }
        heads.into_iter().collect()
    }

    pub fn frontier_id(&self) -> FrontierId {
        format!("F{}", self.frontier_index)
    }

    pub fn submit_patch(&mut self, patch: CausalPatch) {
        self.pending_patches.push(patch);
    }

    pub fn withdraw_patch(&mut self, patch_id: &str) -> bool {
        let before = self.pending_patches.len();
        self.pending_patches.retain(|p| p.id != patch_id);
        self.pending_patches.len() < before
    }

    /// Register a single witness in the repository's target index.
    pub fn register_witness(&mut self, witness: Witness) {
        self.registered_witnesses.register(witness);
    }

    /// Register multiple witnesses in order in the repository's target index.
    pub fn register_witnesses(&mut self, witnesses: impl IntoIterator<Item = Witness>) {
        self.registered_witnesses.extend(witnesses);
    }

    /// Remove all registered witnesses with `witness_id` from the target index.
    pub fn remove_witness(&mut self, witness_id: &str) -> bool {
        self.registered_witnesses.remove(witness_id)
    }

    /// Apply witness removals and additions carried by a committed patch.
    pub fn apply_patch_witnesses(&mut self, patch: &CausalPatch) {
        self.registered_witnesses.apply_patch(patch);
    }

    /// Select affected registered witnesses for `changed_ids` using the target index.
    pub fn select_affected_witnesses(
        &self,
        graph: &SemanticGraph,
        changed_ids: &BTreeSet<NodeId>,
    ) -> WitnessSelection<'_> {
        graph.select_affected_witnesses_indexed(changed_ids, &self.registered_witnesses)
    }

    /// Assemble the verification witness batch for a candidate component graph without
    /// cloning unrelated registered witnesses.
    pub fn select_witnesses_for_patches(
        &self,
        candidate_graph: &SemanticGraph,
        patches: &[CausalPatch],
    ) -> Vec<Witness> {
        let changed_ids = self.graph.diff_node_ids(candidate_graph);
        let selection = candidate_graph
            .select_affected_witnesses_indexed(&changed_ids, &self.registered_witnesses);

        let has_removed = patches.iter().any(|p| !p.removed_witnesses.is_empty());
        let resolution_witnesses: Vec<_> = patches
            .iter()
            .flat_map(|p| &p.mutates)
            .filter_map(|op| match op {
                GraphOp::ResolveSuperposition { node_id, .. } => Some(node_id),
                _ => None,
            })
            .flat_map(|id| {
                self.active_superpositions
                    .iter()
                    .filter(move |s| &s.node_id == id)
            })
            .flat_map(|s| &s.variants)
            .flat_map(|v| &v.witnesses)
            .collect();
        let has_added =
            !resolution_witnesses.is_empty() || patches.iter().any(|p| !p.witnesses.is_empty());

        if !has_removed && !has_added {
            return selection.witnesses.into_iter().cloned().collect();
        }

        let removed_ids: HashSet<&str> = if has_removed {
            patches
                .iter()
                .flat_map(|p| p.removed_witnesses.iter().map(String::as_str))
                .collect()
        } else {
            HashSet::new()
        };

        let mut targeted = Vec::with_capacity(selection.witnesses.len());
        let mut seen_ids: HashSet<&str> = HashSet::new();
        for w in selection.witnesses {
            if !removed_ids.contains(w.id.as_str()) {
                if has_added {
                    seen_ids.insert(w.id.as_str());
                }
                targeted.push(w.clone());
            }
        }
        if has_added {
            for p in patches {
                for w in &p.witnesses {
                    if seen_ids.insert(w.id.as_str()) {
                        targeted.push(w.clone());
                    }
                }
            }
        }
        for witness in resolution_witnesses {
            if !targeted.contains(witness) {
                targeted.push(witness.clone());
            }
        }
        targeted
    }

    /// Replay a single previously committed patch sequentially onto the current frontier.
    pub fn replay_committed_patch(&mut self, patch: CausalPatch) -> Result<(), String> {
        let res = apply_patch_set(&self.graph, std::slice::from_ref(&patch));
        if !res.structural_conflicts.is_empty()
            || !res.superpositions.is_empty()
            || !res.causal_conflicts.is_empty()
        {
            return Err(format!(
                "Failed to replay committed patch {}: {} structural, {} superpositions, {} causal conflicts",
                patch.id,
                res.structural_conflicts.len(),
                res.superpositions.len(),
                res.causal_conflicts.len()
            ));
        }
        self.graph = res.graph;
        self.dag.record_committed(&patch);
        for op in &patch.mutates {
            self.last_writer_by_node
                .insert(op.target_node_id().to_string(), patch.clone());
        }
        self.apply_patch_witnesses(&patch);
        let pid = patch.id.clone();
        self.landed_patches.push(patch);
        self.frontier_index += 1;
        let new_fid = self.frontier_id();
        self.frontier_snapshots
            .insert(new_fid.clone(), self.graph.clone());
        self.frontier_tips.insert(new_fid, vec![pid]);
        Ok(())
    }

    /// Partition pending patches into independent connected components by touched/assumed nodes
    /// and shared `(module, name)` namespace slots.
    fn partition_component_indices(
        graph: &SemanticGraph,
        patches: &[CausalPatch],
    ) -> PartitionResult {
        let n = patches.len();
        if n <= 1 {
            return PartitionResult::AllSingletons;
        }

        let mut has_removals = false;
        let mut has_query_assumptions = false;
        let mut has_resolve_superposition = false;
        for p in patches {
            for op in &p.mutates {
                match op {
                    GraphOp::RemoveNode { .. } => has_removals = true,
                    GraphOp::ResolveSuperposition { .. } => has_resolve_superposition = true,
                    _ => {}
                }
            }
            if !has_query_assumptions
                && p.assumes
                    .iter()
                    .any(|a| matches!(a, Assumption::Query { .. }))
            {
                has_query_assumptions = true;
            }
        }

        let mut parent_stack = [0usize; 32];
        let mut parent_vec = Vec::new();
        let parent: &mut [usize] = if n <= parent_stack.len() {
            for (i, slot) in parent_stack.iter_mut().take(n).enumerate() {
                *slot = i;
            }
            &mut parent_stack[..n]
        } else {
            parent_vec.extend(0..n);
            &mut parent_vec[..]
        };

        let deleted_in_batch: HashSet<&str> = if has_removals {
            patches
                .iter()
                .flat_map(|p| p.mutates.iter())
                .filter_map(|op| match op {
                    GraphOp::RemoveNode { node_id } => Some(node_id.as_str()),
                    _ => None,
                })
                .collect()
        } else {
            HashSet::new()
        };

        let mut existing_metas: HashMap<&str, std::sync::Arc<crate::types::SemanticNodeMeta>> =
            HashMap::new();
        for p in patches {
            for op in &p.mutates {
                match op {
                    GraphOp::RenameSymbol { node_id, .. }
                    | GraphOp::MoveNode { node_id, .. }
                    | GraphOp::RemoveNode { node_id } => {
                        if !existing_metas.contains_key(node_id.as_str()) {
                            if let Some(meta) = graph.get_node_meta(node_id) {
                                existing_metas.insert(node_id.as_str(), meta);
                            }
                        }
                    }
                    GraphOp::MutateBody { node_id, .. }
                    | GraphOp::ChangeContract { node_id, .. }
                    | GraphOp::ResolveSuperposition { node_id, .. }
                        if has_query_assumptions
                            && !existing_metas.contains_key(node_id.as_str()) =>
                    {
                        if let Some(meta) = graph.get_node_meta(node_id) {
                            existing_metas.insert(node_id.as_str(), meta);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut writers = WriterTable::new();
        let mut readers: Vec<(PartitionKey<'_>, usize)> = Vec::new();
        let mut merged = false;

        for (idx, p) in patches.iter().enumerate() {
            let mut has_move = false;
            let mut has_rename = false;
            for op in &p.mutates {
                match op {
                    GraphOp::MoveNode { .. } => has_move = true,
                    GraphOp::RenameSymbol { .. } => has_rename = true,
                    _ => {}
                }
            }
            let patch_target_modules: HashMap<&str, &str> = if has_move && has_rename {
                p.mutates
                    .iter()
                    .filter_map(|op| match op {
                        GraphOp::MoveNode {
                            node_id,
                            target_module,
                            ..
                        } => Some((node_id.as_str(), target_module.as_str())),
                        _ => None,
                    })
                    .collect()
            } else {
                HashMap::new()
            };

            for op in &p.mutates {
                writers.insert_or_union(
                    PartitionKey::Node(op.target_node_id()),
                    idx,
                    parent,
                    &mut merged,
                );
                if has_removals {
                    for edge in op.edges() {
                        if deleted_in_batch.contains(edge.to.as_str()) {
                            readers.push((PartitionKey::Node(edge.to.as_str()), idx));
                        }
                    }
                    let body_and_spans = match op {
                        GraphOp::AddNode { node } => Some((
                            node.body.as_str(),
                            Some(node.symbol_spans.as_slice()),
                            node.span_indexed,
                        )),
                        GraphOp::MutateBody {
                            new_body,
                            new_symbol_spans,
                            ..
                        }
                        | GraphOp::ChangeContract {
                            new_body,
                            new_symbol_spans,
                            ..
                        } => Some((
                            new_body.as_str(),
                            new_symbol_spans.as_deref(),
                            new_symbol_spans.is_some(),
                        )),
                        GraphOp::ResolveSuperposition {
                            unified_body,
                            unified_symbol_spans,
                            ..
                        } => Some((
                            unified_body.as_str(),
                            unified_symbol_spans.as_deref(),
                            unified_symbol_spans.is_some(),
                        )),
                        _ => None,
                    };
                    if let Some((body, spans, span_indexed)) = body_and_spans {
                        visit_body_refs(body, spans, span_indexed, |r| {
                            if deleted_in_batch.contains(r) {
                                readers.push((PartitionKey::Node(r), idx));
                            }
                        });
                    }
                }
                match op {
                    GraphOp::AddNode { node } => {
                        writers.insert_or_union(
                            PartitionKey::Namespace(&node.module, &node.name),
                            idx,
                            parent,
                            &mut merged,
                        );
                        if has_query_assumptions {
                            writers.insert_or_union(
                                PartitionKey::QueryMod(&node.module),
                                idx,
                                parent,
                                &mut merged,
                            );
                            for edge in &node.edges {
                                match edge.kind {
                                    crate::types::EdgeKind::Implements => {
                                        writers.insert_or_union(
                                            PartitionKey::QueryImpl(&edge.to),
                                            idx,
                                            parent,
                                            &mut merged,
                                        );
                                    }
                                    crate::types::EdgeKind::Calls => {
                                        writers.insert_or_union(
                                            PartitionKey::QueryCallers(&edge.to),
                                            idx,
                                            parent,
                                            &mut merged,
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    GraphOp::SetProjection { .. } => {}
                    GraphOp::RenameSymbol { node_id, new_name } => {
                        if let Some(existing) = existing_metas.get(node_id.as_str()) {
                            writers.insert_or_union(
                                PartitionKey::Namespace(&existing.module, &existing.name),
                                idx,
                                parent,
                                &mut merged,
                            );
                            writers.insert_or_union(
                                PartitionKey::Namespace(&existing.module, new_name),
                                idx,
                                parent,
                                &mut merged,
                            );
                        }
                        if let Some(&target_mod) = patch_target_modules.get(node_id.as_str()) {
                            writers.insert_or_union(
                                PartitionKey::Namespace(target_mod, new_name),
                                idx,
                                parent,
                                &mut merged,
                            );
                        }
                    }
                    GraphOp::MoveNode {
                        node_id,
                        target_module,
                        ..
                    } => {
                        if has_query_assumptions {
                            writers.insert_or_union(
                                PartitionKey::QueryMod(target_module),
                                idx,
                                parent,
                                &mut merged,
                            );
                        }
                        if let Some(existing) = existing_metas.get(node_id.as_str()) {
                            writers.insert_or_union(
                                PartitionKey::Namespace(&existing.module, &existing.name),
                                idx,
                                parent,
                                &mut merged,
                            );
                            writers.insert_or_union(
                                PartitionKey::Namespace(target_module, &existing.name),
                                idx,
                                parent,
                                &mut merged,
                            );
                            if has_query_assumptions {
                                writers.insert_or_union(
                                    PartitionKey::QueryMod(&existing.module),
                                    idx,
                                    parent,
                                    &mut merged,
                                );
                            }
                        }
                    }
                    GraphOp::RemoveNode { node_id } => {
                        if let Some(existing) = existing_metas.get(node_id.as_str()) {
                            writers.insert_or_union(
                                PartitionKey::Namespace(&existing.module, &existing.name),
                                idx,
                                parent,
                                &mut merged,
                            );
                            if has_query_assumptions {
                                writers.insert_or_union(
                                    PartitionKey::QueryMod(&existing.module),
                                    idx,
                                    parent,
                                    &mut merged,
                                );
                                for edge in &existing.edges {
                                    match edge.kind {
                                        crate::types::EdgeKind::Implements => {
                                            writers.insert_or_union(
                                                PartitionKey::QueryImpl(&edge.to),
                                                idx,
                                                parent,
                                                &mut merged,
                                            );
                                        }
                                        crate::types::EdgeKind::Calls => {
                                            writers.insert_or_union(
                                                PartitionKey::QueryCallers(&edge.to),
                                                idx,
                                                parent,
                                                &mut merged,
                                            );
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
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
                        if has_query_assumptions {
                            for edge in new_edges {
                                match edge.kind {
                                    crate::types::EdgeKind::Implements => {
                                        writers.insert_or_union(
                                            PartitionKey::QueryImpl(&edge.to),
                                            idx,
                                            parent,
                                            &mut merged,
                                        );
                                    }
                                    crate::types::EdgeKind::Calls => {
                                        writers.insert_or_union(
                                            PartitionKey::QueryCallers(&edge.to),
                                            idx,
                                            parent,
                                            &mut merged,
                                        );
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(existing) = existing_metas.get(node_id.as_str()) {
                                for edge in &existing.edges {
                                    match edge.kind {
                                        crate::types::EdgeKind::Implements => {
                                            writers.insert_or_union(
                                                PartitionKey::QueryImpl(&edge.to),
                                                idx,
                                                parent,
                                                &mut merged,
                                            );
                                        }
                                        crate::types::EdgeKind::Calls => {
                                            writers.insert_or_union(
                                                PartitionKey::QueryCallers(&edge.to),
                                                idx,
                                                parent,
                                                &mut merged,
                                            );
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for a in &p.assumes {
                match a {
                    Assumption::Contract { node_id, .. }
                    | Assumption::BehaviorTag { node_id, .. } => {
                        readers.push((PartitionKey::Node(node_id.as_str()), idx));
                    }
                    Assumption::Query { query, target, .. } => {
                        let key = match query {
                            crate::types::QueryKind::ModuleNodes => {
                                PartitionKey::QueryMod(target.as_str())
                            }
                            crate::types::QueryKind::Implementors => {
                                PartitionKey::QueryImpl(target.as_str())
                            }
                            crate::types::QueryKind::Callers => {
                                PartitionKey::QueryCallers(target.as_str())
                            }
                        };
                        readers.push((key, idx));
                    }
                }
            }
        }

        for (key, reader_idx) in readers {
            if let Some(first_writer) = writers.get(key) {
                if union_idx(parent, first_writer, reader_idx) {
                    merged = true;
                }
            }
        }

        if has_resolve_superposition {
            let patch_id_to_idx: HashMap<&str, usize> = patches
                .iter()
                .enumerate()
                .map(|(i, p)| (p.id.as_str(), i))
                .collect();
            for (idx, p) in patches.iter().enumerate() {
                for op in &p.mutates {
                    if let GraphOp::ResolveSuperposition { supersedes, .. } = op {
                        for sid in supersedes {
                            if let Some(&other_idx) = patch_id_to_idx.get(sid.as_str()) {
                                if union_idx(parent, idx, other_idx) {
                                    merged = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        if !merged {
            return PartitionResult::AllSingletons;
        }

        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for idx in 0..n {
            let root = find_idx(parent, idx);
            groups.entry(root).or_default().push(idx);
        }
        PartitionResult::Groups(groups.into_values().collect())
    }

    fn try_apply_clean_single_patch_in_place(
        &mut self,
        p: &CausalPatch,
        current_frontier: &str,
        defer_merkle_hash: bool,
    ) -> bool {
        if p.base_frontier != current_frontier
            || !p.parents.is_empty()
            || !p.assumes.is_empty()
            || p.mutates.len() != 1
        {
            return false;
        }
        let op = &p.mutates[0];
        let (node_id, body_and_edges) = match op {
            GraphOp::SetProjection { node_id, .. } => (node_id.as_str(), None),
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
                new_symbol_spans,
                ..
            }
            | GraphOp::ChangeContract {
                node_id,
                new_body,
                new_edges,
                new_symbol_spans,
                ..
            } => (
                node_id.as_str(),
                Some((
                    new_body.as_str(),
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                    new_edges.as_slice(),
                )),
            ),
            _ => return false,
        };
        let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
        let Some(old) = self.graph.nodes.get_arc_with_hash(node_id, &kh) else {
            return false;
        };
        if let Some((body, spans, span_indexed, edges)) = body_and_edges {
            if has_dangling_target(&self.graph, body, spans, span_indexed, edges) {
                return false;
            }
        }
        self.graph
            .apply_body_or_proj_with_cached(op, kh, &old, defer_merkle_hash);
        true
    }

    /// Solve all queued pending patches component-by-component.
    /// Clean components advance immediately even if another component has a `Superposition` or `CausalConflict`.
    pub fn solve(&mut self, verifier: Option<VerifyFn<'_>>) -> SolveReport {
        match verifier {
            Some(check) => {
                self.solve_with_context(Some(&|_, graph, witnesses, _| check(graph, witnesses)))
            }
            None => self.solve_with_context(None),
        }
    }

    pub fn solve_with_context(&mut self, verifier: Option<ComponentVerifier<'_>>) -> SolveReport {
        let solve_started = std::time::Instant::now();
        let previous_frontier = self.frontier_id();
        let _solve_span = tracing::info_span!(
            "ket.solve",
            previous_frontier = %previous_frontier,
            pending = self.pending_patches.len(),
            goalId = self.pending_patches.last().and_then(|p| p.goal_id.as_deref()),
            sessionId = self.pending_patches.last().and_then(CausalPatch::session_id),
        )
        .entered();
        if self.pending_patches.is_empty() {
            self.active_superpositions.clear();
            self.active_causal_conflicts.clear();
            return SolveReport {
                new_frontier: previous_frontier.clone(),
                previous_frontier,
                advanced_patch_ids: Vec::new(),
                still_pending_patch_ids: Vec::new(),
                components: Vec::new(),
                active_superpositions: Vec::new(),
                active_causal_conflicts: Vec::new(),
            };
        }

        let current_frontier = previous_frontier.clone();
        let mut owned_singletons: Option<Vec<CausalPatch>> = None;
        let mut components: Vec<Vec<CausalPatch>> = Vec::new();
        let total_pending = self.pending_patches.len();

        if verifier.is_none() {
            let pending = std::mem::take(&mut self.pending_patches);
            match Self::partition_component_indices(&self.graph, &pending) {
                PartitionResult::AllSingletons => {
                    owned_singletons = Some(pending);
                }
                PartitionResult::Groups(groups) => {
                    let mut slots: Vec<Option<CausalPatch>> =
                        pending.into_iter().map(Some).collect();
                    components.reserve(groups.len());
                    for group in groups {
                        let mut comp = Vec::with_capacity(group.len());
                        for idx in group {
                            if let Some(p) = slots[idx].take() {
                                comp.push(p);
                            }
                        }
                        components.push(comp);
                    }
                }
            }
        } else {
            match Self::partition_component_indices(&self.graph, &self.pending_patches) {
                PartitionResult::AllSingletons => {
                    components.reserve(total_pending);
                    for p in &self.pending_patches {
                        components.push(vec![p.clone()]);
                    }
                }
                PartitionResult::Groups(groups) => {
                    components.reserve(groups.len());
                    for group in groups {
                        let mut comp = Vec::with_capacity(group.len());
                        for idx in group {
                            comp.push(self.pending_patches[idx].clone());
                        }
                        components.push(comp);
                    }
                }
            }
        }

        let total_components = owned_singletons
            .as_ref()
            .map_or(components.len(), Vec::len);
        let mut advanced_all: Vec<PatchId> = Vec::with_capacity(total_pending);
        let mut still_pending: Vec<CausalPatch> = Vec::new();
        let mut component_reports: Vec<ComponentReport> = Vec::with_capacity(total_components);
        let mut next_superpositions: Vec<SuperpositionNode> = Vec::new();
        let mut next_causal_conflicts: Vec<CausalConflict> = Vec::new();
        self.landed_patches.reserve(total_pending);

        let mut merkle_dirty = false;
        let defer_single_merkle = total_components > 1;

        if let Some(singletons) = owned_singletons {
            for p in singletons {
                if self.try_apply_clean_single_patch_in_place(
                    &p,
                    &current_frontier,
                    defer_single_merkle,
                ) {
                    if defer_single_merkle {
                        merkle_dirty = true;
                    }
                    let pid = p.id.clone();
                    self.dag.record_committed(&p);
                    self.last_writer_by_node
                        .insert(p.mutates[0].target_node_id().to_string(), p.clone());
                    self.apply_patch_witnesses(&p);
                    self.landed_patches.push(p);
                    advanced_all.push(pid.clone());
                    component_reports.push(ComponentReport {
                        patch_ids: vec![pid.clone()],
                        outcome: ComponentOutcome::Advanced,
                        advanced_patch_ids: vec![pid],
                        held_patch_ids: Vec::new(),
                        superpositions: Vec::new(),
                        causal_conflicts: Vec::new(),
                        structural_conflicts: Vec::new(),
                        verification: None,
                        notes: vec!["Collapsed cleanly into Frontier".to_string()],
                    });
                    continue;
                }
                if merkle_dirty {
                    self.graph.rehash_dirty();
                    merkle_dirty = false;
                }
                self.solve_component(
                    vec![p],
                    &current_frontier,
                    verifier,
                    &mut advanced_all,
                    &mut still_pending,
                    &mut component_reports,
                    &mut next_superpositions,
                    &mut next_causal_conflicts,
                );
            }
        } else {
            for comp in components {
                if verifier.is_none()
                    && comp.len() == 1
                    && self.try_apply_clean_single_patch_in_place(
                        &comp[0],
                        &current_frontier,
                        defer_single_merkle,
                    )
                {
                    if defer_single_merkle {
                        merkle_dirty = true;
                    }
                    let p = comp.into_iter().next().unwrap();
                    let pid = p.id.clone();
                    self.dag.record_committed(&p);
                    self.last_writer_by_node
                        .insert(p.mutates[0].target_node_id().to_string(), p.clone());
                    self.apply_patch_witnesses(&p);
                    self.landed_patches.push(p);
                    advanced_all.push(pid.clone());
                    component_reports.push(ComponentReport {
                        patch_ids: vec![pid.clone()],
                        outcome: ComponentOutcome::Advanced,
                        advanced_patch_ids: vec![pid],
                        held_patch_ids: Vec::new(),
                        superpositions: Vec::new(),
                        causal_conflicts: Vec::new(),
                        structural_conflicts: Vec::new(),
                        verification: None,
                        notes: vec!["Collapsed cleanly into Frontier".to_string()],
                    });
                    continue;
                }
                if merkle_dirty {
                    self.graph.rehash_dirty();
                    merkle_dirty = false;
                }
                self.solve_component(
                    comp,
                    &current_frontier,
                    verifier,
                    &mut advanced_all,
                    &mut still_pending,
                    &mut component_reports,
                    &mut next_superpositions,
                    &mut next_causal_conflicts,
                );
            }
        }

        if merkle_dirty {
            self.graph.rehash_dirty();
        }

        if !advanced_all.is_empty() {
            self.frontier_index += 1;
            let new_fid = self.frontier_id();
            self.frontier_snapshots
                .insert(new_fid.clone(), self.graph.clone());
            self.frontier_tips.insert(new_fid, advanced_all.clone());
        }
        self.pending_patches = still_pending;
        self.active_superpositions.clone_from(&next_superpositions);
        self.active_causal_conflicts
            .clone_from(&next_causal_conflicts);

        let structural_conflicts: u64 = component_reports
            .iter()
            .map(|c| c.structural_conflicts.len() as u64)
            .sum();
        let duration_ms = solve_started.elapsed().as_secs_f64() * 1000.0;
        tracing::info!(
            target: "ket.telemetry",
            event = "frontier_solve",
            duration_ms = duration_ms,
            advanced_patches = advanced_all.len() as u64,
            superpositions = next_superpositions.len() as u64,
            causal_conflicts = next_causal_conflicts.len() as u64,
            structural_conflicts = structural_conflicts,
        );

        SolveReport {
            previous_frontier,
            new_frontier: self.frontier_id(),
            advanced_patch_ids: advanced_all,
            still_pending_patch_ids: self.pending_patches.iter().map(|p| p.id.clone()).collect(),
            components: component_reports,
            active_superpositions: next_superpositions,
            active_causal_conflicts: next_causal_conflicts,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_component(
        &mut self,
        comp: Vec<CausalPatch>,
        current_frontier: &str,
        verifier: Option<ComponentVerifier<'_>>,
        advanced_all: &mut Vec<PatchId>,
        still_pending: &mut Vec<CausalPatch>,
        component_reports: &mut Vec<ComponentReport>,
        next_superpositions: &mut Vec<SuperpositionNode>,
        next_causal_conflicts: &mut Vec<CausalConflict>,
    ) {
        let comp_ids: Vec<PatchId> = comp.iter().map(|p| p.id.clone()).collect();

        let mut superseded_node_ops: BTreeSet<(&str, &str)> = BTreeSet::new();
        for p in &comp {
            for op in &p.mutates {
                if let GraphOp::ResolveSuperposition {
                    node_id,
                    supersedes,
                    ..
                } = op
                {
                    for sid in supersedes {
                        superseded_node_ops.insert((sid.as_str(), node_id.as_str()));
                    }
                }
            }
        }

        let mut stale_structural: Vec<StructuralConflict> = Vec::new();
        let mut stale_superpositions: Vec<SuperpositionNode> = Vec::new();
        let mut stale_causal: Vec<CausalConflict> = Vec::new();

        for p in &comp {
            if p.base_frontier == current_frontier && p.parents.is_empty() {
                continue;
            }
            let base_graph = self.frontier_snapshots.get(&p.base_frontier);
            let own_targets: BTreeSet<&str> = if p.read_deps.is_empty() {
                BTreeSet::new()
            } else {
                p.mutates.iter().map(GraphOp::target_node_id).collect()
            };

            for op in &p.mutates {
                let target_id = op.target_node_id();
                if let Some(writer) = self
                    .dag
                    .concurrent_body_writer(target_id, p, current_frontier)
                    .filter(|w| w.intent.starts_with(crate::schema_change::PREFIX))
                {
                    stale_structural.push(StructuralConflict {
                        kind: StructuralConflictKind::DeleteVsModify,
                        node_id: target_id.into(),
                        patch_ids: vec![p.id.clone(), writer.id.clone()],
                        reason: format!(
                            "Migration conflict on {target_id}. Reconcile against {}",
                            p.base_frontier
                        ),
                    });
                    continue;
                }
                if !superseded_node_ops.is_empty()
                    && superseded_node_ops.contains(&(p.id.as_str(), target_id))
                {
                    continue;
                }
                match op {
                    GraphOp::MutateBody {
                        node_id,
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                    } => {
                        let dag_head = self
                            .dag
                            .concurrent_body_writer(node_id, p, current_frontier);
                        if let Some(cur_node) = self.graph.get_node_arc(node_id) {
                            let base_node = base_graph.and_then(|bg| bg.get_node_arc(node_id));
                            let snapshot_diverged = base_node.as_ref().is_some_and(|bn| {
                                bn.body != cur_node.body
                                    || bn.contract != cur_node.contract
                                    || bn.edges != cur_node.edges
                                    || bn.symbol_spans != cur_node.symbol_spans
                                    || bn.blob_ref != cur_node.blob_ref
                            });
                            if dag_head.is_some() || snapshot_diverged {
                                let head_writer =
                                    dag_head.or_else(|| self.last_writer_by_node.get(node_id));
                                let base_for_sup = base_node.as_deref().unwrap_or(&cur_node);
                                stale_superpositions.push(SuperpositionNode {
                                    resolution: None,
                                    node_id: node_id.clone(),
                                    base: base_for_sup.clone(),
                                    variants: vec![
                                        SuperpositionVariant {
                                            goal_id: head_writer.and_then(|w| w.goal_id.clone()),
                                            session_id: head_writer
                                                .and_then(|w| w.session_id().map(str::to_owned)),
                                            metadata: head_writer
                                                .map_or_else(BTreeMap::new, |w| w.metadata.clone()),
                                            patch_id: head_writer.map_or_else(
                                                || format!("frontier:{current_frontier}"),
                                                |w| w.id.clone(),
                                            ),
                                            author: head_writer.map_or_else(
                                                || "frontier".to_string(),
                                                |w| w.author.clone(),
                                            ),
                                            intent: head_writer.map_or_else(
                                                || format!("Landed at {current_frontier}"),
                                                |w| w.intent.clone(),
                                            ),
                                            base_frontier: Some(current_frontier.to_string()),
                                            contract: cur_node.contract.clone(),
                                            body: cur_node.body.clone(),
                                            edges: cur_node.edges.clone(),
                                            witnesses: head_writer
                                                .map_or_default(|w| w.witnesses.clone()),
                                            symbol_spans: cur_node
                                                .is_span_indexed()
                                                .then(|| cur_node.symbol_spans.clone()),
                                            blob_ref: cur_node.blob_ref.as_deref().cloned(),
                                        },
                                        SuperpositionVariant {
                                            goal_id: p.goal_id.clone(),
                                            session_id: p.session_id().map(str::to_owned),
                                            metadata: p.metadata.clone(),
                                            patch_id: p.id.clone(),
                                            author: p.author.clone(),
                                            intent: p.intent.clone(),
                                            base_frontier: Some(p.base_frontier.clone()),
                                            contract: base_for_sup.contract.clone(),
                                            body: new_body.clone(),
                                            edges: new_edges.clone(),
                                            witnesses: p.witnesses.clone(),
                                            symbol_spans: new_symbol_spans.clone(),
                                            blob_ref: new_blob_ref.clone(),
                                        },
                                    ],
                                });
                            }
                        }
                    }
                    GraphOp::ChangeContract {
                        node_id,
                        new_contract,
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                    } => {
                        let dag_head = self
                            .dag
                            .concurrent_body_writer(node_id, p, current_frontier);
                        if let Some(cur_node) = self.graph.get_node_arc(node_id) {
                            let base_node = base_graph.and_then(|bg| bg.get_node_arc(node_id));
                            let snapshot_diverged = base_node.as_ref().is_some_and(|bn| {
                                bn.body != cur_node.body
                                    || bn.contract != cur_node.contract
                                    || bn.edges != cur_node.edges
                                    || bn.symbol_spans != cur_node.symbol_spans
                                    || bn.blob_ref != cur_node.blob_ref
                            });
                            if dag_head.is_some() || snapshot_diverged {
                                let head_writer =
                                    dag_head.or_else(|| self.last_writer_by_node.get(node_id));
                                let base_for_sup = base_node.as_deref().unwrap_or(&cur_node);
                                stale_superpositions.push(SuperpositionNode {
                                    resolution: None,
                                    node_id: node_id.clone(),
                                    base: base_for_sup.clone(),
                                    variants: vec![
                                        SuperpositionVariant {
                                            goal_id: head_writer.and_then(|w| w.goal_id.clone()),
                                            session_id: head_writer
                                                .and_then(|w| w.session_id().map(str::to_owned)),
                                            metadata: head_writer
                                                .map_or_else(BTreeMap::new, |w| w.metadata.clone()),
                                            patch_id: head_writer.map_or_else(
                                                || format!("frontier:{current_frontier}"),
                                                |w| w.id.clone(),
                                            ),
                                            author: head_writer.map_or_else(
                                                || "frontier".to_string(),
                                                |w| w.author.clone(),
                                            ),
                                            intent: head_writer.map_or_else(
                                                || format!("Landed at {current_frontier}"),
                                                |w| w.intent.clone(),
                                            ),
                                            base_frontier: Some(current_frontier.to_string()),
                                            contract: cur_node.contract.clone(),
                                            body: cur_node.body.clone(),
                                            edges: cur_node.edges.clone(),
                                            witnesses: head_writer
                                                .map_or_default(|w| w.witnesses.clone()),
                                            symbol_spans: cur_node
                                                .is_span_indexed()
                                                .then(|| cur_node.symbol_spans.clone()),
                                            blob_ref: cur_node.blob_ref.as_deref().cloned(),
                                        },
                                        SuperpositionVariant {
                                            goal_id: p.goal_id.clone(),
                                            session_id: p.session_id().map(str::to_owned),
                                            metadata: p.metadata.clone(),
                                            patch_id: p.id.clone(),
                                            author: p.author.clone(),
                                            intent: p.intent.clone(),
                                            base_frontier: Some(p.base_frontier.clone()),
                                            contract: new_contract.clone(),
                                            body: new_body.clone(),
                                            edges: new_edges.clone(),
                                            witnesses: p.witnesses.clone(),
                                            symbol_spans: new_symbol_spans.clone(),
                                            blob_ref: new_blob_ref.clone(),
                                        },
                                    ],
                                });
                            }
                        }
                    }
                    GraphOp::RenameSymbol { node_id, new_name } => {
                        let dag_head = self
                            .dag
                            .concurrent_name_writer(node_id, p, current_frontier);
                        if let Some(cur_node) = self.graph.get_node_meta(node_id) {
                            let base_diverged = base_graph
                                .and_then(|bg| bg.get_node_meta(node_id))
                                .is_some_and(|bn| bn.name != cur_node.name);
                            if (dag_head.is_some() || base_diverged) && cur_node.name != *new_name {
                                stale_structural.push(StructuralConflict {
                                    kind: StructuralConflictKind::ConcurrentRename,
                                    node_id: node_id.clone(),
                                    patch_ids: vec![p.id.clone()],
                                    reason: format!(
                                        "Stale rename of {node_id} from {} (now {}) to {new_name}",
                                        p.base_frontier, cur_node.name
                                    ),
                                });
                            }
                        }
                    }
                    GraphOp::SetProjection {
                        node_id,
                        projection,
                    } => {
                        if let Some(current) = self.graph.get_node_arc(node_id) {
                            let changed = base_graph
                                .and_then(|g| g.get_node_arc(node_id))
                                .is_some_and(|n| n.projection() != current.projection());
                            let concurrent = self
                                .dag
                                .concurrent_module_writer(node_id, p, current_frontier)
                                .is_some();
                            if (changed || concurrent) && current.projection() != *projection {
                                stale_structural.push(StructuralConflict {
                                    kind: StructuralConflictKind::ConcurrentMove,
                                    node_id: node_id.clone(),
                                    patch_ids: vec![p.id.clone()],
                                    reason: format!("Stale source projection of {node_id}"),
                                });
                            }
                        }
                    }
                    GraphOp::MoveNode {
                        node_id,
                        target_module,
                        target_file_path,
                    } => {
                        let dag_head = self
                            .dag
                            .concurrent_module_writer(node_id, p, current_frontier);
                        if let Some(cur_node) = self.graph.get_node_meta(node_id) {
                            let base_diverged = base_graph
                                .and_then(|bg| bg.get_node_meta(node_id))
                                .is_some_and(|bn| {
                                    bn.module != cur_node.module
                                        || bn.file_path != cur_node.file_path
                                });
                            if (dag_head.is_some() || base_diverged)
                                && (cur_node.module != *target_module
                                    || cur_node.file_path.as_deref() != target_file_path.as_deref())
                            {
                                stale_structural.push(StructuralConflict {
                                    kind: StructuralConflictKind::ConcurrentMove,
                                    node_id: node_id.clone(),
                                    patch_ids: vec![p.id.clone()],
                                    reason: format!(
                                        "Stale move of {node_id} from {} (now {}) to {target_module}",
                                        p.base_frontier, cur_node.module
                                    ),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some(bg) = base_graph {
                for dep_id in &p.read_deps {
                    if own_targets.contains(dep_id.as_str()) {
                        continue;
                    }
                    if let Ok(dep_assumption) = bg.assume_contract(dep_id) {
                        if let Err((reason, old_reality, new_reality)) =
                            self.graph.check_assumption(&dep_assumption)
                        {
                            let caused_by = if let Some(w) = self.last_writer_by_node.get(dep_id) {
                                vec![w.id.clone()]
                            } else {
                                Vec::new()
                            };
                            stale_causal.push(CausalConflict {
                                patch_id: p.id.clone(),
                                caused_by_patch_ids: caused_by,
                                assumption: dep_assumption,
                                reason,
                                old_reality,
                                new_reality,
                            });
                        }
                    }
                }
            }
        }

        if !stale_structural.is_empty() {
            still_pending.extend(comp);
            component_reports.push(ComponentReport {
                patch_ids: comp_ids.clone(),
                outcome: ComponentOutcome::StructuralConflict,
                advanced_patch_ids: vec![],
                held_patch_ids: comp_ids,
                superpositions: vec![],
                causal_conflicts: vec![],
                structural_conflicts: stale_structural,
                verification: None,
                notes: vec!["Held due to stale-base structural conflict".to_string()],
            });
            return;
        }

        if !stale_superpositions.is_empty() {
            let mut merged: Vec<SuperpositionNode> = Vec::new();
            for conflict in stale_superpositions {
                if let Some(current) = merged.iter_mut().find(|s| s.node_id == conflict.node_id) {
                    for variant in conflict.variants {
                        if !current
                            .variants
                            .iter()
                            .any(|v| v.patch_id == variant.patch_id)
                        {
                            current.variants.push(variant);
                        }
                    }
                } else {
                    merged.push(conflict);
                }
            }
            next_superpositions.extend(merged.clone());
            still_pending.extend(comp);
            component_reports.push(ComponentReport {
                patch_ids: comp_ids.clone(),
                outcome: ComponentOutcome::Superposition,
                advanced_patch_ids: vec![],
                held_patch_ids: comp_ids,
                superpositions: merged,
                causal_conflicts: stale_causal,
                structural_conflicts: vec![],
                verification: None,
                notes: vec![
                    "Formed explicit A ⊕ B superposition against stale author base".to_string(),
                ],
            });
            return;
        }

        let mut res = apply_patch_set(&self.graph, &comp);
        res.causal_conflicts.extend(stale_causal);

        if !res.structural_conflicts.is_empty() {
            still_pending.extend(comp);
            component_reports.push(ComponentReport {
                patch_ids: comp_ids.clone(),
                outcome: ComponentOutcome::StructuralConflict,
                advanced_patch_ids: vec![],
                held_patch_ids: comp_ids,
                superpositions: vec![],
                causal_conflicts: vec![],
                structural_conflicts: res.structural_conflicts,
                verification: None,
                notes: vec!["Held due to structural conflict".to_string()],
            });
            return;
        }

        if !res.superpositions.is_empty() {
            next_superpositions.extend(res.superpositions.clone());
            still_pending.extend(comp);
            component_reports.push(ComponentReport {
                patch_ids: comp_ids.clone(),
                outcome: ComponentOutcome::Superposition,
                advanced_patch_ids: vec![],
                held_patch_ids: comp_ids,
                superpositions: res.superpositions,
                causal_conflicts: res.causal_conflicts,
                structural_conflicts: vec![],
                verification: None,
                notes: vec!["Formed explicit A ⊕ B superposition awaiting resolution".to_string()],
            });
            return;
        }

        if !res.causal_conflicts.is_empty() {
            let mut held_ids: BTreeSet<PatchId> = res
                .causal_conflicts
                .iter()
                .map(|c| c.patch_id.clone())
                .collect();

            let mut valid_partial: Option<(Vec<CausalPatch>, crate::algebra::ApplyPatchSetResult)> =
                None;

            loop {
                let clean_subset: Vec<CausalPatch> = comp
                    .iter()
                    .filter(|p| !held_ids.contains(&p.id))
                    .cloned()
                    .collect();
                if clean_subset.is_empty() {
                    break;
                }
                let clean_res = apply_patch_set(&self.graph, &clean_subset);
                if clean_res.structural_conflicts.is_empty()
                    && clean_res.superpositions.is_empty()
                    && clean_res.causal_conflicts.is_empty()
                {
                    valid_partial = Some((clean_subset, clean_res));
                    break;
                }

                let prev_held_len = held_ids.len();
                for c in &clean_res.causal_conflicts {
                    held_ids.insert(c.patch_id.clone());
                }
                for s in &clean_res.superpositions {
                    for v in &s.variants {
                        held_ids.insert(v.patch_id.clone());
                    }
                }
                for sc in &clean_res.structural_conflicts {
                    let mut matched_specific = false;
                    for p in &clean_subset {
                        let touches_conflict_node = p.mutates.iter().any(|op| {
                            let mut has_body_ref = false;
                            match op {
                                GraphOp::AddNode { node } => {
                                    visit_node_refs(node, |r| {
                                        if r == sc.node_id {
                                            has_body_ref = true;
                                        }
                                    });
                                }
                                GraphOp::MutateBody {
                                    new_body,
                                    new_symbol_spans,
                                    ..
                                }
                                | GraphOp::ChangeContract {
                                    new_body,
                                    new_symbol_spans,
                                    ..
                                } => {
                                    visit_body_refs(
                                        new_body,
                                        new_symbol_spans.as_deref(),
                                        new_symbol_spans.is_some(),
                                        |r| {
                                            if r == sc.node_id {
                                                has_body_ref = true;
                                            }
                                        },
                                    );
                                }
                                GraphOp::ResolveSuperposition {
                                    unified_body,
                                    unified_symbol_spans,
                                    ..
                                } => {
                                    visit_body_refs(
                                        unified_body,
                                        unified_symbol_spans.as_deref(),
                                        unified_symbol_spans.is_some(),
                                        |r| {
                                            if r == sc.node_id {
                                                has_body_ref = true;
                                            }
                                        },
                                    );
                                }
                                _ => {}
                            }
                            op.target_node_id() == sc.node_id
                                || op.edges().iter().any(|e| e.to == sc.node_id)
                                || has_body_ref
                        });
                        if touches_conflict_node {
                            held_ids.insert(p.id.clone());
                            matched_specific = true;
                        }
                    }
                    if !matched_specific {
                        for pid in &sc.patch_ids {
                            held_ids.insert(pid.clone());
                        }
                    }
                }
                if held_ids.len() == prev_held_len {
                    break;
                }
            }

            if let Some((clean_subset, clean_res)) = valid_partial {
                let held_subset: Vec<CausalPatch> = comp
                    .iter()
                    .filter(|p| held_ids.contains(&p.id))
                    .cloned()
                    .collect();
                let ver = verifier.map(|v| {
                    let targeted_witnesses =
                        self.select_witnesses_for_patches(&clean_res.graph, &clean_subset);
                    v(self, &clean_res.graph, &targeted_witnesses, &clean_subset)
                });
                if ver.as_ref().is_none_or(|v| v.ok) {
                    self.graph = clean_res.graph;
                    let advanced_subset_ids: Vec<PatchId> =
                        clean_subset.iter().map(|p| p.id.clone()).collect();
                    let held_subset_ids: Vec<PatchId> =
                        held_subset.iter().map(|p| p.id.clone()).collect();
                    for p in clean_subset {
                        self.dag.record_committed(&p);
                        for op in &p.mutates {
                            self.last_writer_by_node
                                .insert(op.target_node_id().to_string(), p.clone());
                        }
                        self.apply_patch_witnesses(&p);
                        advanced_all.push(p.id.clone());
                        self.landed_patches.push(p);
                    }
                    still_pending.extend(held_subset);
                    next_causal_conflicts.extend(res.causal_conflicts.clone());
                    component_reports.push(ComponentReport {
                        patch_ids: comp_ids,
                        outcome: ComponentOutcome::PartialAdvanced,
                        advanced_patch_ids: advanced_subset_ids,
                        held_patch_ids: held_subset_ids,
                        superpositions: vec![],
                        causal_conflicts: res.causal_conflicts,
                        structural_conflicts: vec![],
                        verification: ver,
                        notes: vec![
                            "Clean patches advanced after revalidation; conflicted patches held"
                                .to_string(),
                        ],
                    });
                    return;
                }
            }

            next_causal_conflicts.extend(res.causal_conflicts.clone());
            still_pending.extend(comp);
            component_reports.push(ComponentReport {
                patch_ids: comp_ids.clone(),
                outcome: ComponentOutcome::CausalConflict,
                advanced_patch_ids: vec![],
                held_patch_ids: comp_ids,
                superpositions: vec![],
                causal_conflicts: res.causal_conflicts,
                structural_conflicts: vec![],
                verification: None,
                notes: vec!["Held due to causal assumption conflict".to_string()],
            });
            return;
        }

        let ver = verifier.map(|v| {
            let targeted_witnesses = self.select_witnesses_for_patches(&res.graph, &comp);
            v(self, &res.graph, &targeted_witnesses, &comp)
        });
        if let Some(ref vr) = ver {
            if !vr.ok {
                still_pending.extend(comp);
                component_reports.push(ComponentReport {
                    patch_ids: comp_ids.clone(),
                    outcome: ComponentOutcome::VerificationFailed,
                    advanced_patch_ids: vec![],
                    held_patch_ids: comp_ids,
                    superpositions: vec![],
                    causal_conflicts: vec![],
                    structural_conflicts: vec![],
                    verification: ver,
                    notes: vec!["Held: typecheck or behavioral witness failed".to_string()],
                });
                return;
            }
        }

        self.graph = res.graph;
        for p in comp {
            self.dag.record_committed(&p);
            for op in &p.mutates {
                self.last_writer_by_node
                    .insert(op.target_node_id().to_string(), p.clone());
            }
            self.apply_patch_witnesses(&p);
            advanced_all.push(p.id.clone());
            self.landed_patches.push(p);
        }
        component_reports.push(ComponentReport {
            patch_ids: comp_ids.clone(),
            outcome: ComponentOutcome::Advanced,
            advanced_patch_ids: comp_ids,
            held_patch_ids: vec![],
            superpositions: vec![],
            causal_conflicts: vec![],
            structural_conflicts: vec![],
            verification: ver,
            notes: vec!["Collapsed cleanly into Frontier".to_string()],
        });
    }
}
