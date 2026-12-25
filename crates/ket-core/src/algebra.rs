use crate::graph::{extract_template_refs, SemanticGraph};
use crate::types::{
    CausalConflict, CausalPatch, GraphOp, NodeId, PairRelation, PatchId, StructuralConflict,
    StructuralConflictKind, SuperpositionNode, SuperpositionVariant,
};
use std::collections::{BTreeMap, BTreeSet};

/// Exact implementation of `KetSpec.Algebra.classifyOpPair`:
/// Determines whether two GraphOps commute, form an explicit typed Superposition (`A ⊕ B`),
/// or produce a hard StructuralConflict.
pub fn classify_op_pair(op1: &GraphOp, op2: &GraphOp) -> PairRelation {
    let t1 = op1.target_node_id();
    let t2 = op2.target_node_id();

    if t1 != t2 {
        if let (GraphOp::AddNode { node: n1 }, GraphOp::AddNode { node: n2 }) = (op1, op2) {
            if n1.module == n2.module && n1.name == n2.name {
                return PairRelation::StructuralConflict;
            }
        }
        return PairRelation::Commutes;
    }

    match (op1, op2) {
        (GraphOp::AddNode { .. }, _) | (_, GraphOp::AddNode { .. }) => {
            PairRelation::StructuralConflict
        }
        (GraphOp::RemoveNode { .. }, GraphOp::RemoveNode { .. }) => PairRelation::Commutes,
        (GraphOp::RemoveNode { .. }, _) | (_, GraphOp::RemoveNode { .. }) => {
            PairRelation::StructuralConflict
        }
        (GraphOp::RenameSymbol { new_name: a, .. }, GraphOp::RenameSymbol { new_name: b, .. }) => {
            if a == b {
                PairRelation::Commutes
            } else {
                PairRelation::StructuralConflict
            }
        }
        (GraphOp::MoveNode { target_module: a, .. }, GraphOp::MoveNode { target_module: b, .. }) => {
            if a == b {
                PairRelation::Commutes
            } else {
                PairRelation::StructuralConflict
            }
        }
        (
            GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. },
            GraphOp::MutateBody { .. } | GraphOp::ChangeContract { .. },
        )
        | (
            GraphOp::MutateBody { .. } | GraphOp::ChangeContract { .. },
            GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. },
        )
        | (GraphOp::RenameSymbol { .. }, GraphOp::MoveNode { .. })
        | (GraphOp::MoveNode { .. }, GraphOp::RenameSymbol { .. }) => PairRelation::Commutes,

        (
            GraphOp::MutateBody { .. } | GraphOp::ChangeContract { .. },
            GraphOp::MutateBody { .. } | GraphOp::ChangeContract { .. },
        ) => PairRelation::Superposition,
        (GraphOp::ResolveSuperposition { .. }, _) | (_, GraphOp::ResolveSuperposition { .. }) => {
            PairRelation::Commutes
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApplyPatchSetResult {
    pub graph: SemanticGraph,
    pub superpositions: Vec<SuperpositionNode>,
    pub causal_conflicts: Vec<CausalConflict>,
    pub structural_conflicts: Vec<StructuralConflict>,
}

/// Apply a set of concurrent `CausalPatch`es cleanly onto `base`:
/// - Commuting ops compose order-independently (metadata before/alongside body mutations).
/// - Concurrent `MutateBody`/`ChangeContract` on the same node form an explicit `A ⊕ B` `SuperpositionNode`.
/// - Broken `Assumption`s (including cross-language `tauri_command` IPC contracts!) surface as `CausalConflict`s.
pub fn apply_patch_set(base: &SemanticGraph, patches: &[CausalPatch]) -> ApplyPatchSetResult {
    let mut graph = base.clone();
    let mut structural_conflicts = Vec::new();
    let mut superpositions = Vec::new();
    let mut causal_conflicts = Vec::new();

    // Filter out patches superseded by a ResolveSuperposition op in this batch
    let mut superseded_ids: BTreeSet<PatchId> = BTreeSet::new();
    for p in patches {
        for op in &p.mutates {
            if let GraphOp::ResolveSuperposition { supersedes, .. } = op {
                for sid in supersedes {
                    superseded_ids.insert(sid.clone());
                }
            }
        }
    }
    let active_patches: Vec<&CausalPatch> = patches
        .iter()
        .filter(|p| !superseded_ids.contains(&p.id))
        .collect();

    // Index all (patch, op) pairs
    let mut indexed_ops: Vec<(&CausalPatch, &GraphOp)> = Vec::new();
    for &p in &active_patches {
        for op in &p.mutates {
            indexed_ops.push((p, op));
        }
    }

    // Track nodes in superposition
    let mut superposed_nodes: BTreeSet<NodeId> = BTreeSet::new();

    // 1. Pairwise op classification across distinct patches
    for i in 0..indexed_ops.len() {
        for j in (i + 1)..indexed_ops.len() {
            let (p1, op1) = indexed_ops[i];
            let (p2, op2) = indexed_ops[j];
            if p1.id == p2.id {
                continue;
            }
            match classify_op_pair(op1, op2) {
                PairRelation::Commutes => {}
                PairRelation::Superposition => {
                    superposed_nodes.insert(op1.target_node_id().to_string());
                }
                PairRelation::StructuralConflict => {
                    let kind = match (op1, op2) {
                        (GraphOp::AddNode { .. }, GraphOp::AddNode { .. }) => {
                            StructuralConflictKind::DuplicateName
                        }
                        (GraphOp::RenameSymbol { .. }, GraphOp::RenameSymbol { .. }) => {
                            StructuralConflictKind::ConcurrentRename
                        }
                        (GraphOp::MoveNode { .. }, GraphOp::MoveNode { .. }) => {
                            StructuralConflictKind::ConcurrentMove
                        }
                        (GraphOp::RemoveNode { .. }, _) | (_, GraphOp::RemoveNode { .. }) => {
                            StructuralConflictKind::DeleteVsModify
                        }
                        _ => StructuralConflictKind::DuplicateName,
                    };
                    structural_conflicts.push(StructuralConflict {
                        kind,
                        node_id: op1.target_node_id().to_string(),
                        patch_ids: vec![p1.id.clone(), p2.id.clone()],
                        reason: format!(
                            "Structural conflict between {} and {} on {}",
                            p1.id,
                            p2.id,
                            op1.target_node_id()
                        ),
                    });
                }
            }
        }
    }

    if !structural_conflicts.is_empty() {
        return ApplyPatchSetResult {
            graph,
            superpositions,
            causal_conflicts,
            structural_conflicts,
        };
    }

    // 2. Apply operations deterministically in canonical order:
    //    AddNode -> RenameSymbol/MoveNode -> non-superposed MutateBody/ChangeContract/Resolve -> RemoveNode
    let mut apply_phase = |filter: &dyn Fn(&GraphOp) -> bool| {
        for &(p, op) in &indexed_ops {
            if !filter(op) {
                continue;
            }
            if matches!(
                op,
                GraphOp::MutateBody { .. } | GraphOp::ChangeContract { .. }
            ) && superposed_nodes.contains(op.target_node_id())
            {
                continue;
            }
            if let Err(err) = graph.apply_op(op) {
                structural_conflicts.push(StructuralConflict {
                    kind: StructuralConflictKind::MissingNode,
                    node_id: op.target_node_id().to_string(),
                    patch_ids: vec![p.id.clone()],
                    reason: err,
                });
            }
        }
    };

    apply_phase(&|op| matches!(op, GraphOp::AddNode { .. }));
    apply_phase(&|op| matches!(op, GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. }));
    apply_phase(&|op| {
        matches!(
            op,
            GraphOp::MutateBody { .. }
                | GraphOp::ChangeContract { .. }
                | GraphOp::ResolveSuperposition { .. }
        )
    });
    apply_phase(&|op| matches!(op, GraphOp::RemoveNode { .. }));

    // 3. Build explicit typed SuperpositionNodes for every superposed node
    for node_id in &superposed_nodes {
        let Some(base_node) = graph.get_node(node_id).cloned() else {
            continue;
        };
        let mut variants = Vec::new();
        for &(p, op) in &indexed_ops {
            if op.target_node_id() != node_id {
                continue;
            }
            match op {
                GraphOp::MutateBody {
                    new_body,
                    new_edges,
                    ..
                } => {
                    variants.push(SuperpositionVariant {
                        patch_id: p.id.clone(),
                        author: p.author.clone(),
                        intent: p.intent.clone(),
                        base_frontier: Some(p.base_frontier.clone()),
                        contract: base_node.contract.clone(),
                        body: new_body.clone(),
                        edges: new_edges.clone(),
                        witnesses: p.witnesses.clone(),
                    });
                }
                GraphOp::ChangeContract {
                    new_contract,
                    new_body,
                    new_edges,
                    ..
                } => {
                    variants.push(SuperpositionVariant {
                        patch_id: p.id.clone(),
                        author: p.author.clone(),
                        intent: p.intent.clone(),
                        base_frontier: Some(p.base_frontier.clone()),
                        contract: new_contract.clone(),
                        body: new_body.clone(),
                        edges: new_edges.clone(),
                        witnesses: p.witnesses.clone(),
                    });
                }
                _ => {}
            }
        }
        if variants.len() >= 2 {
            superpositions.push(SuperpositionNode {
                node_id: node_id.clone(),
                base: base_node,
                variants,
            });
        }
    }

    // 4. Verify referential integrity (no dangling @{nodeId} refs after RemoveNode)
    for node in graph.nodes.values() {
        for r in extract_template_refs(&node.body) {
            if !graph.nodes.contains_key(&r) {
                structural_conflicts.push(StructuralConflict {
                    kind: StructuralConflictKind::DanglingReference,
                    node_id: r.clone(),
                    patch_ids: active_patches.iter().map(|p| p.id.clone()).collect(),
                    reason: format!("Node {} references deleted node {}", node.id, r),
                });
            }
        }
    }

    // 5. Verify causal assumptions of every active patch against the merged graph
    let mut writers_by_node: BTreeMap<NodeId, Vec<PatchId>> = BTreeMap::new();
    for &(p, op) in &indexed_ops {
        writers_by_node
            .entry(op.target_node_id().to_string())
            .or_default()
            .push(p.id.clone());
    }

    for &p in &active_patches {
        let own_targets: BTreeSet<&str> = p.mutates.iter().map(|o| o.target_node_id()).collect();
        for assumption in &p.assumes {
            // Skip self-modified nodes
            if let crate::types::Assumption::Contract { node_id, .. }
            | crate::types::Assumption::BehaviorTag { node_id, .. } = assumption
            {
                if own_targets.contains(node_id.as_str()) {
                    continue;
                }
            }
            if let Err((reason, old_reality, new_reality)) = graph.check_assumption(assumption) {
                let caused_by = match assumption {
                    crate::types::Assumption::Contract { node_id, .. }
                    | crate::types::Assumption::BehaviorTag { node_id, .. } => writers_by_node
                        .get(node_id)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|pid| pid != &p.id)
                        .collect(),
                    crate::types::Assumption::Query { .. } => active_patches
                        .iter()
                        .filter(|other| other.id != p.id)
                        .map(|other| other.id.clone())
                        .collect(),
                };
                causal_conflicts.push(CausalConflict {
                    patch_id: p.id.clone(),
                    caused_by_patch_ids: caused_by,
                    assumption: assumption.clone(),
                    reason,
                    old_reality,
                    new_reality,
                });
            }
        }
    }

    ApplyPatchSetResult {
        graph,
        superpositions,
        causal_conflicts,
        structural_conflicts,
    }
}
