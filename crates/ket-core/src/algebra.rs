use crate::graph::{extract_template_refs, SemanticGraph};
use crate::types::{
    CausalConflict, CausalPatch, GraphOp, NodeId, PairRelation, PatchId, StructuralConflict,
    StructuralConflictKind, SuperpositionNode, SuperpositionVariant,
};
use std::collections::{BTreeMap, BTreeSet};

/// Exact implementation of `KetSpec.Algebra.classifyOpPair`:
/// Determines whether two `GraphOp`s commute, form an explicit typed Superposition (`A ⊕ B`),
/// or produce a hard `StructuralConflict`.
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
        (GraphOp::RemoveNode { .. }, GraphOp::RemoveNode { .. })
        | (
            GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. } | GraphOp::SetProjection { .. },
            GraphOp::MutateBody { .. }
            | GraphOp::ChangeContract { .. }
            | GraphOp::ResolveSuperposition { .. },
        )
        | (
            GraphOp::MutateBody { .. }
            | GraphOp::ChangeContract { .. }
            | GraphOp::ResolveSuperposition { .. },
            GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. } | GraphOp::SetProjection { .. },
        )
        | (GraphOp::RenameSymbol { .. }, GraphOp::MoveNode { .. })
        | (GraphOp::RenameSymbol { .. }, GraphOp::SetProjection { .. })
        | (GraphOp::SetProjection { .. }, GraphOp::RenameSymbol { .. })
        | (GraphOp::MoveNode { .. }, GraphOp::RenameSymbol { .. }) => PairRelation::Commutes,
        (GraphOp::AddNode { .. } | GraphOp::RemoveNode { .. } | GraphOp::SetProjection { .. }, _)
        | (_, GraphOp::AddNode { .. } | GraphOp::RemoveNode { .. } | GraphOp::SetProjection { .. }) => {
            PairRelation::StructuralConflict
        }
        (GraphOp::RenameSymbol { new_name: a, .. }, GraphOp::RenameSymbol { new_name: b, .. })
        | (
            GraphOp::MoveNode {
                target_module: a, ..
            },
            GraphOp::MoveNode {
                target_module: b, ..
            },
        ) => {
            if a == b {
                PairRelation::Commutes
            } else {
                PairRelation::StructuralConflict
            }
        }
        (
            GraphOp::MutateBody { .. }
            | GraphOp::ChangeContract { .. }
            | GraphOp::ResolveSuperposition { .. },
            GraphOp::MutateBody { .. }
            | GraphOp::ChangeContract { .. }
            | GraphOp::ResolveSuperposition { .. },
        ) => PairRelation::Superposition,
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

    let mut superseded_node_ops: BTreeSet<(PatchId, NodeId)> = BTreeSet::new();
    for p in patches {
        for op in &p.mutates {
            if let GraphOp::ResolveSuperposition {
                node_id,
                supersedes,
                ..
            } = op
            {
                for sid in supersedes {
                    superseded_node_ops.insert((sid.clone(), node_id.clone()));
                }
            }
        }
    }

    let mut indexed_ops: Vec<(&CausalPatch, &GraphOp)> = Vec::new();
    let mut active_patch_ids: BTreeSet<&str> = BTreeSet::new();
    for p in patches {
        let mut kept_any = false;
        for op in &p.mutates {
            let is_body_write = matches!(
                op,
                GraphOp::MutateBody { .. }
                    | GraphOp::ChangeContract { .. }
                    | GraphOp::ResolveSuperposition { .. }
            );
            if is_body_write
                && superseded_node_ops.contains(&(p.id.clone(), op.target_node_id().to_string()))
            {
                continue;
            }
            indexed_ops.push((p, op));
            kept_any = true;
        }
        if kept_any || p.mutates.is_empty() {
            active_patch_ids.insert(p.id.as_str());
        }
    }
    let active_patches: Vec<&CausalPatch> = patches
        .iter()
        .filter(|p| active_patch_ids.contains(p.id.as_str()))
        .collect();

    let mut superposed_nodes: BTreeSet<NodeId> = BTreeSet::new();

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

    let mut apply_phase = |filter: &dyn Fn(&GraphOp) -> bool| {
        for &(p, op) in &indexed_ops {
            if !filter(op) {
                continue;
            }
            if matches!(
                op,
                GraphOp::MutateBody { .. }
                    | GraphOp::ChangeContract { .. }
                    | GraphOp::ResolveSuperposition { .. }
            ) && superposed_nodes.contains(op.target_node_id())
            {
                continue;
            }
            if let Err(err) = graph.apply_op(op) {
                let kind = if matches!(op, GraphOp::AddNode { .. }) {
                    StructuralConflictKind::DuplicateName
                } else {
                    StructuralConflictKind::MissingNode
                };
                structural_conflicts.push(StructuralConflict {
                    kind,
                    node_id: op.target_node_id().to_string(),
                    patch_ids: vec![p.id.clone()],
                    reason: err,
                });
            }
        }
    };

    apply_phase(&|op| matches!(op, GraphOp::AddNode { .. }));
    apply_phase(&|op| matches!(op, GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. }));
    apply_phase(&|op| matches!(op, GraphOp::SetProjection { .. }));
    apply_phase(&|op| {
        matches!(
            op,
            GraphOp::MutateBody { .. }
                | GraphOp::ChangeContract { .. }
                | GraphOp::ResolveSuperposition { .. }
        )
    });
    apply_phase(&|op| matches!(op, GraphOp::RemoveNode { .. }));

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
                GraphOp::ResolveSuperposition {
                    unified_contract,
                    unified_body,
                    unified_edges,
                    ..
                } => {
                    variants.push(SuperpositionVariant {
                        patch_id: p.id.clone(),
                        author: p.author.clone(),
                        intent: p.intent.clone(),
                        base_frontier: Some(p.base_frontier.clone()),
                        contract: unified_contract.clone(),
                        body: unified_body.clone(),
                        edges: unified_edges.clone(),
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

    let mut deleted_ids: BTreeSet<&str> = BTreeSet::new();
    let mut modified_ids: BTreeSet<&str> = BTreeSet::new();
    for &(_, op) in &indexed_ops {
        match op {
            GraphOp::RemoveNode { node_id } => {
                deleted_ids.insert(node_id.as_str());
            }
            GraphOp::AddNode { node } => {
                modified_ids.insert(node.id.as_str());
            }
            GraphOp::MutateBody { node_id, .. }
            | GraphOp::ChangeContract { node_id, .. }
            | GraphOp::ResolveSuperposition { node_id, .. } => {
                modified_ids.insert(node_id.as_str());
            }
            _ => {}
        }
    }

    for deleted_id in &deleted_ids {
        for referrer_id in graph.incoming_referrers(deleted_id) {
            if let Some(ref_node) = graph.get_node(&referrer_id) {
                let has_template_ref = extract_template_refs(&ref_node.body)
                    .iter()
                    .any(|r| r == deleted_id);
                let has_edge_ref = ref_node.edges.iter().any(|e| {
                    e.to == *deleted_id
                        && !matches!(
                            e.kind,
                            crate::types::EdgeKind::EffectNet
                                | crate::types::EdgeKind::EffectDb
                                | crate::types::EdgeKind::EffectFs
                                | crate::types::EdgeKind::EffectEnv
                        )
                });
                if has_template_ref || has_edge_ref {
                    structural_conflicts.push(StructuralConflict {
                        kind: StructuralConflictKind::DanglingReference,
                        node_id: (*deleted_id).to_string(),
                        patch_ids: active_patches.iter().map(|p| p.id.clone()).collect(),
                        reason: format!("Node {} references deleted node {deleted_id}", ref_node.id),
                    });
                }
            }
        }
    }

    for mod_id in &modified_ids {
        if let Some(node) = graph.get_node(mod_id) {
            let mut dangling_targets: BTreeSet<String> = BTreeSet::new();
            for r in extract_template_refs(&node.body) {
                if !graph.nodes.contains_key(&r) {
                    dangling_targets.insert(r);
                }
            }
            for e in &node.edges {
                if matches!(
                    e.kind,
                    crate::types::EdgeKind::EffectNet
                        | crate::types::EdgeKind::EffectDb
                        | crate::types::EdgeKind::EffectFs
                        | crate::types::EdgeKind::EffectEnv
                ) {
                    continue;
                }
                if !graph.nodes.contains_key(&e.to) {
                    dangling_targets.insert(e.to.clone());
                }
            }
            for target in dangling_targets {
                structural_conflicts.push(StructuralConflict {
                    kind: StructuralConflictKind::DanglingReference,
                    node_id: target.clone(),
                    patch_ids: active_patches.iter().map(|p| p.id.clone()).collect(),
                    reason: format!("Node {} references deleted node {target}", node.id),
                });
            }
        }
    }

    let mut namespace_modules: BTreeSet<String> = BTreeSet::new();
    for &(_, op) in &indexed_ops {
        match op {
            GraphOp::AddNode { node } => {
                namespace_modules.insert(node.module.clone());
            }
            GraphOp::MoveNode { target_module, .. } => {
                namespace_modules.insert(target_module.clone());
            }
            GraphOp::RenameSymbol { node_id, .. } => {
                if let Some(n) = graph.get_node(node_id) {
                    namespace_modules.insert(n.module.clone());
                }
            }
            _ => {}
        }
    }

    for module in &namespace_modules {
        let mut by_lang_name: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for node in graph.get_nodes_by_module(module) {
            if matches!(
                node.kind,
                crate::types::NodeKind::Statement | crate::types::NodeKind::Asset
            ) {
                continue;
            }
            by_lang_name
                .entry((node.language.as_str(), node.name.as_str()))
                .or_default()
                .push(node.id.as_str());
        }
        for ((_, name), ids) in by_lang_name {
            if ids.len() > 1 {
                structural_conflicts.push(StructuralConflict {
                    kind: StructuralConflictKind::DuplicateName,
                    node_id: ids[0].to_string(),
                    patch_ids: active_patches.iter().map(|p| p.id.clone()).collect(),
                    reason: format!(
                        "Duplicate symbol {module}::{name} across nodes {}",
                        ids.join(", ")
                    ),
                });
            }
        }
    }

    let mut writers_by_node: BTreeMap<NodeId, Vec<PatchId>> = BTreeMap::new();
    for &(p, op) in &indexed_ops {
        writers_by_node
            .entry(op.target_node_id().to_string())
            .or_default()
            .push(p.id.clone());
    }

    for &p in &active_patches {
        let own_targets: BTreeSet<&str> = p.mutates.iter().map(GraphOp::target_node_id).collect();
        for assumption in &p.assumes {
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
