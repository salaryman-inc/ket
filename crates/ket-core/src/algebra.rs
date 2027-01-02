use crate::graph::{visit_body_refs, visit_node_refs, SemanticGraph};
use crate::types::{
    CausalConflict, CausalPatch, Edge, EdgeKind, GraphOp, PairRelation, PatchId,
    StructuralConflict, StructuralConflictKind, SuperpositionNode, SuperpositionVariant,
    SymbolSpanRef,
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
        (
            GraphOp::AddNode { .. } | GraphOp::RemoveNode { .. } | GraphOp::SetProjection { .. },
            _,
        )
        | (
            _,
            GraphOp::AddNode { .. } | GraphOp::RemoveNode { .. } | GraphOp::SetProjection { .. },
        ) => PairRelation::StructuralConflict,
        (GraphOp::RenameSymbol { new_name: a, .. }, GraphOp::RenameSymbol { new_name: b, .. }) => {
            if a == b {
                PairRelation::Commutes
            } else {
                PairRelation::StructuralConflict
            }
        }
        (
            GraphOp::MoveNode {
                target_module: a,
                target_file_path: fp_a,
                ..
            },
            GraphOp::MoveNode {
                target_module: b,
                target_file_path: fp_b,
                ..
            },
        ) => {
            if a == b && fp_a == fp_b {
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

const fn is_effect_edge(kind: &EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::EffectNet | EdgeKind::EffectDb | EdgeKind::EffectFs | EdgeKind::EffectEnv
    )
}

pub(crate) fn has_dangling_target(
    graph: &SemanticGraph,
    body: &str,
    spans: Option<&[SymbolSpanRef]>,
    span_indexed: bool,
    edges: &[Edge],
) -> bool {
    let mut dangling = false;
    visit_body_refs(body, spans, span_indexed, |r| {
        if !dangling && !graph.nodes.contains_key(r) {
            dangling = true;
        }
    });
    if dangling {
        return true;
    }
    for e in edges {
        if !is_effect_edge(&e.kind) && !graph.nodes.contains_key(&e.to) {
            return true;
        }
    }
    false
}

fn try_commute_secret_env_mutations(
    base_node: &crate::types::SemanticNode,
    ops: &[&GraphOp],
) -> Option<crate::secrets::SecretMetadata> {
    if !base_node.kind.is_secret() || ops.len() < 2 {
        return None;
    }
    let base_meta = base_node.secret_metadata.as_ref()?;
    let mut merged = base_meta.clone();
    let mut touched_envs: BTreeSet<String> = BTreeSet::new();

    for op in ops {
        let GraphOp::MutateBody { new_body, .. } = op else {
            return None;
        };
        let next_meta = serde_json::from_str::<crate::secrets::SecretMetadata>(new_body).ok()?;
        if !next_meta.same_public_schema(base_meta) {
            return None;
        }
        let mut all_envs: BTreeSet<&str> = BTreeSet::new();
        for env in base_meta.encrypted_values.keys() {
            all_envs.insert(env.as_str());
        }
        for env in next_meta.encrypted_values.keys() {
            all_envs.insert(env.as_str());
        }
        for env in all_envs {
            let old_val = base_meta.encrypted_values.get(env);
            let new_val = next_meta.encrypted_values.get(env);
            if old_val != new_val {
                if !touched_envs.insert(env.to_string()) {
                    return None;
                }
                match new_val {
                    Some(v) => {
                        merged.encrypted_values.insert(env.to_string(), v.clone());
                    }
                    None => {
                        merged.encrypted_values.remove(env);
                    }
                }
            }
        }
    }
    Some(*merged)
}

/// Apply a set of concurrent `CausalPatch`es cleanly onto `base`:
/// - Commuting ops compose order-independently (metadata before/alongside body mutations).
/// - Concurrent `MutateBody`/`ChangeContract` on the same node form an explicit `A ⊕ B` `SuperpositionNode`.
/// - Broken `Assumption`s (including cross-language `tauri_command` IPC contracts!) surface as `CausalConflict`s.
pub fn apply_patch_set(base: &SemanticGraph, patches: &[CausalPatch]) -> ApplyPatchSetResult {
    apply_patch_set_with_mode(base, patches, true)
}

/// Evaluate conflicts for `patches` onto `base` without recomputing Merkle trie hashes.
pub(crate) fn apply_patch_set_conflicts_only(
    base: &SemanticGraph,
    patches: &[CausalPatch],
) -> ApplyPatchSetResult {
    apply_patch_set_with_mode(base, patches, false)
}

fn apply_patch_set_with_mode(
    base: &SemanticGraph,
    patches: &[CausalPatch],
    compute_merkle: bool,
) -> ApplyPatchSetResult {
    if let Some(patch) = patches
        .iter()
        .find(|p| p.intent.starts_with(crate::schema_change::PREFIX))
    {
        let mut staged = base.clone();
        let mut normalized = patch.clone();
        let result = crate::schema_change::Receipt::read(patch).and_then(|receipt| {
            if patches.len() != 1 {
                return Err("migration needs an isolated transaction".into());
            }
            receipt.prepare(&mut staged, &mut normalized)?;
            let mut result = apply_operations(&staged, &[normalized], compute_merkle);
            if !result.structural_conflicts.is_empty()
                || !result.causal_conflicts.is_empty()
                || !result.superpositions.is_empty()
            {
                result.graph = base.clone();
                return Ok(result);
            }
            for (id, digest) in receipt.before {
                if result.graph.get_node(&id).is_none() {
                    result.graph.reserve_migration_id(&id, &digest);
                }
            }
            Ok(result)
        });
        return result.unwrap_or_else(|reason| ApplyPatchSetResult {
            graph: base.clone(),
            superpositions: vec![],
            causal_conflicts: vec![],
            structural_conflicts: vec![StructuralConflict {
                kind: StructuralConflictKind::DeleteVsModify,
                node_id: "ket.plugins".into(),
                patch_ids: vec![patch.id.clone()],
                reason: format!("Migration conflict: {reason}"),
            }],
        });
    }
    apply_operations(base, patches, compute_merkle)
}

fn apply_operations(
    base: &SemanticGraph,
    patches: &[CausalPatch],
    compute_merkle: bool,
) -> ApplyPatchSetResult {
    let mut structural_conflicts = Vec::new();
    let mut superpositions = Vec::new();
    let mut causal_conflicts = Vec::new();

    if patches.is_empty() {
        return ApplyPatchSetResult {
            graph: base.clone(),
            superpositions,
            causal_conflicts,
            structural_conflicts,
        };
    }

    let has_resolve = patches.iter().any(|p| {
        p.mutates
            .iter()
            .any(|op| matches!(op, GraphOp::ResolveSuperposition { .. }))
    });
    let mut superseded_node_ops: BTreeSet<(&str, &str)> = BTreeSet::new();
    if has_resolve {
        for p in patches {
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
    }

    let mut indexed_ops: Vec<(&CausalPatch, &GraphOp)> = Vec::with_capacity(patches.len());
    let mut active_patches: Vec<&CausalPatch> = Vec::new();
    let mut all_patches_active = true;
    let mut has_add = false;
    let mut has_rename_or_move = false;
    let mut has_set_proj = false;
    let mut has_body_write = false;
    let mut has_remove = false;
    let mut has_assumes = false;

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
                && !superseded_node_ops.is_empty()
                && superseded_node_ops.contains(&(p.id.as_str(), op.target_node_id()))
            {
                continue;
            }
            match op {
                GraphOp::AddNode { .. } => has_add = true,
                GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. } => {
                    has_rename_or_move = true;
                }
                GraphOp::SetProjection { .. } => has_set_proj = true,
                GraphOp::MutateBody { .. }
                | GraphOp::ChangeContract { .. }
                | GraphOp::ResolveSuperposition { .. } => has_body_write = true,
                GraphOp::RemoveNode { .. } => has_remove = true,
            }
            indexed_ops.push((p, op));
            kept_any = true;
        }
        if kept_any || p.mutates.is_empty() {
            if !p.assumes.is_empty() {
                has_assumes = true;
            }
            if !all_patches_active {
                active_patches.push(p);
            }
        } else if all_patches_active {
            all_patches_active = false;
            active_patches.reserve(patches.len());
            for prev in patches {
                if std::ptr::eq(prev, p) {
                    break;
                }
                active_patches.push(prev);
            }
        }
    }

    if has_remove {
        base.warm_reverse_edges();
    }
    let mut graph = base.clone();

    let collect_active_patch_ids = || -> Vec<PatchId> {
        if all_patches_active {
            patches.iter().map(|p| p.id.clone()).collect()
        } else {
            active_patches.iter().map(|p| p.id.clone()).collect()
        }
    };

    let mut superposed_nodes: BTreeSet<&str> = BTreeSet::new();
    let mut has_duplicate_target = false;

    for i in 0..indexed_ops.len() {
        for j in (i + 1)..indexed_ops.len() {
            let (p1, op1) = indexed_ops[i];
            let (p2, op2) = indexed_ops[j];
            if op1.target_node_id() == op2.target_node_id() {
                has_duplicate_target = true;
            }
            if p1.id == p2.id {
                continue;
            }
            match classify_op_pair(op1, op2) {
                PairRelation::Commutes => {}
                PairRelation::Superposition => {
                    superposed_nodes.insert(op1.target_node_id());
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

    let mut commuted_secret_merges: BTreeMap<&str, crate::secrets::SecretMetadata> =
        BTreeMap::new();
    let superposed_candidates: Vec<&str> = superposed_nodes.iter().copied().collect();
    for node_id in superposed_candidates {
        if let Some(base_node) = graph.get_node(node_id) {
            if base_node.kind.is_secret() {
                let ops_for_node: Vec<&GraphOp> = indexed_ops
                    .iter()
                    .filter(|(_, op)| {
                        op.target_node_id() == node_id
                            && matches!(
                                op,
                                GraphOp::MutateBody { .. }
                                    | GraphOp::ChangeContract { .. }
                                    | GraphOp::ResolveSuperposition { .. }
                            )
                    })
                    .map(|(_, op)| *op)
                    .collect();
                if let Some(merged_meta) =
                    try_commute_secret_env_mutations(base_node, &ops_for_node)
                {
                    superposed_nodes.remove(node_id);
                    commuted_secret_merges.insert(node_id, merged_meta);
                }
            }
        }
    }

    let defer_merkle = !compute_merkle || indexed_ops.len() > 1;
    if indexed_ops.len() == 1 && superposed_nodes.is_empty() {
        let (p, op) = indexed_ops[0];
        let single_defer = !compute_merkle && !matches!(op, GraphOp::RemoveNode { .. });
        if let Err(err) = graph.apply_op_with_mode(op, single_defer) {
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
    } else {
        {
            let mut apply_phase = |defer: bool, filter: &dyn Fn(&GraphOp) -> bool| {
                for &(p, op) in &indexed_ops {
                    if !filter(op) {
                        continue;
                    }
                    if !superposed_nodes.is_empty()
                        && matches!(
                            op,
                            GraphOp::MutateBody { .. }
                                | GraphOp::ChangeContract { .. }
                                | GraphOp::ResolveSuperposition { .. }
                        )
                        && superposed_nodes.contains(op.target_node_id())
                    {
                        continue;
                    }
                    if !commuted_secret_merges.is_empty()
                        && matches!(op, GraphOp::MutateBody { .. })
                        && commuted_secret_merges.contains_key(op.target_node_id())
                    {
                        continue;
                    }
                    if let Err(err) = graph.apply_op_with_mode(op, defer) {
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

            if has_add {
                apply_phase(defer_merkle, &|op| matches!(op, GraphOp::AddNode { .. }));
            }
            if has_rename_or_move {
                apply_phase(defer_merkle, &|op| {
                    matches!(op, GraphOp::RenameSymbol { .. } | GraphOp::MoveNode { .. })
                });
            }
            if has_set_proj {
                apply_phase(defer_merkle, &|op| {
                    matches!(op, GraphOp::SetProjection { .. })
                });
            }
            if has_body_write {
                apply_phase(defer_merkle, &|op| {
                    matches!(
                        op,
                        GraphOp::MutateBody { .. }
                            | GraphOp::ChangeContract { .. }
                            | GraphOp::ResolveSuperposition { .. }
                    )
                });
                for (node_id, merged_meta) in &commuted_secret_merges {
                    if let Ok(new_body) = merged_meta.canonical_body() {
                        let op = GraphOp::MutateBody {
                            node_id: (*node_id).to_string(),
                            new_body,
                            new_edges: vec![],
                            new_symbol_spans: Some(vec![]),
                            new_blob_ref: None,
                        };
                        let _ = graph.apply_op_with_mode(&op, defer_merkle);
                    }
                }
            }
        }
        if defer_merkle && (compute_merkle || has_remove) {
            graph.rehash_dirty();
        }
        if has_remove {
            for &(p, op) in &indexed_ops {
                if !matches!(op, GraphOp::RemoveNode { .. }) {
                    continue;
                }
                if let Err(err) = graph.apply_op_with_mode(op, false) {
                    structural_conflicts.push(StructuralConflict {
                        kind: StructuralConflictKind::MissingNode,
                        node_id: op.target_node_id().to_string(),
                        patch_ids: vec![p.id.clone()],
                        reason: err,
                    });
                }
            }
        }
    }

    for &node_id in &superposed_nodes {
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
                    new_symbol_spans,
                    new_blob_ref,
                    ..
                } => {
                    variants.push(SuperpositionVariant {
                        goal_id: p.goal_id.clone(),
                        session_id: p.session_id().map(str::to_owned),
                        metadata: p.metadata.clone(),
                        patch_id: p.id.clone(),
                        author: p.author.clone(),
                        intent: p.intent.clone(),
                        base_frontier: Some(p.base_frontier.clone()),
                        contract: base_node.contract.clone(),
                        body: new_body.clone(),
                        edges: new_edges.clone(),
                        witnesses: p.witnesses.clone(),
                        symbol_spans: new_symbol_spans.clone(),
                        blob_ref: new_blob_ref.clone(),
                    });
                }
                GraphOp::ChangeContract {
                    new_contract,
                    new_body,
                    new_edges,
                    new_symbol_spans,
                    new_blob_ref,
                    ..
                } => {
                    variants.push(SuperpositionVariant {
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
                    });
                }
                GraphOp::ResolveSuperposition {
                    unified_contract,
                    unified_body,
                    unified_edges,
                    unified_symbol_spans,
                    unified_blob_ref,
                    ..
                } => {
                    variants.push(SuperpositionVariant {
                        goal_id: p.goal_id.clone(),
                        session_id: p.session_id().map(str::to_owned),
                        metadata: p.metadata.clone(),
                        patch_id: p.id.clone(),
                        author: p.author.clone(),
                        intent: p.intent.clone(),
                        base_frontier: Some(p.base_frontier.clone()),
                        contract: unified_contract.clone(),
                        body: unified_body.clone(),
                        edges: unified_edges.clone(),
                        witnesses: p.witnesses.clone(),
                        symbol_spans: unified_symbol_spans.clone(),
                        blob_ref: unified_blob_ref.clone(),
                    });
                }
                _ => {}
            }
        }
        if variants.len() >= 2 {
            superpositions.push(SuperpositionNode {
                resolution: None,
                node_id: node_id.to_string(),
                base: base_node,
                variants,
            });
        }
    }

    if has_remove {
        let mut deleted_ids: BTreeSet<&str> = BTreeSet::new();
        for &(_, op) in &indexed_ops {
            if let GraphOp::RemoveNode { node_id } = op {
                deleted_ids.insert(node_id.as_str());
            }
        }
        for deleted_id in &deleted_ids {
            for referrer_id in graph.incoming_referrers(deleted_id) {
                if let Some(ref_node) = graph.get_node(&referrer_id) {
                    let mut has_body_ref = false;
                    visit_node_refs(ref_node, |r| {
                        if r == *deleted_id {
                            has_body_ref = true;
                        }
                    });
                    let has_edge_ref = ref_node
                        .edges
                        .iter()
                        .any(|e| e.to == *deleted_id && !is_effect_edge(&e.kind));
                    if has_body_ref || has_edge_ref {
                        structural_conflicts.push(StructuralConflict {
                            kind: StructuralConflictKind::DanglingReference,
                            node_id: (*deleted_id).to_string(),
                            patch_ids: collect_active_patch_ids(),
                            reason: format!(
                                "Node {} references deleted node {deleted_id}",
                                ref_node.id
                            ),
                        });
                    }
                }
            }
        }
    }

    if has_add || has_body_write {
        let mut needs_full_dangling_scan = has_duplicate_target
            || !superposed_nodes.is_empty()
            || !structural_conflicts.is_empty();
        if !needs_full_dangling_scan {
            for &(_, op) in &indexed_ops {
                let target_and_refs = match op {
                    GraphOp::AddNode { node } => Some((
                        node.body.as_str(),
                        Some(node.symbol_spans.as_slice()),
                        node.span_indexed,
                        node.edges.as_slice(),
                    )),
                    GraphOp::MutateBody {
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        ..
                    }
                    | GraphOp::ChangeContract {
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        ..
                    } => Some((
                        new_body.as_str(),
                        new_symbol_spans.as_deref(),
                        new_symbol_spans.is_some(),
                        new_edges.as_slice(),
                    )),
                    GraphOp::ResolveSuperposition {
                        unified_body,
                        unified_edges,
                        unified_symbol_spans,
                        ..
                    } => Some((
                        unified_body.as_str(),
                        unified_symbol_spans.as_deref(),
                        unified_symbol_spans.is_some(),
                        unified_edges.as_slice(),
                    )),
                    _ => None,
                };
                if let Some((body, spans, span_indexed, edges)) = target_and_refs {
                    if has_dangling_target(&graph, body, spans, span_indexed, edges) {
                        needs_full_dangling_scan = true;
                        break;
                    }
                }
            }
        }
        if needs_full_dangling_scan {
            let mut modified_ids: BTreeSet<&str> = BTreeSet::new();
            for &(_, op) in &indexed_ops {
                match op {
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
            for mod_id in &modified_ids {
                if let Some(node) = graph.get_node(mod_id) {
                    let mut dangling_targets: BTreeSet<String> = BTreeSet::new();
                    visit_node_refs(node, |r| {
                        if !graph.nodes.contains_key(r) {
                            dangling_targets.insert(r.to_string());
                        }
                    });
                    for e in &node.edges {
                        if is_effect_edge(&e.kind) {
                            continue;
                        }
                        if !graph.nodes.contains_key(e.to.as_str()) {
                            dangling_targets.insert(e.to.as_str().to_owned());
                        }
                    }
                    for target in dangling_targets {
                        structural_conflicts.push(StructuralConflict {
                            kind: StructuralConflictKind::DanglingReference,
                            node_id: target.clone(),
                            patch_ids: collect_active_patch_ids(),
                            reason: format!("Node {} references deleted node {target}", node.id),
                        });
                    }
                }
            }
        }
    }

    if has_add || has_rename_or_move {
        let mut namespace_modules: BTreeSet<String> = BTreeSet::new();
        for &(_, op) in &indexed_ops {
            match op {
                GraphOp::AddNode { node } => {
                    namespace_modules.insert(node.module.as_str().to_owned());
                }
                GraphOp::MoveNode { target_module, .. } => {
                    namespace_modules.insert(target_module.clone());
                }
                GraphOp::RenameSymbol { node_id, .. } => {
                    if let Some(n) = graph.get_node(node_id) {
                        namespace_modules.insert(n.module.as_str().to_owned());
                    }
                }
                _ => {}
            }
        }

        for module in &namespace_modules {
            let mut by_lang_name = BTreeMap::<(&str, &str), Vec<(&str, Option<&str>)>>::new();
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
                    .push((node.id.as_str(), node.file_path.as_deref()));
            }
            for ((_, name), entries) in by_lang_name {
                if entries.len() <= 1 {
                    continue;
                }
                let mut explicit: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
                let mut pathless: Vec<&str> = Vec::new();
                for (id, fp) in entries {
                    if let Some(path) = fp {
                        explicit.entry(path).or_default().push(id);
                    } else {
                        pathless.push(id);
                    }
                }
                let mut conflict_groups: Vec<Vec<&str>> = Vec::new();
                if explicit.len() == 1 && !pathless.is_empty() {
                    let mut combined = explicit.into_values().next().unwrap_or_default();
                    combined.extend(pathless);
                    if combined.len() > 1 {
                        conflict_groups.push(combined);
                    }
                } else {
                    for ids in explicit.into_values() {
                        if ids.len() > 1 {
                            conflict_groups.push(ids);
                        }
                    }
                    if pathless.len() > 1 {
                        conflict_groups.push(pathless);
                    }
                }
                for ids in conflict_groups {
                    structural_conflicts.push(StructuralConflict {
                        kind: StructuralConflictKind::DuplicateName,
                        node_id: ids[0].to_string(),
                        patch_ids: collect_active_patch_ids(),
                        reason: format!(
                            "Duplicate symbol {module}::{name} across nodes {}",
                            ids.join(", ")
                        ),
                    });
                }
            }
        }
    }

    if has_assumes {
        let mut writers_by_node: Option<BTreeMap<&str, Vec<&str>>> = None;
        let check_iter_len = if all_patches_active {
            patches.len()
        } else {
            active_patches.len()
        };
        for i in 0..check_iter_len {
            let p = if all_patches_active {
                &patches[i]
            } else {
                active_patches[i]
            };
            if p.assumes.is_empty() {
                continue;
            }
            let own_targets: BTreeSet<&str> =
                p.mutates.iter().map(GraphOp::target_node_id).collect();
            for assumption in &p.assumes {
                if let crate::types::Assumption::Contract { node_id, .. }
                | crate::types::Assumption::BehaviorTag { node_id, .. } = assumption
                {
                    if own_targets.contains(node_id.as_str()) {
                        continue;
                    }
                }
                if let Err((reason, old_reality, new_reality)) = graph.check_assumption(assumption)
                {
                    let caused_by = match assumption {
                        crate::types::Assumption::Contract { node_id, .. }
                        | crate::types::Assumption::BehaviorTag { node_id, .. } => {
                            let writers = writers_by_node.get_or_insert_with(|| {
                                let mut map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
                                for &(wp, wop) in &indexed_ops {
                                    map.entry(wop.target_node_id())
                                        .or_default()
                                        .push(wp.id.as_str());
                                }
                                map
                            });
                            writers.get(node_id.as_str()).map_or_default(|ids| {
                                ids.iter()
                                    .filter(|&&pid| pid != p.id.as_str())
                                    .map(|&pid| pid.to_string())
                                    .collect()
                            })
                        }
                        crate::types::Assumption::Query { .. } => {
                            if all_patches_active {
                                patches
                                    .iter()
                                    .filter(|other| other.id != p.id)
                                    .map(|other| other.id.clone())
                                    .collect()
                            } else {
                                active_patches
                                    .iter()
                                    .filter(|other| other.id != p.id)
                                    .map(|other| other.id.clone())
                                    .collect()
                            }
                        }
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
    }

    ApplyPatchSetResult {
        graph,
        superpositions,
        causal_conflicts,
        structural_conflicts,
    }
}
