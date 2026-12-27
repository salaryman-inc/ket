//! Canonical frontier materialization and deterministic polyglot relinking.

use crate::registry::{IncrementalRelinkReport, LanguageRegistry};
use ket_core::{apply_patch_set, CausalPatch, KetRepo, NodeId, SemanticGraph};
use std::collections::BTreeSet;

/// Collect the deterministic sorted set of node IDs touched by `patches`.
pub fn collect_touched_node_ids(patches: &[CausalPatch]) -> BTreeSet<NodeId> {
    let mut touched = BTreeSet::new();
    for patch in patches {
        for op in &patch.mutates {
            touched.insert(op.target_node_id().to_string());
        }
    }
    touched
}

/// Apply a committed frontier batch to `graph` and perform deterministic polyglot relinking.
pub fn replay_frontier_batch_on_graph(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    batch: &[CausalPatch],
) -> Result<(SemanticGraph, IncrementalRelinkReport), String> {
    if batch.is_empty() {
        return Ok((graph.clone(), IncrementalRelinkReport::default()));
    }
    let res = apply_patch_set(graph, batch);
    if !res.structural_conflicts.is_empty()
        || !res.superpositions.is_empty()
        || !res.causal_conflicts.is_empty()
    {
        let ids: Vec<&str> = batch.iter().map(|p| p.id.as_str()).collect();
        return Err(format!(
            "Failed to replay frontier batch [{}]: {} structural, {} superpositions, {} causal conflicts",
            ids.join(", "),
            res.structural_conflicts.len(),
            res.superpositions.len(),
            res.causal_conflicts.len()
        ));
    }
    let mut next_graph = res.graph;
    let touched = collect_touched_node_ids(batch);
    let relink = registry.relink_incremental(&mut next_graph, &touched)?;
    Ok((next_graph, relink))
}

/// Replay a committed frontier batch onto `repo` as a single frontier advance.
///
/// Updates the graph (including deterministic polyglot relinking), causal DAG,
/// witnesses, landed patch history, frontier index, snapshots, and frontier tip map.
pub fn replay_frontier_batch_on_repo(
    registry: &LanguageRegistry,
    repo: &mut KetRepo,
    batch: &[CausalPatch],
) -> Result<IncrementalRelinkReport, String> {
    if batch.is_empty() {
        return Ok(IncrementalRelinkReport::default());
    }
    let (next_graph, relink) = replay_frontier_batch_on_graph(registry, &repo.graph, batch)?;
    repo.graph = next_graph;
    let mut tips = Vec::with_capacity(batch.len());
    for patch in batch {
        repo.dag.record_committed(patch);
        for op in &patch.mutates {
            repo.last_writer_by_node
                .insert(op.target_node_id().to_string(), patch.clone());
        }
        repo.apply_patch_witnesses(patch);
        tips.push(patch.id.clone());
        repo.landed_patches.push(patch.clone());
    }
    repo.frontier_index += 1;
    let new_fid = repo.frontier_id();
    repo.frontier_snapshots
        .insert(new_fid.clone(), repo.graph.clone());
    repo.frontier_tips.insert(new_fid, tips);
    Ok(relink)
}

/// Deterministically relink `repo.graph` after the solver advances a frontier
/// with `advanced_patches`, refreshing the current frontier snapshot.
pub fn relink_advanced_frontier_on_repo(
    registry: &LanguageRegistry,
    repo: &mut KetRepo,
    advanced_patches: &[CausalPatch],
) -> Result<IncrementalRelinkReport, String> {
    let touched = collect_touched_node_ids(advanced_patches);
    let relink = registry.relink_incremental(&mut repo.graph, &touched)?;
    let fid = repo.frontier_id();
    repo.frontier_snapshots
        .insert(fid, repo.graph.clone());
    Ok(relink)
}
