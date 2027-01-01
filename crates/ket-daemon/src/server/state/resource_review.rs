//! Optional summaries for visible binary changes in the Web Review snapshot.
use crate::workspace::KetWorkspaceServer;
use ket_core::{BlobRef, CausalPatch, GraphOp, NodeKind, SemanticGraph, SemanticNode};
use ket_crypto::LogEntry;
use std::collections::BTreeMap;

fn can_summarize_live(ws: &KetWorkspaceServer, node_id: &str) -> bool {
    let Some(live) = ws.repo.graph.get_node(node_id) else {
        return false;
    };
    let Some(path) = live.file_path.as_deref() else {
        return false;
    };
    live.kind == NodeKind::Asset
        && live.secret_metadata.is_none()
        && live.confidentiality.is_none()
        && ws.registry.allows_resource(path)
        && ws.check_text_path(path).is_ok()
        && ws
            .registry
            .resources()
            .viewer(path, &[])
            .is_some_and(|viewer| viewer.supports("diff"))
}

fn has_eligible_mutation(ws: &KetWorkspaceServer, patch: &CausalPatch) -> bool {
    patch.mutates.iter().any(|op| {
        matches!(
            op,
            GraphOp::MutateBody { node_id, .. } if can_summarize_live(ws, node_id)
        )
    })
}

pub(super) struct HistoryFrontiers<'a> {
    ws: &'a KetWorkspaceServer,
    entries: &'a [LogEntry],
    step: usize,
    next_entry: usize,
    graph: Option<SemanticGraph>,
}

impl<'a> HistoryFrontiers<'a> {
    pub(super) const fn new(ws: &'a KetWorkspaceServer, entries: &'a [LogEntry]) -> Self {
        Self {
            ws,
            entries,
            step: 0,
            next_entry: 0,
            graph: None,
        }
    }

    fn next_batch(&self, next_step: usize, mut idx: usize) -> Option<(Vec<CausalPatch>, usize)> {
        while idx < self.entries.len()
            && self
                .ws
                .excised_patch_ids
                .contains(&self.entries[idx].patch.id)
        {
            idx += 1;
        }
        let first = &self.entries.get(idx)?.patch;
        let next_fid = format!("F{next_step}");
        let mut tips = self.ws.repo.tip_patch_ids_at(&next_fid);
        if tips.is_empty() {
            tips.push(first.id.clone());
        }
        let mut batch = Vec::with_capacity(tips.len());
        for id in &tips {
            while idx < self.entries.len()
                && self
                    .ws
                    .excised_patch_ids
                    .contains(&self.entries[idx].patch.id)
            {
                idx += 1;
            }
            let patch = &self.entries.get(idx)?.patch;
            if &patch.id != id {
                return None;
            }
            idx += 1;
            batch.push(patch.clone());
        }
        Some((batch, idx))
    }

    fn resolve(&mut self, frontier: &str) -> Option<&SemanticGraph> {
        if let Some(graph) = self.ws.repo.graph_at_frontier(frontier) {
            return Some(graph);
        }
        if frontier == self.ws.repo.frontier_id() {
            return Some(&self.ws.repo.graph);
        }
        let target_idx = frontier.strip_prefix('F')?.parse::<usize>().ok()?;
        if target_idx > self.ws.repo.frontier_index {
            return None;
        }
        if target_idx == 0 {
            self.graph = Some(
                self.ws
                    .genesis_graph
                    .clone()
                    .with_store_root(&self.ws.store_root),
            );
            self.step = 0;
            self.next_entry = 0;
            return self.graph.as_ref();
        }
        if self.graph.is_none() || self.step > target_idx {
            self.graph = Some(
                self.ws
                    .genesis_graph
                    .clone()
                    .with_store_root(&self.ws.store_root),
            );
            self.step = 0;
            self.next_entry = 0;
        }
        if let Some(cached_idx) = ((self.step + 1)..=target_idx)
            .rev()
            .find(|idx| self.ws.repo.graph_at_frontier(&format!("F{idx}")).is_some())
        {
            let mut step = self.step;
            let mut idx = self.next_entry;
            while step < cached_idx {
                let next_step = step + 1;
                let (_, next_idx) = self.next_batch(next_step, idx)?;
                step = next_step;
                idx = next_idx;
            }
            let cached = self.ws.repo.graph_at_frontier(&format!("F{cached_idx}"))?;
            self.graph = Some(cached.clone());
            self.step = cached_idx;
            self.next_entry = idx;
        }
        while self.step < target_idx {
            let next_step = self.step + 1;
            let (batch, next_idx) = self.next_batch(next_step, self.next_entry)?;
            let current = self.graph.as_ref()?;
            let (replayed, _) =
                ket_lang::replay_frontier_batch_on_graph(&self.ws.registry, current, &batch)
                    .ok()?;
            self.graph = Some(replayed.with_store_root(&self.ws.store_root));
            self.step = next_step;
            self.next_entry = next_idx;
        }
        self.graph.as_ref()
    }
}

pub(super) fn summarize(
    ws: &KetWorkspaceServer,
    base: &SemanticNode,
    body: &str,
    blob: Option<&BlobRef>,
    budget: &mut usize,
) -> Option<String> {
    let path = base.file_path.as_deref()?;
    if *budget == 0
        || base.kind != NodeKind::Asset
        || !ws.registry.allows_resource(path)
        || ws.repo.graph.get_node(&base.id).is_none_or(|n| {
            n.kind != NodeKind::Asset
                || n.secret_metadata.is_some()
                || n.confidentiality.is_some()
                || n.file_path != base.file_path
        })
    {
        return None;
    }
    ws.check_text_path(path).ok()?;
    if base.secret_metadata.is_some() || base.confidentiality.is_some() {
        return None;
    }
    let viewer = ws.registry.resources().viewer(path, &[])?;
    if !viewer.supports("diff") {
        return None;
    }
    *budget -= 1;
    let before = ws.review_asset_bytes(base).ok()?;
    let mut node = base.clone();
    node.blob_ref = blob.cloned().map(Box::new);
    node.body = body.into();
    let after = ws.review_asset_bytes(&node).ok()?;
    viewer.summarize(path, &before, &after).ok()
}

pub(super) fn history(
    frontiers: &mut HistoryFrontiers<'_>,
    patch: &CausalPatch,
    budget: &mut usize,
) -> BTreeMap<String, String> {
    let mut changes = BTreeMap::new();
    let ws = frontiers.ws;
    if *budget == 0
        || (ws.repo.graph_at_frontier(&patch.base_frontier).is_none()
            && !has_eligible_mutation(ws, patch))
    {
        return changes;
    }
    if let Some(graph) = frontiers.resolve(&patch.base_frontier) {
        for op in &patch.mutates {
            if let GraphOp::MutateBody {
                node_id,
                new_body,
                new_blob_ref,
                ..
            } = op
            {
                if let Some(base) = graph.get_node(node_id) {
                    if let Some(summary) =
                        summarize(ws, base, new_body, new_blob_ref.as_ref(), budget)
                    {
                        changes.insert(
                            node_id.clone(),
                            format!(
                                "{} — {summary}",
                                base.file_path.as_deref().unwrap_or_default()
                            ),
                        );
                    }
                }
            }
        }
    }
    changes
}
