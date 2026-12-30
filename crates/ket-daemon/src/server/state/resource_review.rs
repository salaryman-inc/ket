//! Optional summaries for visible binary changes in the Web Review snapshot.
use crate::workspace::KetWorkspaceServer;
use ket_core::{BlobRef, CausalPatch, GraphOp, NodeKind, SemanticNode};
use std::collections::BTreeMap;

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
    ws: &KetWorkspaceServer,
    patch: &CausalPatch,
    budget: &mut usize,
) -> BTreeMap<String, String> {
    let mut changes = BTreeMap::new();
    if let Some(graph) = ws.repo.graph_at_frontier(&patch.base_frontier) {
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
