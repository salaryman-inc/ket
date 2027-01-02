//! Per-MCP-session Frontier freshness tracking and ACL-safe `frontierNotice` formatting.

use crate::workspace::{
    classify_node_meta_read_access, classify_node_read_access, KetWorkspaceServer, NodeReadAccess,
};
use ket_core::{NodeId, PatchId, SemanticGraph, SuperpositionNode};
use ket_crypto::CapabilityPolicy;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const MAX_NOTICE_SUPERPOSITION_SYMBOLS: usize = 3;

/// Per-MCP-session watermark of the last-observed workspace state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SessionWatermark {
    pub(super) frontier: String,
    pub(super) frontier_index: usize,
    pub(super) log_entry_count: usize,
    pub(super) superposition_ids: BTreeSet<NodeId>,
    pub(super) excised_patch_ids: BTreeSet<PatchId>,
}

impl SessionWatermark {
    /// Capture the current workspace watermark from a locked [`KetWorkspaceServer`].
    pub(super) fn from_workspace(ws: &KetWorkspaceServer) -> Self {
        Self {
            frontier: ws.repo.frontier_id(),
            frontier_index: ws.repo.frontier_index,
            log_entry_count: ws.audit_entry_count(),
            superposition_ids: ws
                .repo
                .active_superpositions
                .iter()
                .map(|s| s.node_id.clone())
                .collect(),
            excised_patch_ids: ws.excised_patch_ids.clone(),
        }
    }

    const fn monotonic_key(&self) -> (usize, usize, usize) {
        (
            self.excised_patch_ids.len(),
            self.frontier_index,
            self.log_entry_count,
        )
    }

    /// Returns `true` when `self` is at the same or a newer workspace epoch than `other`.
    pub(super) const fn is_at_least(&self, other: &Self) -> bool {
        let a = self.monotonic_key();
        let b = other.monotonic_key();
        a.0 > b.0 || (a.0 == b.0 && (a.1 > b.1 || (a.1 == b.1 && a.2 >= b.2)))
    }

    /// Monotonically advance `self` to `candidate` without regressing under concurrent reads.
    pub(super) fn advance_to(&mut self, candidate: &Self) {
        let cur = self.monotonic_key();
        let next = candidate.monotonic_key();
        if next > cur
            || (next == cur
                && (candidate.superposition_ids != self.superposition_ids
                    || candidate.excised_patch_ids != self.excised_patch_ids))
        {
            *self = candidate.clone();
        }
    }
}

fn node_is_visible(
    graph: &SemanticGraph,
    node_id: &str,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    graph
        .get_node_meta(node_id)
        .is_some_and(|meta| classify_node_meta_read_access(&meta, policy) != NodeReadAccess::Denied)
}

fn format_visible_superpositions(
    superpositions: &[SuperpositionNode],
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> Vec<(NodeId, String)> {
    let mut visible = Vec::new();
    for sup in superpositions {
        let access = graph.get_node_meta(&sup.node_id).map_or_else(
            || classify_node_read_access(&sup.base, policy),
            |meta| classify_node_meta_read_access(&meta, policy),
        );
        if access == NodeReadAccess::Denied {
            continue;
        }
        visible.push((
            sup.node_id.clone(),
            format!("{}::{}", sup.base.module, sup.base.name),
        ));
    }
    visible
}

/// Format a concise 1-line `frontierNotice` describing external changes between `prev` and `curr`,
/// omitting any unauthorized module or confidential symbol names under `policy`.
/// Returns `None` when nothing visible changed.
pub(super) fn format_frontier_notice(
    prev: &SessionWatermark,
    curr: &SessionWatermark,
    graph: &SemanticGraph,
    active_superpositions: &[SuperpositionNode],
    policy: Option<&CapabilityPolicy>,
) -> Option<String> {
    let mut clauses = Vec::new();
    let frontier_changed = curr.frontier != prev.frontier;
    if frontier_changed {
        let patch_delta = curr.log_entry_count.saturating_sub(prev.log_entry_count);
        if curr.frontier_index > prev.frontier_index && patch_delta > 0 {
            let noun = if patch_delta == 1 { "patch" } else { "patches" };
            clauses.push(format!(
                "Frontier advanced {} -> {} (+{patch_delta} {noun})",
                prev.frontier, curr.frontier
            ));
        } else if curr.frontier_index > prev.frontier_index {
            clauses.push(format!(
                "Frontier advanced {} -> {}",
                prev.frontier, curr.frontier
            ));
        } else {
            clauses.push(format!(
                "Frontier changed {} -> {}",
                prev.frontier, curr.frontier
            ));
        }
    }

    let new_excisions = curr
        .excised_patch_ids
        .difference(&prev.excised_patch_ids)
        .count();
    if new_excisions > 0 {
        let noun = if new_excisions == 1 {
            "patch"
        } else {
            "patches"
        };
        clauses.push(format!("{new_excisions} {noun} excised"));
    }

    let visible_curr = format_visible_superpositions(active_superpositions, graph, policy);
    let visible_curr_ids: BTreeSet<&str> = visible_curr.iter().map(|(id, _)| id.as_str()).collect();
    let visible_prev_ids: BTreeSet<&str> = prev
        .superposition_ids
        .iter()
        .filter(|id| node_is_visible(graph, id, policy))
        .map(String::as_str)
        .collect();

    let sup_changed = visible_curr_ids != visible_prev_ids;
    if sup_changed || (!visible_curr.is_empty() && (frontier_changed || new_excisions > 0)) {
        if visible_curr.is_empty() {
            if !visible_prev_ids.is_empty() {
                clauses.push("all active superpositions resolved".to_string());
            }
        } else {
            let count = visible_curr.len();
            let noun = if count == 1 {
                "active superposition"
            } else {
                "active superpositions"
            };
            let listed: Vec<&str> = visible_curr
                .iter()
                .take(MAX_NOTICE_SUPERPOSITION_SYMBOLS)
                .map(|(_, sym)| sym.as_str())
                .collect();
            let suffix = if count > MAX_NOTICE_SUPERPOSITION_SYMBOLS {
                format!(", +{} more", count - MAX_NOTICE_SUPERPOSITION_SYMBOLS)
            } else {
                String::new()
            };
            clauses.push(format!("{count} {noun} on {}{suffix}", listed.join(", ")));
        }
    }

    if clauses.is_empty() {
        None
    } else {
        Some(clauses.join("; "))
    }
}

/// Returns `true` when `req` is a `tools/call` request with `prepareOnly: true` or `reconcileOnly: true`.
pub(super) fn is_prepare_only_tool_call(req: &Value) -> bool {
    req["method"].as_str() == Some("tools/call")
        && (req["params"]["arguments"]["prepareOnly"].as_bool() == Some(true)
            || req["params"]["arguments"]["reconcileOnly"].as_bool() == Some(true))
}

/// Detect whether concurrent external mutations occurred while a single-patch mutating tool ran.
pub(super) fn had_concurrent_external_drift_during_call(
    tool_name: &str,
    pre: &SessionWatermark,
    post: &SessionWatermark,
) -> bool {
    if tool_name != "ket_excise_actor"
        && post
            .excised_patch_ids
            .difference(&pre.excised_patch_ids)
            .next()
            .is_some()
    {
        return true;
    }
    matches!(
        tool_name,
        "ket_land" | "ket_edit" | "ket_resolve" | "ket_resolve_superposition"
    ) && post.frontier_index > pre.frontier_index.saturating_add(1)
}

/// Returns `true` when a `tools/call` JSON-RPC response can carry a `frontierNotice`
/// (i.e., not a JSON-RPC error and not a `security_rejected` payload).
pub(super) fn response_allows_notice(response: &Value) -> bool {
    if response.get("error").is_some() {
        return false;
    }
    let Some(raw_text) = response
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
    else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(raw_text) else {
        return false;
    };
    parsed
        .as_object()
        .is_some_and(|obj| obj.get("status").and_then(Value::as_str) != Some("security_rejected"))
}

/// Inject `"frontierNotice"` into the JSON object serialized inside a `tools/call` MCP response.
/// Fails closed (no-op) on JSON-RPC errors, malformed payloads, or `security_rejected` responses.
pub(super) fn attach_frontier_notice(response: &mut Value, notice: &str) {
    if response.get("error").is_some() {
        return;
    }
    let Some(text_slot) = response
        .pointer_mut("/result/content/0/text")
        .filter(|v| v.is_string())
    else {
        return;
    };
    let Some(raw_text) = text_slot.as_str() else {
        return;
    };
    let Ok(mut parsed) = serde_json::from_str::<Value>(raw_text) else {
        return;
    };
    let Some(obj) = parsed.as_object_mut() else {
        return;
    };
    if obj.get("status").and_then(Value::as_str) == Some("security_rejected") {
        return;
    }
    obj.insert("frontierNotice".to_string(), json!(notice));
    if let Ok(serialized) = serde_json::to_string(&parsed) {
        *text_slot = Value::String(serialized);
    }
}
