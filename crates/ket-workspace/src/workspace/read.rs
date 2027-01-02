use super::discovery::{
    collect_direct_callees_meta, collect_direct_callers_meta, effective_file_path_meta,
    normalize_rel_path, resolve_snapshot_for_cursor, ReferenceLink, SnapshotCursor,
};
use super::superposition::{
    format_superpositions_for_mcp, render_superposition, serialize_raw_superpositions,
};
use super::witness_index::DiscoveredWitnessIndex;
use ket_core::{
    build_asset_context, extract_contract_refs, is_asset_or_resource_meta, AssetAccessLevel,
    AssetContextEntry, AssetContextLimits, AssetContextTruncationReason, AssetVisibilityPolicy,
    CausalConflict, FinalityController, FrontierId, NodeId, NodeKind, ResourceRelationDirection,
    SemanticGraph, SemanticNode, SemanticNodeMeta, SuperpositionNode, WitnessIndex,
};
use ket_crypto::{
    canonical_read_payload, canonical_read_target, is_grouped_read_args, ActorKeyPair,
    CapabilityPolicy, CertDecision,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

pub(crate) const DEFAULT_MAX_TRACKED_ACTORS: usize = 256;
pub(crate) const DEFAULT_MAX_TRACKED_NODES_PER_ACTOR: usize = 512;
pub(crate) const READ_SIGNATURE_MAX_AGE_SECS: u64 = 300;
pub(crate) const MAX_FILE_READ_TRACKED_SYMBOLS: usize = 64;
const MAX_CONTEXT_REFS: usize = 32;
const DEFAULT_GROUP_LIMIT: usize = 16;
const MAX_GROUP_LIMIT: usize = 64;
const DEFAULT_GROUP_MAX_BYTES: usize = 65_536;
const MIN_GROUP_MAX_BYTES: usize = 512;
const MAX_GROUP_MAX_BYTES: usize = 262_144;
const MAX_GROUP_SEEDS: usize = 64;
const MAX_EXPAND_DEPTH: usize = 3;
const MAX_EXPAND_CANDIDATES: usize = 256;

/// Compact witness summary used when assembling `ket_read` neighborhood context.
#[derive(Debug, Clone)]
pub struct WitnessSummary {
    pub id: String,
    pub description: String,
    pub target_nodes: Vec<NodeId>,
    pub kind: &'static str,
    pub status: &'static str,
}

/// Borrowed registered witnesses supplied either directly from workspace state or from a snapshot.
#[derive(Debug, Clone, Copy)]
pub enum RegisteredWitnesses<'a> {
    Index(&'a WitnessIndex),
    Summaries(&'a [WitnessSummary]),
}

/// Zero-copy view over workspace metadata needed to enrich `ket_read` responses.
#[derive(Debug, Clone, Copy)]
pub struct ReadContextRef<'a> {
    pub active_superpositions: &'a [SuperpositionNode],
    pub active_causal_conflicts: &'a [CausalConflict],
    pub registered_witnesses: RegisteredWitnesses<'a>,
    pub finality: &'a FinalityController,
}

/// Read-only workspace context snapshot supplied to `ket_read` for neighborhood enrichment.
#[derive(Debug, Clone, Default)]
pub struct ReadContextData {
    pub active_superpositions: Vec<SuperpositionNode>,
    pub active_causal_conflicts: Vec<CausalConflict>,
    pub registered_witnesses: Vec<WitnessSummary>,
    pub discovered_witnesses: OnceLock<Arc<DiscoveredWitnessIndex>>,
    pub finality: FinalityController,
}

impl ReadContextData {
    pub fn new(
        active_superpositions: Vec<SuperpositionNode>,
        active_causal_conflicts: Vec<CausalConflict>,
        registered_witnesses: Vec<WitnessSummary>,
        discovered_witnesses: Option<Arc<DiscoveredWitnessIndex>>,
        finality: FinalityController,
    ) -> Self {
        let cell = OnceLock::new();
        if let Some(idx) = discovered_witnesses {
            let _ = cell.set(idx);
        }
        Self {
            active_superpositions,
            active_causal_conflicts,
            registered_witnesses,
            discovered_witnesses: cell,
            finality,
        }
    }

    pub fn as_ref(&self) -> ReadContextRef<'_> {
        ReadContextRef {
            active_superpositions: &self.active_superpositions,
            active_causal_conflicts: &self.active_causal_conflicts,
            registered_witnesses: RegisteredWitnesses::Summaries(&self.registered_witnesses),
            finality: &self.finality,
        }
    }
}

#[derive(Clone, Copy)]
struct WitnessView<'a> {
    id: &'a str,
    description: &'a str,
    target_nodes: &'a [NodeId],
    kind: &'static str,
    status: &'static str,
}

fn iter_registered_witnesses<'a>(
    registered: RegisteredWitnesses<'a>,
) -> impl Iterator<Item = WitnessView<'a>> {
    let (index, summaries): (Option<&'a WitnessIndex>, &'a [WitnessSummary]) = match registered {
        RegisteredWitnesses::Index(idx) => (Some(idx), &[]),
        RegisteredWitnesses::Summaries(s) => (None, s),
    };
    index
        .into_iter()
        .flat_map(WitnessIndex::iter)
        .map(|w| WitnessView {
            id: w.id.as_str(),
            description: w.description.as_str(),
            target_nodes: &w.target_nodes,
            kind: "registered",
            status: "verified",
        })
        .chain(summaries.iter().map(|w| WitnessView {
            id: w.id.as_str(),
            description: w.description.as_str(),
            target_nodes: &w.target_nodes,
            kind: w.kind,
            status: w.status,
        }))
}

fn witness_view_from_summary(w: &WitnessSummary) -> WitnessView<'_> {
    WitnessView {
        id: w.id.as_str(),
        description: w.description.as_str(),
        target_nodes: &w.target_nodes,
        kind: w.kind,
        status: w.status,
    }
}

fn is_suite_source_denied(
    graph: &SemanticGraph,
    witness_id: &str,
    policy_opt: Option<&CapabilityPolicy>,
) -> bool {
    let (Some(pol), Some(rest)) = (policy_opt, witness_id.strip_prefix("suite:")) else {
        return false;
    };
    let path = rest.split(':').next().unwrap_or(rest);
    let norm = normalize_rel_path(path);
    graph
        .get_node_metas_by_file(&norm)
        .iter()
        .any(|candidate| classify_node_meta_read_access(candidate, Some(pol)) == NodeReadAccess::Denied)
}

#[derive(Debug, Clone)]
struct ActorReadState {
    last_touched: u64,
    nodes: BTreeMap<NodeId, (FrontierId, u64)>,
}

#[derive(Debug, Clone)]
struct ReadTrackingInner {
    max_actors: usize,
    max_nodes_per_actor: usize,
    seq: u64,
    actors: BTreeMap<String, ActorReadState>,
}

impl Default for ReadTrackingInner {
    fn default() -> Self {
        Self {
            max_actors: DEFAULT_MAX_TRACKED_ACTORS,
            max_nodes_per_actor: DEFAULT_MAX_TRACKED_NODES_PER_ACTOR,
            seq: 0,
            actors: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReadTracking(Arc<Mutex<ReadTrackingInner>>);

pub fn resolve_symbol_alias(graph: &SemanticGraph, symbol: &str) -> Option<NodeId> {
    if graph.nodes.contains_key(symbol) {
        return Some(symbol.to_string());
    }
    if let Some((module, name)) = symbol.split_once("::") {
        if let Some(meta) = graph.find_meta_by_module_and_name(module, name) {
            return Some(meta.id.clone());
        }
        if module == "__assets__" {
            return graph
                .get_node_ids_by_file(name)
                .into_iter()
                .find_map(|id| {
                    graph
                        .get_node_meta(&id)
                        .filter(|m| m.module.as_str() == "__assets__")
                        .map(|m| m.id.clone())
                });
        }
        return graph
            .get_node_metas_by_module(module)
            .into_iter()
            .find(|n| n.previous_names.iter().any(|prev| prev == name))
            .map(|n| n.id.clone());
    }
    graph
        .find_metas_by_name(symbol)
        .into_iter()
        .next()
        .map(|n| n.id.clone())
}

pub fn reject_read(reason: &str, cert_decision: Option<CertDecision>) -> Value {
    let mut out = json!({
        "ok": false,
        "status": "security_rejected",
        "reason": reason,
    });
    if reason == "cert_ref_unknown" {
        out["retryWithFullCert"] = json!(true);
    }
    if let Some(decision) = cert_decision {
        out["certDecision"] = json!(decision);
    }
    out
}

/// Read visibility classification of a [`SemanticNode`] under a caller's [`CapabilityPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeReadAccess {
    Full,
    ContractStub,
    RedactedSecret,
    Denied,
}

/// Classify read visibility for lightweight `meta` under `policy`.
///
/// Evaluates full access, public contract stub, schema-only redacted secret, or denial
/// strictly before any heavy node body is decoded from disk.
pub fn classify_node_meta_read_access(
    meta: &SemanticNodeMeta,
    policy: Option<&CapabilityPolicy>,
) -> NodeReadAccess {
    if let Some(scope_id) = meta.confidentiality_scope() {
        if meta.is_opaque_scope() {
            return match policy {
                Some(p) if p.allows_secret_scope(scope_id) => NodeReadAccess::ContractStub,
                _ => NodeReadAccess::Denied,
            };
        }
        if meta.is_body_only() {
            if let Some(p) = policy {
                if !p.allows_read_module(&meta.module) {
                    return NodeReadAccess::Denied;
                }
            }
            return NodeReadAccess::ContractStub;
        }
    }
    if meta.kind.is_secret() {
        if let Some(p) = policy {
            if let Some(ref sm) = meta.secret_meta {
                if !p.allows_secret_scope(&sm.scope_id) {
                    return NodeReadAccess::Denied;
                }
            }
        }
        return NodeReadAccess::RedactedSecret;
    }
    if let Some(p) = policy {
        if !p.allows_read_module(&meta.module) {
            return NodeReadAccess::Denied;
        }
    }
    NodeReadAccess::Full
}

/// Evaluate whether `policy` permits reading `node` in full, as a public contract stub, as a
/// schema-only redacted secret, or denies visibility completely.
pub fn classify_node_read_access(
    node: &SemanticNode,
    policy: Option<&CapabilityPolicy>,
) -> NodeReadAccess {
    if let Some(scope_id) = node.confidentiality_scope() {
        if node.is_opaque_scope() {
            return match policy {
                Some(p) if p.allows_secret_scope(scope_id) => NodeReadAccess::ContractStub,
                _ => NodeReadAccess::Denied,
            };
        }
        if node.is_body_only() {
            if let Some(p) = policy {
                if !p.allows_read_module(&node.module) {
                    return NodeReadAccess::Denied;
                }
            }
            return NodeReadAccess::ContractStub;
        }
    }
    if node.kind.is_secret() {
        if let Some(p) = policy {
            if let Some(ref meta) = node.secret_metadata {
                if !p.allows_secret_scope(&meta.scope_id) {
                    return NodeReadAccess::Denied;
                }
            }
        }
        return NodeReadAccess::RedactedSecret;
    }
    if let Some(p) = policy {
        if !p.allows_read_module(&node.module) {
            return NodeReadAccess::Denied;
        }
    }
    NodeReadAccess::Full
}

/// Render caller-safe code directly from [`SemanticNodeMeta`] for `OpaqueScope`, `BodyOnly`, and
/// `Secret` nodes without decoding heavy bodies. Returns `Ok(None)` for public nodes whose full
/// body must be materialized on demand.
pub(crate) fn render_safe_node_code_from_meta(
    meta: &SemanticNodeMeta,
    graph: &SemanticGraph,
) -> Result<Option<String>, String> {
    if meta.is_opaque_scope() {
        return Ok(Some(format!(
            "/* opaque_scope:{} */",
            meta.confidentiality_envelope_sha512.as_deref().unwrap_or("")
        )));
    }
    if meta.is_body_only() {
        return ket_lang::render_node_meta_contract_stub(meta, graph).map(Some);
    }
    if meta.kind.is_secret() {
        return Ok(Some(meta.secret_meta.as_deref().map_or_else(
            || format!("{}=<REDACTED>", meta.name),
            ket_core::SecretMetaSummary::redacted_schema_view,
        )));
    }
    if meta.kind == NodeKind::Asset
        && meta.blob_ref.is_some()
        && meta.body_byte_len == 0
        && meta.is_span_indexed()
    {
        return Ok(Some(String::new()));
    }
    Ok(None)
}

/// Render caller-safe code for `meta`, decoding the full `SemanticNode` body from `graph` only
/// when `meta` is a public node that genuinely requires body bytes.
pub(crate) fn render_safe_code_for_meta(
    meta: &SemanticNodeMeta,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if let Some(redacted_or_stub) = render_safe_node_code_from_meta(meta, graph)? {
        return Ok(redacted_or_stub);
    }
    let node = graph
        .try_get_node_arc(&meta.id)?
        .ok_or_else(|| format!("Node not found: {}", meta.id))?;
    ket_core::render_node_body(&node, graph)
}

/// Render the caller-safe view of a [`SemanticNode`] (contract stub for `BodyOnly`,
/// schema-only view for `Secret`, rendered source for `Public`).
pub fn render_safe_node_code(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if node.is_opaque_scope() {
        return Ok(format!(
            "/* opaque_scope:{} */",
            node.confidentiality
                .as_ref()
                .map_or("", |c| c.envelope.envelope_sha512.as_str())
        ));
    }
    if node.is_body_only() {
        return ket_lang::render_node_contract_stub(node, graph);
    }
    if node.kind.is_secret() {
        return Ok(node.secret_metadata.as_deref().map_or_else(
            || format!("{}=<REDACTED>", node.name),
            ket_core::SecretMetadata::redacted_schema_view,
        ));
    }
    ket_core::render_node_body(node, graph)
}

/// Filter a `ket_status` / `ket_explore` JSON payload according to `policy`.
///
/// Hides unauthorized modules, unauthorized secret scopes, and unauthorized `OpaqueScope` nodes
/// while preserving public contract metadata for permitted `BodyOnly` modules.
pub fn filter_status_payload_for_policy(
    raw: &Value,
    graph: &SemanticGraph,
    policy: &CapabilityPolicy,
) -> Value {
    let mut out = raw.clone();
    let mut filtered = false;

    if let Some(nodes) = out.get_mut("nodes").and_then(Value::as_array_mut) {
        let before = nodes.len();
        nodes.retain_mut(|entry| {
            let Some(nid) = entry["id"].as_str() else {
                return false;
            };
            let Some(meta) = graph.get_node_meta(nid) else {
                return false;
            };
            match classify_node_meta_read_access(&meta, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub => {
                    entry["redacted"] = json!(true);
                    entry["confidentialityMode"] = json!(meta.confidentiality_mode().as_str());
                    true
                }
                NodeReadAccess::RedactedSecret => {
                    entry["redacted"] = json!(true);
                    true
                }
                NodeReadAccess::Full => true,
            }
        });
        if nodes.len() != before {
            filtered = true;
        }
        out["nodeCount"] = json!(nodes.len());
    }

    if let Some(sups) = out
        .get_mut("activeSuperpositions")
        .and_then(Value::as_array_mut)
    {
        let before = sups.len();
        sups.retain_mut(|sup| {
            let Some(nid) = sup["nodeId"].as_str() else {
                return false;
            };
            let Some(meta) = graph.get_node_meta(nid) else {
                return false;
            };
            match classify_node_meta_read_access(&meta, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret => {
                    if sup.get("base").is_some_and(Value::is_string) {
                        sup["base"] = json!("<REDACTED>");
                    }
                    if let Some(variants) = sup.get_mut("variants").and_then(Value::as_array_mut) {
                        for v in variants {
                            if v.get("code").is_some() {
                                v["code"] = json!("<REDACTED>");
                            }
                            if v.get("body").is_some() {
                                v["body"] = json!("<REDACTED>");
                            }
                        }
                    }
                    true
                }
                NodeReadAccess::Full => true,
            }
        });
        if sups.len() != before {
            filtered = true;
        }
    }

    if let Some(conflicts) = out
        .get_mut("activeCausalConflicts")
        .and_then(Value::as_array_mut)
    {
        let before = conflicts.len();
        conflicts.retain(|c| {
            let target_id = c["assumption"]["nodeId"].as_str();
            target_id.is_none_or(|nid| {
                graph.get_node_meta(nid).is_none_or(|n| {
                    classify_node_meta_read_access(&n, Some(policy)) != NodeReadAccess::Denied
                })
            })
        });
        if conflicts.len() != before {
            filtered = true;
        }
    }

    if let Some(audit) = out.get_mut("secretAudit").and_then(Value::as_object_mut) {
        for key in ["scopes", "secrets", "needsRotation", "lifecycle"] {
            if let Some(arr) = audit.get_mut(key).and_then(Value::as_array_mut) {
                let before = arr.len();
                arr.retain(|item| {
                    item["scopeId"]
                        .as_str()
                        .is_some_and(|scope| policy.allows_secret_scope(scope))
                });
                if arr.len() != before {
                    filtered = true;
                }
            }
        }
    }

    for key in ["registeredWitnesses", "testWitnesses"] {
        if let Some(arr) = out.get_mut(key).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|w| {
                let targets = w["targetNodes"].as_array();
                targets.is_none_or(|ts| {
                    !ts.iter().any(|tid| {
                        tid.as_str().is_some_and(|nid| {
                            graph.get_node_meta(nid).is_some_and(|n| {
                                classify_node_meta_read_access(&n, Some(policy))
                                    == NodeReadAccess::Denied
                            })
                        })
                    })
                })
            });
            if arr.len() != before {
                filtered = true;
            }
        }
    }

    if let Some(ces) = out.get_mut("counterexamples").and_then(Value::as_object_mut) {
        let before = ces.len();
        ces.retain(|_, ce| {
            let targets = ce["targetNodes"].as_array();
            targets.is_none_or(|ts| {
                !ts.iter().any(|tid| {
                    tid.as_str().is_some_and(|nid| {
                        graph.get_node_meta(nid).is_some_and(|n| {
                            classify_node_meta_read_access(&n, Some(policy))
                                == NodeReadAccess::Denied
                        })
                    })
                })
            })
        });
        let removed = before.saturating_sub(ces.len());
        if removed > 0 {
            filtered = true;
            if let Some(count) = out.get("counterexampleCount").and_then(Value::as_u64) {
                out["counterexampleCount"] = json!(count.saturating_sub(removed as u64));
            }
        }
    }

    if filtered {
        out["filtered"] = json!(true);
    }
    out
}

/// Filter a Web Review UI state payload (`/api/ui/state`, `/api/ui/superpositions`, `/api/ui/story`)
/// according to `policy`.
pub fn filter_ui_state_for_policy(
    raw: &Value,
    graph: &SemanticGraph,
    policy: &CapabilityPolicy,
) -> Value {
    let mut out = raw.clone();
    if let Some(status) = out.get("status").cloned() {
        out["status"] = filter_status_payload_for_policy(&status, graph, policy);
    }
    if let Some(nodes) = out.get_mut("nodes").and_then(Value::as_array_mut) {
        nodes.retain_mut(|entry| {
            let Some(nid) = entry["id"].as_str() else {
                return false;
            };
            let Some(meta) = graph.get_node_meta(nid) else {
                return false;
            };
            match classify_node_meta_read_access(&meta, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub => {
                    entry["redacted"] = json!(true);
                    entry["confidentialityMode"] = json!(meta.confidentiality_mode().as_str());
                    true
                }
                NodeReadAccess::RedactedSecret => {
                    entry["redacted"] = json!(true);
                    true
                }
                NodeReadAccess::Full => true,
            }
        });
        out["nodeCount"] = json!(nodes.len());
    }
    if let Some(sups) = out.get_mut("superpositions").and_then(Value::as_array_mut) {
        sups.retain_mut(|sup| {
            let Some(nid) = sup["nodeId"].as_str() else {
                return false;
            };
            let Some(meta) = graph.get_node_meta(nid) else {
                return false;
            };
            match classify_node_meta_read_access(&meta, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret => {
                    sup["baseCode"] = json!("<REDACTED>");
                    if let Some(variants) = sup.get_mut("variants").and_then(Value::as_array_mut) {
                        for v in variants {
                            v["renderedCode"] = json!("<REDACTED>");
                            v["resourceSummary"] = Value::Null;
                        }
                    }
                    true
                }
                NodeReadAccess::Full => true,
            }
        });
    }
    if let Some(conflicts) = out.get_mut("causalConflicts").and_then(Value::as_array_mut) {
        conflicts.retain(|c| {
            let target_id = c["assumption"]["nodeId"].as_str();
            target_id.is_none_or(|nid| {
                graph.get_node_meta(nid).is_none_or(|n| {
                    classify_node_meta_read_access(&n, Some(policy)) != NodeReadAccess::Denied
                })
            })
        });
    }
    let mut hidden_patch_ids = std::collections::BTreeSet::new();
    if let Some(entries) = out
        .get_mut("auditLog")
        .and_then(|a| a.get_mut("entries"))
        .and_then(Value::as_array_mut)
    {
        entries.retain_mut(|entry| {
            if !policy.allowed_read_modules.iter().any(|s| s == "*")
                || !policy.allowed_nodes.iter().any(|s| s == "*")
            {
                entry["resourceChanges"] = json!([]);
            }
            if let Some(summaries) = entry
                .get_mut("resourceSummaries")
                .and_then(Value::as_object_mut)
            {
                summaries.retain(|id, _| {
                    graph.get_node_meta(id).is_some_and(|n| {
                        classify_node_meta_read_access(&n, Some(policy)) == NodeReadAccess::Full
                    })
                });
            }
            let visible = entry["mutatedNodes"].as_array().is_none_or(|ids| {
                ids.iter().all(|v| {
                    v.as_str().is_none_or(|nid| {
                        graph.get_node_meta(nid).is_none_or(|n| {
                            classify_node_meta_read_access(&n, Some(policy))
                                != NodeReadAccess::Denied
                        })
                    })
                })
            });
            if !visible {
                if let Some(pid) = entry["patchId"].as_str() {
                    hidden_patch_ids.insert(pid.to_string());
                }
            }
            visible
        });
    }
    if !hidden_patch_ids.is_empty() {
        if let Some(entries) = out
            .get_mut("narrative")
            .and_then(|n| n.get_mut("entries"))
            .and_then(Value::as_array_mut)
        {
            entries.retain(|e| {
                e["patchId"]
                    .as_str()
                    .is_none_or(|pid| !hidden_patch_ids.contains(pid))
            });
        }
        if let Some(goals) = out
            .get_mut("narrative")
            .and_then(|n| n.get_mut("goals"))
            .and_then(Value::as_object_mut)
        {
            for list in goals.values_mut() {
                if let Some(arr) = list.as_array_mut() {
                    arr.retain(|e| {
                        e["patchId"]
                            .as_str()
                            .is_none_or(|pid| !hidden_patch_ids.contains(pid))
                    });
                }
            }
        }
    }
    out["filtered"] = json!(true);
    out
}

fn frontier_ordinal(frontier: &str) -> Option<u64> {
    frontier.strip_prefix('F')?.parse::<u64>().ok()
}

impl ReadTracking {
    pub(crate) fn with_limits(max_actors: usize, max_nodes_per_actor: usize) -> Self {
        Self(Arc::new(Mutex::new(ReadTrackingInner {
            max_actors: max_actors.max(1),
            max_nodes_per_actor: max_nodes_per_actor.max(1),
            seq: 0,
            actors: BTreeMap::new(),
        })))
    }

    pub(crate) fn record(&self, actor: &str, node_id: NodeId, frontier: FrontierId) {
        self.record_with_mode(actor, node_id, frontier, false);
    }

    pub(crate) fn record_with_mode(
        &self,
        actor: &str,
        node_id: NodeId,
        frontier: FrontierId,
        allow_downgrade: bool,
    ) {
        let mut inner = self.0.lock().unwrap();
        inner.seq = inner.seq.saturating_add(1);
        let tick = inner.seq;
        if !inner.actors.contains_key(actor) && inner.actors.len() >= inner.max_actors {
            if let Some(oldest_actor) = inner
                .actors
                .iter()
                .min_by_key(|(_, st)| st.last_touched)
                .map(|(k, _)| k.clone())
            {
                inner.actors.remove(&oldest_actor);
            }
        }
        let max_nodes = inner.max_nodes_per_actor;
        let state = inner
            .actors
            .entry(actor.to_owned())
            .or_insert_with(|| ActorReadState {
                last_touched: tick,
                nodes: BTreeMap::new(),
            });
        state.last_touched = tick;
        if !state.nodes.contains_key(&node_id) && state.nodes.len() >= max_nodes {
            if let Some(oldest_node) = state
                .nodes
                .iter()
                .min_by_key(|(_, (_, touched))| *touched)
                .map(|(k, _)| k.clone())
            {
                state.nodes.remove(&oldest_node);
            }
        }
        if !allow_downgrade {
            if let Some((existing_frontier, existing_tick)) = state.nodes.get_mut(&node_id) {
                if let (Some(existing_ord), Some(new_ord)) = (
                    frontier_ordinal(existing_frontier),
                    frontier_ordinal(&frontier),
                ) {
                    if existing_ord > new_ord {
                        *existing_tick = tick;
                        return;
                    }
                }
            }
        }
        state.nodes.insert(node_id, (frontier, tick));
    }

    pub(crate) fn remove(&self, actor: &str) {
        self.0.lock().unwrap().actors.remove(actor);
    }

    pub(crate) fn for_actor(&self, actor: &str) -> BTreeMap<NodeId, FrontierId> {
        self.0
            .lock()
            .unwrap()
            .actors
            .get(actor)
            .map_or_default(|st| {
                st.nodes
                    .iter()
                    .map(|(nid, (frontier, _))| (nid.clone(), frontier.clone()))
                    .collect()
            })
    }

    pub(crate) fn tracked_actor_count(&self) -> usize {
        self.0.lock().unwrap().actors.len()
    }

    pub(crate) fn tracked_node_count(&self, actor: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .actors
            .get(actor)
            .map_or(0, |st| st.nodes.len())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_authenticated<'a, F, S, W>(
        &self,
        graph: &'a SemanticGraph,
        frontier: &'a str,
        args: &Value,
        now_unix: u64,
        context_data: ReadContextRef<'_>,
        resolve_discovered: W,
        resolve_actor: F,
        lookup_snapshot: S,
    ) -> Result<Value, String>
    where
        F: FnOnce(
            &str,
            &Value,
        )
            -> Result<(ActorKeyPair, CapabilityPolicy), (String, Option<CertDecision>)>,
        S: Fn(&str) -> Option<&'a SemanticGraph>,
        W: FnOnce(&SemanticGraph) -> Result<Arc<DiscoveredWitnessIndex>, String>,
    {
        let has_depth_arg = args.get("depth").is_some_and(|v| !v.is_null());
        let grouped_mode = is_grouped_read_args(args)
            || (has_depth_arg && args.get("depth").and_then(Value::as_u64) != Some(0));

        let node_or_symbol = args["nodeId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                args["symbol"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let file_arg = args["file"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let module_arg = args["module"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if !grouped_mode && node_or_symbol.is_none() && file_arg.is_none() && module_arg.is_none() {
            return Err(
                "ket_read requires nodeId, symbol, symbols, nodeIds, file, module, or cursor"
                    .to_string(),
            );
        }

        let sig_opt = args["readSignature"]
            .as_str()
            .or_else(|| args["signature"].as_str())
            .or_else(|| args["clientSignature"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let actor_opt = args["actorId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let resolved = if let Some(actor_id) = actor_opt {
            match resolve_actor(actor_id, args) {
                Ok(pair) => Some((actor_id, pair)),
                Err((reason, None))
                    if sig_opt.is_none()
                        && args["cert"].is_null()
                        && args["certRef"].is_null()
                        && reason == "unknown_actor_not_registered" =>
                {
                    None
                }
                Err((reason, cert_decision)) => {
                    return Ok(reject_read(&reason, cert_decision));
                }
            }
        } else if sig_opt.is_some() {
            return Ok(reject_read("actorId is required for signed ket_read", None));
        } else {
            None
        };

        let policy_opt = resolved.as_ref().map(|(_, (_, p))| p);

        if grouped_mode {
            return self.read_grouped_context(
                graph,
                frontier,
                args,
                now_unix,
                sig_opt,
                resolved.as_ref(),
                policy_opt,
                context_data,
                resolve_discovered,
                lookup_snapshot,
            );
        }

        if let Some(raw_ref) = node_or_symbol {
            return self.read_single_symbol(
                graph,
                frontier,
                raw_ref,
                args,
                now_unix,
                sig_opt,
                resolved.as_ref(),
                policy_opt,
                context_data,
                resolve_discovered,
            );
        }

        self.read_projected_view(
            graph,
            frontier,
            file_arg,
            module_arg,
            args,
            now_unix,
            sig_opt,
            resolved.as_ref(),
            policy_opt,
            context_data,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_grouped_context<'a, S, W>(
        &self,
        live_graph: &'a SemanticGraph,
        live_frontier: &'a str,
        args: &Value,
        now_unix: u64,
        sig_opt: Option<&str>,
        resolved: Option<&(&str, (ActorKeyPair, CapabilityPolicy))>,
        policy_opt: Option<&CapabilityPolicy>,
        context_data: ReadContextRef<'_>,
        resolve_discovered: W,
        lookup_snapshot: S,
    ) -> Result<Value, String>
    where
        S: Fn(&str) -> Option<&'a SemanticGraph>,
        W: FnOnce(&SemanticGraph) -> Result<Arc<DiscoveredWitnessIndex>, String>,
    {
        if args["file"].as_str().is_some_and(|s| !s.trim().is_empty())
            || args["module"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(
                "ket_read cannot combine grouped context options (symbols/nodeIds/depth/cursor) with file or module"
                    .to_string(),
            );
        }

        let verified_actor = if sig_opt.is_some() {
            let target = canonical_read_target(args)?;
            match verify_signed_read(sig_opt, resolved, args, now_unix, &[target.as_str()])? {
                SignedReadOutcome::Unsigned => None,
                SignedReadOutcome::Rejected(val) => return Ok(val),
                SignedReadOutcome::Verified(actor_id) => Some(actor_id),
            }
        } else {
            None
        };

        let single_node_id = parse_optional_trimmed_str(args, "nodeId")?;
        let single_symbol = parse_optional_trimmed_str(args, "symbol")?;
        let symbols_list = parse_optional_string_list(args, "symbols")?;
        let node_ids_list = parse_optional_string_list(args, "nodeIds")?;

        let mut raw_seeds: Vec<String> = Vec::new();
        let mut seen_raw = BTreeSet::new();
        for raw in single_node_id
            .iter()
            .chain(single_symbol.iter())
            .chain(node_ids_list.iter())
            .chain(symbols_list.iter())
        {
            if seen_raw.insert(raw.clone()) {
                raw_seeds.push(raw.clone());
            }
        }
        if raw_seeds.is_empty() {
            return Err(
                "Grouped ket_read requires at least one entry in symbols, nodeIds, symbol, or nodeId"
                    .to_string(),
            );
        }
        if raw_seeds.len() > MAX_GROUP_SEEDS {
            return Err(format!(
                "Grouped ket_read accepts at most {MAX_GROUP_SEEDS} seed symbols/nodeIds per request"
            ));
        }

        let depth = parse_group_depth(args)?;
        let direction = ExpandDirection::parse(args)?;
        let code_mode = GroupCodeMode::parse(args)?;
        let limit = parse_group_limit(args)?;
        let max_bytes = parse_group_max_bytes(args)?;
        let include_context = parse_optional_bool(args, "includeContext", true)?;
        let raw_superpositions = parse_optional_bool(args, "raw", false)?;
        let pin_snapshot = parse_optional_bool(args, "pinSnapshot", false)?;
        let cursor = SnapshotCursor::parse_optional(args)?;

        let query_hash = SnapshotCursor::query_hash(&json!({
            "tool": "ket_read",
            "nodeId": single_node_id,
            "symbol": single_symbol,
            "symbols": symbols_list,
            "nodeIds": node_ids_list,
            "depth": depth,
            "direction": direction.as_str(),
        }));

        let snap = match resolve_snapshot_for_cursor(
            "ket_read",
            live_frontier,
            live_graph,
            cursor.as_ref(),
            &query_hash,
            pin_snapshot,
            lookup_snapshot,
        )? {
            Ok(s) => s,
            Err(stale_reply) => return Ok(stale_reply),
        };
        let snap_graph = snap.graph;
        let snap_frontier = snap.frontier.as_str();

        let mut permitted_seeds: BTreeMap<NodeId, NodeReadAccess> = BTreeMap::new();
        let mut denied_entries: Vec<Value> = Vec::new();
        let mut first_denied_reason: Option<&'static str> = None;
        let mut missing_refs: Vec<String> = Vec::new();
        let mut filtered = false;

        for raw_ref in &raw_seeds {
            let Some(node_id) = resolve_symbol_alias(snap_graph, raw_ref) else {
                missing_refs.push(raw_ref.clone());
                continue;
            };
            let Some(meta) = snap_graph.try_get_node_meta(&node_id)? else {
                missing_refs.push(raw_ref.clone());
                continue;
            };
            let access = classify_node_meta_read_access(&meta, policy_opt);
            if access == NodeReadAccess::Denied {
                let reason = denied_read_reason_meta(&meta);
                if first_denied_reason.is_none() {
                    first_denied_reason = Some(reason);
                }
                denied_entries.push(json!({
                    "ref": raw_ref,
                    "reason": reason,
                }));
                filtered = true;
                continue;
            }
            permitted_seeds.insert(meta.id.clone(), access);
        }

        if permitted_seeds.is_empty() {
            if let Some(reason) = first_denied_reason {
                return Ok(reject_read(reason, None));
            }
            return Err(format!("Node not found: {}", missing_refs.join(", ")));
        }

        let mut candidates: BTreeMap<NodeId, ExpandedCandidate> = BTreeMap::new();
        for (nid, access) in &permitted_seeds {
            candidates.insert(
                nid.clone(),
                ExpandedCandidate {
                    node_id: nid.clone(),
                    access: *access,
                    distance: 0,
                    is_seed: true,
                    as_callee: false,
                    as_caller: false,
                    discovered_from: BTreeSet::new(),
                    edge_kinds: BTreeSet::new(),
                    via_resource: None,
                },
            );
        }

        let mut current_layer: Vec<NodeId> = permitted_seeds.keys().cloned().collect();
        sort_node_ids_deterministically(snap_graph, &mut current_layer);
        let mut expansion_capped = false;

        for current_depth in 0..depth {
            let mut next_layer_set: BTreeSet<NodeId> = BTreeSet::new();
            for uid in &current_layer {
                let Some(u_meta) = snap_graph.try_get_node_meta(uid)? else {
                    continue;
                };
                let u_access = candidates
                    .get(uid)
                    .map_or(NodeReadAccess::Full, |c| c.access);

                if direction.includes_callees() {
                    if u_access == NodeReadAccess::Full
                        && has_non_opaque_denied_callee_meta(snap_graph, &u_meta, policy_opt)
                    {
                        filtered = true;
                    }
                    for link in
                        collect_direct_callees_meta(snap_graph, &u_meta, u_access, policy_opt)
                    {
                        let Some(neighbor) = snap_graph.try_get_node_meta(&link.node_id)? else {
                            continue;
                        };
                        let n_access = classify_node_meta_read_access(&neighbor, policy_opt);
                        if n_access == NodeReadAccess::Denied {
                            continue;
                        }
                        if let Some(existing) = candidates.get_mut(&neighbor.id) {
                            if existing.distance == current_depth + 1 {
                                existing.as_callee = true;
                                existing.discovered_from.insert(u_meta.id.clone());
                                existing.edge_kinds.extend(link.edge_kinds);
                                if existing.via_resource.is_none() {
                                    existing.via_resource = link.via_resource;
                                }
                            }
                        } else if candidates.len() >= MAX_EXPAND_CANDIDATES {
                            expansion_capped = true;
                        } else {
                            let mut from = BTreeSet::new();
                            from.insert(u_meta.id.clone());
                            candidates.insert(
                                neighbor.id.clone(),
                                ExpandedCandidate {
                                    node_id: neighbor.id.clone(),
                                    access: n_access,
                                    distance: current_depth + 1,
                                    is_seed: false,
                                    as_callee: true,
                                    as_caller: false,
                                    discovered_from: from,
                                    edge_kinds: link.edge_kinds,
                                    via_resource: link.via_resource,
                                },
                            );
                            next_layer_set.insert(neighbor.id.clone());
                        }
                    }
                }

                if direction.includes_callers() {
                    if has_non_opaque_denied_caller_meta(snap_graph, &u_meta, policy_opt) {
                        filtered = true;
                    }
                    for link in collect_direct_callers_meta(snap_graph, &u_meta, policy_opt) {
                        let Some(neighbor) = snap_graph.try_get_node_meta(&link.node_id)? else {
                            continue;
                        };
                        let n_access = classify_node_meta_read_access(&neighbor, policy_opt);
                        if n_access == NodeReadAccess::Denied {
                            continue;
                        }
                        if let Some(existing) = candidates.get_mut(&neighbor.id) {
                            if existing.distance == current_depth + 1 {
                                existing.as_caller = true;
                                existing.discovered_from.insert(u_meta.id.clone());
                                existing.edge_kinds.extend(link.edge_kinds);
                                if existing.via_resource.is_none() {
                                    existing.via_resource = link.via_resource;
                                }
                            }
                        } else if candidates.len() >= MAX_EXPAND_CANDIDATES {
                            expansion_capped = true;
                        } else {
                            let mut from = BTreeSet::new();
                            from.insert(u_meta.id.clone());
                            candidates.insert(
                                neighbor.id.clone(),
                                ExpandedCandidate {
                                    node_id: neighbor.id.clone(),
                                    access: n_access,
                                    distance: current_depth + 1,
                                    is_seed: false,
                                    as_callee: false,
                                    as_caller: true,
                                    discovered_from: from,
                                    edge_kinds: link.edge_kinds,
                                    via_resource: link.via_resource,
                                },
                            );
                            next_layer_set.insert(neighbor.id.clone());
                        }
                    }
                }
            }

            current_layer = next_layer_set.into_iter().collect();
            sort_node_ids_deterministically(snap_graph, &mut current_layer);
            if current_layer.is_empty() {
                break;
            }
        }

        let mut ordered: Vec<ExpandedCandidate> = candidates.into_values().collect();
        ordered.sort_by_cached_key(|c| {
            snap_graph.get_node_meta(&c.node_id).map_or_else(
                || (c.distance, String::new(), String::new(), c.node_id.clone()),
                |n| (c.distance, n.module.to_string(), n.name.clone(), n.id.clone()),
            )
        });

        let sup_ids: BTreeSet<&str> = if snap.pinned_snapshot {
            BTreeSet::new()
        } else {
            context_data
                .active_superpositions
                .iter()
                .map(|s| s.node_id.as_str())
                .collect()
        };

        let total_matching = ordered.len();
        let offset = snap.offset;
        let mut page_nodes: Vec<(Arc<SemanticNodeMeta>, NodeReadAccess)> = Vec::new();
        let mut page_items: Vec<Value> = Vec::new();
        let mut used_bytes: usize = 0;
        let mut truncation_reason: Option<&'static str> = None;

        for candidate in ordered.iter().skip(offset) {
            if page_items.len() >= limit {
                truncation_reason = Some("limit");
                break;
            }
            let Some(meta) = snap_graph.try_get_node_meta(&candidate.node_id)? else {
                continue;
            };
            let include_item_code = match code_mode {
                GroupCodeMode::All => true,
                GroupCodeMode::Seeds => candidate.is_seed,
                GroupCodeMode::None => false,
            };
            let item = format_grouped_item(
                snap_graph,
                &meta,
                candidate,
                include_item_code,
                sup_ids.contains(meta.id.as_str()),
            )?;
            let item_bytes = serde_json::to_string(&item).map_or(0, |s| s.len());
            if !page_items.is_empty() && used_bytes.saturating_add(item_bytes) > max_bytes {
                truncation_reason = Some("maxBytes");
                break;
            }
            used_bytes = used_bytes.saturating_add(item_bytes);
            page_nodes.push((meta, candidate.access));
            page_items.push(item);
        }

        let next_offset = offset.saturating_add(page_items.len());
        let has_more = next_offset < total_matching;
        if has_more && truncation_reason.is_none() {
            truncation_reason = Some("limit");
        } else if !has_more && expansion_capped {
            truncation_reason = Some("expansionLimit");
        }
        let truncated = has_more || expansion_capped;
        let next_cursor = has_more.then(|| {
            SnapshotCursor::new(snap_frontier, &snap.merkle_root, &query_hash, next_offset).encode()
        });

        let mut tracked_ids = Vec::new();
        let mut read_tracking_truncated = false;
        let read_tracked = if let Some(actor_id) = verified_actor {
            let cap = self.max_nodes_per_actor();
            for (node, _) in page_nodes.iter().take(cap) {
                self.record_with_mode(
                    actor_id,
                    node.id.clone(),
                    snap_frontier.to_owned(),
                    snap.pinned_snapshot,
                );
                tracked_ids.push(node.id.clone());
            }
            read_tracking_truncated = page_nodes.len() > tracked_ids.len();
            true
        } else {
            false
        };

        let mut out = json!({
            "ok": true,
            "view": "group",
            "frontier": snap_frontier,
            "baseFrontier": snap_frontier,
            "merkleRoot": snap.merkle_root,
            "pinnedSnapshot": snap.pinned_snapshot,
            "depth": depth,
            "direction": direction.as_str(),
            "codeMode": code_mode.as_str(),
            "count": page_items.len(),
            "totalMatching": total_matching,
            "offset": offset,
            "limit": limit,
            "maxBytes": max_bytes,
            "itemsBytes": used_bytes,
            "truncated": truncated,
            "truncationReason": truncation_reason,
            "nextCursor": next_cursor,
            "items": page_items,
            "readTracked": read_tracked,
            "trackedNodeIds": tracked_ids,
            "trackedCount": tracked_ids.len(),
            "readTrackingTruncated": read_tracking_truncated,
        });

        if snap.pinned_snapshot {
            out["currentFrontier"] = json!(live_frontier);
        }

        if include_context {
            let discovered = resolve_discovered(snap_graph)?;
            let group_ctx = build_grouped_context(
                snap_graph,
                &page_nodes,
                policy_opt,
                context_data,
                &discovered,
                snap.pinned_snapshot,
                raw_superpositions,
                &mut filtered,
            );
            out["contracts"] = group_ctx.contracts;
            out["contractsTruncated"] = json!(group_ctx.contracts_truncated);
            out["callers"] = group_ctx.callers;
            out["callersTruncated"] = json!(group_ctx.callers_truncated);
            out["verification"] = group_ctx.verification;
            out["hasActiveSuperposition"] = json!(group_ctx.has_active_superposition);
        }

        out["filtered"] = json!(filtered);
        if !denied_entries.is_empty() {
            out["denied"] = Value::Array(denied_entries);
        }
        if !missing_refs.is_empty() {
            out["missing"] = json!(missing_refs);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_single_symbol<W>(
        &self,
        graph: &SemanticGraph,
        frontier: &str,
        raw_ref: &str,
        args: &Value,
        now_unix: u64,
        sig_opt: Option<&str>,
        resolved: Option<&(&str, (ActorKeyPair, CapabilityPolicy))>,
        policy_opt: Option<&CapabilityPolicy>,
        context_data: ReadContextRef<'_>,
        resolve_discovered: W,
    ) -> Result<Value, String>
    where
        W: FnOnce(&SemanticGraph) -> Result<Arc<DiscoveredWitnessIndex>, String>,
    {
        let node_id = resolve_symbol_alias(graph, raw_ref)
            .ok_or_else(|| format!("Node not found: {raw_ref}"))?;
        let meta_arc = graph
            .try_get_node_meta(&node_id)?
            .ok_or_else(|| format!("Node not found: {node_id}"))?;
        let meta = meta_arc.as_ref();

        let access = classify_node_meta_read_access(meta, policy_opt);
        if access == NodeReadAccess::Denied {
            return Ok(reject_read(denied_read_reason_meta(meta), None));
        }

        let rendered = render_safe_code_for_meta(meta, graph)?;

        let read_tracked = match verify_signed_read(
            sig_opt,
            resolved,
            args,
            now_unix,
            &[raw_ref, node_id.as_str()],
        )? {
            SignedReadOutcome::Unsigned => false,
            SignedReadOutcome::Rejected(val) => return Ok(val),
            SignedReadOutcome::Verified(actor_id) => {
                self.record(actor_id, node_id.clone(), frontier.to_owned());
                true
            }
        };

        let include_context = args["includeContext"].as_bool().unwrap_or(true);
        let raw_superpositions = args["raw"].as_bool().unwrap_or(false);

        let mut out = json!({
            "ok": true,
            "frontier": frontier,
            "baseFrontier": frontier,
            "nodeId": meta.id,
            "symbol": format!("{}::{}", meta.module, meta.name),
            "module": meta.module,
            "file": effective_file_path_meta(meta),
            "kind": meta.kind,
            "language": meta.language,
            "signature": meta.contract.signature,
            "code": rendered,
            "readTracked": read_tracked,
        });
        if access == NodeReadAccess::ContractStub {
            out["redacted"] = json!(true);
            out["confidentialityMode"] = json!(meta.confidentiality_mode().as_str());
            if let Some(scope_id) = meta.confidentiality_scope() {
                out["scopeId"] = json!(scope_id);
            }
        } else if meta.kind.is_secret() {
            out["redacted"] = json!(true);
            if let Some(ref sm) = meta.secret_meta {
                out["scopeId"] = json!(sm.scope_id);
                out["valueKind"] = json!(sm.value_kind);
                out["requiredEnvs"] = json!(sm.required_envs);
                out["configuredEnvs"] = json!(sm.configured_envs);
                out["clientExposed"] = json!(sm.client_exposed);
            }
        }

        if include_context {
            let discovered = resolve_discovered(graph)?;
            let focal_inline_body =
                (access == NodeReadAccess::Full && meta.blob_ref.is_none()).then_some(rendered.as_str());
            let (has_sup, ctx_json) = build_symbol_context(
                graph,
                meta,
                access,
                focal_inline_body,
                policy_opt,
                context_data,
                &discovered,
                raw_superpositions,
            )?;
            out["hasActiveSuperposition"] = json!(has_sup);
            out["context"] = ctx_json;
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_projected_view(
        &self,
        graph: &SemanticGraph,
        frontier: &str,
        file_arg: Option<&str>,
        module_arg: Option<&str>,
        args: &Value,
        now_unix: u64,
        sig_opt: Option<&str>,
        resolved: Option<&(&str, (ActorKeyPair, CapabilityPolicy))>,
        policy_opt: Option<&CapabilityPolicy>,
        context_data: ReadContextRef<'_>,
    ) -> Result<Value, String> {
        let (view_kind, raw_target, matched_metas, canonical_target_label) =
            if let Some(raw_file) = file_arg {
                let norm = normalize_rel_path(raw_file);
                let mut exact = graph.get_node_metas_by_file(&norm);
                let resolved_path = if exact.is_empty() {
                    let suffix = format!("/{norm}");
                    let suffix_paths: Vec<String> = graph
                        .get_files()
                        .into_iter()
                        .filter(|fp| fp.ends_with(&suffix))
                        .collect();
                    if suffix_paths.len() == 1 {
                        let matched_fp = suffix_paths.into_iter().next().unwrap_or(norm);
                        exact = graph.get_node_metas_by_file(&matched_fp);
                        matched_fp
                    } else {
                        norm
                    }
                } else {
                    norm
                };
                if exact.is_empty() {
                    return Err(format!("File not found: {raw_file}"));
                }
                (
                    "file",
                    format!("file:{raw_file}"),
                    exact,
                    format!("file:{resolved_path}"),
                )
            } else if let Some(raw_module) = module_arg {
                let norm_dunder = raw_module.replace('/', "__").replace("::", "__");
                let norm_slash = raw_module.replace("__", "/").replace("::", "/");
                let mut matched = graph.get_node_metas_by_module(raw_module);
                if matched.is_empty() && norm_dunder != raw_module {
                    matched = graph.get_node_metas_by_module(&norm_dunder);
                }
                if matched.is_empty() {
                    for candidate_mod in graph.get_modules() {
                        if candidate_mod == raw_module
                            || candidate_mod == norm_dunder
                            || candidate_mod.replace("__", "/") == norm_slash
                        {
                            matched.extend(graph.get_node_metas_by_module(&candidate_mod));
                        }
                    }
                }
                if matched.is_empty() {
                    return Err(format!("Module not found: {raw_module}"));
                }
                let resolved_mod = matched[0].module.clone();
                (
                    "module",
                    format!("module:{raw_module}"),
                    matched,
                    format!("module:{resolved_mod}"),
                )
            } else {
                return Err("ket_read requires nodeId, symbol, file, or module".to_string());
            };

        let mut visible: Vec<(&SemanticNodeMeta, NodeReadAccess)> = Vec::new();
        let mut denied_opaque = false;
        let mut denied_secret = false;
        let mut denied_count = 0usize;

        for meta in &matched_metas {
            let access = classify_node_meta_read_access(meta, policy_opt);
            if access == NodeReadAccess::Denied {
                denied_count += 1;
                if meta.is_opaque_scope() {
                    denied_opaque = true;
                } else if meta.kind.is_secret() {
                    denied_secret = true;
                }
            } else {
                visible.push((meta.as_ref(), access));
            }
        }

        if visible.is_empty() {
            let reason = if denied_opaque {
                "opaque_scope_read_denied"
            } else if denied_secret {
                "secret_scope_read_denied"
            } else {
                "read_module_denied"
            };
            return Ok(reject_read(reason, None));
        }

        let access_by_id: BTreeMap<&str, NodeReadAccess> =
            visible.iter().map(|(n, a)| (n.id.as_str(), *a)).collect();
        let raw_visible_refs: Vec<&SemanticNodeMeta> = visible.iter().map(|(n, _)| *n).collect();
        let ordered = graph.order_module_node_metas(&raw_visible_refs);

        let sup_ids: BTreeSet<&str> = context_data
            .active_superpositions
            .iter()
            .map(|s| s.node_id.as_str())
            .collect();

        let (numbered_code, line_count, symbols, any_redacted, any_superposition) =
            project_node_metas_with_line_numbers(
                graph,
                &ordered,
                &access_by_id,
                policy_opt,
                &sup_ids,
            )?;

        let read_tracked_actor = match verify_signed_read(
            sig_opt,
            resolved,
            args,
            now_unix,
            &[raw_target.as_str(), canonical_target_label.as_str()],
        )? {
            SignedReadOutcome::Unsigned => None,
            SignedReadOutcome::Rejected(val) => return Ok(val),
            SignedReadOutcome::Verified(actor_id) => Some(actor_id),
        };

        let mut tracked_ids = Vec::new();
        let mut read_tracking_truncated = false;
        let read_tracked = if let Some(actor_id) = read_tracked_actor {
            let cap = MAX_FILE_READ_TRACKED_SYMBOLS.min(self.max_nodes_per_actor());
            for node in ordered.iter().take(cap) {
                self.record(actor_id, node.id.clone(), frontier.to_owned());
                tracked_ids.push(node.id.clone());
            }
            read_tracking_truncated = ordered.len() > tracked_ids.len();
            true
        } else {
            false
        };

        let primary = ordered[0];
        let resolved_file = ordered.iter().find_map(|n| effective_file_path_meta(n));
        let mut out = json!({
            "ok": true,
            "view": view_kind,
            "frontier": frontier,
            "baseFrontier": frontier,
            "file": resolved_file,
            "module": primary.module,
            "language": primary.language,
            "lineCount": line_count,
            "code": numbered_code,
            "symbols": symbols,
            "hasActiveSuperposition": any_superposition,
            "readTracked": read_tracked,
            "trackedNodeIds": tracked_ids,
            "trackedCount": tracked_ids.len(),
            "readTrackingTruncated": read_tracking_truncated,
            "filtered": denied_count > 0,
        });
        if any_redacted {
            out["redacted"] = json!(true);
        }
        if any_superposition {
            let ordered_ids: BTreeSet<&str> = ordered.iter().map(|n| n.id.as_str()).collect();
            let matching_sups: Vec<SuperpositionNode> = context_data
                .active_superpositions
                .iter()
                .filter(|s| ordered_ids.contains(s.node_id.as_str()))
                .cloned()
                .collect();
            let raw_superpositions = args["raw"].as_bool().unwrap_or(false);
            let rendered_sups = format_superpositions_for_mcp(
                &matching_sups,
                graph,
                policy_opt,
                None,
                Some(context_data.finality),
                raw_superpositions,
            );
            if !rendered_sups.is_empty() {
                out["activeSuperpositions"] = Value::Array(rendered_sups);
            }
        }
        Ok(out)
    }

    fn max_nodes_per_actor(&self) -> usize {
        self.0.lock().unwrap().max_nodes_per_actor
    }
}

enum SignedReadOutcome<'a> {
    Unsigned,
    Rejected(Value),
    Verified(&'a str),
}

fn verify_signed_read<'a>(
    sig_opt: Option<&str>,
    resolved: Option<&'a (&'a str, (ActorKeyPair, CapabilityPolicy))>,
    args: &Value,
    now_unix: u64,
    accepted_targets: &[&str],
) -> Result<SignedReadOutcome<'a>, String> {
    let Some(sig) = sig_opt else {
        return Ok(SignedReadOutcome::Unsigned);
    };
    let Some((actor_id, (kp, _))) = resolved else {
        return Ok(SignedReadOutcome::Rejected(reject_read(
            "actorId is required for signed ket_read",
            None,
        )));
    };
    let Some(timestamp) = args["timestamp"].as_u64() else {
        return Ok(SignedReadOutcome::Rejected(reject_read(
            "timestamp is required for signed ket_read",
            None,
        )));
    };
    if timestamp.saturating_add(READ_SIGNATURE_MAX_AGE_SECS) < now_unix
        || timestamp > now_unix.saturating_add(READ_SIGNATURE_MAX_AGE_SECS)
    {
        return Ok(SignedReadOutcome::Rejected(reject_read(
            "Stale or out-of-window ket_read timestamp",
            None,
        )));
    }
    let mut verified = false;
    let mut checked = BTreeSet::new();
    for &target in accepted_targets {
        if !checked.insert(target) {
            continue;
        }
        let payload = canonical_read_payload(actor_id, target, timestamp)?;
        if kp.verify_bytes(&payload, sig) {
            verified = true;
            break;
        }
    }
    if !verified {
        return Ok(SignedReadOutcome::Rejected(reject_read(
            "Invalid ML-DSA-87 readSignature",
            None,
        )));
    }
    Ok(SignedReadOutcome::Verified(actor_id))
}

fn format_ref_summary(graph: &SemanticGraph, link: &ReferenceLink) -> Option<Value> {
    let meta = graph.get_node_meta(&link.node_id)?;
    let mut item = json!({
        "nodeId": meta.id,
        "symbol": format!("{}::{}", meta.module, meta.name),
        "module": meta.module,
        "name": meta.name,
        "kind": meta.kind,
        "signature": meta.contract.signature,
        "edgeKinds": link.edge_kinds.iter().cloned().collect::<Vec<_>>(),
    });
    if let Some(ref via) = link.via_resource {
        item["viaResource"] = json!(via);
    }
    Some(item)
}

const fn to_asset_access_level(access: NodeReadAccess) -> AssetAccessLevel {
    match access {
        NodeReadAccess::Full => AssetAccessLevel::Full,
        NodeReadAccess::ContractStub => AssetAccessLevel::ContractStub,
        NodeReadAccess::RedactedSecret => AssetAccessLevel::RedactedSecret,
        NodeReadAccess::Denied => AssetAccessLevel::Denied,
    }
}

struct PolicyAssetVisibility<'a>(Option<&'a CapabilityPolicy>);

impl AssetVisibilityPolicy for PolicyAssetVisibility<'_> {
    fn classify(&self, meta: &SemanticNodeMeta) -> AssetAccessLevel {
        to_asset_access_level(classify_node_meta_read_access(meta, self.0))
    }
}

fn format_asset_relationship_entry(entry: &AssetContextEntry) -> Value {
    let mut item = json!({
        "nodeId": entry.node_id,
        "symbol": entry.symbol,
        "module": entry.module,
        "name": entry.name,
        "file": entry.file,
        "kind": entry.kind,
        "language": entry.language,
        "signature": entry.signature,
        "direction": entry.direction.as_str(),
        "relation": entry.relation.as_str(),
        "edgeKinds": entry.edge_kinds,
        "depth": entry.depth,
    });
    if let Some(ref via) = entry.via_resource {
        item["viaResource"] = json!(via);
    }
    if entry.redacted {
        item["redacted"] = json!(true);
        if let Some(ref mode) = entry.confidentiality_mode {
            item["confidentialityMode"] = json!(mode);
        }
    }
    item
}

#[allow(clippy::too_many_arguments)]
fn build_symbol_context(
    graph: &SemanticGraph,
    node: &SemanticNodeMeta,
    access: NodeReadAccess,
    focal_inline_body: Option<&str>,
    policy_opt: Option<&CapabilityPolicy>,
    context_data: ReadContextRef<'_>,
    discovered: &DiscoveredWitnessIndex,
    raw_superpositions: bool,
) -> Result<(bool, Value), String> {
    let is_asset = is_asset_or_resource_meta(node);
    let (
        outgoing_entries,
        outgoing_truncated,
        incoming_entries,
        incoming_truncated,
        external_imports,
        internal_imports,
        sibling_types,
        asset_context_fields,
    ) = if is_asset {
        let provider = ket_lang::ResourceRegistryRelationshipProvider::builtin();
        let visibility = PolicyAssetVisibility(policy_opt);
        let res = build_asset_context(
            graph,
            node,
            to_asset_access_level(access),
            focal_inline_body,
            &visibility,
            &provider,
            AssetContextLimits::default(),
        )?;
        let relationships: Vec<Value> = res
            .relationships
            .iter()
            .map(format_asset_relationship_entry)
            .collect();
        let outgoing_entries: Vec<Value> = res
            .relationships
            .iter()
            .filter(|e| e.direction == ResourceRelationDirection::Outgoing)
            .map(format_asset_relationship_entry)
            .collect();
        let incoming_entries: Vec<Value> = res
            .relationships
            .iter()
            .filter(|e| e.direction == ResourceRelationDirection::Incoming)
            .map(format_asset_relationship_entry)
            .collect();
        let truncation_reason = res
            .truncation_reason
            .map(AssetContextTruncationReason::as_str);
        let resource_context = json!({
            "provider": res.provider,
            "limits": {
                "maxDepth": res.limits.max_depth,
                "maxReferences": res.limits.max_references,
                "maxBytes": res.limits.max_bytes,
                "maxMetadataBlocks": res.limits.max_metadata_blocks,
            },
            "truncated": res.truncated,
            "truncationReason": truncation_reason,
        });
        (
            outgoing_entries,
            res.outgoing_truncated,
            incoming_entries,
            res.incoming_truncated,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Some((
                relationships,
                res.truncated,
                truncation_reason,
                resource_context,
            )),
        )
    } else {
        let outgoing_links = collect_direct_callees_meta(graph, node, access, policy_opt);
        let outgoing_truncated = outgoing_links.len() > MAX_CONTEXT_REFS;
        let outgoing_entries: Vec<Value> = outgoing_links
            .iter()
            .take(MAX_CONTEXT_REFS)
            .filter_map(|l| format_ref_summary(graph, l))
            .collect();

        let incoming_links = collect_direct_callers_meta(graph, node, policy_opt);
        let incoming_truncated = incoming_links.len() > MAX_CONTEXT_REFS;
        let incoming_entries: Vec<Value> = incoming_links
            .iter()
            .take(MAX_CONTEXT_REFS)
            .filter_map(|l| format_ref_summary(graph, l))
            .collect();

        let mut external_imports_seen: BTreeSet<(String, String, bool)> = BTreeSet::new();
        let mut internal_import_ids: BTreeSet<NodeId> = BTreeSet::new();
        let mut sibling_types: Vec<Value> = Vec::new();

        for sibling in graph.get_node_metas_by_module(&node.module) {
            let sib_access = classify_node_meta_read_access(&sibling, policy_opt);
            if sib_access == NodeReadAccess::Denied {
                continue;
            }
            if sibling.id != node.id && matches!(sibling.kind, NodeKind::Type | NodeKind::Class) {
                sibling_types.push(json!({
                    "nodeId": sibling.id,
                    "symbol": format!("{}::{}", sibling.module, sibling.name),
                    "name": sibling.name,
                    "kind": sibling.kind,
                    "signature": sibling.contract.signature,
                }));
            }
            if sib_access == NodeReadAccess::Full {
                for ei in &sibling.external_imports {
                    external_imports_seen.insert((
                        ei.specifier.to_string(),
                        ei.clause.to_string(),
                        ei.is_type_only,
                    ));
                }
                for edge in &sibling.edges {
                    if let Some(target) = graph.get_node_meta(&edge.to) {
                        if target.module != node.module
                            && !target.kind.is_polyglot_resource()
                            && classify_node_meta_read_access(&target, policy_opt)
                                != NodeReadAccess::Denied
                        {
                            internal_import_ids.insert(target.id.clone());
                        }
                    }
                }
            } else if sib_access == NodeReadAccess::ContractStub {
                for ref_id in extract_contract_refs(&sibling.contract, sibling.is_span_indexed()) {
                    if let Some(target) = graph.get_node_meta(&ref_id) {
                        if target.module != node.module
                            && classify_node_meta_read_access(&target, policy_opt)
                                != NodeReadAccess::Denied
                        {
                            internal_import_ids.insert(target.id.clone());
                        }
                    }
                }
            }
        }

        let external_imports: Vec<Value> = external_imports_seen
            .into_iter()
            .map(|(specifier, clause, is_type_only)| {
                json!({
                    "specifier": specifier,
                    "clause": clause,
                    "isTypeOnly": is_type_only,
                })
            })
            .collect();
        let internal_imports: Vec<Value> = internal_import_ids
            .into_iter()
            .filter_map(|id| graph.get_node_meta(&id))
            .map(|target| {
                json!({
                    "nodeId": target.id,
                    "symbol": format!("{}::{}", target.module, target.name),
                    "module": target.module,
                    "name": target.name,
                    "kind": target.kind,
                    "signature": target.contract.signature,
                })
            })
            .collect();
        (
            outgoing_entries,
            outgoing_truncated,
            incoming_entries,
            incoming_truncated,
            external_imports,
            internal_imports,
            sibling_types,
            None,
        )
    };

    let mut witnesses: Vec<Value> = Vec::new();
    for w in iter_registered_witnesses(context_data.registered_witnesses)
        .filter(|w| w.target_nodes.iter().any(|t| t == &node.id))
    {
        if is_suite_source_denied(graph, w.id, policy_opt) {
            continue;
        }
        witnesses.push(json!({
            "id": w.id,
            "kind": w.kind,
            "description": w.description,
            "status": w.status,
        }));
    }
    for w in discovered.witnesses_for_node_meta_owned(graph, node)? {
        if is_suite_source_denied(graph, &w.id, policy_opt) {
            continue;
        }
        witnesses.push(json!({
            "id": w.id,
            "kind": w.kind,
            "description": w.description,
            "status": w.status,
        }));
    }

    let active_sup = context_data
        .active_superpositions
        .iter()
        .find(|s| s.node_id == node.id);
    let has_active_sup = active_sup.is_some();

    let causal_conflicts: Vec<Value> = context_data
        .active_causal_conflicts
        .iter()
        .filter(|c| {
            let mentions_node = c.patch_id == format!("stale_consumer:{}", node.id)
                || match &c.assumption {
                    ket_core::Assumption::Contract { node_id, .. }
                    | ket_core::Assumption::BehaviorTag { node_id, .. } => node_id == &node.id,
                    ket_core::Assumption::Query { target, .. } => {
                        target == &node.id || target == &node.module
                    }
                };
            mentions_node
        })
        .map(|c| {
            json!({
                "patchId": c.patch_id,
                "reason": c.reason,
            })
        })
        .collect();

    let superposition_json = active_sup.and_then(|sup| {
        if raw_superpositions {
            serialize_raw_superpositions(std::slice::from_ref(sup), graph, policy_opt)
                .into_iter()
                .next()
        } else {
            render_superposition(sup, graph, policy_opt, None, Some(context_data.finality))
        }
    });

    let conflict_summary = if let Some(sup) = active_sup {
        let ids: Vec<&str> = sup.variants.iter().map(|v| v.patch_id.as_str()).collect();
        Some(format!(
            "Active superposition with {} competing variants ({})",
            ids.len(),
            ids.join(", ")
        ))
    } else if !causal_conflicts.is_empty() {
        Some(format!(
            "{} active causal conflict(s) affecting this node",
            causal_conflicts.len()
        ))
    } else {
        None
    };

    let mut ctx = json!({
        "callees": outgoing_entries,
        "calleesTruncated": outgoing_truncated,
        "callers": incoming_entries,
        "callersTruncated": incoming_truncated,
        "imports": {
            "external": external_imports,
            "internal": internal_imports,
        },
        "types": sibling_types,
        "witnesses": witnesses,
        "hasActiveSuperposition": has_active_sup,
        "superposition": superposition_json,
        "causalConflicts": causal_conflicts,
        "conflictSummary": conflict_summary,
    });
    if let Some((relationships, relationships_truncated, truncation_reason, resource_context)) =
        asset_context_fields
    {
        ctx["relationships"] = Value::Array(relationships);
        ctx["relationshipsTruncated"] = json!(relationships_truncated);
        ctx["truncationReason"] = json!(truncation_reason);
        ctx["resourceContext"] = resource_context;
    }

    Ok((has_active_sup, ctx))
}

fn generate_safe_file_imports_meta(
    graph: &SemanticGraph,
    ordered: &[&SemanticNodeMeta],
    access_by_id: &BTreeMap<&str, NodeReadAccess>,
    policy_opt: Option<&CapabilityPolicy>,
) -> Vec<String> {
    let Some(first) = ordered.first() else {
        return Vec::new();
    };
    let lang = first.language.as_str();
    let module = first.module.as_str();
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();

    match lang {
        "ts" | "tsx" => {
            let mut by_spec: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> =
                BTreeMap::new();
            for node in ordered {
                let access = access_by_id
                    .get(node.id.as_str())
                    .copied()
                    .unwrap_or(NodeReadAccess::Full);
                let target_ids: Vec<String> = if access == NodeReadAccess::Full {
                    node.edges.iter().map(|e| e.to.to_string()).collect()
                } else {
                    extract_contract_refs(&node.contract, node.is_span_indexed())
                };
                for tid in target_ids {
                    if let Some(target) = graph.get_node_meta(&tid) {
                        if matches!(target.language.as_str(), "ts" | "tsx")
                            && target.module != module
                            && classify_node_meta_read_access(&target, policy_opt)
                                != NodeReadAccess::Denied
                        {
                            let spec = format!("./{}", target.module.replace("__", "/"));
                            let entry = by_spec.entry(spec).or_default();
                            if target.kind == NodeKind::Type {
                                entry.1.insert(target.name.clone());
                            } else {
                                entry.0.insert(target.name.clone());
                            }
                        }
                    }
                }
            }
            for (spec, (vals, types)) in by_spec {
                if !vals.is_empty() {
                    let list = vals.into_iter().collect::<Vec<_>>().join(", ");
                    let line = format!("import {{ {list} }} from \"{spec}\";");
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
                if !types.is_empty() {
                    let list = types.into_iter().collect::<Vec<_>>().join(", ");
                    let line = format!("import type {{ {list} }} from \"{spec}\";");
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
            }
            for node in ordered {
                if access_by_id.get(node.id.as_str()) != Some(&NodeReadAccess::Full) {
                    continue;
                }
                for ei in &node.external_imports {
                    let line = if ei.is_type_only {
                        format!("import type {} from \"{}\";", ei.clause, ei.specifier)
                    } else {
                        format!("import {} from \"{}\";", ei.clause, ei.specifier)
                    };
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
            }
        }
        "py" => {
            for node in ordered {
                if access_by_id.get(node.id.as_str()) != Some(&NodeReadAccess::Full) {
                    continue;
                }
                for ei in &node.external_imports {
                    let line = if ei.clause.is_empty() {
                        format!("import {}", ei.specifier)
                    } else {
                        format!("from {} import {}", ei.specifier, ei.clause)
                    };
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
            }
            let mut by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for node in ordered {
                let access = access_by_id
                    .get(node.id.as_str())
                    .copied()
                    .unwrap_or(NodeReadAccess::Full);
                let target_ids: Vec<String> = if access == NodeReadAccess::Full {
                    node.edges.iter().map(|e| e.to.to_string()).collect()
                } else {
                    extract_contract_refs(&node.contract, node.is_span_indexed())
                };
                for tid in target_ids {
                    if let Some(target) = graph.get_node_meta(&tid) {
                        if target.language == "py"
                            && target.module != module
                            && classify_node_meta_read_access(&target, policy_opt)
                                != NodeReadAccess::Denied
                        {
                            by_mod
                                .entry(target.module.replace("__", "."))
                                .or_default()
                                .insert(target.name.clone());
                        }
                    }
                }
            }
            for (py_mod, names) in by_mod {
                let list = names.into_iter().collect::<Vec<_>>().join(", ");
                let line = format!("from {py_mod} import {list}");
                if seen.insert(line.clone()) {
                    lines.push(line);
                }
            }
        }
        "rs" => {
            for node in ordered {
                let access = access_by_id
                    .get(node.id.as_str())
                    .copied()
                    .unwrap_or(NodeReadAccess::Full);
                let target_ids: Vec<String> = if access == NodeReadAccess::Full {
                    node.edges.iter().map(|e| e.to.to_string()).collect()
                } else {
                    extract_contract_refs(&node.contract, node.is_span_indexed())
                };
                for tid in target_ids {
                    if let Some(target) = graph.get_node_meta(&tid) {
                        if target.language == "rs"
                            && target.module != module
                            && classify_node_meta_read_access(&target, policy_opt)
                                != NodeReadAccess::Denied
                        {
                            let rust_mod = target
                                .module
                                .rsplit_once("__src__")
                                .map_or(target.module.as_str(), |(_, name)| name)
                                .replace("__", "::");
                            let line = format!("use crate::{rust_mod}::{};", target.name);
                            if seen.insert(line.clone()) {
                                lines.push(line);
                            }
                        }
                    }
                }
            }
            for node in ordered {
                if access_by_id.get(node.id.as_str()) != Some(&NodeReadAccess::Full) {
                    continue;
                }
                for ei in &node.external_imports {
                    if seen.insert(ei.clause.to_string()) {
                        lines.push(ei.clause.to_string());
                    }
                }
            }
        }
        _ => {}
    }

    lines
}

fn project_node_metas_with_line_numbers(
    graph: &SemanticGraph,
    ordered: &[&SemanticNodeMeta],
    access_by_id: &BTreeMap<&str, NodeReadAccess>,
    policy_opt: Option<&CapabilityPolicy>,
    sup_ids: &BTreeSet<&str>,
) -> Result<(String, usize, Vec<Value>, bool, bool), String> {
    let mut lines: Vec<String> = Vec::new();
    let mut symbols: Vec<Value> = Vec::new();
    let mut any_redacted = false;
    let mut any_superposition = false;

    if ordered.len() == 1 && ordered[0].kind == NodeKind::Asset {
        let asset_meta = ordered[0];
        let body = if asset_meta.blob_ref.is_some() && asset_meta.body_byte_len == 0 {
            format!(
                "/* binary asset: {} ({} bytes) */",
                asset_meta
                    .blob_ref
                    .as_ref()
                    .map_or("", |b| b.media_type.as_str()),
                asset_meta.blob_ref.as_ref().map_or(0, |b| b.byte_len)
            )
        } else {
            let asset = graph
                .try_get_node_arc(&asset_meta.id)?
                .ok_or_else(|| format!("Node not found: {}", asset_meta.id))?;
            asset.body.clone()
        };
        for l in body.lines() {
            lines.push(l.to_string());
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        let end_line = lines.len();
        let has_sup = sup_ids.contains(asset_meta.id.as_str());
        any_superposition |= has_sup;
        let mut sym = json!({
            "nodeId": asset_meta.id,
            "symbol": format!("{}::{}", asset_meta.module, asset_meta.name),
            "name": asset_meta.name,
            "kind": asset_meta.kind,
            "startLine": 1,
            "endLine": end_line,
        });
        if has_sup {
            sym["hasActiveSuperposition"] = json!(true);
        }
        symbols.push(sym);
    } else {
        if let Some(directive) = ordered.iter().find_map(|n| n.directive.as_deref()) {
            lines.push(format!("\"{directive}\";"));
        }
        let imports = generate_safe_file_imports_meta(graph, ordered, access_by_id, policy_opt);
        if !imports.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.extend(imports);
        }

        for meta in ordered {
            let access = access_by_id
                .get(meta.id.as_str())
                .copied()
                .unwrap_or(NodeReadAccess::Full);
            let (rendered, leading_trivia) = if access == NodeReadAccess::Full {
                let full_node = graph
                    .try_get_node_arc(&meta.id)?
                    .ok_or_else(|| format!("Node not found: {}", meta.id))?;
                (
                    render_safe_node_code(&full_node, graph)?,
                    full_node.leading_trivia.clone(),
                )
            } else {
                (render_safe_code_for_meta(meta, graph)?, None)
            };
            let trimmed = rendered.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !lines.is_empty() {
                lines.push(String::new());
            }
            let block = if access == NodeReadAccess::Full {
                if let Some(trivia) = leading_trivia
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    format!("{trivia}\n{trimmed}")
                } else {
                    trimmed.to_string()
                }
            } else {
                trimmed.to_string()
            };
            let start_line = lines.len() + 1;
            for l in block.lines() {
                lines.push(l.to_string());
            }
            let end_line = lines.len();
            let is_redacted = matches!(
                access,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret
            );
            any_redacted |= is_redacted;
            let has_sup = sup_ids.contains(meta.id.as_str());
            any_superposition |= has_sup;

            let mut sym = json!({
                "nodeId": meta.id,
                "symbol": format!("{}::{}", meta.module, meta.name),
                "name": meta.name,
                "kind": meta.kind,
                "startLine": start_line,
                "endLine": end_line,
            });
            if is_redacted {
                sym["redacted"] = json!(true);
                if access == NodeReadAccess::ContractStub {
                    sym["confidentialityMode"] = json!(meta.confidentiality_mode().as_str());
                }
            }
            if has_sup {
                sym["hasActiveSuperposition"] = json!(true);
            }
            symbols.push(sym);
        }
    }

    let line_count = lines.len();
    let numbered = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| format!("{}: {line}", idx + 1))
        .collect::<Vec<_>>()
        .join("\n");

    Ok((
        numbered,
        line_count,
        symbols,
        any_redacted,
        any_superposition,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpandDirection {
    Callees,
    Callers,
    Both,
}

impl ExpandDirection {
    fn parse(args: &Value) -> Result<Self, String> {
        match args.get("direction") {
            None | Some(Value::Null) => Ok(Self::Both),
            Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "both" => Ok(Self::Both),
                "callees" | "dependencies" => Ok(Self::Callees),
                "callers" => Ok(Self::Callers),
                other => Err(format!(
                    "Unsupported direction '{other}': expected 'callees', 'dependencies', 'callers', or 'both'"
                )),
            },
            Some(_) => Err("direction must be a string".to_string()),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Callees => "callees",
            Self::Callers => "callers",
            Self::Both => "both",
        }
    }

    const fn includes_callees(self) -> bool {
        matches!(self, Self::Callees | Self::Both)
    }

    const fn includes_callers(self) -> bool {
        matches!(self, Self::Callers | Self::Both)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupCodeMode {
    All,
    Seeds,
    None,
}

impl GroupCodeMode {
    fn parse(args: &Value) -> Result<Self, String> {
        match args.get("codeMode") {
            None | Some(Value::Null) => Ok(Self::All),
            Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "all" => Ok(Self::All),
                "seeds" => Ok(Self::Seeds),
                "none" => Ok(Self::None),
                other => Err(format!(
                    "Unsupported codeMode '{other}': expected 'all', 'seeds', or 'none'"
                )),
            },
            Some(_) => Err("codeMode must be a string".to_string()),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Seeds => "seeds",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
struct ExpandedCandidate {
    node_id: NodeId,
    access: NodeReadAccess,
    distance: usize,
    is_seed: bool,
    as_callee: bool,
    as_caller: bool,
    discovered_from: BTreeSet<NodeId>,
    edge_kinds: BTreeSet<String>,
    via_resource: Option<NodeId>,
}

impl ExpandedCandidate {
    const fn relation_label(&self) -> &'static str {
        if self.is_seed {
            "seed"
        } else if self.as_caller && self.as_callee {
            "caller_and_callee"
        } else if self.as_caller {
            "caller"
        } else {
            "callee"
        }
    }
}

struct GroupedContextSummary {
    contracts: Value,
    contracts_truncated: bool,
    callers: Value,
    callers_truncated: bool,
    verification: Value,
    has_active_superposition: bool,
}

fn parse_optional_trimmed_str(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(format!("{key} must be a string")),
    }
}

fn parse_optional_string_list(args: &Value, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err(format!("{key} must not be empty"));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("{key}[{idx}] must be a non-empty string"))?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(format!("{key} must be an array of non-empty strings")),
    }
}

fn parse_optional_bool(args: &Value, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn parse_group_depth(args: &Value) -> Result<usize, String> {
    match args.get("depth") {
        None | Some(Value::Null) => Ok(0),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                format!("depth must be an integer between 0 and {MAX_EXPAND_DEPTH}")
            })?;
            let depth = n as usize;
            if depth > MAX_EXPAND_DEPTH {
                return Err(format!(
                    "depth {depth} exceeds maximum bounded expansion depth {MAX_EXPAND_DEPTH}"
                ));
            }
            Ok(depth)
        }
    }
}

fn parse_group_limit(args: &Value) -> Result<usize, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(DEFAULT_GROUP_LIMIT),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "limit must be a positive integer".to_string())?;
            if n == 0 {
                return Err("limit must be at least 1".to_string());
            }
            Ok((n as usize).min(MAX_GROUP_LIMIT))
        }
    }
}

fn parse_group_max_bytes(args: &Value) -> Result<usize, String> {
    match args.get("maxBytes") {
        None | Some(Value::Null) => Ok(DEFAULT_GROUP_MAX_BYTES),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| {
                    format!(
                        "maxBytes must be an integer between {MIN_GROUP_MAX_BYTES} and {MAX_GROUP_MAX_BYTES}"
                    )
                })?;
            let bytes = n as usize;
            if !(MIN_GROUP_MAX_BYTES..=MAX_GROUP_MAX_BYTES).contains(&bytes) {
                return Err(format!(
                    "maxBytes must be between {MIN_GROUP_MAX_BYTES} and {MAX_GROUP_MAX_BYTES}"
                ));
            }
            Ok(bytes)
        }
    }
}

fn denied_read_reason_meta(meta: &SemanticNodeMeta) -> &'static str {
    if meta.is_opaque_scope() {
        "opaque_scope_read_denied"
    } else if meta.kind.is_secret() {
        "secret_scope_read_denied"
    } else {
        "read_module_denied"
    }
}

fn sort_node_ids_deterministically(graph: &SemanticGraph, ids: &mut [NodeId]) {
    ids.sort_by_cached_key(|id| {
        graph.get_node_meta(id).map_or_else(
            || (String::new(), String::new(), id.clone()),
            |n| (n.module.to_string(), n.name.clone(), n.id.clone()),
        )
    });
}

fn has_non_opaque_denied_callee_meta(
    graph: &SemanticGraph,
    node: &SemanticNodeMeta,
    policy_opt: Option<&CapabilityPolicy>,
) -> bool {
    let Some(policy) = policy_opt else {
        return false;
    };
    node.edges.iter().any(|e| {
        graph.get_node_meta(&e.to).is_some_and(|n| {
            !n.is_opaque_scope()
                && classify_node_meta_read_access(&n, Some(policy)) == NodeReadAccess::Denied
        })
    })
}

fn has_non_opaque_denied_caller_meta(
    graph: &SemanticGraph,
    node: &SemanticNodeMeta,
    policy_opt: Option<&CapabilityPolicy>,
) -> bool {
    let Some(policy) = policy_opt else {
        return false;
    };
    graph.incoming_referrers(&node.id).iter().any(|cid| {
        graph.get_node_meta(cid).is_some_and(|n| {
            !n.is_opaque_scope()
                && classify_node_meta_read_access(&n, Some(policy)) == NodeReadAccess::Denied
        })
    })
}

fn format_grouped_item(
    graph: &SemanticGraph,
    node: &SemanticNodeMeta,
    candidate: &ExpandedCandidate,
    include_code: bool,
    has_active_sup: bool,
) -> Result<Value, String> {
    let mut item = json!({
        "nodeId": node.id,
        "symbol": format!("{}::{}", node.module, node.name),
        "module": node.module,
        "name": node.name,
        "file": effective_file_path_meta(node),
        "kind": node.kind,
        "language": node.language,
        "signature": node.contract.signature,
        "distance": candidate.distance,
        "relation": candidate.relation_label(),
        "hasActiveSuperposition": has_active_sup,
    });
    if !node.contract.behavior_tags.is_empty() {
        item["behaviorTags"] = json!(node.contract.behavior_tags);
    }
    if include_code {
        item["code"] = json!(render_safe_code_for_meta(node, graph)?);
    }
    if candidate.access == NodeReadAccess::ContractStub {
        item["redacted"] = json!(true);
        item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
        if let Some(scope_id) = node.confidentiality_scope() {
            item["scopeId"] = json!(scope_id);
        }
    } else if candidate.access == NodeReadAccess::RedactedSecret {
        item["redacted"] = json!(true);
        if let Some(ref sm) = node.secret_meta {
            item["scopeId"] = json!(sm.scope_id);
            item["valueKind"] = json!(sm.value_kind);
            item["requiredEnvs"] = json!(sm.required_envs);
            item["configuredEnvs"] = json!(sm.configured_envs);
            item["clientExposed"] = json!(sm.client_exposed);
        }
    }
    if !candidate.is_seed {
        item["discoveredFrom"] = json!(candidate
            .discovered_from
            .iter()
            .cloned()
            .collect::<Vec<_>>());
        item["edgeKinds"] = json!(candidate.edge_kinds.iter().cloned().collect::<Vec<_>>());
        if let Some(ref via) = candidate.via_resource {
            item["viaResource"] = json!(via);
        }
    }
    Ok(item)
}

struct MergedCaller {
    edge_kinds: BTreeSet<String>,
    via_resource: Option<NodeId>,
    targets: BTreeSet<NodeId>,
}

#[allow(clippy::too_many_arguments)]
fn build_grouped_context(
    graph: &SemanticGraph,
    page_nodes: &[(Arc<SemanticNodeMeta>, NodeReadAccess)],
    policy_opt: Option<&CapabilityPolicy>,
    context_data: ReadContextRef<'_>,
    discovered: &DiscoveredWitnessIndex,
    pinned_snapshot: bool,
    raw_superpositions: bool,
    filtered: &mut bool,
) -> GroupedContextSummary {
    let returned_ids: BTreeSet<&str> = page_nodes.iter().map(|(n, _)| n.id.as_str()).collect();

    let mut contract_map: BTreeMap<NodeId, (Arc<SemanticNodeMeta>, NodeReadAccess)> = BTreeMap::new();
    for (node, access) in page_nodes {
        let access = *access;
        if access == NodeReadAccess::Full
            && has_non_opaque_denied_callee_meta(graph, node, policy_opt)
        {
            *filtered = true;
        }
        for link in collect_direct_callees_meta(graph, node, access, policy_opt) {
            if returned_ids.contains(link.node_id.as_str()) {
                continue;
            }
            if let Some(target) = graph.get_node_meta(&link.node_id) {
                let t_access = classify_node_meta_read_access(&target, policy_opt);
                if t_access != NodeReadAccess::Denied {
                    contract_map
                        .entry(target.id.clone())
                        .or_insert((target, t_access));
                }
            }
        }
    }
    let mut contract_entries: Vec<(Arc<SemanticNodeMeta>, NodeReadAccess)> =
        contract_map.into_values().collect();
    contract_entries.sort_by(|(a, _), (b, _)| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    let contracts_truncated = contract_entries.len() > MAX_CONTEXT_REFS;
    let contracts: Vec<Value> = contract_entries
        .into_iter()
        .take(MAX_CONTEXT_REFS)
        .map(|(n, access)| {
            let mut entry = json!({
                "nodeId": n.id,
                "symbol": format!("{}::{}", n.module, n.name),
                "module": n.module,
                "name": n.name,
                "kind": n.kind,
                "signature": n.contract.signature,
            });
            if !n.contract.behavior_tags.is_empty() {
                entry["behaviorTags"] = json!(n.contract.behavior_tags);
            }
            if access == NodeReadAccess::ContractStub {
                entry["redacted"] = json!(true);
                entry["confidentialityMode"] = json!(n.confidentiality_mode().as_str());
            } else if access == NodeReadAccess::RedactedSecret {
                entry["redacted"] = json!(true);
            }
            entry
        })
        .collect();

    let mut caller_map: BTreeMap<NodeId, MergedCaller> = BTreeMap::new();
    for (node, _) in page_nodes {
        if has_non_opaque_denied_caller_meta(graph, node, policy_opt) {
            *filtered = true;
        }
        for link in collect_direct_callers_meta(graph, node, policy_opt) {
            let entry = caller_map
                .entry(link.node_id.clone())
                .or_insert_with(|| MergedCaller {
                    edge_kinds: BTreeSet::new(),
                    via_resource: None,
                    targets: BTreeSet::new(),
                });
            entry.edge_kinds.extend(link.edge_kinds);
            if entry.via_resource.is_none() {
                entry.via_resource = link.via_resource;
            }
            entry.targets.insert(node.id.clone());
        }
    }
    let mut caller_ids: Vec<NodeId> = caller_map.keys().cloned().collect();
    sort_node_ids_deterministically(graph, &mut caller_ids);
    let callers_truncated = caller_ids.len() > MAX_CONTEXT_REFS;
    let callers: Vec<Value> = caller_ids
        .into_iter()
        .take(MAX_CONTEXT_REFS)
        .filter_map(|cid| {
            let caller = graph.get_node_meta(&cid)?;
            let merged = caller_map.get(&cid)?;
            let mut entry = json!({
                "nodeId": caller.id,
                "symbol": format!("{}::{}", caller.module, caller.name),
                "module": caller.module,
                "name": caller.name,
                "kind": caller.kind,
                "signature": caller.contract.signature,
                "edgeKinds": merged.edge_kinds.iter().cloned().collect::<Vec<_>>(),
                "targets": merged.targets.iter().cloned().collect::<Vec<_>>(),
            });
            if let Some(ref via) = merged.via_resource {
                entry["viaResource"] = json!(via);
            }
            Some(entry)
        })
        .collect();

    let page_meta_refs: Vec<&SemanticNodeMeta> =
        page_nodes.iter().map(|(meta, _)| meta.as_ref()).collect();
    let expanded_discovered: Vec<WitnessSummary> = discovered
        .expanded_witnesses_for_node_metas(graph, &page_meta_refs)
        .into_iter()
        .map(|w| WitnessSummary {
            id: w.id,
            description: w.description,
            target_nodes: w.target_nodes,
            kind: "discovered",
            status: "discovered",
        })
        .collect();
    let mut visible_witnesses: Vec<WitnessView<'_>> =
        iter_registered_witnesses(context_data.registered_witnesses)
            .filter(|w| {
                w.target_nodes
                    .iter()
                    .any(|t| returned_ids.contains(t.as_str()))
            })
            .chain(expanded_discovered.iter().map(witness_view_from_summary))
            .filter(|w| {
                if is_suite_source_denied(graph, w.id, policy_opt) {
                    return false;
                }
                if let Some(pol) = policy_opt {
                    if w.target_nodes.iter().any(|tid| {
                        graph.get_node_meta(tid).is_some_and(|n| {
                            classify_node_meta_read_access(&n, Some(pol)) == NodeReadAccess::Denied
                        })
                    }) {
                        return false;
                    }
                }
                true
            })
            .collect();
    visible_witnesses.sort_by(|a, b| a.id.cmp(b.id));

    let witness_ids: Vec<String> = visible_witnesses.iter().map(|w| w.id.to_owned()).collect();
    let witnesses_json: Vec<Value> = visible_witnesses
        .into_iter()
        .map(|w| {
            let visible_targets: Vec<&String> = if policy_opt.is_none() {
                w.target_nodes.iter().collect()
            } else {
                w.target_nodes
                    .iter()
                    .filter(|tid| {
                        graph.get_node_meta(tid).is_none_or(|n| {
                            classify_node_meta_read_access(&n, policy_opt) != NodeReadAccess::Denied
                        })
                    })
                    .collect()
            };
            json!({
                "id": w.id,
                "kind": w.kind,
                "description": w.description,
                "status": w.status,
                "targetNodes": visible_targets,
            })
        })
        .collect();

    let (active_superpositions, causal_conflicts) = if pinned_snapshot {
        (Vec::new(), Vec::new())
    } else {
        let matching_sups: Vec<SuperpositionNode> = context_data
            .active_superpositions
            .iter()
            .filter(|s| returned_ids.contains(s.node_id.as_str()))
            .cloned()
            .collect();
        let formatted_sups = format_superpositions_for_mcp(
            &matching_sups,
            graph,
            policy_opt,
            None,
            Some(context_data.finality),
            raw_superpositions,
        );
        let returned_modules: BTreeSet<&str> =
            page_nodes.iter().map(|(n, _)| n.module.as_str()).collect();
        let conflicts: Vec<Value> = context_data
            .active_causal_conflicts
            .iter()
            .filter(|c| {
                c.patch_id
                    .strip_prefix("stale_consumer:")
                    .is_some_and(|nid| returned_ids.contains(nid))
                    || match &c.assumption {
                        ket_core::Assumption::Contract { node_id, .. }
                        | ket_core::Assumption::BehaviorTag { node_id, .. } => {
                            returned_ids.contains(node_id.as_str())
                        }
                        ket_core::Assumption::Query { target, .. } => {
                            returned_ids.contains(target.as_str())
                                || returned_modules.contains(target.as_str())
                        }
                    }
            })
            .map(|c| {
                json!({
                    "patchId": c.patch_id,
                    "reason": c.reason,
                })
            })
            .collect();
        (formatted_sups, conflicts)
    };

    let has_active_superposition = !active_superpositions.is_empty();
    let mut verification = json!({
        "witnesses": witnesses_json,
        "witnessIds": witness_ids,
        "hasActiveSuperposition": has_active_superposition,
        "activeSuperpositions": active_superpositions,
        "causalConflicts": causal_conflicts,
    });
    if pinned_snapshot {
        verification["snapshotOnly"] = json!(true);
    }

    GroupedContextSummary {
        contracts: Value::Array(contracts),
        contracts_truncated,
        callers: Value::Array(callers),
        callers_truncated,
        verification,
        has_active_superposition,
    }
}
