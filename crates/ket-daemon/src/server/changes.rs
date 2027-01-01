//! Bounded, paginated, capability-filtered `ket_changes` delta and recovery snapshot queries.
//!
//! Distinguishes the monotonic event cursor (`evt:v1:<streamEpoch>:<policyHash>:<seq>`) from the
//! semantic Frontier (`F0`, `F1`, ...) so agents watching a Goal, Track, symbol, or module can
//! receive both graph changes and non-Frontier verification/Proposal updates, detect lag,
//! expiry, incompatible history, excision, or scope changes, and reconcile cleanly.

use super::state::{EventHub, EventRecord, Snapshot};
use crate::workspace::{
    classify_node_read_access, effective_file_path, format_superpositions_for_mcp, node_kind_str,
    policy_fingerprint, reject_read, render_safe_node_code, resolve_symbol_alias, valid_goal_id,
    NodeReadAccess,
};
use ket_core::{event_types, NodeId, ReplayPlan, SemanticGraph, SemanticNode};
use ket_crypto::{allows_pattern, CapabilityPolicy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const EVENT_CURSOR_PREFIX: &str = "evt";
const EVENT_CURSOR_VERSION: &str = "v1";
const PAGE_CURSOR_PREFIX: &str = "chg";
const PAGE_CURSOR_VERSION: &str = "v1";
const DEFAULT_LIMIT: usize = 32;
const MAX_LIMIT: usize = 200;
const DEFAULT_MAX_BYTES: usize = 65_536;
const MIN_MAX_BYTES: usize = 512;
const MAX_MAX_BYTES: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventCursor {
    stream_epoch: String,
    policy_hash: String,
    seq: u64,
}

impl EventCursor {
    fn encode(stream_epoch: &str, policy_hash: &str, seq: u64) -> String {
        format!("{EVENT_CURSOR_PREFIX}:{EVENT_CURSOR_VERSION}:{stream_epoch}:{policy_hash}:{seq}")
    }

    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 5
            || parts[0] != EVENT_CURSOR_PREFIX
            || parts[1] != EVENT_CURSOR_VERSION
            || parts[2].is_empty()
            || parts[3].len() != 16
            || !parts[3].bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("invalid_cursor".to_owned());
        }
        let seq = parts[4]
            .parse::<u64>()
            .map_err(|_| "invalid_cursor".to_owned())?;
        Ok(Self {
            stream_epoch: parts[2].to_owned(),
            policy_hash: parts[3].to_owned(),
            seq,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageCursor {
    stream_epoch: String,
    frontier: String,
    merkle_prefix: String,
    query_hash: String,
    offset: usize,
}

impl PageCursor {
    fn encode(&self) -> String {
        format!(
            "{PAGE_CURSOR_PREFIX}:{PAGE_CURSOR_VERSION}:{}:{}:{}:{}:{}",
            self.stream_epoch, self.frontier, self.merkle_prefix, self.query_hash, self.offset
        )
    }

    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 7
            || parts[0] != PAGE_CURSOR_PREFIX
            || parts[1] != PAGE_CURSOR_VERSION
            || parts[2].is_empty()
            || parts[3].is_empty()
            || parts[4].len() != 16
            || parts[5].len() != 16
        {
            return Err("invalid_page_cursor".to_owned());
        }
        let offset = parts[6]
            .parse::<usize>()
            .map_err(|_| "invalid_page_cursor".to_owned())?;
        Ok(Self {
            stream_epoch: parts[2].to_owned(),
            frontier: parts[3].to_owned(),
            merkle_prefix: parts[4].to_ascii_lowercase(),
            query_hash: parts[5].to_ascii_lowercase(),
            offset,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct ScopeFilter {
    goal_id: Option<String>,
    track: Option<String>,
    symbols: BTreeSet<String>,
    node_ids: BTreeSet<NodeId>,
    module: Option<String>,
    lens_id: Option<String>,
}

impl ScopeFilter {
    fn parse(args: &Value) -> Result<Self, String> {
        let mut scope = Self::default();
        if let Some(goal_id) = args["goalId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !valid_goal_id(goal_id) {
                return Err(format!("Invalid goalId '{goal_id}'"));
            }
            scope.goal_id = Some(goal_id.to_owned());
        }
        if let Some(track) = args["track"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            scope.track = Some(track.to_owned());
        }
        if let Some(sym) = args["symbol"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            scope.symbols.insert(sym.to_owned());
        }
        if let Some(arr) = args["symbols"].as_array() {
            for item in arr {
                let Some(sym) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err("symbols entries must be non-empty strings".to_owned());
                };
                scope.symbols.insert(sym.to_owned());
            }
        }
        if let Some(nid) = args["nodeId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            scope.node_ids.insert(nid.to_owned());
        }
        if let Some(arr) = args["nodeIds"].as_array() {
            for item in arr {
                let Some(nid) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err("nodeIds entries must be non-empty strings".to_owned());
                };
                scope.node_ids.insert(nid.to_owned());
            }
        }
        if let Some(module) = args["module"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            scope.module = Some(module.to_owned());
        }
        if let Some(lens_id) = args["lensId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if lens_id.contains('/') || lens_id.contains('\\') || lens_id.contains("..") {
                return Err(format!("Invalid lensId '{lens_id}'"));
            }
            scope.lens_id = Some(lens_id.to_owned());
        }
        Ok(scope)
    }

    const fn is_unscoped(&self) -> bool {
        self.goal_id.is_none()
            && self.track.is_none()
            && self.symbols.is_empty()
            && self.node_ids.is_empty()
            && self.module.is_none()
            && self.lens_id.is_none()
    }

    fn resolve_target_node_ids(
        &self,
        view: &Snapshot,
        base_graph: Option<&SemanticGraph>,
    ) -> BTreeSet<NodeId> {
        let mut ids = self.node_ids.clone();
        for sym in &self.symbols {
            if let Some(nid) = resolve_symbol_alias(&view.graph, sym) {
                ids.insert(nid);
            }
            if let Some(bg) = base_graph {
                if let Some(nid) = resolve_symbol_alias(bg, sym) {
                    ids.insert(nid);
                }
            }
        }
        ids
    }

    fn goal_patch_ids(&self, view: &Snapshot) -> BTreeSet<String> {
        let Some(ref goal_id) = self.goal_id else {
            return BTreeSet::new();
        };
        let mut patch_ids = BTreeSet::new();
        if let Some(goal) = view.goals.as_array().and_then(|arr| {
            arr.iter()
                .find(|g| g["goalId"].as_str() == Some(goal_id.as_str()))
        }) {
            if let Some(ids) = goal["patchIds"].as_array() {
                for id in ids.iter().filter_map(Value::as_str) {
                    patch_ids.insert(id.to_owned());
                }
            }
        }
        for (pid, (_, tags)) in &view.patch_meta {
            if tags.goal_id.as_deref() == Some(goal_id.as_str()) && !view.excised.contains(pid) {
                patch_ids.insert(pid.clone());
            }
        }
        patch_ids
    }

    fn track_patch_ids(&self, view: &Snapshot) -> BTreeSet<String> {
        let Some(ref track_name) = self.track else {
            return BTreeSet::new();
        };
        let mut patch_ids = BTreeSet::new();
        if let Some(track) = view.tracks["tracks"].as_array().and_then(|arr| {
            arr.iter()
                .find(|t| t["name"].as_str() == Some(track_name.as_str()))
        }) {
            if let Some(ids) = track["patchIds"].as_array() {
                for id in ids.iter().filter_map(Value::as_str) {
                    patch_ids.insert(id.to_owned());
                }
            }
        }
        if let Some(proposals) = view.tracks["proposals"].as_array() {
            for prop in proposals {
                if prop["baseTrack"].as_str() == Some(track_name.as_str()) {
                    if let Some(ids) = prop["patchIds"].as_array() {
                        for id in ids.iter().filter_map(Value::as_str) {
                            patch_ids.insert(id.to_owned());
                        }
                    }
                }
            }
        }
        patch_ids
    }

    fn goal_node_ids(&self, view: &Snapshot) -> BTreeSet<NodeId> {
        let mut ids = BTreeSet::new();
        for pid in self.goal_patch_ids(view) {
            if let Some(targets) = view.patch_targets.get(&pid) {
                ids.extend(targets.iter().cloned());
            }
        }
        if let Some(ref goal_id) = self.goal_id {
            for sup in &view.active_superpositions {
                if sup
                    .variants
                    .iter()
                    .any(|v| v.goal_id.as_deref() == Some(goal_id.as_str()))
                {
                    ids.insert(sup.node_id.clone());
                }
            }
        }
        ids
    }

    fn track_node_ids(&self, view: &Snapshot) -> BTreeSet<NodeId> {
        let mut ids = BTreeSet::new();
        for pid in self.track_patch_ids(view) {
            if let Some(targets) = view.patch_targets.get(&pid) {
                ids.extend(targets.iter().cloned());
            }
        }
        ids
    }

    fn node_matches(
        &self,
        node: &SemanticNode,
        resolved_ids: &BTreeSet<NodeId>,
        goal_ids: &BTreeSet<NodeId>,
        track_ids: &BTreeSet<NodeId>,
    ) -> bool {
        if let Some(ref mod_pat) = self.module {
            let matches_mod = allows_pattern(std::slice::from_ref(mod_pat), &node.module)
                || node.module == *mod_pat
                || node.module.starts_with(&format!("{mod_pat}__"));
            if !matches_mod {
                return false;
            }
        }
        if !self.symbols.is_empty() || !self.node_ids.is_empty() {
            let sym = format!("{}::{}", node.module, node.name);
            let sym_hit = resolved_ids.contains(&node.id)
                || self.symbols.contains(&sym)
                || self.symbols.contains(&node.name)
                || node.previous_names.iter().any(|old| {
                    self.symbols.contains(old)
                        || self.symbols.contains(&format!("{}::{old}", node.module))
                });
            if !sym_hit {
                return false;
            }
        }
        if self.goal_id.is_some() && !goal_ids.contains(&node.id) {
            return false;
        }
        if self.track.is_some() && !track_ids.contains(&node.id) {
            return false;
        }
        true
    }

    fn record_matches(&self, record: &EventRecord, resolved_ids: &BTreeSet<NodeId>) -> bool {
        if self.is_unscoped() {
            return true;
        }
        if let Some(ref goal_id) = self.goal_id {
            let hit = record.event.goal_id.as_deref() == Some(goal_id.as_str())
                || record.scope.touched_goal_ids.contains(goal_id);
            if !hit {
                return false;
            }
        }
        if let Some(ref track) = self.track {
            if !record.scope.touched_tracks.contains(track) {
                return false;
            }
        }
        if let Some(ref mod_pat) = self.module {
            let hit = record.scope.touched_modules.iter().any(|m| {
                allows_pattern(std::slice::from_ref(mod_pat), m)
                    || m == mod_pat
                    || m.starts_with(&format!("{mod_pat}__"))
            });
            if !hit {
                return false;
            }
        }
        if let Some(ref lens_id) = self.lens_id {
            if !record.scope.touched_lens_ids.contains(lens_id) {
                return false;
            }
        }
        if !self.symbols.is_empty() || !self.node_ids.is_empty() {
            let hit = record
                .scope
                .changed_node_ids
                .iter()
                .chain(record.scope.removed_node_ids.iter())
                .any(|nid| resolved_ids.contains(nid) || self.node_ids.contains(nid))
                || self
                    .symbols
                    .iter()
                    .any(|s| record.scope.touched_symbols.contains(s));
            if !hit {
                return false;
            }
        }
        true
    }
}

fn serialize_node_item(
    node: &SemanticNode,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    active_superposition_ids: &BTreeSet<&str>,
    include_code: bool,
    change_kind: Option<&str>,
) -> Option<Value> {
    let access = classify_node_read_access(node, policy);
    if access == NodeReadAccess::Denied {
        return None;
    }
    let mut item = json!({
        "nodeId": node.id,
        "symbol": format!("{}::{}", node.module, node.name),
        "module": node.module,
        "name": node.name,
        "file": effective_file_path(node),
        "kind": node_kind_str(&node.kind),
        "language": node.language,
        "signature": node.contract.signature,
        "behaviorTags": node.contract.behavior_tags,
        "hasActiveSuperposition": active_superposition_ids.contains(node.id.as_str()),
    });
    if let Some(ck) = change_kind {
        item["changeKind"] = json!(ck);
    }
    if include_code {
        if let Ok(code) = render_safe_node_code(node, graph) {
            item["code"] = json!(code);
        }
    }
    if access != NodeReadAccess::Full {
        item["redacted"] = json!(true);
        if node.is_confidential() {
            item["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
        }
    }
    Some(item)
}

fn goal_permitted_for_policy(
    view: &Snapshot,
    goal_id: &str,
    pol: &CapabilityPolicy,
) -> bool {
    let Some(goal) = view
        .goals
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["goalId"].as_str() == Some(goal_id)))
    else {
        return allows_pattern(&pol.allowed_read_modules, "*");
    };
    if let Some(pids) = goal["patchIds"].as_array() {
        for pid in pids.iter().filter_map(Value::as_str) {
            if let Some(targets) = view.patch_targets.get(pid) {
                for nid in targets {
                    if let Some(node) = view.graph.get_node(nid) {
                        if classify_node_read_access(node, Some(pol)) == NodeReadAccess::Denied {
                            return false;
                        }
                    }
                }
            }
        }
    }
    if allows_pattern(&pol.allowed_read_modules, "*") {
        return true;
    }
    goal["affectedModules"].as_array().is_some_and(|mods| {
        !mods.is_empty()
            && mods
                .iter()
                .all(|m| m.as_str().is_some_and(|s| pol.allows_read_module(s)))
    })
}

fn record_permitted_for_policy(
    record: &EventRecord,
    view: &Snapshot,
    policy: Option<&CapabilityPolicy>,
    caller_actor_id: Option<&str>,
) -> bool {
    let Some(pol) = policy else {
        return true;
    };
    if record.event.event_type == event_types::GOAL_UPDATED {
        let gids: Vec<&str> = record
            .event
            .payload
            .get("goalIds")
            .and_then(Value::as_array)
            .map_or_else(
                || record.scope.touched_goal_ids.iter().map(String::as_str).collect(),
                |arr| arr.iter().filter_map(Value::as_str).collect(),
            );
        return gids
            .iter()
            .any(|gid| goal_permitted_for_policy(view, gid, pol));
    }
    if record.event.event_type == event_types::LENS_DRIFT {
        if let (Some(owner), Some(caller)) = (record.event.actor_id.as_deref(), caller_actor_id) {
            if owner == caller {
                return true;
            }
            if !pol.can_manage_policy {
                return false;
            }
        }
        if !record.scope.touched_modules.is_empty() {
            return record
                .scope
                .touched_modules
                .iter()
                .all(|m| pol.allows_read_module(m));
        }
        return allows_pattern(&pol.allowed_read_modules, "*");
    }
    let all_nodes: Vec<&NodeId> = record
        .scope
        .changed_node_ids
        .iter()
        .chain(record.scope.removed_node_ids.iter())
        .collect();
    if !all_nodes.is_empty() {
        let any_visible = all_nodes.iter().any(|nid| {
            view.graph
                .get_node(nid)
                .is_some_and(|n| classify_node_read_access(n, Some(pol)) != NodeReadAccess::Denied)
        });
        if !any_visible && !record.scope.touched_modules.is_empty() {
            return record
                .scope
                .touched_modules
                .iter()
                .any(|m| pol.allows_read_module(m));
        }
        return any_visible;
    }
    if !record.scope.touched_modules.is_empty() {
        return record
            .scope
            .touched_modules
            .iter()
            .any(|m| pol.allows_read_module(m));
    }
    true
}

fn event_revision_fully_visible_for_policy(
    record: &EventRecord,
    view: &Snapshot,
    pol: &CapabilityPolicy,
) -> bool {
    if pol.allowed_read_modules.is_empty() {
        return false;
    }
    if !record.scope.removed_node_ids.is_empty() {
        return false;
    }
    if !record.scope.changed_node_ids.iter().all(|nid| {
        view.graph
            .get_node(nid)
            .is_some_and(|n| classify_node_read_access(n, Some(pol)) == NodeReadAccess::Full)
    }) {
        return false;
    }
    if !record
        .scope
        .touched_modules
        .iter()
        .all(|m| pol.allows_read_module(m))
    {
        return false;
    }
    if let Some(syms) = record.event.payload["affectedSymbols"].as_array() {
        if !syms.iter().all(|v| {
            v.as_str().is_some_and(|nid| {
                view.graph
                    .get_node(nid)
                    .is_some_and(|n| classify_node_read_access(n, Some(pol)) == NodeReadAccess::Full)
            })
        }) {
            return false;
        }
    }

    let mut relevant_patch_ids: BTreeSet<&str> = record
        .scope
        .touched_patch_ids
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(pids) = record.event.payload["patchIds"].as_array() {
        for item in pids {
            let Some(pid) = item.as_str() else {
                return false;
            };
            relevant_patch_ids.insert(pid);
        }
    }
    if let Some(pid) = record.event.payload["patchId"].as_str() {
        relevant_patch_ids.insert(pid);
    }

    let mut slugs: BTreeSet<&str> = record
        .scope
        .touched_proposals
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(slug) = record.event.payload["slug"].as_str() {
        slugs.insert(slug);
    }
    if let Some(proposals) = view.tracks["proposals"].as_array() {
        for slug in &slugs {
            if let Some(prop) = proposals
                .iter()
                .find(|p| p["slug"].as_str() == Some(*slug))
            {
                if !view.proposal_fully_visible_for_policy(prop, pol) {
                    return false;
                }
                if let Some(ids) = prop["patchIds"].as_array() {
                    for id in ids.iter().filter_map(Value::as_str) {
                        relevant_patch_ids.insert(id);
                    }
                }
            }
        }
    }

    !relevant_patch_ids.is_empty()
        && relevant_patch_ids
            .iter()
            .all(|pid| view.patch_fully_visible_for_policy(pid, pol))
}

fn sanitize_payload_object_for_policy(
    obj: &mut serde_json::Map<String, Value>,
    view: &Snapshot,
    pol: &CapabilityPolicy,
    revision_fully_visible: bool,
) {
    if let Some(syms) = obj.get_mut("affectedSymbols").and_then(Value::as_array_mut) {
        syms.retain(|v| {
            v.as_str().is_some_and(|nid| {
                view.graph.get_node(nid).is_some_and(|n| {
                    classify_node_read_access(n, Some(pol)) != NodeReadAccess::Denied
                })
            })
        });
    }
    if let Some(pids) = obj.get_mut("patchIds").and_then(Value::as_array_mut) {
        pids.retain(|v| {
            v.as_str()
                .is_some_and(|pid| view.patch_fully_visible_for_policy(pid, pol))
        });
    }
    if !revision_fully_visible {
        obj.remove("changeSetIds");
        obj.remove("finalitySeparation");
        obj.remove("counterexample");
    }
}

fn sanitize_event_for_policy(
    record: &EventRecord,
    view: &Snapshot,
    policy: Option<&CapabilityPolicy>,
) -> Value {
    let mut payload = record.event.payload.clone();
    let mut visible_goal_id = record.event.goal_id.clone();
    if let Some(pol) = policy {
        if let Some(ref gid) = visible_goal_id {
            if !goal_permitted_for_policy(view, gid, pol) {
                visible_goal_id = None;
            }
        }
        if let Some(obj) = payload.as_object_mut() {
            if let Some(raw_gid) = obj.get("goalId").and_then(Value::as_str).map(str::to_owned) {
                if !goal_permitted_for_policy(view, &raw_gid, pol) {
                    obj.remove("goalId");
                }
            }
            if let Some(gids) = obj.get_mut("goalIds").and_then(Value::as_array_mut) {
                gids.retain(|v| {
                    v.as_str()
                        .is_some_and(|gid| goal_permitted_for_policy(view, gid, pol))
                });
            }
            let revision_fully_visible = event_revision_fully_visible_for_policy(record, view, pol);
            sanitize_payload_object_for_policy(obj, view, pol, revision_fully_visible);
            if record.event.event_type == event_types::SUPERPOSITION_ESCALATED {
                if let Some(nid) = obj.get("nodeId").and_then(Value::as_str) {
                    if let Some(node) = view.graph.get_node(nid) {
                        if classify_node_read_access(node, Some(pol)) != NodeReadAccess::Full {
                            obj.insert("renderedBase".to_owned(), json!("<REDACTED>"));
                            if let Some(variants) =
                                obj.get_mut("variants").and_then(Value::as_array_mut)
                            {
                                for v in variants {
                                    if v.get("code").is_some() {
                                        v["code"] = json!("<REDACTED>");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    json!({
        "seq": record.event.seq,
        "eventId": record.event.event_id,
        "type": record.event.event_type,
        "timestampUnixSecs": record.event.timestamp_unix_secs,
        "actorId": record.event.actor_id,
        "goalId": visible_goal_id,
        "frontier": record.scope.frontier,
        "payload": payload,
    })
}

fn build_scoped_status(
    view: &Snapshot,
    scope: &ScopeFilter,
    policy: Option<&CapabilityPolicy>,
    resolved_ids: &BTreeSet<NodeId>,
    goal_ids: &BTreeSet<NodeId>,
    track_ids: &BTreeSet<NodeId>,
) -> Value {
    let goal_patch_ids = scope.goal_patch_ids(view);
    let track_patch_ids = scope.track_patch_ids(view);
    let scoped_sups: Vec<_> = view
        .active_superpositions
        .iter()
        .filter(|sup| {
            let node = view.graph.get_node(&sup.node_id).unwrap_or(&sup.base);
            scope.node_matches(node, resolved_ids, goal_ids, track_ids)
                || scope.goal_id.as_deref().is_some_and(|gid| {
                    sup.variants
                        .iter()
                        .any(|v| v.goal_id.as_deref() == Some(gid))
                })
        })
        .cloned()
        .collect();
    let active_superpositions = format_superpositions_for_mcp(
        &scoped_sups,
        &view.graph,
        policy,
        None,
        Some(&view.finality),
        false,
    );

    let finality: BTreeMap<String, Value> = view
        .finality
        .records
        .iter()
        .filter(|(pid, _)| {
            if let Some(pol) = policy {
                if !view.patch_fully_visible_for_policy(pid, pol) {
                    return false;
                }
            }
            if !scope.is_unscoped() {
                if scope.goal_id.is_some() && !goal_patch_ids.contains(*pid) {
                    return false;
                }
                if scope.track.is_some() && !track_patch_ids.contains(*pid) {
                    return false;
                }
                if !scope.symbols.is_empty() || !scope.node_ids.is_empty() || scope.module.is_some()
                {
                    let targets = view.patch_targets.get(*pid);
                    let any_match = targets.is_some_and(|set| {
                        set.iter().any(|nid| {
                            view.graph.get_node(nid).is_some_and(|n| {
                                scope.node_matches(n, resolved_ids, goal_ids, track_ids)
                                    && classify_node_read_access(n, policy)
                                        != NodeReadAccess::Denied
                            })
                        })
                    });
                    if !any_match {
                        return false;
                    }
                }
            }
            true
        })
        .map(|(pid, rec)| (pid.clone(), json!(rec)))
        .collect();

    let proposals: BTreeMap<String, Value> = view.tracks["proposals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|prop| {
            let Some(slug) = prop["slug"].as_str() else {
                return false;
            };
            if let Some(pol) = policy {
                if !view.proposal_fully_visible_for_policy(prop, pol) {
                    return false;
                }
            }
            if let Some(ref track) = scope.track {
                if prop["baseTrack"].as_str() != Some(track.as_str()) {
                    return false;
                }
            }
            if scope.goal_id.is_some() {
                let matches_goal = prop["patchIds"].as_array().is_some_and(|ids| {
                    ids.iter()
                        .filter_map(Value::as_str)
                        .any(|id| goal_patch_ids.contains(id))
                });
                if !matches_goal {
                    return false;
                }
            }
            if !scope.symbols.is_empty() || !scope.node_ids.is_empty() || scope.module.is_some() {
                let matches_nodes = prop["patchIds"].as_array().is_some_and(|ids| {
                    ids.iter().filter_map(Value::as_str).any(|pid| {
                        view.patch_targets.get(pid).is_some_and(|set| {
                            set.iter().any(|nid| {
                                view.graph.get_node(nid).is_some_and(|n| {
                                    scope.node_matches(n, resolved_ids, goal_ids, track_ids)
                                })
                            })
                        })
                    })
                });
                if !matches_nodes {
                    return false;
                }
            }
            !slug.is_empty()
        })
        .filter_map(|prop| {
            let slug = prop["slug"].as_str()?.to_owned();
            let mut enriched = prop.clone();
            if let Some(events) = view.proposal_journal_events.get(&slug) {
                if let Some(last_ver) = events
                    .iter()
                    .rev()
                    .find(|ev| ev.event_type == "proposal.verification")
                {
                    let mut ver_payload = last_ver.payload.clone();
                    if let Some(pol) = policy {
                        let syms_visible = ver_payload["affectedSymbols"]
                            .as_array()
                            .is_none_or(|syms| {
                                syms.iter().all(|v| {
                                    v.as_str().is_some_and(|nid| {
                                        view.graph.get_node(nid).is_some_and(|n| {
                                            classify_node_read_access(n, Some(pol))
                                                == NodeReadAccess::Full
                                        })
                                    })
                                })
                            });
                        let full =
                            view.proposal_fully_visible_for_policy(prop, pol) && syms_visible;
                        if let Some(obj) = ver_payload.as_object_mut() {
                            sanitize_payload_object_for_policy(obj, view, pol, full);
                        }
                    }
                    enriched["latestVerification"] = ver_payload;
                }
                enriched["feedbackCount"] = json!(events.len());
            }
            Some((slug, enriched))
        })
        .collect();

    let goal_view = scope.goal_id.as_deref().and_then(|gid| {
        if let Some(pol) = policy {
            if !goal_permitted_for_policy(view, gid, pol) {
                return None;
            }
        }
        view.goals
            .as_array()
            .and_then(|arr| arr.iter().find(|g| g["goalId"].as_str() == Some(gid)))
            .cloned()
    });
    let track_view = scope.track.as_deref().and_then(|tname| {
        view.tracks["tracks"]
            .as_array()
            .and_then(|arr| arr.iter().find(|t| t["name"].as_str() == Some(tname)))
            .cloned()
    });

    json!({
        "activeSuperpositions": active_superpositions,
        "finality": finality,
        "proposals": proposals,
        "goal": goal_view,
        "track": track_view,
    })
}

fn query_fingerprint(
    scope: &ScopeFilter,
    mode: &str,
    since_cursor: Option<&str>,
    since_frontier: Option<&str>,
    include_code: bool,
    include_events: bool,
    policy_hash: &str,
) -> String {
    let payload = serde_json::to_vec(&json!({
        "mode": mode,
        "goalId": &scope.goal_id,
        "track": &scope.track,
        "symbols": &scope.symbols,
        "nodeIds": &scope.node_ids,
        "module": &scope.module,
        "lensId": &scope.lens_id,
        "sinceCursor": since_cursor,
        "sinceFrontier": since_frontier,
        "includeCode": include_code,
        "includeEvents": include_events,
        "policyHash": policy_hash,
    }))
    .unwrap_or_default();
    hex::encode(Sha256::digest(&payload))[..16].to_owned()
}

fn reset_response(
    reason: &str,
    stream_epoch: &str,
    policy_hash: &str,
    earliest: u64,
    latest: u64,
    view: &Snapshot,
) -> Value {
    let merkle_root = view.graph.nodes.merkle_root_hex();
    json!({
        "ok": true,
        "mode": "reset",
        "stale": true,
        "resetRequired": true,
        "resetReason": reason,
        "recovery": "snapshot_reconcile",
        "cursor": EventCursor::encode(stream_epoch, policy_hash, latest),
        "cursorSeq": latest,
        "streamEpoch": stream_epoch,
        "earliestAvailableSeq": earliest,
        "latestSeq": latest,
        "cursorAdvanced": true,
        "frontier": view.frontier,
        "merkleRoot": merkle_root,
        "tips": view.tips,
        "frontierChanged": true,
        "changedNodes": [],
        "removedNodeIds": [],
        "verificationChanges": [],
        "proposalChanges": [],
        "goalChanges": [],
        "trackChanges": [],
        "superpositionChanges": [],
        "events": [],
        "hasMore": false,
        "truncated": false,
        "nextPageCursor": Value::Null,
    })
}

fn paginate_items(
    items: &[Value],
    offset: usize,
    limit: usize,
    max_bytes: usize,
) -> (Vec<Value>, usize, bool, Option<&'static str>, usize) {
    let mut page = Vec::new();
    let mut bytes = 0usize;
    let mut truncated = false;
    let mut reason = None;
    let mut next_offset = offset;
    for item in items.iter().skip(offset) {
        if page.len() >= limit {
            truncated = true;
            reason = Some("limit");
            break;
        }
        let item_bytes = serde_json::to_vec(item).map_or(0, |b| b.len());
        if !page.is_empty() && bytes + item_bytes > max_bytes {
            truncated = true;
            reason = Some("maxBytes");
            break;
        }
        bytes += item_bytes;
        page.push(item.clone());
        next_offset += 1;
    }
    (page, bytes, truncated, reason, next_offset)
}

/// Execute `ket_changes` against an immutable [`Snapshot`] and [`EventHub`].
pub(crate) fn execute_changes(
    view: &Snapshot,
    events: &EventHub,
    args: &Value,
) -> Result<Value, String> {
    let policy = if let Some(actor_id) = args["actorId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match view.resolve_actor_policy_from_args(actor_id, args) {
            Ok((_, pol, _)) => Some(pol),
            Err((reason, cert_decision)) => {
                let mut rej = reject_read(&reason, cert_decision);
                rej["stale"] = json!(true);
                rej["revoked"] = json!(
                    reason == "actor_revoked"
                        || matches!(
                            rej.pointer("/certDecision/DeniedRevoked"),
                            Some(Value::Object(_))
                        )
                );
                return Ok(rej);
            }
        }
    } else {
        None
    };

    let policy_hash = policy_fingerprint(policy.as_ref());
    let scope = ScopeFilter::parse(args)?;
    let include_code = args["includeCode"].as_bool().unwrap_or(true);
    let include_events = args["includeEvents"].as_bool().unwrap_or(true);
    let include_snapshot = args["includeSnapshot"].as_bool().unwrap_or(false);
    let limit = args["limit"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .map_or(DEFAULT_LIMIT, |v| v.clamp(1, MAX_LIMIT));
    let max_bytes = args["maxBytes"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .map_or(DEFAULT_MAX_BYTES, |v| v.clamp(MIN_MAX_BYTES, MAX_MAX_BYTES));

    let since_cursor_raw = args["sinceCursor"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let since_seq_arg = args["sinceSeq"].as_u64();
    let since_frontier = args["sinceFrontier"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let since_merkle_root = args["sinceMerkleRoot"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let page_cursor_raw = args["pageCursor"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (stream_epoch, earliest_seq, latest_seq) = events.cursor_window();
    let merkle_root = view.graph.nodes.merkle_root_hex();
    let merkle_prefix: String = merkle_root.chars().take(16).collect();
    let mode_label = if include_snapshot
        || (since_cursor_raw.is_none() && since_seq_arg.is_none() && since_frontier.is_none())
    {
        "snapshot"
    } else {
        "delta"
    };

    let q_hash = query_fingerprint(
        &scope,
        mode_label,
        since_cursor_raw,
        since_frontier,
        include_code,
        include_events,
        &policy_hash,
    );

    let offset = if let Some(raw_pc) = page_cursor_raw {
        let Ok(pc) = PageCursor::parse(raw_pc) else {
            return Ok(reset_response(
                "invalid_page_cursor",
                &stream_epoch,
                &policy_hash,
                earliest_seq,
                latest_seq,
                view,
            ));
        };
        if pc.stream_epoch != stream_epoch
            || pc.frontier != view.frontier
            || pc.merkle_prefix != merkle_prefix.to_ascii_lowercase()
        {
            return Ok(reset_response(
                "page_snapshot_advanced",
                &stream_epoch,
                &policy_hash,
                earliest_seq,
                latest_seq,
                view,
            ));
        }
        if pc.query_hash != q_hash {
            return Err(
                "Invalid pageCursor: query scope or policy changed during pagination".to_owned(),
            );
        }
        pc.offset
    } else {
        0
    };

    let active_sup_ids: BTreeSet<&str> = view
        .active_superpositions
        .iter()
        .map(|s| s.node_id.as_str())
        .collect();

    if mode_label == "snapshot" {
        let resolved_ids = scope.resolve_target_node_ids(view, None);
        let goal_ids = scope.goal_node_ids(view);
        let track_ids = scope.track_node_ids(view);

        let mut all_nodes = Vec::new();
        for node in view.graph.nodes.values() {
            if !scope.node_matches(node, &resolved_ids, &goal_ids, &track_ids) {
                continue;
            }
            if let Some(item) = serialize_node_item(
                node,
                &view.graph,
                policy.as_ref(),
                &active_sup_ids,
                include_code,
                None,
            ) {
                all_nodes.push(item);
            }
        }
        let total_matching = all_nodes.len();
        let (nodes_page, items_bytes, truncated, trunc_reason, next_offset) =
            paginate_items(&all_nodes, offset, limit, max_bytes);
        let has_more = next_offset < total_matching;
        let next_page_cursor = has_more.then(|| {
            PageCursor {
                stream_epoch: stream_epoch.clone(),
                frontier: view.frontier.clone(),
                merkle_prefix: merkle_prefix.clone(),
                query_hash: q_hash.clone(),
                offset: next_offset,
            }
            .encode()
        });
        let status = build_scoped_status(
            view,
            &scope,
            policy.as_ref(),
            &resolved_ids,
            &goal_ids,
            &track_ids,
        );

        return Ok(json!({
            "ok": true,
            "mode": "snapshot",
            "stale": false,
            "resetRequired": false,
            "cursor": EventCursor::encode(&stream_epoch, &policy_hash, latest_seq),
            "cursorSeq": latest_seq,
            "streamEpoch": stream_epoch,
            "earliestAvailableSeq": earliest_seq,
            "latestSeq": latest_seq,
            "cursorAdvanced": false,
            "frontier": view.frontier,
            "merkleRoot": merkle_root,
            "tips": view.tips,
            "frontierChanged": false,
            "count": nodes_page.len(),
            "totalMatching": total_matching,
            "offset": offset,
            "limit": limit,
            "maxBytes": max_bytes,
            "itemsBytes": items_bytes,
            "truncated": truncated,
            "truncationReason": trunc_reason,
            "hasMore": has_more,
            "nextPageCursor": next_page_cursor,
            "nodes": nodes_page,
            "status": status,
        }));
    }

    let effective_since_seq: Option<u64> = if let Some(raw_cursor) = since_cursor_raw {
        let Ok(parsed) = EventCursor::parse(raw_cursor) else {
            return Ok(reset_response(
                "invalid_cursor",
                &stream_epoch,
                &policy_hash,
                earliest_seq,
                latest_seq,
                view,
            ));
        };
        if parsed.stream_epoch != stream_epoch {
            return Ok(reset_response(
                "incompatible_history",
                &stream_epoch,
                &policy_hash,
                earliest_seq,
                latest_seq,
                view,
            ));
        }
        if parsed.policy_hash != policy_hash {
            return Ok(reset_response(
                "scope_changed",
                &stream_epoch,
                &policy_hash,
                earliest_seq,
                latest_seq,
                view,
            ));
        }
        Some(parsed.seq)
    } else {
        since_seq_arg
    };

    let mut replayed_records: Vec<EventRecord> = Vec::new();
    let (replay_epoch, replay_earliest, replay_latest) = if let Some(req_seq) = effective_since_seq
    {
        let (ep, ear, lat, plan) = events.plan_replay_records(req_seq);
        match plan {
            ReplayPlan::Replay { events: evs, .. } => {
                for rec in &evs {
                    if rec.scope.history_rewritten
                        || rec.event.event_type == event_types::SECURITY_EXCISION
                        || rec.event.event_type == event_types::FINALITY_EXCISED
                    {
                        return Ok(reset_response(
                            "history_excised",
                            &ep,
                            &policy_hash,
                            ear,
                            lat,
                            view,
                        ));
                    }
                    if rec.scope.access_changed
                        || rec.event.event_type == event_types::SECURITY_ACCESS_CHANGED
                        || rec.event.event_type.starts_with("crl.")
                    {
                        return Ok(reset_response(
                            "access_changed",
                            &ep,
                            &policy_hash,
                            ear,
                            lat,
                            view,
                        ));
                    }
                    if rec.event.event_type == event_types::STREAM_RESET {
                        return Ok(reset_response(
                            "stream_reset",
                            &ep,
                            &policy_hash,
                            ear,
                            lat,
                            view,
                        ));
                    }
                }
                replayed_records = evs;
                (ep, ear, lat)
            }
            ReplayPlan::Reset(reset_payload) => {
                let reason = match reset_payload.reason.as_deref() {
                    Some("cursor_evicted") | None => "cursor_expired",
                    Some(other) => other,
                };
                return Ok(reset_response(reason, &ep, &policy_hash, ear, lat, view));
            }
        }
    } else {
        (stream_epoch, earliest_seq, latest_seq)
    };

    let base_graph: Option<&SemanticGraph> = if let Some(sf) = since_frontier {
        let Some(hist) = view.frontier_snapshots.get(sf) else {
            return Ok(reset_response(
                "frontier_unavailable",
                &replay_epoch,
                &policy_hash,
                replay_earliest,
                replay_latest,
                view,
            ));
        };
        if let Some(expected_root) = since_merkle_root {
            let actual_root = hist.nodes.merkle_root_hex();
            if !actual_root.eq_ignore_ascii_case(expected_root) {
                return Ok(reset_response(
                    "incompatible_history",
                    &replay_epoch,
                    &policy_hash,
                    replay_earliest,
                    replay_latest,
                    view,
                ));
            }
        }
        Some(hist)
    } else {
        replayed_records
            .iter()
            .find_map(|r| r.scope.previous_frontier.as_deref())
            .and_then(|pf| view.frontier_snapshots.get(pf))
    };

    let resolved_ids = scope.resolve_target_node_ids(view, base_graph);
    let goal_ids = scope.goal_node_ids(view);
    let track_ids = scope.track_node_ids(view);

    let mut candidate_node_ids: BTreeSet<NodeId> = BTreeSet::new();
    let mut candidate_removed_ids: BTreeSet<NodeId> = BTreeSet::new();
    if let Some(bg) = base_graph {
        if bg.nodes.merkle_root_hex() != merkle_root {
            for nid in bg.diff_node_ids(&view.graph) {
                if view.graph.get_node(&nid).is_some() {
                    candidate_node_ids.insert(nid);
                } else {
                    candidate_removed_ids.insert(nid);
                }
            }
        }
    }
    for rec in &replayed_records {
        for nid in &rec.scope.changed_node_ids {
            if view.graph.get_node(nid).is_some() {
                candidate_node_ids.insert(nid.clone());
            } else {
                candidate_removed_ids.insert(nid.clone());
            }
        }
        for nid in &rec.scope.removed_node_ids {
            if view.graph.get_node(nid).is_none() {
                candidate_removed_ids.insert(nid.clone());
            }
        }
    }

    let mut all_changed_nodes = Vec::new();
    for nid in &candidate_node_ids {
        let Some(node) = view.graph.get_node(nid) else {
            continue;
        };
        if !scope.node_matches(node, &resolved_ids, &goal_ids, &track_ids) {
            continue;
        }
        let change_kind = if base_graph.is_some_and(|bg| bg.get_node(nid).is_none()) {
            "added"
        } else {
            "modified"
        };
        if let Some(item) = serialize_node_item(
            node,
            &view.graph,
            policy.as_ref(),
            &active_sup_ids,
            include_code,
            Some(change_kind),
        ) {
            all_changed_nodes.push(item);
        }
    }

    let mut removed_node_ids = Vec::new();
    for nid in &candidate_removed_ids {
        if let Some(old_node) = base_graph.and_then(|bg| bg.get_node(nid)) {
            if classify_node_read_access(old_node, policy.as_ref()) == NodeReadAccess::Denied {
                continue;
            }
            if !scope.node_matches(old_node, &resolved_ids, &goal_ids, &track_ids) {
                continue;
            }
            removed_node_ids.push(nid.clone());
        } else if policy.is_none()
            && (scope.is_unscoped() || resolved_ids.contains(nid) || scope.node_ids.contains(nid))
        {
            removed_node_ids.push(nid.clone());
        }
    }

    let mut verification_changes = Vec::new();
    let mut proposal_changes = Vec::new();
    let mut goal_changes = Vec::new();
    let mut track_changes = Vec::new();
    let mut superposition_changes = Vec::new();
    let mut dependency_changes = Vec::new();
    let mut lens_drift_changes = Vec::new();
    let mut event_summaries = Vec::new();
    let mut events_truncated = false;
    let mut seen_event_ids = BTreeSet::new();

    if include_events && offset == 0 {
        for rec in &replayed_records {
            if !seen_event_ids.insert(rec.event.event_id.clone()) {
                continue;
            }
            if !scope.record_matches(rec, &resolved_ids) {
                continue;
            }
            if !record_permitted_for_policy(
                rec,
                view,
                policy.as_ref(),
                args["actorId"].as_str().map(str::trim),
            ) {
                continue;
            }
            if event_summaries.len() >= limit {
                events_truncated = true;
                break;
            }
            let summary = sanitize_event_for_policy(rec, view, policy.as_ref());
            let et = rec.event.event_type.as_str();
            if et.starts_with("finality.")
                || et.starts_with("verification.")
                || et == "proposal.verification"
                || et.starts_with("attestation.")
            {
                verification_changes.push(summary.clone());
            }
            if et.starts_with("proposal.") {
                proposal_changes.push(summary.clone());
            }
            if et.starts_with("dependency.") {
                dependency_changes.push(summary.clone());
            }
            if et.starts_with("lens.") {
                lens_drift_changes.push(summary.clone());
            }
            if et == "goal.updated"
                || (scope.goal_id.is_some()
                    && (rec.event.goal_id.as_deref() == scope.goal_id.as_deref()
                        || scope
                            .goal_id
                            .as_ref()
                            .is_some_and(|g| rec.scope.touched_goal_ids.contains(g))))
            {
                goal_changes.push(summary.clone());
            }
            if scope
                .track
                .as_ref()
                .is_some_and(|t| rec.scope.touched_tracks.contains(t))
                || et == "tracks"
                || et.starts_with("track.")
            {
                track_changes.push(summary.clone());
            }
            if et.starts_with("superposition.") || et == event_types::SUPERPOSITION_ESCALATED {
                superposition_changes.push(summary.clone());
            }
            event_summaries.push(summary);
        }
    }

    let total_matching = all_changed_nodes.len();
    let (changed_page, items_bytes, truncated, trunc_reason, next_offset) =
        paginate_items(&all_changed_nodes, offset, limit, max_bytes);
    let has_more = next_offset < total_matching;
    let next_page_cursor = has_more.then(|| {
        PageCursor {
            stream_epoch: replay_epoch.clone(),
            frontier: view.frontier.clone(),
            merkle_prefix,
            query_hash: q_hash,
            offset: next_offset,
        }
        .encode()
    });

    let status = build_scoped_status(
        view,
        &scope,
        policy.as_ref(),
        &resolved_ids,
        &goal_ids,
        &track_ids,
    );
    let frontier_changed = since_frontier.map_or_else(
        || {
            replayed_records
                .iter()
                .any(|r| r.event.event_type == event_types::FRONTIER_ADVANCED)
        },
        |sf| sf != view.frontier,
    );
    let cursor_advanced = effective_since_seq.is_some_and(|s| replay_latest > s);

    Ok(json!({
        "ok": true,
        "mode": "delta",
        "stale": false,
        "resetRequired": false,
        "cursor": EventCursor::encode(&replay_epoch, &policy_hash, replay_latest),
        "cursorSeq": replay_latest,
        "streamEpoch": replay_epoch,
        "earliestAvailableSeq": replay_earliest,
        "latestSeq": replay_latest,
        "cursorAdvanced": cursor_advanced,
        "frontier": view.frontier,
        "previousFrontier": since_frontier,
        "merkleRoot": merkle_root,
        "tips": view.tips,
        "frontierChanged": frontier_changed,
        "count": changed_page.len(),
        "totalMatching": total_matching,
        "offset": offset,
        "limit": limit,
        "maxBytes": max_bytes,
        "itemsBytes": items_bytes,
        "truncated": truncated,
        "truncationReason": trunc_reason,
        "hasMore": has_more,
        "nextPageCursor": next_page_cursor,
        "changedNodes": changed_page,
        "removedNodeIds": removed_node_ids,
        "verificationChanges": verification_changes,
        "proposalChanges": proposal_changes,
        "goalChanges": goal_changes,
        "trackChanges": track_changes,
        "superpositionChanges": superposition_changes,
        "dependencyChanges": dependency_changes,
        "lensDriftChanges": lens_drift_changes,
        "events": event_summaries,
        "eventsTruncated": events_truncated,
        "status": status,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::state::EventScopeMetadata;
    use crate::workspace::{KetWorkspaceServer, McpProfile};
    use ket_core::KetEvent;
    use ket_crypto::ActorKeyPair;
    use std::fs;
    use std::sync::Arc;
    use tempfile::tempdir;

    fn make_restricted_policy() -> CapabilityPolicy {
        CapabilityPolicy {
            allowed_read_modules: vec!["public_mod".to_owned()],
            allowed_nodes: vec!["public_mod".to_owned()],
            ..CapabilityPolicy::default()
        }
    }

    fn make_fixture() -> (Snapshot, String, String, String, CapabilityPolicy) {
        let src = tempdir().unwrap();
        let store = tempdir().unwrap();
        fs::write(
            src.path().join("public_mod.ts"),
            "export function pubFn(): number { return 1; }\n",
        )
        .unwrap();
        fs::write(
            src.path().join("secret_mod.ts"),
            "export function secFn(): number { return 2; }\n",
        )
        .unwrap();
        let mut ws = KetWorkspaceServer::new(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let reader_kp = ActorKeyPair::generate("reader").unwrap();
        let pol = make_restricted_policy();
        ws.register_public_key_agent("reader", &reader_kp.public_key_b64, pol.clone());

        let pub_nid = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "pubFn")
            .unwrap()
            .id
            .clone();
        let sec_nid = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "secFn")
            .unwrap()
            .id
            .clone();
        let removed_nid = "node_removed_after_landing".to_owned();

        let mut snap = Snapshot::capture(&ws).unwrap();
        snap.patch_targets
            .insert("p_pub".to_owned(), BTreeSet::from([pub_nid.clone()]));
        snap.patch_targets
            .insert("p_sec".to_owned(), BTreeSet::from([sec_nid.clone()]));
        snap.patch_targets.insert(
            "p_removed".to_owned(),
            BTreeSet::from([removed_nid.clone()]),
        );
        snap.patch_targets
            .insert("p_empty".to_owned(), BTreeSet::new());
        snap.patch_targets.insert(
            "p_mixed_removed".to_owned(),
            BTreeSet::from([pub_nid.clone(), removed_nid.clone()]),
        );

        snap.tracks = json!({
            "tracks": [{"name": "dev", "patchIds": []}],
            "proposals": [
                {
                    "slug": "prop-visible",
                    "baseTrack": "dev",
                    "patchIds": ["p_pub"],
                },
                {
                    "slug": "prop-mixed-secret",
                    "baseTrack": "dev",
                    "patchIds": ["p_pub", "p_sec"],
                },
                {
                    "slug": "prop-mixed-removed",
                    "baseTrack": "dev",
                    "patchIds": ["p_pub", "p_removed"],
                },
                {
                    "slug": "prop-missing-targets",
                    "baseTrack": "dev",
                    "patchIds": ["p_pub", "p_unknown"],
                }
            ]
        });
        snap.finality.settle("p_pub");
        snap.finality.settle("p_sec");
        snap.finality.settle("p_removed");
        snap.finality.settle("p_unknown");

        (snap, pub_nid, sec_nid, removed_nid, pol)
    }

    fn make_record(
        seq: u64,
        event_type: &str,
        payload: Value,
        touched_patches: &[&str],
        changed_nodes: &[&str],
        removed_nodes: &[&str],
        slug: Option<&str>,
    ) -> EventRecord {
        let mut scope = EventScopeMetadata {
            frontier: "F1".to_owned(),
            ..EventScopeMetadata::default()
        };
        for p in touched_patches {
            scope.touched_patch_ids.insert((*p).to_owned());
        }
        for n in changed_nodes {
            scope.changed_node_ids.insert((*n).to_owned());
        }
        for n in removed_nodes {
            scope.removed_node_ids.insert((*n).to_owned());
        }
        if let Some(s) = slug {
            scope.touched_proposals.insert(s.to_owned());
        }
        EventRecord {
            event: KetEvent::new(seq, event_type, "local", payload),
            scope,
        }
    }

    #[test]
    fn sanitize_event_gates_change_set_ids_and_finality_separation_fail_closed() {
        let (snap, pub_nid, sec_nid, removed_nid, pol) = make_fixture();
        let base_payload = || {
            json!({
                "slug": "prop-test",
                "patchIds": ["p_pub", "p_sec"],
                "changeSetIds": ["cs-1", "cs-2"],
                "finalitySeparation": {
                    "localSettledCount": 2,
                    "localTentativeCount": 0,
                    "localExcisedCount": 0,
                    "hostedReviewStatus": "pending_review",
                },
                "counterexample": {"propertyName": "secret_prop"},
            })
        };

        let mixed_secret = make_record(
            1,
            "proposal.verification",
            base_payload(),
            &["p_pub", "p_sec"],
            &[&pub_nid, &sec_nid],
            &[],
            Some("prop-mixed-secret"),
        );
        let out_secret = sanitize_event_for_policy(&mixed_secret, &snap, Some(&pol));
        assert!(out_secret["payload"].get("changeSetIds").is_none());
        assert!(out_secret["payload"].get("finalitySeparation").is_none());
        assert!(out_secret["payload"].get("counterexample").is_none());
        assert_eq!(out_secret["payload"]["patchIds"], json!(["p_pub"]));

        let mixed_removed = make_record(
            2,
            "proposal.verification",
            json!({
                "slug": "prop-mixed-removed",
                "patchIds": ["p_pub", "p_removed"],
                "changeSetIds": ["cs-1"],
                "finalitySeparation": {"localSettledCount": 2},
            }),
            &["p_pub", "p_removed"],
            &[&pub_nid],
            &[&removed_nid],
            Some("prop-mixed-removed"),
        );
        let out_removed = sanitize_event_for_policy(&mixed_removed, &snap, Some(&pol));
        assert!(out_removed["payload"].get("changeSetIds").is_none());
        assert!(out_removed["payload"].get("finalitySeparation").is_none());
        assert_eq!(out_removed["payload"]["patchIds"], json!(["p_pub"]));

        let single_patch_removed_node = make_record(
            3,
            "proposal.verification",
            json!({
                "patchIds": ["p_mixed_removed"],
                "changeSetIds": ["cs-1"],
                "finalitySeparation": {"localSettledCount": 1},
            }),
            &["p_mixed_removed"],
            &[&pub_nid],
            &[],
            None,
        );
        let out_single_removed =
            sanitize_event_for_policy(&single_patch_removed_node, &snap, Some(&pol));
        assert!(out_single_removed["payload"].get("changeSetIds").is_none());
        assert!(out_single_removed["payload"]
            .get("finalitySeparation")
            .is_none());

        let missing_targets = make_record(
            4,
            "proposal.verification",
            json!({
                "slug": "prop-missing-targets",
                "changeSetIds": ["cs-1"],
                "finalitySeparation": {"localSettledCount": 2},
            }),
            &["p_pub", "p_unknown"],
            &[&pub_nid],
            &[],
            Some("prop-missing-targets"),
        );
        let out_missing = sanitize_event_for_policy(&missing_targets, &snap, Some(&pol));
        assert!(out_missing["payload"].get("changeSetIds").is_none());
        assert!(out_missing["payload"].get("finalitySeparation").is_none());

        let empty_targets = make_record(
            5,
            "proposal.verification",
            json!({
                "changeSetIds": ["cs-1"],
                "finalitySeparation": {"localSettledCount": 1},
            }),
            &["p_pub", "p_empty"],
            &[&pub_nid],
            &[],
            None,
        );
        let out_empty_targets = sanitize_event_for_policy(&empty_targets, &snap, Some(&pol));
        assert!(out_empty_targets["payload"].get("changeSetIds").is_none());
        assert!(out_empty_targets["payload"]
            .get("finalitySeparation")
            .is_none());

        let legacy_no_cs_ids = make_record(
            6,
            "proposal.verification",
            json!({
                "slug": "prop-mixed-secret",
                "finalitySeparation": {
                    "localSettledCount": 2,
                    "localTentativeCount": 1,
                },
            }),
            &["p_pub", "p_sec"],
            &[&pub_nid],
            &[],
            Some("prop-mixed-secret"),
        );
        let out_legacy = sanitize_event_for_policy(&legacy_no_cs_ids, &snap, Some(&pol));
        assert!(
            out_legacy["payload"].get("finalitySeparation").is_none(),
            "legacy finalitySeparation without changeSetIds must still be stripped when not fully visible"
        );

        let empty_scope = make_record(
            7,
            "proposal.updated",
            json!({
                "changeSetIds": ["cs-unknown"],
                "finalitySeparation": {"localSettledCount": 5},
            }),
            &[],
            &[],
            &[],
            None,
        );
        let out_empty_scope = sanitize_event_for_policy(&empty_scope, &snap, Some(&pol));
        assert!(out_empty_scope["payload"].get("changeSetIds").is_none());
        assert!(out_empty_scope["payload"]
            .get("finalitySeparation")
            .is_none());

        let fully_visible = make_record(
            8,
            "proposal.verification",
            json!({
                "slug": "prop-visible",
                "patchIds": ["p_pub"],
                "changeSetIds": ["cs-visible"],
                "finalitySeparation": {
                    "localSettledCount": 1,
                    "hostedReviewStatus": "pending_review",
                },
            }),
            &["p_pub"],
            &[&pub_nid],
            &[],
            Some("prop-visible"),
        );
        let out_visible = sanitize_event_for_policy(&fully_visible, &snap, Some(&pol));
        assert_eq!(
            out_visible["payload"]["changeSetIds"],
            json!(["cs-visible"])
        );
        assert_eq!(
            out_visible["payload"]["finalitySeparation"]["localSettledCount"],
            json!(1)
        );
    }

    #[test]
    fn execute_changes_and_tracks_filter_fail_closed_for_mixed_and_removed_targets() {
        let (snap, pub_nid, sec_nid, removed_nid, pol) = make_fixture();
        let hub = EventHub::new("local", 32);
        let mut mixed_scope = EventScopeMetadata {
            frontier: snap.frontier.clone(),
            ..EventScopeMetadata::default()
        };
        mixed_scope.touched_patch_ids.insert("p_pub".to_owned());
        mixed_scope.touched_patch_ids.insert("p_sec".to_owned());
        mixed_scope.changed_node_ids.insert(pub_nid.clone());
        mixed_scope.changed_node_ids.insert(sec_nid);
        mixed_scope
            .touched_proposals
            .insert("prop-mixed-secret".to_owned());
        hub.publish_scoped(
            "proposal.verification",
            None,
            None,
            json!({
                "slug": "prop-mixed-secret",
                "patchIds": ["p_pub", "p_sec"],
                "changeSetIds": ["cs-pub", "cs-sec"],
                "finalitySeparation": {"localSettledCount": 2},
            }),
            mixed_scope,
        );

        let mut removed_scope = EventScopeMetadata {
            frontier: snap.frontier.clone(),
            ..EventScopeMetadata::default()
        };
        removed_scope.touched_patch_ids.insert("p_pub".to_owned());
        removed_scope
            .touched_patch_ids
            .insert("p_removed".to_owned());
        removed_scope.changed_node_ids.insert(pub_nid);
        removed_scope.removed_node_ids.insert(removed_nid);
        removed_scope
            .touched_proposals
            .insert("prop-mixed-removed".to_owned());
        hub.publish_scoped(
            "proposal.verification",
            None,
            None,
            json!({
                "slug": "prop-mixed-removed",
                "finalitySeparation": {"localSettledCount": 2},
            }),
            removed_scope,
        );

        let delta = execute_changes(
            &snap,
            &hub,
            &json!({
                "actorId": "reader",
                "sinceSeq": 0,
            }),
        )
        .unwrap();
        assert_eq!(delta["ok"], true);
        let prop_changes = delta["proposalChanges"].as_array().unwrap();
        assert_eq!(prop_changes.len(), 2);
        for ev in prop_changes {
            assert!(
                ev["payload"].get("changeSetIds").is_none(),
                "restricted delta event leaked changeSetIds: {ev}"
            );
            assert!(
                ev["payload"].get("finalitySeparation").is_none(),
                "restricted delta event leaked finalitySeparation: {ev}"
            );
        }

        let status_props = delta["status"]["proposals"].as_object().unwrap();
        assert!(status_props.contains_key("prop-visible"));
        assert!(!status_props.contains_key("prop-mixed-secret"));
        assert!(!status_props.contains_key("prop-mixed-removed"));
        assert!(!status_props.contains_key("prop-missing-targets"));

        let status_fin = delta["status"]["finality"].as_object().unwrap();
        assert!(status_fin.contains_key("p_pub"));
        assert!(!status_fin.contains_key("p_sec"));
        assert!(!status_fin.contains_key("p_removed"));
        assert!(!status_fin.contains_key("p_unknown"));

        let filtered_tracks = snap.tracks_for_policy(Some(&pol));
        let slugs: Vec<&str> = filtered_tracks["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["slug"].as_str())
            .collect();
        assert_eq!(slugs, vec!["prop-visible"]);
        assert_eq!(filtered_tracks["filtered"], true);

        let mut subs = BTreeSet::new();
        let tracks_res = crate::server::resources::rpc(
            &snap,
            Some(&hub),
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": "ket://tracks", "actorId": "reader"},
            }),
            &mut subs,
        );
        let tracks_body: Value = serde_json::from_str(
            tracks_res["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let res_slugs: Vec<&str> = tracks_body["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["slug"].as_str())
            .collect();
        assert_eq!(res_slugs, vec!["prop-visible"]);

        let track_dev_res = crate::server::resources::rpc(
            &snap,
            Some(&hub),
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "ket://track/dev", "actorId": "reader"},
            }),
            &mut subs,
        );
        let track_dev_body: Value = serde_json::from_str(
            track_dev_res["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let dev_slugs: Vec<&str> = track_dev_body["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["slug"].as_str())
            .collect();
        assert_eq!(dev_slugs, vec!["prop-visible"]);
    }

    #[tokio::test]
    async fn dispatcher_restricted_reader_never_leaks_mixed_or_removed_proposal_journal_fields() {
        use crate::server::state::Dispatcher;
        use ket_core::GraphOp;
        use std::sync::Mutex;

        let src = tempdir().unwrap();
        let store = tempdir().unwrap();
        fs::write(
            src.path().join("public_mod.ts"),
            "export function pubFn(): number { return 1; }\n",
        )
        .unwrap();
        fs::write(
            src.path().join("secret_mod.ts"),
            "export function secFn(): number { return 2; }\n",
        )
        .unwrap();
        fs::write(
            src.path().join("ephemeral_mod.ts"),
            "export function goneFn(): number { return 3; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let author_kp = ActorKeyPair::generate("author").unwrap();
        let reader_kp = ActorKeyPair::generate("reader").unwrap();
        ws.register_public_key_agent(
            "author",
            &author_kp.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        ws.register_public_key_agent(
            "reader",
            &reader_kp.public_key_b64,
            make_restricted_policy(),
        );

        let pub_node = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "pubFn")
            .unwrap()
            .clone();
        let sec_node = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "secFn")
            .unwrap()
            .clone();
        let gone_node = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "goneFn")
            .unwrap()
            .clone();

        let p_pub_1 = ws
            .land_ops_patch_with_signer(
                "author",
                "Update public fn",
                ws.repo.frontier_id(),
                vec![],
                vec![GraphOp::MutateBody {
                    node_id: pub_node.id.clone(),
                    new_body: "export function pubFn(): number { return 10; }".to_owned(),
                    new_edges: pub_node.edges.clone(),
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                Some(&author_kp),
            )
            .unwrap()
            .unwrap();
        let p_sec_1 = ws
            .land_ops_patch_with_signer(
                "author",
                "Update secret fn",
                ws.repo.frontier_id(),
                vec![],
                vec![GraphOp::MutateBody {
                    node_id: sec_node.id.clone(),
                    new_body: "export function secFn(): number { return 20; }".to_owned(),
                    new_edges: sec_node.edges.clone(),
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                Some(&author_kp),
            )
            .unwrap()
            .unwrap();
        let p_gone_1 = ws
            .land_ops_patch_with_signer(
                "author",
                "Remove ephemeral fn",
                ws.repo.frontier_id(),
                vec![],
                vec![GraphOp::RemoveNode {
                    node_id: gone_node.id.clone(),
                }],
                Some(&author_kp),
            )
            .unwrap()
            .unwrap();

        ws.persist_all().unwrap();
        let shared = Arc::new(Mutex::new(ws));
        let dispatcher = Arc::new(
            Dispatcher::new(shared, ket_core::DEFAULT_EVENT_REPLAY_CAPACITY).unwrap(),
        );

        let sign_rpc = |tool: &str, mut args: Value| {
            let dispatcher = Arc::clone(&dispatcher);
            let author_kp = author_kp.clone();
            let tool = tool.to_owned();
            async move {
                use base64::Engine as _;
                args["prepareOnly"] = json!(true);
                let prep_rpc = dispatcher
                    .rpc(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": args},
                    }))
                    .await
                    .unwrap();
                let prep: Value = serde_json::from_str(
                    prep_rpc["result"]["content"][0]["text"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(prep["ok"], true, "{prep}");
                let payload = base64::engine::general_purpose::STANDARD
                    .decode(prep["canonicalPayloadB64"].as_str().unwrap())
                    .unwrap();
                args["prepareOnly"] = json!(false);
                args["signature"] = json!(author_kp.sign_bytes(&payload).unwrap());
                args["nonce"] = prep["nonce"].clone();
                args["timestamp"] = prep["timestamp"].clone();
                let res_rpc = dispatcher
                    .rpc(json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": args},
                    }))
                    .await
                    .unwrap();
                let body: Value = serde_json::from_str(
                    res_rpc["result"]["content"][0]["text"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(body["ok"], true, "{body}");
                body
            }
        };

        sign_rpc(
            "ket_proposal_create",
            json!({
                "slug": "pub-only",
                "actorId": "author",
                "baseTrack": "prod",
                "patchIds": [p_pub_1.clone()],
            }),
        )
        .await;
        sign_rpc(
            "ket_proposal_create",
            json!({
                "slug": "mixed-secret",
                "actorId": "author",
                "baseTrack": "prod",
                "patchIds": [p_pub_1.clone(), p_sec_1.clone()],
            }),
        )
        .await;
        sign_rpc(
            "ket_proposal_create",
            json!({
                "slug": "mixed-removed",
                "actorId": "author",
                "baseTrack": "prod",
                "patchIds": [p_pub_1.clone(), p_gone_1.clone()],
            }),
        )
        .await;

        let changes_rpc = dispatcher
            .rpc(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ket_changes",
                    "arguments": {
                        "actorId": "reader",
                        "sinceSeq": 0,
                    }
                }
            }))
            .await
            .unwrap();
        let changes: Value = serde_json::from_str(
            changes_rpc["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(changes["ok"], true, "{changes}");
        for ev in changes["proposalChanges"].as_array().unwrap() {
            let slug = ev["payload"]["slug"].as_str().unwrap_or_default();
            if slug == "mixed-secret" || slug == "mixed-removed" {
                assert!(
                    ev["payload"].get("changeSetIds").is_none(),
                    "restricted reader saw changeSetIds on {slug}: {ev}"
                );
                assert!(
                    ev["payload"].get("finalitySeparation").is_none(),
                    "restricted reader saw finalitySeparation on {slug}: {ev}"
                );
            }
        }
        let status_props = changes["status"]["proposals"].as_object().unwrap();
        assert!(status_props.contains_key("pub-only"));
        assert!(!status_props.contains_key("mixed-secret"));
        assert!(!status_props.contains_key("mixed-removed"));

        let tracks_rpc = dispatcher
            .rpc(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ket_tracks",
                    "arguments": { "actorId": "reader" }
                }
            }))
            .await
            .unwrap();
        let tracks: Value = serde_json::from_str(
            tracks_rpc["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        let track_slugs: Vec<&str> = tracks["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["slug"].as_str())
            .collect();
        assert_eq!(track_slugs, vec!["pub-only"]);

        let status_rpc = dispatcher
            .rpc(json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "ket_status",
                    "arguments": { "actorId": "reader" }
                }
            }))
            .await
            .unwrap();
        let status: Value = serde_json::from_str(
            status_rpc["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        let fin_map = status["finality"].as_object().unwrap();
        assert!(fin_map.contains_key(&p_pub_1));
        assert!(!fin_map.contains_key(&p_sec_1));
        assert!(!fin_map.contains_key(&p_gone_1));
        assert_eq!(
            status["finalitySeparation"]["hostedGates"]["openProposals"],
            json!(1)
        );
    }
}
