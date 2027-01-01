use super::state::{EventHub, EventRecord, Snapshot};
use crate::workspace::{
    bound_tracks_response, build_goals_resource_response, build_superpositions_resource_response,
    classify_node_meta_read_access, format_superpositions_for_mcp, policy_fingerprint,
    render_safe_node_code, resolve_symbol_alias, valid_goal_id, NodeReadAccess,
};
use ket_crypto::CapabilityPolicy;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const RESOURCES: &[(&str, &str)] = &[
    ("ket://goals", "Goals"),
    ("ket://frontier", "Frontier"),
    ("ket://status", "Workspace status"),
    ("ket://superpositions", "Active superpositions"),
    ("ket://releases", "Signed releases"),
    ("ket://tracks", "Tracks and proposals"),
    ("ket://drafts", "Recoverable session drafts"),
];

pub(crate) type Subscriptions = BTreeSet<String>;

/// Optional metadata carried alongside an MCP `notifications/resources/updated` push.
#[derive(Debug, Clone, Default)]
pub(super) struct UpdateMeta {
    pub(super) seq: Option<u64>,
    pub(super) stream_epoch: Option<String>,
    pub(super) coalesced_count: usize,
    pub(super) stale: bool,
    pub(super) reset_required: bool,
    pub(super) reason: Option<String>,
}

pub(super) fn updated(uri: &str) -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":uri}})
}

pub(super) fn updated_with_meta(uri: &str, meta: &UpdateMeta) -> Value {
    let mut params = json!({ "uri": uri });
    if let Some(obj) = params.as_object_mut() {
        if let Some(seq) = meta.seq {
            obj.insert("cursorSeq".to_owned(), json!(seq));
        }
        if let Some(ref epoch) = meta.stream_epoch {
            obj.insert("streamEpoch".to_owned(), json!(epoch));
        }
        if meta.coalesced_count > 1 {
            obj.insert("coalescedCount".to_owned(), json!(meta.coalesced_count));
        }
        if meta.stale {
            obj.insert("stale".to_owned(), json!(true));
        }
        if meta.reset_required {
            obj.insert("resetRequired".to_owned(), json!(true));
        }
        if let Some(ref reason) = meta.reason {
            obj.insert("reason".to_owned(), json!(reason));
        }
    }
    json!({"jsonrpc":"2.0","method":"notifications/resources/updated","params":params})
}

fn decode_uri_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn resolve_optional_policy(
    view: &Snapshot,
    params: &Value,
) -> Result<Option<CapabilityPolicy>, (i32, String)> {
    let Some(actor_id) = params["actorId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    view.resolve_actor_policy_from_args(actor_id, params)
        .map(|(_, pol, _)| Some(pol))
        .map_err(|(reason, _)| (-32003, format!("Unauthorized resource access: {reason}")))
}

fn parse_resource_read_args(
    params: &Value,
    query_str: Option<&str>,
) -> Result<Value, (i32, String)> {
    const ALLOWED_KEYS: &[&str] = &[
        "limit",
        "cursor",
        "includeDetails",
        "section",
        "status",
        "goalStatus",
        "query",
        "goalQuery",
        "raw",
        "label",
        "summaryOnly",
        "includeNodes",
    ];
    let mut map = serde_json::Map::new();
    if let Some(obj) = params.as_object() {
        for &k in ALLOWED_KEYS {
            if let Some(v) = obj.get(k) {
                if !v.is_null() {
                    map.insert(k.to_string(), v.clone());
                }
            }
        }
    }
    if let Some(qs) = query_str {
        for pair in qs.split('&').filter(|p| !p.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let key = decode_uri_component(raw_k);
            let val = decode_uri_component(raw_v);
            match key.as_str() {
                "limit" => {
                    let n = val.parse::<u64>().map_err(|_| {
                        (
                            -32602,
                            format!("Invalid limit query parameter '{val}': expected positive integer"),
                        )
                    })?;
                    map.insert(key, json!(n));
                }
                "includeDetails" | "raw" | "summaryOnly" | "includeNodes" => {
                    let b = match val.as_str() {
                        "true" | "1" => true,
                        "false" | "0" => false,
                        _ => {
                            return Err((
                                -32602,
                                format!("Invalid boolean query parameter '{key}={val}'"),
                            ));
                        }
                    };
                    map.insert(key, json!(b));
                }
                "cursor" | "section" | "status" | "goalStatus" | "query" | "goalQuery"
                | "label" => {
                    map.insert(key, json!(val));
                }
                _ => {
                    return Err((
                        -32602,
                        format!("Unknown resource query parameter '{key}'"),
                    ));
                }
            }
        }
    }
    if map.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(Value::Object(map))
    }
}

fn format_cursor(stream_epoch: &str, policy: Option<&CapabilityPolicy>, seq: u64) -> String {
    let pol_hash = policy_fingerprint(policy);
    format!("evt:v1:{stream_epoch}:{pol_hash}:{seq}")
}

fn read_node_payload(
    view: &Snapshot,
    node_id: &str,
    policy: Option<&CapabilityPolicy>,
    cursor_window: (&str, u64, u64),
) -> Result<Value, (i32, String)> {
    let meta = view
        .graph
        .try_get_node_meta(node_id)
        .map_err(|e| (-32000, e))?
        .ok_or_else(|| (-32002, "Node no longer exists".to_owned()))?;
    let access = classify_node_meta_read_access(&meta, policy);
    if access == NodeReadAccess::Denied {
        return Err((
            -32003,
            if meta.is_opaque_scope() {
                "Opaque scope node is not publicly readable".to_owned()
            } else {
                format!("Read denied for node '{node_id}'")
            },
        ));
    }
    let node = view
        .graph
        .try_get_node_arc(node_id)
        .map_err(|e| (-32000, e))?
        .ok_or_else(|| (-32002, "Node no longer exists".to_owned()))?;
    let code = render_safe_node_code(&node, &view.graph).map_err(|e| (-32000, e))?;
    let mut safe_node = (*node).clone();
    if matches!(
        access,
        NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret
    ) || node.is_body_only()
        || node.kind.is_secret()
    {
        safe_node.body.clone_from(&code);
    }
    let (epoch, earliest, latest) = cursor_window;
    Ok(json!({
        "frontier": view.frontier,
        "merkleRoot": view.graph.nodes.merkle_root_hex(),
        "cursor": format_cursor(epoch, policy, latest),
        "cursorSeq": latest,
        "streamEpoch": epoch,
        "earliestAvailableSeq": earliest,
        "latestSeq": latest,
        "symbol": format!("{}::{}", node.module, node.name),
        "nodeId": node.id,
        "node": safe_node,
        "code": code,
        "redacted": access != NodeReadAccess::Full,
    }))
}

fn read_goal_payload(
    view: &Snapshot,
    goal_id: &str,
    policy: Option<&CapabilityPolicy>,
    cursor_window: (&str, u64, u64),
) -> Result<Value, (i32, String)> {
    if !valid_goal_id(goal_id) {
        return Err((-32002, format!("Invalid Goal URI: ket://goal/{goal_id}")));
    }
    let goal = view
        .goals
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["goalId"].as_str() == Some(goal_id)))
        .filter(|g| {
            let Some(pol) = policy else {
                return true;
            };
            if pol.allowed_read_modules.iter().any(|m| m == "*") {
                return true;
            }
            g["affectedModules"].as_array().is_some_and(|mods| {
                !mods.is_empty()
                    && mods
                        .iter()
                        .all(|m| m.as_str().is_some_and(|s| pol.allows_read_module(s)))
            })
        })
        .cloned();
    let patch_ids: BTreeSet<String> = goal
        .as_ref()
        .and_then(|g| g["patchIds"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let finality: Vec<Value> = view
        .finality
        .records
        .iter()
        .filter(|(pid, _)| {
            patch_ids.contains(*pid)
                && policy.is_none_or(|pol| view.patch_fully_visible_for_policy(pid, pol))
        })
        .map(|(_, rec)| json!(rec))
        .collect();
    let proposals: Vec<Value> = view.tracks["proposals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|prop| {
            prop["patchIds"].as_array().is_some_and(|ids| {
                ids.iter()
                    .any(|id| id.as_str().is_some_and(|s| patch_ids.contains(s)))
            }) && policy.is_none_or(|pol| view.proposal_fully_visible_for_policy(prop, pol))
        })
        .cloned()
        .collect();
    let scoped_sups: Vec<_> = view
        .active_superpositions
        .iter()
        .filter(|sup| {
            sup.variants
                .iter()
                .any(|v| v.goal_id.as_deref() == Some(goal_id))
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
    let (epoch, earliest, latest) = cursor_window;
    Ok(json!({
        "frontier": view.frontier,
        "merkleRoot": view.graph.nodes.merkle_root_hex(),
        "cursor": format_cursor(epoch, policy, latest),
        "cursorSeq": latest,
        "streamEpoch": epoch,
        "earliestAvailableSeq": earliest,
        "latestSeq": latest,
        "goalId": goal_id,
        "exists": goal.is_some(),
        "goal": goal,
        "proposals": proposals,
        "finality": finality,
        "activeSuperpositions": active_superpositions,
    }))
}

fn read_track_payload(
    view: &Snapshot,
    track_name: &str,
    policy: Option<&CapabilityPolicy>,
    cursor_window: (&str, u64, u64),
) -> Result<Value, (i32, String)> {
    let track = view.tracks["tracks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|t| t["name"].as_str() == Some(track_name)))
        .cloned()
        .ok_or_else(|| {
            (
                -32002,
                format!("Resource not found: ket://track/{track_name}"),
            )
        })?;
    let proposals: Vec<Value> = view.tracks["proposals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| {
            p["baseTrack"].as_str() == Some(track_name)
                && policy.is_none_or(|pol| view.proposal_fully_visible_for_policy(p, pol))
        })
        .cloned()
        .collect();
    let (epoch, earliest, latest) = cursor_window;
    Ok(json!({
        "frontier": view.frontier,
        "merkleRoot": view.graph.nodes.merkle_root_hex(),
        "cursor": format_cursor(epoch, policy, latest),
        "cursorSeq": latest,
        "streamEpoch": epoch,
        "earliestAvailableSeq": earliest,
        "latestSeq": latest,
        "track": track_name,
        "trackState": track,
        "proposals": proposals,
    }))
}

fn dispatch(
    view: &Snapshot,
    events: Option<&EventHub>,
    method: &str,
    params: &Value,
    subscriptions: &mut Subscriptions,
) -> Result<Value, (i32, String)> {
    match method {
        "resources/list" => {
            return Ok(
                json!({"resources": RESOURCES.iter().map(|(uri,name)| json!({
                "uri":uri, "name":name, "mimeType":"application/json"
            })).collect::<Vec<_>>()}),
            )
        }
        #[allow(clippy::literal_string_with_formatting_args)]
        "resources/templates/list" => {
            return Ok(json!({"resourceTemplates":[
                {
                    "uriTemplate":"ket://node/{id}",
                    "name":"Semantic node",
                    "mimeType":"application/json"
                },
                {
                    "uriTemplate":"ket://symbol/{symbol}",
                    "name":"Scoped symbol view",
                    "mimeType":"application/json"
                },
                {
                    "uriTemplate":"ket://goal/{goalId}",
                    "name":"Scoped Goal view",
                    "mimeType":"application/json"
                },
                {
                    "uriTemplate":"ket://track/{track}",
                    "name":"Scoped Track view",
                    "mimeType":"application/json"
                }
            ]}))
        }
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => (),
        _ => return Err((-32601, format!("Method not found: {method}"))),
    }
    let uri = params["uri"]
        .as_str()
        .ok_or_else(|| (-32602, "Expected a resource URI".into()))?;
    if method == "resources/unsubscribe" {
        subscriptions.remove(uri);
        return Ok(json!({}));
    }
    let policy = resolve_optional_policy(view, params)?;
    let cursor_window = events.map_or_else(
        || ("local00000000000".to_owned(), 0, 0),
        EventHub::cursor_window,
    );
    let cursor_ref = (cursor_window.0.as_str(), cursor_window.1, cursor_window.2);

    if let Some(goal_raw) = uri.strip_prefix("ket://goal/") {
        let goal_id = decode_uri_component(goal_raw);
        if !valid_goal_id(&goal_id) {
            return Err((-32002, format!("Resource not found: {uri}")));
        }
        if method == "resources/subscribe" {
            subscriptions.insert(uri.to_owned());
            return Ok(json!({}));
        }
        let body = read_goal_payload(view, &goal_id, policy.as_ref(), cursor_ref)?;
        return Ok(
            json!({"contents":[{"uri":uri,"mimeType":"application/json","text":body.to_string()}]}),
        );
    }

    if let Some(track_raw) = uri.strip_prefix("ket://track/") {
        let track_name = decode_uri_component(track_raw);
        let exists = view.tracks["tracks"].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|t| t["name"].as_str() == Some(track_name.as_str()))
        });
        if !exists {
            return Err((-32002, format!("Resource not found: {uri}")));
        }
        if method == "resources/subscribe" {
            subscriptions.insert(uri.to_owned());
            return Ok(json!({}));
        }
        let body = read_track_payload(view, &track_name, policy.as_ref(), cursor_ref)?;
        return Ok(
            json!({"contents":[{"uri":uri,"mimeType":"application/json","text":body.to_string()}]}),
        );
    }

    if let Some(sym_raw) = uri.strip_prefix("ket://symbol/") {
        let symbol = decode_uri_component(sym_raw);
        let node_id = resolve_symbol_alias(&view.graph, &symbol)
            .ok_or_else(|| (-32002, format!("Resource not found: {uri}")))?;
        let meta = view
            .graph
            .try_get_node_meta(&node_id)
            .map_err(|e| (-32000, e))?
            .ok_or_else(|| (-32002, format!("Resource not found: {uri}")))?;
        if classify_node_meta_read_access(&meta, policy.as_ref()) == NodeReadAccess::Denied {
            return Err((-32003, format!("Read denied for symbol '{symbol}'")));
        }
        if method == "resources/subscribe" {
            subscriptions.insert(uri.to_owned());
            return Ok(json!({}));
        }
        let body = read_node_payload(view, &node_id, policy.as_ref(), cursor_ref)?;
        return Ok(
            json!({"contents":[{"uri":uri,"mimeType":"application/json","text":body.to_string()}]}),
        );
    }

    let (base_uri, query_str) = if method == "resources/read" {
        match uri.split_once('?') {
            Some((base, q))
                if matches!(
                    base,
                    "ket://status"
                        | "ket://goals"
                        | "ket://tracks"
                        | "ket://superpositions"
                        | "ket://releases"
                ) =>
            {
                (base, Some(q))
            }
            _ => (uri, None),
        }
    } else {
        (uri, None)
    };

    let node_id = base_uri.strip_prefix("ket://node/");
    let node_meta = match node_id {
        Some(id) => view.graph.try_get_node_meta(id).map_err(|e| (-32000, e))?,
        None => None,
    };
    if !RESOURCES.iter().any(|(u, _)| *u == base_uri) && node_meta.is_none() {
        return Err((-32002, format!("Resource not found: {uri}")));
    }
    if let Some(target_meta) = node_meta {
        if classify_node_meta_read_access(&target_meta, policy.as_ref()) == NodeReadAccess::Denied {
            return Err((
                -32003,
                if target_meta.is_opaque_scope() {
                    "Opaque scope node is not publicly readable".to_owned()
                } else {
                    format!("Read denied for node '{}'", target_meta.id)
                },
            ));
        }
    }
    if method == "resources/subscribe" {
        subscriptions.insert(uri.to_owned());
        return Ok(json!({}));
    }
    let read_args = parse_resource_read_args(params, query_str)?;
    let body = match base_uri {
        "ket://status" => view
            .status_json_for_args(policy.as_ref(), &read_args)
            .map_err(|e| (-32602, e))?,
        "ket://releases" => {
            crate::releases::discovery(&view.releases, &view.release_roots, &read_args)
                .map_err(|e| (-32602, e))?
        }
        "ket://tracks" => {
            bound_tracks_response(&view.tracks_for_policy(policy.as_ref()), &read_args)
                .map_err(|e| (-32602, e))?
        }
        "ket://goals" => build_goals_resource_response(&view.goals, policy.as_ref(), &read_args)
            .map_err(|e| (-32602, e))?,
        "ket://frontier" => json!({
            "frontier": view.frontier,
            "tips": view.tips,
            "merkleRoot": view.graph.nodes.merkle_root_hex(),
            "cursor": format_cursor(cursor_ref.0, policy.as_ref(), cursor_ref.2),
            "cursorSeq": cursor_ref.2,
            "streamEpoch": cursor_ref.0,
            "earliestAvailableSeq": cursor_ref.1,
            "latestSeq": cursor_ref.2,
        }),
        "ket://superpositions" => build_superpositions_resource_response(
            &view.frontier,
            &view.graph,
            &view.active_superpositions,
            &view.active_causal_conflicts,
            &view.finality,
            policy.as_ref(),
            &read_args,
        )
        .map_err(|e| (-32602, e))?,
        "ket://drafts" => {
            let caller_actor_id = params["actorId"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            super::drafts::read_drafts_payload(view, caller_actor_id, policy.as_ref())
                .map_err(|e| (-32603, e))?
        }
        _ => {
            let nid = node_id.ok_or_else(|| (-32002, "Node no longer exists".to_owned()))?;
            read_node_payload(view, nid, policy.as_ref(), cursor_ref)?
        }
    };
    Ok(json!({"contents":[{"uri":uri,"mimeType":"application/json","text":body.to_string()}]}))
}

pub(crate) fn rpc(
    view: &Snapshot,
    events: Option<&EventHub>,
    req: &Value,
    subscriptions: &mut Subscriptions,
) -> Value {
    let method = req["method"].as_str().unwrap_or_default();
    let id = &req["id"];
    match dispatch(view, events, method, &req["params"], subscriptions) {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err((code, message)) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
        }
    }
}

fn is_global_reset_event(event: &str) -> bool {
    matches!(event, "excision" | "reset" | "stream.reset")
        || event == ket_core::event_types::SECURITY_EXCISION
        || event == ket_core::event_types::SECURITY_ACCESS_CHANGED
        || event.starts_with("crl.")
}

pub(crate) fn affected(uri: &str, event: &str) -> bool {
    if is_global_reset_event(event) {
        return true;
    }
    if uri.starts_with("ket://goal/") {
        return event == "goal.updated"
            || event.starts_with("frontier.")
            || event == "frontier"
            || event.starts_with("symbol.")
            || event.starts_with("dependency.")
            || event.starts_with("verification.")
            || event.starts_with("finality.")
            || event.starts_with("proposal.")
            || event.starts_with("lens.")
            || event.starts_with("superposition.")
            || event == ket_core::event_types::SUPERPOSITION_ESCALATED;
    }
    if uri.starts_with("ket://track/") {
        return event == "tracks"
            || event.starts_with("track.")
            || event.starts_with("proposal.")
            || event.starts_with("frontier.")
            || event == "frontier"
            || event.starts_with("verification.")
            || event.starts_with("finality.");
    }
    if uri.starts_with("ket://symbol/") {
        return event == "frontier"
            || event.starts_with("frontier.")
            || event.starts_with("symbol.")
            || event.starts_with("dependency.")
            || event.starts_with("verification.")
            || event.starts_with("finality.")
            || event.starts_with("superposition.")
            || event == ket_core::event_types::SUPERPOSITION_ESCALATED
            || event.starts_with("proposal.");
    }
    if uri == "ket://drafts" {
        return event.starts_with("draft.")
            || event == "frontier"
            || event.starts_with("frontier.")
            || event == "superposition"
            || event.starts_with("superposition.");
    }
    match event {
        "frontier" => uri != "ket://superpositions",
        "superposition" => matches!(uri, "ket://status" | "ket://superpositions"),
        "excision" | "reset" | "stream.reset" => true,
        "finality" | "pending" | "frontier.pending" => uri == "ket://status",
        "goal.updated" => uri == "ket://goals",
        e if e.starts_with("release.") => uri == "ket://releases",
        "tracks" => uri == "ket://tracks",
        e if e.starts_with("track.") => uri == "ket://tracks",
        e if e.starts_with("frontier.") => uri != "ket://superpositions",
        e if e.starts_with("symbol.") => matches!(uri, "ket://frontier" | "ket://status"),
        e if e.starts_with("dependency.") => uri == "ket://status",
        e if e.starts_with("verification.") => uri == "ket://status",
        e if e.starts_with("lens.") => uri == "ket://status",
        e if e.starts_with("superposition.")
            || e == ket_core::event_types::SUPERPOSITION_ESCALATED =>
        {
            matches!(uri, "ket://status" | "ket://superpositions")
        }
        "security.capability_denial"
        | "security.auth_failure"
        | "security.protected_witness_attempt"
        | "security.effect_escalation"
        | "security.effect_path_introduced"
        | "security.sandbox_violation"
        | "security.canary_leak"
        | "security.read_probe" => uri == "ket://status",
        e if e.starts_with("security.") || e.starts_with("crl.") => true,
        e if e.starts_with("finality.") => uri == "ket://status",
        e if e.starts_with("proposal.") => uri == "ket://tracks",
        _ => false,
    }
}

/// Scope-aware event matching using [`EventScopeMetadata`] so Goal, Track, symbol, and node
/// subscriptions only notify on relevant changes (plus global excision, revocation, or reset).
pub(super) fn affected_record(uri: &str, record: &EventRecord, view: &Snapshot) -> bool {
    let event_type = record.event.event_type.as_str();
    if is_global_reset_event(event_type)
        || record.scope.history_rewritten
        || record.scope.access_changed
    {
        return true;
    }
    if let Some(goal_raw) = uri.strip_prefix("ket://goal/") {
        let goal_id = decode_uri_component(goal_raw);
        return record.event.goal_id.as_deref() == Some(goal_id.as_str())
            || record.scope.touched_goal_ids.contains(&goal_id);
    }
    if let Some(track_raw) = uri.strip_prefix("ket://track/") {
        let track_name = decode_uri_component(track_raw);
        return record.scope.touched_tracks.contains(&track_name);
    }
    if let Some(sym_raw) = uri.strip_prefix("ket://symbol/") {
        let symbol = decode_uri_component(sym_raw);
        if record.scope.touched_symbols.contains(&symbol)
            || record.scope.changed_node_ids.contains(&symbol)
            || record.scope.removed_node_ids.contains(&symbol)
        {
            return true;
        }
        if let Some(nid) = resolve_symbol_alias(&view.graph, &symbol) {
            return record.scope.changed_node_ids.contains(&nid)
                || record.scope.removed_node_ids.contains(&nid);
        }
        return false;
    }
    if let Some(node_id) = uri.strip_prefix("ket://node/") {
        if !record.scope.changed_node_ids.is_empty() || !record.scope.removed_node_ids.is_empty() {
            return record.scope.changed_node_ids.contains(node_id)
                || record.scope.removed_node_ids.contains(node_id);
        }
        return affected(uri, event_type);
    }
    affected(uri, event_type)
}

#[cfg(test)]
mod tests {
    use super::affected;

    #[test]
    fn audit_signals_do_not_invalidate_graph_resources() {
        use crate::security::{signal, Context, Kind};

        for kind in [
            Kind::CapabilityDenial,
            Kind::AuthFailure,
            Kind::ProtectedWitnessAttempt,
            Kind::EffectEscalation,
            Kind::EffectPathIntroduced,
            Kind::SandboxViolation,
            Kind::CanaryLeak,
            Kind::ReadProbe,
        ] {
            let (event, _) = signal(kind, &Context::default(), "test");
            assert!(affected("ket://status", &event));
            for uri in [
                "ket://frontier",
                "ket://superpositions",
                "ket://tracks",
                "ket://node/a",
                "ket://symbol/pricing::calc",
                "ket://goal/goal-1",
                "ket://track/dev",
            ] {
                assert!(!affected(uri, &event), "{event} invalidated {uri}");
            }
        }
    }

    #[test]
    fn finality_changes_status_and_excision_invalidates_all_views() {
        assert!(affected("ket://status", "finality.settled"));
        assert!(!affected("ket://superpositions", "finality.settled"));
        assert!(affected("ket://tracks", "proposal.created"));
        assert!(affected("ket://frontier", "frontier.advanced"));
        assert!(affected("ket://superpositions", "superposition.opened"));
        assert!(affected("ket://superpositions", "superposition_escalated"));
        for uri in [
            "ket://status",
            "ket://frontier",
            "ket://superpositions",
            "ket://tracks",
            "ket://node/a",
            "ket://symbol/pricing::calc",
            "ket://goal/goal-1",
            "ket://track/dev",
        ] {
            assert!(affected(uri, "security.excision"));
            assert!(affected(uri, "security.access_changed"));
            assert!(affected(uri, "crl.excision"));
            assert!(affected(uri, "stream.reset"));
        }
    }
}
