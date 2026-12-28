use ket_core::{FrontierId, NodeId, SemanticGraph, SemanticNode};
use ket_crypto::{canonical_read_payload, ActorKeyPair, CapabilityPolicy, CertDecision};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub(crate) const DEFAULT_MAX_TRACKED_ACTORS: usize = 256;
pub(crate) const DEFAULT_MAX_TRACKED_NODES_PER_ACTOR: usize = 512;
pub(crate) const READ_SIGNATURE_MAX_AGE_SECS: u64 = 300;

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
pub(crate) struct ReadTracking(Arc<Mutex<ReadTrackingInner>>);

pub(crate) fn resolve_symbol_alias(graph: &SemanticGraph, symbol: &str) -> Option<NodeId> {
    if graph.get_node(symbol).is_some() {
        return Some(symbol.to_string());
    }
    if let Some((module, name)) = symbol.split_once("::") {
        if let Some(node) = graph.find_by_module_and_name(module, name) {
            return Some(node.id.clone());
        }
        return graph
            .get_nodes_by_module(module)
            .into_iter()
            .find(|n| n.previous_names.iter().any(|prev| prev == name))
            .map(|n| n.id.clone());
    }
    graph
        .find_by_name(symbol)
        .into_iter()
        .next()
        .map(|n| n.id.clone())
}

pub(crate) fn reject_read(reason: &str, cert_decision: Option<CertDecision>) -> Value {
    let mut out = json!({
        "ok": false,
        "status": "security_rejected",
        "reason": reason,
    });
    if let Some(decision) = cert_decision {
        out["certDecision"] = json!(decision);
    }
    out
}

/// Read visibility classification of a [`SemanticNode`] under a caller's [`CapabilityPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeReadAccess {
    Full,
    ContractStub,
    RedactedSecret,
    Denied,
}

/// Evaluate whether `policy` permits reading `node` in full, as a public contract stub, as a
/// schema-only redacted secret, or denies visibility completely.
pub(crate) fn classify_node_read_access(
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

/// Render the caller-safe view of a [`SemanticNode`] (contract stub for `BodyOnly`,
/// schema-only view for `Secret`, rendered source for `Public`).
pub(crate) fn render_safe_node_code(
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
        return Ok(node.secret_metadata.as_ref().map_or_else(
            || format!("{}=<REDACTED>", node.name),
            ket_core::SecretMetadata::redacted_schema_view,
        ));
    }
    ket_core::render_node_body(node, graph)
}

/// Filter a `ket_status` / `ket_explore` JSON payload according to `policy`, hiding unauthorized
/// modules, unauthorized secret scopes, and unauthorized `OpaqueScope` nodes while preserving
/// public contract metadata for permitted `BodyOnly` modules.
pub(crate) fn filter_status_payload_for_policy(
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
            let Some(node) = graph.get_node(nid) else {
                return false;
            };
            match classify_node_read_access(node, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub => {
                    entry["redacted"] = json!(true);
                    entry["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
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
            let Some(node) = graph.get_node(nid) else {
                return false;
            };
            match classify_node_read_access(node, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret => {
                    if let Some(variants) = sup.get_mut("variants").and_then(Value::as_array_mut) {
                        for v in variants {
                            v["body"] = json!("<REDACTED>");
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
                graph
                    .get_node(nid)
                    .is_none_or(|n| classify_node_read_access(n, Some(policy)) != NodeReadAccess::Denied)
            })
        });
        if conflicts.len() != before {
            filtered = true;
        }
    }

    if let Some(audit) = out.get_mut("secretAudit").and_then(Value::as_object_mut) {
        for key in ["scopes", "secrets", "needsRotation"] {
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

    if filtered {
        out["filtered"] = json!(true);
    }
    out
}

/// Filter a Web Review UI state payload (`/api/ui/state`, `/api/ui/superpositions`, `/api/ui/story`)
/// according to `policy`.
pub(crate) fn filter_ui_state_for_policy(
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
            let Some(node) = graph.get_node(nid) else {
                return false;
            };
            match classify_node_read_access(node, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub => {
                    entry["redacted"] = json!(true);
                    entry["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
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
            let Some(node) = graph.get_node(nid) else {
                return false;
            };
            match classify_node_read_access(node, Some(policy)) {
                NodeReadAccess::Denied => false,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret => {
                    sup["baseCode"] = json!("<REDACTED>");
                    if let Some(variants) = sup.get_mut("variants").and_then(Value::as_array_mut) {
                        for v in variants {
                            v["renderedCode"] = json!("<REDACTED>");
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
                graph
                    .get_node(nid)
                    .is_none_or(|n| classify_node_read_access(n, Some(policy)) != NodeReadAccess::Denied)
            })
        });
    }
    let mut hidden_patch_ids = std::collections::BTreeSet::new();
    if let Some(entries) = out
        .get_mut("auditLog")
        .and_then(|a| a.get_mut("entries"))
        .and_then(Value::as_array_mut)
    {
        entries.retain(|entry| {
            let visible = entry["mutatedNodes"]
                .as_array()
                .is_none_or(|ids| {
                    ids.iter().all(|v| {
                        v.as_str().is_none_or(|nid| {
                            graph.get_node(nid).is_none_or(|n| {
                                classify_node_read_access(n, Some(policy)) != NodeReadAccess::Denied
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

    pub(crate) fn read_authenticated<F>(
        &self,
        graph: &SemanticGraph,
        frontier: &str,
        args: &Value,
        now_unix: u64,
        resolve_actor: F,
    ) -> Result<Value, String>
    where
        F: FnOnce(&str, &Value) -> Result<(ActorKeyPair, CapabilityPolicy), (String, Option<CertDecision>)>,
    {
        let raw_ref = args["nodeId"]
            .as_str()
            .or_else(|| args["symbol"].as_str())
            .ok_or_else(|| "ket_read requires nodeId or symbol".to_string())?;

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
            match resolve_actor(actor_id, &args["cert"]) {
                Ok(pair) => Some((actor_id, pair)),
                Err((reason, None))
                    if sig_opt.is_none()
                        && args["cert"].is_null()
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

        let node_id = resolve_symbol_alias(graph, raw_ref)
            .ok_or_else(|| format!("Node not found: {raw_ref}"))?;
        let node = graph
            .get_node(&node_id)
            .ok_or_else(|| format!("Node not found: {node_id}"))?;

        let access = classify_node_read_access(node, policy_opt);
        if access == NodeReadAccess::Denied {
            let reason = if node.is_opaque_scope() {
                "opaque_scope_read_denied"
            } else if node.kind.is_secret() {
                "secret_scope_read_denied"
            } else {
                "read_module_denied"
            };
            return Ok(reject_read(reason, None));
        }

        let rendered = render_safe_node_code(node, graph)?;

        let read_tracked = if let Some(sig) = sig_opt {
            let Some((actor_id, (kp, _))) = resolved.as_ref() else {
                return Ok(reject_read("actorId is required for signed ket_read", None));
            };
            let Some(timestamp) = args["timestamp"].as_u64() else {
                return Ok(reject_read(
                    "timestamp is required for signed ket_read",
                    None,
                ));
            };
            if timestamp.saturating_add(READ_SIGNATURE_MAX_AGE_SECS) < now_unix
                || timestamp > now_unix.saturating_add(READ_SIGNATURE_MAX_AGE_SECS)
            {
                return Ok(reject_read(
                    "Stale or out-of-window ket_read timestamp",
                    None,
                ));
            }
            let raw_payload = canonical_read_payload(actor_id, raw_ref, timestamp)?;
            let canonical_ok = kp.verify_bytes(&raw_payload, sig)
                || (raw_ref != node_id
                    && canonical_read_payload(actor_id, &node_id, timestamp)
                        .is_ok_and(|node_payload| kp.verify_bytes(&node_payload, sig)));
            if !canonical_ok {
                return Ok(reject_read("Invalid ML-DSA-87 readSignature", None));
            }
            self.record(actor_id, node_id, frontier.to_owned());
            true
        } else {
            false
        };

        let mut out = json!({
            "ok": true,
            "frontier": frontier,
            "baseFrontier": frontier,
            "nodeId": node.id,
            "symbol": format!("{}::{}", node.module, node.name),
            "module": node.module,
            "language": node.language,
            "code": rendered,
            "readTracked": read_tracked,
        });
        if access == NodeReadAccess::ContractStub {
            out["redacted"] = json!(true);
            out["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
            if let Some(scope_id) = node.confidentiality_scope() {
                out["scopeId"] = json!(scope_id);
            }
        } else if node.kind.is_secret() {
            out["redacted"] = json!(true);
            if let Some(ref meta) = node.secret_metadata {
                out["scopeId"] = json!(meta.scope_id);
                out["valueKind"] = json!(meta.value_kind);
                out["requiredEnvs"] = json!(meta.required_envs);
                out["configuredEnvs"] =
                    json!(meta.encrypted_values.keys().collect::<Vec<_>>());
                out["clientExposed"] = json!(meta.client_exposed);
            }
        }
        Ok(out)
    }
}
