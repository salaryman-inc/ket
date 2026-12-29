use super::discovery::{
    collect_direct_callees, collect_direct_callers, effective_file_path, normalize_rel_path,
    ReferenceLink,
};
use super::superposition::{
    format_superpositions_for_mcp, render_superposition, serialize_raw_superpositions,
};
use ket_core::{
    extract_contract_refs, CausalConflict, FinalityController, FrontierId, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SuperpositionNode,
};
use ket_crypto::{canonical_read_payload, ActorKeyPair, CapabilityPolicy, CertDecision};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

pub(crate) const DEFAULT_MAX_TRACKED_ACTORS: usize = 256;
pub(crate) const DEFAULT_MAX_TRACKED_NODES_PER_ACTOR: usize = 512;
pub(crate) const READ_SIGNATURE_MAX_AGE_SECS: u64 = 300;
pub(crate) const MAX_FILE_READ_TRACKED_SYMBOLS: usize = 64;
const MAX_CONTEXT_REFS: usize = 32;

/// Compact witness summary used when assembling `ket_read` neighborhood context.
#[derive(Debug, Clone)]
pub(crate) struct WitnessSummary {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(crate) target_nodes: Vec<NodeId>,
    pub(crate) kind: &'static str,
    pub(crate) status: &'static str,
}

/// Read-only workspace context snapshot supplied to `ket_read` for neighborhood enrichment.
#[derive(Debug, Clone, Default)]
pub(crate) struct ReadContextData {
    pub(crate) active_superpositions: Vec<SuperpositionNode>,
    pub(crate) active_causal_conflicts: Vec<CausalConflict>,
    pub(crate) witnesses: Vec<WitnessSummary>,
    pub(crate) finality: FinalityController,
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

    for key in ["registeredWitnesses", "testWitnesses"] {
        if let Some(arr) = out.get_mut(key).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|w| {
                let targets = w["targetNodes"].as_array();
                targets.is_none_or(|ts| {
                    !ts.iter().any(|tid| {
                        tid.as_str().is_some_and(|nid| {
                            graph.get_node(nid).is_some_and(|n| {
                                classify_node_read_access(n, Some(policy)) == NodeReadAccess::Denied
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
                    graph.get_node(id).is_some_and(|n| {
                        classify_node_read_access(n, Some(policy)) == NodeReadAccess::Full
                    })
                });
            }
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
        context_data: &ReadContextData,
        resolve_actor: F,
    ) -> Result<Value, String>
    where
        F: FnOnce(&str, &Value) -> Result<(ActorKeyPair, CapabilityPolicy), (String, Option<CertDecision>)>,
    {
        let node_or_symbol = args["nodeId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| args["symbol"].as_str().map(str::trim).filter(|s| !s.is_empty()));
        let file_arg = args["file"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let module_arg = args["module"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if node_or_symbol.is_none() && file_arg.is_none() && module_arg.is_none() {
            return Err("ket_read requires nodeId, symbol, file, or module".to_string());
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
    fn read_single_symbol(
        &self,
        graph: &SemanticGraph,
        frontier: &str,
        raw_ref: &str,
        args: &Value,
        now_unix: u64,
        sig_opt: Option<&str>,
        resolved: Option<&(&str, (ActorKeyPair, CapabilityPolicy))>,
        policy_opt: Option<&CapabilityPolicy>,
        context_data: &ReadContextData,
    ) -> Result<Value, String> {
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
            "nodeId": node.id,
            "symbol": format!("{}::{}", node.module, node.name),
            "module": node.module,
            "file": effective_file_path(node),
            "kind": node.kind,
            "language": node.language,
            "signature": node.contract.signature,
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

        if include_context {
            let (has_sup, ctx_json) = build_symbol_context(
                graph,
                node,
                access,
                policy_opt,
                context_data,
                raw_superpositions,
            );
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
        context_data: &ReadContextData,
    ) -> Result<Value, String> {
        let (view_kind, raw_target, matched_nodes, canonical_target_label) =
            if let Some(raw_file) = file_arg {
                let norm = normalize_rel_path(raw_file);
                let mut exact: Vec<&SemanticNode> = graph
                    .nodes
                    .values()
                    .filter(|n| effective_file_path(n).as_deref() == Some(norm.as_str()))
                    .collect();
                let resolved_path = if exact.is_empty() {
                    let suffix = format!("/{norm}");
                    let mut suffix_paths: BTreeSet<String> = BTreeSet::new();
                    let mut suffix_nodes: Vec<&SemanticNode> = Vec::new();
                    for n in graph.nodes.values() {
                        if let Some(fp) = effective_file_path(n) {
                            if fp.ends_with(&suffix) {
                                suffix_paths.insert(fp);
                                suffix_nodes.push(n);
                            }
                        }
                    }
                    if suffix_paths.len() == 1 {
                        exact = suffix_nodes;
                        suffix_paths.into_iter().next().unwrap_or(norm)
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
                let matched: Vec<&SemanticNode> = graph
                    .nodes
                    .values()
                    .filter(|n| {
                        n.module == raw_module
                            || n.module == norm_dunder
                            || n.module.replace("__", "/") == norm_slash
                    })
                    .collect();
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

        let mut visible: Vec<(&SemanticNode, NodeReadAccess)> = Vec::new();
        let mut denied_opaque = false;
        let mut denied_secret = false;
        let mut denied_count = 0usize;

        for node in matched_nodes {
            let access = classify_node_read_access(node, policy_opt);
            if access == NodeReadAccess::Denied {
                denied_count += 1;
                if node.is_opaque_scope() {
                    denied_opaque = true;
                } else if node.kind.is_secret() {
                    denied_secret = true;
                }
            } else {
                visible.push((node, access));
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

        let access_by_id: BTreeMap<&str, NodeReadAccess> = visible
            .iter()
            .map(|(n, a)| (n.id.as_str(), *a))
            .collect();
        let raw_visible_refs: Vec<&SemanticNode> = visible.iter().map(|(n, _)| *n).collect();
        let ordered = graph.order_module_nodes(&raw_visible_refs);

        let sup_ids: BTreeSet<&str> = context_data
            .active_superpositions
            .iter()
            .map(|s| s.node_id.as_str())
            .collect();

        let (numbered_code, line_count, symbols, any_redacted, any_superposition) =
            project_nodes_with_line_numbers(graph, &ordered, &access_by_id, policy_opt, &sup_ids)?;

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
        let resolved_file = ordered.iter().find_map(|n| effective_file_path(n));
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
                Some(&context_data.finality),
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
    let node = graph.get_node(&link.node_id)?;
    let mut item = json!({
        "nodeId": node.id,
        "symbol": format!("{}::{}", node.module, node.name),
        "module": node.module,
        "name": node.name,
        "kind": node.kind,
        "signature": node.contract.signature,
        "edgeKinds": link.edge_kinds.iter().cloned().collect::<Vec<_>>(),
    });
    if let Some(ref via) = link.via_resource {
        item["viaResource"] = json!(via);
    }
    Some(item)
}

fn build_symbol_context(
    graph: &SemanticGraph,
    node: &SemanticNode,
    access: NodeReadAccess,
    policy_opt: Option<&CapabilityPolicy>,
    context_data: &ReadContextData,
    raw_superpositions: bool,
) -> (bool, Value) {
    let outgoing_links = collect_direct_callees(graph, node, access, policy_opt);
    let outgoing_truncated = outgoing_links.len() > MAX_CONTEXT_REFS;
    let outgoing_entries: Vec<Value> = outgoing_links
        .iter()
        .take(MAX_CONTEXT_REFS)
        .filter_map(|l| format_ref_summary(graph, l))
        .collect();

    let incoming_links = collect_direct_callers(graph, node, policy_opt);
    let incoming_truncated = incoming_links.len() > MAX_CONTEXT_REFS;
    let incoming_entries: Vec<Value> = incoming_links
        .iter()
        .take(MAX_CONTEXT_REFS)
        .filter_map(|l| format_ref_summary(graph, l))
        .collect();

    let mut external_imports_seen: BTreeSet<(String, String, bool)> = BTreeSet::new();
    let mut internal_import_ids: BTreeSet<NodeId> = BTreeSet::new();
    let mut sibling_types: Vec<Value> = Vec::new();

    for sibling in graph.get_nodes_by_module(&node.module) {
        let sib_access = classify_node_read_access(sibling, policy_opt);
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
                    ei.specifier.clone(),
                    ei.clause.clone(),
                    ei.is_type_only,
                ));
            }
            for edge in &sibling.edges {
                if let Some(target) = graph.get_node(&edge.to) {
                    if target.module != node.module
                        && !target.kind.is_polyglot_resource()
                        && classify_node_read_access(target, policy_opt) != NodeReadAccess::Denied
                    {
                        internal_import_ids.insert(target.id.clone());
                    }
                }
            }
        } else if sib_access == NodeReadAccess::ContractStub {
            for ref_id in extract_contract_refs(&sibling.contract, sibling.is_span_indexed()) {
                if let Some(target) = graph.get_node(&ref_id) {
                    if target.module != node.module
                        && classify_node_read_access(target, policy_opt) != NodeReadAccess::Denied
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
        .filter_map(|id| graph.get_node(&id))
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

    let witnesses: Vec<Value> = context_data
        .witnesses
        .iter()
        .filter(|w| {
            if !w.target_nodes.iter().any(|t| t == &node.id) {
                return false;
            }
            if let (Some(pol), Some(rest)) = (policy_opt, w.id.strip_prefix("suite:")) {
                let path = rest.split(':').next().unwrap_or(rest);
                let norm = normalize_rel_path(path);
                let denied_source = graph.nodes.values().any(|candidate| {
                    effective_file_path(candidate).as_deref() == Some(norm.as_str())
                        && classify_node_read_access(candidate, Some(pol)) == NodeReadAccess::Denied
                });
                if denied_source {
                    return false;
                }
            }
            true
        })
        .map(|w| {
            json!({
                "id": w.id,
                "kind": w.kind,
                "description": w.description,
                "status": w.status,
            })
        })
        .collect();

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
            render_superposition(sup, graph, policy_opt, None, Some(&context_data.finality))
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

    let ctx = json!({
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

    (has_active_sup, ctx)
}

fn generate_safe_file_imports(
    graph: &SemanticGraph,
    ordered: &[&SemanticNode],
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
                    node.edges.iter().map(|e| e.to.clone()).collect()
                } else {
                    extract_contract_refs(&node.contract, node.is_span_indexed())
                };
                for tid in target_ids {
                    if let Some(target) = graph.get_node(&tid) {
                        if matches!(target.language.as_str(), "ts" | "tsx")
                            && target.module != module
                            && classify_node_read_access(target, policy_opt)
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
                    node.edges.iter().map(|e| e.to.clone()).collect()
                } else {
                    extract_contract_refs(&node.contract, node.is_span_indexed())
                };
                for tid in target_ids {
                    if let Some(target) = graph.get_node(&tid) {
                        if target.language == "py"
                            && target.module != module
                            && classify_node_read_access(target, policy_opt)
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
                    node.edges.iter().map(|e| e.to.clone()).collect()
                } else {
                    extract_contract_refs(&node.contract, node.is_span_indexed())
                };
                for tid in target_ids {
                    if let Some(target) = graph.get_node(&tid) {
                        if target.language == "rs"
                            && target.module != module
                            && classify_node_read_access(target, policy_opt)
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
                    if seen.insert(ei.clause.clone()) {
                        lines.push(ei.clause.clone());
                    }
                }
            }
        }
        _ => {}
    }

    lines
}

fn project_nodes_with_line_numbers(
    graph: &SemanticGraph,
    ordered: &[&SemanticNode],
    access_by_id: &BTreeMap<&str, NodeReadAccess>,
    policy_opt: Option<&CapabilityPolicy>,
    sup_ids: &BTreeSet<&str>,
) -> Result<(String, usize, Vec<Value>, bool, bool), String> {
    let mut lines: Vec<String> = Vec::new();
    let mut symbols: Vec<Value> = Vec::new();
    let mut any_redacted = false;
    let mut any_superposition = false;

    if ordered.len() == 1 && ordered[0].kind == NodeKind::Asset {
        let asset = ordered[0];
        let body = if asset.blob_ref.is_some() && asset.body.is_empty() {
            format!(
                "/* binary asset: {} ({} bytes) */",
                asset.blob_ref.as_ref().map_or("", |b| b.media_type.as_str()),
                asset.blob_ref.as_ref().map_or(0, |b| b.byte_len)
            )
        } else {
            asset.body.clone()
        };
        for l in body.lines() {
            lines.push(l.to_string());
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        let end_line = lines.len();
        let has_sup = sup_ids.contains(asset.id.as_str());
        any_superposition |= has_sup;
        let mut sym = json!({
            "nodeId": asset.id,
            "symbol": format!("{}::{}", asset.module, asset.name),
            "name": asset.name,
            "kind": asset.kind,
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
        let imports = generate_safe_file_imports(graph, ordered, access_by_id, policy_opt);
        if !imports.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.extend(imports);
        }

        for node in ordered {
            let access = access_by_id
                .get(node.id.as_str())
                .copied()
                .unwrap_or(NodeReadAccess::Full);
            let rendered = render_safe_node_code(node, graph)?;
            let trimmed = rendered.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !lines.is_empty() {
                lines.push(String::new());
            }
            let block = if access == NodeReadAccess::Full {
                if let Some(trivia) = node
                    .leading_trivia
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
            let has_sup = sup_ids.contains(node.id.as_str());
            any_superposition |= has_sup;

            let mut sym = json!({
                "nodeId": node.id,
                "symbol": format!("{}::{}", node.module, node.name),
                "name": node.name,
                "kind": node.kind,
                "startLine": start_line,
                "endLine": end_line,
            });
            if is_redacted {
                sym["redacted"] = json!(true);
                if access == NodeReadAccess::ContractStub {
                    sym["confidentialityMode"] = json!(node.confidentiality_mode().as_str());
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
