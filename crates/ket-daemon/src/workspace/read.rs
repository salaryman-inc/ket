use ket_core::{FrontierId, NodeId, SemanticGraph};
use ket_crypto::{canonical_read_payload, ActorKeyPair, CertDecision};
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

fn reject_read(reason: &str, cert_decision: Option<CertDecision>) -> Value {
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
        verify_actor: F,
    ) -> Result<Value, String>
    where
        F: FnOnce(&str, &Value) -> Result<ActorKeyPair, (String, Option<CertDecision>)>,
    {
        let raw_ref = args["nodeId"]
            .as_str()
            .or_else(|| args["symbol"].as_str())
            .ok_or_else(|| "ket_read requires nodeId or symbol".to_string())?;
        let node_id = resolve_symbol_alias(graph, raw_ref)
            .ok_or_else(|| format!("Node not found: {raw_ref}"))?;
        let node = graph
            .get_node(&node_id)
            .ok_or_else(|| format!("Node not found: {node_id}"))?;
        let rendered = if node.kind.is_secret() {
            node.secret_metadata
                .as_ref()
                .map_or_else(|| format!("{}=<REDACTED>", node.name), ket_core::SecretMetadata::redacted_schema_view)
        } else {
            ket_core::render_node_body(node, graph)?
        };

        let sig_opt = args["readSignature"]
            .as_str()
            .or_else(|| args["signature"].as_str())
            .or_else(|| args["clientSignature"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let read_tracked = if let Some(sig) = sig_opt {
            let Some(actor_id) = args["actorId"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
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
            let kp = match verify_actor(actor_id, &args["cert"]) {
                Ok(kp) => kp,
                Err((reason, cert_decision)) => {
                    return Ok(reject_read(&reason, cert_decision));
                }
            };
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
        if node.kind.is_secret() {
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
