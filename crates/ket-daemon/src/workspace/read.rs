use ket_core::{FrontierId, NodeId, SemanticGraph};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

type ActorReads = BTreeMap<NodeId, FrontierId>;

#[derive(Debug, Clone, Default)]
pub(crate) struct ReadTracking(Arc<Mutex<BTreeMap<String, ActorReads>>>);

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

impl ReadTracking {
    pub(super) fn record(&self, actor: &str, node_id: NodeId, frontier: FrontierId) {
        self.0
            .lock()
            .unwrap()
            .entry(actor.to_owned())
            .or_default()
            .insert(node_id, frontier);
    }
    pub(super) fn remove(&self, actor: &str) {
        self.0.lock().unwrap().remove(actor);
    }
    pub(super) fn for_actor(&self, actor: &str) -> BTreeMap<NodeId, FrontierId> {
        self.0
            .lock()
            .unwrap()
            .get(actor)
            .cloned()
            .unwrap_or_default()
    }
    pub(crate) fn read(
        &self,
        graph: &SemanticGraph,
        frontier: &str,
        args: &Value,
    ) -> Result<Value, String> {
        let actor_id = args["actorId"].as_str().unwrap_or("anonymous");
        let raw_ref = args["nodeId"]
            .as_str()
            .or_else(|| args["symbol"].as_str())
            .ok_or_else(|| "ket_read requires nodeId or symbol".to_string())?;
        let node_id = resolve_symbol_alias(graph, raw_ref)
            .ok_or_else(|| format!("Node not found: {raw_ref}"))?;
        let node = graph
            .get_node(&node_id)
            .ok_or_else(|| format!("Node not found: {node_id}"))?;
        let rendered = ket_core::resolve_template(&node.body, graph, Some(node))?;
        self.record(actor_id, node_id, frontier.to_owned());
        Ok(json!({
            "ok": true,
            "frontier": frontier,
            "baseFrontier": frontier,
            "nodeId": node.id,
            "symbol": format!("{}::{}", node.module, node.name),
            "module": node.module,
            "language": node.language,
            "code": rendered,
            "readTracked": true,
        }))
    }
}
