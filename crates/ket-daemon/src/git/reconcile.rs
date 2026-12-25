use super::Result;
use ket_core::{GraphOp, NodeId, NodeKind, SemanticGraph, SemanticNode};
use std::collections::{BTreeMap, BTreeSet};

type IdMap = BTreeMap<NodeId, NodeId>;

/// Match only one-to-one candidates at each confidence level. Never break ties by iteration order.
fn candidates<'a>(
    graph: &'a SemanticGraph,
    excluded: &BTreeSet<String>,
    pass: usize,
) -> BTreeMap<(&'a str, u8, &'a str, &'a str), Option<&'a str>> {
    let mut index = BTreeMap::new();
    for n in graph.nodes.values() {
        if excluded.contains(&n.id) {
            continue;
        }
        let (first, second) = match pass {
            0 => (n.module.as_str(), n.name.as_str()),
            _ if n.kind == NodeKind::Asset => continue,
            1 => ("", n.name.as_str()),
            2 => ("", n.body.as_str()),
            3 => (n.module.as_str(), n.contract.signature.as_str()),
            4 if n.kind == NodeKind::Function && n.contract.signature.contains("@{self}") => {
                ("", n.contract.signature.as_str())
            }
            _ => continue,
        };
        index
            .entry((n.language.as_str(), n.kind.rank(), first, second))
            .and_modify(|v| *v = None)
            .or_insert(Some(n.id.as_str()));
    }
    index
}

fn remap_tokens(code: &str, ids: &IdMap) -> String {
    let mut rest = code;
    let mut out = String::with_capacity(code.len());
    while let Some((before, after)) = rest.split_once("@{") {
        out.push_str(before);
        out.push_str("@{");
        rest = after;
        if !before.ends_with('@') {
            if let Some((token, tail)) = after.split_once('}') {
                out.push_str(ids.get(token).map_or(token, String::as_str));
                out.push('}');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

pub(super) fn align(
    base: &SemanticGraph,
    incoming: &SemanticGraph,
    reserved: &BTreeSet<String>,
) -> SemanticGraph {
    let mut ids = IdMap::new();
    let mut used = BTreeSet::new();
    for pass in 0..5 {
        let old = candidates(base, &used, pass);
        let new = candidates(incoming, &ids.keys().cloned().collect(), pass);
        for (key, id) in new {
            if let (Some(raw), Some(Some(stable))) = (id, old.get(&key)) {
                ids.insert(raw.to_string(), (*stable).to_string());
                used.insert((*stable).to_string());
            }
        }
    }
    for n in incoming.nodes.values() {
        ids.entry(n.id.clone()).or_insert_with(|| {
            let mut fresh = n.id.clone();
            let mut count = 0;
            while reserved.contains(&fresh)
                || used.contains(&fresh)
                || base.get_node(&fresh).is_some()
            {
                count += 1;
                fresh = format!("{}_{count}", n.id);
            }
            used.insert(fresh.clone());
            fresh
        });
    }
    SemanticGraph::new(incoming.nodes.values().map(|n| {
        let mut node = n.clone();
        node.id.clone_from(&ids[&n.id]);
        node.body = remap_tokens(&n.body, &ids);
        node.contract.signature = remap_tokens(&n.contract.signature, &ids);
        for edge in &mut node.edges {
            if let Some(stable) = ids.get(&edge.to) {
                edge.to.clone_from(stable);
            }
        }
        node
    }))
}

#[derive(Default)]
pub(super) struct Delta {
    pub clean: Vec<GraphOp>,
    pub conflicts: Vec<GraphOp>,
}

fn body_equal(a: &SemanticNode, b: &SemanticNode) -> bool {
    a.body == b.body && a.edges == b.edges && a.contract == b.contract
}

fn same(a: &SemanticNode, b: &SemanticNode) -> bool {
    a.module == b.module
        && a.name == b.name
        && a.kind == b.kind
        && a.projection() == b.projection()
        && body_equal(a, b)
}

pub(super) fn delta(
    base: &SemanticGraph,
    local: &SemanticGraph,
    incoming: &SemanticGraph,
) -> Result<Delta> {
    let mut delta = Delta::default();
    for old in base.nodes.values() {
        let id = &old.id;
        let current = local.get_node(id);
        let Some(new) = incoming.get_node(id) else {
            if let Some(n) = current {
                if !same(n, old) {
                    return Err(format!("Git delete conflicts with local edit of {id}"));
                }
                delta.clean.push(GraphOp::RemoveNode {
                    node_id: id.clone(),
                });
            }
            continue;
        };
        if same(old, new) {
            continue;
        }
        let cur =
            current.ok_or_else(|| format!("Git edit conflicts with local deletion of {id}"))?;
        if new.name != old.name && cur.name != new.name {
            if cur.name != old.name {
                return Err(format!("concurrent rename of {id}"));
            }
            delta.clean.push(GraphOp::RenameSymbol {
                node_id: id.clone(),
                new_name: new.name.clone(),
            });
        }
        let moved = new.module != old.module && cur.module != new.module;
        if moved {
            if cur.module != old.module {
                return Err(format!("concurrent move of {id}"));
            }
            delta.clean.push(GraphOp::MoveNode {
                node_id: id.clone(),
                target_module: new.module.clone(),
            });
        }
        if moved || (new.projection() != old.projection() && cur.projection() != new.projection()) {
            if cur.projection() != old.projection() && cur.projection() != new.projection() {
                return Err(format!("concurrent source layout change of {id}"));
            }
            delta.clean.push(GraphOp::SetProjection {
                node_id: id.clone(),
                projection: new.projection(),
            });
        }
        if !body_equal(old, new) && !body_equal(cur, new) {
            let op = GraphOp::ChangeContract {
                node_id: id.clone(),
                new_contract: new.contract.clone(),
                new_body: new.body.clone(),
                new_edges: new.edges.clone(),
            };
            if body_equal(old, cur) {
                delta.clean.push(op);
            } else {
                delta.conflicts.push(op);
            }
        }
    }
    for node in incoming.nodes.values() {
        if base.get_node(&node.id).is_some() {
            continue;
        }
        if let Some(cur) = local.find_by_module_and_name(&node.module, &node.name) {
            if cur.id != node.id || !same(cur, node) {
                return Err(format!(
                    "concurrent additions of {}::{}",
                    node.module, node.name
                ));
            }
        } else {
            delta.clean.push(GraphOp::AddNode { node: node.clone() });
        }
    }
    Ok(delta)
}
