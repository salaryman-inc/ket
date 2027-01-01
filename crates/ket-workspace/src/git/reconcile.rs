use super::Result;
use ket_core::{
    normalize_self_spans, remap_source_layout, remap_symbol_spans, GraphOp, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SharedStr, SymbolRefTarget,
};
use ket_lang::LanguageRegistry;
use std::collections::{BTreeMap, BTreeSet};

type IdMap = BTreeMap<NodeId, NodeId>;

/// Match only one-to-one candidates at each confidence level. Never break ties by iteration order.
fn candidates<'a>(
    graph: &'a SemanticGraph,
    excluded: &BTreeSet<String>,
    pass: usize,
    semantic_keys: &BTreeMap<&'a str, String>,
) -> BTreeMap<(SharedStr, u8, SharedStr, String), Option<&'a str>> {
    let mut index = BTreeMap::new();
    for n in graph.nodes.values() {
        if excluded.contains(&n.id) {
            continue;
        }
        let (first, second) = match pass {
            0 if n.kind == NodeKind::Asset => (
                n.module.clone(),
                n.file_path.as_deref().unwrap_or(&n.name).to_string(),
            ),
            0 => (n.module.clone(), n.name.clone()),
            1 if n.kind == NodeKind::Asset => {
                if let Some(ref br) = n.blob_ref {
                    (n.module.clone(), format!("blob:{}", br.sha512))
                } else {
                    continue;
                }
            }
            _ if n.kind == NodeKind::Asset => continue,
            1 => (SharedStr::default(), n.name.clone()),
            2 => (
                SharedStr::default(),
                semantic_keys.get(n.id.as_str()).cloned().unwrap_or_else(|| {
                    normalize_self_spans(&n.body, &n.symbol_spans, n.is_span_indexed())
                }),
            ),
            3 => (
                n.module.clone(),
                normalize_self_spans(
                    &n.contract.signature,
                    &n.contract.signature_spans,
                    n.is_span_indexed(),
                ),
            ),
            4 if n.kind == NodeKind::Function
                && (n.contract.signature.contains("@{self}")
                    || n.contract
                        .signature_spans
                        .iter()
                        .any(|s| s.target == SymbolRefTarget::SelfDecl)) =>
            {
                (
                    SharedStr::default(),
                    normalize_self_spans(
                        &n.contract.signature,
                        &n.contract.signature_spans,
                        n.is_span_indexed(),
                    ),
                )
            }
            _ => continue,
        };
        index
            .entry((n.language.clone(), n.kind.rank(), first, second))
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

#[allow(dead_code)]
pub(crate) fn align(
    base: &SemanticGraph,
    incoming: &SemanticGraph,
    reserved: &BTreeSet<String>,
) -> SemanticGraph {
    align_with_registry(base, incoming, reserved, None)
}

fn build_semantic_key_map<'a>(
    graph: &'a SemanticGraph,
    excluded: &BTreeSet<String>,
    registry: Option<&LanguageRegistry>,
) -> BTreeMap<&'a str, String> {
    let Some(reg) = registry else {
        return BTreeMap::new();
    };
    let nodes: Vec<&SemanticNode> = graph
        .nodes
        .values()
        .filter(|n| !excluded.contains(&n.id) && n.kind != NodeKind::Asset)
        .collect();
    if nodes.is_empty() {
        return BTreeMap::new();
    }
    let outcomes = ket_lang::derive_nodes_semantic_keys(reg, &nodes);
    let mut out = BTreeMap::new();
    for (node, outcome) in nodes.into_iter().zip(outcomes) {
        if let Some(key) = outcome.key() {
            out.insert(
                node.id.as_str(),
                format!("sem:{}:{}:{}", key.language, key.parser_version, key.semantic_digest),
            );
        }
    }
    out
}

pub(crate) fn align_with_registry(
    base: &SemanticGraph,
    incoming: &SemanticGraph,
    reserved: &BTreeSet<String>,
    registry: Option<&LanguageRegistry>,
) -> SemanticGraph {
    let mut ids = IdMap::new();
    let mut used = BTreeSet::new();
    let empty_keys: BTreeMap<&str, String> = BTreeMap::new();
    for pass in 0..5 {
        let excluded_new: BTreeSet<String> = ids.keys().cloned().collect();
        let (old_keys, new_keys) = if pass == 2 {
            (
                build_semantic_key_map(base, &used, registry),
                build_semantic_key_map(incoming, &excluded_new, registry),
            )
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };
        let old = candidates(base, &used, pass, if pass == 2 { &old_keys } else { &empty_keys });
        let new = candidates(
            incoming,
            &excluded_new,
            pass,
            if pass == 2 { &new_keys } else { &empty_keys },
        );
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
        if node.is_span_indexed() {
            remap_symbol_spans(&mut node.symbol_spans, &ids);
            remap_symbol_spans(&mut node.contract.signature_spans, &ids);
        } else {
            node.body = remap_tokens(&n.body, &ids);
            node.contract.signature = remap_tokens(&n.contract.signature, &ids);
        }
        for edge in &mut node.edges {
            if let Some(stable) = ids.get(edge.to.as_str()) {
                edge.to = SharedStr::new(stable);
            }
        }
        remap_source_layout(&mut node.source_layout, &ids);
        node
    }))
}

#[derive(Default)]
pub(super) struct Delta {
    pub clean: Vec<GraphOp>,
    pub conflicts: Vec<GraphOp>,
}

fn body_equal(a: &SemanticNode, b: &SemanticNode) -> bool {
    a.body == b.body
        && a.edges == b.edges
        && a.contract == b.contract
        && a.symbol_spans == b.symbol_spans
        && a.span_indexed == b.span_indexed
        && a.blob_ref == b.blob_ref
}

fn same(a: &SemanticNode, b: &SemanticNode) -> bool {
    a.module == b.module
        && a.name == b.name
        && a.kind == b.kind
        && a.projection() == b.projection()
        && body_equal(a, b)
}

#[allow(dead_code)]
pub(super) fn delta(
    base: &SemanticGraph,
    local: &SemanticGraph,
    incoming: &SemanticGraph,
) -> Result<Delta> {
    delta_with_registry(base, local, incoming, None, &BTreeMap::new())
}

pub(super) fn delta_with_registry(
    base: &SemanticGraph,
    local: &SemanticGraph,
    incoming: &SemanticGraph,
    registry: Option<&LanguageRegistry>,
    retained_contracts: &BTreeMap<String, ket_core::Contract>,
) -> Result<Delta> {
    let mut delta = Delta::default();
    for old in base.nodes.values() {
        let id = &old.id;
        let current = local.get_node(id);
        let normalized = current
            .filter(|node| retained_contracts.get(id) == Some(&node.contract))
            .map(|node| {
                let mut comparable = node.clone();
                comparable.contract = old.contract.clone();
                comparable
            });
        let current = normalized.as_ref().or(current);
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
                target_module: new.module.to_string(),
                target_file_path: new.file_path.as_deref().map(str::to_owned),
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
            let cosmetic_only_from_base =
                registry.is_some_and(|reg| ket_lang::nodes_semantically_equal(reg, old, new));
            if cosmetic_only_from_base && !body_equal(old, cur) {
                continue;
            }
            let sig_unchanged = old.contract == new.contract
                || (old.name == new.name
                    && registry.is_some_and(|reg| {
                        ket_lang::nodes_signatures_semantically_equal(reg, old, new)
                    }));
            let op = if sig_unchanged {
                GraphOp::MutateBody {
                    node_id: id.clone(),
                    new_body: new.body.clone(),
                    new_edges: new.edges.clone(),
                    new_symbol_spans: new.is_span_indexed().then(|| new.symbol_spans.clone()),
                    new_blob_ref: new.blob_ref.as_deref().cloned(),
                }
            } else {
                GraphOp::ChangeContract {
                    node_id: id.clone(),
                    new_contract: new.contract.clone(),
                    new_body: new.body.clone(),
                    new_edges: new.edges.clone(),
                    new_symbol_spans: new.is_span_indexed().then(|| new.symbol_spans.clone()),
                    new_blob_ref: new.blob_ref.as_deref().cloned(),
                }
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
