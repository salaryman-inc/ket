//! Bind source paths to stable node IDs. Projection recomputes qualification after moves.
use super::{
    syntax, BoundSymbol, Edge, EdgeKind, GraphOp, LanguageBindRequest, LanguageBindResult,
    NodeKind, SemanticGraph, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind,
    SymbolSpanRef,
};
use syntax::{ident, lex, path_end, word, Token};

pub(super) fn namespace(n: &SemanticNode) -> bool {
    n.directive.as_ref() == Some(&n.id)
}
pub(super) fn moved(n: &SemanticNode) -> bool {
    !n.id.starts_with(&format!("blood:{}:", n.module))
}

pub(super) fn scope<'a>(g: &'a SemanticGraph, n: &SemanticNode) -> Result<&'a str, String> {
    if moved(n) {
        return g
            .get_nodes_by_module(&n.module)
            .into_iter()
            .filter(|x| x.language == "blood" && namespace(x))
            .max_by_key(|x| x.order_rank)
            .map(|x| x.name.as_str())
            .ok_or_else(|| format!("Move requires a destination namespace in {}", n.module));
    }
    n.directive.as_deref().map_or(Ok(""), |id| {
        g.get_node(id)
            .map(|x| x.name.as_str())
            .ok_or_else(|| format!("Missing namespace {id}"))
    })
}

fn qualify(ns: &str, name: &str) -> String {
    if ns.is_empty() {
        name.into()
    } else {
        format!("{ns}.{name}")
    }
}

fn binding(t: &[Token<'_>], i: usize) -> bool {
    let prev = word(t, i.wrapping_sub(1));
    let next = word(t, i + 1);
    matches!(prev, "let" | "for")
        || matches!(next, ":" | "=>")
        || (prev == "<" && matches!(next, ">" | ","))
}

pub(super) fn resolve(graph: &SemanticGraph, n: &mut SemanticNode) -> Result<(), String> {
    let t = lex(&n.body)?;
    let ns = scope(graph, n)?;
    if n.kind == NodeKind::Function {
        if let Some((receiver, _)) = n.name.rsplit_once('.') {
            let types = graph
                .find_by_name(receiver)
                .into_iter()
                .filter(|v| {
                    v.language == "blood" && v.kind == NodeKind::Type && scope(graph, v) == Ok(ns)
                })
                .collect::<Vec<_>>();
            if let [ty] = types.as_slice() {
                n.edges.push(Edge {
                    kind: EdgeKind::UsesType,
                    to: ty.id.clone(),
                });
            }
        }
    }
    let mut locals = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let x = t[i];
        locals.retain(|(_, depth)| *depth <= x.depth);
        if !ident(x.text)
            || word(&t, i.wrapping_sub(1)) == "."
            || n.symbol_spans.first().is_some_and(|s| {
                s.kind == SymbolSpanKind::Declaration && s.start <= x.start && x.start < s.end
            })
        {
            i += 1;
            continue;
        }
        let last = path_end(&t, i);
        if binding(&t, i) {
            if word(&t, i + 1) != ":" || t[..i].iter().all(|x| x.depth != 0 || x.text != "{") {
                locals.push((x.text, if word(&t, i + 1) == ":" { 0 } else { x.depth }));
            }
            i = last + 1;
            continue;
        }
        if !locals.iter().any(|(name, _)| *name == x.text) {
            'paths: for end in (i..=last).rev().step_by(2) {
                let path = t[i..=end].iter().map(|x| x.text).collect::<String>();
                for part in (i..=end).step_by(2) {
                    let suffix = t[part..=end].iter().map(|x| x.text).collect::<String>();
                    let name = suffix.as_str();
                    let mut targets = Vec::new();
                    for target in graph
                        .find_by_name(name)
                        .into_iter()
                        .filter(|v| v.language == "blood" && !namespace(v))
                    {
                        let other = scope(graph, target)?;
                        if (ns == other && path == name) || path == qualify(other, name) {
                            targets.push(target);
                        }
                    }
                    let [target] = targets.as_slice() else {
                        continue;
                    };
                    let ty = target.kind == NodeKind::Type;
                    let reference = if target.id == n.id {
                        SymbolRefTarget::SelfDecl
                    } else {
                        let edge = Edge {
                            to: target.id.clone(),
                            kind: if ty {
                                EdgeKind::UsesType
                            } else if matches!(word(&t, end + 1), "(" | "<") {
                                EdgeKind::Calls
                            } else {
                                EdgeKind::References
                            },
                        };
                        if !n.edges.contains(&edge) {
                            n.edges.push(edge);
                        }
                        SymbolRefTarget::Node {
                            node_id: target.id.clone(),
                        }
                    };
                    if part > i {
                        let namespace_id = target
                            .directive
                            .clone()
                            .ok_or("Missing Blood path namespace")?;
                        n.symbol_spans.push(SymbolSpanRef {
                            start: x.start,
                            end: t[part - 2].end,
                            target: SymbolRefTarget::Node {
                                node_id: namespace_id,
                            },
                            kind: SymbolSpanKind::Reference,
                            binding_mode: SpanBindingMode::QualifiedSegment,
                        });
                    }
                    n.symbol_spans.push(SymbolSpanRef {
                        start: t[part].start,
                        end: t[end].end,
                        target: reference,
                        kind: if ty {
                            SymbolSpanKind::TypeReference
                        } else {
                            SymbolSpanKind::Reference
                        },
                        binding_mode: if path == name {
                            SpanBindingMode::Direct
                        } else {
                            SpanBindingMode::QualifiedSegment
                        },
                    });
                    break 'paths;
                }
            }
        }
        i = last + 1;
    }
    n.symbol_spans.sort_by_key(|s| s.start);
    Ok(())
}

pub(crate) fn render(g: &SemanticGraph, n: &SemanticNode) -> Result<String, String> {
    let ns = scope(g, n)?;
    let mut out = String::new();
    let mut cursor = 0;
    let t = lex(&n.body)?;
    for (position, span) in n.symbol_spans.iter().enumerate() {
        let target = match span.target_node_id() {
            Some(id) => g
                .get_node(id)
                .ok_or_else(|| format!("missing Blood target {id}"))?,
            None => n,
        };
        let other = scope(g, target)?;
        let old = n
            .body
            .get(span.start..span.end)
            .ok_or("Invalid Blood span")?;
        let mut name = target.name.clone();
        if target.kind == NodeKind::Function {
            if let Some((owner, method)) = target.name.rsplit_once('.') {
                if let Some(ty) = target
                    .edges
                    .iter()
                    .filter(|e| e.kind == EdgeKind::UsesType)
                    .filter_map(|e| g.get_node(&e.to))
                    .find(|v| v.previous_names.iter().any(|old| old == owner))
                {
                    name = format!("{}.{method}", ty.name);
                }
            }
        }
        let decl = span.kind == SymbolSpanKind::Declaration;
        let qualified = span.binding_mode == SpanBindingMode::QualifiedSegment;
        if qualified && namespace(target) {
            let member = n
                .symbol_spans
                .get(position + 1)
                .ok_or("Incomplete Blood path")?;
            let owner = member
                .target_node_id()
                .map_or(Some(n), |id| g.get_node(id))
                .ok_or("Missing qualified Blood member")?;
            scope(g, owner)?.clone_into(&mut name);
        } else if !decl && ns != other {
            if !target.exported {
                return Err(format!("Move would expose private {}", target.name));
            }
            if !qualified {
                name = qualify(other, &name);
            }
        }
        if !name.split('.').all(ident) {
            return Err(format!("Invalid Blood identifier {name}"));
        }
        let original = lex(old)?.iter().map(|x| x.text).collect::<String>();
        if name != original || (decl && moved(n)) {
            if !decl
                && (!qualified || namespace(target))
                && t.iter()
                    .enumerate()
                    .any(|(i, x)| Some(x.text) == name.split('.').next() && binding(&t, i))
            {
                return Err(format!("Blood capture of {name} in {}", n.name));
            }
            if decl
                && !namespace(n)
                && g.find_by_name(&name)
                    .iter()
                    .any(|v| v.id != n.id && v.language == "blood" && scope(g, v) == Ok(ns))
            {
                return Err(format!("Blood declaration collision: {name}"));
            }
            out.push_str(
                n.body
                    .get(cursor..span.start)
                    .ok_or("Overlapping Blood spans")?,
            );
            out.push_str(&name);
            cursor = span.end;
        }
    }
    out.push_str(&n.body[cursor..]);
    Ok(out)
}

pub(super) fn edit(
    g: &SemanticGraph,
    input: &LanguageBindRequest,
) -> Result<LanguageBindResult, String> {
    let local = g
        .get_nodes_by_module(&input.module)
        .into_iter()
        .filter(|n| n.language == "blood")
        .collect::<Vec<_>>();
    let path = local
        .iter()
        .find_map(|n| n.file_path.clone())
        .unwrap_or_else(|| format!("{}.blood", input.module.replace("__", "/")));
    let parse = |source: &str| -> Result<SemanticNode, String> {
        let mut nodes = syntax::parse(&input.module, &path, source)?;
        if nodes.len() != 1 || nodes[0].name.starts_with('$') {
            return Err("Edit one named Blood declaration".into());
        }
        Ok(nodes.remove(0))
    };
    let mut parsed = syntax::parse(&input.module, &path, &input.code)?;
    if input.target_node_id.is_none() && (parsed.len() > 1 || parsed[0].name.starts_with('$')) {
        return file_edit(g, parsed, &local);
    }
    if parsed.len() != 1 {
        return Err("Edit one targeted declaration".into());
    }
    let mut n = parsed.remove(0);
    let matches = local
        .iter()
        .copied()
        .filter(|v| {
            input
                .target_node_id
                .as_ref()
                .map_or(v.name == n.name, |id| &v.id == id)
        })
        .collect::<Vec<_>>();
    if matches.len() > 1 || input.target_node_id.is_some() && matches.is_empty() {
        return Err("Ambiguous or missing Blood target".into());
    }
    let old = matches.first().copied();
    let mut ops = vec![];
    if let Some(prev) = old {
        if prev.kind != n.kind || namespace(prev) != namespace(&n) {
            return Err("Blood declaration kind changed".into());
        }
        let tokens = lex(&prev.body)?;
        let leading = &prev.body[..tokens.first().ok_or("Empty Blood target")?.start];
        let trailing = &prev.body[tokens.last().unwrap().end..];
        let mut code = input.code.clone();
        if !code.starts_with(leading) {
            code.insert_str(0, leading);
        }
        if !code.ends_with('\n') && !code.ends_with(trailing) {
            code.push_str(trailing);
        }
        n = parse(&code)?;
        n.id.clone_from(&prev.id);
        n.directive.clone_from(&prev.directive);
        n.order_rank = prev.order_rank;
        if n.name != prev.name {
            ops.push(GraphOp::RenameSymbol {
                node_id: n.id.clone(),
                new_name: n.name.clone(),
            });
        }
        if n.exported != prev.exported {
            ops.push(GraphOp::SetProjection {
                node_id: n.id.clone(),
                projection: n.projection(),
            });
        }
        n.contract
            .behavior_tags
            .clone_from(&prev.contract.behavior_tags);
    } else if let Some(last) = local.iter().max_by_key(|v| v.order_rank) {
        if !last.body.ends_with('\n') {
            n = parse(&format!("\n{}", input.code))?;
        }
        n.order_rank = Some(last.order_rank.unwrap_or_default() + 1);
        if !namespace(&n) {
            n.directive.clone_from(&last.directive);
        }
    }
    if !input.behavior_tags.is_empty() {
        n.contract.behavior_tags.clone_from(&input.behavior_tags);
    }
    let mut candidate = g.clone();
    candidate.upsert_node(n.clone());
    resolve(&candidate, &mut n)?;
    let mut assumes = vec![];
    let mut bound_symbols = vec![];
    for e in &n.edges {
        if let Some(v) = g.get_node(&e.to) {
            assumes.push(g.assume_contract(&e.to)?);
            bound_symbols.push(BoundSymbol {
                identifier: v.name.clone(),
                resolved_node_id: v.id.clone(),
                resolved_module: v.module.clone(),
                edge_kind: e.kind.clone(),
            });
        }
    }
    if let Some(prev) = old {
        let mut renamed = prev.clone();
        renamed.name.clone_from(&n.name);
        if n.name != prev.name {
            render(&candidate, &renamed)?;
            for v in g
                .incoming_referrers(&n.id)
                .iter()
                .filter_map(|id| g.get_node(id))
                .filter(|v| v.language == "blood")
            {
                render(&candidate, v)?;
            }
        }
        if prev.contract != n.contract {
            ops.push(GraphOp::ChangeContract {
                node_id: n.id,
                new_contract: n.contract,
                new_body: n.body,
                new_edges: n.edges,
                new_symbol_spans: Some(n.symbol_spans),
                new_blob_ref: None,
            });
        } else if ops.is_empty() || n.body != render(&candidate, &renamed)? {
            ops.push(GraphOp::MutateBody {
                node_id: n.id,
                new_body: n.body,
                new_edges: n.edges,
                new_symbol_spans: Some(n.symbol_spans),
                new_blob_ref: None,
            });
        }
    } else {
        ops.push(GraphOp::AddNode { node: n });
    }
    Ok(LanguageBindResult {
        ops,
        assumes,
        bound_symbols,
    })
}

/// Bind a complete projected file against a common index so forward references resolve.
/// The surgical file compiler uses the returned IDs to detect removals.
fn file_edit(
    graph: &SemanticGraph,
    mut nodes: Vec<SemanticNode>,
    local: &[&SemanticNode],
) -> Result<LanguageBindResult, String> {
    let mut candidate = graph.clone();
    let mut ids = std::collections::BTreeMap::new();
    for prev in local {
        candidate.remove_node(&prev.id);
    }
    for node in &mut nodes {
        let mut matches = local
            .iter()
            .filter(|v| v.name == node.name && v.kind == node.kind);
        if let Some(prev) = matches.next() {
            if matches.next().is_some() {
                return Err(format!("Ambiguous Blood file edit for {}", node.name));
            }
            ids.insert(node.id.clone(), prev.id.clone());
            node.id.clone_from(&prev.id);
            node.contract
                .behavior_tags
                .clone_from(&prev.contract.behavior_tags);
        }
        if let Some(id) = node.directive.as_ref().and_then(|id| ids.get(id)) {
            node.directive = Some(id.clone());
        }
        if candidate.get_node(&node.id).is_some() {
            return Err("Duplicate Blood file binding".into());
        }
        candidate.upsert_node(node.clone());
    }
    let mut result = LanguageBindResult {
        ops: vec![],
        assumes: vec![],
        bound_symbols: vec![],
    };
    for mut node in nodes {
        resolve(&candidate, &mut node)?;
        for edge in &node.edges {
            if let Some(target) = graph.get_node(&edge.to) {
                result.assumes.push(graph.assume_contract(&target.id)?);
                result.bound_symbols.push(BoundSymbol {
                    identifier: target.name.clone(),
                    resolved_node_id: target.id.clone(),
                    resolved_module: target.module.clone(),
                    edge_kind: edge.kind.clone(),
                });
            }
        }
        let Some(prev) = graph.get_node(&node.id) else {
            result.ops.push(GraphOp::AddNode { node });
            continue;
        };
        if prev.projection() != node.projection() {
            result.ops.push(GraphOp::SetProjection {
                node_id: node.id.clone(),
                projection: node.projection(),
            });
        }
        result.ops.push(if node.contract == prev.contract {
            GraphOp::MutateBody {
                node_id: node.id,
                new_body: node.body,
                new_edges: node.edges,
                new_symbol_spans: Some(node.symbol_spans),
                new_blob_ref: None,
            }
        } else {
            GraphOp::ChangeContract {
                node_id: node.id,
                new_contract: node.contract,
                new_body: node.body,
                new_edges: node.edges,
                new_symbol_spans: Some(node.symbol_spans),
                new_blob_ref: None,
            }
        });
    }
    Ok(result)
}
