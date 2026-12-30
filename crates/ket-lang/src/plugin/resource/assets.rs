//! Deterministic references and policy over the committed inputs.
use super::{
    Deserialize, Edge, EdgeKind, Handler, NodeKind, PolyglotResourceLinkResult, SemanticGraph,
    SemanticNode,
};
use std::collections::BTreeMap;

pub(crate) fn managed(n: &SemanticNode) -> bool {
    matches!(
        n.language.as_str(),
        "resource:plugin/media/1" | "resource:plugin/vector/1"
    )
}

fn resolve(source: &str, reference: &str) -> Option<String> {
    let mut parts = if reference.starts_with('/') {
        vec![]
    } else {
        source
            .rsplit_once('/')
            .map_or_else(Vec::new, |(dir, _)| dir.split('/').collect())
    };
    for part in reference.split('/') {
        match part {
            "." | "" => (),
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn references(n: &SemanticNode) -> impl Iterator<Item = &str> {
    n.external_imports
        .iter()
        .map(|i| i.specifier.as_str())
        .chain(
            n.body
                .split(['"', '\'', '(', ')', '\n'])
                .map(str::trim)
                .filter(|s| s.len() < 1024 && s.contains('.') && !s.contains("://")),
        )
}

pub(super) fn link(
    graph: &SemanticGraph,
    out: &mut PolyglotResourceLinkResult,
) -> Result<(), String> {
    let files: BTreeMap<_, _> = graph
        .nodes
        .values()
        .filter(|n| managed(n) && n.kind == NodeKind::ResourceDocument && !n.is_confidential())
        .map(|n| (n.name.as_str(), n))
        .collect();
    if files.is_empty() {
        return Ok(());
    }
    for n in graph
        .nodes
        .values()
        .filter(|n| !managed(n) && !n.is_confidential())
    {
        let Some(source) = n.file_path.as_deref() else {
            continue;
        };
        let mut seen = std::collections::BTreeSet::new();
        for reference in references(n) {
            let (path, fragment) = reference
                .split_once('#')
                .map_or((reference, None), |(p, id)| (p, Some(id)));
            let Some(path) = resolve(source, path.split('?').next().unwrap()) else {
                continue;
            };
            let Some(root) = files.get(path.as_str()) else {
                continue;
            };
            let target = if let Some(id) = fragment {
                let key = if path.rsplit('.').next() == Some("svg") {
                    format!("id:{id}")
                } else if path.rsplit('.').next() == Some("gltf") {
                    id.into()
                } else {
                    continue;
                };
                let owner = crate::adapter_id_from_language(&root.language).unwrap();
                graph
                    .get_node(&super::node_id(owner, &path, &key))
                    .filter(|n| !n.is_confidential())
                    .ok_or_else(|| {
                        format!("CausalConflict: {source} references missing {path}#{id}")
                    })?
            } else {
                root
            };
            if seen.insert(&target.id) {
                out.added_edges.push((
                    n.id.clone(),
                    Edge {
                        to: target.id.as_str().into(),
                        kind: EdgeKind::UsesResource,
                    },
                ));
                out.added_assumptions
                    .push((n.id.clone(), graph.assume_contract(&target.id)?));
            }
        }
    }
    Ok(())
}

pub(super) fn verify_links(graph: &SemanticGraph) -> Result<(), String> {
    link(graph, &mut PolyglotResourceLinkResult::default())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    path: String,
    max_bytes: Option<usize>,
    width: Option<u64>,
    height: Option<u64>,
    color_space: Option<String>,
}

pub(super) fn verify_rules(
    handler: &Handler,
    graph: &SemanticGraph,
    path: &str,
    bytes: &[u8],
) -> Result<(), String> {
    if !matches!(handler.id.as_str(), "plugin/media/1" | "plugin/vector/1") {
        return Ok(());
    }
    let Some(policy) = graph.find_asset_by_path("ket.assets") else {
        return Ok(());
    };
    if policy.blob_ref.is_some() || policy.body.len() > 65536 {
        return Err("Invalid ket.assets".into());
    }
    let rules: Vec<Rule> =
        serde_json::from_str(&policy.body).map_err(|e| format!("Invalid ket.assets: {e}"))?;
    if rules.len() > 256 {
        return Err("Too many asset rules".into());
    }
    for rule in rules {
        let glob = globset::GlobBuilder::new(&rule.path)
            .literal_separator(true)
            .build()
            .map_err(|e| e.to_string())?;
        if !glob.compile_matcher().is_match(path) {
            continue;
        }
        let m = handler.inspect(path, bytes)?;
        if rule.max_bytes.is_some_and(|v| bytes.len() > v)
            || rule.width.is_some_and(|v| m["width"] != v)
            || rule.height.is_some_and(|v| m["height"] != v)
            || rule.color_space.is_some_and(|v| m["color_space"] != v)
        {
            return Err(format!("Asset witness failed for {path}: {m}"));
        }
    }
    Ok(())
}

fn relative(source: &str, target: &str) -> String {
    let mut from = source.split('/').collect::<Vec<_>>();
    from.pop();
    let to = target.split('/').collect::<Vec<_>>();
    let shared = from
        .iter()
        .zip(&to)
        .take_while(|(a, b)| a == b)
        .count()
        .min(to.len() - 1);
    let prefix = if shared == from.len() {
        "./".into()
    } else {
        "../".repeat(from.len() - shared)
    };
    prefix + &to[shared..].join("/")
}

/// Pair only full, identical media documents. Simultaneously edited consumers keep their own edits.
pub fn plan_media_moves(
    graph: &SemanticGraph,
    ops: &[&ket_core::GraphOp],
) -> (std::collections::BTreeSet<String>, Vec<ket_core::GraphOp>) {
    use ket_core::GraphOp;
    let mut replaced = std::collections::BTreeSet::new();
    let mut changes = vec![];
    let mut old = BTreeMap::<&str, Vec<_>>::new();
    let mut new = BTreeMap::<&str, Vec<_>>::new();
    let mut consumers = BTreeMap::new();
    for op in ops {
        let (map, node) = match op {
            GraphOp::RemoveNode { node_id } => {
                let Some(n) = graph.get_node(node_id) else {
                    continue;
                };
                (&mut old, n)
            }
            GraphOp::AddNode { node } => (&mut new, node),
            _ => continue,
        };
        if node.language == "resource:plugin/media/1" {
            if let Some(path) = node.file_path.as_deref() {
                map.entry(path).or_default().push(node);
            }
        }
    }
    let fingerprint = |nodes: &Vec<&SemanticNode>| {
        let mut data = nodes
            .iter()
            .map(|n| {
                (
                    if n.kind == NodeKind::ResourceDocument {
                        ""
                    } else {
                        n.name.as_str()
                    },
                    n.body.as_str(),
                    n.blob_ref.as_ref().map(|b| &b.sha512),
                )
            })
            .collect::<Vec<_>>();
        data.sort_unstable();
        crate::sha512_hex(&serde_json::to_vec(&data).unwrap())
    };
    let mut pairs = BTreeMap::<String, Vec<_>>::new();
    for (path, nodes) in &old {
        pairs.entry(fingerprint(nodes)).or_default().push(*path);
    }
    let mut destinations = BTreeMap::<String, Vec<_>>::new();
    for (path, nodes) in &new {
        destinations
            .entry(fingerprint(nodes))
            .or_default()
            .push(*path);
    }
    for (key, paths) in pairs {
        let ([src], Some([dst])) = (paths.as_slice(), destinations.get(&key).map(Vec::as_slice))
        else {
            continue;
        };
        let Some(root) = old[src]
            .iter()
            .find(|n| n.kind == NodeKind::ResourceDocument)
        else {
            continue;
        };
        if src.rsplit('.').next() != dst.rsplit('.').next()
            || src == dst
            || !new[dst]
                .iter()
                .any(|n| n.kind == NodeKind::ResourceDocument)
        {
            continue;
        }
        for n in &old[src] {
            replaced.insert(n.id.clone());
            changes.push(GraphOp::MoveNode {
                node_id: n.id.clone(),
                target_file_path: Some((*dst).into()),
                target_module: format!("plugin/media/1/{dst}"),
            });
        }
        changes.push(GraphOp::RenameSymbol {
            node_id: root.id.clone(),
            new_name: (*dst).into(),
        });
        replaced.extend(new[dst].iter().map(|n| n.id.clone()));
        for n in graph.nodes.values().filter(|n| {
            n.edges
                .iter()
                .any(|e| e.kind == EdgeKind::UsesResource && e.to == root.id)
        }) {
            if ops.iter().any(|op| op.target_node_id() == n.id) {
                continue;
            }
            let Some(source) = n.file_path.as_deref() else {
                continue;
            };
            let node = consumers.entry(&n.id).or_insert_with(|| n.clone());
            let rewrite = |s: &str| {
                let path = s.split(['?', '#']).next()?;
                if resolve(source, path).as_deref() != Some(*src) {
                    return None;
                }
                let target = if path.starts_with('/') {
                    format!("/{dst}")
                } else {
                    relative(source, dst)
                };
                Some(target + &s[path.len()..])
            };
            if !node.external_imports.is_empty() {
                let mut rewritten_imports = node.external_imports.to_vec();
                let mut did_rewrite = false;
                for import in &mut rewritten_imports {
                    if let Some(next) = rewrite(&import.specifier) {
                        import.specifier = next.into();
                        did_rewrite = true;
                    }
                }
                if did_rewrite {
                    node.external_imports = rewritten_imports.into();
                }
            }
            let body = node.body.clone();
            let edits = body
                .split(['"', '\'', '(', ')', '\n'])
                .map(str::trim)
                .filter_map(|s| {
                    let next = rewrite(s)?;
                    let start = s.as_ptr() as usize - body.as_ptr() as usize;
                    Some((start, start + s.len(), next))
                });
            for (start, end, next) in edits.rev() {
                if node
                    .symbol_spans
                    .iter()
                    .any(|span| span.start < end && span.end > start)
                {
                    continue;
                }
                for span in &mut node.symbol_spans {
                    if span.start >= end {
                        span.start = span.start - (end - start) + next.len();
                        span.end = span.end - (end - start) + next.len();
                    }
                }
                node.body.replace_range(start..end, &next);
            }
        }
    }
    for (id, node) in consumers {
        let original = graph.get_node(id).unwrap();
        if original.external_imports != node.external_imports {
            changes.push(GraphOp::SetProjection {
                node_id: id.clone(),
                projection: node.projection(),
            });
        }
        if original.body != node.body {
            changes.push(GraphOp::MutateBody {
                node_id: id.clone(),
                new_body: node.body,
                new_edges: node.edges,
                new_symbol_spans: Some(node.symbol_spans),
                new_blob_ref: node.blob_ref.map(|b| *b),
            });
        }
    }
    (replaced, changes)
}

pub(super) fn diff(
    id: &str,
    path: &str,
    before: &SemanticGraph,
    after: &SemanticGraph,
) -> super::ResourceDiffSummary {
    fn entries<'a>(path: &str, g: &'a SemanticGraph) -> BTreeMap<&'a str, &'a SemanticNode> {
        g.nodes
            .values()
            .filter(|n| managed(n) && n.file_path.as_deref() == Some(path))
            .map(|n| (n.name.as_str(), n))
            .collect()
    }
    let a = entries(path, before);
    let b = entries(path, after);
    let mut result = super::ResourceDiffSummary {
        file_path: path.into(),
        adapter_id: id.into(),
        ..Default::default()
    };
    for (name, node) in &b {
        match a.get(name) {
            None => result.added.push((*name).into()),
            Some(old)
                if old.body != node.body
                    || old.blob_ref != node.blob_ref
                    || old.contract != node.contract =>
            {
                result.modified.push((*name).into());
            }
            _ => (),
        }
    }
    result.removed = a
        .keys()
        .filter(|k| !b.contains_key(*k))
        .map(|k| (*k).into())
        .collect();
    result.summary = format!(
        "{path} · {} added, {} removed, {} modified · {}",
        result.added.len(),
        result.removed.len(),
        result.modified.len(),
        result
            .modified
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    );
    result
}
