use super::{
    digest, language, merge, reconcile, sync_human_lens, FrontierId, Hashes, KetWorkspaceServer,
    LocalLensManifest, NodeKind, SemanticGraph,
};
use ket_core::{Assumption, GraphOp, SemanticNode};
use ket_lang::{try_asset_node, LanguageBindRequest, LanguageRegistry};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
struct Edit {
    ops: Vec<GraphOp>,
    assumes: Vec<Assumption>,
}

fn module_name(rel: &str, lang: &str) -> String {
    let stem = rel.rsplit_once('.').map_or(rel, |(stem, _)| stem);
    let stem = if lang == "rs" {
        stem.strip_prefix("src-tauri/src/")
            .or_else(|| stem.strip_prefix("src/"))
            .unwrap_or(stem)
    } else {
        stem
    };
    let mut module = stem.replace('/', "__");
    if lang != "py" {
        module = module.replace(
            |c: char| !(c.is_ascii_alphanumeric() || c == '_' || (c == '-' && lang != "rs")),
            "_",
        );
    }
    if lang == "svelte" {
        format!("svelte__{module}")
    } else {
        module
    }
}

fn asset_edit(
    graph: &SemanticGraph,
    rel: &str,
    bytes: &[u8],
    existing: Option<&SemanticNode>,
) -> Result<Edit, String> {
    let mut node = try_asset_node(rel, bytes)?;
    let op = if let Some(old) = existing {
        if node.body == old.body {
            return Ok(Edit::default());
        }
        GraphOp::MutateBody {
            node_id: old.id.clone(),
            new_body: node.body,
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
        }
    } else {
        if graph.is_tombstoned(&node.id) || graph.get_node(&node.id).is_some() {
            node.id = graph.allocate_unique_id("asset", &node.module, rel);
        }
        GraphOp::AddNode { node }
    };
    Ok(Edit {
        ops: vec![op],
        assumes: vec![],
    })
}

fn plan_file(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    manifest: &LocalLensManifest,
    rel: &str,
    bytes: Option<&[u8]>,
) -> Result<Edit, String> {
    ket_core::validate_relative_path(rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let empty = Hashes::new();
    let nodes = manifest.base_file_nodes.get(rel).unwrap_or(&empty);
    let first = nodes.keys().find_map(|id| graph.get_node(id)).or_else(|| {
        manifest
            .file_hashes
            .contains_key(rel)
            .then(|| graph.find_by_module_and_name("__assets__", rel))
            .flatten()
    });
    let Some(bytes) = bytes else {
        let mut ids: BTreeSet<_> = nodes.keys().cloned().collect();
        if let Some(node) = first {
            ids.insert(node.id.clone());
        }
        return Ok(Edit {
            ops: ids
                .into_iter()
                .filter(|id| graph.get_node(id).is_some())
                .map(|node_id| GraphOp::RemoveNode { node_id })
                .collect(),
            assumes: vec![],
        });
    };
    let Some(lang) = language(rel).filter(|_| {
        first.map_or_else(
            || !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok(),
            |n| n.kind != NodeKind::Asset,
        )
    }) else {
        return asset_edit(graph, rel, bytes, first);
    };
    let source = std::str::from_utf8(bytes).map_err(|e| format!("{rel}: {e}"))?;
    let script = merge::script(lang, source).ok_or_else(|| format!("Missing script in {rel}"))?;
    let module = first.map_or_else(|| module_name(rel, lang), |n| n.module.clone());
    let bound = registry.get_adapter(lang)?.bind_edit(
        graph,
        &LanguageBindRequest {
            module,
            code: source[script].to_owned(),
            target_node_id: None,
            behavior_tags: vec![],
        },
    )?;
    let previous = manifest.base_declarations.get(rel);
    let local = merge::hashes(registry, lang, source);
    let mut seen = BTreeSet::new();
    let mut ops = vec![];
    for mut op in bound.ops {
        seen.insert(op.target_node_id().to_owned());
        match &mut op {
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_symbol_spans,
                ..
            }
            | GraphOp::ChangeContract {
                node_id,
                new_body,
                new_symbol_spans,
                ..
            } => {
                let unchanged = graph.get_node(node_id).is_some_and(|n| {
                    let same_rendered = ket_core::render_node_body(n, graph)
                        .ok()
                        .zip(
                            new_symbol_spans
                                .as_deref()
                                .map(|spans| {
                                    ket_core::render_span_indexed(
                                        new_body,
                                        spans,
                                        graph,
                                        Some(&n.name),
                                    )
                                })
                                .transpose()
                                .ok()
                                .flatten(),
                        )
                        .is_some_and(|(old_r, new_r)| old_r == new_r);
                    n.body == *new_body
                        || same_rendered
                        || previous.and_then(|p| p.get(&n.name)).is_some_and(|hash| {
                            local.as_ref().and_then(|map| map.get(&n.name)) == Some(hash)
                        })
                });
                if unchanged || nodes.get(node_id) == Some(&digest(new_body)) {
                    continue;
                }
            }
            GraphOp::AddNode { node } => node.file_path = Some(rel.to_owned()),
            _ => {}
        }
        ops.push(op);
    }
    for id in nodes.keys() {
        if !seen.contains(id)
            && graph.get_node(id).is_some_and(|node| {
                !matches!(
                    node.name.as_str(),
                    "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
                )
            })
        {
            ops.push(GraphOp::RemoveNode {
                node_id: id.clone(),
            });
        }
    }
    Ok(Edit {
        ops,
        assumes: bound.assumes,
    })
}

impl LocalLensManifest {
    /// Preview one file with the same language, asset and deletion handling as landing.
    pub fn file_ops(
        &self,
        registry: &LanguageRegistry,
        base: &SemanticGraph,
        rel: &str,
        bytes: Option<&[u8]>,
    ) -> Result<Vec<GraphOp>, String> {
        Ok(plan_file(registry, base, self, rel, bytes)?.ops)
    }
}

fn same_symbol(old: &SemanticNode, new: &SemanticNode) -> bool {
    old.module != new.module
        && old.name == new.name
        && old.kind == new.kind
        && old.language == new.language
        && matches!(
            old.kind,
            NodeKind::Function | NodeKind::Class | NodeKind::Const | NodeKind::Type
        )
        && (old.body.split_whitespace().eq(new.body.split_whitespace())
            || old
                .contract
                .signature
                .split_whitespace()
                .eq(new.contract.signature.split_whitespace()))
}

/// Only pair unique matches in both directions. Submit moves and their accompanying
/// edits together so no intermediate graph can have a dangling caller.
fn detect_moves(edits: &mut Vec<Edit>, graph: &SemanticGraph) {
    let ops = edits.iter().flat_map(|e| &e.ops);
    let removed: Vec<_> = ops
        .clone()
        .filter_map(|op| match op {
            GraphOp::RemoveNode { node_id } => graph.get_node(node_id),
            _ => None,
        })
        .collect();
    let added: Vec<_> = ops
        .filter_map(|op| match op {
            GraphOp::AddNode { node } => Some(node),
            _ => None,
        })
        .collect();
    let mut moves = BTreeMap::new();
    let mut retained_ids = BTreeSet::new();
    for new in &added {
        let mut candidates = removed.iter().filter(|old| same_symbol(old, new));
        let Some(old) = candidates.next() else {
            continue;
        };
        if candidates.next().is_none() && added.iter().filter(|n| same_symbol(old, n)).count() == 1
        {
            moves.insert(new.id.clone(), *old);
            retained_ids.insert(old.id.clone());
        }
    }
    if moves.is_empty() {
        return;
    }
    let mut batch = Edit::default();
    for edit in edits.drain(..) {
        batch.assumes.extend(edit.assumes);
        for op in edit.ops {
            match op {
                GraphOp::RemoveNode { node_id } if retained_ids.contains(&node_id) => {}
                GraphOp::AddNode { node } if moves.contains_key(&node.id) => {
                    let old = moves[&node.id];
                    let is_span = node.is_span_indexed();
                    batch.ops.push(GraphOp::MoveNode {
                        node_id: old.id.clone(),
                        target_module: node.module,
                        target_file_path: node.file_path,
                    });
                    if old.contract.signature != node.contract.signature {
                        let mut new_contract = old.contract.clone();
                        new_contract.signature = node.contract.signature;
                        new_contract.signature_spans = node.contract.signature_spans;
                        let new_spans = is_span.then_some(node.symbol_spans);
                        batch.ops.push(GraphOp::ChangeContract {
                            node_id: old.id.clone(),
                            new_contract,
                            new_body: node.body,
                            new_edges: node.edges,
                            new_symbol_spans: new_spans,
                        });
                    } else if old.body != node.body || old.edges != node.edges {
                        let new_spans = is_span.then_some(node.symbol_spans);
                        batch.ops.push(GraphOp::MutateBody {
                            node_id: old.id.clone(),
                            new_body: node.body,
                            new_edges: node.edges,
                            new_symbol_spans: new_spans,
                        });
                    }
                }
                other => batch.ops.push(other),
            }
        }
    }
    edits.push(batch);
}

pub fn land_human_lens(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
) -> Result<(Vec<String>, Vec<String>, FrontierId), String> {
    land_human_lens_with_daemon(work_dir, server, actor_id, intent, None)
}

pub fn land_human_lens_with_daemon(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
    daemon: Option<&crate::server::DaemonClient>,
) -> Result<(Vec<String>, Vec<String>, FrontierId), String> {
    let mut lock = server.lock_current()?;
    let manifest = LocalLensManifest::load(work_dir)?;
    let base = server
        .repo
        .graph_at_frontier(&manifest.base_frontier)
        .cloned();
    let graph = base.as_ref().unwrap_or(&server.repo.graph);
    let mut edits = Vec::new();
    let mut processed = Vec::new();
    let mut accepted = Hashes::new();
    let current = manifest.base_frontier == server.repo.frontier_id();
    for (rel, bytes) in manifest.changes(work_dir)? {
        let edit = plan_file(&server.registry, graph, &manifest, &rel, bytes.as_deref())?;
        if !edit.ops.is_empty() {
            if current {
                if let Some(bytes) = bytes {
                    accepted.insert(rel.clone(), digest(bytes));
                }
            }
            processed.push(rel);
            edits.push(edit);
        }
    }
    detect_moves(&mut edits, graph);
    if !server.tests.runners.is_empty() && edits.len() > 1 {
        let mut candidate = Edit::default();
        for edit in edits {
            candidate.assumes.extend(edit.assumes);
            candidate.ops.extend(edit.ops);
        }
        edits = vec![candidate];
    }
    let signer = if server.keys.has_private_key(actor_id) {
        None
    } else {
        let local = server.local_signer()?;
        if local.actor_id != actor_id {
            return Err(format!(
                "Local signing key belongs to '{}', not '{actor_id}'",
                local.actor_id
            ));
        }
        Some(local)
    };
    let mut landed = Vec::new();
    for edit in edits {
        let targets_unchanged = base.as_ref().is_some_and(|base| {
            edit.ops.iter().all(|op| {
                let id = op.target_node_id();
                base.get_node(id) == server.repo.graph.get_node(id)
            })
        });
        let parent = if targets_unchanged {
            server.repo.frontier_id()
        } else {
            manifest.base_frontier.clone()
        };
        let result = if let Some(client) = daemon {
            let signer = signer
                .as_ref()
                .ok_or("A local signing key is required for daemon landing")?;
            let mut patch = server.lens_patch(actor_id, intent, parent, edit.assumes, edit.ops)?;
            ket_crypto::sign_patch(&mut patch, signer)?;
            drop(lock);
            let result = client.land(&patch);
            lock = server.lock_current()?;
            result
        } else {
            server.disk_revision.set(None);
            let result = server.land_ops_locked(
                actor_id,
                intent,
                parent,
                edit.assumes,
                edit.ops,
                signer.as_ref(),
            );
            if result.is_ok() {
                server.persist_metadata()?;
                server.persist_checkpoint()?;
            }
            result
        };
        match result {
            Ok(Some(id)) => landed.push(id),
            failure => {
                if !landed.is_empty() {
                    sync_human_lens(
                        &server.registry,
                        &server.repo.graph,
                        work_dir,
                        &server.repo.frontier_id(),
                    )?;
                }
                return Err(failure
                    .err()
                    .unwrap_or_else(|| "Lens patch did not advance the Frontier".into()));
            }
        }
    }
    let frontier = server.repo.frontier_id();
    if !landed.is_empty() || !current {
        reconcile(
            &server.registry,
            &server.repo.graph,
            work_dir,
            &frontier,
            &manifest,
            &accepted,
        )?;
    }
    Ok((landed, processed, frontier))
}
