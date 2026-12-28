use super::{
    digest, language, merge, reconcile, sync_human_lens, FrontierId, Hashes, KetWorkspaceServer,
    LensMaterializationMode, LocalLensManifest, NodeKind, SemanticGraph,
};
use ket_core::{Assumption, GraphOp, SemanticNode};
use ket_lang::{
    try_asset_node, try_asset_node_from_file, try_asset_node_with_store, ChunkStore,
    LanguageBindRequest, LanguageRegistry, StorageCodecRegistry, BINARY_INLINE_THRESHOLD,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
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

fn asset_edit_from_node(
    graph: &SemanticGraph,
    rel: &str,
    mut node: SemanticNode,
    existing: Option<&SemanticNode>,
) -> Edit {
    let op = if let Some(old) = existing {
        if node.body == old.body && node.blob_ref == old.blob_ref {
            return Edit::default();
        }
        GraphOp::MutateBody {
            node_id: old.id.clone(),
            new_body: node.body,
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: node.blob_ref,
        }
    } else {
        if graph.is_tombstoned(&node.id) || graph.get_node(&node.id).is_some() {
            node.id = graph.allocate_unique_id("asset", &node.module, rel);
        }
        GraphOp::AddNode { node }
    };
    Edit {
        ops: vec![op],
        assumes: vec![],
    }
}

fn asset_edit(
    graph: &SemanticGraph,
    rel: &str,
    bytes: &[u8],
    existing: Option<&SemanticNode>,
    chunk_store: Option<&ChunkStore>,
    codecs: &StorageCodecRegistry,
) -> Result<Edit, String> {
    let node = if let Some(store) = chunk_store {
        try_asset_node_with_store(
            rel,
            bytes,
            store,
            existing.and_then(|n| n.blob_ref.as_ref()),
            codecs,
        )?
    } else {
        try_asset_node(rel, bytes)?
    };
    Ok(asset_edit_from_node(graph, rel, node, existing))
}

fn plan_file_with_store(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    manifest: &LocalLensManifest,
    rel: &str,
    bytes: Option<&[u8]>,
    chunk_store: Option<&ChunkStore>,
    codecs: &StorageCodecRegistry,
) -> Result<Edit, String> {
    ket_core::validate_relative_path(rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let empty = Hashes::new();
    let nodes = manifest.base_file_nodes.get(rel).unwrap_or(&empty);
    let first = nodes.keys().find_map(|id| graph.get_node(id)).or_else(|| {
        manifest
            .file_hashes
            .contains_key(rel)
            .then(|| graph.find_asset_by_path(rel))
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
            || {
                bytes.len() < BINARY_INLINE_THRESHOLD
                    && !bytes.contains(&0)
                    && std::str::from_utf8(bytes).is_ok()
            },
            |n| n.kind != NodeKind::Asset,
        )
    }) else {
        return asset_edit(graph, rel, bytes, first, chunk_store, codecs);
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

#[allow(clippy::too_many_arguments)]
fn plan_lens_path_streaming(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    manifest: &LocalLensManifest,
    work_dir: &Path,
    rel: &str,
    exists_on_disk: bool,
    chunk_store: &ChunkStore,
    codecs: &StorageCodecRegistry,
) -> Result<Edit, String> {
    if !exists_on_disk {
        return plan_file_with_store(
            registry,
            graph,
            manifest,
            rel,
            None,
            Some(chunk_store),
            codecs,
        );
    }
    ket_core::validate_relative_path(rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let empty = Hashes::new();
    let nodes = manifest.base_file_nodes.get(rel).unwrap_or(&empty);
    let first = nodes.keys().find_map(|id| graph.get_node(id)).or_else(|| {
        manifest
            .file_hashes
            .contains_key(rel)
            .then(|| graph.find_asset_by_path(rel))
            .flatten()
    });
    let treat_as_asset = meta.len() >= BINARY_INLINE_THRESHOLD as u64
        || language(rel).is_none()
        || first.is_some_and(|n| n.kind == NodeKind::Asset);
    if treat_as_asset {
        let node = try_asset_node_from_file(
            &path,
            rel,
            Some(chunk_store),
            first.and_then(|n| n.blob_ref.as_ref()),
            codecs,
        )?;
        return Ok(asset_edit_from_node(graph, rel, node, first));
    }
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    plan_file_with_store(
        registry,
        graph,
        manifest,
        rel,
        Some(&bytes),
        Some(chunk_store),
        codecs,
    )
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
        let store = base.store_root().map(ChunkStore::open_readonly);
        let codecs = StorageCodecRegistry::default();
        Ok(
            plan_file_with_store(registry, base, self, rel, bytes, store.as_ref(), &codecs)?
                .ops,
        )
    }
}

fn same_symbol(old: &SemanticNode, new: &SemanticNode) -> bool {
    if old.kind == NodeKind::Asset && new.kind == NodeKind::Asset {
        let old_path = old.file_path.as_deref().unwrap_or(&old.name);
        let new_path = new.file_path.as_deref().unwrap_or(&new.name);
        if old_path == new_path {
            return false;
        }
        return match (&old.blob_ref, &new.blob_ref) {
            (Some(a), Some(b)) => a.sha512 == b.sha512 && a.byte_len == b.byte_len,
            (None, None) => !old.body.is_empty() && old.body == new.body,
            _ => false,
        };
    }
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
                        target_module: node.module.clone(),
                        target_file_path: node.file_path.clone(),
                    });
                    if old.kind == NodeKind::Asset {
                        if old.name != node.name {
                            batch.ops.push(GraphOp::RenameSymbol {
                                node_id: old.id.clone(),
                                new_name: node.name,
                            });
                        }
                        if old.body != node.body || old.blob_ref != node.blob_ref {
                            batch.ops.push(GraphOp::MutateBody {
                                node_id: old.id.clone(),
                                new_body: node.body,
                                new_edges: node.edges,
                                new_symbol_spans: is_span.then_some(node.symbol_spans),
                                new_blob_ref: node.blob_ref,
                            });
                        }
                    } else if old.contract.signature != node.contract.signature {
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
                            new_blob_ref: node.blob_ref,
                        });
                    } else if old.body != node.body
                        || old.edges != node.edges
                        || old.blob_ref != node.blob_ref
                    {
                        let new_spans = is_span.then_some(node.symbol_spans);
                        batch.ops.push(GraphOp::MutateBody {
                            node_id: old.id.clone(),
                            new_body: node.body,
                            new_edges: node.edges,
                            new_symbol_spans: new_spans,
                            new_blob_ref: node.blob_ref,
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
    let codecs = StorageCodecRegistry::default();
    let mut edits = Vec::new();
    let mut processed = Vec::new();
    let mut accepted = Hashes::new();
    let current = manifest.base_frontier == server.repo.frontier_id();
    for (rel, file_hash) in manifest.changed_paths(work_dir)? {
        let edit = plan_lens_path_streaming(
            &server.registry,
            graph,
            &manifest,
            work_dir,
            &rel,
            file_hash.is_some(),
            server.object_store.chunk_store(),
            &codecs,
        )?;
        if !edit.ops.is_empty() {
            if current {
                if let Some(hash) = file_hash {
                    accepted.insert(rel.clone(), hash);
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
        let mode = if manifest.lazy_assets.is_empty() {
            LensMaterializationMode::Eager
        } else {
            let mut hydrate_paths = BTreeSet::new();
            for rel in manifest.file_hashes.keys() {
                if !manifest.lazy_assets.contains_key(rel) {
                    hydrate_paths.insert(rel.clone());
                }
            }
            for rel in &processed {
                hydrate_paths.insert(rel.clone());
            }
            LensMaterializationMode::Selective {
                hydrate_node_ids: BTreeSet::new(),
                hydrate_paths,
            }
        };
        reconcile(
            &server.registry,
            &server.repo.graph,
            work_dir,
            &frontier,
            &manifest,
            &accepted,
            &mode,
        )?;
    }
    Ok((landed, processed, frontier))
}
