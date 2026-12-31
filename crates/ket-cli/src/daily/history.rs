use super::signer;
use ket_core::{apply_patch_set, CausalPatch, GraphOp, SemanticGraph};
use ket_crypto::{verify_patch_signature, LogEntry};
use ket_daemon::KetWorkspaceServer;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// A solve can advance several signed patches together. Never present an
/// intermediate patch inside a batch as a separately observed frontier.
struct History<'a> {
    groups: Vec<Vec<&'a LogEntry>>,
}

impl<'a> History<'a> {
    fn read(ws: &'a KetWorkspaceServer) -> Result<Self, String> {
        let entries: Vec<_> = ws
            .log
            .entries
            .iter()
            .filter(|e| !ws.excised_patch_ids.contains(&e.patch.id))
            .collect();
        let count = ws.repo.frontier_index;
        let mut groups = vec![vec![]];
        let mut start = 0;
        for n in 1..=count {
            let frontier = format!("F{n}");
            let tips = ws.repo.tip_patch_ids_at(&frontier);
            let end = if !tips.is_empty() {
                start + tips.len()
            } else if entries.len() == count {
                n
            } else if let Some(cp) = ws.object_store.load_named_checkpoint(&frontier)? {
                entries.partition_point(|e| e.index < cp.log_entry_count)
            } else {
                return Err(format!("Missing audit boundary for {frontier}"));
            };
            if end <= start
                || end > entries.len()
                || (n == count && end != entries.len())
                || (!tips.is_empty() && !entries[start..end].iter().map(|e| &e.patch.id).eq(&tips))
            {
                return Err(format!("Cannot identify audit entries for {frontier}"));
            }
            groups.push(entries[start..end].to_vec());
            start = end;
        }
        Ok(Self { groups })
    }

    fn index(&self, frontier: &str) -> Result<usize, String> {
        frontier
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|i| *i < self.groups.len() && frontier == format!("F{i}"))
            .ok_or_else(|| format!("Unknown frontier {frontier}"))
    }

    fn graph(&self, ws: &KetWorkspaceServer, index: usize) -> Result<SemanticGraph, String> {
        if index == 0 {
            return Ok(ws.genesis_graph.clone());
        }
        if index == ws.repo.frontier_index {
            return Ok(ws.repo.graph.clone());
        }
        if ws.excised_patch_ids.is_empty() {
            if let Some(cp) = ws
                .object_store
                .load_named_checkpoint(&format!("F{index}"))?
            {
                if cp.log_entry_count == self.groups[index].last().unwrap().index + 1 {
                    return ws.object_store.hydrate_graph(&cp);
                }
            }
        }
        let mut graph = ws.genesis_graph.clone();
        for (n, group) in self.groups.iter().enumerate().take(index + 1).skip(1) {
            let patches: Vec<_> = group.iter().map(|e| e.patch.clone()).collect();
            let replay = apply_patch_set(&graph, &patches);
            if !replay.structural_conflicts.is_empty()
                || !replay.superpositions.is_empty()
                || !replay.causal_conflicts.is_empty()
            {
                return Err(format!("Cannot replay F{n} cleanly"));
            }
            graph = replay.graph;
        }
        Ok(graph)
    }
}

pub(super) fn graph_at(ws: &KetWorkspaceServer, frontier: &str) -> Result<SemanticGraph, String> {
    let history = History::read(ws)?;
    history.graph(ws, history.index(frontier)?)
}

pub(super) const fn operation(op: &GraphOp) -> &'static str {
    match op {
        GraphOp::AddNode { .. } => "AddNode",
        GraphOp::RemoveNode { .. } => "RemoveNode",
        GraphOp::MutateBody { .. } => "MutateBody",
        GraphOp::ChangeContract { .. } => "ChangeContract",
        GraphOp::RenameSymbol { .. } => "RenameSymbol",
        GraphOp::MoveNode { .. } => "MoveNode",
        GraphOp::SetProjection { .. } => "SetProjection",
        GraphOp::ResolveSuperposition { .. } => "ResolveSuperposition",
    }
}

fn verified(ws: &KetWorkspaceServer) -> Result<(), String> {
    let report = ws.log.verify_integrity(Some(&ws.keys));
    if !report.ok {
        return Err(format!(
            "Audit verification failed: {}",
            report.errors.join(", ")
        ));
    }
    Ok(())
}

pub(super) fn print(
    ws: &KetWorkspaceServer,
    revision: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let jsonl = crate::cli_contract::is_jsonl();
    let quiet = crate::cli_contract::is_quiet();
    let history = History::read(ws)?;
    let mut labels = BTreeMap::new();
    for (n, group) in history.groups.iter().enumerate() {
        for e in group {
            labels.insert(e.index, format!("F{n}"));
        }
    }
    let mut entries = Vec::new();
    let mut found = false;
    for e in ws.log.entries.iter().rev() {
        let p = &e.patch;
        let label = labels.get(&e.index).map_or("excised", String::as_str);
        if revision.is_some_and(|s| s != p.id && s != label) {
            continue;
        }
        found = true;
        let signature = if ws
            .keys
            .get(&p.author)
            .is_some_and(|k| verify_patch_signature(p, k))
        {
            "verified"
        } else {
            "INVALID"
        };
        if json || jsonl {
            let mut entry = serde_json::json!({
                "frontier": label, "patchId": p.id, "author": p.author, "intent": p.intent,
                "goalId": p.goal_id, "sessionId": p.session_id(), "metadata": p.metadata,
                "baseFrontier": p.base_frontier, "parents": p.parents,
                "index": e.index, "entryHash": e.entry_hash, "signatureVerified": signature == "verified",
            });
            if revision.is_some() {
                entry["operations"] = serde_json::json!(p.mutates.iter().map(|op|
                    serde_json::json!({"kind": operation(op), "nodeId": op.target_node_id()})
                ).collect::<Vec<_>>());
            }
            if jsonl {
                let mut record = entry;
                if let Some(obj) = record.as_object_mut() {
                    obj.insert("type".into(), serde_json::json!("entry"));
                }
                crate::cli_contract::emit_jsonl_value(&record)?;
            } else {
                entries.push(entry);
            }
            continue;
        }
        if quiet {
            println!("{label}\t{}\t{}\t{}", p.id, p.author, p.intent);
            continue;
        }
        println!(
            "{label}  {}  {}  signature={signature}  {}",
            p.id, p.author, p.intent
        );
        println!(
            "  base={} parents=[{}] witnesses={}",
            p.base_frontier,
            p.parents.join(", "),
            p.witnesses.len()
        );
        if revision.is_some() {
            println!("  audit #{} SHA-512 {}", e.index, e.entry_hash);
            for op in &p.mutates {
                println!("  {} {}", operation(op), op.target_node_id());
            }
        }
    }
    if revision.is_none_or(|s| s == "F0") {
        if !json && !jsonl && !quiet {
            println!("F0  genesis  {} nodes", ws.genesis_graph.nodes.len());
        }
    } else if !found {
        return Err(format!("Unknown patch or frontier {}", revision.unwrap()));
    }
    verified(ws)?;
    if jsonl {
        crate::cli_contract::emit_jsonl_value(&serde_json::json!({
            "type": "summary",
            "auditVerified": true,
            "entryCount": ws.log.entries.len(),
            "genesisNodes": ws.genesis_graph.nodes.len(),
        }))?;
        return Ok(());
    }
    if json {
        println!(
            "{}",
            serde_json::json!({"entries":entries,"auditVerified":true,"genesisNodes":ws.genesis_graph.nodes.len()})
        );
        return Ok(());
    }
    if !quiet {
        println!(
            "Audit verified: {} entries, SHA-512 chain and ML-DSA-87 signatures",
            ws.log.entries.len()
        );
    }
    Ok(())
}

pub(super) fn checkout(
    ws: &KetWorkspaceServer,
    frontier: &str,
    out: Option<&Path>,
    paths: &[String],
    plugin_root: Option<&Path>,
    offline: bool,
) -> Result<(), String> {
    verified(ws)?;
    let graph = if let Some(name) = frontier.strip_prefix("track:") {
        ket_daemon::plugins::track_graph(ws, name)?
    } else {
        match ws.release_graph(frontier)? {
            Some(graph) => graph,
            None => graph_at(ws, frontier)?,
        }
    };
    let as_json = crate::cli_contract::is_json();
    let quiet = crate::cli_contract::is_quiet();
    if !as_json && !quiet {
        println!(
            "{frontier}  {} nodes  root {}",
            graph.nodes.len(),
            graph.merkle_root_hex()
        );
    }
    if let Some(dir) = out {
        for node in graph.nodes.values() {
            ket_core::validate_node_paths(node)
                .map_err(|e| format!("Unsafe output path: {e}"))?;
        }
        let registry = if let Some(portable) = ket_daemon::plugins::registry_for(
            &graph,
            ket_daemon::plugins::Operation::Project,
            paths,
            offline,
        )? {
            std::sync::Arc::new(portable)
        } else if let Some(root) = plugin_root {
            let mut registry = ket_lang::create_default_language_registry();
            let lock = ket_daemon::plugins::Lock::read(root)?;
            ket_daemon::plugins::register_lock(
                &mut registry,
                &lock,
                offline || ket_daemon::plugins::offline(),
            )?;
            std::sync::Arc::new(registry)
        } else if ws.registry.has_portable_packages() {
            std::sync::Arc::new(ket_lang::create_default_language_registry())
        } else if offline {
            std::sync::Arc::new(ws.offline_language_registry()?)
        } else {
            std::sync::Arc::clone(&ws.registry)
        };
        let selected =
            |name: &str| paths.is_empty() || paths.iter().any(|p| Path::new(name).starts_with(p));
        for node in graph.nodes.values() {
            if node.file_path.as_deref().is_none_or(selected)
                && node.kind != ket_core::NodeKind::Asset
                && !node.kind.is_resource_semantic()
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                registry.get_adapter(&node.language)?;
            }
        }
        fs::create_dir(dir).map_err(|e| format!("Choose a new output directory: {e}"))?;
        let files = if paths.is_empty() {
            registry.export_polyglot_graph(&graph, dir)?
        } else {
            registry.export_selected(&graph, dir, &selected)?
        };
        if as_json {
            crate::cli_contract::emit_json_value(&serde_json::json!({
                "ok": true,
                "frontier": frontier,
                "nodes": graph.nodes.len(),
                "merkleRoot": graph.merkle_root_hex(),
                "outDir": dir,
                "exportedFiles": files,
            }))?;
        } else if !quiet {
            println!("Exported {} files to {}", files.len(), dir.display());
        }
    } else if as_json {
        let nodes: Vec<_> = graph
            .nodes
            .values()
            .map(|node| {
                serde_json::json!({
                    "nodeId": node.id,
                    "module": node.module,
                    "name": node.name,
                })
            })
            .collect();
        crate::cli_contract::emit_json_value(&serde_json::json!({
            "ok": true,
            "frontier": frontier,
            "merkleRoot": graph.merkle_root_hex(),
            "nodes": nodes,
        }))?;
    } else if !quiet {
        for node in graph.nodes.values() {
            println!("  {}::{}  {}", node.module, node.name, node.id);
        }
    }
    Ok(())
}

fn inverse(before: &SemanticGraph, patch: &CausalPatch) -> Result<Vec<GraphOp>, String> {
    let mut ops = vec![];
    for op in patch.mutates.iter().rev() {
        let node_id = op.target_node_id().to_owned();
        if matches!(op, GraphOp::AddNode { .. }) {
            ops.push(GraphOp::RemoveNode { node_id });
            continue;
        }
        let old = before
            .get_node(&node_id)
            .ok_or_else(|| format!("Missing preimage for {node_id}"))?;
        ops.push(match op {
            GraphOp::RemoveNode { .. } => {
                let mut node = old.clone();
                node.id = before.allocate_unique_id("restored", &old.module, &old.name);
                GraphOp::AddNode { node }
            }
            GraphOp::RenameSymbol { .. } => GraphOp::RenameSymbol {
                node_id,
                new_name: old.name.clone(),
            },
            GraphOp::SetProjection { .. } => GraphOp::SetProjection {
                node_id,
                projection: old.projection(),
            },
            GraphOp::MoveNode { .. } => GraphOp::MoveNode {
                node_id,
                target_module: old.module.to_string(),
                target_file_path: old.file_path.as_deref().map(str::to_owned),
            },
            GraphOp::MutateBody { .. } => GraphOp::MutateBody {
                node_id,
                new_body: old.body.clone(),
                new_edges: old.edges.clone(),
                new_symbol_spans: old.is_span_indexed().then(|| old.symbol_spans.clone()),
                new_blob_ref: old.blob_ref.as_deref().cloned(),
            },
            GraphOp::ChangeContract { .. } | GraphOp::ResolveSuperposition { .. } => {
                GraphOp::ChangeContract {
                    node_id,
                    new_contract: old.contract.clone(),
                    new_body: old.body.clone(),
                    new_edges: old.edges.clone(),
                    new_symbol_spans: old.is_span_indexed().then(|| old.symbol_spans.clone()),
                    new_blob_ref: old.blob_ref.as_deref().cloned(),
                }
            }
            GraphOp::AddNode { .. } => unreachable!(),
        });
    }
    ops.sort_by_key(|op| matches!(op, GraphOp::SetProjection { .. }));
    Ok(ops)
}

pub(super) fn revert(ws: &mut KetWorkspaceServer, id: &str) -> Result<(), String> {
    verified(ws)?;
    if !ws.repo.pending_patches.is_empty() {
        return Err("Resolve pending patches before reverting".into());
    }
    let history = History::read(ws)?;
    let (n, entry) = history
        .groups
        .iter()
        .enumerate()
        .find_map(|(n, group)| group.iter().find(|e| e.patch.id == id).map(|e| (n, *e)))
        .ok_or_else(|| format!("Unknown or excised patch {id}"))?;
    let touched: BTreeSet<_> = entry
        .patch
        .mutates
        .iter()
        .map(GraphOp::target_node_id)
        .collect();
    for other in history.groups[n..].iter().flatten() {
        if other.patch.id != id
            && other
                .patch
                .mutates
                .iter()
                .any(|op| touched.contains(op.target_node_id()))
        {
            return Err(format!(
                "Cannot revert {id}: overlapping changes in {}",
                other.patch.id
            ));
        }
    }
    let before = history.graph(ws, n - 1)?;
    let ops = inverse(&before, &entry.patch)?;
    let key = signer(ws)?;
    let mut candidate = entry.patch.clone();
    candidate.mutates = ops;
    candidate.assumes.clear();
    candidate.signature = None;
    let trial = apply_patch_set(&ws.repo.graph, std::slice::from_ref(&candidate));
    if !trial.structural_conflicts.is_empty()
        || !trial.causal_conflicts.is_empty()
        || !trial.superpositions.is_empty()
    {
        return Err(format!("Cannot revert {id} cleanly"));
    }
    for other in history.groups[n..]
        .iter()
        .flatten()
        .filter(|e| e.index > entry.index)
    {
        for assumption in &other.patch.assumes {
            if ws.repo.graph.check_assumption(assumption).is_ok()
                && trial.graph.check_assumption(assumption).is_err()
            {
                return Err(format!(
                    "Revert would break an assumption of {}",
                    other.patch.id
                ));
            }
        }
    }
    let witnesses = ws.repo.registered_witnesses.to_vec();
    if !ws.verify_graph(&trial.graph, &witnesses).ok {
        return Err(format!("Revert of {id} failed verification"));
    }
    let landed = ws
        .land_ops_patch_with_signer(
            &key.actor_id,
            &format!("Revert {id}: {}", entry.patch.intent),
            ws.repo.frontier_id(),
            vec![],
            candidate.mutates,
            Some(&key),
        )?
        .ok_or("Inverse patch failed verification or conflicts with remaining work")?;
    if crate::cli_contract::is_json() {
        crate::cli_contract::emit_json_value(&serde_json::json!({
            "ok": true,
            "revertedPatchId": id,
            "inversePatchId": landed,
            "frontier": ws.repo.frontier_id(),
            "nextSteps": ["ket sync"],
        }))?;
    } else if !crate::cli_contract::is_quiet() {
        println!(
            "Reverted {id} with {landed} -> {}. Run 'ket sync' to update files.",
            ws.repo.frontier_id()
        );
    }
    Ok(())
}
