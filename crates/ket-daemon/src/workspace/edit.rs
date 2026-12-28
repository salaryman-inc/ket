//! Policy pre-checks, base-frontier selection, and batch compilation helpers for
//! `ket_check` and `ket_land` (`ket_edit`) across single-symbol, projected-file, and
//! atomic `changes` batches.

use ket_core::{FrontierId, GraphOp, KetRepo, NodeId, SemanticGraph, SemanticNode};
use ket_crypto::CapabilityPolicy;
use ket_lang::surgical::{
    collect_targeted_base_node_ids, infer_file_language, infer_module_name, resolve_file_nodes,
    resolve_symbol_alias, ChangeSpec, ChangeTarget,
};
use std::collections::{BTreeMap, BTreeSet};

fn check_node_edit_policy(
    node: &SemanticNode,
    policy: &CapabilityPolicy,
    actor_id: &str,
) -> Result<(), String> {
    if !policy.allows_read_module(&node.module) {
        return Err(format!(
            "Actor {actor_id} lacks read access to module '{}'",
            node.module
        ));
    }
    if let Some(scope_id) = node.confidentiality_scope() {
        if !policy.allows_secret_scope(scope_id) {
            return Err(format!(
                "Actor {actor_id} lacks confidentiality scope '{scope_id}' to edit confidential node '{}'",
                node.id
            ));
        }
    }
    if node.kind.is_secret() {
        if let Some(ref meta) = node.secret_metadata {
            if !policy.allows_secret_scope(&meta.scope_id) {
                return Err(format!(
                    "Actor {actor_id} lacks secret scope '{}' to edit secret node '{}'",
                    meta.scope_id, node.id
                ));
            }
        }
    }
    Ok(())
}

/// Fail-closed pre-check of read-module and confidentiality scopes across every target in `specs`
/// before any base source text is rendered or matched against surgical `edits`/`patch`.
pub(super) fn precheck_change_specs_policy(
    graph: &SemanticGraph,
    specs: &[ChangeSpec],
    policy: &CapabilityPolicy,
    actor_id: &str,
) -> Result<(), String> {
    for spec in specs {
        match &spec.target {
            ChangeTarget::SymbolOrNode {
                node_id,
                symbol,
                module,
                ..
            } => {
                if let Some(explicit_mod) = module.as_deref() {
                    if !policy.allows_read_module(explicit_mod) {
                        return Err(format!(
                            "Actor {actor_id} lacks read access to module '{explicit_mod}'"
                        ));
                    }
                }
                for raw in [node_id.as_deref(), symbol.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    if let Some(resolved_id) = resolve_symbol_alias(graph, raw) {
                        if let Some(node) = graph.get_node(&resolved_id) {
                            check_node_edit_policy(node, policy, actor_id)?;
                        }
                    }
                }
            }
            ChangeTarget::Module { module, .. } => {
                if !policy.allows_read_module(module) {
                    return Err(format!(
                        "Actor {actor_id} lacks read access to module '{module}'"
                    ));
                }
            }
            ChangeTarget::File {
                file,
                module,
                language,
            } => {
                if let Some(explicit_mod) = module.as_deref() {
                    if !policy.allows_read_module(explicit_mod) {
                        return Err(format!(
                            "Actor {actor_id} lacks read access to module '{explicit_mod}'"
                        ));
                    }
                }
                let (resolved_path, nodes) = resolve_file_nodes(graph, file);
                if nodes.is_empty() {
                    let inferred_lang = language
                        .as_deref()
                        .or_else(|| infer_file_language(&resolved_path));
                    let target_module = match inferred_lang {
                        Some(lang)
                            if lang != "asset"
                                && !lang.starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX) =>
                        {
                            module
                                .clone()
                                .unwrap_or_else(|| infer_module_name(&resolved_path, lang))
                        }
                        _ => "__assets__".to_string(),
                    };
                    if !policy.allows_read_module(&target_module) {
                        return Err(format!(
                            "Actor {actor_id} lacks read access to module '{target_module}'"
                        ));
                    }
                } else {
                    for node in nodes {
                        check_node_edit_policy(node, policy, actor_id)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Fail-closed post-check verifying that every mutated or newly added node in `ops` stays
/// within the caller's read-module and confidentiality scopes across both `bind_graph` and `live_graph`.
pub(super) fn postcheck_ops_policy(
    bind_graph: &SemanticGraph,
    live_graph: &SemanticGraph,
    ops: &[GraphOp],
    policy: &CapabilityPolicy,
    actor_id: &str,
) -> Result<(), String> {
    for op in ops {
        if let GraphOp::AddNode { node } = op {
            check_node_edit_policy(node, policy, actor_id)?;
        } else {
            let tid = op.target_node_id();
            if let Some(node) = bind_graph.get_node(tid) {
                check_node_edit_policy(node, policy, actor_id)?;
            }
            if let Some(node) = live_graph.get_node(tid) {
                check_node_edit_policy(node, policy, actor_id)?;
            }
        }
    }
    Ok(())
}

fn frontier_ordinal(frontier: &str) -> Option<u64> {
    frontier.strip_prefix('F')?.parse::<u64>().ok()
}

/// Select the effective base Frontier for a single edit or atomic `changes` batch.
///
/// Honors explicit `baseFrontier`; otherwise inspects tracked reads across every targeted node
/// and returns their shared read frontier (or the latest read frontier if targets were read at
/// distinct frontiers), falling back to the active Frontier when untracked.
pub(super) fn resolve_batch_base_frontier(
    repo: &KetRepo,
    specs: &[ChangeSpec],
    actor_reads: &BTreeMap<NodeId, FrontierId>,
    explicit_base: Option<&str>,
) -> FrontierId {
    if let Some(explicit) = explicit_base.map(str::trim).filter(|s| !s.is_empty()) {
        return explicit.to_string();
    }
    let targeted_ids = collect_targeted_base_node_ids(&repo.graph, specs);
    let mut frontiers: BTreeSet<&str> = BTreeSet::new();
    for nid in &targeted_ids {
        if let Some(f) = actor_reads.get(nid) {
            frontiers.insert(f.as_str());
        }
    }
    if frontiers.is_empty() {
        return repo.frontier_id();
    }
    if frontiers.len() == 1 {
        return (*frontiers.iter().next().unwrap()).to_string();
    }
    frontiers
        .into_iter()
        .max_by(|a, b| {
            frontier_ordinal(a)
                .cmp(&frontier_ordinal(b))
                .then_with(|| a.cmp(b))
        })
        .map_or_else(|| repo.frontier_id(), String::from)
}
