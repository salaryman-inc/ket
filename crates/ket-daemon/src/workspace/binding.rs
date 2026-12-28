//! Minimal, frontier-validated binding context construction for local agent signing.

use ket_core::{
    extract_contract_refs, extract_node_refs, extract_span_refs, extract_template_refs, Assumption,
    BindingContext, BindingContextCacheHint, BindingSymbolStub, Contract, GraphOp, NodeId, NodeKind,
    SemanticGraph, SuperpositionVariant, SymbolSpanRef, BINDING_CONTEXT_VERSION,
};
use ket_lang::BoundSymbol;
use serde_json::Value;
use std::collections::BTreeSet;

fn parse_binding_context_version(args: &Value) -> Result<u32, String> {
    let Some(raw) = args.get("bindingContextVersion").filter(|v| !v.is_null()) else {
        return Ok(BINDING_CONTEXT_VERSION);
    };
    let version = raw
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "Invalid bindingContextVersion: expected a positive integer".to_string())?;
    if version != BINDING_CONTEXT_VERSION {
        return Err(format!(
            "Unsupported bindingContextVersion {version}: supported version is {BINDING_CONTEXT_VERSION}"
        ));
    }
    Ok(version)
}

fn python_import_modules(code: &str) -> Vec<String> {
    let mut modules = Vec::new();
    for line in code.lines() {
        let trimmed = line.trim();
        let spec = if let Some(rest) = trimmed.strip_prefix("from ") {
            rest.split_once(" import ").map(|(s, _)| s.trim())
        } else {
            trimmed.strip_prefix("import ").map(str::trim)
        };
        if let Some(spec) = spec {
            let norm = spec.trim_start_matches('.').replace('.', "__");
            if !norm.is_empty() {
                modules.push(norm);
            }
        }
    }
    modules
}

fn collect_symbol_and_edge_stubs(
    graph: &SemanticGraph,
    body: &str,
    spans: Option<&[SymbolSpanRef]>,
    span_indexed: bool,
    contract: Option<&Contract>,
    edges: &[ket_core::Edge],
    stub_ids: &mut BTreeSet<NodeId>,
) {
    let body_refs = if let Some(s) = spans {
        if span_indexed || !s.is_empty() {
            extract_span_refs(s)
        } else {
            extract_template_refs(body)
        }
    } else if span_indexed {
        Vec::new()
    } else {
        extract_template_refs(body)
    };
    for ref_id in body_refs {
        if graph.get_node(&ref_id).is_some() {
            stub_ids.insert(ref_id);
        }
    }
    if let Some(c) = contract {
        for ref_id in extract_contract_refs(c, span_indexed) {
            if graph.get_node(&ref_id).is_some() {
                stub_ids.insert(ref_id);
            }
        }
    }
    for edge in edges {
        if !edge.to.starts_with("effect:") && graph.get_node(&edge.to).is_some() {
            stub_ids.insert(edge.to.clone());
        }
    }
}

/// Collect symbol stub IDs referenced by a [`SuperpositionVariant`] so local `AgentSigner`
/// verification can render the variant body offline for `take` and `baseVariant` + `edits`.
pub(super) fn collect_variant_stub_ids(
    graph: &SemanticGraph,
    variant: &SuperpositionVariant,
    base_span_indexed: bool,
) -> BTreeSet<NodeId> {
    let mut stub_ids = BTreeSet::new();
    let span_indexed = variant.symbol_spans.is_some() || base_span_indexed;
    collect_symbol_and_edge_stubs(
        graph,
        &variant.body,
        variant.symbol_spans.as_deref(),
        span_indexed,
        Some(&variant.contract),
        &variant.edges,
        &mut stub_ids,
    );
    stub_ids
}

/// Build a versioned, minimal binding context for a prepared patch and omit entries
/// that the client already holds for the exact `(workspaceId, frontier, frontierRoot)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_binding_context(
    graph: &SemanticGraph,
    workspace_id: &str,
    frontier: &str,
    target_node_ids: &BTreeSet<NodeId>,
    ops: &[GraphOp],
    assumes: &[Assumption],
    bound_symbols: &[BoundSymbol],
    codes: &[String],
    args: &Value,
) -> Result<BindingContext, String> {
    build_binding_context_with_extra_stubs(
        graph,
        workspace_id,
        frontier,
        target_node_ids,
        ops,
        assumes,
        bound_symbols,
        codes,
        args,
        None,
    )
}

/// Build a versioned, minimal binding context while also ensuring `extra_stub_ids` (such as
/// symbols referenced by a superposition variant being rendered client-side) are included.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_binding_context_with_extra_stubs(
    graph: &SemanticGraph,
    workspace_id: &str,
    frontier: &str,
    target_node_ids: &BTreeSet<NodeId>,
    ops: &[GraphOp],
    assumes: &[Assumption],
    bound_symbols: &[BoundSymbol],
    codes: &[String],
    args: &Value,
    extra_stub_ids: Option<&BTreeSet<NodeId>>,
) -> Result<BindingContext, String> {
    let version = parse_binding_context_version(args)?;
    let frontier_root = graph.merkle_root_hex();
    let mut target_ids: BTreeSet<NodeId> = BTreeSet::new();
    let mut stub_ids: BTreeSet<NodeId> = BTreeSet::new();

    if let Some(extra) = extra_stub_ids {
        for id in extra {
            if graph.get_node(id).is_some() {
                stub_ids.insert(id.clone());
            }
        }
    }

    for tid in target_node_ids {
        if graph.get_node(tid).is_some() {
            target_ids.insert(tid.clone());
        }
    }

    for op in ops {
        match op {
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
                new_symbol_spans,
                ..
            } => {
                if graph.get_node(node_id).is_some() {
                    target_ids.insert(node_id.clone());
                }
                collect_symbol_and_edge_stubs(
                    graph,
                    new_body,
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                    None,
                    new_edges,
                    &mut stub_ids,
                );
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_edges,
                new_symbol_spans,
                ..
            } => {
                if let Some(node) = graph.get_node(node_id) {
                    if node.kind.is_polyglot_resource() {
                        stub_ids.insert(node_id.clone());
                    } else {
                        target_ids.insert(node_id.clone());
                    }
                }
                collect_symbol_and_edge_stubs(
                    graph,
                    new_body,
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                    Some(new_contract),
                    new_edges,
                    &mut stub_ids,
                );
            }
            GraphOp::RenameSymbol { node_id, .. } => {
                if let Some(node) = graph.get_node(node_id) {
                    if node.kind.is_polyglot_resource() {
                        stub_ids.insert(node_id.clone());
                    } else {
                        target_ids.insert(node_id.clone());
                    }
                }
            }
            GraphOp::ResolveSuperposition {
                node_id,
                unified_contract,
                unified_body,
                unified_edges,
                unified_symbol_spans,
                ..
            } => {
                if graph.get_node(node_id).is_some() {
                    target_ids.insert(node_id.clone());
                }
                collect_symbol_and_edge_stubs(
                    graph,
                    unified_body,
                    unified_symbol_spans.as_deref(),
                    unified_symbol_spans.is_some(),
                    Some(unified_contract),
                    unified_edges,
                    &mut stub_ids,
                );
            }
            GraphOp::SetProjection { node_id, .. }
            | GraphOp::MoveNode { node_id, .. }
            | GraphOp::RemoveNode { node_id } => {
                if graph.get_node(node_id).is_some() {
                    target_ids.insert(node_id.clone());
                }
            }
            GraphOp::AddNode { node } => {
                if node.kind != NodeKind::Asset {
                    if let Some(sibling) = graph
                        .get_nodes_by_module(&node.module)
                        .into_iter()
                        .find(|n| n.language == node.language)
                    {
                        stub_ids.insert(sibling.id.clone());
                    }
                }
                collect_symbol_and_edge_stubs(
                    graph,
                    &node.body,
                    Some(&node.symbol_spans),
                    node.is_span_indexed(),
                    Some(&node.contract),
                    &node.edges,
                    &mut stub_ids,
                );
                if node.language == "py" {
                    for code in codes {
                        for norm in python_import_modules(code) {
                            if let Some(first) = graph.get_nodes_by_module(&norm).into_iter().next() {
                                stub_ids.insert(first.id.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    for bound in bound_symbols {
        if graph.get_node(&bound.resolved_node_id).is_some() {
            stub_ids.insert(bound.resolved_node_id.clone());
        }
    }
    for assumption in assumes {
        match assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                if graph.get_node(node_id).is_some() {
                    stub_ids.insert(node_id.clone());
                }
            }
            Assumption::Query { .. } => {}
        }
    }

    for tid in &target_ids {
        if let Some(node) = graph.get_node(tid) {
            for ref_id in extract_contract_refs(&node.contract, node.is_span_indexed()) {
                if graph.get_node(&ref_id).is_some() {
                    stub_ids.insert(ref_id);
                }
            }
            for ref_id in extract_node_refs(node) {
                if graph.get_node(&ref_id).is_some() {
                    stub_ids.insert(ref_id);
                }
            }
            for edge in &node.edges {
                if !edge.to.starts_with("effect:") && graph.get_node(&edge.to).is_some() {
                    stub_ids.insert(edge.to.clone());
                }
            }
        }
    }

    stub_ids.retain(|id| !target_ids.contains(id));

    let cache_hint = args
        .get("bindingContextCache")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value::<BindingContextCacheHint>(v.clone()).ok())
        .filter(|hint| {
            hint.version == version
                && hint.frontier == frontier
                && hint.frontier_root == frontier_root
                && hint
                    .workspace_id
                    .as_deref()
                    .is_none_or(|id| id == workspace_id)
        });
    let cached_full: BTreeSet<&str> = cache_hint
        .as_ref()
        .map_or_default(|hint| hint.full_node_ids.iter().map(String::as_str).collect());
    let cached_stubs: BTreeSet<&str> = cache_hint
        .as_ref()
        .map_or_default(|hint| hint.stub_node_ids.iter().map(String::as_str).collect());

    let mut targets = Vec::new();
    let mut omitted_target_ids = Vec::new();
    for id in target_ids {
        if cached_full.contains(id.as_str()) {
            omitted_target_ids.push(id);
        } else if let Some(node) = graph.get_node(&id) {
            targets.push(node.clone());
        }
    }

    let mut stubs = Vec::new();
    let mut omitted_stub_ids = Vec::new();
    for id in stub_ids {
        if cached_full.contains(id.as_str()) || cached_stubs.contains(id.as_str()) {
            omitted_stub_ids.push(id);
        } else if let Some(node) = graph.get_node(&id) {
            stubs.push(BindingSymbolStub::from_node(node));
        }
    }

    Ok(BindingContext {
        version,
        frontier: frontier.to_owned(),
        frontier_root,
        targets,
        stubs,
        omitted_target_ids,
        omitted_stub_ids,
    })
}
