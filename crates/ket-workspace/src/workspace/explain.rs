//! Real semantic decision provenance (`--explain` / MCP `explain`) and verbose operational
//! diagnostics (`-v`, `-vv` / MCP `verbose`, `verbosity`, `diagnostics`) builders (`#428`).
//!
//! All builders enforce live actor read capabilities, redact restricted dependencies, host paths,
//! secrets, and foreign identities, and mark explicit uncertainties rather than inventing causes.

use super::candidate::{CandidateFingerprint, LensCheckOptions};
use super::check::{OnDemandScope, OnDemandWitnessSelection};
use super::lens::{
    CausalConflictDetail, LensCheckReport, LensLandReport, LensLandStatus,
    StructuralConflictDetail, SuperpositionDetail,
};
use super::read::{classify_node_read_access, NodeReadAccess};
use ket_core::{
    evidence_reason_is_uncertain, AffectedNodeProvenance, CacheDiagnosticsSummary, CausalConflict,
    CausalPatch, ConflictScopeItem, DecisionExplanation, DecisionOutcome, DecisionUncertainty,
    DiagnosticOptions, EvidenceExplanation, ExecutionTimings, ExplainedNode,
    GraphOp, KetRepo, NodeId, PhaseTimings, RedactionRegistry, ResourceConstraintsExplanation,
    SemanticGraph, SemanticNode, StructuralConflict, SuperpositionNode, TestSelectionProvenance,
    TestSelectionReason, TestSelectionStatus, VerificationEvidenceSummary, VerificationResult,
    VerboseDiagnostics, Witness, WorkspaceDiagnosticsState, MAX_EXPLAIN_AFFECTED_NODES,
    MAX_EXPLAIN_CHANGED_NODES, MAX_EXPLAIN_CONFLICTS, MAX_EXPLAIN_EVIDENCE_DECISIONS,
    MAX_EXPLAIN_PATHS_PER_TEST, MAX_EXPLAIN_PATH_HOPS, MAX_EXPLAIN_TEST_SELECTIONS,
    REDACTED_IDENTITY_MARKER, REDACTED_RESTRICTED_DEPENDENCY_MARKER,
};
use ket_crypto::CapabilityPolicy;
use ket_lang::suites::discover_suite_infos;
use ket_lang::surgical::effective_file_path;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Returns `true` when `policy` restricts read modules, node access, or confidentiality.
pub(crate) fn policy_has_read_restrictions(policy: Option<&CapabilityPolicy>) -> bool {
    let Some(p) = policy else {
        return false;
    };
    !p.allowed_read_modules.iter().any(|m| m == "*")
        || !p.allowed_nodes.iter().any(|n| n == "*")
        || p.allowed_secret_scopes.is_empty()
}

/// Returns `true` when `node` may be disclosed in provenance and diagnostics for `policy`.
pub(crate) fn is_node_visible_for_explain(
    node: &SemanticNode,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    if node.is_opaque_scope() || node.is_confidential() {
        return false;
    }
    classify_node_read_access(node, policy) != NodeReadAccess::Denied
}

/// Build an effective redaction registry combining `base` with all restricted node identifiers
/// and file paths in `graph` that `policy` forbids reading.
pub(crate) fn build_scoped_redaction_registry(
    base: &RedactionRegistry,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> RedactionRegistry {
    let mut reg = base.clone();
    reg.register_graph_opaque_nodes(graph);
    let Some(p) = policy else {
        return reg;
    };
    if p.allowed_read_modules.iter().any(|m| m == "*") {
        return reg;
    }
    for node in graph.nodes.values() {
        if classify_node_read_access(node, Some(p)) == NodeReadAccess::Denied {
            reg.register_opaque_identifier(&node.id);
            let qual = format!("{}::{}", node.module, node.name);
            if qual.len() >= 4 {
                reg.register_opaque_identifier(qual);
            }
            if let Some(fp) = effective_file_path(node) {
                if fp.len() >= 4 {
                    reg.register_opaque_identifier(fp);
                }
            }
        }
    }
    reg
}

const fn graph_op_kind_label(op: &GraphOp) -> &'static str {
    match op {
        GraphOp::AddNode { .. } => "add_node",
        GraphOp::RemoveNode { .. } => "remove_node",
        GraphOp::MutateBody { .. } => "mutate_body",
        GraphOp::ChangeContract { .. } => "change_contract",
        GraphOp::RenameSymbol { .. } => "rename_symbol",
        GraphOp::MoveNode { .. } => "move_node",
        GraphOp::SetProjection { .. } => "set_projection",
        GraphOp::ResolveSuperposition { .. } => "resolve_superposition",
    }
}

fn visible_symbol_label(
    graph: &SemanticGraph,
    fallback_graph: Option<&SemanticGraph>,
    node_id: &str,
    policy: Option<&CapabilityPolicy>,
) -> Option<String> {
    let node = graph
        .get_node(node_id)
        .or_else(|| fallback_graph.and_then(|g| g.get_node(node_id)))?;
    if !is_node_visible_for_explain(node, policy) {
        return None;
    }
    Some(format!("{}::{}", node.module, node.name))
}

fn render_scoped_path(
    graph: &SemanticGraph,
    fallback_graph: Option<&SemanticGraph>,
    raw_path: &[NodeId],
    policy: Option<&CapabilityPolicy>,
) -> (Vec<String>, bool) {
    let mut rendered = Vec::with_capacity(raw_path.len().min(MAX_EXPLAIN_PATH_HOPS));
    let mut redacted_any = false;
    for nid in raw_path.iter().take(MAX_EXPLAIN_PATH_HOPS) {
        if let Some(sym) = visible_symbol_label(graph, fallback_graph, nid, policy) {
            rendered.push(sym);
        } else {
            redacted_any = true;
            if rendered.last().map(String::as_str)
                != Some(REDACTED_RESTRICTED_DEPENDENCY_MARKER)
            {
                rendered.push(REDACTED_RESTRICTED_DEPENDENCY_MARKER.to_owned());
            }
        }
    }
    (rendered, redacted_any)
}

fn populate_changed_and_affected_nodes(
    exp: &mut DecisionExplanation,
    base_graph: &SemanticGraph,
    candidate_graph: &SemanticGraph,
    patches: &[CausalPatch],
    actor_policy: Option<&CapabilityPolicy>,
) -> (BTreeSet<NodeId>, BTreeMap<NodeId, Vec<NodeId>>) {
    let mut changed_kinds: BTreeMap<NodeId, &'static str> = BTreeMap::new();
    for patch in patches {
        for op in &patch.mutates {
            changed_kinds
                .entry(op.target_node_id().to_owned())
                .or_insert_with(|| graph_op_kind_label(op));
        }
    }
    let changed_ids: BTreeSet<NodeId> = changed_kinds.keys().cloned().collect();
    let mut saw_restricted = false;

    for (nid, kind) in &changed_kinds {
        let node = candidate_graph
            .get_node(nid)
            .or_else(|| base_graph.get_node(nid));
        let Some(node) = node else {
            continue;
        };
        if !is_node_visible_for_explain(node, actor_policy) {
            saw_restricted = true;
            continue;
        }
        if exp.changed_nodes.len() < MAX_EXPLAIN_CHANGED_NODES {
            exp.changed_nodes.push(ExplainedNode {
                node_id: node.id.clone(),
                symbol: format!("{}::{}", node.module, node.name),
                module: node.module.to_string(),
                file_path: effective_file_path(node),
                change_kind: (*kind).to_owned(),
            });
        } else {
            exp.omitted_changed_nodes = exp.omitted_changed_nodes.saturating_add(1);
        }
    }

    let mut cone_paths = if changed_ids.is_empty() {
        BTreeMap::new()
    } else {
        candidate_graph.dirty_cone_with_paths(&changed_ids, MAX_EXPLAIN_PATH_HOPS)
    };
    if !changed_ids.is_empty() {
        for (nid, path) in base_graph.dirty_cone_with_paths(&changed_ids, MAX_EXPLAIN_PATH_HOPS) {
            cone_paths.entry(nid).or_insert(path);
        }
    }

    for (nid, raw_path) in &cone_paths {
        if changed_ids.contains(nid) {
            continue;
        }
        let Some(node) = candidate_graph
            .get_node(nid)
            .or_else(|| base_graph.get_node(nid))
        else {
            continue;
        };
        if !is_node_visible_for_explain(node, actor_policy) {
            saw_restricted = true;
            continue;
        }
        let (via_path, hop_redacted) =
            render_scoped_path(candidate_graph, Some(base_graph), raw_path, actor_policy);
        if hop_redacted {
            saw_restricted = true;
        }
        let seed_id = raw_path.first().map_or(nid.as_str(), String::as_str);
        let (caused_by_node_id, caused_by_symbol) = if let Some(sym) =
            visible_symbol_label(candidate_graph, Some(base_graph), seed_id, actor_policy)
        {
            (seed_id.to_owned(), sym)
        } else {
            saw_restricted = true;
            (
                REDACTED_RESTRICTED_DEPENDENCY_MARKER.to_owned(),
                REDACTED_RESTRICTED_DEPENDENCY_MARKER.to_owned(),
            )
        };
        if exp.affected_nodes.len() < MAX_EXPLAIN_AFFECTED_NODES {
            exp.affected_nodes.push(AffectedNodeProvenance {
                node_id: node.id.clone(),
                symbol: format!("{}::{}", node.module, node.name),
                module: node.module.to_string(),
                file_path: effective_file_path(node),
                distance: raw_path.len().saturating_sub(1),
                caused_by_node_id,
                caused_by_symbol,
                via_path,
            });
        } else {
            exp.omitted_affected_nodes = exp.omitted_affected_nodes.saturating_add(1);
        }
    }

    if saw_restricted || policy_has_read_restrictions(actor_policy) {
        exp.restricted_scope_applied = true;
        if saw_restricted {
            exp.push_uncertainty(DecisionUncertainty {
                code: "restricted_dependency_boundary".to_owned(),
                scope: "dependency_graph".to_owned(),
                reason: "One or more nodes or dependency hops fall outside the caller's permitted read scope and were redacted.".to_owned(),
                impact: "Displayed changed/affected nodes and selection paths reflect only caller-visible symbols.".to_owned(),
            });
        }
    }

    (changed_ids, cone_paths)
}

#[allow(clippy::too_many_arguments)]
fn populate_test_selection_for_patches(
    exp: &mut DecisionExplanation,
    repo: &KetRepo,
    base_graph: &SemanticGraph,
    candidate_graph: &SemanticGraph,
    changed_ids: &BTreeSet<NodeId>,
    cone_paths: &BTreeMap<NodeId, Vec<NodeId>>,
    selected_witnesses: &[Witness],
    verification: Option<&VerificationResult>,
    actor_policy: Option<&CapabilityPolicy>,
) {
    let result_by_id: BTreeMap<&str, bool> = verification.map_or_default(|v| {
        v.witness_results
            .iter()
            .map(|w| (w.witness_id.as_str(), w.passed))
            .collect()
    });
    let evidence_by_id: BTreeMap<&str, &ket_core::EvidenceDecision> = verification
        .map_or_default(|v| {
            v.timings
                .evidence
                .decisions
                .iter()
                .map(|d| (d.check_id.as_str(), d))
                .collect()
        });

    let mut seen_witnesses: BTreeSet<String> = BTreeSet::new();
    let mut saw_restricted_hop = false;

    let derived_selected: Vec<Witness> = if selected_witnesses.is_empty() && !changed_ids.is_empty()
    {
        repo.select_affected_witnesses(candidate_graph, changed_ids)
            .witnesses
            .into_iter()
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let effective_selected: &[Witness] = if selected_witnesses.is_empty() {
        &derived_selected
    } else {
        selected_witnesses
    };

    for witness in effective_selected {
        if !witness.target_nodes.is_empty()
            && witness.target_nodes.iter().any(|tid| {
                candidate_graph
                    .get_node(tid)
                    .or_else(|| base_graph.get_node(tid))
                    .is_some_and(|n| !is_node_visible_for_explain(n, actor_policy))
            })
        {
            saw_restricted_hop = true;
            continue;
        }
        seen_witnesses.insert(witness.id.clone());
        let (reason, paths) = compute_witness_selection_reason(
            candidate_graph,
            Some(base_graph),
            changed_ids,
            cone_paths,
            witness,
            actor_policy,
            &mut saw_restricted_hop,
        );
        let ev = evidence_by_id.get(witness.id.as_str()).copied();
        let status = witness_status(result_by_id.get(witness.id.as_str()).copied(), ev);
        push_test_selection(
            exp,
            TestSelectionProvenance {
                witness_id: witness.id.clone(),
                kind: "registered_witness".to_owned(),
                status,
                reason,
                paths,
                evidence_outcome: ev.map(|d| d.outcome),
                evidence_reason: ev.map(|d| d.reason),
            },
        );
    }

    if let Ok(discovered_suites) = discover_suite_infos(candidate_graph) {
        for suite in discovered_suites {
            if seen_witnesses.contains(&suite.witness.id) {
                continue;
            }
            if candidate_graph
                .get_node(&suite.node_id)
                .is_some_and(|n| !is_node_visible_for_explain(n, actor_policy))
            {
                continue;
            }
            let executed = result_by_id.contains_key(suite.witness.id.as_str());
            let touches_cone = changed_ids.contains(&suite.node_id)
                || cone_paths.contains_key(&suite.node_id)
                || suite
                    .witness
                    .target_nodes
                    .iter()
                    .any(|tid| cone_paths.contains_key(tid));
            if !executed && !touches_cone {
                continue;
            }
            seen_witnesses.insert(suite.witness.id.clone());
            let (reason, mut paths) = compute_witness_selection_reason(
                candidate_graph,
                Some(base_graph),
                changed_ids,
                cone_paths,
                &suite.witness,
                actor_policy,
                &mut saw_restricted_hop,
            );
            if paths.is_empty() {
                if let Some(raw_path) = cone_paths.get(&suite.node_id) {
                    let (mut rendered, red) = render_scoped_path(
                        candidate_graph,
                        Some(base_graph),
                        raw_path,
                        actor_policy,
                    );
                    saw_restricted_hop |= red;
                    rendered.push(suite.witness.id.clone());
                    paths.push(rendered);
                }
            }
            let ev = evidence_by_id.get(suite.witness.id.as_str()).copied();
            let status = if executed {
                witness_status(result_by_id.get(suite.witness.id.as_str()).copied(), ev)
            } else {
                TestSelectionStatus::Selected
            };
            push_test_selection(
                exp,
                TestSelectionProvenance {
                    witness_id: suite.witness.id,
                    kind: "project_test_suite".to_owned(),
                    status,
                    reason,
                    paths,
                    evidence_outcome: ev.map(|d| d.outcome),
                    evidence_reason: ev.map(|d| d.reason),
                },
            );
        }
    }

    if let Some(ver) = verification {
        for wr in &ver.witness_results {
            if seen_witnesses.contains(&wr.witness_id) {
                continue;
            }
            seen_witnesses.insert(wr.witness_id.clone());
            let ev = evidence_by_id.get(wr.witness_id.as_str()).copied();
            let kind = if wr.witness_id.starts_with("suite:") {
                "project_test_suite"
            } else if wr.witness_id.starts_with("probe:") {
                "behavioral_probe"
            } else {
                "registered_witness"
            };
            push_test_selection(
                exp,
                TestSelectionProvenance {
                    witness_id: wr.witness_id.clone(),
                    kind: kind.to_owned(),
                    status: witness_status(Some(wr.passed), ev),
                    reason: if changed_ids.is_empty() {
                        TestSelectionReason::GlobalWitness
                    } else {
                        TestSelectionReason::UncertainScope
                    },
                    paths: Vec::new(),
                    evidence_outcome: ev.map(|d| d.outcome),
                    evidence_reason: ev.map(|d| d.reason),
                },
            );
        }
    }

    if !changed_ids.is_empty() {
        let mut skipped_shown = 0usize;
        for w in &repo.registered_witnesses {
            if seen_witnesses.contains(&w.id) {
                continue;
            }
            if !w.target_nodes.is_empty()
                && w.target_nodes.iter().any(|tid| {
                    candidate_graph
                        .get_node(tid)
                        .or_else(|| base_graph.get_node(tid))
                        .is_some_and(|n| !is_node_visible_for_explain(n, actor_policy))
                })
            {
                continue;
            }
            if skipped_shown < 8 {
                push_test_selection(
                    exp,
                    TestSelectionProvenance {
                        witness_id: w.id.clone(),
                        kind: "registered_witness".to_owned(),
                        status: TestSelectionStatus::Skipped,
                        reason: TestSelectionReason::OutsideAffectedConeSkipped,
                        paths: Vec::new(),
                        evidence_outcome: None,
                        evidence_reason: None,
                    },
                );
                skipped_shown += 1;
            } else {
                exp.omitted_test_selections = exp.omitted_test_selections.saturating_add(1);
            }
        }
    } else if seen_witnesses.is_empty() {
        push_test_selection(
            exp,
            TestSelectionProvenance {
                witness_id: "witnesses".to_owned(),
                kind: "registered_witness".to_owned(),
                status: TestSelectionStatus::Skipped,
                reason: TestSelectionReason::NoChangedNodesSkipped,
                paths: Vec::new(),
                evidence_outcome: None,
                evidence_reason: None,
            },
        );
    }

    if saw_restricted_hop {
        exp.restricted_scope_applied = true;
        exp.push_uncertainty(DecisionUncertainty {
            code: "restricted_dependency_boundary".to_owned(),
            scope: "test_selection".to_owned(),
            reason: "Some witness targets or intermediate dependency hops are outside the caller's permitted read scope.".to_owned(),
            impact: "Restricted witnesses and hops are omitted or redacted from test selection paths.".to_owned(),
        });
    }
}

fn compute_witness_selection_reason(
    graph: &SemanticGraph,
    fallback_graph: Option<&SemanticGraph>,
    changed_ids: &BTreeSet<NodeId>,
    cone_paths: &BTreeMap<NodeId, Vec<NodeId>>,
    witness: &Witness,
    actor_policy: Option<&CapabilityPolicy>,
    saw_restricted_hop: &mut bool,
) -> (TestSelectionReason, Vec<Vec<String>>) {
    if witness.target_nodes.is_empty() {
        return (TestSelectionReason::GlobalWitness, Vec::new());
    }
    let mut direct_paths = Vec::new();
    let mut transitive_paths = Vec::new();
    for tid in &witness.target_nodes {
        if changed_ids.contains(tid) {
            if let Some(sym) = visible_symbol_label(graph, fallback_graph, tid, actor_policy) {
                direct_paths.push(vec![sym, witness.id.clone()]);
            } else {
                *saw_restricted_hop = true;
            }
        } else if let Some(raw_path) = cone_paths.get(tid) {
            let (mut rendered, red) = render_scoped_path(graph, fallback_graph, raw_path, actor_policy);
            *saw_restricted_hop |= red;
            rendered.push(witness.id.clone());
            transitive_paths.push(rendered);
        }
    }
    if !direct_paths.is_empty() {
        direct_paths.truncate(MAX_EXPLAIN_PATHS_PER_TEST);
        (TestSelectionReason::DirectTarget, direct_paths)
    } else if !transitive_paths.is_empty() {
        transitive_paths.truncate(MAX_EXPLAIN_PATHS_PER_TEST);
        (TestSelectionReason::ReverseDependencyPath, transitive_paths)
    } else {
        (TestSelectionReason::UncertainScope, Vec::new())
    }
}

fn witness_status(
    passed: Option<bool>,
    evidence: Option<&ket_core::EvidenceDecision>,
) -> TestSelectionStatus {
    if let Some(ev) = evidence {
        if ev.outcome == ket_core::EvidenceOutcome::Reused && !ev.actual_executed {
            return TestSelectionStatus::Reused;
        }
    }
    match passed {
        Some(true) => TestSelectionStatus::ExecutedPassed,
        Some(false) => TestSelectionStatus::ExecutedFailed,
        None => TestSelectionStatus::Selected,
    }
}

fn push_test_selection(exp: &mut DecisionExplanation, item: TestSelectionProvenance) {
    if exp.test_selection.len() < MAX_EXPLAIN_TEST_SELECTIONS {
        exp.test_selection.push(item);
    } else {
        exp.omitted_test_selections = exp.omitted_test_selections.saturating_add(1);
    }
}

fn attach_verification_evidence_and_resources(
    exp: &mut DecisionExplanation,
    verification: Option<&VerificationResult>,
    fresh: bool,
    fallback_evidence: Option<&VerificationEvidenceSummary>,
) {
    if let Some(ver) = verification {
        let ev_summary = &ver.timings.evidence;
        if !ev_summary.is_empty() || ver.timings.cache_hits > 0 || ver.timings.cache_misses > 0 || fresh {
            let ev_exp = EvidenceExplanation::from_summary(
                ev_summary,
                ver.timings.cache_hits,
                ver.timings.cache_misses,
                fresh,
            );
            for d in &ev_exp.decisions {
                if evidence_reason_is_uncertain(d.reason) {
                    let code = serde_json::to_value(d.reason)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "uncertain_evidence".to_owned());
                    exp.push_uncertainty(DecisionUncertainty {
                        code,
                        scope: d.check_id.clone(),
                        reason: d.explanation.clone(),
                        impact: "Verification was recomputed conservatively rather than reusing uncertain evidence.".to_owned(),
                    });
                }
            }
            exp.reuse_and_invalidation = Some(ev_exp);
        }

        let sandbox = ver
            .sandbox
            .as_ref()
            .or_else(|| ver.witness_results.iter().find_map(|w| w.sandbox.as_ref()));
        if let Some(sb) = sandbox {
            exp.resource_constraints = Some(ResourceConstraintsExplanation::from_sandbox(sb));
        }

        if !ver.type_errors.is_empty() {
            let known_symbols: Vec<&str> = exp
                .changed_nodes
                .iter()
                .map(|n| n.symbol.as_str())
                .chain(exp.affected_nodes.iter().map(|n| n.symbol.as_str()))
                .collect();
            let known_files: Vec<&str> = exp
                .changed_nodes
                .iter()
                .filter_map(|n| n.file_path.as_deref())
                .chain(exp.affected_nodes.iter().filter_map(|n| n.file_path.as_deref()))
                .collect();
            let any_unattributed = ver.type_errors.iter().any(|err| {
                !known_symbols.iter().any(|s| err.contains(s))
                    && !known_files.iter().any(|f| err.contains(f))
            });
            if any_unattributed {
                exp.push_uncertainty(DecisionUncertainty {
                    code: "unattributed_compiler_diagnostic".to_owned(),
                    scope: "typecheck".to_owned(),
                    reason: "One or more compiler diagnostics could not be mapped unambiguously to a specific changed or affected semantic node.".to_owned(),
                    impact: "Inspect the reported compiler diagnostic directly rather than assuming a single-node root cause.".to_owned(),
                });
            }
        }
    } else if let Some(ev_summary) = fallback_evidence {
        if !ev_summary.is_empty() || fresh {
            let ev_exp = EvidenceExplanation::from_summary(ev_summary, 0, 0, fresh);
            for d in &ev_exp.decisions {
                if evidence_reason_is_uncertain(d.reason) {
                    let code = serde_json::to_value(d.reason)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "uncertain_evidence".to_owned());
                    exp.push_uncertainty(DecisionUncertainty {
                        code,
                        scope: d.check_id.clone(),
                        reason: d.explanation.clone(),
                        impact: "Verification was recomputed conservatively rather than reusing uncertain evidence.".to_owned(),
                    });
                }
            }
            exp.reuse_and_invalidation = Some(ev_exp);
        }
    }
}

fn push_conflict(exp: &mut DecisionExplanation, item: ConflictScopeItem) {
    if exp.conflict_scope.len() < MAX_EXPLAIN_CONFLICTS {
        exp.conflict_scope.push(item);
    } else {
        exp.omitted_conflicts = exp.omitted_conflicts.saturating_add(1);
    }
}

fn maybe_redact_owner(
    owner: Option<&str>,
    caller_actor: Option<&str>,
    restricted_scope: bool,
) -> Option<String> {
    let owner = owner?;
    if restricted_scope && caller_actor.is_some_and(|actor| actor != owner) {
        Some(REDACTED_IDENTITY_MARKER.to_owned())
    } else {
        Some(owner.to_owned())
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_detail_conflicts(
    exp: &mut DecisionExplanation,
    prospective_sups: &[SuperpositionDetail],
    active_sups: &[SuperpositionDetail],
    prospective_causal: &[CausalConflictDetail],
    active_causal: &[CausalConflictDetail],
    structural: &[StructuralConflictDetail],
    caller_actor: Option<&str>,
    restricted_scope: bool,
) {
    for (kind, list) in [
        ("prospective_superposition", prospective_sups),
        ("superposition", active_sups),
    ] {
        for sup in list {
            let reason = sup
                .merge_reason
                .clone()
                .unwrap_or_else(|| format!("Concurrent edits to {} formed {} competing variants", sup.symbol, sup.variants.len()));
            push_conflict(
                exp,
                ConflictScopeItem {
                    kind: kind.to_owned(),
                    node_id: Some(sup.node_id.clone()),
                    symbol: Some(sup.symbol.clone()),
                    file_path: sup.file_path.clone(),
                    reason,
                    caused_by_patches: sup.variants.iter().map(|v| v.patch_id.clone()).collect(),
                    variant_count: Some(sup.variants.len()),
                    resolution_owner: maybe_redact_owner(
                        sup.resolution.as_ref().map(|r| r.owner_actor_id.as_str()),
                        caller_actor,
                        restricted_scope,
                    ),
                    escalated: sup.resolution.as_ref().map(|r| r.escalated),
                    assumption_source: None,
                },
            );
            let target = sup.file_path.as_deref().unwrap_or(&sup.symbol);
            exp.push_remediation(format!(
                "Inspect competing variants with `ket diff {target}` and resolve with `ket resolve {target} --from-lens` or `--take <N>`."
            ));
        }
    }
    for (kind, list) in [
        ("prospective_causal_conflict", prospective_causal),
        ("causal_conflict", active_causal),
    ] {
        for cc in list {
            push_conflict(
                exp,
                ConflictScopeItem {
                    kind: kind.to_owned(),
                    node_id: cc.node_id.clone(),
                    symbol: cc.symbol.clone(),
                    file_path: None,
                    reason: cc.reason.clone(),
                    caused_by_patches: cc.caused_by_patch_ids.clone(),
                    variant_count: None,
                    resolution_owner: None,
                    escalated: None,
                    assumption_source: cc.source.clone(),
                },
            );
            exp.push_remediation(
                "Run `ket sync` to pull updated contracts, update affected callers, then re-run `ket check`."
                    .to_owned(),
            );
        }
    }
    for sc in structural {
        push_conflict(
            exp,
            ConflictScopeItem {
                kind: "structural_conflict".to_owned(),
                node_id: Some(sc.node_id.clone()),
                symbol: sc.symbol.clone(),
                file_path: None,
                reason: sc.reason.clone(),
                caused_by_patches: sc.patch_ids.clone(),
                variant_count: None,
                resolution_owner: None,
                escalated: None,
                assumption_source: None,
            },
        );
        exp.push_remediation(
            "Run `ket sync` to reconcile structural changes before retrying `ket check` or `ket land`."
                .to_owned(),
        );
    }
}

fn attach_core_conflicts(
    exp: &mut DecisionExplanation,
    graph: &SemanticGraph,
    superpositions: &[SuperpositionNode],
    causal_conflicts: &[CausalConflict],
    structural_conflicts: &[StructuralConflict],
    actor_policy: Option<&CapabilityPolicy>,
    caller_actor: Option<&str>,
) {
    let restricted = policy_has_read_restrictions(actor_policy);
    for sup in superpositions {
        if !is_node_visible_for_explain(&sup.base, actor_policy) {
            exp.restricted_scope_applied = true;
            continue;
        }
        let symbol = format!("{}::{}", sup.base.module, sup.base.name);
        let owner = sup.resolution.as_ref().map(|r| r.owner_actor_id.as_str());
        let escalated = sup.resolution.as_ref().map(|r| r.escalated);
        push_conflict(
            exp,
            ConflictScopeItem {
                kind: "superposition".to_owned(),
                node_id: Some(sup.node_id.clone()),
                symbol: Some(symbol.clone()),
                file_path: effective_file_path(&sup.base),
                reason: format!(
                    "Concurrent edits to {symbol} produced {} competing variants",
                    sup.variants.len()
                ),
                caused_by_patches: sup.variants.iter().map(|v| v.patch_id.clone()).collect(),
                variant_count: Some(sup.variants.len()),
                resolution_owner: maybe_redact_owner(owner, caller_actor, restricted),
                escalated,
                assumption_source: None,
            },
        );
        exp.push_remediation(format!(
            "Inspect competing variants and call `ket_resolve` (or `ket resolve {symbol} --take <N>`) with a rationale."
        ));
    }
    for cc in causal_conflicts {
        let target_node = match &cc.assumption {
            ket_core::Assumption::Contract { node_id, .. }
            | ket_core::Assumption::BehaviorTag { node_id, .. } => graph.get_node(node_id),
            ket_core::Assumption::Query { .. } => None,
        };
        if target_node.is_some_and(|n| !is_node_visible_for_explain(n, actor_policy)) {
            exp.restricted_scope_applied = true;
            continue;
        }
        let (node_id, symbol, file_path) = match target_node {
            Some(n) => (
                Some(n.id.clone()),
                Some(format!("{}::{}", n.module, n.name)),
                effective_file_path(n),
            ),
            None => (None, None, None),
        };
        push_conflict(
            exp,
            ConflictScopeItem {
                kind: "causal_conflict".to_owned(),
                node_id,
                symbol,
                file_path,
                reason: cc.reason.clone(),
                caused_by_patches: cc.caused_by_patch_ids.clone(),
                variant_count: None,
                resolution_owner: None,
                escalated: None,
                assumption_source: Some("assumption".to_owned()),
            },
        );
        exp.push_remediation(
            "Re-read the updated contracts at the current Frontier (`ket_read` / `ket sync`) before re-submitting."
                .to_owned(),
        );
    }
    for sc in structural_conflicts {
        let target_node = graph.get_node(&sc.node_id);
        if target_node.is_some_and(|n| !is_node_visible_for_explain(n, actor_policy)) {
            exp.restricted_scope_applied = true;
            continue;
        }
        push_conflict(
            exp,
            ConflictScopeItem {
                kind: "structural_conflict".to_owned(),
                node_id: Some(sc.node_id.clone()),
                symbol: target_node.map(|n| format!("{}::{}", n.module, n.name)),
                file_path: target_node.and_then(effective_file_path),
                reason: sc.reason.clone(),
                caused_by_patches: sc.patch_ids.clone(),
                variant_count: None,
                resolution_owner: None,
                escalated: None,
                assumption_source: None,
            },
        );
        exp.push_remediation(
            "Reconcile conflicting structural mutations against the latest Frontier before retrying."
                .to_owned(),
        );
    }
}

/// Build [`VerboseDiagnostics`] from verification timings and workspace metadata when requested.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_verbose_diagnostics(
    operation: &str,
    options: DiagnosticOptions,
    execution_mode: &str,
    total_ms: f64,
    verification: Option<&VerificationResult>,
    fallback_evidence: Option<&VerificationEvidenceSummary>,
    fresh: bool,
    workspace_state: Option<WorkspaceDiagnosticsState>,
    phase_timings: Option<&PhaseTimings>,
    backend_notes: Vec<String>,
    redaction: &RedactionRegistry,
) -> Option<VerboseDiagnostics> {
    if !options.wants_verbose() {
        return None;
    }
    let mut diag = VerboseDiagnostics::new(operation, options, execution_mode);
    diag.backend_notes = backend_notes;
    diag.timings = ExecutionTimings {
        total_ms,
        discovery_ms: None,
        prepare_ms: phase_timings.map(|p| p.preparation_us / 1000.0),
        projection_ms: verification.map(|v| v.timings.projection_ms),
        typecheck_ms: verification.map(|v| v.timings.typecheck_ms),
        witnesses_ms: verification.map(|v| v.timings.witnesses_ms),
        verification_total_ms: verification.map(|v| v.timings.total_ms),
        solve_ms: None,
        transport_ms: phase_timings
            .filter(|p| p.transport_us > 0.0)
            .map(|p| p.transport_us / 1000.0),
        runner_breakdown: verification.and_then(|v| v.timings.runner_breakdown.clone()),
    };
    if let Some(ver) = verification {
        let ev = &ver.timings.evidence;
        diag.cache_summary = Some(CacheDiagnosticsSummary {
            hits: ver.timings.cache_hits,
            misses: ver.timings.cache_misses,
            checks_executed: ev.checks_executed,
            checks_reused: ev.checks_reused,
            checks_bypassed: ev.checks_bypassed,
            tampered_or_corrupt_rejected: ev.tampered_or_corrupt_rejected,
            fresh_bypass: fresh,
        });
    } else if let Some(ev) = fallback_evidence {
        diag.cache_summary = Some(CacheDiagnosticsSummary {
            hits: 0,
            misses: 0,
            checks_executed: ev.checks_executed,
            checks_reused: ev.checks_reused,
            checks_bypassed: ev.checks_bypassed,
            tampered_or_corrupt_rejected: ev.tampered_or_corrupt_rejected,
            fresh_bypass: fresh,
        });
    }
    if let Some(ref mut deep) = diag.deep {
        if let Some(ver) = verification {
            deep.sandbox = ver
                .sandbox
                .clone()
                .or_else(|| ver.witness_results.iter().find_map(|w| w.sandbox.clone()));
            let ev = &ver.timings.evidence;
            deep.evidence_decisions = ev
                .decisions
                .iter()
                .take(MAX_EXPLAIN_EVIDENCE_DECISIONS)
                .cloned()
                .collect();
            deep.omitted_evidence_decisions = ev
                .omitted_decisions
                .saturating_add(ev.decisions.len().saturating_sub(deep.evidence_decisions.len()));
        } else if let Some(ev) = fallback_evidence {
            deep.evidence_decisions = ev
                .decisions
                .iter()
                .take(MAX_EXPLAIN_EVIDENCE_DECISIONS)
                .cloned()
                .collect();
            deep.omitted_evidence_decisions = ev
                .omitted_decisions
                .saturating_add(ev.decisions.len().saturating_sub(deep.evidence_decisions.len()));
        }
        deep.workspace_state = workspace_state;
        deep.phase_timings = phase_timings.copied();
        deep.redaction_applied = true;
    }
    diag.redact(redaction);
    Some(diag)
}

/// Attach optional `explanation` and `diagnostics` to a [`LensCheckReport`] when requested.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_lens_check_diagnostics(
    report: &mut LensCheckReport,
    options: DiagnosticOptions,
    execution_mode: &str,
    total_ms: f64,
    repo: &KetRepo,
    base_graph: &SemanticGraph,
    candidate_graph: &SemanticGraph,
    patches: &[CausalPatch],
    selected_witnesses: &[Witness],
    actor_policy: Option<&CapabilityPolicy>,
    caller_actor: Option<&str>,
    target_track: Option<&str>,
    redaction: &RedactionRegistry,
) {
    if options.is_disabled() {
        return;
    }
    let scoped_redaction = build_scoped_redaction_registry(redaction, candidate_graph, actor_policy);
    let restricted = policy_has_read_restrictions(actor_policy);

    if options.wants_explain() {
        let outcome = if report.policy_denial.is_some() {
            DecisionOutcome::BlockedPolicy
        } else if report.status.as_deref() == Some("deps_changed") {
            DecisionOutcome::BlockedMissingDependency
        } else if report.has_conflicts() {
            DecisionOutcome::BlockedConflict
        } else if !report.ok {
            DecisionOutcome::BlockedVerification
        } else if report.verification.timings.evidence.checks_reused > 0
            && report.verification.timings.evidence.checks_executed == 0
        {
            DecisionOutcome::Reused
        } else {
            DecisionOutcome::Verified
        };
        let summary = build_lens_check_summary(report, outcome);
        let mut exp = DecisionExplanation::new("check", outcome, summary);
        let (changed_ids, cone_paths) = populate_changed_and_affected_nodes(
            &mut exp,
            base_graph,
            candidate_graph,
            patches,
            actor_policy,
        );
        if report.policy_denial.is_none() {
            populate_test_selection_for_patches(
                &mut exp,
                repo,
                base_graph,
                candidate_graph,
                &changed_ids,
                &cone_paths,
                selected_witnesses,
                Some(&report.verification),
                actor_policy,
            );
            attach_verification_evidence_and_resources(
                &mut exp,
                Some(&report.verification),
                report.fresh,
                None,
            );
        } else if let Some(ref denial) = report.policy_denial {
            push_conflict(
                &mut exp,
                ConflictScopeItem {
                    kind: "policy_denial".to_owned(),
                    node_id: None,
                    symbol: None,
                    file_path: None,
                    reason: denial.clone(),
                    caused_by_patches: Vec::new(),
                    variant_count: None,
                    resolution_owner: None,
                    escalated: None,
                    assumption_source: None,
                },
            );
            exp.push_uncertainty(DecisionUncertainty {
                code: "verification_not_run".to_owned(),
                scope: "check".to_owned(),
                reason: "Verification did not execute because authority or policy preflight denied the candidate.".to_owned(),
                impact: "Typecheck and witness outcomes are unknown until authorization succeeds.".to_owned(),
            });
            exp.push_remediation(
                "Verify actor credentials, certificate scope, and workspace capability policy, then re-run `ket check`."
                    .to_owned(),
            );
        }
        attach_detail_conflicts(
            &mut exp,
            &report.prospective_superpositions,
            &report.active_superpositions,
            &report.prospective_causal_conflicts,
            &report.active_causal_conflicts,
            &report.structural_conflicts,
            caller_actor,
            restricted,
        );
        if !report.checked_against_frontier {
            exp.push_uncertainty(DecisionUncertainty {
                code: "local_only_scope".to_owned(),
                scope: "frontier_reconciliation".to_owned(),
                reason: "Check ran in `--local` mode without live-Frontier reconciliation.".to_owned(),
                impact: "Prospective Frontier conflicts and concurrent edits by other actors were not evaluated.".to_owned(),
            });
        }
        if report.ok && !report.files.is_empty() {
            exp.push_remediation("Run `ket land -m \"<summary>\"` to publish the verified edits.");
        } else if !report.ok && report.status.as_deref() == Some("deps_changed") {
            exp.push_remediation("Run `ket deps sync` and then re-run `ket check`.");
        } else if !report.ok && !report.has_conflicts() && report.policy_denial.is_none() {
            exp.push_remediation("Fix the reported type or witness failures and re-run `ket check`.");
        }
        exp.redact(&scoped_redaction);
        report.explanation = Some(exp);
    }

    if options.wants_verbose() {
        let mut notes = vec![format!(
            "scope={}",
            if report.checked_against_frontier {
                "against_frontier"
            } else {
                "local_only"
            }
        )];
        if report.fresh {
            notes.push("fresh=true (verification cache bypassed)".to_owned());
        }
        let ws_state = WorkspaceDiagnosticsState {
            frontier: Some(report.frontier.clone()),
            working_base: report.working_base.clone(),
            clean: Some(report.clean),
            candidate_merkle_root: report
                .candidate
                .as_ref()
                .map(|c| c.candidate_merkle_root.clone()),
            target_track: target_track.map(str::to_owned),
            actor_scope: Some(if restricted { "scoped" } else { "unrestricted" }.to_owned()),
            restricted_scope_applied: restricted,
        };
        report.diagnostics = build_verbose_diagnostics(
            "check",
            options,
            execution_mode,
            total_ms,
            Some(&report.verification),
            None,
            report.fresh,
            Some(ws_state),
            None,
            notes,
            &scoped_redaction,
        );
    }
}

fn build_lens_check_summary(report: &LensCheckReport, outcome: DecisionOutcome) -> String {
    let ev = &report.verification.timings.evidence;
    match outcome {
        DecisionOutcome::BlockedPolicy => "Check blocked by actor authority or capability policy preflight.".to_owned(),
        DecisionOutcome::BlockedMissingDependency => "Check blocked because local dependencies diverged from the workspace lock.".to_owned(),
        DecisionOutcome::BlockedConflict => format!(
            "Check detected conflicts against Frontier {} (prospective_superpositions={}, active_superpositions={}, causal_conflicts={}, structural_conflicts={}).",
            report.frontier,
            report.prospective_superpositions.len(),
            report.active_superpositions.len(),
            report.prospective_causal_conflicts.len() + report.active_causal_conflicts.len(),
            report.structural_conflicts.len()
        ),
        DecisionOutcome::BlockedVerification => format!(
            "Verification failed ({} type error(s), {} failed witness(es); checks executed={}, reused={}).",
            report.verification.type_errors.len(),
            report.verification.witness_results.iter().filter(|w| !w.passed).count(),
            ev.checks_executed,
            ev.checks_reused
        ),
        DecisionOutcome::Reused => format!(
            "Verified {} file(s) at Frontier {} by reusing {} cached check(s) (0 recomputed).",
            report.files.len(),
            report.frontier,
            ev.checks_reused
        ),
        _ => format!(
            "Verified {} file(s) at Frontier {} (checks executed={}, reused={}, bypassed={}).",
            report.files.len(),
            report.frontier,
            ev.checks_executed,
            ev.checks_reused,
            ev.checks_bypassed
        ),
    }
}

/// Attach optional `explanation` and `diagnostics` to a [`LensLandReport`] when requested.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_lens_land_diagnostics(
    report: &mut LensLandReport,
    options: DiagnosticOptions,
    execution_mode: &str,
    total_ms: f64,
    repo: &KetRepo,
    base_graph: &SemanticGraph,
    candidate_graph: &SemanticGraph,
    patches: &[CausalPatch],
    selected_witnesses: &[Witness],
    verification: Option<&VerificationResult>,
    fresh: bool,
    actor_policy: Option<&CapabilityPolicy>,
    caller_actor: Option<&str>,
    target_track: Option<&str>,
    redaction: &RedactionRegistry,
) {
    if options.is_disabled() {
        return;
    }
    let scoped_redaction = build_scoped_redaction_registry(redaction, candidate_graph, actor_policy);
    let restricted = policy_has_read_restrictions(actor_policy);

    if options.wants_explain() {
        let outcome = match report.status {
            LensLandStatus::Landed => {
                if report.landed_patches.is_empty() && !report.reconciled {
                    DecisionOutcome::NoOp
                } else if report
                    .evidence
                    .as_ref()
                    .is_some_and(|e| e.checks_reused > 0 && e.checks_executed == 0)
                {
                    DecisionOutcome::Reused
                } else {
                    DecisionOutcome::Landed
                }
            }
            LensLandStatus::Superposition
            | LensLandStatus::CausalConflict
            | LensLandStatus::StructuralConflict => DecisionOutcome::BlockedConflict,
            LensLandStatus::VerificationFailed => DecisionOutcome::BlockedVerification,
            LensLandStatus::DepsChanged => DecisionOutcome::BlockedMissingDependency,
            LensLandStatus::Contention => DecisionOutcome::BlockedStaleState,
        };
        let summary = match outcome {
            DecisionOutcome::NoOp => format!("No local semantic changes to land at Frontier {}.", report.frontier),
            DecisionOutcome::Reused => format!(
                "Landed {} patch(es) to Frontier {} reusing {} verified check(s) (0 recomputed).",
                report.landed_patches.len(),
                report.frontier,
                report.evidence.as_ref().map_or(0, |e| e.checks_reused)
            ),
            DecisionOutcome::Landed => format!(
                "Landed {} patch(es) from {} file(s) to Frontier {} (reconciled={}, attempts={}).",
                report.landed_patches.len(),
                report.files.len(),
                report.frontier,
                report.reconciled,
                report.attempts
            ),
            DecisionOutcome::BlockedConflict => format!(
                "Landing blocked by {:?} at Frontier {}.",
                report.status, report.frontier
            ),
            DecisionOutcome::BlockedVerification => {
                "Landing blocked because candidate verification failed.".to_owned()
            }
            DecisionOutcome::BlockedMissingDependency => {
                "Landing blocked because local dependencies diverged from the workspace lock."
                    .to_owned()
            }
            DecisionOutcome::BlockedStaleState => {
                "Landing stopped after concurrent Frontier contention exceeded retry budget."
                    .to_owned()
            }
            _ => format!("Landing finished with status {:?}.", report.status),
        };
        let mut exp = DecisionExplanation::new("land", outcome, summary);
        let (changed_ids, cone_paths) = populate_changed_and_affected_nodes(
            &mut exp,
            base_graph,
            candidate_graph,
            patches,
            actor_policy,
        );
        populate_test_selection_for_patches(
            &mut exp,
            repo,
            base_graph,
            candidate_graph,
            &changed_ids,
            &cone_paths,
            selected_witnesses,
            verification,
            actor_policy,
        );
        attach_verification_evidence_and_resources(
            &mut exp,
            verification,
            fresh,
            report.evidence.as_ref(),
        );
        attach_detail_conflicts(
            &mut exp,
            &[],
            &report.superpositions,
            &[],
            &report.causal_conflicts,
            &report.structural_conflicts,
            caller_actor,
            restricted,
        );
        if let Some(ref contention) = report.contention {
            push_conflict(
                &mut exp,
                ConflictScopeItem {
                    kind: "contention".to_owned(),
                    node_id: None,
                    symbol: None,
                    file_path: None,
                    reason: contention.to_string(),
                    caused_by_patches: Vec::new(),
                    variant_count: None,
                    resolution_owner: None,
                    escalated: None,
                    assumption_source: None,
                },
            );
            exp.push_remediation("Retry `ket land` or increase `--max-retries`.");
        }
        if !report.ok && report.status == LensLandStatus::VerificationFailed {
            exp.push_remediation("Fix the reported verification failures and run `ket check` before `ket land`.");
        } else if !report.ok && report.status == LensLandStatus::DepsChanged {
            exp.push_remediation("Run `ket deps sync` then retry `ket land`.");
        }
        exp.redact(&scoped_redaction);
        report.explanation = Some(exp);
    }

    if options.wants_verbose() {
        let mut notes = vec![format!(
            "status={:?} attempts={} reconciled={}",
            report.status, report.attempts, report.reconciled
        )];
        if fresh {
            notes.push("fresh=true (verification cache bypassed)".to_owned());
        }
        let ws_state = WorkspaceDiagnosticsState {
            frontier: Some(report.frontier.clone()),
            working_base: report.candidate.as_ref().map(|c| c.base_frontier.clone()),
            clean: Some(report.files.is_empty()),
            candidate_merkle_root: report
                .candidate
                .as_ref()
                .map(|c| c.candidate_merkle_root.clone()),
            target_track: target_track.map(str::to_owned),
            actor_scope: Some(if restricted { "scoped" } else { "unrestricted" }.to_owned()),
            restricted_scope_applied: restricted,
        };
        report.diagnostics = build_verbose_diagnostics(
            "land",
            options,
            execution_mode,
            total_ms,
            verification,
            report.evidence.as_ref(),
            fresh,
            Some(ws_state),
            None,
            notes,
            &scoped_redaction,
        );
    }
}

/// Build MCP `ket_check` (edit dry-run) `explanation` and `diagnostics` JSON fields.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_mcp_edit_check_diagnostics(
    out: &mut Value,
    options: DiagnosticOptions,
    execution_mode: &str,
    total_ms: f64,
    repo: &KetRepo,
    base_graph: &SemanticGraph,
    candidate_graph: &SemanticGraph,
    patches: &[CausalPatch],
    selected_witnesses: &[Witness],
    verification: Option<&VerificationResult>,
    structural_conflicts: &[StructuralConflict],
    superpositions: &[SuperpositionNode],
    causal_conflicts: &[CausalConflict],
    candidate: Option<&CandidateFingerprint>,
    fresh: bool,
    actor_policy: Option<&CapabilityPolicy>,
    caller_actor: Option<&str>,
    target_track: Option<&str>,
    redaction: &RedactionRegistry,
) {
    if options.is_disabled() {
        return;
    }
    let scoped_redaction = build_scoped_redaction_registry(redaction, candidate_graph, actor_policy);
    let restricted = policy_has_read_restrictions(actor_policy);
    let ok = out["ok"].as_bool().unwrap_or(false);
    let has_conflicts = !structural_conflicts.is_empty()
        || !superpositions.is_empty()
        || !causal_conflicts.is_empty();

    if options.wants_explain() {
        let outcome = if out["status"].as_str() == Some("security_rejected") {
            DecisionOutcome::BlockedPolicy
        } else if out["status"].as_str() == Some("deps_changed") {
            DecisionOutcome::BlockedMissingDependency
        } else if has_conflicts {
            DecisionOutcome::BlockedConflict
        } else if !ok {
            DecisionOutcome::BlockedVerification
        } else if verification.is_some_and(|v| {
            v.timings.evidence.checks_reused > 0 && v.timings.evidence.checks_executed == 0
        }) {
            DecisionOutcome::Reused
        } else {
            DecisionOutcome::Verified
        };
        let summary = match outcome {
            DecisionOutcome::BlockedPolicy => "Dry-run check rejected by actor authority or capability policy.".to_owned(),
            DecisionOutcome::BlockedConflict => "Dry-run check detected conflicts against the live Frontier.".to_owned(),
            DecisionOutcome::BlockedVerification => "Dry-run candidate verification failed.".to_owned(),
            DecisionOutcome::Reused => format!(
                "Dry-run candidate verified by reusing {} cached check(s) (0 recomputed).",
                verification.map_or(0, |v| v.timings.evidence.checks_reused)
            ),
            _ => "Dry-run candidate passed algebraic reconciliation and verification.".to_owned(),
        };
        let mut exp = DecisionExplanation::new("ket_check", outcome, summary);
        let (changed_ids, cone_paths) = populate_changed_and_affected_nodes(
            &mut exp,
            base_graph,
            candidate_graph,
            patches,
            actor_policy,
        );
        if verification.is_some() {
            populate_test_selection_for_patches(
                &mut exp,
                repo,
                base_graph,
                candidate_graph,
                &changed_ids,
                &cone_paths,
                selected_witnesses,
                verification,
                actor_policy,
            );
            attach_verification_evidence_and_resources(&mut exp, verification, fresh, None);
        } else if has_conflicts {
            exp.push_uncertainty(DecisionUncertainty {
                code: "verification_not_run".to_owned(),
                scope: "ket_check".to_owned(),
                reason: "Compiler and witness verification did not run because algebraic reconciliation detected conflicts first.".to_owned(),
                impact: "Typecheck and witness outcomes for the candidate are unknown until conflicts are resolved.".to_owned(),
            });
        }
        attach_core_conflicts(
            &mut exp,
            candidate_graph,
            superpositions,
            causal_conflicts,
            structural_conflicts,
            actor_policy,
            caller_actor,
        );
        if ok {
            exp.push_remediation("Call `ket_land` with the checked changes to publish them to the Frontier.");
        } else if !has_conflicts {
            exp.push_remediation("Fix the reported verification failures and re-run `ket_check`.");
        }
        exp.redact(&scoped_redaction);
        if let Ok(val) = serde_json::to_value(exp) {
            out["explanation"] = val;
        }
    }

    if options.wants_verbose() {
        let mut notes = vec!["mode=edit_dry_run".to_owned()];
        if fresh {
            notes.push("fresh=true (verification cache bypassed)".to_owned());
        }
        let ws_state = WorkspaceDiagnosticsState {
            frontier: out["frontier"].as_str().map(str::to_owned),
            working_base: out["baseFrontier"].as_str().map(str::to_owned),
            clean: None,
            candidate_merkle_root: candidate.map(|c| c.candidate_merkle_root.clone()),
            target_track: target_track.map(str::to_owned),
            actor_scope: Some(if restricted { "scoped" } else { "unrestricted" }.to_owned()),
            restricted_scope_applied: restricted,
        };
        if let Some(diag) = build_verbose_diagnostics(
            "ket_check",
            options,
            execution_mode,
            total_ms,
            verification,
            None,
            fresh,
            Some(ws_state),
            None,
            notes,
            &scoped_redaction,
        ) {
            if let Ok(val) = serde_json::to_value(diag) {
                out["diagnostics"] = val;
            }
        }
    }
}

/// Build MCP `ket_check` (on-demand Frontier verification) `explanation` and `diagnostics` fields.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_mcp_on_demand_check_diagnostics(
    out: &mut Value,
    options: DiagnosticOptions,
    execution_mode: &str,
    total_ms: f64,
    repo: &KetRepo,
    scope: &OnDemandScope,
    selection: &OnDemandWitnessSelection,
    tests_only: bool,
    typecheck_only: bool,
    fresh: bool,
    verification: &VerificationResult,
    actor_policy: Option<&CapabilityPolicy>,
    target_track: Option<&str>,
    redaction: &RedactionRegistry,
) {
    if options.is_disabled() {
        return;
    }
    let scoped_redaction = build_scoped_redaction_registry(redaction, &repo.graph, actor_policy);
    let restricted = policy_has_read_restrictions(actor_policy);
    let ok = verification.ok;

    if options.wants_explain() {
        let outcome = if !ok {
            DecisionOutcome::BlockedVerification
        } else if verification.timings.evidence.checks_reused > 0
            && verification.timings.evidence.checks_executed == 0
        {
            DecisionOutcome::Reused
        } else {
            DecisionOutcome::Verified
        };
        let summary = if ok {
            format!(
                "On-demand verification passed at Frontier {} (checks executed={}, reused={}, bypassed={}).",
                repo.frontier_id(),
                verification.timings.evidence.checks_executed,
                verification.timings.evidence.checks_reused,
                verification.timings.evidence.checks_bypassed
            )
        } else {
            format!(
                "On-demand verification failed at Frontier {} ({} type error(s), {} failed witness(es)).",
                repo.frontier_id(),
                verification.type_errors.len(),
                verification.witness_results.iter().filter(|w| !w.passed).count()
            )
        };
        let mut exp = DecisionExplanation::new("ket_check", outcome, summary);

        if scope.has_scope {
            for nid in &scope.target_node_ids {
                if let Some(node) = repo.graph.get_node(nid) {
                    if is_node_visible_for_explain(node, actor_policy) {
                        if exp.changed_nodes.len() < MAX_EXPLAIN_CHANGED_NODES {
                            exp.changed_nodes.push(ExplainedNode {
                                node_id: node.id.clone(),
                                symbol: format!("{}::{}", node.module, node.name),
                                module: node.module.to_string(),
                                file_path: effective_file_path(node),
                                change_kind: "selected_scope".to_owned(),
                            });
                        } else {
                            exp.omitted_changed_nodes = exp.omitted_changed_nodes.saturating_add(1);
                        }
                    }
                }
            }
            let cone_paths = repo
                .graph
                .dirty_cone_with_paths(&scope.target_node_ids, MAX_EXPLAIN_PATH_HOPS);
            let mut saw_redacted = false;
            for (nid, raw_path) in &cone_paths {
                if scope.target_node_ids.contains(nid) {
                    continue;
                }
                let Some(node) = repo.graph.get_node(nid) else {
                    continue;
                };
                if !is_node_visible_for_explain(node, actor_policy) {
                    saw_redacted = true;
                    continue;
                }
                let (via_path, hop_red) =
                    render_scoped_path(&repo.graph, None, raw_path, actor_policy);
                saw_redacted |= hop_red;
                let seed_id = raw_path.first().map_or(nid.as_str(), String::as_str);
                let (caused_by_node_id, caused_by_symbol) =
                    match visible_symbol_label(&repo.graph, None, seed_id, actor_policy) {
                        Some(sym) => (seed_id.to_owned(), sym),
                        None => (
                            REDACTED_RESTRICTED_DEPENDENCY_MARKER.to_owned(),
                            REDACTED_RESTRICTED_DEPENDENCY_MARKER.to_owned(),
                        ),
                    };
                if exp.affected_nodes.len() < MAX_EXPLAIN_AFFECTED_NODES {
                    exp.affected_nodes.push(AffectedNodeProvenance {
                        node_id: node.id.clone(),
                        symbol: format!("{}::{}", node.module, node.name),
                        module: node.module.to_string(),
                        file_path: effective_file_path(node),
                        distance: raw_path.len().saturating_sub(1),
                        caused_by_node_id,
                        caused_by_symbol,
                        via_path,
                    });
                } else {
                    exp.omitted_affected_nodes = exp.omitted_affected_nodes.saturating_add(1);
                }
            }
            if saw_redacted {
                exp.restricted_scope_applied = true;
                exp.push_uncertainty(DecisionUncertainty {
                    code: "restricted_dependency_boundary".to_owned(),
                    scope: "on_demand_scope".to_owned(),
                    reason: "One or more reverse-dependent nodes or hops fall outside the caller's permitted read scope.".to_owned(),
                    impact: "Affected nodes and test selection paths omit restricted symbols.".to_owned(),
                });
            }
        }

        if typecheck_only {
            push_test_selection(
                &mut exp,
                TestSelectionProvenance {
                    witness_id: "witnesses".to_owned(),
                    kind: "witnesses".to_owned(),
                    status: TestSelectionStatus::Skipped,
                    reason: TestSelectionReason::TypecheckOnlySkipped,
                    paths: Vec::new(),
                    evidence_outcome: None,
                    evidence_reason: None,
                },
            );
        }
        if tests_only {
            push_test_selection(
                &mut exp,
                TestSelectionProvenance {
                    witness_id: "typecheck".to_owned(),
                    kind: "typecheck".to_owned(),
                    status: TestSelectionStatus::Skipped,
                    reason: TestSelectionReason::TestsOnlySkipped,
                    paths: Vec::new(),
                    evidence_outcome: None,
                    evidence_reason: None,
                },
            );
        }

        let result_by_id: BTreeMap<&str, bool> = verification
            .witness_results
            .iter()
            .map(|w| (w.witness_id.as_str(), w.passed))
            .collect();
        let evidence_by_id: BTreeMap<&str, &ket_core::EvidenceDecision> = verification
            .timings
            .evidence
            .decisions
            .iter()
            .map(|d| (d.check_id.as_str(), d))
            .collect();
        for wid in &selection.selected_witness_ids {
            let ev = evidence_by_id.get(wid.as_str()).copied();
            let reason = if scope.has_scope {
                TestSelectionReason::ModuleOrFileScope
            } else {
                TestSelectionReason::ExplicitRequest
            };
            push_test_selection(
                &mut exp,
                TestSelectionProvenance {
                    witness_id: wid.clone(),
                    kind: if wid.starts_with("suite:") {
                        "project_test_suite".to_owned()
                    } else {
                        "registered_witness".to_owned()
                    },
                    status: witness_status(result_by_id.get(wid.as_str()).copied(), ev),
                    reason,
                    paths: Vec::new(),
                    evidence_outcome: ev.map(|d| d.outcome),
                    evidence_reason: ev.map(|d| d.reason),
                },
            );
        }

        attach_verification_evidence_and_resources(&mut exp, Some(verification), fresh, None);
        if restricted {
            exp.restricted_scope_applied = true;
        }
        if !ok {
            exp.push_remediation("Inspect the failing typecheck or witness errors and re-run `ket_check`.");
        }
        exp.redact(&scoped_redaction);
        if let Ok(val) = serde_json::to_value(exp) {
            out["explanation"] = val;
        }
    }

    if options.wants_verbose() {
        let mut notes = vec!["mode=on_demand".to_owned()];
        if tests_only {
            notes.push("testsOnly=true".to_owned());
        }
        if typecheck_only {
            notes.push("typecheckOnly=true".to_owned());
        }
        if fresh {
            notes.push("fresh=true (verification cache bypassed)".to_owned());
        }
        let ws_state = WorkspaceDiagnosticsState {
            frontier: Some(repo.frontier_id()),
            working_base: None,
            clean: None,
            candidate_merkle_root: None,
            target_track: target_track.map(str::to_owned),
            actor_scope: Some(if restricted { "scoped" } else { "unrestricted" }.to_owned()),
            restricted_scope_applied: restricted,
        };
        if let Some(diag) = build_verbose_diagnostics(
            "ket_check",
            options,
            execution_mode,
            total_ms,
            Some(verification),
            None,
            fresh,
            Some(ws_state),
            None,
            notes,
            &scoped_redaction,
        ) {
            if let Ok(val) = serde_json::to_value(diag) {
                out["diagnostics"] = val;
            }
        }
    }
}

/// Generic post-execution MCP explanation and diagnostics attachment for `ket_land`, `ket_edit`,
/// `ket_resolve`, `ket_status`, `ket_explore`, `ket_diff`, `ket_changes`, `ket_solve`, and
/// early rejection responses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_mcp_tool_diagnostics(
    tool_name: &str,
    args: &Value,
    out: &mut Value,
    options: DiagnosticOptions,
    execution_mode: &str,
    total_ms: f64,
    repo: &KetRepo,
    base_graph: Option<&SemanticGraph>,
    patches: &[CausalPatch],
    actor_policy: Option<&CapabilityPolicy>,
    caller_actor: Option<&str>,
    phase_timings: Option<&PhaseTimings>,
    redaction: &RedactionRegistry,
) {
    if options.is_disabled() || !out.is_object() {
        return;
    }
    let already_has_explanation = out.get("explanation").is_some_and(|v| !v.is_null());
    let already_has_diagnostics = out.get("diagnostics").is_some_and(|v| !v.is_null());
    if (!options.wants_explain() || already_has_explanation)
        && (!options.wants_verbose() || already_has_diagnostics)
    {
        return;
    }

    let scoped_redaction = build_scoped_redaction_registry(redaction, &repo.graph, actor_policy);
    let restricted = policy_has_read_restrictions(actor_policy);
    let fresh = args["fresh"].as_bool().unwrap_or(false);
    let verification: Option<VerificationResult> = out
        .get("verification")
        .filter(|v| v.is_object())
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let fallback_evidence: Option<VerificationEvidenceSummary> = out
        .get("evidence")
        .filter(|v| v.is_object())
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    if options.wants_explain() && !already_has_explanation {
        let ok = out["ok"].as_bool().unwrap_or(true);
        let status = out["status"].as_str().unwrap_or_default();
        let reason = out["reason"].as_str().unwrap_or_default();
        let outcome = if !ok && (status == "security_rejected" || reason.contains("denied") || reason.contains("lacks") || reason.contains("revoked")) {
            DecisionOutcome::BlockedPolicy
        } else if !ok && (status == "superposition" || !out["activeSuperpositions"].as_array().is_none_or(Vec::is_empty)) {
            DecisionOutcome::BlockedConflict
        } else if !ok && verification.as_ref().is_some_and(|v| !v.ok) {
            DecisionOutcome::BlockedVerification
        } else if !ok {
            DecisionOutcome::Failed
        } else if matches!(tool_name, "ket_land" | "ket_edit") {
            if verification.as_ref().is_some_and(|v| {
                v.timings.evidence.checks_reused > 0 && v.timings.evidence.checks_executed == 0
            }) || fallback_evidence
                .as_ref()
                .is_some_and(|e| e.checks_reused > 0 && e.checks_executed == 0)
            {
                DecisionOutcome::Reused
            } else {
                DecisionOutcome::Landed
            }
        } else if matches!(tool_name, "ket_resolve" | "ket_resolve_superposition") {
            DecisionOutcome::Resolved
        } else {
            DecisionOutcome::Ran
        };

        let summary = if !ok && !reason.is_empty() {
            format!("{tool_name} did not succeed: {reason}")
        } else if let Some(s) = out["summary"].as_str().filter(|s| !s.trim().is_empty()) {
            s.lines().next().unwrap_or(s).to_owned()
        } else {
            format!("{tool_name} completed at Frontier {}.", repo.frontier_id())
        };

        let mut exp = DecisionExplanation::new(tool_name, outcome, summary);
        if !patches.is_empty() {
            let base = base_graph.unwrap_or(&repo.graph);
            let (changed_ids, cone_paths) = populate_changed_and_affected_nodes(
                &mut exp,
                base,
                &repo.graph,
                patches,
                actor_policy,
            );
            let selected = repo.select_witnesses_for_patches(&repo.graph, patches);
            populate_test_selection_for_patches(
                &mut exp,
                repo,
                base,
                &repo.graph,
                &changed_ids,
                &cone_paths,
                &selected,
                verification.as_ref(),
                actor_policy,
            );
        }
        attach_verification_evidence_and_resources(
            &mut exp,
            verification.as_ref(),
            fresh,
            fallback_evidence.as_ref(),
        );
        if !ok && outcome == DecisionOutcome::BlockedPolicy && !reason.is_empty() {
            push_conflict(
                &mut exp,
                ConflictScopeItem {
                    kind: "policy_denial".to_owned(),
                    node_id: None,
                    symbol: None,
                    file_path: None,
                    reason: reason.to_owned(),
                    caused_by_patches: Vec::new(),
                    variant_count: None,
                    resolution_owner: None,
                    escalated: None,
                    assumption_source: None,
                },
            );
            exp.push_remediation(
                "Verify actor certificate scope and capability policy before retrying.".to_owned(),
            );
        }
        if !repo.active_superpositions.is_empty() || !repo.active_causal_conflicts.is_empty() {
            attach_core_conflicts(
                &mut exp,
                &repo.graph,
                &repo.active_superpositions,
                &repo.active_causal_conflicts,
                &[],
                actor_policy,
                caller_actor,
            );
        }
        if restricted {
            exp.restricted_scope_applied = true;
            exp.push_uncertainty(DecisionUncertainty {
                code: "restricted_dependency_boundary".to_owned(),
                scope: tool_name.to_owned(),
                reason: "Caller capability policy restricts module or node visibility.".to_owned(),
                impact: "Results and decision provenance omit restricted nodes and dependencies.".to_owned(),
            });
        }
        exp.redact(&scoped_redaction);
        if let Ok(val) = serde_json::to_value(exp) {
            out["explanation"] = val;
        }
    }

    if options.wants_verbose() && !already_has_diagnostics {
        let mut notes = Vec::new();
        if let Some(status) = out["status"].as_str() {
            notes.push(format!("status={status}"));
        }
        if fresh {
            notes.push("fresh=true".to_owned());
        }
        let ws_state = WorkspaceDiagnosticsState {
            frontier: out["frontier"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| Some(repo.frontier_id())),
            working_base: out["baseFrontier"].as_str().map(str::to_owned),
            clean: None,
            candidate_merkle_root: None,
            target_track: out["targetTrack"].as_str().map(str::to_owned),
            actor_scope: Some(if restricted { "scoped" } else { "unrestricted" }.to_owned()),
            restricted_scope_applied: restricted,
        };
        if let Some(diag) = build_verbose_diagnostics(
            tool_name,
            options,
            execution_mode,
            total_ms,
            verification.as_ref(),
            fallback_evidence.as_ref(),
            fresh,
            Some(ws_state),
            phase_timings,
            notes,
            &scoped_redaction,
        ) {
            if let Ok(val) = serde_json::to_value(diag) {
                out["diagnostics"] = val;
            }
        }
    }
}

/// Update an existing JSON response's `diagnostics` and `explanation` with service-mode
/// execution context and strictly caller-scoped service diagnostics (`-vv` / `--explain`).
pub fn enrich_value_with_service_diagnostics(
    val: &mut Value,
    options: DiagnosticOptions,
    execution_mode: &str,
    service_diag: Option<&Value>,
    redaction: &RedactionRegistry,
) {
    if options.is_disabled() || !val.is_object() {
        return;
    }
    if let Some(diag_obj) = val.get_mut("diagnostics").and_then(Value::as_object_mut) {
        diag_obj.insert("executionMode".to_owned(), json!(execution_mode));
        if options.wants_deep_diagnostics() {
            if let Some(svc) = service_diag {
                let mut clean_svc = svc.clone();
                ket_core::redact_diagnostic_json(redaction, &mut clean_svc);
                let deep = diag_obj
                    .entry("deep".to_owned())
                    .or_insert_with(|| json!({ "redactionApplied": true }));
                if let Some(deep_obj) = deep.as_object_mut() {
                    deep_obj.insert("serviceDiagnostics".to_owned(), clean_svc);
                    deep_obj.insert("redactionApplied".to_owned(), json!(true));
                }
            }
        }
    }
    if options.wants_explain() {
        if let Some(exp_obj) = val.get_mut("explanation").and_then(Value::as_object_mut) {
            if let Some(svc) = service_diag {
                let pressure = svc
                    .pointer("/workspace/pressureLevel")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let active_workers = svc
                    .pointer("/workers/activeWorkers")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let worker_limit = svc
                    .pointer("/workers/workerLimit")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let queued_jobs = svc
                    .pointer("/verificationJobs/queuedJobs")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let coalesced = svc
                    .pointer("/verificationJobs/coalescedSubscribers")
                    .and_then(Value::as_u64)
                    .map(|n| n > 0);
                if pressure.is_some()
                    || active_workers.is_some()
                    || worker_limit.is_some()
                    || queued_jobs.is_some()
                {
                    let rc = exp_obj
                        .entry("resourceConstraints".to_owned())
                        .or_insert_with(|| json!({}));
                    if let Some(rc_obj) = rc.as_object_mut() {
                        if let Some(p) = pressure {
                            rc_obj.insert("servicePressureLevel".to_owned(), json!(p));
                        }
                        if let Some(aw) = active_workers {
                            rc_obj.insert("activeWorkers".to_owned(), json!(aw));
                        }
                        if let Some(wl) = worker_limit {
                            rc_obj.insert("workerLimit".to_owned(), json!(wl));
                        }
                        if let Some(qj) = queued_jobs {
                            rc_obj.insert("queuedJobs".to_owned(), json!(qj));
                        }
                    }
                }
                if let Some(c) = coalesced {
                    if let Some(ev_obj) = exp_obj
                        .get_mut("reuseAndInvalidation")
                        .and_then(Value::as_object_mut)
                    {
                        ev_obj.insert("sharedJobCoalesced".to_owned(), json!(c));
                    }
                }
            }
        }
    }
}

/// Apply `LensCheckOptions` diagnostic defaults helper.
pub(crate) const fn check_diagnostic_options(options: &LensCheckOptions) -> DiagnosticOptions {
    options.diagnostic_options
}
