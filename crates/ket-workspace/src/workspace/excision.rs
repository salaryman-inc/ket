//! Surgical excision for actors, goals, selected patch IDs, and change sets (`#393`).
//!
//! Computes causal taint partitions strictly along per-patch `Depends` edges (never
//! propagating taint through shared change-set membership or slot index order),
//! evaluates declared `PersistentInvariant`s, stale assumptions, witnesses, and
//! typechecks on the replayed surviving frontier, enforces signed authorization and
//! lock-held stale-plan rechecks, and preserves unmodified original `ChangeSetEnvelope`
//! audit evidence without ever representing surviving subsets as independently
//! authorized by the original author.

use super::{
    unix_now_secs, GoalStatus, KetWorkspaceServer, QuarantinedPatch,
};
use crate::remote::ExcisionSyncRecord;
use ket_core::{
    apply_patch_set, Assumption, CausalPatch, GraphOp, KetRepo, SemanticGraph, VerificationResult,
    Witness,
};
use ket_crypto::change_set::{
    AuditLogEntry, PersistentInvariant, PersistentInvariantKind,
};
use ket_crypto::ExcisionPartition;
use ket_lang::replay_frontier_batch_on_repo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const PROVENANCE_NON_MISREPRESENTATION_NOTE: &str = "Surviving clean siblings verify via MemberInclusionProof against the unmodified original ChangeSetEnvelope paired with the signed ExcisionSyncRecord; the surviving subset is NOT represented as independently authorized by the original author.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExcisionScope {
    Actor,
    Goal,
    SelectedPatches,
    ChangeSets,
}

impl ExcisionScope {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Actor => "actor",
            Self::Goal => "goal",
            Self::SelectedPatches => "selected_patches",
            Self::ChangeSets => "change_sets",
        }
    }

    pub(crate) const fn is_selected(self) -> bool {
        matches!(self, Self::SelectedPatches | Self::ChangeSets)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnsafeDependentPolicy {
    Block,
    Quarantine,
}

impl UnsafeDependentPolicy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Quarantine => "quarantine",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ExcisionTargetSpec {
    pub(crate) scope: ExcisionScope,
    pub(crate) bad_actor: String,
    pub(crate) goal_id: Option<String>,
    pub(crate) whole_goals: bool,
    pub(crate) selected_patch_ids: BTreeSet<String>,
    pub(crate) selected_change_set_ids: BTreeSet<String>,
    pub(crate) additional_patch_ids: BTreeSet<String>,
    pub(crate) reason: Option<String>,
    pub(crate) unsafe_dependent_policy: UnsafeDependentPolicy,
    pub(crate) unsafe_dependent_policy_explicit: Option<String>,
    pub(crate) plan_id: Option<String>,
    pub(crate) expected_excised_patch_digests: Option<BTreeMap<String, String>>,
    pub(crate) expected_quarantined_dependent_ids: Option<BTreeSet<String>>,
    pub(crate) expected_audit_tip_hash: Option<String>,
    pub(crate) dry_run: bool,
    pub(crate) is_extended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvariantConflict {
    pub kind: String,
    pub id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_change_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implicated_patch_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnaffectedSiblingGroup {
    pub change_set_id: String,
    pub original_author: String,
    pub original_member_count: u32,
    pub excised_member_ids: Vec<String>,
    pub surviving_sibling_ids: Vec<String>,
    pub surviving_subset_independently_authorized_by_original_author: bool,
    pub provenance_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalApprovalImpact {
    pub slug: String,
    pub impact_kind: String,
    pub removed_patch_ids: Vec<String>,
    pub surviving_patch_ids: Vec<String>,
    pub invalidated_approvers: Vec<String>,
    pub invalidated_approval_count: usize,
    pub requires_reapproval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CosignatureImpact {
    pub change_set_id: String,
    pub cosigners: Vec<String>,
    pub original_member_count: u32,
    pub surviving_member_count: usize,
    pub preserves_original_envelope: bool,
    pub authorizes_surviving_subset_independently: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdditionalRemovalsPlan {
    pub recommended_additional_patch_ids: Vec<String>,
    pub combined_excised_patch_ids: Vec<String>,
    pub would_verify_cleanly: bool,
    pub remaining_conflict_count: usize,
    pub quarantine_alternative_supported: bool,
}

#[derive(Debug, Clone)]
struct IndexedAuditPatch {
    patch: CausalPatch,
    digest_sha512: String,
    change_set_id: Option<String>,
}

struct ReplayOutcome {
    rebuilt: KetRepo,
    conflicts: Vec<InvariantConflict>,
    implicated_patch_ids: BTreeSet<String>,
    verification: Option<VerificationResult>,
}

struct ExcisionAnalysis {
    audit_entries: Vec<AuditLogEntry>,
    indexed_patches: Vec<IndexedAuditPatch>,
    resolved_selected_patch_ids: BTreeSet<String>,
    aborted_goals: BTreeSet<String>,
    partition: ExcisionPartition,
    directly_selected: Vec<String>,
    additional_selected: Vec<String>,
    causal_dependents: Vec<String>,
    surviving_ids: Vec<String>,
    record_excised_ids: BTreeSet<String>,
    excised_patch_digests: BTreeMap<String, String>,
    unaffected_siblings: Vec<UnaffectedSiblingGroup>,
    affected_tracks: Vec<String>,
    affected_proposals: Vec<String>,
    approval_impact: Vec<ProposalApprovalImpact>,
    cosignature_impact: Vec<CosignatureImpact>,
    invariant_conflicts: Vec<InvariantConflict>,
    unsafe_dependents: Vec<String>,
    additional_removals_plan: Option<AdditionalRemovalsPlan>,
    rebuilt: KetRepo,
    verification: Option<VerificationResult>,
    quarantined_rebuilt: Option<KetRepo>,
    quarantined_verification: Option<VerificationResult>,
    plan_id: String,
    pre_excision_frontier: String,
    audit_tip_hash: String,
}

fn parse_string_set(args: &Value, key: &str) -> Result<BTreeSet<String>, String> {
    let Some(val) = args.get(key) else {
        return Ok(BTreeSet::new());
    };
    if val.is_null() {
        return Ok(BTreeSet::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{key} must be an array of strings"))?;
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{key} entries must be non-empty strings"))?;
        out.insert(s.to_string());
    }
    Ok(out)
}

fn parse_optional_nonempty(args: &Value, key: &str) -> Result<Option<String>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val
        .as_str()
        .ok_or_else(|| format!("{key} must be a string"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_optional_digest_map(
    args: &Value,
    key: &str,
) -> Result<Option<BTreeMap<String, String>>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{key} must be an object mapping patchId to SHA-512 hex digest"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let pid = k.trim();
        if pid.is_empty() {
            return Err(format!("{key} must not contain empty patch IDs"));
        }
        let digest = v
            .as_str()
            .map(str::trim)
            .filter(|s| s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("{key}['{pid}'] must be a 128-character SHA-512 hex digest"))?;
        out.insert(pid.to_string(), digest.to_ascii_lowercase());
    }
    Ok(Some(out))
}

fn parse_optional_string_set(args: &Value, key: &str) -> Result<Option<BTreeSet<String>>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    parse_string_set(args, key).map(Some)
}

fn replay_algebraic_graph(
    genesis_graph: &SemanticGraph,
    patches: &[&CausalPatch],
) -> (SemanticGraph, BTreeMap<String, String>, BTreeSet<String>) {
    let mut graph = genesis_graph.clone();
    let mut last_writer_by_node: BTreeMap<String, String> = BTreeMap::new();
    let mut replay_conflict_ids = BTreeSet::new();
    for patch in patches {
        let trial = apply_patch_set(&graph, std::slice::from_ref(*patch));
        if !trial.structural_conflicts.is_empty()
            || !trial.superpositions.is_empty()
            || !trial.causal_conflicts.is_empty()
        {
            replay_conflict_ids.insert(patch.id.clone());
        } else {
            graph = trial.graph;
            for op in &patch.mutates {
                last_writer_by_node.insert(op.target_node_id().to_string(), patch.id.clone());
            }
        }
    }
    (graph, last_writer_by_node, replay_conflict_ids)
}

fn collect_deterministic_assumption_implicated(
    pre_graph: &SemanticGraph,
    post_graph: &SemanticGraph,
    surviving: &[&CausalPatch],
    last_writer_by_node: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let tip_ids: Vec<String> = surviving.iter().map(|p| p.id.clone()).collect();
    let stale_conflicts = post_graph.collect_stale_assumption_conflicts(&tip_ids);
    let mut implicated = BTreeSet::new();
    for conflict in &stale_conflicts {
        if pre_graph.check_assumption(&conflict.assumption).is_ok() {
            let consumer_node_id = conflict
                .patch_id
                .strip_prefix("stale_consumer:")
                .unwrap_or(match &conflict.assumption {
                    Assumption::Contract { node_id, .. }
                    | Assumption::BehaviorTag { node_id, .. } => node_id.as_str(),
                    Assumption::Query { target, .. } => target.as_str(),
                });
            if let Some(writer) = last_writer_by_node.get(consumer_node_id) {
                implicated.insert(writer.clone());
            } else {
                for patch in surviving {
                    if patch_mutated_nodes(patch).contains(consumer_node_id) {
                        implicated.insert(patch.id.clone());
                    }
                }
            }
        }
    }
    implicated
}

fn collect_deterministic_persistent_invariant_implicated(
    audit_entries: &[AuditLogEntry],
    pre_graph: &SemanticGraph,
    post_graph: &SemanticGraph,
    newly_excised: &BTreeSet<String>,
    all_excluded: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut implicated = BTreeSet::new();
    let removed_mutated_nodes: BTreeSet<String> = audit_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .filter(|p| newly_excised.contains(&p.id))
        .flat_map(|p| patch_mutated_nodes(&p))
        .collect();
    let pre_witness_ids: BTreeSet<String> = audit_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .filter(|p| !all_excluded.contains(&p.id) || newly_excised.contains(&p.id))
        .flat_map(|p| p.witnesses.into_iter().map(|w| w.id))
        .collect();
    let post_witness_ids: BTreeSet<String> = audit_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .filter(|p| !all_excluded.contains(&p.id))
        .flat_map(|p| p.witnesses.into_iter().map(|w| w.id))
        .collect();

    for entry in audit_entries {
        let Some(env) = entry.envelope() else {
            continue;
        };
        let invariants: &[PersistentInvariant] =
            &env.header.application_constraints.persistent_invariants;
        if invariants.is_empty() {
            continue;
        }
        let cs_patches = entry.causal_patches();
        let excised_in_cs: Vec<&CausalPatch> = cs_patches
            .iter()
            .filter(|p| all_excluded.contains(&p.id))
            .collect();
        let newly_removed_in_cs: Vec<&CausalPatch> = cs_patches
            .iter()
            .filter(|p| newly_excised.contains(&p.id))
            .collect();
        let surviving_in_cs: Vec<&CausalPatch> = cs_patches
            .iter()
            .filter(|p| !all_excluded.contains(&p.id))
            .collect();
        if surviving_in_cs.is_empty() {
            continue;
        }
        let is_split = !excised_in_cs.is_empty() && !surviving_in_cs.is_empty();
        let has_new_removal_in_cs = !newly_removed_in_cs.is_empty();

        for inv in invariants {
            if inv.target_nodes.is_empty() {
                if is_split && has_new_removal_in_cs {
                    for p in &surviving_in_cs {
                        implicated.insert(p.id.clone());
                    }
                }
                continue;
            }
            let target_set: BTreeSet<&str> = inv.target_nodes.iter().map(String::as_str).collect();
            let surviving_touching_target: Vec<String> = surviving_in_cs
                .iter()
                .filter(|p| {
                    let direct = patch_touched_nodes(p)
                        .iter()
                        .any(|nid| target_set.contains(nid.as_str()));
                    let edge_dep = patch_mutated_nodes(p).iter().any(|nid| {
                        pre_graph.get_node(nid).is_some_and(|n| {
                            n.edges.iter().any(|e| target_set.contains(e.to.as_str()))
                        })
                    });
                    direct || edge_dep
                })
                .map(|p| p.id.clone())
                .collect();
            let witness_removed = inv.kind == PersistentInvariantKind::Witness
                && pre_witness_ids.contains(&inv.id)
                && !post_witness_ids.contains(&inv.id);
            let excised_touches_target = excised_in_cs.iter().any(|p| {
                patch_touched_nodes(p)
                    .iter()
                    .any(|nid| target_set.contains(nid.as_str()))
            });
            let removed_touches_target = newly_removed_in_cs.iter().any(|p| {
                patch_touched_nodes(p)
                    .iter()
                    .any(|nid| target_set.contains(nid.as_str()))
            }) || inv
                .target_nodes
                .iter()
                .any(|nid| removed_mutated_nodes.contains(nid));
            let target_changed_or_missing = inv
                .target_nodes
                .iter()
                .any(|nid| pre_graph.get_node(nid) != post_graph.get_node(nid));

            if !removed_touches_target && !target_changed_or_missing && !witness_removed {
                continue;
            }
            if excised_touches_target && surviving_touching_target.is_empty() && !witness_removed {
                continue;
            }
            if surviving_touching_target.is_empty() {
                if !has_new_removal_in_cs || witness_removed {
                    for p in &surviving_in_cs {
                        implicated.insert(p.id.clone());
                    }
                }
            } else {
                implicated.extend(surviving_touching_target);
            }
        }
    }
    implicated
}

/// Deterministically compute the exact set of surviving patch IDs eligible for
/// quarantine on any offline replica given only `genesis_graph` and authenticated
/// mixed v1/v2 `audit_entries` (replay conflicts, newly broken semantic assumptions,
/// and declared `PersistentInvariant` violations, closed under causal `Depends` edges).
pub(crate) fn compute_deterministic_quarantine_eligible_mixed(
    genesis_graph: &SemanticGraph,
    audit_entries: &[AuditLogEntry],
    prior_removed: &BTreeSet<String>,
    newly_excised: &BTreeSet<String>,
) -> BTreeSet<String> {
    let all_patches: Vec<CausalPatch> = audit_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .collect();
    let mut all_excluded = prior_removed.clone();
    all_excluded.extend(newly_excised.iter().cloned());

    let pre_refs: Vec<&CausalPatch> = all_patches
        .iter()
        .filter(|p| !prior_removed.contains(&p.id))
        .collect();
    let surviving_refs: Vec<&CausalPatch> = all_patches
        .iter()
        .filter(|p| !all_excluded.contains(&p.id))
        .collect();

    let (pre_graph, _, _) = replay_algebraic_graph(genesis_graph, &pre_refs);
    let (post_graph, last_writer_by_node, mut implicated) =
        replay_algebraic_graph(genesis_graph, &surviving_refs);

    implicated.extend(collect_deterministic_assumption_implicated(
        &pre_graph,
        &post_graph,
        &surviving_refs,
        &last_writer_by_node,
    ));
    implicated.extend(collect_deterministic_persistent_invariant_implicated(
        audit_entries,
        &pre_graph,
        &post_graph,
        newly_excised,
        &all_excluded,
    ));

    if implicated.is_empty() {
        return BTreeSet::new();
    }
    let closure = ket_crypto::partition_selected(genesis_graph, &surviving_refs, &implicated);
    let mut eligible: BTreeSet<String> = closure
        .malicious
        .into_iter()
        .chain(closure.tainted)
        .collect();
    eligible.retain(|pid| !all_excluded.contains(pid));
    eligible
}

/// Deterministically compute the exact set of surviving patch IDs eligible for
/// quarantine on any offline replica over a v1-only audit log (replay conflicts and
/// newly broken semantic assumptions, closed under causal `Depends` edges).
pub(crate) fn compute_deterministic_quarantine_eligible_v1(
    genesis_graph: &SemanticGraph,
    patches: &[&CausalPatch],
    prior_removed: &BTreeSet<String>,
    newly_excised: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut all_excluded = prior_removed.clone();
    all_excluded.extend(newly_excised.iter().cloned());

    let pre_refs: Vec<&CausalPatch> = patches
        .iter()
        .copied()
        .filter(|p| !prior_removed.contains(&p.id))
        .collect();
    let surviving_refs: Vec<&CausalPatch> = patches
        .iter()
        .copied()
        .filter(|p| !all_excluded.contains(&p.id))
        .collect();

    let (pre_graph, _, _) = replay_algebraic_graph(genesis_graph, &pre_refs);
    let (post_graph, last_writer_by_node, mut implicated) =
        replay_algebraic_graph(genesis_graph, &surviving_refs);

    implicated.extend(collect_deterministic_assumption_implicated(
        &pre_graph,
        &post_graph,
        &surviving_refs,
        &last_writer_by_node,
    ));

    if implicated.is_empty() {
        return BTreeSet::new();
    }
    let closure = ket_crypto::partition_selected(genesis_graph, &surviving_refs, &implicated);
    let mut eligible: BTreeSet<String> = closure
        .malicious
        .into_iter()
        .chain(closure.tainted)
        .collect();
    eligible.retain(|pid| !all_excluded.contains(pid));
    eligible
}

fn patch_touched_nodes(patch: &CausalPatch) -> BTreeSet<String> {
    let mut nodes = BTreeSet::new();
    for op in &patch.mutates {
        nodes.insert(op.target_node_id().to_string());
        match op {
            GraphOp::AddNode { node } => {
                for edge in &node.edges {
                    nodes.insert(edge.to.to_string());
                }
            }
            GraphOp::MutateBody { new_edges, .. } | GraphOp::ChangeContract { new_edges, .. } => {
                for edge in new_edges {
                    nodes.insert(edge.to.to_string());
                }
            }
            GraphOp::ResolveSuperposition { unified_edges, .. } => {
                for edge in unified_edges {
                    nodes.insert(edge.to.to_string());
                }
            }
            GraphOp::MoveNode { .. }
            | GraphOp::RemoveNode { .. }
            | GraphOp::RenameSymbol { .. }
            | GraphOp::SetProjection { .. } => {}
        }
    }
    for rd in &patch.read_deps {
        nodes.insert(rd.clone());
    }
    for w in &patch.witnesses {
        for tn in &w.target_nodes {
            nodes.insert(tn.clone());
        }
    }
    nodes
}

fn patch_mutated_nodes(patch: &CausalPatch) -> BTreeSet<String> {
    patch
        .mutates
        .iter()
        .map(|op| op.target_node_id().to_string())
        .collect()
}

fn patch_modules(patch: &CausalPatch, graph_a: &SemanticGraph, graph_b: &SemanticGraph) -> BTreeSet<String> {
    let mut modules = BTreeSet::new();
    for op in &patch.mutates {
        match op {
            GraphOp::AddNode { node } => {
                modules.insert(node.module.to_string());
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
                ..
            } => {
                modules.insert(target_module.clone());
                if let Some(n) = graph_a.get_node(node_id).or_else(|| graph_b.get_node(node_id)) {
                    modules.insert(n.module.to_string());
                }
            }
            other => {
                let tid = other.target_node_id();
                if let Some(n) = graph_a.get_node(tid).or_else(|| graph_b.get_node(tid)) {
                    modules.insert(n.module.to_string());
                }
            }
        }
    }
    modules
}

fn compute_excision_plan_id(canonical_state: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ket-excise-plan-v1\0");
    let encoded = serde_json::to_vec(canonical_state).unwrap_or_default();
    hasher.update(&encoded);
    let full = hex::encode(hasher.finalize());
    format!("plan:{}", &full[..24])
}

fn verification_summary_json(ver: Option<&VerificationResult>) -> Value {
    match ver {
        None => Value::Null,
        Some(v) => json!({
            "ok": v.ok,
            "typeErrors": v.type_errors,
            "witnessResults": v.witness_results,
        }),
    }
}

impl KetWorkspaceServer {
    fn parse_excision_spec(&self, args: &Value) -> Result<ExcisionTargetSpec, String> {
        let goal_id = parse_optional_nonempty(args, "goalId")?;
        let whole_goals = args["wholeGoals"] == true;
        let selected_patch_ids = parse_string_set(args, "patchIds")?;
        let selected_change_set_ids = parse_string_set(args, "changeSetIds")?;
        let additional_patch_ids = parse_string_set(args, "additionalPatchIds")?;
        let reason = parse_optional_nonempty(args, "reason")?;
        let plan_id = parse_optional_nonempty(args, "planId")?;
        let expected_excised_patch_digests =
            parse_optional_digest_map(args, "excisedPatchDigests")?;
        let expected_quarantined_dependent_ids =
            parse_optional_string_set(args, "quarantinedDependentIds")?;
        let expected_audit_tip_hash = parse_optional_nonempty(args, "auditTipHash")?;
        let dry_run = args["dryRun"].as_bool() == Some(true);

        let unsafe_dependent_policy_explicit =
            parse_optional_nonempty(args, "unsafeDependentPolicy")?;
        let unsafe_dependent_policy = match unsafe_dependent_policy_explicit.as_deref() {
            None | Some("block") => UnsafeDependentPolicy::Block,
            Some("quarantine") => UnsafeDependentPolicy::Quarantine,
            Some(other) => {
                return Err(format!(
                    "Invalid unsafeDependentPolicy '{other}': expected 'block' or 'quarantine'"
                ));
            }
        };

        let has_selected = !selected_patch_ids.is_empty() || !selected_change_set_ids.is_empty();
        if goal_id
            .as_deref()
            .is_some_and(|id| !self.goals.contains_key(id) || whole_goals)
        {
            return Err("Unknown Goal or conflicting excision options".into());
        }
        if has_selected && (goal_id.is_some() || whole_goals) {
            return Err(
                "Cannot combine patchIds/changeSetIds with goalId or wholeGoals excision options"
                    .into(),
            );
        }

        let raw_actor = parse_optional_nonempty(args, "actorId")?;
        let (scope, bad_actor) = if has_selected {
            if let Some(ref actor) = raw_actor {
                if actor != "@selected" {
                    return Err(
                        "Cannot combine actorId with patchIds/changeSetIds excision options".into(),
                    );
                }
            }
            let scope = if !selected_change_set_ids.is_empty() && selected_patch_ids.is_empty() {
                ExcisionScope::ChangeSets
            } else {
                ExcisionScope::SelectedPatches
            };
            (scope, "@selected".to_string())
        } else if goal_id.is_some() {
            (ExcisionScope::Goal, "@goal".to_string())
        } else {
            let actor = raw_actor.ok_or("actorId, goalId, patchIds, or changeSetIds required")?;
            (ExcisionScope::Actor, actor)
        };

        let is_extended = scope.is_selected()
            || reason.is_some()
            || !additional_patch_ids.is_empty()
            || unsafe_dependent_policy_explicit.is_some()
            || plan_id.is_some();

        Ok(ExcisionTargetSpec {
            scope,
            bad_actor,
            goal_id,
            whole_goals,
            selected_patch_ids,
            selected_change_set_ids,
            additional_patch_ids,
            reason,
            unsafe_dependent_policy,
            unsafe_dependent_policy_explicit,
            plan_id,
            expected_excised_patch_digests,
            expected_quarantined_dependent_ids,
            expected_audit_tip_hash,
            dry_run,
            is_extended,
        })
    }

    fn collect_indexed_audit_patches(
        &self,
    ) -> Result<(Vec<AuditLogEntry>, Vec<IndexedAuditPatch>), String> {
        let entries = self.audit_entries()?;
        let mut patches = Vec::new();
        for entry in &entries {
            let cs_id = entry.change_set_id().map(String::from);
            for patch in entry.causal_patches() {
                let digest_sha512 = ket_crypto::patch_digest_sha512(&patch)?;
                patches.push(IndexedAuditPatch {
                    patch,
                    digest_sha512,
                    change_set_id: cs_id.clone(),
                });
            }
        }
        Ok((entries, patches))
    }

    fn evaluate_persistent_invariants(
        &self,
        audit_entries: &[AuditLogEntry],
        removed_ids: &BTreeSet<String>,
        all_excluded: &BTreeSet<String>,
        rebuilt: &KetRepo,
        verification: Option<&VerificationResult>,
    ) -> (Vec<InvariantConflict>, BTreeSet<String>) {
        let mut conflicts = Vec::new();
        let mut implicated = BTreeSet::new();

        let removed_mutated_nodes: BTreeSet<String> = audit_entries
            .iter()
            .flat_map(AuditLogEntry::causal_patches)
            .filter(|p| removed_ids.contains(&p.id))
            .flat_map(|p| patch_mutated_nodes(&p))
            .collect();

        let failed_witness_ids: BTreeSet<&str> = verification.map_or_default(|v| {
            v.witness_results
                .iter()
                .filter(|w| !w.passed)
                .map(|w| w.witness_id.as_str())
                .collect()
        });

        for entry in audit_entries {
            let Some(env) = entry.envelope() else {
                continue;
            };
            let invariants: &[PersistentInvariant] =
                &env.header.application_constraints.persistent_invariants;
            if invariants.is_empty() {
                continue;
            }
            let cs_patches = entry.causal_patches();
            let excised_in_cs: Vec<&CausalPatch> = cs_patches
                .iter()
                .filter(|p| all_excluded.contains(&p.id))
                .collect();
            let newly_removed_in_cs: Vec<&CausalPatch> = cs_patches
                .iter()
                .filter(|p| removed_ids.contains(&p.id))
                .collect();
            let surviving_in_cs: Vec<&CausalPatch> = cs_patches
                .iter()
                .filter(|p| !all_excluded.contains(&p.id))
                .collect();

            if surviving_in_cs.is_empty() {
                continue;
            }

            let is_split = !excised_in_cs.is_empty() && !surviving_in_cs.is_empty();
            let has_new_removal_in_cs = !newly_removed_in_cs.is_empty();

            for inv in invariants {
                if inv.target_nodes.is_empty() {
                    if is_split && has_new_removal_in_cs {
                        let mut imp: Vec<String> = surviving_in_cs
                            .iter()
                            .map(|p| p.id.clone())
                            .collect();
                        imp.sort();
                        implicated.extend(imp.iter().cloned());
                        conflicts.push(InvariantConflict {
                            kind: "persistent_invariant".to_string(),
                            id: inv.id.clone(),
                            reason: inv.description.clone().unwrap_or_else(|| {
                                format!(
                                    "Partial excision splits change-set-wide {:?} persistent invariant '{}'",
                                    inv.kind, inv.id
                                )
                            }),
                            source_change_set_id: Some(env.change_set_id.clone()),
                            target_nodes: Vec::new(),
                            implicated_patch_ids: imp,
                        });
                    }
                    continue;
                }

                let target_set: BTreeSet<&str> =
                    inv.target_nodes.iter().map(String::as_str).collect();
                let surviving_touching_target: Vec<String> = surviving_in_cs
                    .iter()
                    .filter(|p| {
                        let direct = patch_touched_nodes(p)
                            .iter()
                            .any(|nid| target_set.contains(nid.as_str()));
                        let edge_dep = patch_mutated_nodes(p).iter().any(|nid| {
                            self.repo.graph.get_node(nid).is_some_and(|n| {
                                n.edges.iter().any(|e| target_set.contains(e.to.as_str()))
                            })
                        });
                        direct || edge_dep
                    })
                    .map(|p| p.id.clone())
                    .collect();
                let witness_broken = inv.kind == PersistentInvariantKind::Witness
                    && (failed_witness_ids.contains(inv.id.as_str())
                        || (self.repo.registered_witnesses.contains_id(&inv.id)
                            && !rebuilt.registered_witnesses.contains_id(&inv.id)));
                let excised_touches_target = excised_in_cs.iter().any(|p| {
                    patch_touched_nodes(p)
                        .iter()
                        .any(|nid| target_set.contains(nid.as_str()))
                });
                let removed_touches_target = newly_removed_in_cs.iter().any(|p| {
                    patch_touched_nodes(p)
                        .iter()
                        .any(|nid| target_set.contains(nid.as_str()))
                }) || inv
                    .target_nodes
                    .iter()
                    .any(|nid| removed_mutated_nodes.contains(nid));
                let target_changed_or_missing = inv.target_nodes.iter().any(|nid| {
                    self.repo.graph.get_node(nid) != rebuilt.graph.get_node(nid)
                });

                if !removed_touches_target && !target_changed_or_missing && !witness_broken {
                    continue;
                }
                if excised_touches_target && surviving_touching_target.is_empty() && !witness_broken {
                    continue;
                }

                let mut imp = surviving_touching_target;
                if imp.is_empty() {
                    if !has_new_removal_in_cs || witness_broken {
                        imp = surviving_in_cs.iter().map(|p| p.id.clone()).collect();
                    } else {
                        continue;
                    }
                }
                imp.sort();
                imp.dedup();
                implicated.extend(imp.iter().cloned());
                conflicts.push(InvariantConflict {
                    kind: "persistent_invariant".to_string(),
                    id: inv.id.clone(),
                    reason: inv.description.clone().unwrap_or_else(|| {
                        format!(
                            "Excision violates {:?} persistent invariant '{}' targeting [{}]",
                            inv.kind,
                            inv.id,
                            inv.target_nodes.join(", ")
                        )
                    }),
                    source_change_set_id: Some(env.change_set_id.clone()),
                    target_nodes: inv.target_nodes.clone(),
                    implicated_patch_ids: imp,
                });
            }
        }

        (conflicts, implicated)
    }

    fn replay_and_reverify_survivors(
        &self,
        audit_entries: &[AuditLogEntry],
        indexed_patches: &[IndexedAuditPatch],
        newly_removed: &BTreeSet<String>,
        all_excluded: &BTreeSet<String>,
        run_verifier: bool,
    ) -> Result<ReplayOutcome, String> {
        let mut rebuilt = KetRepo::new(self.genesis_graph.clone(), vec![]);
        let mut conflicts = Vec::new();
        let mut implicated = BTreeSet::new();

        let surviving_ordered: Vec<&IndexedAuditPatch> = indexed_patches
            .iter()
            .filter(|ip| !all_excluded.contains(&ip.patch.id))
            .collect();
        let surviving_by_id: BTreeMap<&str, &IndexedAuditPatch> = surviving_ordered
            .iter()
            .map(|ip| (ip.patch.id.as_str(), *ip))
            .collect();

        let mut replayed_ids = BTreeSet::new();
        let replay_batch = |batch_patches: Vec<CausalPatch>,
                                rebuilt: &mut KetRepo,
                                conflicts: &mut Vec<InvariantConflict>,
                                implicated: &mut BTreeSet<String>|
         -> Result<(), String> {
            let mut clean_batch = Vec::new();
            let mut trial_graph = rebuilt.graph.clone();
            for patch in batch_patches {
                let trial = apply_patch_set(&trial_graph, std::slice::from_ref(&patch));
                if !trial.structural_conflicts.is_empty()
                    || !trial.superpositions.is_empty()
                    || !trial.causal_conflicts.is_empty()
                {
                    implicated.insert(patch.id.clone());
                    let targets: Vec<String> = patch_mutated_nodes(&patch).into_iter().collect();
                    conflicts.push(InvariantConflict {
                        kind: "replay_conflict".to_string(),
                        id: format!("replay:{}", patch.id),
                        reason: format!(
                            "Surviving patch '{}' cannot replay cleanly ({} structural, {} superpositions, {} causal conflicts)",
                            patch.id,
                            trial.structural_conflicts.len(),
                            trial.superpositions.len(),
                            trial.causal_conflicts.len()
                        ),
                        source_change_set_id: surviving_by_id
                            .get(patch.id.as_str())
                            .and_then(|ip| ip.change_set_id.clone()),
                        target_nodes: targets,
                        implicated_patch_ids: vec![patch.id.clone()],
                    });
                } else {
                    trial_graph = trial.graph;
                    clean_batch.push(patch);
                }
            }
            if !clean_batch.is_empty() {
                replay_frontier_batch_on_repo(&self.registry, rebuilt, &clean_batch)?;
            }
            Ok(())
        };

        for frontier_cursor in 1..=self.repo.frontier_index {
            let tips = self.repo.tip_patch_ids_at(&format!("F{frontier_cursor}"));
            let mut batch = Vec::new();
            for pid in tips {
                if all_excluded.contains(&pid) {
                    continue;
                }
                if let Some(ip) = surviving_by_id.get(pid.as_str()) {
                    if replayed_ids.insert(ip.patch.id.clone()) {
                        batch.push(ip.patch.clone());
                    }
                }
            }
            if !batch.is_empty() {
                replay_batch(batch, &mut rebuilt, &mut conflicts, &mut implicated)?;
            }
        }
        for ip in &surviving_ordered {
            if replayed_ids.insert(ip.patch.id.clone()) {
                replay_batch(
                    vec![ip.patch.clone()],
                    &mut rebuilt,
                    &mut conflicts,
                    &mut implicated,
                )?;
            }
        }

        let excised_witness_ids: BTreeSet<&str> = indexed_patches
            .iter()
            .filter(|ip| all_excluded.contains(&ip.patch.id))
            .flat_map(|ip| ip.patch.witnesses.iter().map(|w| w.id.as_str()))
            .collect();
        for w in &self.repo.registered_witnesses {
            if !excised_witness_ids.contains(w.id.as_str())
                && !rebuilt.registered_witnesses.contains_id(&w.id)
            {
                rebuilt.registered_witnesses.register(w.clone());
            }
        }

        let tip_ids = rebuilt.tip_patch_ids_at(&rebuilt.frontier_id());
        let stale_conflicts = rebuilt.graph.collect_stale_assumption_conflicts(&tip_ids);
        for conflict in &stale_conflicts {
            if self.repo.graph.check_assumption(&conflict.assumption).is_ok() {
                let consumer_node_id = conflict
                    .patch_id
                    .strip_prefix("stale_consumer:")
                    .unwrap_or(match &conflict.assumption {
                        Assumption::Contract { node_id, .. }
                        | Assumption::BehaviorTag { node_id, .. } => node_id.as_str(),
                        Assumption::Query { target, .. } => target.as_str(),
                    });
                let mut imp = Vec::new();
                if let Some(writer) = rebuilt.last_writer_by_node.get(consumer_node_id) {
                    imp.push(writer.id.clone());
                } else {
                    for ip in &surviving_ordered {
                        if patch_mutated_nodes(&ip.patch).contains(consumer_node_id) {
                            imp.push(ip.patch.id.clone());
                        }
                    }
                }
                imp.sort();
                imp.dedup();
                implicated.extend(imp.iter().cloned());
                conflicts.push(InvariantConflict {
                    kind: "stale_assumption".to_string(),
                    id: format!("assumption:{consumer_node_id}"),
                    reason: format!(
                        "Surviving node '{consumer_node_id}' assumption violated after excision: {}",
                        conflict.reason
                    ),
                    source_change_set_id: imp
                        .first()
                        .and_then(|pid| surviving_by_id.get(pid.as_str()))
                        .and_then(|ip| ip.change_set_id.clone()),
                    target_nodes: vec![consumer_node_id.to_string()],
                    implicated_patch_ids: imp,
                });
            }
        }
        rebuilt.active_causal_conflicts = stale_conflicts;

        let verification = if run_verifier && (!surviving_ordered.is_empty() || !rebuilt.registered_witnesses.is_empty()) {
            let witnesses: Vec<Witness> = rebuilt.registered_witnesses.to_vec();
            let ver = self.verify_graph(&rebuilt.graph, &witnesses);
            if !ver.ok {
                let pre_witnesses: Vec<Witness> = self.repo.registered_witnesses.to_vec();
                let pre_ver = self.verify_graph(&self.repo.graph, &pre_witnesses);
                let pre_type_errors: BTreeSet<&str> =
                    pre_ver.type_errors.iter().map(String::as_str).collect();
                let pre_failed_witnesses: BTreeSet<&str> = pre_ver
                    .witness_results
                    .iter()
                    .filter(|w| !w.passed)
                    .map(|w| w.witness_id.as_str())
                    .collect();
                let mut protected_patterns: Vec<String> = self.tests.configured_spec_files();
                for policy in self.policies.values() {
                    protected_patterns.extend(policy.protected_witnesses.iter().cloned());
                }
                let removed_modules: BTreeSet<String> = indexed_patches
                    .iter()
                    .filter(|ip| newly_removed.contains(&ip.patch.id))
                    .flat_map(|ip| patch_modules(&ip.patch, &self.repo.graph, &rebuilt.graph))
                    .collect();

                for wr in &ver.witness_results {
                    if wr.passed || pre_failed_witnesses.contains(wr.witness_id.as_str()) {
                        continue;
                    }
                    let witness_def = rebuilt
                        .registered_witnesses
                        .iter()
                        .find(|w| w.id == wr.witness_id)
                        .or_else(|| {
                            self.repo
                                .registered_witnesses
                                .iter()
                                .find(|w| w.id == wr.witness_id)
                        });
                    let is_protected =
                        ket_crypto::matches_protected_witness(&protected_patterns, &wr.witness_id);
                    let target_nodes =
                        witness_def.map_or_default(|w| w.target_nodes.clone());
                    let mut imp = Vec::new();
                    for ip in &surviving_ordered {
                        let touched = patch_touched_nodes(&ip.patch);
                        let adds_witness = ip.patch.witnesses.iter().any(|w| w.id == wr.witness_id);
                        let overlaps_targets =
                            target_nodes.iter().any(|tn| touched.contains(tn));
                        if adds_witness || overlaps_targets {
                            imp.push(ip.patch.id.clone());
                        }
                    }
                    imp.sort();
                    imp.dedup();
                    implicated.extend(imp.iter().cloned());
                    let detail = wr
                        .error
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map_or_else(
                            || format!("Witness '{}' failed after excision", wr.witness_id),
                            String::from,
                        );
                    conflicts.push(InvariantConflict {
                        kind: if is_protected {
                            "protected_witness".to_string()
                        } else {
                            "witness_failure".to_string()
                        },
                        id: wr.witness_id.clone(),
                        reason: detail,
                        source_change_set_id: imp
                            .first()
                            .and_then(|pid| surviving_by_id.get(pid.as_str()))
                            .and_then(|ip| ip.change_set_id.clone()),
                        target_nodes,
                        implicated_patch_ids: imp,
                    });
                }

                for (err_idx, err_msg) in ver.type_errors.iter().enumerate() {
                    if pre_type_errors.contains(err_msg.as_str()) {
                        continue;
                    }
                    let mut imp = Vec::new();
                    for ip in &surviving_ordered {
                        let mut matched = false;
                        for op in &ip.patch.mutates {
                            let tid = op.target_node_id();
                            if err_msg.contains(tid) {
                                matched = true;
                                break;
                            }
                            if let Some(node) =
                                rebuilt.graph.get_node(tid).or_else(|| self.repo.graph.get_node(tid))
                            {
                                if err_msg.contains(&node.name) || err_msg.contains(&*node.module) {
                                    matched = true;
                                    break;
                                }
                            }
                        }
                        if matched {
                            imp.push(ip.patch.id.clone());
                        }
                    }
                    if imp.is_empty() {
                        for ip in &surviving_ordered {
                            let mods = patch_modules(&ip.patch, &self.repo.graph, &rebuilt.graph);
                            if mods.iter().any(|m| removed_modules.contains(m)) {
                                imp.push(ip.patch.id.clone());
                            }
                        }
                    }
                    imp.sort();
                    imp.dedup();
                    implicated.extend(imp.iter().cloned());
                    let is_probe = err_msg.to_ascii_lowercase().contains("probe");
                    conflicts.push(InvariantConflict {
                        kind: if is_probe {
                            "probe_failure".to_string()
                        } else {
                            "type_error".to_string()
                        },
                        id: format!("verify_err_{err_idx}"),
                        reason: err_msg.clone(),
                        source_change_set_id: imp
                            .first()
                            .and_then(|pid| surviving_by_id.get(pid.as_str()))
                            .and_then(|ip| ip.change_set_id.clone()),
                        target_nodes: Vec::new(),
                        implicated_patch_ids: imp,
                    });
                }
            }
            Some(ver)
        } else {
            None
        };

        let (inv_conflicts, inv_implicated) = self.evaluate_persistent_invariants(
            audit_entries,
            newly_removed,
            all_excluded,
            &rebuilt,
            verification.as_ref(),
        );
        conflicts.extend(inv_conflicts);
        implicated.extend(inv_implicated);

        Ok(ReplayOutcome {
            rebuilt,
            conflicts,
            implicated_patch_ids: implicated,
            verification,
        })
    }

    fn analyze_excision(&self, spec: &ExcisionTargetSpec) -> Result<ExcisionAnalysis, String> {
        let (audit_entries, indexed_patches) = self.collect_indexed_audit_patches()?;
        let known_patch_ids: BTreeSet<&str> = indexed_patches
            .iter()
            .map(|ip| ip.patch.id.as_str())
            .collect();

        let mut cs_members: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for entry in &audit_entries {
            if let Some(cs_id) = entry.change_set_id() {
                cs_members.insert(cs_id, entry.patch_ids());
            }
        }

        let mut resolved_selected_patch_ids = BTreeSet::new();
        for pid in &spec.selected_patch_ids {
            if !known_patch_ids.contains(pid.as_str()) {
                return Err(format!("Unknown patchId '{pid}' in excision selection"));
            }
            resolved_selected_patch_ids.insert(pid.clone());
        }
        for cs_id in &spec.selected_change_set_ids {
            let members = cs_members
                .get(cs_id.as_str())
                .ok_or_else(|| format!("Unknown changeSetId '{cs_id}' in excision selection"))?;
            resolved_selected_patch_ids.extend(members.iter().cloned());
        }
        for aid in &spec.additional_patch_ids {
            if !known_patch_ids.contains(aid.as_str()) {
                return Err(format!("Unknown additionalPatchId '{aid}' in excision selection"));
            }
        }
        if spec.scope.is_selected() && resolved_selected_patch_ids.is_empty() {
            return Err("Excision selection resolved to zero patches".into());
        }
        if spec.scope.is_selected()
            && resolved_selected_patch_ids
                .iter()
                .all(|pid| self.excised_patch_ids.contains(pid))
            && spec
                .additional_patch_ids
                .iter()
                .all(|pid| self.excised_patch_ids.contains(pid))
        {
            return Err("All selected patches are already excised".into());
        }

        let patch_refs: Vec<&CausalPatch> = indexed_patches.iter().map(|ip| &ip.patch).collect();
        let all_patches: Vec<CausalPatch> = indexed_patches.iter().map(|ip| ip.patch.clone()).collect();

        let mut aborted_goals = if spec.whole_goals {
            all_patches
                .iter()
                .filter(|p| {
                    let eff = p
                        .principal
                        .as_ref()
                        .map_or(p.author.as_str(), |pr| pr.actor_id.as_str());
                    eff == spec.bad_actor
                })
                .filter_map(|p| p.goal_id.clone())
                .collect()
        } else {
            BTreeSet::new()
        };
        aborted_goals.extend(spec.goal_id.clone());

        let (partition, directly_selected, additional_selected) = if spec.scope.is_selected() {
            let mut seeds = resolved_selected_patch_ids.clone();
            seeds.extend(spec.additional_patch_ids.iter().cloned());
            let part = ket_crypto::partition_selected(&self.genesis_graph, &patch_refs, &seeds);
            let direct: Vec<String> = part
                .malicious
                .iter()
                .filter(|id| resolved_selected_patch_ids.contains(*id))
                .cloned()
                .collect();
            let additional: Vec<String> = part
                .malicious
                .iter()
                .filter(|id| {
                    !resolved_selected_patch_ids.contains(*id)
                        && spec.additional_patch_ids.contains(*id)
                })
                .cloned()
                .collect();
            (part, direct, additional)
        } else {
            let mut part = ket_crypto::partition_goal_patches(
                &self.genesis_graph,
                &all_patches,
                &spec.bad_actor,
                spec.goal_id.as_deref(),
                spec.whole_goals,
            );
            let base_direct = part.malicious.clone();
            let base_direct_set: BTreeSet<&str> = base_direct.iter().map(String::as_str).collect();
            let additional = if spec.additional_patch_ids.is_empty() {
                Vec::new()
            } else {
                let mut seeds: BTreeSet<String> = part.malicious.iter().cloned().collect();
                seeds.extend(spec.additional_patch_ids.iter().cloned());
                part = ket_crypto::partition_selected(&self.genesis_graph, &patch_refs, &seeds);
                part.malicious
                    .iter()
                    .filter(|id| {
                        !base_direct_set.contains(id.as_str())
                            && spec.additional_patch_ids.contains(*id)
                    })
                    .cloned()
                    .collect()
            };
            (part, base_direct, additional)
        };

        let causal_dependents = partition.tainted.clone();
        let record_excised_ids: BTreeSet<String> = partition
            .malicious
            .iter()
            .chain(partition.tainted.iter())
            .cloned()
            .collect();
        let mut all_excluded = self.excised_patch_ids.clone();
        all_excluded.extend(record_excised_ids.iter().cloned());

        let surviving_ids: Vec<String> = indexed_patches
            .iter()
            .filter(|ip| !all_excluded.contains(&ip.patch.id))
            .map(|ip| ip.patch.id.clone())
            .collect();

        let mut unaffected_siblings = Vec::new();
        let mut cosignature_impact = Vec::new();
        for entry in &audit_entries {
            let Some(env) = entry.envelope() else {
                continue;
            };
            let members = entry.patch_ids();
            let excised_in_cs: Vec<String> = members
                .iter()
                .filter(|pid| all_excluded.contains(*pid))
                .cloned()
                .collect();
            let newly_excised_in_cs = members.iter().any(|pid| record_excised_ids.contains(pid));
            let surviving_in_cs: Vec<String> = members
                .iter()
                .filter(|pid| !all_excluded.contains(*pid))
                .cloned()
                .collect();
            if newly_excised_in_cs && !surviving_in_cs.is_empty() {
                unaffected_siblings.push(UnaffectedSiblingGroup {
                    change_set_id: env.change_set_id.clone(),
                    original_author: env.header.author.clone(),
                    original_member_count: env.header.member_count,
                    excised_member_ids: excised_in_cs,
                    surviving_sibling_ids: surviving_in_cs.clone(),
                    surviving_subset_independently_authorized_by_original_author: false,
                    provenance_note: PROVENANCE_NON_MISREPRESENTATION_NOTE.to_string(),
                });
                if !env.cosignatures.is_empty() {
                    let cosigners: Vec<String> = env
                        .cosignatures
                        .iter()
                        .map(|c| c.payload.cosigner_id.clone())
                        .collect();
                    cosignature_impact.push(CosignatureImpact {
                        change_set_id: env.change_set_id.clone(),
                        cosigners,
                        original_member_count: env.header.member_count,
                        surviving_member_count: surviving_in_cs.len(),
                        preserves_original_envelope: true,
                        authorizes_surviving_subset_independently: false,
                    });
                }
            }
        }

        let affected_tracks: Vec<String> = self
            .tracks
            .tracks
            .iter()
            .filter(|(_, track)| track.patch_ids.iter().any(|pid| record_excised_ids.contains(pid)))
            .map(|(name, _)| name.clone())
            .collect();
        let affected_track_set: BTreeSet<&str> =
            affected_tracks.iter().map(String::as_str).collect();

        let mut affected_proposals = Vec::new();
        let mut approval_impact = Vec::new();
        for (slug, prop) in &self.tracks.proposals {
            let removed_in_prop: Vec<String> = prop
                .patch_ids
                .iter()
                .filter(|pid| record_excised_ids.contains(*pid))
                .cloned()
                .collect();
            let base_changed = affected_track_set.contains(prop.base_track.as_str());
            if removed_in_prop.is_empty() && !base_changed {
                continue;
            }
            affected_proposals.push(slug.clone());
            let surviving_in_prop: Vec<String> = prop
                .patch_ids
                .iter()
                .filter(|pid| !all_excluded.contains(*pid))
                .cloned()
                .collect();
            let mut approvers = BTreeSet::new();
            for a in &prop.approved_by {
                approvers.insert(a.clone());
            }
            for rec in &prop.approvals {
                approvers.insert(rec.approver_id.clone());
            }
            if let Some((_, journal_approvals)) = self.revision_evidence(slug) {
                for rec in journal_approvals {
                    approvers.insert(rec.approver_id.clone());
                }
            }
            let invalidated_approvers: Vec<String> = approvers.into_iter().collect();
            let invalidated_approval_count = invalidated_approvers.len();
            let requires_reapproval =
                invalidated_approval_count > 0 || !removed_in_prop.is_empty();
            approval_impact.push(ProposalApprovalImpact {
                slug: slug.clone(),
                impact_kind: if removed_in_prop.is_empty() {
                    "base_track_changed".to_string()
                } else {
                    "selection_modified".to_string()
                },
                removed_patch_ids: removed_in_prop,
                surviving_patch_ids: surviving_in_prop,
                invalidated_approvers,
                invalidated_approval_count,
                requires_reapproval,
            });
        }

        let replay = self.replay_and_reverify_survivors(
            &audit_entries,
            &indexed_patches,
            &record_excised_ids,
            &all_excluded,
            true,
        )?;

        let surviving_refs: Vec<&CausalPatch> = indexed_patches
            .iter()
            .filter(|ip| !all_excluded.contains(&ip.patch.id))
            .map(|ip| &ip.patch)
            .collect();
        let unsafe_dependents: Vec<String> = if replay.implicated_patch_ids.is_empty() {
            Vec::new()
        } else {
            let closure = ket_crypto::partition_selected(
                &self.genesis_graph,
                &surviving_refs,
                &replay.implicated_patch_ids,
            );
            let mut set: BTreeSet<String> = closure
                .malicious
                .into_iter()
                .chain(closure.tainted)
                .collect();
            set.retain(|pid| !all_excluded.contains(pid));
            set.into_iter().collect()
        };

        let deterministic_eligible = compute_deterministic_quarantine_eligible_mixed(
            &self.genesis_graph,
            &audit_entries,
            &self.excised_patch_ids,
            &record_excised_ids,
        );
        let all_unsafe_deterministically_eligible = !unsafe_dependents.is_empty()
            && unsafe_dependents
                .iter()
                .all(|pid| deterministic_eligible.contains(pid));

        let mut quarantined_rebuilt = None;
        let mut quarantined_verification = None;
        let additional_removals_plan = if !replay.conflicts.is_empty() || !unsafe_dependents.is_empty() {
            let mut combined_excised = record_excised_ids.clone();
            combined_excised.extend(unsafe_dependents.iter().cloned());
            let mut combined_all_excluded = all_excluded.clone();
            combined_all_excluded.extend(unsafe_dependents.iter().cloned());

            let (would_verify_cleanly, remaining_conflict_count) = if unsafe_dependents.is_empty() {
                (false, replay.conflicts.len())
            } else {
                let trial = self.replay_and_reverify_survivors(
                    &audit_entries,
                    &indexed_patches,
                    &combined_excised,
                    &combined_all_excluded,
                    true,
                )?;
                let clean = trial.conflicts.is_empty();
                let rem = trial.conflicts.len();
                if clean && all_unsafe_deterministically_eligible {
                    quarantined_rebuilt = Some(trial.rebuilt);
                    quarantined_verification = trial.verification;
                }
                (clean, rem)
            };

            Some(AdditionalRemovalsPlan {
                recommended_additional_patch_ids: unsafe_dependents.clone(),
                combined_excised_patch_ids: combined_excised.into_iter().collect(),
                would_verify_cleanly,
                remaining_conflict_count,
                quarantine_alternative_supported: all_unsafe_deterministically_eligible
                    && would_verify_cleanly,
            })
        } else {
            None
        };

        let mut digest_targets = record_excised_ids.clone();
        if spec.unsafe_dependent_policy == UnsafeDependentPolicy::Quarantine
            && quarantined_rebuilt.is_some()
        {
            digest_targets.extend(unsafe_dependents.iter().cloned());
        }
        let excised_patch_digests: BTreeMap<String, String> = indexed_patches
            .iter()
            .filter(|ip| digest_targets.contains(&ip.patch.id))
            .map(|ip| (ip.patch.id.clone(), ip.digest_sha512.clone()))
            .collect();

        let pre_excision_frontier = self.repo.frontier_id();
        let audit_tip_hash = self.audit_tip_hash();
        let quarantined_for_plan: Vec<&str> = if spec.unsafe_dependent_policy
            == UnsafeDependentPolicy::Quarantine
            && quarantined_rebuilt.is_some()
        {
            unsafe_dependents.iter().map(String::as_str).collect()
        } else {
            Vec::new()
        };
        let canonical_plan_state = json!({
            "workspaceId": self.workspace_id(),
            "frontier": pre_excision_frontier,
            "auditTipHash": audit_tip_hash,
            "scope": spec.scope.as_str(),
            "actor": spec.bad_actor,
            "goal": spec.goal_id,
            "wholeGoals": spec.whole_goals,
            "patchIds": spec.selected_patch_ids.iter().collect::<Vec<_>>(),
            "changeSetIds": spec.selected_change_set_ids.iter().collect::<Vec<_>>(),
            "additionalPatchIds": spec.additional_patch_ids.iter().collect::<Vec<_>>(),
            "reason": spec.reason,
            "unsafeDependentPolicy": spec.unsafe_dependent_policy.as_str(),
            "excisedPatchIds": record_excised_ids.iter().collect::<Vec<_>>(),
            "excisedPatchDigests": excised_patch_digests,
            "quarantinedDependentIds": quarantined_for_plan,
            "invariantConflicts": replay.conflicts,
            "affectedTracks": affected_tracks,
            "affectedProposals": affected_proposals,
            "approvalImpact": approval_impact,
        });
        let plan_id = compute_excision_plan_id(&canonical_plan_state);

        Ok(ExcisionAnalysis {
            audit_entries,
            indexed_patches,
            resolved_selected_patch_ids,
            aborted_goals,
            partition,
            directly_selected,
            additional_selected,
            causal_dependents,
            surviving_ids,
            record_excised_ids,
            excised_patch_digests,
            unaffected_siblings,
            affected_tracks,
            affected_proposals,
            approval_impact,
            cosignature_impact,
            invariant_conflicts: replay.conflicts,
            unsafe_dependents,
            additional_removals_plan,
            rebuilt: replay.rebuilt,
            verification: replay.verification,
            quarantined_rebuilt,
            quarantined_verification,
            plan_id,
            pre_excision_frontier,
            audit_tip_hash,
        })
    }

    fn build_excision_rpc_target(
        spec: &ExcisionTargetSpec,
        analysis: &ExcisionAnalysis,
        quarantined_ids: &BTreeSet<String>,
    ) -> Value {
        let mut target = if spec.dry_run {
            json!({ "actorId": spec.bad_actor, "dryRun": true })
        } else {
            json!({ "actorId": spec.bad_actor })
        };
        if let Some(ref id) = spec.goal_id {
            target["goalId"] = json!(id);
        }
        if spec.whole_goals {
            target["wholeGoals"] = json!(true);
        }
        if !spec.is_extended {
            return target;
        }
        if spec.scope.is_selected() {
            target["scope"] = json!(spec.scope.as_str());
        }
        if let Some(ref reason) = spec.reason {
            target["reason"] = json!(reason);
        }
        if !spec.selected_patch_ids.is_empty() {
            let ids: Vec<&str> = spec.selected_patch_ids.iter().map(String::as_str).collect();
            target["patchIds"] = json!(ids);
        }
        if !spec.selected_change_set_ids.is_empty() {
            let ids: Vec<&str> = spec
                .selected_change_set_ids
                .iter()
                .map(String::as_str)
                .collect();
            target["changeSetIds"] = json!(ids);
        }
        if !spec.additional_patch_ids.is_empty() {
            let ids: Vec<&str> = spec
                .additional_patch_ids
                .iter()
                .map(String::as_str)
                .collect();
            target["additionalPatchIds"] = json!(ids);
        }
        if !spec.dry_run && !analysis.excised_patch_digests.is_empty() {
            target["excisedPatchDigests"] = json!(analysis.excised_patch_digests);
        }
        if let Some(ref pol) = spec.unsafe_dependent_policy_explicit {
            target["unsafeDependentPolicy"] = json!(pol);
        }
        if !spec.dry_run && !quarantined_ids.is_empty() {
            let ids: Vec<&str> = quarantined_ids.iter().map(String::as_str).collect();
            target["quarantinedDependentIds"] = json!(ids);
        }
        if let Some(ref pid) = spec.plan_id {
            target["planId"] = json!(pid);
        }
        target["auditTipHash"] = json!(analysis.audit_tip_hash);
        target
    }

    pub(super) fn tool_excise_actor(&mut self, args: &Value) -> Result<Value, String> {
        let spec = self.parse_excision_spec(args)?;
        let Some(requester) = args["requesterId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "requesterId is required for ket_excise_actor"));
        };
        if requester == spec.bad_actor {
            return Ok(self.reject(
                &requester,
                "Requester cannot excise self (separation of duties)",
            ));
        }
        let cert_val = if args["requesterCert"].is_null() {
            &args["cert"]
        } else {
            &args["requesterCert"]
        };
        let (kp, req_eff) = match self.resolve_actor_authority(&requester, cert_val) {
            Ok(ok) => ok,
            Err((reason, cert_decision)) => {
                let mut rej = self.reject(&requester, &reason);
                if let Some(d) = cert_decision {
                    rej["certDecision"] = json!(d);
                }
                return Ok(rej);
            }
        };
        if self
            .keys
            .get(&spec.bad_actor)
            .is_some_and(|k| k.public_key_b64 == kp.public_key_b64)
        {
            return Ok(self.reject(&requester, "Independent excision key required"));
        }
        if !req_eff.policy.can_excise_actors {
            return Ok(self.reject(
                &requester,
                &format!("Actor {requester} lacks excision capability (canExciseActors)"),
            ));
        }
        if spec.scope.is_selected() && !spec.dry_run && spec.reason.is_none() {
            return Ok(self.reject(
                &requester,
                "Selected patch or change-set excision requires an explicit non-empty reason",
            ));
        }

        let analysis = self.analyze_excision(&spec)?;

        let mut seed_ids_for_sod = BTreeSet::new();
        if spec.scope.is_selected() {
            seed_ids_for_sod.extend(analysis.resolved_selected_patch_ids.iter().cloned());
        }
        seed_ids_for_sod.extend(spec.additional_patch_ids.iter().cloned());
        if !seed_ids_for_sod.is_empty() {
            let mut seed_authors = BTreeSet::new();
            for ip in &analysis.indexed_patches {
                if seed_ids_for_sod.contains(&ip.patch.id) {
                    seed_authors.insert(ip.patch.author.as_str());
                    if let Some(ref principal) = ip.patch.principal {
                        seed_authors.insert(principal.actor_id.as_str());
                    }
                }
            }
            for author in seed_authors {
                if requester == author {
                    return Ok(self.reject(
                        &requester,
                        &format!(
                            "Requester '{requester}' cannot excise own selected patch authored by '{author}' (separation of duties)"
                        ),
                    ));
                }
                if self
                    .keys
                    .get(author)
                    .is_some_and(|k| k.public_key_b64 == kp.public_key_b64)
                {
                    return Ok(self.reject(
                        &requester,
                        "Independent excision key required for selected patch author",
                    ));
                }
            }
        }

        if let Some(ref expected_plan) = spec.plan_id {
            if expected_plan != &analysis.plan_id {
                return Ok(json!({
                    "ok": false,
                    "status": "stale_plan",
                    "code": "STALE_PLAN",
                    "reason": format!(
                        "Stale excision plan '{expected_plan}': live workspace plan is '{}'",
                        analysis.plan_id
                    ),
                    "suppliedPlanId": expected_plan,
                    "currentPlanId": analysis.plan_id,
                    "currentFrontier": analysis.pre_excision_frontier,
                    "currentAuditTipHash": analysis.audit_tip_hash,
                }));
            }
        }

        let quarantined_ids: BTreeSet<String> = if !spec.dry_run
            && spec.unsafe_dependent_policy == UnsafeDependentPolicy::Quarantine
            && analysis.quarantined_rebuilt.is_some()
        {
            analysis.unsafe_dependents.iter().cloned().collect()
        } else {
            BTreeSet::new()
        };

        if let Some(ref expected_tip) = spec.expected_audit_tip_hash {
            if expected_tip != &analysis.audit_tip_hash {
                return Ok(json!({
                    "ok": false,
                    "status": "stale_plan",
                    "code": "STALE_PLAN",
                    "reason": format!(
                        "Stale excision auditTipHash '{expected_tip}': live auditTipHash is '{}'",
                        analysis.audit_tip_hash
                    ),
                    "currentPlanId": analysis.plan_id,
                    "currentFrontier": analysis.pre_excision_frontier,
                    "currentAuditTipHash": analysis.audit_tip_hash,
                }));
            }
        }
        if !spec.dry_run {
            if let Some(ref expected_digests) = spec.expected_excised_patch_digests {
                if expected_digests != &analysis.excised_patch_digests {
                    return Ok(json!({
                        "ok": false,
                        "status": "stale_plan",
                        "code": "STALE_PLAN",
                        "reason": "Excision patch digests no longer match the live excision plan",
                        "currentPlanId": analysis.plan_id,
                        "currentFrontier": analysis.pre_excision_frontier,
                        "currentAuditTipHash": analysis.audit_tip_hash,
                    }));
                }
            }
            if let Some(ref expected_q) = spec.expected_quarantined_dependent_ids {
                if expected_q != &quarantined_ids {
                    return Ok(json!({
                        "ok": false,
                        "status": "stale_plan",
                        "code": "STALE_PLAN",
                        "reason": "Expected quarantined dependents no longer match the live excision plan",
                        "currentPlanId": analysis.plan_id,
                        "currentFrontier": analysis.pre_excision_frontier,
                        "currentAuditTipHash": analysis.audit_tip_hash,
                    }));
                }
            }
        }

        let target = Self::build_excision_rpc_target(&spec, &analysis, &quarantined_ids);
        let sig = args["requesterSignature"]
            .as_str()
            .or_else(|| args["signature"].as_str())
            .or_else(|| args["clientSignature"].as_str());
        if let Some(mut prep) = match self.prepare_or_verify_rpc_action(
            "ket_excise_actor",
            &requester,
            &kp,
            &target,
            args,
            sig,
        ) {
            Ok(v) => v,
            Err(rej) => return Ok(rej),
        } {
            if let Some(obj) = prep.as_object_mut() {
                obj.insert("planId".into(), json!(analysis.plan_id));
                obj.insert("auditTipHash".into(), json!(analysis.audit_tip_hash));
                if !analysis.excised_patch_digests.is_empty() {
                    obj.insert(
                        "excisedPatchDigests".into(),
                        json!(analysis.excised_patch_digests),
                    );
                }
            }
            return Ok(prep);
        }

        if spec.dry_run {
            let mut preview = crate::security::preview(
                &analysis.partition,
                &self.tracks.tracks,
                &self.tracks.proposals,
            );
            if let Some(obj) = preview.as_object_mut() {
                obj.insert("planId".into(), json!(analysis.plan_id));
                obj.insert("frontier".into(), json!(analysis.pre_excision_frontier));
                obj.insert("auditTipHash".into(), json!(analysis.audit_tip_hash));
                obj.insert("scope".into(), json!(spec.scope.as_str()));
                obj.insert("reason".into(), json!(spec.reason));
                obj.insert(
                    "reasonRequiredForExecution".into(),
                    json!(spec.scope.is_selected() && spec.reason.is_none()),
                );
                obj.insert("directlySelected".into(), json!(analysis.directly_selected));
                obj.insert(
                    "additionalSelected".into(),
                    json!(analysis.additional_selected),
                );
                obj.insert("causalDependents".into(), json!(analysis.causal_dependents));
                obj.insert("surviving".into(), json!(analysis.surviving_ids));
                obj.insert(
                    "unaffectedSiblings".into(),
                    json!(analysis.unaffected_siblings),
                );
                obj.insert("affectedTracks".into(), json!(analysis.affected_tracks));
                obj.insert(
                    "affectedProposals".into(),
                    json!(analysis.affected_proposals),
                );
                obj.insert("approvalImpact".into(), json!(analysis.approval_impact));
                obj.insert(
                    "cosignatureImpact".into(),
                    json!(analysis.cosignature_impact),
                );
                obj.insert(
                    "invariantConflicts".into(),
                    json!(analysis.invariant_conflicts),
                );
                obj.insert("unsafeDependents".into(), json!(analysis.unsafe_dependents));
                let planned_quarantined: Vec<&str> = if spec.unsafe_dependent_policy
                    == UnsafeDependentPolicy::Quarantine
                    && analysis.quarantined_rebuilt.is_some()
                {
                    analysis.unsafe_dependents.iter().map(String::as_str).collect()
                } else {
                    Vec::new()
                };
                obj.insert(
                    "plannedQuarantinedDependentIds".into(),
                    json!(planned_quarantined),
                );
                obj.insert(
                    "additionalRemovalsPlan".into(),
                    json!(analysis.additional_removals_plan),
                );
                obj.insert(
                    "excisedPatchDigests".into(),
                    json!(analysis.excised_patch_digests),
                );
                obj.insert(
                    "unsafeDependentPolicy".into(),
                    json!(spec.unsafe_dependent_policy.as_str()),
                );
                let would_block = !((analysis.invariant_conflicts.is_empty()
                    && analysis.unsafe_dependents.is_empty())
                    || (spec.unsafe_dependent_policy == UnsafeDependentPolicy::Quarantine
                        && analysis.quarantined_rebuilt.is_some()));
                obj.insert("wouldBlock".into(), json!(would_block));
                obj.insert(
                    "verification".into(),
                    verification_summary_json(analysis.verification.as_ref()),
                );
                obj.insert(
                    "provenance".into(),
                    json!({
                        "preservesOriginalEnvelopes": true,
                        "survivingSubsetIndependentlyAuthorizedByOriginalAuthor": false,
                        "note": PROVENANCE_NON_MISREPRESENTATION_NOTE,
                    }),
                );
            }
            return Ok(preview);
        }

        let has_safety_block =
            !analysis.invariant_conflicts.is_empty() || !analysis.unsafe_dependents.is_empty();
        let use_quarantine = has_safety_block
            && spec.unsafe_dependent_policy == UnsafeDependentPolicy::Quarantine
            && analysis.quarantined_rebuilt.is_some();

        if has_safety_block && !use_quarantine {
            let summary = analysis
                .invariant_conflicts
                .first()
                .map_or_else(
                    || "Surviving dependents failed reverification after excision".to_string(),
                    |c| c.reason.clone(),
                );
            return Ok(json!({
                "ok": false,
                "status": "excision_blocked",
                "code": "INVARIANT_CONFLICT",
                "reason": format!(
                    "Excision blocked because replaying survivors violates {} invariant/verification check(s): {summary}",
                    analysis.invariant_conflicts.len()
                ),
                "planId": analysis.plan_id,
                "frontier": analysis.pre_excision_frontier,
                "auditTipHash": analysis.audit_tip_hash,
                "scope": spec.scope.as_str(),
                "invariantConflicts": analysis.invariant_conflicts,
                "unsafeDependents": analysis.unsafe_dependents,
                "additionalRemovalsPlan": analysis.additional_removals_plan,
                "unaffectedSiblings": analysis.unaffected_siblings,
                "approvalImpact": analysis.approval_impact,
                "verification": verification_summary_json(analysis.verification.as_ref()),
            }));
        }

        let action_nonce = args["nonce"]
            .as_str()
            .map_or_default(str::trim)
            .to_string();
        let action_timestamp = args["timestamp"].as_u64().unwrap_or(0);
        let action_signature = sig.map_or_default(str::trim).to_string();

        let next_epoch = self.excision_records.last().map_or(1, |r| r.epoch + 1);
        let excision_reason_text = spec.reason.clone().unwrap_or_else(|| {
            format!("Excised compromised actor {}", spec.bad_actor)
        });
        for pid in &analysis.record_excised_ids {
            self.excised_patch_ids.insert(pid.clone());
            self.finality
                .excise_compromised(pid, &excision_reason_text);
        }

        let mut quarantined_dependent_records = Vec::new();
        let now = unix_now_secs();
        if use_quarantine {
            let authors_by_id: BTreeMap<&str, &str> = analysis
                .indexed_patches
                .iter()
                .map(|ip| (ip.patch.id.as_str(), ip.patch.author.as_str()))
                .collect();
            for qid in &quarantined_ids {
                let q_reason = format!(
                    "Quarantined unsafe dependent of excision epoch {next_epoch}: {excision_reason_text}"
                );
                let author = authors_by_id
                    .get(qid.as_str())
                    .copied()
                    .unwrap_or_default()
                    .to_string();
                self.excised_patch_ids.insert(qid.clone());
                self.finality.excise_compromised(qid, &q_reason);
                self.restrictions.held.insert(qid.clone(), author.clone());
                let rec = QuarantinedPatch {
                    patch_id: qid.clone(),
                    author,
                    reason: q_reason,
                    quarantined_at: now,
                };
                if !self.quarantined_patches.iter().any(|q| q.patch_id == *qid) {
                    self.quarantined_patches.push(rec.clone());
                }
                quarantined_dependent_records.push(rec);
            }
        }

        let record = ExcisionSyncRecord {
            epoch: next_epoch,
            workspace_id: self.workspace_id(),
            pre_excision_frontier: analysis.pre_excision_frontier.clone(),
            excised_actor: spec.bad_actor.clone(),
            goal_id: spec.goal_id.clone(),
            whole_goals: spec.whole_goals,
            excised_patch_ids: analysis.record_excised_ids.clone(),
            audit_entry_count: analysis.audit_entries.len(),
            audit_tip_hash: analysis.audit_tip_hash.clone(),
            signer_id: requester.clone(),
            nonce: action_nonce,
            timestamp: action_timestamp,
            signature: action_signature,
            scope: spec.scope.is_selected().then(|| spec.scope.as_str().to_string()),
            reason: spec.reason.clone(),
            selected_patch_ids: spec.selected_patch_ids.clone(),
            selected_change_set_ids: spec.selected_change_set_ids.clone(),
            additional_excised_patch_ids: spec.additional_patch_ids.clone(),
            excised_patch_digests: if spec.is_extended {
                analysis.excised_patch_digests.clone()
            } else {
                BTreeMap::new()
            },
            unsafe_dependent_policy: spec.unsafe_dependent_policy_explicit.clone(),
            quarantined_dependent_ids: quarantined_ids.clone(),
            plan_id: spec.plan_id.clone(),
        };
        self.excision_records.push(record);

        let mut rebuilt = if use_quarantine {
            analysis.quarantined_rebuilt.expect("quarantined rebuilt")
        } else {
            analysis.rebuilt
        };
        let final_verification = if use_quarantine {
            analysis.quarantined_verification
        } else {
            analysis.verification
        };

        let removed_mutated_nodes: BTreeSet<String> = analysis
            .indexed_patches
            .iter()
            .filter(|ip| {
                analysis.record_excised_ids.contains(&ip.patch.id)
                    || quarantined_ids.contains(&ip.patch.id)
            })
            .flat_map(|ip| patch_mutated_nodes(&ip.patch))
            .collect();

        let mut remaining_pending = Vec::new();
        for p in &self.repo.pending_patches {
            let effective_actor = p
                .principal
                .as_ref()
                .map_or(p.author.as_str(), |pr| pr.actor_id.as_str());
            let is_actor_or_goal = p
                .goal_id
                .as_ref()
                .is_some_and(|g| analysis.aborted_goals.contains(g))
                || p.author == spec.bad_actor
                || effective_actor == spec.bad_actor
                || self.excised_patch_ids.contains(&p.id);
            let depends_on_excised = p
                .parents
                .iter()
                .any(|par| self.excised_patch_ids.contains(par))
                || p.read_deps
                    .iter()
                    .any(|rd| removed_mutated_nodes.contains(rd))
                || p.mutates
                    .iter()
                    .any(|op| removed_mutated_nodes.contains(op.target_node_id()));
            if is_actor_or_goal {
                continue;
            }
            if depends_on_excised {
                if spec.unsafe_dependent_policy == UnsafeDependentPolicy::Quarantine {
                    let q_reason = format!(
                        "Quarantined pending dependent of excision epoch {next_epoch}: {excision_reason_text}"
                    );
                    self.restrictions
                        .held
                        .insert(p.id.clone(), p.author.clone());
                    let q_rec = QuarantinedPatch {
                        patch_id: p.id.clone(),
                        author: p.author.clone(),
                        reason: q_reason,
                        quarantined_at: now,
                    };
                    if !self
                        .quarantined_patches
                        .iter()
                        .any(|q| q.patch_id == p.id)
                    {
                        self.quarantined_patches.push(q_rec.clone());
                    }
                    quarantined_dependent_records.push(q_rec);
                }
                continue;
            }
            remaining_pending.push(p.clone());
        }
        let remaining_pending_ids: std::collections::HashSet<&str> =
            remaining_pending.iter().map(|p| p.id.as_str()).collect();
        self.pending_certs
            .retain(|id, _| remaining_pending_ids.contains(id.as_str()));
        self.pending_cosigner_certs
            .retain(|id, _| remaining_pending_ids.contains(id.as_str()));
        rebuilt.pending_patches = remaining_pending;
        let tip_ids = rebuilt.tip_patch_ids_at(&rebuilt.frontier_id());
        rebuilt.active_causal_conflicts =
            rebuilt.graph.collect_stale_assumption_conflicts(&tip_ids);
        self.repo = rebuilt;
        if !self.migrations.nodes.is_empty() {
            self.migrations.sync_with_graph(&self.repo.graph);
        }

        self.tracks.excise_patches(&self.excised_patch_ids);
        for slug in &analysis.affected_proposals {
            if let Some(history) = self.proposal_journal.get_mut(slug) {
                history.invalidate_goal();
            }
        }
        let mut excised_approvers = BTreeSet::new();
        if spec.scope == ExcisionScope::Actor {
            let bad_actor = spec.bad_actor.as_str();
            excised_approvers.insert(bad_actor.to_string());
            if let Some(bad_pk) = self.keys.get(bad_actor).map(|k| k.public_key_b64.clone())
            {
                for (actor_name, key) in &self.keys.keys {
                    if key.public_key_b64 == bad_pk {
                        excised_approvers.insert(actor_name.clone());
                    }
                }
            }
        }
        for prop in self.tracks.proposals.values_mut() {
            for actor_name in &excised_approvers {
                prop.remove_approvals_for(actor_name);
            }
        }
        for hist in self.proposal_journal.values_mut() {
            let _ = hist.remove_approvals_for_actors(&excised_approvers);
        }
        self.reevaluate_open_proposals("excision", &[]);
        if spec.scope == ExcisionScope::Actor {
            self.read_tracking.remove(&spec.bad_actor);
        }
        for id in &analysis.aborted_goals {
            if let Some(g) = self.goals.get_mut(id) {
                g.status = GoalStatus::Aborted;
                g.version += 1;
            }
        }

        Ok(json!({
            "ok": true,
            "epoch": next_epoch,
            "scope": spec.scope.as_str(),
            "reason": spec.reason,
            "planId": analysis.plan_id,
            "partition": analysis.partition,
            "directlySelected": analysis.directly_selected,
            "additionalSelected": analysis.additional_selected,
            "causalDependents": analysis.causal_dependents,
            "quarantinedDependents": quarantined_ids.iter().collect::<Vec<_>>(),
            "quarantinedDependentRecords": quarantined_dependent_records,
            "unaffectedSiblings": analysis.unaffected_siblings,
            "affectedTracks": analysis.affected_tracks,
            "affectedProposals": analysis.affected_proposals,
            "approvalImpact": analysis.approval_impact,
            "cosignatureImpact": analysis.cosignature_impact,
            "excisedPatchDigests": analysis.excised_patch_digests,
            "excisedCount": self.excised_patch_ids.len(),
            "frontier": self.repo.frontier_id(),
            "remainingNodes": self.repo.graph.nodes.len(),
            "verification": verification_summary_json(final_verification.as_ref()),
            "provenance": {
                "preservesOriginalEnvelopes": true,
                "survivingSubsetIndependentlyAuthorizedByOriginalAuthor": false,
                "authorizingExcisionEpoch": next_epoch,
                "requesterId": requester,
                "note": PROVENANCE_NON_MISREPRESENTATION_NOTE,
            },
        }))
    }
}
