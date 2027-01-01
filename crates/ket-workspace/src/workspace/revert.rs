//! Selective patch and whole-change-set revert engine (`#392`).
//!
//! Provides frontier-pinned revert previews (affected nodes, siblings, downstream
//! dependencies, unsafe overlaps, persistent invariants, verification scope, and
//! authorization), client-signable inverse candidate preparation, and `#401`/`#403`
//! pre-publication verification with strict stale-frontier and live-authority rechecks.

use super::{
    edit, unix_now_secs, ChangeSetPublicationOptions, ChangeSetPublicationOutcome, Checks,
    CommitRetryPolicy, KetWorkspaceServer,
};
use crate::error::{WorkspaceError, WorkspaceResult};
use ket_core::{
    apply_patch_set, hash_body, hash_contract, ActorId, ActorType, Assumption, CausalPatch,
    EdgeKind, FrontierId, GraphOp, LandingAuthorization, NodeId, PatchCorrelation, PatchId,
    Principal, SemanticGraph, SemanticNode, VerificationResult, Witness,
};
use ket_crypto::change_set::{
    jcs_encode, member_patch_digest_hex, verify_mixed_audit_log_integrity, ApplicationConstraints,
    AuditLogEntry, AuthorizationContext, ChangeSetError, ChangeSetErrorCode, MemberPatchPayload,
    PersistentInvariant, PersistentInvariantKind, PreparedChangeSetCandidate, ReplayPolicy,
    SignedChangeSet,
};
use ket_crypto::{
    cert_digest_sha256, patch_digest_sha512, verify_patch_signature, AuthDecision, ShortLivedCert,
};
use ket_lang::replay_frontier_batch_on_repo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};

/// Metadata key recording the original reverted `patchId` on an inverse patch or singleton header.
pub const REVERT_OF_METADATA_KEY: &str = "ket.revertOf";
/// Metadata key recording the SHA-512 content digest of the reverted patch.
pub const REVERT_DIGEST_METADATA_KEY: &str = "ket.revertDigest";
/// Metadata key recording the immutable origin `changeSetId` of the reverted patch or change set.
pub const REVERT_ORIGIN_CHANGE_SET_METADATA_KEY: &str = "ket.revertOriginChangeSet";
/// Metadata key recording the immutable `membersRootSha512` of a reverted whole change set.
pub const REVERT_ORIGIN_ROOT_METADATA_KEY: &str = "ket.revertOriginRoot";
/// Metadata key recording the requested revert scope kind (`patch`, `patches`, `change_set`).
pub const REVERT_SCOPE_METADATA_KEY: &str = "ket.revertScope";
/// Metadata key binding the frontier-pinned preview digest (`rev_...`) to the signed inverse.
pub const REVERT_PREVIEW_ID_METADATA_KEY: &str = "ket.revertPreviewId";

/// Requested revert scope: explicit patch IDs or one whole change set (`never silently widened`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevertSelection {
    /// Revert one or more explicitly selected patch IDs.
    Patches { patch_ids: Vec<PatchId> },
    /// Revert every member of one committed v2 change set (`cs1_...`).
    ChangeSet { change_set_id: String },
}

impl RevertSelection {
    /// Return canonical scope classification (`"patch"`, `"patches"`, or `"change_set"`).
    pub const fn scope_kind(&self) -> &'static str {
        match self {
            Self::Patches { patch_ids } if patch_ids.len() == 1 => "patch",
            Self::Patches { .. } => "patches",
            Self::ChangeSet { .. } => "change_set",
        }
    }

    /// Return the requested `changeSetId` when reverting a whole change set.
    pub const fn requested_change_set_id(&self) -> Option<&str> {
        match self {
            Self::ChangeSet { change_set_id } => Some(change_set_id.as_str()),
            Self::Patches { .. } => None,
        }
    }
}

/// Request parameters for computing a frontier-pinned [`RevertPreview`].
#[derive(Debug, Clone)]
pub struct RevertPreviewRequest<'a> {
    pub selection: RevertSelection,
    pub actor_id: &'a str,
    pub actor_cert: Option<&'a ShortLivedCert>,
    pub target_track: Option<&'a str>,
    pub intent: Option<&'a str>,
    pub run_isolated_verification: bool,
}

/// Request parameters for preparing a client-signable inverse change set or v1 inverse patch.
#[derive(Debug, Clone)]
pub struct RevertPrepareOptions<'a> {
    pub selection: RevertSelection,
    pub actor_id: &'a str,
    pub actor_cert: Option<&'a ShortLivedCert>,
    pub target_track: Option<&'a str>,
    pub intent: Option<&'a str>,
    pub operation_id: &'a str,
    pub expected_preview_id: Option<&'a str>,
    pub expected_frontier: Option<&'a str>,
    pub expected_log_tip: Option<&'a str>,
}

/// Summary of one selected patch being inverted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedRevertPatch {
    pub patch_id: PatchId,
    pub author: ActorId,
    pub intent: String,
    pub frontier: FrontierId,
    pub log_index: usize,
    pub patch_digest_sha512: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_change_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count: Option<u32>,
    pub touched_nodes: Vec<NodeId>,
}

/// Summary of an origin v2 change set whose members intersect the revert selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginChangeSetSummary {
    pub change_set_id: String,
    pub author: ActorId,
    pub frontier: FrontierId,
    pub log_index: usize,
    pub member_count: u32,
    pub members_root_sha512: String,
    pub selected_member_patch_ids: Vec<PatchId>,
    pub active_sibling_patch_ids: Vec<PatchId>,
    pub whole_change_set_selected: bool,
}

/// Semantic node affected by the planned inverse operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedRevertNode {
    pub node_id: NodeId,
    pub module: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub inverse_operations: Vec<String>,
}

/// Classification of an unselected sibling sharing an origin change set with a selected patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertSiblingInfo {
    pub patch_id: PatchId,
    pub origin_change_set_id: String,
    pub member_index: u32,
    pub author: ActorId,
    pub intent: String,
    /// One of `"independent_active"`, `"causally_dependent"`, `"overlapping"`,
    /// `"invariant_coupled"`, `"excised"`, or `"shredded"`.
    pub status: String,
    pub remains_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Active downstream patch that semantically depends on one or more selected patches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownstreamDependentInfo {
    pub patch_id: PatchId,
    pub author: ActorId,
    pub frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_change_set_id: Option<String>,
    /// One of `"broken_assumption"`, `"dangling_reference"`, `"intra_change_set_parent"`,
    /// `"contract_or_symbol_dependency"`, `"witness_dependency"`, or `"read_dependency"`.
    pub kind: String,
    pub blocking: bool,
    pub dependency_nodes: Vec<NodeId>,
    pub reason: String,
}

/// Unselected later or concurrent patch overlapping a node mutated by a selected patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertOverlapInfo {
    pub selected_patch_id: PatchId,
    pub overlapping_patch_id: PatchId,
    pub overlapping_author: ActorId,
    pub overlapping_frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlapping_change_set_id: Option<String>,
    pub overlapping_nodes: Vec<NodeId>,
    pub reason: String,
}

/// Evaluation of a declared [`PersistentInvariant`] intersecting the revert selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistentInvariantCheck {
    pub invariant_id: String,
    pub kind: PersistentInvariantKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub origin_change_set_id: String,
    pub target_nodes: Vec<NodeId>,
    pub covered_target_nodes: Vec<NodeId>,
    pub uncovered_target_nodes: Vec<NodeId>,
    pub required_sibling_patch_ids: Vec<PatchId>,
    /// One of `"satisfied_all_targets_reverted"`, `"satisfied_unaffected"`,
    /// `"violated_partial_removal"`, `"violated_downstream_invariant"`,
    /// or `"violated_witness_removal"`.
    pub status: String,
    pub blocking: bool,
    pub reason: String,
}

/// Required `#401`/`#403` verification scope that will run before publishing the inverse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertVerificationScope {
    pub target_track: String,
    pub languages: Vec<String>,
    pub affected_modules: Vec<String>,
    pub affected_files: Vec<String>,
    pub witness_ids: Vec<String>,
    pub added_witness_ids: Vec<String>,
    pub removed_witness_ids: Vec<String>,
    pub test_suite_names: Vec<String>,
    pub landing_probe_names: Vec<String>,
    pub requires_independent_cosign: bool,
    pub required_cosign_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_verification_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preview_type_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preview_failed_witnesses: Vec<String>,
}

/// Authorization preflight summary computed at preview time (rechecked at execution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertAuthorizationPreview {
    pub actor_id: ActorId,
    pub target_track: String,
    pub allowed: bool,
    pub requires_independent_cosign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
}

/// Structured blocker preventing a clean revert without silently widening scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertBlocker {
    /// Deterministic category code (`"overlap"`, `"downstream_dependency"`,
    /// `"persistent_invariant"`, `"authorization_denied"`, `"verification_failed"`,
    /// `"conflict"`, `"pending_patches"`, `"shredded_member"`).
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_patch_ids: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_nodes: Vec<NodeId>,
}

/// Frontier-pinned preview returned by `ket revert --dry-run` and workspace preview APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertPreview {
    pub preview_id: String,
    pub workspace_id: String,
    pub pinned_frontier: FrontierId,
    pub pinned_log_tip: String,
    pub pinned_log_entry_count: usize,
    pub target_track: String,
    pub write_protocol: String,
    pub scope_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_change_set_id: Option<String>,
    pub selected_patches: Vec<SelectedRevertPatch>,
    pub origin_change_sets: Vec<OriginChangeSetSummary>,
    pub affected_nodes: Vec<AffectedRevertNode>,
    pub siblings: Vec<RevertSiblingInfo>,
    pub downstream_dependencies: Vec<DownstreamDependentInfo>,
    pub overlaps: Vec<RevertOverlapInfo>,
    pub persistent_invariants: Vec<PersistentInvariantCheck>,
    pub verification_scope: RevertVerificationScope,
    pub authorization: RevertAuthorizationPreview,
    pub executable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<RevertBlocker>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inverse_ops_digest_sha512: Option<String>,
}

/// Unsigned client-signable revert candidate produced by [`KetWorkspaceServer::prepare_revert_execution`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum PreparedRevertPayload {
    /// Activated v2 repository: sign one `ket-change-set-v1` envelope client-side.
    ChangeSet {
        candidate: Box<PreparedChangeSetCandidate>,
    },
    /// Default gated v1 repository: sign legacy `ket-patch-v1:` inverse patch(es) client-side.
    LegacyV1 {
        patches: Vec<CausalPatch>,
    },
}

/// Combined pinned preview and unsigned inverse payload ready for client ML-DSA-87 signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedRevertExecution {
    pub preview: RevertPreview,
    pub payload: PreparedRevertPayload,
}

/// Authoritative outcome returned after durable verified revert publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertExecutionOutcome {
    pub write_protocol: String,
    pub preview_id: String,
    pub base_frontier: FrontierId,
    pub frontier: FrontierId,
    pub merkle_root_hex: String,
    pub reverted_patch_ids: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverted_change_set_id: Option<String>,
    pub origin_change_set_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inverse_change_set_id: Option<String>,
    pub inverse_patch_ids: Vec<PatchId>,
    pub preserved_independent_siblings: Vec<PatchId>,
    pub deduplicated: bool,
}

#[derive(Debug, Clone)]
struct HistoricalPatchRecord {
    patch: CausalPatch,
    log_index: usize,
    frontier_index: usize,
    member_index: u32,
    member_count: u32,
    origin_change_set_id: Option<String>,
    patch_digest_sha512: String,
    excised: bool,
}

#[derive(Debug, Clone)]
struct OriginChangeSetRecord {
    change_set_id: String,
    author: ActorId,
    intent: String,
    frontier_index: usize,
    log_index: usize,
    member_count: u32,
    members_root_sha512: String,
    persistent_invariants: Vec<PersistentInvariant>,
    member_slots: Vec<OriginMemberSlot>,
}

#[derive(Debug, Clone)]
enum OriginMemberSlot {
    Retained {
        index: u32,
        patch_id: PatchId,
        author: ActorId,
        intent: String,
        excised: bool,
    },
    Shredded {
        index: u32,
        scope_id: Option<String>,
    },
}

struct MixedHistoryIndex {
    records: Vec<HistoricalPatchRecord>,
    by_patch_id: BTreeMap<PatchId, usize>,
    frontier_groups: Vec<Vec<usize>>,
    change_sets: BTreeMap<String, OriginChangeSetRecord>,
}

#[derive(Debug, Clone)]
struct PlannedInverseUnit {
    source_patch_ids: Vec<PatchId>,
    primary_patch_id: PatchId,
    primary_digest_sha512: String,
    origin_change_set_id: Option<String>,
    origin_intent: String,
    ops: Vec<GraphOp>,
    witnesses: Vec<Witness>,
    removed_witnesses: Vec<String>,
}

struct RevertPlanInternal {
    preview: RevertPreview,
    units: Vec<PlannedInverseUnit>,
    candidate_graph: Option<SemanticGraph>,
    target_track: String,
    effective_intent: String,
    requires_independent_cosign: bool,
}

const fn op_kind_name(op: &GraphOp) -> &'static str {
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

const fn is_structural_or_contract_change(op: &GraphOp) -> bool {
    matches!(
        op,
        GraphOp::RemoveNode { .. }
            | GraphOp::ChangeContract { .. }
            | GraphOp::RenameSymbol { .. }
            | GraphOp::MoveNode { .. }
            | GraphOp::ResolveSuperposition { .. }
    )
}

fn patch_referenced_nodes(patch: &CausalPatch) -> BTreeSet<NodeId> {
    let mut refs = BTreeSet::new();
    for rd in &patch.read_deps {
        refs.insert(rd.clone());
    }
    for assumption in &patch.assumes {
        match assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                refs.insert(node_id.clone());
            }
            Assumption::Query {
                expected_node_ids, ..
            } => {
                for id in expected_node_ids {
                    refs.insert(id.clone());
                }
            }
        }
    }
    for w in &patch.witnesses {
        for id in &w.target_nodes {
            refs.insert(id.clone());
        }
    }
    for op in &patch.mutates {
        match op {
            GraphOp::AddNode { node } => {
                for edge in &node.edges {
                    refs.insert(edge.to.to_string());
                }
            }
            GraphOp::MutateBody { new_edges, .. }
            | GraphOp::ChangeContract { new_edges, .. } => {
                for edge in new_edges {
                    refs.insert(edge.to.to_string());
                }
            }
            GraphOp::ResolveSuperposition { unified_edges, .. } => {
                for edge in unified_edges {
                    refs.insert(edge.to.to_string());
                }
            }
            _ => {}
        }
    }
    refs
}

fn compute_inverse_ops_for_patch(
    before: &SemanticGraph,
    patch: &CausalPatch,
) -> Result<Vec<GraphOp>, String> {
    let mut ops = Vec::with_capacity(patch.mutates.len());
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

fn compute_net_node_inverse_ops(
    before_node: Option<&SemanticNode>,
    current_node: Option<&SemanticNode>,
    before_graph: &SemanticGraph,
    node_id: &str,
) -> Vec<GraphOp> {
    match (before_node, current_node) {
        (None, None) => Vec::new(),
        (None, Some(_)) => vec![GraphOp::RemoveNode {
            node_id: node_id.to_owned(),
        }],
        (Some(old), None) => {
            let mut restored = old.clone();
            restored.id = before_graph.allocate_unique_id("restored", &old.module, &old.name);
            vec![GraphOp::AddNode { node: restored }]
        }
        (Some(old), Some(cur)) => {
            let mut ops = Vec::new();
            if old.name != cur.name {
                ops.push(GraphOp::RenameSymbol {
                    node_id: node_id.to_owned(),
                    new_name: old.name.clone(),
                });
            }
            if old.module != cur.module || old.file_path != cur.file_path {
                ops.push(GraphOp::MoveNode {
                    node_id: node_id.to_owned(),
                    target_module: old.module.to_string(),
                    target_file_path: old.file_path.as_deref().map(str::to_owned),
                });
            }
            if hash_contract(&old.contract) != hash_contract(&cur.contract) {
                ops.push(GraphOp::ChangeContract {
                    node_id: node_id.to_owned(),
                    new_contract: old.contract.clone(),
                    new_body: old.body.clone(),
                    new_edges: old.edges.clone(),
                    new_symbol_spans: old.is_span_indexed().then(|| old.symbol_spans.clone()),
                    new_blob_ref: old.blob_ref.as_deref().cloned(),
                });
            } else if hash_body(&old.body) != hash_body(&cur.body)
                || old.edges != cur.edges
                || old.blob_ref != cur.blob_ref
            {
                ops.push(GraphOp::MutateBody {
                    node_id: node_id.to_owned(),
                    new_body: old.body.clone(),
                    new_edges: old.edges.clone(),
                    new_symbol_spans: old.is_span_indexed().then(|| old.symbol_spans.clone()),
                    new_blob_ref: old.blob_ref.as_deref().cloned(),
                });
            }
            if old.projection() != cur.projection() {
                ops.push(GraphOp::SetProjection {
                    node_id: node_id.to_owned(),
                    projection: old.projection(),
                });
            }
            ops.sort_by_key(|op| matches!(op, GraphOp::SetProjection { .. }));
            ops
        }
    }
}

fn compute_preview_digest(payload: &Value) -> Result<String, String> {
    let bytes = jcs_encode(payload).map_err(|e| e.to_string())?;
    let digest = hex::encode(Sha256::digest(&bytes));
    Ok(format!("rev_{}", &digest[..32]))
}

fn compute_ops_digest_sha512(units: &[PlannedInverseUnit]) -> Result<String, String> {
    let canonical = json!(units
        .iter()
        .map(|u| {
            json!({
                "sourcePatchIds": u.source_patch_ids,
                "ops": u.ops,
                "witnesses": u.witnesses,
                "removedWitnesses": u.removed_witnesses,
            })
        })
        .collect::<Vec<_>>());
    let bytes = jcs_encode(&canonical).map_err(|e| e.to_string())?;
    Ok(hex::encode(Sha512::digest(&bytes)))
}

fn format_default_revert_intent(
    selection: &RevertSelection,
    selected_records: &[&HistoricalPatchRecord],
    origin_cs_map: &BTreeMap<String, OriginChangeSetRecord>,
) -> String {
    match selection {
        RevertSelection::ChangeSet { change_set_id } => {
            if let Some(cs) = origin_cs_map.get(change_set_id) {
                format!("Revert change set {change_set_id}: {}", cs.intent)
            } else {
                format!("Revert change set {change_set_id}")
            }
        }
        RevertSelection::Patches { .. } if selected_records.len() == 1 => {
            let rec = selected_records[0];
            format!("Revert {}: {}", rec.patch.id, rec.patch.intent)
        }
        RevertSelection::Patches { .. } => {
            let ids: Vec<&str> = selected_records
                .iter()
                .map(|r| r.patch.id.as_str())
                .collect();
            let joined = ids.join(", ");
            if joined.len() <= 160 {
                format!("Revert {} selected patches ({joined})", ids.len())
            } else {
                format!("Revert {} selected patches", ids.len())
            }
        }
    }
}

fn build_mixed_history_index(ws: &KetWorkspaceServer) -> WorkspaceResult<MixedHistoryIndex> {
    let entries = ws
        .audit_entries()
        .map_err(WorkspaceError::from_legacy_message)?;
    let expected_repo = ws
        .repository_binding()
        .map_err(|e| WorkspaceError::integrity_error(e.to_string()))?;
    let report = verify_mixed_audit_log_integrity(
        &entries,
        Some(&expected_repo),
        Some(&ws.keys),
        Some(&ws.access.issued_certs),
        ws.format_activation.as_ref(),
    );
    if !report.ok {
        return Err(WorkspaceError::integrity_error(format!(
            "Audit verification failed: {}",
            report.errors.join(", ")
        )));
    }

    let mut frontier_by_patch_id: BTreeMap<PatchId, usize> = BTreeMap::new();
    let count = ws.repo.frontier_index;
    for step in 1..=count {
        let fid = format!("F{step}");
        for pid in ws.repo.tip_patch_ids_at(&fid) {
            frontier_by_patch_id.insert(pid, step);
        }
    }

    let mut records = Vec::new();
    let mut by_patch_id = BTreeMap::new();
    let mut change_sets = BTreeMap::new();
    let mut active_indices_in_order = Vec::new();

    for entry in &entries {
        match entry {
            AuditLogEntry::V1(v1) => {
                let excised = ws.excised_patch_ids.contains(&v1.patch.id);
                let digest = patch_digest_sha512(&v1.patch)
                    .map_err(WorkspaceError::from_legacy_message)?;
                let rec_idx = records.len();
                let frontier_idx = frontier_by_patch_id
                    .get(&v1.patch.id)
                    .copied()
                    .unwrap_or(0);
                records.push(HistoricalPatchRecord {
                    patch: v1.patch.clone(),
                    log_index: v1.index,
                    frontier_index: frontier_idx,
                    member_index: 0,
                    member_count: 1,
                    origin_change_set_id: None,
                    patch_digest_sha512: digest,
                    excised,
                });
                by_patch_id.insert(v1.patch.id.clone(), rec_idx);
                if !excised {
                    active_indices_in_order.push(rec_idx);
                }
            }
            AuditLogEntry::V2(v2) => {
                let cs_id = v2.envelope.change_set_id.clone();
                let mut cs_frontier = 0usize;
                let mut slots = Vec::with_capacity(v2.members.len());
                for (m_idx, member) in v2.members.iter().enumerate() {
                    let excised = ws.excised_patch_ids.contains(&member.patch_id);
                    let digest = member_patch_digest_hex(member)
                        .map_err(|e| WorkspaceError::integrity_error(e.to_string()))?;
                    let frontier_idx = frontier_by_patch_id
                        .get(&member.patch_id)
                        .copied()
                        .unwrap_or(0);
                    if frontier_idx > 0 {
                        cs_frontier = frontier_idx;
                    }
                    let rec_idx = records.len();
                    records.push(HistoricalPatchRecord {
                        patch: member.to_causal_patch(),
                        log_index: v2.index,
                        frontier_index: frontier_idx,
                        member_index: m_idx as u32,
                        member_count: v2.envelope.header.member_count,
                        origin_change_set_id: Some(cs_id.clone()),
                        patch_digest_sha512: digest,
                        excised,
                    });
                    by_patch_id.insert(member.patch_id.clone(), rec_idx);
                    if !excised {
                        active_indices_in_order.push(rec_idx);
                    }
                    slots.push(OriginMemberSlot::Retained {
                        index: m_idx as u32,
                        patch_id: member.patch_id.clone(),
                        author: member.author.clone(),
                        intent: member.intent.clone(),
                        excised,
                    });
                }
                change_sets.insert(
                    cs_id.clone(),
                    OriginChangeSetRecord {
                        change_set_id: cs_id,
                        author: v2.envelope.header.author.clone(),
                        intent: v2.envelope.header.intent.clone(),
                        frontier_index: cs_frontier,
                        log_index: v2.index,
                        member_count: v2.envelope.header.member_count,
                        members_root_sha512: v2.envelope.header.members_root_sha512.clone(),
                        persistent_invariants: v2
                            .envelope
                            .header
                            .application_constraints
                            .persistent_invariants
                            .clone(),
                        member_slots: slots,
                    },
                );
            }
            AuditLogEntry::V2Shredded(shredded) => {
                let cs_id = shredded.envelope.change_set_id.clone();
                let mut cs_frontier = 0usize;
                let mut retained_by_slot: BTreeMap<u32, &MemberPatchPayload> = BTreeMap::new();
                for (slot, member) in &shredded.retained_members {
                    retained_by_slot.insert(*slot, member);
                }
                let mut tombstone_by_slot: BTreeMap<u32, Option<String>> = BTreeMap::new();
                for tomb in &shredded.tombstones {
                    tombstone_by_slot.insert(tomb.index, tomb.shredded_scope_id.clone());
                }
                let mut slots = Vec::with_capacity(shredded.envelope.header.member_count as usize);
                for slot in 0..shredded.envelope.header.member_count {
                    if let Some(member) = retained_by_slot.get(&slot) {
                        let excised = ws.excised_patch_ids.contains(&member.patch_id);
                        let digest = member_patch_digest_hex(member)
                            .map_err(|e| WorkspaceError::integrity_error(e.to_string()))?;
                        let frontier_idx = frontier_by_patch_id
                            .get(&member.patch_id)
                            .copied()
                            .unwrap_or(0);
                        if frontier_idx > 0 {
                            cs_frontier = frontier_idx;
                        }
                        let rec_idx = records.len();
                        records.push(HistoricalPatchRecord {
                            patch: member.to_causal_patch(),
                            log_index: shredded.index,
                            frontier_index: frontier_idx,
                            member_index: slot,
                            member_count: shredded.envelope.header.member_count,
                            origin_change_set_id: Some(cs_id.clone()),
                            patch_digest_sha512: digest,
                            excised,
                        });
                        by_patch_id.insert(member.patch_id.clone(), rec_idx);
                        if !excised {
                            active_indices_in_order.push(rec_idx);
                        }
                        slots.push(OriginMemberSlot::Retained {
                            index: slot,
                            patch_id: member.patch_id.clone(),
                            author: member.author.clone(),
                            intent: member.intent.clone(),
                            excised,
                        });
                    } else {
                        slots.push(OriginMemberSlot::Shredded {
                            index: slot,
                            scope_id: tombstone_by_slot.get(&slot).cloned().flatten(),
                        });
                    }
                }
                change_sets.insert(
                    cs_id.clone(),
                    OriginChangeSetRecord {
                        change_set_id: cs_id,
                        author: shredded.envelope.header.author.clone(),
                        intent: shredded.envelope.header.intent.clone(),
                        frontier_index: cs_frontier,
                        log_index: shredded.index,
                        member_count: shredded.envelope.header.member_count,
                        members_root_sha512: shredded
                            .envelope
                            .header
                            .members_root_sha512
                            .clone(),
                        persistent_invariants: shredded
                            .envelope
                            .header
                            .application_constraints
                            .persistent_invariants
                            .clone(),
                        member_slots: slots,
                    },
                );
            }
        }
    }

    let mut frontier_groups = vec![Vec::new(); count + 1];
    let mut cursor = 0usize;
    for step in 1..=count {
        let fid = format!("F{step}");
        let tips = ws.repo.tip_patch_ids_at(&fid);
        let group: Vec<usize> = if !tips.is_empty() {
            let mut g = Vec::with_capacity(tips.len());
            for tid in &tips {
                let Some(&rec_idx) = by_patch_id.get(tid) else {
                    return Err(WorkspaceError::integrity_error(format!(
                        "Missing audit entry for tip patch '{tid}' at {fid}"
                    )));
                };
                g.push(rec_idx);
            }
            cursor += tips.len();
            g
        } else if active_indices_in_order.len() == count {
            let g = vec![active_indices_in_order[step - 1]];
            cursor = step;
            g
        } else if let Some(cp) = ws
            .object_store
            .load_named_checkpoint(&fid)
            .map_err(WorkspaceError::from_legacy_message)?
        {
            let mut g = Vec::new();
            while cursor < active_indices_in_order.len() {
                let rec_idx = active_indices_in_order[cursor];
                if records[rec_idx].log_index < cp.log_entry_count {
                    g.push(rec_idx);
                    cursor += 1;
                } else {
                    break;
                }
            }
            g
        } else {
            return Err(WorkspaceError::integrity_error(format!(
                "Missing audit boundary for {fid}"
            )));
        };
        for &rec_idx in &group {
            records[rec_idx].frontier_index = step;
            if let Some(ref cs_id) = records[rec_idx].origin_change_set_id {
                if let Some(cs_rec) = change_sets.get_mut(cs_id) {
                    cs_rec.frontier_index = step;
                }
            }
        }
        frontier_groups[step] = group;
    }

    Ok(MixedHistoryIndex {
        records,
        by_patch_id,
        frontier_groups,
        change_sets,
    })
}

fn graph_at_frontier_step(
    ws: &KetWorkspaceServer,
    history: &MixedHistoryIndex,
    step: usize,
) -> WorkspaceResult<SemanticGraph> {
    if step == 0 {
        return Ok(ws.genesis_graph.clone());
    }
    if step == ws.repo.frontier_index {
        return Ok(ws.repo.graph.clone());
    }
    let fid = format!("F{step}");
    if let Some(graph) = ws
        .load_frontier_snapshot_readonly(&fid)
        .map_err(WorkspaceError::from_legacy_message)?
    {
        return Ok(graph);
    }
    let mut graph = ws.genesis_graph.clone();
    for (n, group) in history.frontier_groups.iter().enumerate().take(step + 1).skip(1) {
        let patches: Vec<CausalPatch> = group
            .iter()
            .map(|&idx| history.records[idx].patch.clone())
            .collect();
        let replay = apply_patch_set(&graph, &patches);
        if !replay.structural_conflicts.is_empty()
            || !replay.superpositions.is_empty()
            || !replay.causal_conflicts.is_empty()
        {
            return Err(WorkspaceError::integrity_error(format!(
                "Cannot replay F{n} cleanly"
            )));
        }
        graph = replay.graph;
    }
    Ok(graph)
}

fn witnesses_registered_before_step(
    ws: &KetWorkspaceServer,
    history: &MixedHistoryIndex,
    step: usize,
) -> BTreeMap<String, Witness> {
    let mut map: BTreeMap<String, Witness> = BTreeMap::new();
    for n in 1..step {
        for &rec_idx in &history.frontier_groups[n] {
            let patch = &history.records[rec_idx].patch;
            for rem in &patch.removed_witnesses {
                map.remove(rem);
            }
            for w in &patch.witnesses {
                map.insert(w.id.clone(), w.clone());
            }
        }
    }
    for w in &ws.repo.registered_witnesses {
        let introduced_at_or_after = history.records.iter().any(|r| {
            !r.excised
                && r.frontier_index >= step
                && r.patch.witnesses.iter().any(|pw| pw.id == w.id)
        });
        if !introduced_at_or_after {
            map.entry(w.id.clone()).or_insert_with(|| w.clone());
        }
    }
    map
}

fn resolve_selection_indices(
    history: &MixedHistoryIndex,
    selection: &RevertSelection,
) -> WorkspaceResult<(Vec<usize>, Vec<RevertBlocker>)> {
    let mut selected_indices = Vec::new();
    let mut seen = BTreeSet::new();
    let mut blockers = Vec::new();

    match selection {
        RevertSelection::Patches { patch_ids } => {
            if patch_ids.is_empty() {
                return Err(WorkspaceError::invalid_invocation(
                    "Revert requires at least one patch ID or --change-set <changeSetId>",
                ));
            }
            for pid in patch_ids {
                let trimmed = pid.trim();
                if trimmed.is_empty() {
                    return Err(WorkspaceError::invalid_invocation(
                        "Revert patch ID must not be empty",
                    ));
                }
                let Some(&rec_idx) = history.by_patch_id.get(trimmed) else {
                    return Err(WorkspaceError::missing_dependency(format!(
                        "Unknown or excised patch {trimmed}"
                    )));
                };
                if history.records[rec_idx].excised || history.records[rec_idx].frontier_index == 0
                {
                    return Err(WorkspaceError::missing_dependency(format!(
                        "Unknown or excised patch {trimmed}"
                    )));
                }
                if seen.insert(rec_idx) {
                    selected_indices.push(rec_idx);
                }
            }
        }
        RevertSelection::ChangeSet { change_set_id } => {
            let trimmed = change_set_id.trim();
            if trimmed.is_empty() {
                return Err(WorkspaceError::invalid_invocation(
                    "changeSetId must not be empty",
                ));
            }
            let Some(cs_rec) = history.change_sets.get(trimmed) else {
                return Err(WorkspaceError::missing_dependency(format!(
                    "Unknown change set {trimmed}"
                )));
            };
            for slot in &cs_rec.member_slots {
                match slot {
                    OriginMemberSlot::Retained {
                        patch_id, excised, ..
                    } => {
                        if *excised {
                            blockers.push(RevertBlocker {
                                code: "shredded_member".to_owned(),
                                message: format!(
                                    "Cannot revert whole change set '{trimmed}': member '{patch_id}' was already excised; explicitly select surviving patch IDs instead"
                                ),
                                related_patch_ids: vec![patch_id.clone()],
                                related_nodes: Vec::new(),
                            });
                            continue;
                        }
                        if let Some(&rec_idx) = history.by_patch_id.get(patch_id) {
                            if seen.insert(rec_idx) {
                                selected_indices.push(rec_idx);
                            }
                        }
                    }
                    OriginMemberSlot::Shredded { index, scope_id } => {
                        blockers.push(RevertBlocker {
                            code: "shredded_member".to_owned(),
                            message: format!(
                                "Cannot revert whole change set '{trimmed}': member slot {index}{} was crypto-shredded; explicitly select surviving patch IDs instead",
                                scope_id
                                    .as_deref()
                                    .map_or_else(String::new, |s| format!(" (scope '{s}')"))
                            ),
                            related_patch_ids: Vec::new(),
                            related_nodes: Vec::new(),
                        });
                    }
                }
            }
            if selected_indices.is_empty() && blockers.is_empty() {
                return Err(WorkspaceError::missing_dependency(format!(
                    "Change set {trimmed} has no active members to revert"
                )));
            }
        }
    }

    selected_indices.sort_by_key(|&idx| {
        let rec = &history.records[idx];
        (rec.frontier_index, rec.log_index, rec.member_index)
    });
    Ok((selected_indices, blockers))
}

impl KetWorkspaceServer {
    /// Compute a frontier-pinned [`RevertPreview`] without mutating workspace state (`#392`).
    pub fn preview_revert(
        &self,
        req: &RevertPreviewRequest<'_>,
    ) -> WorkspaceResult<RevertPreview> {
        let plan = self.build_revert_plan(req)?;
        Ok(plan.preview)
    }

    /// Prepare a client-signable inverse change set (on activated v2 stores) or legacy v1
    /// inverse patch(es) (on default gated stores), verifying frontier pinning, `--plan`
    /// freshness, and live authorization (`#392`).
    pub fn prepare_revert_execution(
        &self,
        opts: &RevertPrepareOptions<'_>,
    ) -> WorkspaceResult<PreparedRevertExecution> {
        if let Some(expected_frontier) = opts.expected_frontier {
            let live_frontier = self.repo.frontier_id();
            if live_frontier != expected_frontier {
                return Err(WorkspaceError::conflict(format!(
                    "Stale revert preview: pinned frontier '{expected_frontier}' is behind live frontier '{live_frontier}'; re-run preview (`ket revert --dry-run`) against {live_frontier}"
                )));
            }
        }
        if let Some(expected_tip) = opts.expected_log_tip {
            let live_tip = self.audit_tip_hash();
            if live_tip != expected_tip {
                return Err(WorkspaceError::conflict(
                    "Stale revert preview: audit log tip changed since preview; re-run preview (`ket revert --dry-run`)",
                ));
            }
        }

        let plan = self.build_revert_plan(&RevertPreviewRequest {
            selection: opts.selection.clone(),
            actor_id: opts.actor_id,
            actor_cert: opts.actor_cert,
            target_track: opts.target_track,
            intent: opts.intent,
            run_isolated_verification: true,
        })?;

        if let Some(expected_plan) = opts.expected_preview_id {
            if plan.preview.preview_id != expected_plan {
                return Err(WorkspaceError::conflict(format!(
                    "Stale revert preview plan '{expected_plan}': current workspace state at {} produces plan '{}'; re-run `ket revert --dry-run` to review updated impact",
                    plan.preview.pinned_frontier, plan.preview.preview_id
                )));
            }
        }

        if !plan.preview.authorization.allowed {
            return Err(WorkspaceError::permission_denied(
                plan.preview
                    .authorization
                    .denial_reason
                    .unwrap_or_else(|| format!("Actor '{}' is not authorized to revert", opts.actor_id)),
            ));
        }

        if !plan.preview.blockers.is_empty() {
            return Err(Self::revert_blocker_error(&plan.preview));
        }

        if plan.units.is_empty() {
            return Err(WorkspaceError::conflict(
                "Revert produced no inverse operations",
            ));
        }

        let pinned_frontier = plan.preview.pinned_frontier.clone();
        let target_track = plan.target_track.clone();
        let payload = if self.change_set_publication_active() {
            let candidate = self.build_revert_change_set_candidate(
                &plan,
                opts.actor_id,
                opts.actor_cert,
                opts.operation_id,
                &pinned_frontier,
                &target_track,
            )?;
            PreparedRevertPayload::ChangeSet {
                candidate: Box::new(candidate),
            }
        } else {
            let patches = self.build_revert_v1_patches(
                &plan,
                opts.actor_id,
                opts.operation_id,
                &pinned_frontier,
                &target_track,
            )?;
            PreparedRevertPayload::LegacyV1 { patches }
        };

        Ok(PreparedRevertExecution {
            preview: plan.preview,
            payload,
        })
    }

    /// Execute a client-signed `ket-change-set-v1` inverse change set with `#401`/`#403`
    /// pre-publication verification, strict stale-frontier rejection, and live authorization
    /// recheck under `.ket/lock` (`#392`).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_signed_revert_change_set(
        &mut self,
        signed: &SignedChangeSet,
        selection: &RevertSelection,
        expected_preview_id: Option<&str>,
        expected_frontier: &str,
        expected_log_tip: Option<&str>,
        options: &ChangeSetPublicationOptions<'_>,
    ) -> WorkspaceResult<RevertExecutionOutcome> {
        if !self.change_set_publication_active() {
            return Err(WorkspaceError::permission_denied(
                "ket-change-set-v1 writes are gated on this repository; activate v2 via FormatActivationRecord or use v1 revert",
            ));
        }

        let mut check_opts = options.clone();
        check_opts.verify.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
        {
            let _lock = self
                .lock_current()
                .map_err(WorkspaceError::from_legacy_message)?;
            if let Ok(Some(dedup)) = self.check_committed_idempotency_public(signed, &check_opts) {
                let origin_cs_ids = collect_origin_change_set_ids_from_signed(signed);
                let reverted_patch_ids = collect_reverted_patch_ids_from_signed(signed);
                let preserved = self.compute_preserved_siblings_for_selection(selection);
                return Ok(RevertExecutionOutcome {
                    write_protocol: "ket-change-set-v1".to_owned(),
                    preview_id: signed
                        .envelope
                        .header
                        .metadata
                        .get(REVERT_PREVIEW_ID_METADATA_KEY)
                        .cloned()
                        .unwrap_or_default(),
                    base_frontier: signed.envelope.header.base_frontier.clone(),
                    frontier: dedup.frontier,
                    merkle_root_hex: dedup.merkle_root_hex,
                    reverted_patch_ids,
                    reverted_change_set_id: selection
                        .requested_change_set_id()
                        .map(str::to_owned),
                    origin_change_set_ids: origin_cs_ids,
                    inverse_change_set_id: Some(dedup.change_set_id),
                    inverse_patch_ids: dedup.member_patch_ids,
                    preserved_independent_siblings: preserved,
                    deduplicated: true,
                });
            }
        }

        let live_frontier = self.repo.frontier_id();
        if live_frontier != expected_frontier
            || signed.envelope.header.base_frontier != live_frontier
        {
            return Err(WorkspaceError::conflict(format!(
                "Stale inverse change set: signed baseFrontier '{}' / expected '{}' does not match current frontier '{}'; re-run `ket revert --dry-run`",
                signed.envelope.header.base_frontier, expected_frontier, live_frontier
            )));
        }
        if let Some(tip) = expected_log_tip {
            let live_tip = self.audit_tip_hash();
            if live_tip != tip {
                return Err(WorkspaceError::conflict(
                    "Stale inverse change set: audit log tip advanced since preparation; re-run `ket revert --dry-run`",
                ));
            }
        }

        let author = &signed.envelope.header.author;
        let target_track = options
            .verify
            .expected_target_track
            .unwrap_or(&signed.envelope.header.authorization_context.target_track);
        let fresh_plan = self.build_revert_plan(&RevertPreviewRequest {
            selection: selection.clone(),
            actor_id: author,
            actor_cert: options.verify.author_cert,
            target_track: Some(target_track),
            intent: Some(&signed.envelope.header.intent),
            run_isolated_verification: false,
        })?;

        if let Some(plan_id) = expected_preview_id {
            if fresh_plan.preview.preview_id != plan_id {
                return Err(WorkspaceError::conflict(format!(
                    "Stale revert preview plan '{plan_id}': current plan at {} is '{}'; re-run `ket revert --dry-run`",
                    fresh_plan.preview.pinned_frontier, fresh_plan.preview.preview_id
                )));
            }
            if let Some(header_plan) = signed
                .envelope
                .header
                .metadata
                .get(REVERT_PREVIEW_ID_METADATA_KEY)
            {
                if header_plan != plan_id {
                    return Err(WorkspaceError::conflict(format!(
                        "Signed inverse change set binds previewId '{header_plan}' instead of requested '{plan_id}'"
                    )));
                }
            }
        }

        if !fresh_plan.preview.authorization.allowed {
            return Err(WorkspaceError::permission_denied(
                fresh_plan
                    .preview
                    .authorization
                    .denial_reason
                    .unwrap_or_else(|| format!("Actor '{author}' is not authorized to revert")),
            ));
        }
        if !fresh_plan.preview.blockers.is_empty() {
            return Err(Self::revert_blocker_error(&fresh_plan.preview));
        }

        Self::validate_signed_inverse_matches_plan(signed, &fresh_plan)?;

        let mut publish_opts = options.clone();
        publish_opts.verify.expected_base_frontier = Some(expected_frontier);
        publish_opts.verify.expected_target_track = Some(target_track);
        publish_opts.retry_policy = CommitRetryPolicy {
            max_retries: 0,
            ..options.retry_policy
        };

        let outcome = self
            .land_signed_change_set_for_publication(signed, &publish_opts)
            .map_err(|e| map_change_set_err_to_workspace_err(&e))?;

        match outcome {
            ChangeSetPublicationOutcome::Landed { report, .. } => {
                let preserved = fresh_plan
                    .preview
                    .siblings
                    .iter()
                    .filter(|s| s.remains_active && s.status == "independent_active")
                    .map(|s| s.patch_id.clone())
                    .collect();
                let origin_cs_ids = fresh_plan
                    .preview
                    .origin_change_sets
                    .iter()
                    .map(|cs| cs.change_set_id.clone())
                    .collect();
                let reverted_patch_ids = fresh_plan
                    .preview
                    .selected_patches
                    .iter()
                    .map(|p| p.patch_id.clone())
                    .collect();
                Ok(RevertExecutionOutcome {
                    write_protocol: "ket-change-set-v1".to_owned(),
                    preview_id: fresh_plan.preview.preview_id,
                    base_frontier: signed.envelope.header.base_frontier.clone(),
                    frontier: report.frontier,
                    merkle_root_hex: report.merkle_root_hex,
                    reverted_patch_ids,
                    reverted_change_set_id: selection
                        .requested_change_set_id()
                        .map(str::to_owned),
                    origin_change_set_ids: origin_cs_ids,
                    inverse_change_set_id: Some(report.change_set_id),
                    inverse_patch_ids: report.member_patch_ids,
                    preserved_independent_siblings: preserved,
                    deduplicated: report.deduplicated,
                })
            }
            ChangeSetPublicationOutcome::VerificationFailed { verification, .. } => {
                Err(Self::format_revert_verification_error(&verification))
            }
            ChangeSetPublicationOutcome::CausalConflict {
                causal_conflicts, ..
            } => Err(WorkspaceError::conflict(format!(
                "Revert blocked by {} causal conflict(s): {}",
                causal_conflicts.len(),
                causal_conflicts
                    .iter()
                    .map(|c| c.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ))),
            ChangeSetPublicationOutcome::StructuralConflict {
                structural_conflicts,
                ..
            } => Err(WorkspaceError::conflict(format!(
                "Revert blocked by {} structural conflict(s): {}",
                structural_conflicts.len(),
                structural_conflicts
                    .iter()
                    .map(|c| c.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ))),
            ChangeSetPublicationOutcome::Superposition { superpositions, .. } => {
                Err(WorkspaceError::conflict(format!(
                    "Revert blocked by {} conflicting superposition(s) on [{}]; supply a verified correction instead",
                    superpositions.len(),
                    superpositions
                        .iter()
                        .map(|s| s.node_id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )))
            }
            ChangeSetPublicationOutcome::Contention { contention, .. } => {
                Err(WorkspaceError::conflict(format!(
                    "Stale revert candidate: store advanced from {} to {} during verification ({}); re-run `ket revert --dry-run`",
                    contention.initial_frontier, contention.latest_frontier, contention.reason
                )))
            }
            ChangeSetPublicationOutcome::Cancelled { reason, .. } => {
                Err(WorkspaceError::general(format!("Revert cancelled: {reason}")))
            }
            ChangeSetPublicationOutcome::Queued { .. } => Err(WorkspaceError::invalid_invocation(
                "Revert inverse change sets must use solveMode='immediate'",
            )),
        }
    }

    /// Execute client-signed legacy v1 inverse patch(es) on a default gated v1 repository,
    /// enforcing stale-frontier pinning, live authorization recheck, and `#401`/`#403`
    /// pre-publication isolated verification (`#392`).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_signed_v1_revert(
        &mut self,
        signed_patches: &[CausalPatch],
        selection: &RevertSelection,
        target_track: &str,
        actor_cert: Option<&ShortLivedCert>,
        expected_preview_id: Option<&str>,
        expected_frontier: &str,
        expected_log_tip: Option<&str>,
    ) -> WorkspaceResult<RevertExecutionOutcome> {
        if signed_patches.is_empty() {
            return Err(WorkspaceError::invalid_invocation(
                "Revert requires at least one signed inverse patch",
            ));
        }
        let author = signed_patches[0].author.clone();
        if signed_patches.iter().any(|p| p.author != author) {
            return Err(WorkspaceError::permission_denied(
                "All inverse patches in one revert must share a single reverting actor",
            ));
        }
        for patch in signed_patches {
            let Some(key) = self.keys.get(&patch.author) else {
                return Err(WorkspaceError::permission_denied(format!(
                    "Unknown reverting actor '{}'",
                    patch.author
                )));
            };
            if !verify_patch_signature(patch, key) {
                return Err(WorkspaceError::permission_denied(format!(
                    "Invalid ML-DSA-87 signature on inverse patch '{}'",
                    patch.id
                )));
            }
        }

        let live_frontier = self.repo.frontier_id();
        if live_frontier != expected_frontier
            || signed_patches
                .iter()
                .any(|p| p.base_frontier != live_frontier)
        {
            return Err(WorkspaceError::conflict(format!(
                "Stale inverse revert: expected frontier '{expected_frontier}' does not match current frontier '{live_frontier}'; re-run `ket revert --dry-run`"
            )));
        }
        if let Some(tip) = expected_log_tip {
            if self.audit_tip_hash() != tip {
                return Err(WorkspaceError::conflict(
                    "Stale inverse revert: audit log tip changed since preview; re-run `ket revert --dry-run`",
                ));
            }
        }

        let fresh_plan = self.build_revert_plan(&RevertPreviewRequest {
            selection: selection.clone(),
            actor_id: &author,
            actor_cert,
            target_track: Some(target_track),
            intent: Some(&signed_patches[0].intent),
            run_isolated_verification: false,
        })?;

        if let Some(plan_id) = expected_preview_id {
            if fresh_plan.preview.preview_id != plan_id {
                return Err(WorkspaceError::conflict(format!(
                    "Stale revert preview plan '{plan_id}': current plan at {} is '{}'; re-run `ket revert --dry-run`",
                    fresh_plan.preview.pinned_frontier, fresh_plan.preview.preview_id
                )));
            }
        }
        if !fresh_plan.preview.authorization.allowed {
            return Err(WorkspaceError::permission_denied(
                fresh_plan
                    .preview
                    .authorization
                    .denial_reason
                    .unwrap_or_else(|| format!("Actor '{author}' is not authorized to revert")),
            ));
        }
        if !fresh_plan.preview.blockers.is_empty() {
            return Err(Self::revert_blocker_error(&fresh_plan.preview));
        }

        let mut candidate_repo = self.repo.clone();
        replay_frontier_batch_on_repo(&self.registry, &mut candidate_repo, signed_patches)
            .map_err(|e| WorkspaceError::conflict(format!("Inverse replay failed: {e}")))?;
        let tip_ids = candidate_repo.tip_patch_ids_at(&candidate_repo.frontier_id());
        let stale_conflicts = candidate_repo
            .graph
            .collect_stale_assumption_conflicts(&tip_ids);
        if !stale_conflicts.is_empty() {
            return Err(WorkspaceError::conflict(format!(
                "Revert blocked by {} assumption conflict(s): {}",
                stale_conflicts.len(),
                stale_conflicts
                    .iter()
                    .map(|c| c.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }

        let witnesses = collect_post_revert_witnesses(&candidate_repo, signed_patches);
        let redaction = self.redaction_snapshot();
        let mut pending_certs = self.pending_certs.clone();
        if let Some(cert) = actor_cert {
            for patch in signed_patches {
                pending_certs.insert(patch.id.clone(), (cert.clone(), target_track.to_owned()));
            }
        }
        let verification = Checks {
            security: &self.security,
            registry: &self.registry,
            warm: &self.warm_verifiers,
            cache: &self.verification_cache,
            verified_clean_roots: &self.verified_clean_roots,
            scope: "repo",
            custom: self.custom_verifier.as_ref(),
            custom_fp: &self.custom_verifier_fingerprint,
            tests: &self.tests,
            deps: &self.deps,
            local: None,
            policies: &self.policies,
            pending_certs: &pending_certs,
            override_allow_network: None,
            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            bypass_cache: false,
            cancel: self.verification_cancel.as_ref(),
            injected_secrets: None,
            redaction: Some(&redaction),
        }
        .verify_for_track(
            &candidate_repo,
            &candidate_repo.graph,
            &witnesses,
            signed_patches,
            Some(target_track),
        );

        if !verification.ok {
            if let Some(first) = signed_patches.first() {
                self.record_blocked_landing(first, target_track, &verification);
            }
            return Err(Self::format_revert_verification_error(&verification));
        }

        let cert_val = match actor_cert {
            Some(c) => serde_json::to_value(c)
                .map_err(|e| WorkspaceError::general(format!("Encode actor cert: {e}")))?,
            None => Value::Null,
        };
        let lock = self
            .lock_current()
            .map_err(WorkspaceError::from_legacy_message)?;
        if self.repo.frontier_id() != expected_frontier {
            drop(lock);
            return Err(WorkspaceError::conflict(format!(
                "Stale inverse revert: store advanced from '{expected_frontier}' to '{}' during verification; re-run `ket revert --dry-run`",
                self.repo.frontier_id()
            )));
        }
        let (_key, eff) = self
            .resolve_actor_authority(&author, &cert_val)
            .map_err(|(reason, decision)| {
                WorkspaceError::permission_denied(decision.map_or(reason, |d| d.as_oracle_str()))
            })?;
        for patch in signed_patches {
            self.validate_patch_paths(patch)
                .map_err(WorkspaceError::permission_denied)?;
            edit::postcheck_ops_policy(
                &self.repo.graph,
                &self.repo.graph,
                &patch.mutates,
                &eff.policy,
                &author,
            )
            .map_err(WorkspaceError::permission_denied)?;
            self.validate_patch_info_flow_against(&self.repo.graph, patch)
                .map_err(WorkspaceError::permission_denied)?;
            self.inspect_effects(patch, actor_cert)
                .map_err(WorkspaceError::permission_denied)?;
            let decision = eff.authorize(self, patch, target_track);
            if decision != AuthDecision::Allowed {
                return Err(WorkspaceError::permission_denied(format!(
                    "Security policy rejected inverse patch '{}': {decision:?}",
                    patch.id
                )));
            }
        }

        let mut old_repo = self.repo.clone();
        let old_track_state = self.tracks.export_persisted_state();
        let old_finality = self.finality.clone();
        let old_metrics = self.metrics.clone();
        let old_counter = self.patch_counter;
        let log_path = self.store_root.join(".ket/log.jsonl");

        for node in candidate_repo.graph.nodes.values() {
            self.object_store
                .put_node_blob_locked(node)
                .map_err(WorkspaceError::from_legacy_message)?;
        }

        let relink_registry = &self.registry;
        let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
            let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
            relink_registry
                .relink_incremental(graph, &touched)
                .map(|_| ())
        };
        let settle_reason = if self.tests.has_any_landing_probes(Some(target_track)) {
            "All required checks and behavioral probes passed before revert publication"
        } else {
            "All required checks passed before revert publication"
        };

        for patch in signed_patches {
            self.tracks.record_patch(patch.clone());
            if let Err(err) = self
                .tracks
                .land_in_track_with(target_track, patch.clone(), relink_step)
            {
                std::mem::swap(&mut self.repo, &mut old_repo);
                self.tracks.restore_persisted_state(old_track_state);
                self.finality = old_finality;
                self.metrics = old_metrics;
                if let Ok(reloaded) = ket_crypto::PatchLogStore::open_locked(log_path, &lock) {
                    self.log = reloaded;
                }
                self.patch_counter = old_counter;
                return Err(WorkspaceError::conflict(format!(
                    "Failed to record inverse patch on track '{target_track}': {err}"
                )));
            }
            if let Err(err) = self.log.stage(patch.clone()) {
                std::mem::swap(&mut self.repo, &mut old_repo);
                self.tracks.restore_persisted_state(old_track_state);
                self.finality = old_finality;
                self.metrics = old_metrics;
                if let Ok(reloaded) = ket_crypto::PatchLogStore::open_locked(log_path, &lock) {
                    self.log = reloaded;
                }
                self.patch_counter = old_counter;
                return Err(WorkspaceError::from_legacy_message(err));
            }
        }

        let new_frontier = candidate_repo.frontier_id();
        let new_merkle_root = candidate_repo.graph.merkle_root_hex();
        self.repo = candidate_repo;
        self.patch_counter = self.patch_counter.saturating_add(signed_patches.len());
        for patch in signed_patches {
            self.finality.settle_with_reason(&patch.id, settle_reason);
            self.metrics.record("edit_collapsed", None, &patch.id);
        }
        self.refresh_goals();
        if let Err(err) = self.publish_locked() {
            std::mem::swap(&mut self.repo, &mut old_repo);
            self.tracks.restore_persisted_state(old_track_state);
            self.finality = old_finality;
            self.metrics = old_metrics;
            if let Ok(reloaded) = ket_crypto::PatchLogStore::open_locked(log_path, &lock) {
                self.log = reloaded;
            }
            self.patch_counter = old_counter;
            return Err(WorkspaceError::from_legacy_message(err));
        }
        let ket_dir = self.store_root.join(".ket");
        self.disk_revision
            .set(crate::transaction::revision(&ket_dir).ok());
        drop(lock);

        Ok(RevertExecutionOutcome {
            write_protocol: "ket-patch-v1".to_owned(),
            preview_id: fresh_plan.preview.preview_id,
            base_frontier: expected_frontier.to_owned(),
            frontier: new_frontier,
            merkle_root_hex: new_merkle_root,
            reverted_patch_ids: fresh_plan
                .preview
                .selected_patches
                .iter()
                .map(|p| p.patch_id.clone())
                .collect(),
            reverted_change_set_id: selection
                .requested_change_set_id()
                .map(str::to_owned),
            origin_change_set_ids: fresh_plan
                .preview
                .origin_change_sets
                .iter()
                .map(|cs| cs.change_set_id.clone())
                .collect(),
            inverse_change_set_id: None,
            inverse_patch_ids: signed_patches.iter().map(|p| p.id.clone()).collect(),
            preserved_independent_siblings: fresh_plan
                .preview
                .siblings
                .iter()
                .filter(|s| s.remains_active && s.status == "independent_active")
                .map(|s| s.patch_id.clone())
                .collect(),
            deduplicated: false,
        })
    }

    fn compute_preserved_siblings_for_selection(&self, selection: &RevertSelection) -> Vec<PatchId> {
        let Ok(history) = build_mixed_history_index(self) else {
            return Vec::new();
        };
        let Ok((selected, _)) = resolve_selection_indices(&history, selection) else {
            return Vec::new();
        };
        let selected_ids: BTreeSet<&str> = selected
            .iter()
            .map(|&idx| history.records[idx].patch.id.as_str())
            .collect();
        let mut out = Vec::new();
        let mut origin_cs_ids = BTreeSet::new();
        for &idx in &selected {
            if let Some(ref cs_id) = history.records[idx].origin_change_set_id {
                origin_cs_ids.insert(cs_id.as_str());
            }
        }
        for cs_id in origin_cs_ids {
            if let Some(cs) = history.change_sets.get(cs_id) {
                for slot in &cs.member_slots {
                    if let OriginMemberSlot::Retained {
                        patch_id, excised, ..
                    } = slot
                    {
                        if !*excised && !selected_ids.contains(patch_id.as_str()) {
                            out.push(patch_id.clone());
                        }
                    }
                }
            }
        }
        out
    }

    fn build_revert_plan(
        &self,
        req: &RevertPreviewRequest<'_>,
    ) -> WorkspaceResult<RevertPlanInternal> {
        let history = build_mixed_history_index(self)?;
        let (selected_indices, mut blockers) =
            resolve_selection_indices(&history, &req.selection)?;

        let target_track = req
            .target_track
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| self.default_landing_track(), str::to_owned);
        if !self.tracks.tracks.contains_key(&target_track) {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Unknown target track '{target_track}'"
            )));
        }

        if !self.repo.pending_patches.is_empty() || !self.pending_change_sets.is_empty() {
            blockers.push(RevertBlocker {
                code: "pending_patches".to_owned(),
                message: "Resolve pending patches before reverting".to_owned(),
                related_patch_ids: self
                    .repo
                    .pending_patches
                    .iter()
                    .map(|p| p.id.clone())
                    .collect(),
                related_nodes: Vec::new(),
            });
        }

        let selected_set: BTreeSet<usize> = selected_indices.iter().copied().collect();
        let selected_id_set: BTreeSet<&str> = selected_indices
            .iter()
            .map(|&idx| history.records[idx].patch.id.as_str())
            .collect();
        let selected_records: Vec<&HistoricalPatchRecord> = selected_indices
            .iter()
            .map(|&idx| &history.records[idx])
            .collect();

        let mut selected_patches = Vec::with_capacity(selected_records.len());
        let mut all_selected_touched_nodes: BTreeSet<NodeId> = BTreeSet::new();
        let mut earliest_selected_for_node: BTreeMap<NodeId, usize> = BTreeMap::new();
        let mut selected_patches_for_node: BTreeMap<NodeId, Vec<usize>> = BTreeMap::new();

        for &rec_idx in &selected_indices {
            let rec = &history.records[rec_idx];
            let touched: Vec<NodeId> = rec
                .patch
                .mutates
                .iter()
                .map(|op| op.target_node_id().to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            for nid in &touched {
                all_selected_touched_nodes.insert(nid.clone());
                earliest_selected_for_node
                    .entry(nid.clone())
                    .or_insert(rec_idx);
                selected_patches_for_node
                    .entry(nid.clone())
                    .or_default()
                    .push(rec_idx);
            }
            selected_patches.push(SelectedRevertPatch {
                patch_id: rec.patch.id.clone(),
                author: rec.patch.author.clone(),
                intent: rec.patch.intent.clone(),
                frontier: format!("F{}", rec.frontier_index),
                log_index: rec.log_index,
                patch_digest_sha512: rec.patch_digest_sha512.clone(),
                origin_change_set_id: rec.origin_change_set_id.clone(),
                member_index: rec.origin_change_set_id.as_ref().map(|_| rec.member_index),
                member_count: rec.origin_change_set_id.as_ref().map(|_| rec.member_count),
                touched_nodes: touched,
            });
        }

        let mut overlaps: Vec<RevertOverlapInfo> = Vec::new();
        let mut overlapping_patch_ids: BTreeSet<PatchId> = BTreeSet::new();
        for &sel_idx in &selected_indices {
            let sel = &history.records[sel_idx];
            let sel_touched: BTreeSet<&str> = sel
                .patch
                .mutates
                .iter()
                .map(GraphOp::target_node_id)
                .collect();
            for (other_idx, other) in history.records.iter().enumerate() {
                if other.excised
                    || other.frontier_index == 0
                    || selected_set.contains(&other_idx)
                {
                    continue;
                }
                let is_at_or_after = other.frontier_index > sel.frontier_index
                    || (other.frontier_index == sel.frontier_index && other_idx != sel_idx);
                if !is_at_or_after {
                    continue;
                }
                let shared: Vec<NodeId> = other
                    .patch
                    .mutates
                    .iter()
                    .map(GraphOp::target_node_id)
                    .filter(|nid| sel_touched.contains(nid))
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !shared.is_empty() {
                    overlapping_patch_ids.insert(other.patch.id.clone());
                    let reason = format!(
                        "Cannot revert {}: overlapping changes in {} on [{}]",
                        sel.patch.id,
                        other.patch.id,
                        shared.join(", ")
                    );
                    blockers.push(RevertBlocker {
                        code: "overlap".to_owned(),
                        message: reason.clone(),
                        related_patch_ids: vec![sel.patch.id.clone(), other.patch.id.clone()],
                        related_nodes: shared.clone(),
                    });
                    overlaps.push(RevertOverlapInfo {
                        selected_patch_id: sel.patch.id.clone(),
                        overlapping_patch_id: other.patch.id.clone(),
                        overlapping_author: other.patch.author.clone(),
                        overlapping_frontier: format!("F{}", other.frontier_index),
                        overlapping_change_set_id: other.origin_change_set_id.clone(),
                        overlapping_nodes: shared,
                        reason,
                    });
                }
            }
        }

        let mut origin_cs_ids = BTreeSet::new();
        for &idx in &selected_indices {
            if let Some(ref cs_id) = history.records[idx].origin_change_set_id {
                origin_cs_ids.insert(cs_id.clone());
            }
        }
        if let Some(req_cs) = req.selection.requested_change_set_id() {
            origin_cs_ids.insert(req_cs.to_owned());
        }

        let mut persistent_invariants: Vec<PersistentInvariantCheck> = Vec::new();
        let mut invariant_coupled_siblings: BTreeMap<PatchId, String> = BTreeMap::new();
        let mut protected_witness_ids: BTreeSet<String> = BTreeSet::new();
        let min_selected_frontier = selected_records
            .iter()
            .map(|r| r.frontier_index)
            .min()
            .unwrap_or(usize::MAX);

        for cs_rec in history.change_sets.values() {
            if cs_rec.persistent_invariants.is_empty() {
                continue;
            }
            let is_origin_cs = origin_cs_ids.contains(&cs_rec.change_set_id);
            let is_later_cs = !is_origin_cs && cs_rec.frontier_index >= min_selected_frontier;

            let cs_active_member_indices: Vec<usize> = cs_rec
                .member_slots
                .iter()
                .filter_map(|slot| match slot {
                    OriginMemberSlot::Retained {
                        patch_id,
                        excised: false,
                        ..
                    } => history.by_patch_id.get(patch_id).copied(),
                    _ => None,
                })
                .collect();

            for inv in &cs_rec.persistent_invariants {
                if inv.kind == PersistentInvariantKind::Witness {
                    protected_witness_ids.insert(inv.id.clone());
                }
                let inv_nodes: BTreeSet<NodeId> = inv.target_nodes.iter().cloned().collect();
                let covered_nodes: Vec<NodeId> = inv
                    .target_nodes
                    .iter()
                    .filter(|nid| all_selected_touched_nodes.contains(*nid))
                    .cloned()
                    .collect();

                if inv.target_nodes.is_empty() {
                    if !is_origin_cs {
                        continue;
                    }
                    let unselected_active: Vec<PatchId> = cs_active_member_indices
                        .iter()
                        .filter(|idx| !selected_set.contains(idx))
                        .map(|&idx| history.records[idx].patch.id.clone())
                        .collect();
                    let (status, blocking, reason) = if unselected_active.is_empty() {
                        (
                            "satisfied_all_targets_reverted".to_owned(),
                            false,
                            format!(
                                "Persistent invariant '{}' ({:?}) is satisfied because all active members of {} are reverted together",
                                inv.id, inv.kind, cs_rec.change_set_id
                            ),
                        )
                    } else {
                        for sid in &unselected_active {
                            invariant_coupled_siblings
                                .entry(sid.clone())
                                .or_insert_with(|| inv.id.clone());
                        }
                        let msg = format!(
                            "Cannot partially revert change set '{}': persistent invariant '{}' ({:?}) requires reverting sibling patch(es) [{}] together or supplying a verified correction",
                            cs_rec.change_set_id,
                            inv.id,
                            inv.kind,
                            unselected_active.join(", ")
                        );
                        blockers.push(RevertBlocker {
                            code: "persistent_invariant".to_owned(),
                            message: msg.clone(),
                            related_patch_ids: unselected_active.clone(),
                            related_nodes: Vec::new(),
                        });
                        ("violated_partial_removal".to_owned(), true, msg)
                    };
                    persistent_invariants.push(PersistentInvariantCheck {
                        invariant_id: inv.id.clone(),
                        kind: inv.kind,
                        description: inv.description.clone(),
                        origin_change_set_id: cs_rec.change_set_id.clone(),
                        target_nodes: Vec::new(),
                        covered_target_nodes: Vec::new(),
                        uncovered_target_nodes: Vec::new(),
                        required_sibling_patch_ids: unselected_active,
                        status,
                        blocking,
                        reason,
                    });
                    continue;
                }

                if covered_nodes.is_empty() {
                    if is_origin_cs {
                        persistent_invariants.push(PersistentInvariantCheck {
                            invariant_id: inv.id.clone(),
                            kind: inv.kind,
                            description: inv.description.clone(),
                            origin_change_set_id: cs_rec.change_set_id.clone(),
                            target_nodes: inv.target_nodes.clone(),
                            covered_target_nodes: Vec::new(),
                            uncovered_target_nodes: inv.target_nodes.clone(),
                            required_sibling_patch_ids: Vec::new(),
                            status: "satisfied_unaffected".to_owned(),
                            blocking: false,
                            reason: format!(
                                "Persistent invariant '{}' ({:?}) does not intersect selected target nodes",
                                inv.id, inv.kind
                            ),
                        });
                    }
                    continue;
                }

                let mut required_siblings = Vec::new();
                let mut uncovered_nodes_set: BTreeSet<NodeId> = inv_nodes
                    .difference(&all_selected_touched_nodes)
                    .cloned()
                    .collect();

                if is_origin_cs {
                    for &m_idx in &cs_active_member_indices {
                        if selected_set.contains(&m_idx) {
                            continue;
                        }
                        let m_rec = &history.records[m_idx];
                        let touches_inv = m_rec
                            .patch
                            .mutates
                            .iter()
                            .any(|op| inv_nodes.contains(op.target_node_id()));
                        if touches_inv {
                            required_siblings.push(m_rec.patch.id.clone());
                            for op in &m_rec.patch.mutates {
                                if inv_nodes.contains(op.target_node_id()) {
                                    uncovered_nodes_set.insert(op.target_node_id().to_owned());
                                }
                            }
                        }
                    }
                } else if is_later_cs {
                    for &m_idx in &cs_active_member_indices {
                        if !selected_set.contains(&m_idx) {
                            required_siblings.push(history.records[m_idx].patch.id.clone());
                        }
                    }
                }

                let uncovered_nodes: Vec<NodeId> = uncovered_nodes_set.into_iter().collect();
                let (status, blocking, reason) = if is_origin_cs {
                    if required_siblings.is_empty() && uncovered_nodes.is_empty() {
                        (
                            "satisfied_all_targets_reverted".to_owned(),
                            false,
                            format!(
                                "Persistent invariant '{}' ({:?}) is satisfied because all coupled target nodes are reverted together",
                                inv.id, inv.kind
                            ),
                        )
                    } else if inv.kind == PersistentInvariantKind::Witness
                        && required_siblings.is_empty()
                    {
                        (
                            "satisfied_unaffected".to_owned(),
                            false,
                            format!(
                                "Persistent witness invariant '{}' will be re-verified against the reverted graph",
                                inv.id
                            ),
                        )
                    } else {
                        for sid in &required_siblings {
                            invariant_coupled_siblings
                                .entry(sid.clone())
                                .or_insert_with(|| inv.id.clone());
                        }
                        let msg = format!(
                            "Incompatible partial removal violates persistent {:?} invariant '{}' from {}: coupled node(s) [{}] remain active{}",
                            inv.kind,
                            inv.id,
                            cs_rec.change_set_id,
                            uncovered_nodes.join(", "),
                            if required_siblings.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    " (include sibling patch(es) [{}] or supply a verified correction)",
                                    required_siblings.join(", ")
                                )
                            }
                        );
                        blockers.push(RevertBlocker {
                            code: "persistent_invariant".to_owned(),
                            message: msg.clone(),
                            related_patch_ids: required_siblings.clone(),
                            related_nodes: uncovered_nodes.clone(),
                        });
                        ("violated_partial_removal".to_owned(), true, msg)
                    }
                } else if is_later_cs && !required_siblings.is_empty() {
                    let msg = format!(
                        "Revert intersects downstream persistent {:?} invariant '{}' declared by change set {} (patches [{}])",
                        inv.kind,
                        inv.id,
                        cs_rec.change_set_id,
                        required_siblings.join(", ")
                    );
                    blockers.push(RevertBlocker {
                        code: "persistent_invariant".to_owned(),
                        message: msg.clone(),
                        related_patch_ids: required_siblings.clone(),
                        related_nodes: covered_nodes.clone(),
                    });
                    ("violated_downstream_invariant".to_owned(), true, msg)
                } else {
                    (
                        "satisfied_unaffected".to_owned(),
                        false,
                        format!(
                            "Persistent invariant '{}' ({:?}) remains satisfied",
                            inv.id, inv.kind
                        ),
                    )
                };

                persistent_invariants.push(PersistentInvariantCheck {
                    invariant_id: inv.id.clone(),
                    kind: inv.kind,
                    description: inv.description.clone(),
                    origin_change_set_id: cs_rec.change_set_id.clone(),
                    target_nodes: inv.target_nodes.clone(),
                    covered_target_nodes: covered_nodes,
                    uncovered_target_nodes: uncovered_nodes,
                    required_sibling_patch_ids: required_siblings,
                    status,
                    blocking,
                    reason,
                });
            }
        }

        let units = self.plan_inverse_units(
            &history,
            &selected_indices,
            &earliest_selected_for_node,
            &selected_patches_for_node,
            &protected_witness_ids,
        )?;

        let mut affected_nodes_map: BTreeMap<NodeId, AffectedRevertNode> = BTreeMap::new();
        for unit in &units {
            for op in &unit.ops {
                let nid = op.target_node_id().to_owned();
                let entry = affected_nodes_map.entry(nid.clone()).or_insert_with(|| {
                    let (module, name, file_path) = match op {
                        GraphOp::AddNode { node } => (
                            node.module.to_string(),
                            node.name.clone(),
                            node.file_path.as_deref().map(str::to_owned),
                        ),
                        _ => self.repo.graph.get_node(&nid).map_or_else(
                            || (String::new(), nid.clone(), None),
                            |n| {
                                (
                                    n.module.to_string(),
                                    n.name.clone(),
                                    n.file_path.as_deref().map(str::to_owned),
                                )
                            },
                        ),
                    };
                    AffectedRevertNode {
                        node_id: nid,
                        module,
                        name,
                        file_path,
                        inverse_operations: Vec::new(),
                    }
                });
                let kind = op_kind_name(op).to_owned();
                if !entry.inverse_operations.contains(&kind) {
                    entry.inverse_operations.push(kind);
                }
            }
        }
        let affected_nodes: Vec<AffectedRevertNode> = affected_nodes_map.into_values().collect();

        let trial_patches: Vec<CausalPatch> = units
            .iter()
            .enumerate()
            .map(|(idx, u)| CausalPatch {
                id: format!("preview_inv_{idx}"),
                author: req.actor_id.to_owned(),
                intent: format!("Preview revert {}", u.primary_patch_id),
                goal_id: None,
                base_frontier: self.repo.frontier_id(),
                parents: u.source_patch_ids.clone(),
                assumes: Vec::new(),
                mutates: u.ops.clone(),
                witnesses: u.witnesses.clone(),
                principal: None,
                signature: None,
                read_deps: Vec::new(),
                removed_witnesses: u.removed_witnesses.clone(),
                co_signed: false,
                authorization: None,
                metadata: BTreeMap::new(),
            })
            .collect();

        let trial = apply_patch_set(&self.repo.graph, &trial_patches);
        let trial_clean = trial.structural_conflicts.is_empty()
            && trial.causal_conflicts.is_empty()
            && trial.superpositions.is_empty();
        if !trial_clean {
            let mut reasons = Vec::new();
            for c in &trial.structural_conflicts {
                reasons.push(c.reason.clone());
            }
            for c in &trial.causal_conflicts {
                reasons.push(c.reason.clone());
            }
            for s in &trial.superpositions {
                reasons.push(format!("superposition on {}", s.node_id));
            }
            blockers.push(RevertBlocker {
                code: "conflict".to_owned(),
                message: format!(
                    "Cannot revert cleanly: {}",
                    if reasons.is_empty() {
                        "algebraic conflict".to_owned()
                    } else {
                        reasons.join("; ")
                    }
                ),
                related_patch_ids: selected_records
                    .iter()
                    .map(|r| r.patch.id.clone())
                    .collect(),
                related_nodes: all_selected_touched_nodes.iter().cloned().collect(),
            });
        }

        let removed_node_ids: BTreeSet<NodeId> = units
            .iter()
            .flat_map(|u| u.ops.iter())
            .filter_map(|op| match op {
                GraphOp::RemoveNode { node_id } => Some(node_id.clone()),
                _ => None,
            })
            .collect();
        let contract_changed_node_ids: BTreeSet<NodeId> = units
            .iter()
            .flat_map(|u| u.ops.iter())
            .filter(|op| is_structural_or_contract_change(op))
            .map(|op| op.target_node_id().to_owned())
            .collect();

        let mut downstream_dependencies: Vec<DownstreamDependentInfo> = Vec::new();
        let mut dependent_sibling_reasons: BTreeMap<PatchId, String> = BTreeMap::new();
        let mut recorded_dep_keys: BTreeSet<(PatchId, String)> = BTreeSet::new();

        for (other_idx, other) in history.records.iter().enumerate() {
            if other.excised
                || other.frontier_index == 0
                || selected_set.contains(&other_idx)
                || other.frontier_index < min_selected_frontier
            {
                continue;
            }
            let same_origin_cs = other.origin_change_set_id.as_ref().is_some_and(|cid| {
                selected_records
                    .iter()
                    .any(|s| s.origin_change_set_id.as_deref() == Some(cid.as_str()))
            });
            if same_origin_cs {
                let explicit_intra_parents: Vec<&str> = other
                    .patch
                    .parents
                    .iter()
                    .filter(|p| selected_id_set.contains(p.as_str()))
                    .map(String::as_str)
                    .collect();
                if !explicit_intra_parents.is_empty()
                    && recorded_dep_keys
                        .insert((other.patch.id.clone(), "intra_change_set_parent".to_owned()))
                {
                    let reason = format!(
                        "Sibling patch {} explicitly depends on selected patch(es) [{}] within the same change set",
                        other.patch.id,
                        explicit_intra_parents.join(", ")
                    );
                    dependent_sibling_reasons
                        .entry(other.patch.id.clone())
                        .or_insert_with(|| reason.clone());
                    blockers.push(RevertBlocker {
                        code: "downstream_dependency".to_owned(),
                        message: reason.clone(),
                        related_patch_ids: vec![other.patch.id.clone()],
                        related_nodes: all_selected_touched_nodes.iter().cloned().collect(),
                    });
                    downstream_dependencies.push(DownstreamDependentInfo {
                        patch_id: other.patch.id.clone(),
                        author: other.patch.author.clone(),
                        frontier: format!("F{}", other.frontier_index),
                        origin_change_set_id: other.origin_change_set_id.clone(),
                        kind: "intra_change_set_parent".to_owned(),
                        blocking: true,
                        dependency_nodes: Vec::new(),
                        reason,
                    });
                }
            }

            if trial_clean {
                let mut broken_assumption_nodes = BTreeSet::new();
                for assumption in &other.patch.assumes {
                    if self.repo.graph.check_assumption(assumption).is_ok()
                        && trial.graph.check_assumption(assumption).is_err()
                    {
                        match assumption {
                            Assumption::Contract { node_id, .. }
                            | Assumption::BehaviorTag { node_id, .. } => {
                                broken_assumption_nodes.insert(node_id.clone());
                            }
                            Assumption::Query {
                                expected_node_ids, ..
                            } => {
                                for id in expected_node_ids {
                                    broken_assumption_nodes.insert(id.clone());
                                }
                            }
                        }
                    }
                }
                if !broken_assumption_nodes.is_empty()
                    && recorded_dep_keys
                        .insert((other.patch.id.clone(), "broken_assumption".to_owned()))
                {
                    let dep_nodes: Vec<NodeId> = broken_assumption_nodes.into_iter().collect();
                    let reason = format!(
                        "Revert would break an assumption of {} on [{}]",
                        other.patch.id,
                        dep_nodes.join(", ")
                    );
                    if same_origin_cs {
                        dependent_sibling_reasons
                            .entry(other.patch.id.clone())
                            .or_insert_with(|| reason.clone());
                    }
                    blockers.push(RevertBlocker {
                        code: "downstream_dependency".to_owned(),
                        message: reason.clone(),
                        related_patch_ids: vec![other.patch.id.clone()],
                        related_nodes: dep_nodes.clone(),
                    });
                    downstream_dependencies.push(DownstreamDependentInfo {
                        patch_id: other.patch.id.clone(),
                        author: other.patch.author.clone(),
                        frontier: format!("F{}", other.frontier_index),
                        origin_change_set_id: other.origin_change_set_id.clone(),
                        kind: "broken_assumption".to_owned(),
                        blocking: true,
                        dependency_nodes: dep_nodes,
                        reason,
                    });
                }
            }

            let refs = patch_referenced_nodes(&other.patch);
            let dangling_removed: Vec<NodeId> = refs
                .intersection(&removed_node_ids)
                .cloned()
                .collect();
            if !dangling_removed.is_empty()
                && recorded_dep_keys
                    .insert((other.patch.id.clone(), "dangling_reference".to_owned()))
            {
                let reason = format!(
                    "Patch {} references node(s) [{}] that this revert would remove",
                    other.patch.id,
                    dangling_removed.join(", ")
                );
                if same_origin_cs {
                    dependent_sibling_reasons
                        .entry(other.patch.id.clone())
                        .or_insert_with(|| reason.clone());
                }
                blockers.push(RevertBlocker {
                    code: "downstream_dependency".to_owned(),
                    message: reason.clone(),
                    related_patch_ids: vec![other.patch.id.clone()],
                    related_nodes: dangling_removed.clone(),
                });
                downstream_dependencies.push(DownstreamDependentInfo {
                    patch_id: other.patch.id.clone(),
                    author: other.patch.author.clone(),
                    frontier: format!("F{}", other.frontier_index),
                    origin_change_set_id: other.origin_change_set_id.clone(),
                    kind: "dangling_reference".to_owned(),
                    blocking: true,
                    dependency_nodes: dangling_removed,
                    reason,
                });
            }

            let witness_dep_nodes: Vec<NodeId> = other
                .patch
                .witnesses
                .iter()
                .flat_map(|w| w.target_nodes.iter())
                .filter(|nid| all_selected_touched_nodes.contains(*nid))
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if !witness_dep_nodes.is_empty()
                && other.frontier_index > min_selected_frontier
                && recorded_dep_keys
                    .insert((other.patch.id.clone(), "witness_dependency".to_owned()))
            {
                let reason = format!(
                    "Later patch {} registers witness(es) targeting reverted node(s) [{}]",
                    other.patch.id,
                    witness_dep_nodes.join(", ")
                );
                downstream_dependencies.push(DownstreamDependentInfo {
                    patch_id: other.patch.id.clone(),
                    author: other.patch.author.clone(),
                    frontier: format!("F{}", other.frontier_index),
                    origin_change_set_id: other.origin_change_set_id.clone(),
                    kind: "witness_dependency".to_owned(),
                    blocking: false,
                    dependency_nodes: witness_dep_nodes,
                    reason,
                });
            }

            let contract_refs: Vec<NodeId> = refs
                .intersection(&contract_changed_node_ids)
                .filter(|nid| !removed_node_ids.contains(*nid))
                .cloned()
                .collect();
            if !contract_refs.is_empty()
                && !recorded_dep_keys.contains(&(other.patch.id.clone(), "broken_assumption".to_owned()))
                && recorded_dep_keys.insert((
                    other.patch.id.clone(),
                    "contract_or_symbol_dependency".to_owned(),
                ))
            {
                let reason = format!(
                    "Patch {} references node(s) [{}] whose contract/signature or symbol identity is changed by this revert",
                    other.patch.id,
                    contract_refs.join(", ")
                );
                downstream_dependencies.push(DownstreamDependentInfo {
                    patch_id: other.patch.id.clone(),
                    author: other.patch.author.clone(),
                    frontier: format!("F{}", other.frontier_index),
                    origin_change_set_id: other.origin_change_set_id.clone(),
                    kind: "contract_or_symbol_dependency".to_owned(),
                    blocking: false,
                    dependency_nodes: contract_refs,
                    reason,
                });
            }

            let read_dep_nodes: Vec<NodeId> = other
                .patch
                .read_deps
                .iter()
                .filter(|nid| {
                    all_selected_touched_nodes.contains(*nid)
                        && !other
                            .patch
                            .mutates
                            .iter()
                            .any(|op| op.target_node_id() == nid.as_str())
                })
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if !read_dep_nodes.is_empty()
                && !recorded_dep_keys.contains(&(other.patch.id.clone(), "broken_assumption".to_owned()))
                && !recorded_dep_keys
                    .contains(&(other.patch.id.clone(), "dangling_reference".to_owned()))
                && !recorded_dep_keys.contains(&(
                    other.patch.id.clone(),
                    "contract_or_symbol_dependency".to_owned(),
                ))
                && recorded_dep_keys.insert((other.patch.id.clone(), "read_dependency".to_owned()))
            {
                let reason = format!(
                    "Patch {} recorded read dependency on reverted node(s) [{}]",
                    other.patch.id,
                    read_dep_nodes.join(", ")
                );
                downstream_dependencies.push(DownstreamDependentInfo {
                    patch_id: other.patch.id.clone(),
                    author: other.patch.author.clone(),
                    frontier: format!("F{}", other.frontier_index),
                    origin_change_set_id: other.origin_change_set_id.clone(),
                    kind: "read_dependency".to_owned(),
                    blocking: false,
                    dependency_nodes: read_dep_nodes,
                    reason,
                });
            }
        }

        if trial_clean && !removed_node_ids.is_empty() {
            for node in trial.graph.nodes.values() {
                let broken_edges: Vec<NodeId> = node
                    .edges
                    .iter()
                    .filter(|e| removed_node_ids.contains(e.to.as_str()))
                    .map(|e| e.to.to_string())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !broken_edges.is_empty() {
                    let writer = self.repo.last_writer_by_node.get(&node.id);
                    let writer_id = writer.map_or_else(|| "genesis".to_owned(), |p| p.id.clone());
                    let key = (writer_id.clone(), "dangling_reference".to_owned());
                    if recorded_dep_keys.insert(key) {
                        let reason = format!(
                            "Active node {}::{} still references removed node(s) [{}]",
                            node.module,
                            node.name,
                            broken_edges.join(", ")
                        );
                        blockers.push(RevertBlocker {
                            code: "downstream_dependency".to_owned(),
                            message: reason.clone(),
                            related_patch_ids: writer.map_or_else(Vec::new, |p| vec![p.id.clone()]),
                            related_nodes: broken_edges.clone(),
                        });
                        downstream_dependencies.push(DownstreamDependentInfo {
                            patch_id: writer_id,
                            author: writer.map_or_else(String::new, |p| p.author.clone()),
                            frontier: writer
                                .and_then(|p| history.by_patch_id.get(&p.id))
                                .map_or_else(
                                    || "F0".to_owned(),
                                    |&i| format!("F{}", history.records[i].frontier_index),
                                ),
                            origin_change_set_id: writer
                                .and_then(|p| history.by_patch_id.get(&p.id))
                                .and_then(|&i| history.records[i].origin_change_set_id.clone()),
                            kind: "dangling_reference".to_owned(),
                            blocking: true,
                            dependency_nodes: broken_edges,
                            reason,
                        });
                    }
                }
            }
        }

        let mut origin_change_sets = Vec::new();
        let mut siblings = Vec::new();
        for cs_id in &origin_cs_ids {
            let Some(cs_rec) = history.change_sets.get(cs_id) else {
                continue;
            };
            let mut selected_in_cs = Vec::new();
            let mut active_siblings_in_cs = Vec::new();
            let mut all_members_selected = true;
            for slot in &cs_rec.member_slots {
                match slot {
                    OriginMemberSlot::Retained {
                        index,
                        patch_id,
                        author,
                        intent,
                        excised,
                    } => {
                        if selected_id_set.contains(patch_id.as_str()) {
                            selected_in_cs.push(patch_id.clone());
                        } else {
                            all_members_selected = false;
                            if *excised {
                                siblings.push(RevertSiblingInfo {
                                    patch_id: patch_id.clone(),
                                    origin_change_set_id: cs_rec.change_set_id.clone(),
                                    member_index: *index,
                                    author: author.clone(),
                                    intent: intent.clone(),
                                    status: "excised".to_owned(),
                                    remains_active: false,
                                    detail: Some("Sibling patch was previously excised".to_owned()),
                                });
                            } else {
                                active_siblings_in_cs.push(patch_id.clone());
                                let (status, detail) =
                                    if overlapping_patch_ids.contains(patch_id) {
                                        (
                                            "overlapping".to_owned(),
                                            Some("Mutates a node overlapping the revert selection".to_owned()),
                                        )
                                    } else if let Some(inv_id) =
                                        invariant_coupled_siblings.get(patch_id)
                                    {
                                        (
                                            "invariant_coupled".to_owned(),
                                            Some(format!("Coupled via persistent invariant '{inv_id}'")),
                                        )
                                    } else if let Some(dep_reason) =
                                        dependent_sibling_reasons.get(patch_id)
                                    {
                                        (
                                            "causally_dependent".to_owned(),
                                            Some(dep_reason.clone()),
                                        )
                                    } else {
                                        ("independent_active".to_owned(), None)
                                    };
                                siblings.push(RevertSiblingInfo {
                                    patch_id: patch_id.clone(),
                                    origin_change_set_id: cs_rec.change_set_id.clone(),
                                    member_index: *index,
                                    author: author.clone(),
                                    intent: intent.clone(),
                                    status,
                                    remains_active: true,
                                    detail,
                                });
                            }
                        }
                    }
                    OriginMemberSlot::Shredded { index, scope_id } => {
                        all_members_selected = false;
                        siblings.push(RevertSiblingInfo {
                            patch_id: format!("shredded_slot_{index}"),
                            origin_change_set_id: cs_rec.change_set_id.clone(),
                            member_index: *index,
                            author: cs_rec.author.clone(),
                            intent: "[crypto-shredded confidential sibling]".to_owned(),
                            status: "shredded".to_owned(),
                            remains_active: false,
                            detail: scope_id
                                .as_deref()
                                .map(|s| format!("Crypto-shredded scope '{s}'")),
                        });
                    }
                }
            }
            origin_change_sets.push(OriginChangeSetSummary {
                change_set_id: cs_rec.change_set_id.clone(),
                author: cs_rec.author.clone(),
                frontier: format!("F{}", cs_rec.frontier_index),
                log_index: cs_rec.log_index,
                member_count: cs_rec.member_count,
                members_root_sha512: cs_rec.members_root_sha512.clone(),
                selected_member_patch_ids: selected_in_cs,
                active_sibling_patch_ids: active_siblings_in_cs,
                whole_change_set_selected: all_members_selected,
            });
        }

        let (authorization, requires_independent_cosign, required_cosign_capabilities) =
            self.evaluate_revert_authorization(
                req.actor_id,
                req.actor_cert,
                &target_track,
                &trial_patches,
            );
        if !authorization.allowed {
            blockers.push(RevertBlocker {
                code: "authorization_denied".to_owned(),
                message: authorization
                    .denial_reason
                    .clone()
                    .unwrap_or_else(|| format!("Actor '{}' is not authorized to revert", req.actor_id)),
                related_patch_ids: Vec::new(),
                related_nodes: all_selected_touched_nodes.iter().cloned().collect(),
            });
        }

        let mut languages = BTreeSet::new();
        let mut affected_modules = BTreeSet::new();
        let mut affected_files = BTreeSet::new();
        for node_info in &affected_nodes {
            if !node_info.module.is_empty() {
                affected_modules.insert(node_info.module.clone());
            }
            if let Some(ref fp) = node_info.file_path {
                affected_files.insert(fp.clone());
            }
            if let Some(live) = self.repo.graph.get_node(&node_info.node_id) {
                languages.insert(live.language.clone());
            } else if let Some(cand) = trial.graph.get_node(&node_info.node_id) {
                languages.insert(cand.language.clone());
            }
        }
        let added_witness_ids: Vec<String> = trial_patches
            .iter()
            .flat_map(|p| p.witnesses.iter().map(|w| w.id.clone()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let removed_witness_ids: Vec<String> = trial_patches
            .iter()
            .flat_map(|p| p.removed_witnesses.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let post_witnesses = collect_post_revert_witnesses(&self.repo, &trial_patches);
        let witness_ids: Vec<String> = post_witnesses.iter().map(|w| w.id.clone()).collect();
        let test_suite_names: Vec<String> = self.tests.configured_suite_names();
        let landing_probe_names: Vec<String> = self
            .tests
            .landing_probe_names(Some(&target_track));

        let mut preview_verification_ok = None;
        let mut preview_type_errors = Vec::new();
        let mut preview_failed_witnesses = Vec::new();
        let mut candidate_graph = None;

        if req.run_isolated_verification && trial_clean && blockers.is_empty() {
            let mut candidate_repo = self.repo.clone();
            match replay_frontier_batch_on_repo(&self.registry, &mut candidate_repo, &trial_patches)
            {
                Ok(_) => {
                    let tip_ids = candidate_repo.tip_patch_ids_at(&candidate_repo.frontier_id());
                    let stale_conflicts = candidate_repo
                        .graph
                        .collect_stale_assumption_conflicts(&tip_ids);
                    if stale_conflicts.is_empty() {
                        let redaction = self.redaction_snapshot();
                        let mut pending_certs = self.pending_certs.clone();
                        if let Some(cert) = req.actor_cert {
                            for p in &trial_patches {
                                pending_certs
                                    .insert(p.id.clone(), (cert.clone(), target_track.clone()));
                            }
                        }
                        let ver = Checks {
                            security: &self.security,
                            registry: &self.registry,
                            warm: &self.warm_verifiers,
                            cache: &self.verification_cache,
                            verified_clean_roots: &self.verified_clean_roots,
                            scope: "repo",
                            custom: self.custom_verifier.as_ref(),
                            custom_fp: &self.custom_verifier_fingerprint,
                            tests: &self.tests,
                            deps: &self.deps,
                            local: None,
                            policies: &self.policies,
                            pending_certs: &pending_certs,
                            override_allow_network: None,
                            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
                            sandbox_caps: self.sandbox_caps,
                            bypass_cache: false,
                            cancel: self.verification_cancel.as_ref(),
                            injected_secrets: None,
                            redaction: Some(&redaction),
                        }
                        .verify_for_track(
                            &candidate_repo,
                            &candidate_repo.graph,
                            &post_witnesses,
                            &trial_patches,
                            Some(&target_track),
                        );
                        preview_verification_ok = Some(ver.ok);
                        if ver.ok {
                            candidate_graph = Some(candidate_repo.graph);
                        } else {
                            preview_type_errors = ver
                                .type_errors
                                .iter()
                                .map(|e| redaction.redact_text(e))
                                .collect();
                            preview_failed_witnesses = ver
                                .witness_results
                                .iter()
                                .filter(|w| !w.passed)
                                .map(|w| {
                                    redaction.redact_text(&format!(
                                        "{}: {}",
                                        w.witness_id,
                                        w.error.as_deref().unwrap_or("failed")
                                    ))
                                })
                                .collect();
                            let detail = if !preview_type_errors.is_empty() {
                                preview_type_errors.join("; ")
                            } else if !preview_failed_witnesses.is_empty() {
                                preview_failed_witnesses.join("; ")
                            } else {
                                "required verification check failed".to_owned()
                            };
                            blockers.push(RevertBlocker {
                                code: "verification_failed".to_owned(),
                                message: format!("Revert failed verification: {detail}"),
                                related_patch_ids: selected_records
                                    .iter()
                                    .map(|r| r.patch.id.clone())
                                    .collect(),
                                related_nodes: all_selected_touched_nodes.iter().cloned().collect(),
                            });
                        }
                    } else {
                        preview_verification_ok = Some(false);
                        for c in &stale_conflicts {
                            preview_type_errors.push(c.reason.clone());
                        }
                        blockers.push(RevertBlocker {
                            code: "downstream_dependency".to_owned(),
                            message: stale_conflicts
                                .iter()
                                .map(|c| c.reason.as_str())
                                .collect::<Vec<_>>()
                                .join("; "),
                            related_patch_ids: Vec::new(),
                            related_nodes: all_selected_touched_nodes.iter().cloned().collect(),
                        });
                    }
                }
                Err(err) => {
                    preview_verification_ok = Some(false);
                    preview_type_errors.push(err.clone());
                    blockers.push(RevertBlocker {
                        code: "conflict".to_owned(),
                        message: format!("Candidate revert replay failed: {err}"),
                        related_patch_ids: Vec::new(),
                        related_nodes: all_selected_touched_nodes.iter().cloned().collect(),
                    });
                }
            }
        } else if trial_clean {
            candidate_graph = Some(trial.graph);
        }

        let remediation = build_revert_remediation(
            &req.selection,
            &selected_patches,
            &overlaps,
            &downstream_dependencies,
            &persistent_invariants,
            &blockers,
            requires_independent_cosign,
        );

        let write_protocol = if self.change_set_publication_active() {
            "ket-change-set-v1".to_owned()
        } else {
            "ket-patch-v1".to_owned()
        };
        let pinned_frontier = self.repo.frontier_id();
        let pinned_log_tip = self.audit_tip_hash();
        let pinned_log_entry_count = self.audit_entry_count();
        let workspace_id = self.workspace_id();
        let inverse_ops_digest_sha512 = if units.is_empty() {
            None
        } else {
            Some(
                compute_ops_digest_sha512(&units)
                    .map_err(WorkspaceError::from_legacy_message)?,
            )
        };
        let selected_patch_id_list: Vec<&str> = selected_patches
            .iter()
            .map(|p| p.patch_id.as_str())
            .collect();
        let preview_pin = json!({
            "workspaceId": &workspace_id,
            "pinnedFrontier": &pinned_frontier,
            "pinnedLogTip": &pinned_log_tip,
            "pinnedLogEntryCount": pinned_log_entry_count,
            "targetTrack": &target_track,
            "writeProtocol": &write_protocol,
            "scopeKind": req.selection.scope_kind(),
            "requestedChangeSetId": req.selection.requested_change_set_id(),
            "selectedPatchIds": selected_patch_id_list,
            "inverseOpsDigestSha512": &inverse_ops_digest_sha512,
        });
        let preview_id = compute_preview_digest(&preview_pin)
            .map_err(WorkspaceError::from_legacy_message)?;

        let effective_intent = req
            .intent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || {
                    format_default_revert_intent(
                        &req.selection,
                        &selected_records,
                        &history.change_sets,
                    )
                },
                str::to_owned,
            );

        let executable = blockers.is_empty() && authorization.allowed;
        let preview = RevertPreview {
            preview_id,
            workspace_id,
            pinned_frontier,
            pinned_log_tip,
            pinned_log_entry_count,
            target_track: target_track.clone(),
            write_protocol,
            scope_kind: req.selection.scope_kind().to_owned(),
            requested_change_set_id: req.selection.requested_change_set_id().map(str::to_owned),
            selected_patches,
            origin_change_sets,
            affected_nodes,
            siblings,
            downstream_dependencies,
            overlaps,
            persistent_invariants,
            verification_scope: RevertVerificationScope {
                target_track: target_track.clone(),
                languages: languages.into_iter().map(|s| s.to_string()).collect(),
                affected_modules: affected_modules.into_iter().collect(),
                affected_files: affected_files.into_iter().collect(),
                witness_ids,
                added_witness_ids,
                removed_witness_ids,
                test_suite_names,
                landing_probe_names,
                requires_independent_cosign,
                required_cosign_capabilities,
                preview_verification_ok,
                preview_type_errors,
                preview_failed_witnesses,
            },
            authorization,
            executable,
            blockers,
            remediation,
            inverse_ops_digest_sha512,
        };

        Ok(RevertPlanInternal {
            preview,
            units,
            candidate_graph,
            target_track,
            effective_intent,
            requires_independent_cosign,
        })
    }

    fn plan_inverse_units(
        &self,
        history: &MixedHistoryIndex,
        selected_indices: &[usize],
        earliest_selected_for_node: &BTreeMap<NodeId, usize>,
        selected_patches_for_node: &BTreeMap<NodeId, Vec<usize>>,
        protected_witness_ids: &BTreeSet<String>,
    ) -> WorkspaceResult<Vec<PlannedInverseUnit>> {
        fn find_root(map: &mut BTreeMap<usize, usize>, x: usize) -> usize {
            let p = map[&x];
            if p == x {
                x
            } else {
                let r = find_root(map, p);
                map.insert(x, r);
                r
            }
        }
        let mut graph_before_cache: BTreeMap<usize, SemanticGraph> = BTreeMap::new();
        for &rec_idx in selected_indices {
            let step = history.records[rec_idx].frontier_index;
            if step == 0 {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(e) =
                graph_before_cache.entry(step - 1)
            {
                let g = graph_at_frontier_step(self, history, step - 1)?;
                e.insert(g);
            }
        }

        let mut parent_group: BTreeMap<usize, usize> = BTreeMap::new();
        for &idx in selected_indices {
            parent_group.insert(idx, idx);
        }
        for group_indices in selected_patches_for_node.values() {
            if group_indices.len() > 1 {
                let first = group_indices[0];
                for &other in &group_indices[1..] {
                    let ra = find_root(&mut parent_group, first);
                    let rb = find_root(&mut parent_group, other);
                    if ra != rb {
                        parent_group.insert(rb, ra);
                    }
                }
            }
        }
        let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &idx in selected_indices {
            let r = find_root(&mut parent_group, idx);
            grouped.entry(r).or_default().push(idx);
        }

        let mut units = Vec::with_capacity(grouped.len());
        for (_root, mut group) in grouped {
            group.sort_by_key(|&idx| {
                let rec = &history.records[idx];
                (rec.frontier_index, rec.log_index, rec.member_index)
            });
            let mut ops = Vec::new();
            let mut witnesses_to_restore = Vec::new();
            let mut removed_witness_ids = Vec::new();

            if group.len() == 1 {
                let rec = &history.records[group[0]];
                let before = &graph_before_cache[&(rec.frontier_index - 1)];
                ops = compute_inverse_ops_for_patch(before, &rec.patch)
                    .map_err(WorkspaceError::from_legacy_message)?;
                let before_witnesses =
                    witnesses_registered_before_step(self, history, rec.frontier_index);
                for w in &rec.patch.witnesses {
                    if !before_witnesses.contains_key(&w.id)
                        && !protected_witness_ids.contains(&w.id)
                        && self.repo.registered_witnesses.iter().any(|rw| rw.id == w.id)
                    {
                        removed_witness_ids.push(w.id.clone());
                    }
                }
                for rem_id in &rec.patch.removed_witnesses {
                    if let Some(old_w) = before_witnesses.get(rem_id) {
                        witnesses_to_restore.push(old_w.clone());
                    }
                }
            } else {
                let mut group_nodes = BTreeSet::new();
                for &idx in &group {
                    for op in &history.records[idx].patch.mutates {
                        group_nodes.insert(op.target_node_id().to_owned());
                    }
                }
                for nid in &group_nodes {
                    let earliest_idx = earliest_selected_for_node[nid];
                    let earliest_rec = &history.records[earliest_idx];
                    let before_graph = &graph_before_cache[&(earliest_rec.frontier_index - 1)];
                    let before_node = before_graph.get_node(nid);
                    let current_node = self.repo.graph.get_node(nid);
                    ops.extend(compute_net_node_inverse_ops(
                        before_node,
                        current_node,
                        before_graph,
                        nid,
                    ));
                }
                ops.sort_by_key(|op| matches!(op, GraphOp::SetProjection { .. }));
                for &idx in &group {
                    let rec = &history.records[idx];
                    let before_witnesses =
                        witnesses_registered_before_step(self, history, rec.frontier_index);
                    for w in &rec.patch.witnesses {
                        if !before_witnesses.contains_key(&w.id)
                            && !protected_witness_ids.contains(&w.id)
                            && self.repo.registered_witnesses.iter().any(|rw| rw.id == w.id)
                            && !removed_witness_ids.contains(&w.id)
                        {
                            removed_witness_ids.push(w.id.clone());
                        }
                    }
                    for rem_id in &rec.patch.removed_witnesses {
                        if let Some(old_w) = before_witnesses.get(rem_id) {
                            if !witnesses_to_restore.iter().any(|ew| ew.id == old_w.id) {
                                witnesses_to_restore.push(old_w.clone());
                            }
                        }
                    }
                }
            }

            let primary = &history.records[group[0]];
            let source_patch_ids: Vec<PatchId> = group
                .iter()
                .map(|&idx| history.records[idx].patch.id.clone())
                .collect();
            let same_origin_cs = {
                let first_cs = primary.origin_change_set_id.as_deref();
                if group
                    .iter()
                    .all(|&idx| history.records[idx].origin_change_set_id.as_deref() == first_cs)
                {
                    first_cs.map(str::to_owned)
                } else {
                    None
                }
            };
            units.push(PlannedInverseUnit {
                source_patch_ids,
                primary_patch_id: primary.patch.id.clone(),
                primary_digest_sha512: primary.patch_digest_sha512.clone(),
                origin_change_set_id: same_origin_cs,
                origin_intent: primary.patch.intent.clone(),
                ops,
                witnesses: witnesses_to_restore,
                removed_witnesses: removed_witness_ids,
            });
        }

        Ok(units)
    }

    fn evaluate_revert_authorization(
        &self,
        actor_id: &str,
        actor_cert: Option<&ShortLivedCert>,
        target_track: &str,
        trial_patches: &[CausalPatch],
    ) -> (RevertAuthorizationPreview, bool, Vec<String>) {
        let mut required_caps = BTreeSet::new();
        let track_requires_approval = self
            .tracks
            .tracks
            .get(target_track)
            .is_some_and(|t| t.require_approval);
        if track_requires_approval {
            required_caps.insert("track_landing".to_owned());
        }
        if self.access.require_approval.contains(actor_id) {
            required_caps.insert("actor_approval".to_owned());
        }

        let cert_val = match actor_cert {
            Some(c) => match serde_json::to_value(c) {
                Ok(v) => v,
                Err(err) => {
                    return (
                        RevertAuthorizationPreview {
                            actor_id: actor_id.to_owned(),
                            target_track: target_track.to_owned(),
                            allowed: false,
                            requires_independent_cosign: !required_caps.is_empty(),
                            denial_reason: Some(format!("Invalid actor certificate: {err}")),
                        },
                        !required_caps.is_empty(),
                        required_caps.into_iter().collect(),
                    );
                }
            },
            None => Value::Null,
        };

        let (_key, eff) = match self.resolve_actor_authority(actor_id, &cert_val) {
            Ok(resolved) => resolved,
            Err((reason, decision)) => {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                return (
                    RevertAuthorizationPreview {
                        actor_id: actor_id.to_owned(),
                        target_track: target_track.to_owned(),
                        allowed: false,
                        requires_independent_cosign: !required_caps.is_empty(),
                        denial_reason: Some(detail),
                    },
                    !required_caps.is_empty(),
                    required_caps.into_iter().collect(),
                );
            }
        };

        let extra_protected = self.protected_spec_patterns();
        for patch in trial_patches {
            if let Err(err) = self.validate_patch_paths(patch) {
                return (
                    RevertAuthorizationPreview {
                        actor_id: actor_id.to_owned(),
                        target_track: target_track.to_owned(),
                        allowed: false,
                        requires_independent_cosign: !required_caps.is_empty(),
                        denial_reason: Some(err),
                    },
                    !required_caps.is_empty(),
                    required_caps.into_iter().collect(),
                );
            }
            if let Err(err) = edit::postcheck_ops_policy(
                &self.repo.graph,
                &self.repo.graph,
                &patch.mutates,
                &eff.policy,
                actor_id,
            ) {
                return (
                    RevertAuthorizationPreview {
                        actor_id: actor_id.to_owned(),
                        target_track: target_track.to_owned(),
                        allowed: false,
                        requires_independent_cosign: !required_caps.is_empty(),
                        denial_reason: Some(err),
                    },
                    !required_caps.is_empty(),
                    required_caps.into_iter().collect(),
                );
            }
            if let Err(err) = self.validate_patch_info_flow_against(&self.repo.graph, patch) {
                let red = self.redaction_snapshot();
                return (
                    RevertAuthorizationPreview {
                        actor_id: actor_id.to_owned(),
                        target_track: target_track.to_owned(),
                        allowed: false,
                        requires_independent_cosign: !required_caps.is_empty(),
                        denial_reason: Some(red.redact_text(&err)),
                    },
                    !required_caps.is_empty(),
                    required_caps.into_iter().collect(),
                );
            }

            let touched_witness_targets = self.patch_touched_witness_targets(patch);
            if !eff.policy.allow_protected_witness_edits {
                let mut combined_patterns = eff.policy.protected_witnesses.clone();
                combined_patterns.extend(extra_protected.iter().cloned());
                if ket_crypto::first_protected_witness_violation(
                    &combined_patterns,
                    patch,
                    &touched_witness_targets,
                )
                .is_some()
                {
                    required_caps.insert("protected_witnesses".to_owned());
                }
            }
            let introduces_effect = patch.mutates.iter().any(|op| {
                let edges = match op {
                    GraphOp::AddNode { node } => node.edges.as_slice(),
                    GraphOp::MutateBody { new_edges, .. }
                    | GraphOp::ChangeContract { new_edges, .. } => new_edges.as_slice(),
                    GraphOp::ResolveSuperposition { unified_edges, .. } => unified_edges.as_slice(),
                    _ => &[],
                };
                edges
                    .iter()
                    .any(|e| matches!(e.kind, EdgeKind::EffectNet | EdgeKind::EffectDb))
            });
            if introduces_effect
                && (!eff.policy.allow_new_network_effect || !eff.policy.allow_new_db_effect)
            {
                required_caps.insert("effects".to_owned());
            }

            let mut check_patch = patch.clone();
            check_patch.co_signed = !required_caps.is_empty();
            let decision = eff.authorize(self, &check_patch, target_track);
            if decision != AuthDecision::Allowed {
                return (
                    RevertAuthorizationPreview {
                        actor_id: actor_id.to_owned(),
                        target_track: target_track.to_owned(),
                        allowed: false,
                        requires_independent_cosign: !required_caps.is_empty(),
                        denial_reason: Some(format!(
                            "Security policy rejected revert on track '{target_track}': {decision:?}"
                        )),
                    },
                    !required_caps.is_empty(),
                    required_caps.into_iter().collect(),
                );
            }
        }

        let requires_cosign = !required_caps.is_empty();
        (
            RevertAuthorizationPreview {
                actor_id: actor_id.to_owned(),
                target_track: target_track.to_owned(),
                allowed: true,
                requires_independent_cosign: requires_cosign,
                denial_reason: None,
            },
            requires_cosign,
            required_caps.into_iter().collect(),
        )
    }

    fn build_revert_change_set_candidate(
        &self,
        plan: &RevertPlanInternal,
        actor_id: &str,
        actor_cert: Option<&ShortLivedCert>,
        operation_id: &str,
        pinned_frontier: &str,
        target_track: &str,
    ) -> WorkspaceResult<PreparedChangeSetCandidate> {
        let repository = self
            .repository_binding()
            .map_err(|e| WorkspaceError::integrity_error(e.to_string()))?;
        let principal = Some(Principal {
            actor_id: actor_id.to_owned(),
            actor_type: if self.human_actors.contains(actor_id) {
                ActorType::Human
            } else {
                ActorType::Agent
            },
            delegated_by: "ket-operator".to_owned(),
            session_id: None,
        });
        let (cert_id, cert_digest_sha256_val) = match actor_cert {
            Some(cert) => (Some(cert.cert_id.clone()), Some(cert_digest_sha256(cert))),
            None => (None, None),
        };

        let mut members = Vec::with_capacity(plan.units.len());
        let mut header_parents_set: BTreeSet<PatchId> = BTreeSet::new();

        for (idx, unit) in plan.units.iter().enumerate() {
            let patch_id = format!("p_{}_{}", self.patch_counter + idx + 1, actor_id);
            let mut member_meta = BTreeMap::new();
            member_meta.insert(
                REVERT_OF_METADATA_KEY.to_owned(),
                unit.primary_patch_id.clone(),
            );
            member_meta.insert(
                REVERT_DIGEST_METADATA_KEY.to_owned(),
                unit.primary_digest_sha512.clone(),
            );
            if let Some(ref cs_id) = unit.origin_change_set_id {
                member_meta.insert(
                    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY.to_owned(),
                    cs_id.clone(),
                );
            }
            for parent_id in &unit.source_patch_ids {
                header_parents_set.insert(parent_id.clone());
            }
            let member_intent = if plan.units.len() == 1 {
                plan.effective_intent.clone()
            } else {
                format!("Revert {}: {}", unit.primary_patch_id, unit.origin_intent)
            };
            let member = MemberPatchPayload {
                assumes: Vec::new(),
                author: actor_id.to_owned(),
                base_frontier: pinned_frontier.to_owned(),
                co_signed: false,
                goal_id: None,
                intent: member_intent,
                metadata: member_meta,
                mutates: unit.ops.clone(),
                parents: unit.source_patch_ids.clone(),
                patch_id,
                principal: principal.clone(),
                protocol_version: ket_crypto::change_set::PROTOCOL_VERSION,
                read_deps: Vec::new(),
                removed_witnesses: unit.removed_witnesses.clone(),
                witnesses: unit.witnesses.clone(),
            };
            members.push(member);
        }

        let mut header_meta = BTreeMap::new();
        header_meta.insert(
            ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
            operation_id.to_owned(),
        );
        header_meta.insert(
            REVERT_SCOPE_METADATA_KEY.to_owned(),
            plan.preview.scope_kind.clone(),
        );
        header_meta.insert(
            REVERT_PREVIEW_ID_METADATA_KEY.to_owned(),
            plan.preview.preview_id.clone(),
        );
        if plan.preview.selected_patches.len() == 1 {
            let sel = &plan.preview.selected_patches[0];
            header_meta.insert(REVERT_OF_METADATA_KEY.to_owned(), sel.patch_id.clone());
            header_meta.insert(
                REVERT_DIGEST_METADATA_KEY.to_owned(),
                sel.patch_digest_sha512.clone(),
            );
            if let Some(ref cs_id) = sel.origin_change_set_id {
                header_meta.insert(
                    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY.to_owned(),
                    cs_id.clone(),
                );
            }
        } else if let Some(ref req_cs_id) = plan.preview.requested_change_set_id {
            header_meta.insert(
                REVERT_ORIGIN_CHANGE_SET_METADATA_KEY.to_owned(),
                req_cs_id.clone(),
            );
            if let Some(origin) = plan
                .preview
                .origin_change_sets
                .iter()
                .find(|cs| cs.change_set_id == *req_cs_id)
            {
                header_meta.insert(
                    REVERT_ORIGIN_ROOT_METADATA_KEY.to_owned(),
                    origin.members_root_sha512.clone(),
                );
            }
        } else if plan.preview.origin_change_sets.len() == 1 {
            header_meta.insert(
                REVERT_ORIGIN_CHANGE_SET_METADATA_KEY.to_owned(),
                plan.preview.origin_change_sets[0].change_set_id.clone(),
            );
        }

        let authorization_context = AuthorizationContext {
            cert_digest_sha256: cert_digest_sha256_val,
            cert_id,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: target_track.to_owned(),
        };
        let application_constraints =
            ApplicationConstraints::atomic_default(plan.requires_independent_cosign);

        PreparedChangeSetCandidate::build(
            repository,
            actor_id.to_owned(),
            principal,
            pinned_frontier.to_owned(),
            header_parents_set.into_iter().collect(),
            plan.effective_intent.clone(),
            None,
            header_meta,
            authorization_context,
            application_constraints,
            members,
        )
        .map_err(|e| map_change_set_err_to_workspace_err(&e))
    }

    fn build_revert_v1_patches(
        &self,
        plan: &RevertPlanInternal,
        actor_id: &str,
        operation_id: &str,
        pinned_frontier: &str,
        target_track: &str,
    ) -> WorkspaceResult<Vec<CausalPatch>> {
        let mut combined_ops = Vec::new();
        let mut combined_witnesses = Vec::new();
        let mut combined_removed_witnesses = Vec::new();
        for unit in &plan.units {
            combined_ops.extend(unit.ops.iter().cloned());
            combined_witnesses.extend(unit.witnesses.iter().cloned());
            combined_removed_witnesses.extend(unit.removed_witnesses.iter().cloned());
        }
        combined_ops.sort_by_key(|op| matches!(op, GraphOp::SetProjection { .. }));

        let mut correlation = PatchCorrelation::default();
        if !operation_id.is_empty() {
            correlation.metadata.insert(
                ket_core::OPERATION_ID_METADATA_KEY.to_owned(),
                operation_id.to_owned(),
            );
        }
        let mut patch = self
            .lens_patch_for_track(
                actor_id,
                &plan.effective_intent,
                correlation,
                pinned_frontier.to_owned(),
                Vec::new(),
                combined_ops,
                Vec::new(),
                Some(target_track),
            )
            .map_err(WorkspaceError::from_legacy_message)?;
        patch.witnesses = combined_witnesses;
        patch.removed_witnesses = combined_removed_witnesses;
        let digest = patch_digest_sha512(&patch).map_err(WorkspaceError::from_legacy_message)?;
        if let Some(ref mut auth) = patch.authorization {
            auth.patch_digest_sha512 = digest;
        } else {
            patch.authorization = Some(LandingAuthorization {
                version: 1,
                patch_digest_sha512: digest,
                workspace_id: self.workspace_id(),
                target_track: target_track.to_owned(),
                solve_mode: "immediate".to_owned(),
                cosigner_id: None,
                cosignature: None,
            });
        }
        Ok(vec![patch])
    }

    fn validate_signed_inverse_matches_plan(
        signed: &SignedChangeSet,
        plan: &RevertPlanInternal,
    ) -> WorkspaceResult<()> {
        if signed.members.len() != plan.units.len() {
            return Err(WorkspaceError::conflict(format!(
                "Signed inverse change set has {} member(s), expected {} for requested revert scope",
                signed.members.len(),
                plan.units.len()
            )));
        }
        for (member, unit) in signed.members.iter().zip(plan.units.iter()) {
            let ops_match = member.mutates == unit.ops;
            let witnesses_match = member.witnesses == unit.witnesses;
            let removed_match = member.removed_witnesses == unit.removed_witnesses;
            if !ops_match || !witnesses_match || !removed_match {
                return Err(WorkspaceError::conflict(format!(
                    "Signed inverse member '{}' does not match expected inverse operations for '{}'",
                    member.patch_id, unit.primary_patch_id
                )));
            }
            if member.metadata.get(REVERT_OF_METADATA_KEY).map(String::as_str)
                != Some(unit.primary_patch_id.as_str())
            {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "Signed inverse member '{}' is missing expected ket.revertOf='{}'",
                    member.patch_id, unit.primary_patch_id
                )));
            }
            if member
                .metadata
                .get(REVERT_DIGEST_METADATA_KEY)
                .map(String::as_str)
                != Some(unit.primary_digest_sha512.as_str())
            {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "Signed inverse member '{}' is missing expected ket.revertDigest for '{}'",
                    member.patch_id, unit.primary_digest_sha512
                )));
            }
            if let Some(ref origin_cs) = unit.origin_change_set_id {
                if member
                    .metadata
                    .get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
                    .map(String::as_str)
                    != Some(origin_cs.as_str())
                {
                    return Err(WorkspaceError::invalid_invocation(format!(
                        "Signed inverse member '{}' is missing expected ket.revertOriginChangeSet='{origin_cs}'",
                        member.patch_id
                    )));
                }
            }
            for src_id in &unit.source_patch_ids {
                if !member.parents.iter().any(|p| p == src_id) {
                    return Err(WorkspaceError::invalid_invocation(format!(
                        "Signed inverse member '{}' must list original patchId '{src_id}' in parents",
                        member.patch_id
                    )));
                }
            }
        }
        let _ = unix_now_secs();
        let _ = &plan.candidate_graph;
        Ok(())
    }

    fn revert_blocker_error(preview: &RevertPreview) -> WorkspaceError {
        let first = &preview.blockers[0];
        let mut msg = preview
            .blockers
            .iter()
            .map(|b| b.message.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        if !preview.remediation.is_empty() {
            msg.push_str(". Remediation: ");
            msg.push_str(&preview.remediation.join(" | "));
        }
        match first.code.as_str() {
            "authorization_denied" | "persistent_invariant" => WorkspaceError::permission_denied(msg),
            "verification_failed" => WorkspaceError::verification_failed(msg),
            _ => WorkspaceError::conflict(msg),
        }
    }

    fn format_revert_verification_error(verification: &VerificationResult) -> WorkspaceError {
        let detail = if verification.type_errors.is_empty() {
            let failed: Vec<String> = verification
                .witness_results
                .iter()
                .filter(|w| !w.passed)
                .map(|w| {
                    format!(
                        "{}: {}",
                        w.witness_id,
                        w.error.as_deref().unwrap_or("failed")
                    )
                })
                .collect();
            if failed.is_empty() {
                "required verification check failed".to_owned()
            } else {
                failed.join("; ")
            }
        } else {
            verification.type_errors.join("; ")
        };
        WorkspaceError::verification_failed(format!(
            "Revert failed verification: {detail}. Remediation: edit affected code and land a verified correction via `ket check` and `ket land`"
        ))
    }
}

fn collect_post_revert_witnesses(
    repo: &ket_core::KetRepo,
    patches: &[CausalPatch],
) -> Vec<Witness> {
    let removed: BTreeSet<&str> = patches
        .iter()
        .flat_map(|p| p.removed_witnesses.iter().map(String::as_str))
        .collect();
    let mut witnesses: Vec<Witness> = repo
        .registered_witnesses
        .iter()
        .filter(|w| !removed.contains(w.id.as_str()))
        .cloned()
        .collect();
    for patch in patches {
        for w in &patch.witnesses {
            if !witnesses.iter().any(|existing| existing.id == w.id) {
                witnesses.push(w.clone());
            }
        }
    }
    witnesses
}

fn build_revert_remediation(
    selection: &RevertSelection,
    selected_patches: &[SelectedRevertPatch],
    overlaps: &[RevertOverlapInfo],
    downstream: &[DownstreamDependentInfo],
    invariants: &[PersistentInvariantCheck],
    blockers: &[RevertBlocker],
    requires_independent_cosign: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let selected_ids: Vec<&str> = selected_patches
        .iter()
        .map(|p| p.patch_id.as_str())
        .collect();

    if !overlaps.is_empty() {
        let mut combined: Vec<String> = selected_ids.iter().map(|s| (*s).to_owned()).collect();
        for ov in overlaps {
            if !combined.contains(&ov.overlapping_patch_id) {
                combined.push(ov.overlapping_patch_id.clone());
            }
        }
        out.push(format!(
            "Revert overlapping patches together (`ket revert --dry-run {}`), or supply a verified correction via `ket check` and `ket land`.",
            combined.join(" ")
        ));
    }

    let blocking_deps: Vec<&str> = downstream
        .iter()
        .filter(|d| d.blocking)
        .map(|d| d.patch_id.as_str())
        .collect();
    if !blocking_deps.is_empty() {
        let mut combined: Vec<String> = selected_ids.iter().map(|s| (*s).to_owned()).collect();
        for dep in &blocking_deps {
            if !combined.iter().any(|x| x == dep) && *dep != "genesis" {
                combined.push((*dep).to_owned());
            }
        }
        if combined.len() > selected_ids.len() {
            out.push(format!(
                "Revert dependent patch(es) together (`ket revert --dry-run {}`), or update dependents and land a verified correction via `ket check` and `ket land`.",
                combined.join(" ")
            ));
        } else {
            out.push(
                "Update dependent callers/references and land a verified correction via `ket check` and `ket land`."
                    .to_owned(),
            );
        }
    }

    let violated_invariants: Vec<&PersistentInvariantCheck> =
        invariants.iter().filter(|i| i.blocking).collect();
    if !violated_invariants.is_empty() {
        let mut combined: Vec<String> = selected_ids.iter().map(|s| (*s).to_owned()).collect();
        for inv in &violated_invariants {
            for sib in &inv.required_sibling_patch_ids {
                if !combined.contains(sib) {
                    combined.push(sib.clone());
                }
            }
        }
        if combined.len() > selected_ids.len() {
            out.push(format!(
                "Include all coupled invariant patch(es) explicitly (`ket revert --dry-run {}`) or revert the whole change set (`ket revert --dry-run --change-set {}`), or supply a verified correction via `ket check` and `ket land`.",
                combined.join(" "),
                violated_invariants[0].origin_change_set_id
            ));
        } else {
            out.push(
                "Supply a verified correction that satisfies all persistent invariants via `ket check` and `ket land`."
                    .to_owned(),
            );
        }
    }

    if blockers.iter().any(|b| b.code == "verification_failed") {
        out.push(
            "Inspect failing checks above and either include dependent patches in the revert or edit the workspace and land a verified correction via `ket check` and `ket land`."
                .to_owned(),
        );
    }

    if blockers.iter().any(|b| b.code == "shredded_member") {
        if let RevertSelection::ChangeSet { change_set_id } = selection {
            out.push(format!(
                "Explicitly select only surviving active patch IDs from change set '{change_set_id}' instead of `--change-set`."
            ));
        }
    }

    if requires_independent_cosign {
        out.push(
            "Supply an independent ML-DSA-87 co-signer (`--cosign-key-file <path>`) with required track/policy capabilities."
                .to_owned(),
        );
    }

    out
}

fn collect_origin_change_set_ids_from_signed(signed: &SignedChangeSet) -> Vec<String> {
    let mut ids = BTreeSet::new();
    if let Some(cs) = signed
        .envelope
        .header
        .metadata
        .get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
    {
        ids.insert(cs.clone());
    }
    for m in &signed.members {
        if let Some(cs) = m.metadata.get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY) {
            ids.insert(cs.clone());
        }
    }
    ids.into_iter().collect()
}

fn collect_reverted_patch_ids_from_signed(signed: &SignedChangeSet) -> Vec<PatchId> {
    let mut ids = Vec::new();
    for m in &signed.members {
        if let Some(orig) = m.metadata.get(REVERT_OF_METADATA_KEY) {
            if !ids.contains(orig) {
                ids.push(orig.clone());
            }
        }
    }
    ids
}

fn map_change_set_err_to_workspace_err(err: &ChangeSetError) -> WorkspaceError {
    match err.code {
        ChangeSetErrorCode::PolicyViolation
        | ChangeSetErrorCode::CredentialRejected
        | ChangeSetErrorCode::WriteGated
        | ChangeSetErrorCode::ProtocolDowngradeForbidden
        | ChangeSetErrorCode::SelfCosignForbidden
        | ChangeSetErrorCode::CosignerKeyAliasForbidden
        | ChangeSetErrorCode::InvalidCosignature
        | ChangeSetErrorCode::MissingOrInvalidSignature
        | ChangeSetErrorCode::InvalidAuthorSignature => {
            WorkspaceError::permission_denied(err.to_string())
        }
        ChangeSetErrorCode::ReplayRejected
        | ChangeSetErrorCode::DuplicatePatchId
        | ChangeSetErrorCode::MemberBaseFrontierMismatch => {
            WorkspaceError::conflict(err.to_string())
        }
        _ => WorkspaceError::general(err.to_string()),
    }
}
