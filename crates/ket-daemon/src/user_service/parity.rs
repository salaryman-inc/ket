//! Server-side thin-client parity handlers for CLI reads, diffs, history, lens lifecycle,
//! superposition inspection, revert preparation, proposal bundles, deps, remotes, and leases.

use crate::service_ipc::VerifiedCallerAuthority;
use crate::workspace::{
    compute_lens_drift, compute_remote_freshness_multi,
    ensure_in_place_lens, load_lens_registry, open_raw_lens,
    refresh_lens_after_resolve, register_lens, unregister_lens, CausalConflictDetail,
    KetWorkspaceServer, LensLock, LensRegistryEntry, LocalLensManifest,
    ObservedUpstreamFrontier, RemoteFreshnessState, SuperpositionDetail,
    ChangeSetPublicationOptions, PreparedRevertPayload, RevertExecutionOutcome,
    RevertPrepareOptions, RevertPreview, RevertPreviewRequest, RevertSelection,
};
use crate::{WorkspaceError, WorkspaceResult};
use ket_core::diff::DiffQuery;
use ket_core::{
    apply_patch_set, render_node_body, render_span_indexed, render_variant_body, ActorId,
    CausalPatch, FinalityState, GraphOp, MerkleInclusionProof, NodeId, NodeKind, SemanticGraph,
    SemanticNode, SuperpositionNode, SuperpositionVariant,
};
use ket_crypto::change_set::{
    verify_mixed_audit_log_integrity, AuditLogEntry, PreparedChangeSetCandidate, SignedChangeSet,
};
use ket_crypto::{
    allows_pattern, verify_patch_signature, CapabilityPolicy, CertDecision, CertScope, LogEntry,
    ShortLivedCert,
};
use ket_lang::LanguageBindRequest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

const LENS_MANIFEST_REL: &str = ".ket-lens/manifest.json";

/// Maximum number of contiguous audit-log entries returned as bounded revert verification evidence.
pub const MAX_REVERT_EVIDENCE_ENTRIES: usize = 2_048;

/// Request payload for `lens.inspect` (`ket status` and local `ket diff`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensInspectRequest {
    /// Target lens directory to inspect.
    pub lens_dir: PathBuf,
    /// When `true`, compute local diffs and superposition variant details (`ket diff`).
    #[serde(default)]
    pub diff: bool,
    /// Optional file or symbol filter for `ket diff <target>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Request payload for `workspace.range_diff` (`ket diff FROM..TO`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeDiffRequest {
    /// Starting ref (`F0`, `track:main`, etc.).
    pub from: String,
    /// Ending ref (`F1`, `track:dev`, etc.).
    pub to: String,
    /// Compare recorded operations before semantic interpretation.
    #[serde(default)]
    pub recorded: bool,
}

/// Request payload for `workspace.inventory` (`ket inventory`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryRequest {
    /// Target snapshot ref (`F<n>`, `track:<name>`, or `release:<label>`).
    pub at: String,
    /// Optional previous snapshot ref for delta mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Optional base pin for delta mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_pin: Option<String>,
    /// Optional pagination cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Optional page size limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Request payload for `workspace.log` (`ket log` and `ket show <revision>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceLogRequest {
    /// Optional patch ID or frontier label (`F2`) for `ket show`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// Request payload for `workspace.checkout` (`ket checkout`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceCheckoutRequest {
    /// Target frontier, release label, or `track:<name>`.
    pub frontier: String,
    /// Optional destination directory to export projected files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_dir: Option<PathBuf>,
    /// Optional relative path prefix filters when exporting.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Optional reviewed plugin lock root when exporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_root: Option<PathBuf>,
    /// Disable network fetches during export.
    #[serde(default)]
    pub offline: bool,
    /// Optional explicit projection mode (`preserved` or `canonical`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_mode: Option<ket_core::ProjectionMode>,
    /// Optional canonical projection configuration override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_projection: Option<ket_core::CanonicalProjectionConfig>,
}

/// Request payload for `workspace.goals` (`ket goal list` and `ket goal show`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalsQueryRequest {
    /// Optional single goal slug for `ket goal show`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Optional status filter (`open`, `complete`, `aborted`, `degraded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Optional substring query filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

/// Request payload for `goal.policy` (`ket goal policy explicit|implicit`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalPolicyRequest {
    /// Whether explicit Goal binding is required for mutations.
    pub explicit: bool,
}

/// Request payload for `lens.switch_goal` (`ket goal switch <slug>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensSwitchGoalRequest {
    /// Target lens directory whose manifest `goalId` will be updated.
    pub lens_dir: PathBuf,
    /// Existing Goal slug to bind.
    pub slug: String,
}

/// Request payload for `lens.open` (`ket open`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensOpenRequest {
    /// Destination directory where the local human lens will be projected.
    pub work_dir: PathBuf,
    /// Optional binary asset materialization mode (defaults to `Eager` full-tree).
    #[serde(default)]
    pub materialization_mode: ket_workspace::LensMaterializationMode,
    /// Optional filesystem copy-on-write vs forced-copy policy.
    #[serde(default)]
    pub filesystem_policy: ket_lang::MaterializerPolicy,
}

/// Request payload for `lens.close` (`ket lens close`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensCloseRequest {
    /// Absolute target lens directory to inspect or close.
    pub dir: PathBuf,
    /// Preview impact and compute deterministic `planId` without mutating.
    #[serde(default)]
    pub dry_run: bool,
    /// Optional reviewed `planId` authorizing closure of dirty lenses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// Force removal even with unlanded edits.
    #[serde(default)]
    pub force: bool,
    /// Also revoke the lens's bound ephemeral actor credentials in the workspace.
    #[serde(default)]
    pub revoke: bool,
}

/// Request payload for `superposition.inspect` (`ket resolve` preparation).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionInspectRequest {
    /// Target node ID, symbol, `module::symbol`, or competing patch ID.
    pub target: String,
    /// Optional lens directory for `--from-lens` extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_lens: Option<PathBuf>,
    /// Optional source file path for `--from-file` extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_file: Option<PathBuf>,
    /// When `true`, include text-merge plan for asset superpositions (`--merge`).
    #[serde(default)]
    pub include_text_merge: bool,
}

/// Request payload for `lens.refresh_after_resolve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensRefreshAfterResolveRequest {
    /// Target lens directory to refresh.
    pub lens_dir: PathBuf,
    /// Resolved node ID.
    pub node_id: String,
    /// Optional relative path whose base cache should be refreshed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Request payload for `workspace.revert.preview` (`ket revert --dry-run`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertPreviewIpcRequest {
    pub selection: RevertSelection,
    pub actor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(default = "default_true")]
    pub run_isolated_verification: bool,
}

/// Request payload for `workspace.revert.prepare` (`ket revert <patch|patches|--change-set>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertPrepareRequest {
    /// Legacy single patch ID to invert (when `selection` is omitted).
    #[serde(default)]
    pub patch_id: String,
    /// Authenticated author ID that will sign the inverse locally.
    pub actor_id: String,
    /// Optional durable `ket.operationId` to embed in metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Extended revert selection (selected patch IDs or whole change set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<RevertSelection>,
    /// Optional destination landing track override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    /// Optional custom intent message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    /// Optional frontier-pinned preview plan ID from `--dry-run`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_preview_id: Option<String>,
    /// Optional pinned frontier ID from `--dry-run`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_frontier: Option<String>,
    /// Optional pinned audit log tip hash from `--dry-run`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_log_tip: Option<String>,
}

/// Response payload for `workspace.revert.prepare` carrying bounded authenticated history evidence
/// so the thin CLI client can independently validate the inverse patch or change set before signing locally.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertPrepareResponse {
    /// Canonical genesis workspace identity (`ket-ws-v1:<merkle-root>`).
    pub workspace_id: String,
    /// Unsigned inverse patch ready for local client verification and ML-DSA-87 signing (v1 compatibility).
    pub unsigned_patch: CausalPatch,
    /// Primary reverted patch ID (or requested changeSetId for whole change-set reverts).
    pub reverted_patch_id: String,
    /// Current workspace frontier when prepared.
    pub frontier: String,
    /// Target landing track bound in authorization context.
    pub target_track: String,
    /// Bounded contiguous v1 SHA-512 hash-chained audit-log entries `0..log_entry_count` (empty when v2 entries exist).
    pub audit_entries: Vec<LogEntry>,
    /// Excised patch IDs skipped during deterministic history replay.
    #[serde(default)]
    pub excised_patch_ids: BTreeSet<String>,
    /// Genesis (`F0`) node preimages for touched nodes that existed at genesis.
    #[serde(default)]
    pub genesis_preimages: BTreeMap<NodeId, SemanticNode>,
    /// Cryptographic `O(log_16 N)` Merkle inclusion proofs binding each entry of
    /// `genesis_preimages` to `workspace_id`.
    #[serde(default)]
    pub genesis_proofs: BTreeMap<NodeId, MerkleInclusionProof>,
    /// Frontier-pinned revert preview summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<RevertPreview>,
    /// Unsigned `ket-change-set-v1` candidate when v2 writes are active on the repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_change_set: Option<PreparedChangeSetCandidate>,
    /// Unsigned v1 inverse patch(es) when v2 writes remain gated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_v1_patches: Option<Vec<CausalPatch>>,
    /// Canonical JSONL lines of bounded mixed v1+v2 audit entries for independent client verification.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_jsonl_lines: Vec<String>,
}

/// Request payload for `workspace.revert.submit` submitting a client-signed inverse change set or v1 patch(es).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevertSubmitRequest {
    pub selection: RevertSelection,
    pub target_track: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_preview_id: Option<String>,
    pub expected_frontier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_log_tip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_change_set: Option<SignedChangeSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signed_v1_patches: Vec<CausalPatch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cosigner_certs: BTreeMap<ActorId, ShortLivedCert>,
}

/// Action kind for `proposal.bundle` (`ket proposal export/import/review-bundle/reject-bundle/admit/submit`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ProposalBundleRequest {
    /// Return signed public proposal bundle payload for `ket proposal submit`.
    SignedData { slug: String, remote: String },
    /// Export signed public proposal bundle to `out`.
    Export { slug: String, out: PathBuf },
    /// Validate and stage an offline submission bundle.
    Import { file: PathBuf, target: String },
    /// Review selected patches from a staged bundle against destination track.
    ReviewBundle {
        bundle: String,
        target: String,
        #[serde(default)]
        patches: Vec<String>,
    },
    /// Reject and remove a staged bundle before admission.
    RejectBundle { bundle: String, target: String },
    /// Admit selected patches from a staged bundle.
    Admit {
        bundle: String,
        target: String,
        #[serde(default)]
        patches: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
}

/// Request payload for `workspace.deps` (`ket deps status` / `ket deps sync`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDepsRequest {
    /// Target lens or workspace directory.
    pub dir: PathBuf,
    /// Synchronize local dependencies when `true`.
    #[serde(default)]
    pub sync: bool,
    /// Synchronize against the live frontier when `true`.
    #[serde(default)]
    pub frontier: bool,
    /// Enforce offline mode when `true` (reuse cached verified environments, block network installs).
    #[serde(default)]
    pub offline: bool,
}

/// Request payload for `workspace.remotes` (`ket remote list|add|set-url|remove`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WorkspaceRemotesRequest {
    List,
    Add { name: String, url: String },
    SetUrl { name: String, url: String },
    Remove { name: String },
}

/// Request payload for `workspace.plan_state` (`ket track delete` / `ket excise` preflight).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspacePlanStateRequest {
    /// Optional track name to inspect for `ket track delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track: Option<String>,
    /// Optional actor ID to check for existing patches in `ket excise`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

fn caller_policy_and_scope(
    verified: &VerifiedCallerAuthority,
) -> (&CapabilityPolicy, Option<&CertScope>) {
    match verified {
        VerifiedCallerAuthority::Agent(agent) => (
            &agent.effective_policy.policy,
            agent
                .effective_policy
                .cert
                .as_ref()
                .and_then(|c| c.scope.as_ref()),
        ),
        VerifiedCallerAuthority::Human(human) => (&human.policy, None),
    }
}

fn attenuated_read_policy(verified: &VerifiedCallerAuthority) -> CapabilityPolicy {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    let mut effective = policy.clone();
    if let Some(scope) = cert_scope {
        let cert_policy = CapabilityPolicy {
            allowed_read_modules: scope.allowed_read_modules.clone(),
            ..effective.clone()
        };
        effective = ket_crypto::intersect_capability_policies(&effective, &cert_policy);
    }
    effective
}

fn allows_module_pattern(patterns: &[String], module: &str) -> bool {
    if allows_pattern(patterns, module) {
        return true;
    }
    if module.contains("__") && allows_pattern(patterns, &module.replace("__", "/")) {
        return true;
    }
    if module.contains('/') && allows_pattern(patterns, &module.replace('/', "__")) {
        return true;
    }
    false
}

fn caller_can_read_module(verified: &VerifiedCallerAuthority, module: &str) -> bool {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    policy.allows_read_module(module)
        && cert_scope.is_none_or(|s| allows_module_pattern(&s.allowed_read_modules, module))
}

#[derive(Clone)]
struct HistoryPatchItem {
    log_index: usize,
    entry_hash: String,
    change_set_id: Option<String>,
    member_index: Option<u32>,
    patch: CausalPatch,
    signature_verified: bool,
}

struct HistoryView {
    groups: Vec<Vec<HistoryPatchItem>>,
    all_items: Vec<HistoryPatchItem>,
    total_audit_entries: usize,
}

impl HistoryView {
    fn read(ws: &KetWorkspaceServer) -> Result<Self, String> {
        let audit_entries = ws.audit_entries()?;
        let total_audit_entries = audit_entries.len();
        let mut all_items = Vec::new();
        for entry in &audit_entries {
            match entry {
                AuditLogEntry::V1(v1) => {
                    let sig_ok = ws
                        .keys
                        .get(&v1.patch.author)
                        .is_some_and(|k| verify_patch_signature(&v1.patch, k));
                    all_items.push(HistoryPatchItem {
                        log_index: v1.index,
                        entry_hash: v1.entry_hash.clone(),
                        change_set_id: None,
                        member_index: None,
                        patch: v1.patch.clone(),
                        signature_verified: sig_ok,
                    });
                }
                AuditLogEntry::V2(v2) => {
                    let expected_repo = ws.repository_binding().map_err(|e| e.to_string())?;
                    let author_cert = v2
                        .envelope
                        .header
                        .authorization_context
                        .cert_id
                        .as_deref()
                        .and_then(|cid| ws.access.issued_certs.get(cid));
                    let env_ok = ket_crypto::change_set::verify_envelope_crypto(
                        &v2.envelope,
                        &expected_repo,
                        &ws.keys,
                        author_cert,
                        &ws.access.issued_certs,
                        false,
                        None,
                    )
                    .is_ok();
                    for (idx, member) in v2.members.iter().enumerate() {
                        all_items.push(HistoryPatchItem {
                            log_index: v2.index,
                            entry_hash: v2.entry_hash.clone(),
                            change_set_id: Some(v2.envelope.change_set_id.clone()),
                            member_index: Some(idx as u32),
                            patch: member.to_causal_patch(),
                            signature_verified: env_ok,
                        });
                    }
                }
                AuditLogEntry::V2Shredded(shredded) => {
                    let expected_repo = ws.repository_binding().map_err(|e| e.to_string())?;
                    let author_cert = shredded
                        .envelope
                        .header
                        .authorization_context
                        .cert_id
                        .as_deref()
                        .and_then(|cid| ws.access.issued_certs.get(cid));
                    let env_ok = ket_crypto::change_set::verify_envelope_crypto(
                        &shredded.envelope,
                        &expected_repo,
                        &ws.keys,
                        author_cert,
                        &ws.access.issued_certs,
                        false,
                        None,
                    )
                    .is_ok();
                    for (slot, member) in &shredded.retained_members {
                        all_items.push(HistoryPatchItem {
                            log_index: shredded.index,
                            entry_hash: shredded.entry_hash.clone(),
                            change_set_id: Some(shredded.envelope.change_set_id.clone()),
                            member_index: Some(*slot),
                            patch: member.to_causal_patch(),
                            signature_verified: env_ok,
                        });
                    }
                }
            }
        }

        let active_items: Vec<HistoryPatchItem> = all_items
            .iter()
            .filter(|item| !ws.excised_patch_ids.contains(&item.patch.id))
            .cloned()
            .collect();
        let count = ws.repo.frontier_index;
        let mut groups = vec![vec![]];
        let mut start = 0;
        for n in 1..=count {
            let frontier = format!("F{n}");
            let tips = ws.repo.tip_patch_ids_at(&frontier);
            let end = if !tips.is_empty() {
                start + tips.len()
            } else if active_items.len() == count {
                n
            } else if let Some(cp) = ws.object_store.load_named_checkpoint(&frontier)? {
                active_items.partition_point(|e| e.log_index < cp.log_entry_count)
            } else {
                return Err(format!("Missing audit boundary for {frontier}"));
            };
            if end <= start
                || end > active_items.len()
                || (n == count && end != active_items.len())
                || (!tips.is_empty()
                    && !active_items[start..end].iter().map(|e| &e.patch.id).eq(&tips))
            {
                return Err(format!("Cannot identify audit entries for {frontier}"));
            }
            groups.push(active_items[start..end].to_vec());
            start = end;
        }
        Ok(Self {
            groups,
            all_items,
            total_audit_entries,
        })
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
        let frontier = format!("F{index}");
        if let Some(graph) = ws.load_frontier_snapshot_readonly(&frontier)? {
            return Ok(graph);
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

fn graph_at(ws: &KetWorkspaceServer, frontier: &str) -> Result<SemanticGraph, String> {
    let history = HistoryView::read(ws)?;
    history.graph(ws, history.index(frontier)?)
}

const fn op_name(op: &GraphOp) -> &'static str {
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

fn verify_audit(ws: &KetWorkspaceServer) -> Result<(), String> {
    let entries = ws.audit_entries()?;
    let expected_repo = ws.repository_binding().map_err(|e| e.to_string())?;
    let report = verify_mixed_audit_log_integrity(
        &entries,
        Some(&expected_repo),
        Some(&ws.keys),
        Some(&ws.access.issued_certs),
        ws.format_activation.as_ref(),
    );
    if !report.ok {
        return Err(format!(
            "Audit verification failed: {}",
            report.errors.join(", ")
        ));
    }
    Ok(())
}

fn projected_manifest(ws: &KetWorkspaceServer) -> Result<LocalLensManifest, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    open_raw_lens(
        &ws.registry,
        &ws.repo.graph,
        tmp.path(),
        &ws.repo.frontier_id(),
    )
}

fn hash_sha512(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    file.take(ket_lang::text_merge::MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > ket_lang::text_merge::MAX_BYTES {
        return Err("Text byte budget exceeded".into());
    }
    Ok(bytes)
}

fn large_resource_diff(
    root: &Path,
    rel: &str,
    old: Option<&str>,
    registry: &ket_lang::ResourceRegistry,
) -> Option<String> {
    let digest = old.filter(|h| h.len() == 128 && h.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mut after = fs::File::open(ket_lang::resolve_output_file(root, rel).ok()?).ok()?;
    let mut prefix = Vec::new();
    after.by_ref().take(4096).read_to_end(&mut prefix).ok()?;
    let viewer = registry.viewer(rel, &prefix)?;
    let mut before = fs::File::open(root.join(".ket-lens/base").join(digest)).ok()?;
    let mut hasher = Sha512::new();
    std::io::copy(&mut before, &mut hasher).ok()?;
    if hex::encode(hasher.finalize()) != digest {
        return None;
    }
    viewer.summarize_files(rel, [before, after]).ok()
}

fn summarize_entries(base: &SemanticGraph, ops: &[GraphOp]) -> Vec<(String, Value)> {
    let mut lines = Vec::new();
    let mut paired = BTreeSet::new();
    for op in ops {
        if let GraphOp::AddNode { node } = op {
            let mut candidates = ops
                .iter()
                .filter_map(|old| match old {
                    GraphOp::RemoveNode { node_id } => base.get_node(node_id),
                    _ => None,
                })
                .filter(|old| {
                    old.language == node.language
                        && old.kind == node.kind
                        && ket_core::normalize_self_spans(
                            &old.body,
                            &old.symbol_spans,
                            old.is_span_indexed(),
                        )
                        .split_whitespace()
                        .eq(ket_core::normalize_self_spans(
                            &node.body,
                            &node.symbol_spans,
                            node.is_span_indexed(),
                        )
                        .split_whitespace())
                });
            if let Some(old) = candidates.next() {
                if candidates.next().is_none() && !paired.contains(&old.id) {
                    if old.module != node.module {
                        lines.push((
                            format!("  MoveNode {}::{} -> {}", old.module, old.name, node.module),
                            json!({
                                "kind": "MoveNode",
                                "symbol": format!("{}::{}", old.module, old.name),
                                "nodeId": old.id,
                                "targetModule": node.module,
                            }),
                        ));
                    }
                    if old.name != node.name {
                        lines.push((
                            format!(
                                "  RenameSymbol {}::{} -> {}",
                                old.module, old.name, node.name
                            ),
                            json!({
                                "kind": "RenameSymbol",
                                "symbol": format!("{}::{}", old.module, old.name),
                                "nodeId": old.id,
                                "newName": node.name,
                            }),
                        ));
                    }
                    paired.insert(old.id.clone());
                    paired.insert(node.id.clone());
                }
            }
        }
    }
    for op in ops {
        if paired.contains(op.target_node_id()) {
            continue;
        }
        let symbol = match op {
            GraphOp::AddNode { node } => Some(node),
            _ => base.get_node(op.target_node_id()),
        };
        if let Some(node) = symbol {
            let kind = op_name(op);
            lines.push((
                format!("  {kind} {}::{} ({})", node.module, node.name, node.id),
                json!({
                    "kind": kind,
                    "symbol": format!("{}::{}", node.module, node.name),
                    "nodeId": node.id,
                }),
            ));
        }
    }
    lines
}

fn matches_superposition(s: &SuperpositionNode, target: &str) -> bool {
    s.node_id == target
        || s.base.name == target
        || format!("{}::{}", s.base.module, s.base.name) == target
        || s.variants.iter().any(|v| v.patch_id == target)
}

fn variant_bodies(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> Result<Vec<String>, String> {
    if s.base.kind == NodeKind::Asset {
        return s
            .variants
            .iter()
            .map(|v| {
                let mut node = s.base.clone();
                node.body.clone_from(&v.body);
                node.blob_ref = v.blob_ref.clone().map(Box::new);
                ws.text_asset(&node)
            })
            .collect();
    }
    s.variants
        .iter()
        .map(|v| render_variant_body(v, &ws.repo.graph, &s.base))
        .collect()
}

fn base_code(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> String {
    render_node_body(&s.base, &ws.repo.graph).unwrap_or_else(|_| s.base.body.clone())
}

fn witness_status_for_variant(ws: &KetWorkspaceServer, v: &SuperpositionVariant) -> &'static str {
    if let Some(rec) = ws.finality.records.get(&v.patch_id) {
        return match rec.state {
            FinalityState::Settled => "passed (settled)",
            FinalityState::Tentative => "passed (tentative)",
            FinalityState::RolledBack => "failed (rolled back)",
            FinalityState::Excised => "excised",
        };
    }
    if v.patch_id.starts_with("frontier:")
        || ws.repo.landed_patches.iter().any(|p| p.id == v.patch_id)
    {
        return "passed (landed)";
    }
    if ws.repo.pending_patches.iter().any(|p| p.id == v.patch_id) {
        return "pending";
    }
    "unknown"
}

fn affected_witness_summaries(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> Vec<(String, String)> {
    let mut changed = BTreeSet::new();
    changed.insert(s.node_id.clone());
    ws.repo
        .select_affected_witnesses(&ws.repo.graph, &changed)
        .witnesses
        .into_iter()
        .map(|w| (w.id.clone(), w.description.clone()))
        .collect()
}

fn superposition_detail_json(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> Result<Value, String> {
    if s.base.kind == NodeKind::Asset {
        let mut out = json!({
            "nodeId": s.node_id,
            "filePath": s.base.file_path,
            "name": s.base.name,
            "language": s.base.language,
            "resolution": s.resolution,
            "variants": s.variants.iter().enumerate().map(|(i, v)| json!({
                "index": i + 1,
                "patchId": v.patch_id,
                "goalId": v.goal_id,
                "sessionId": v.session_id,
                "metadata": v.metadata,
                "author": v.author,
                "intent": v.intent,
            })).collect::<Vec<_>>()
        });
        match ws.text_merge(s) {
            Ok(plan) => {
                out["textMerge"] = json!(plan);
                out["baseCode"] = json!(ws.text_asset(&s.base)?);
                for (index, code) in variant_bodies(ws, s)?.into_iter().enumerate() {
                    out["variants"][index]["code"] = json!(code);
                }
            }
            Err(reason) => out["textUnavailable"] = json!(reason),
        }
        return Ok(out);
    }
    let code = variant_bodies(ws, s)?;
    let affected: Vec<Value> = affected_witness_summaries(ws, s)
        .into_iter()
        .map(|(id, description)| json!({ "id": id, "description": description }))
        .collect();
    let variants: Vec<Value> = s
        .variants
        .iter()
        .zip(code)
        .enumerate()
        .map(|(i, (v, rendered))| {
            let v_witnesses: Vec<Value> = v
                .witnesses
                .iter()
                .map(|w| json!({ "id": w.id, "description": w.description }))
                .collect();
            json!({
                "index": i + 1,
                "patchId": v.patch_id,
                "goalId": v.goal_id,
                "sessionId": v.session_id,
                "metadata": v.metadata,
                "author": v.author,
                "intent": v.intent,
                "baseFrontier": v.base_frontier,
                "signature": v.contract.signature,
                "code": rendered,
                "witnessStatus": witness_status_for_variant(ws, v),
                "witnesses": v_witnesses,
            })
        })
        .collect();
    let symbol = if s.base.module.is_empty() {
        s.base.name.clone()
    } else {
        format!("{}::{}", s.base.module, s.base.name)
    };
    Ok(json!({
        "nodeId": s.node_id,
        "module": s.base.module,
        "name": s.base.name,
        "symbol": symbol,
        "language": s.base.language,
        "filePath": s.base.file_path,
        "baseSignature": s.base.contract.signature,
        "baseCode": base_code(ws, s),
        "affectedWitnesses": affected,
        "variants": variants,
    }))
}

/// Execute `lens.inspect` (`ket status` and local `ket diff`) on the authoritative service.
pub(crate) fn execute_lens_inspect(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &LensInspectRequest,
    observed_upstreams: &[ObservedUpstreamFrontier],
) -> WorkspaceResult<Value> {
    ws.refresh_superpositions()
        .map_err(WorkspaceError::from_legacy_message)?;
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let root = &req.lens_dir;
    let m = if root.join(LENS_MANIFEST_REL).exists() {
        LocalLensManifest::load(root).map_err(WorkspaceError::from_legacy_message)?
    } else {
        projected_manifest(ws).map_err(WorkspaceError::from_legacy_message)?
    };
    let mut excision_warning = false;
    let mut base = match graph_at(ws, &m.base_frontier) {
        Ok(graph) => graph,
        Err(_) if !ws.excised_patch_ids.is_empty() => {
            excision_warning = true;
            ws.repo.graph.clone()
        }
        Err(e) => return Err(WorkspaceError::from_legacy_message(e)),
    };
    if !m.preserved_node_bases.is_empty() {
        let mut extra_graphs = BTreeMap::new();
        for pb in m.preserved_node_bases.values() {
            if pb.base_frontier != m.base_frontier
                && !extra_graphs.contains_key(&pb.base_frontier)
            {
                if let Ok(graph) = graph_at(ws, &pb.base_frontier) {
                    extra_graphs.insert(pb.base_frontier.clone(), graph);
                }
            }
        }
        for (node_id, pb) in &m.preserved_node_bases {
            if let Some(node) = extra_graphs
                .get(&pb.base_frontier)
                .and_then(|g| g.get_node(node_id))
            {
                base.upsert_node(node.clone());
            }
        }
    }
    let local_frontier = ws.repo.frontier_id();
    let drift = compute_lens_drift(&m, &local_frontier, excision_warning);
    let remote_freshness = if req.diff {
        None
    } else {
        Some(
            compute_remote_freshness_multi(ws, observed_upstreams)
                .map_err(WorkspaceError::from_legacy_message)?,
        )
    };

    let files = m
        .changed_paths(root)
        .map_err(WorkspaceError::from_legacy_message)?;
    let mut ops = Vec::new();
    let mut changed = 0usize;
    let mut projection = None;
    let target = req.target.as_deref();
    let symbol = target.and_then(|s| ws.resolve_symbol_alias(s));
    let selected_file = target
        .and_then(|s| fs::canonicalize(s).ok())
        .and_then(|path| {
            path.strip_prefix(fs::canonicalize(root).ok()?)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        });
    let mut json_files: Vec<Value> = Vec::new();
    let mut semantic_diff_warnings: Vec<String> = Vec::new();

    for (rel, changed_hash) in files {
        if target.is_some_and(|s| {
            s.replace('\\', "/") != rel
                && selected_file.as_ref() != Some(&rel)
                && !symbol.as_ref().is_some_and(|id| {
                    m.base_file_nodes
                        .get(&rel)
                        .is_some_and(|nodes| nodes.contains_key(id))
                })
        }) {
            continue;
        }
        if let Some(inferred_mod) = super::operations::infer_module_from_file_path(&rel) {
            if !caller_can_read_module(verified, &inferred_mod) {
                continue;
            }
        }
        let old = m.effective_file_hash(&rel);
        changed += 1;
        let change = if changed_hash.is_none() {
            "D"
        } else if old.is_none() {
            "A"
        } else {
            "M"
        };
        let current = changed_hash
            .map(|_| {
                let path = ket_lang::resolve_output_file(root, &rel)?;
                if req.diff {
                    read_bounded(&path)
                } else {
                    fs::read(path).map_err(|e| e.to_string())
                }
            })
            .transpose();
        let mut unavailable = None;
        let mut unified_diff_text = None;
        let mut resource_summary = None;
        if let Ok(current) = &current {
            match m.file_ops(&ws.registry, &base, &rel, current.as_deref()) {
                Ok(file_ops) => ops.extend(file_ops),
                Err(reason)
                    if req.diff
                        && crate::plugins::Contract::read(&base)
                            .map_err(WorkspaceError::from_legacy_message)?
                            .is_some_and(|c| {
                                c.lock.packages.keys().any(|id| {
                                    base.nodes.values().any(|n| {
                                        (n.language == *id
                                            || n.language
                                                .starts_with(ket_lang::plugin::resource::PREFIX))
                                            && n.file_path.as_deref() == Some(rel.as_str())
                                    })
                                })
                            }) =>
                {
                    semantic_diff_warnings.push(format!("Semantic diff unavailable: {reason}"));
                }
                Err(reason) => return Err(WorkspaceError::from_legacy_message(reason)),
            }
        } else if !req.diff {
            return Err(WorkspaceError::from_legacy_message(current.unwrap_err()));
        }

        if req.diff {
            let mut render = || -> Result<String, String> {
                ws.check_text_path(&rel)?;
                if base
                    .nodes
                    .values()
                    .chain(ws.repo.graph.nodes.values())
                    .any(|node| {
                        node.file_path.as_deref() == Some(&rel)
                            && (node.kind.is_secret()
                                || node.confidentiality.is_some()
                                || node.secret_metadata.is_some())
                    })
                {
                    return Err("Protected content".into());
                }
                if current.is_err() && ws.registry.allows_resource(&rel) {
                    resource_summary =
                        large_resource_diff(root, &rel, old, &ws.registry.resources());
                }
                let current = current.as_ref().map_err(Clone::clone)?;
                let after = current.as_deref().unwrap_or_default();
                let bytes = if let Some(digest) = old {
                    if digest.len() != 128 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!("Invalid base hash for {rel}"));
                    }
                    let cache = root.join(".ket-lens/base").join(digest);
                    if cache.is_file() {
                        let bytes = read_bounded(&cache)?;
                        if hash_sha512(&bytes) != digest {
                            return Err("Base hash mismatch".into());
                        }
                        bytes
                    } else if let Some(node) = base.find_asset_by_path(&rel) {
                        let bytes = ws.review_asset_bytes(node)?;
                        if hash_sha512(&bytes) != digest {
                            return Err("Base hash mismatch".into());
                        }
                        bytes
                    } else {
                        if projection.is_none() {
                            let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
                            open_raw_lens(&ws.registry, &base, tmp.path(), &m.base_frontier)?;
                            projection = Some(tmp);
                        }
                        read_bounded(&projection.as_ref().unwrap().path().join(&rel))?
                    }
                } else {
                    vec![]
                };
                if ws.registry.allows_resource(&rel) {
                    resource_summary =
                        ws.registry.resources().summarize_bytes(&rel, &bytes, after);
                }
                let after = ket_lang::text_merge::validate(after)?;
                let before = ket_lang::text_merge::validate(&bytes)?;
                Ok(TextDiff::configure()
                    .timeout(std::time::Duration::from_millis(300))
                    .diff_lines(before, after)
                    .unified_diff()
                    .header(&format!("a/{rel}"), &format!("b/{rel}"))
                    .to_string())
            };
            match render() {
                Ok(rendered) => unified_diff_text = Some(rendered),
                Err(reason) => unavailable = Some(reason),
            }
        }

        let mut item = json!({
            "path": rel,
            "status": change,
        });
        if m.has_preserved_for(&rel) {
            item["preservedBaseFrontier"] = json!(m.effective_file_base_frontier(&rel));
        }
        if req.diff {
            if let Some(summary) = resource_summary {
                item["resourceSummary"] = json!(summary);
            }
            item["binary"] = json!(unavailable.is_some());
            if let Some(reason) = unavailable {
                item["textUnavailable"] = json!(reason);
            }
            if let Some(d) = unified_diff_text {
                item["unifiedDiff"] = json!(d);
            }
        }
        json_files.push(item);
    }

    let summary_entries = summarize_entries(&base, &ops);
    let semantic_op_lines: Vec<String> = summary_entries.iter().map(|(l, _)| l.clone()).collect();
    let semantic_ops: Vec<Value> = summary_entries.into_iter().map(|(_, v)| v).collect();
    let causal_conflicts: Vec<CausalConflictDetail> = ws
        .repo
        .active_causal_conflicts
        .iter()
        .map(|c| CausalConflictDetail::from_conflict(c, &ws.repo.graph))
        .collect();

    let visible_superpositions: Vec<&SuperpositionNode> = ws
        .repo
        .active_superpositions
        .iter()
        .filter(|s| caller_can_read_module(verified, &s.base.module))
        .collect();

    if req.diff {
        let mut superpositions = Vec::new();
        for s in visible_superpositions {
            if target.is_none_or(|t| {
                matches_superposition(s, t) || s.base.file_path.as_deref() == Some(t)
            }) {
                superpositions.push(
                    superposition_detail_json(ws, s)
                        .map_err(WorkspaceError::from_legacy_message)?,
                );
            }
        }
        return Ok(json!({
            "frontier": ws.repo.frontier_id(),
            "workingBase": m.base_frontier,
            "excisionWarning": excision_warning,
            "files": json_files,
            "semanticOps": semantic_ops,
            "semanticOpLines": semantic_op_lines,
            "semanticDiffWarnings": semantic_diff_warnings,
            "superpositions": superpositions,
            "causalConflicts": causal_conflicts,
        }));
    }

    let superpositions: Vec<SuperpositionDetail> = visible_superpositions
        .iter()
        .map(|s| SuperpositionDetail::from_node(s))
        .collect();
    let pending_patches: Vec<Value> = ws
        .repo
        .pending_patches
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "author": p.author,
                "intent": p.intent,
                "baseFrontier": p.base_frontier,
            })
        })
        .collect();
    let finality: Vec<&ket_core::FinalityRecord> = ws
        .finality
        .records
        .values()
        .filter(|r| r.state != FinalityState::Settled)
        .collect();
    let secrets_needing_rotation = ws
        .audit_secrets()
        .map_or_default(|a| a.needs_rotation);
    let blocked_landings = ws.load_blocked_landings();
    let clean = changed == 0
        && pending_patches.is_empty()
        && superpositions.is_empty()
        && causal_conflicts.is_empty();
    let remote_behind_or_diverged = remote_freshness.as_ref().is_some_and(|rf| {
        matches!(
            rf.state,
            RemoteFreshnessState::Behind | RemoteFreshnessState::Diverged
        )
    });
    Ok(json!({
        "frontier": local_frontier,
        "workingBase": m.base_frontier,
        "clean": clean,
        "drift": drift,
        "remoteFreshness": remote_freshness,
        "remoteBehindOrDiverged": remote_behind_or_diverged,
        "advisoryLeases": crate::advisory::cached(&ws.store_root),
        "excisionWarning": excision_warning,
        "files": json_files,
        "semanticOps": semantic_ops,
        "semanticOpLines": semantic_op_lines,
        "preservedNodeBases": m.preserved_node_bases,
        "preservedFileBases": m.preserved_file_bases,
        "pendingPatches": pending_patches,
        "superpositions": superpositions,
        "causalConflicts": causal_conflicts,
        "finality": finality,
        "secretsNeedingRotation": secrets_needing_rotation,
        "blockedLandings": blocked_landings,
    }))
}

/// Execute `workspace.range_diff` (`ket diff FROM..TO`).
pub(crate) fn execute_range_diff(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &RangeDiffRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let query = DiffQuery {
        recorded: req.recorded,
        from: req.from.clone(),
        to: req.to.clone(),
        ..DiffQuery::default()
    };
    let policy = attenuated_read_policy(verified);
    let range = ws
        .range_diff_for_policy(&query, &policy)
        .map_err(WorkspaceError::from_legacy_message)?;
    serde_json::to_value(range)
        .map_err(|e| WorkspaceError::general(format!("Encode range diff: {e}")))
}

/// Execute `workspace.inventory` (`ket inventory`).
pub(crate) fn execute_inventory(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &InventoryRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let policy = attenuated_read_policy(verified);
    let page = ws
        .dependency_inventory_for_actor(
            &crate::range::inventory::Query {
                at: req.at.clone(),
                from: req.from.clone(),
                base_pin: req.base_pin.clone(),
                cursor: req.cursor.clone(),
                limit: req.limit,
            },
            verified.actor_id(),
            &policy,
        )
        .map_err(WorkspaceError::from_legacy_message)?;
    serde_json::to_value(page)
        .map_err(|e| WorkspaceError::general(format!("Encode inventory: {e}")))
}

/// Execute `workspace.log` (`ket log` and `ket show`).
pub(crate) fn execute_log(
    ws: &mut KetWorkspaceServer,
    req: &WorkspaceLogRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let history = HistoryView::read(ws).map_err(WorkspaceError::from_legacy_message)?;
    let mut labels = BTreeMap::new();
    for (n, group) in history.groups.iter().enumerate() {
        for item in group {
            labels.insert(item.patch.id.clone(), format!("F{n}"));
        }
    }
    let mut entries = Vec::new();
    let mut found = false;
    for item in history.all_items.iter().rev() {
        let p = &item.patch;
        let label = labels.get(&p.id).map_or("excised", String::as_str);
        if req.revision.as_deref().is_some_and(|s| {
            s != p.id && s != label && item.change_set_id.as_deref() != Some(s)
        }) {
            continue;
        }
        found = true;
        let mut entry = json!({
            "frontier": label,
            "patchId": p.id,
            "changeSetId": item.change_set_id,
            "memberIndex": item.member_index,
            "author": p.author,
            "intent": p.intent,
            "goalId": p.goal_id,
            "sessionId": p.session_id(),
            "metadata": p.metadata,
            "baseFrontier": p.base_frontier,
            "parents": p.parents,
            "witnessesCount": p.witnesses.len(),
            "index": item.log_index,
            "entryHash": item.entry_hash,
            "signatureVerified": item.signature_verified,
        });
        if req.revision.is_some() {
            entry["operations"] = json!(p
                .mutates
                .iter()
                .map(|op| json!({"kind": op_name(op), "nodeId": op.target_node_id()}))
                .collect::<Vec<_>>());
        }
        entries.push(entry);
    }
    if req.revision.as_deref().is_some_and(|s| s != "F0") && !found {
        return Err(WorkspaceError::missing_dependency(format!(
            "Unknown patch, change set, or frontier {}",
            req.revision.as_deref().unwrap_or_default()
        )));
    }
    verify_audit(ws).map_err(WorkspaceError::from_legacy_message)?;
    Ok(json!({
        "entries": entries,
        "auditVerified": true,
        "entryCount": history.total_audit_entries,
        "genesisNodes": ws.genesis_graph.nodes.len(),
    }))
}

/// Execute `workspace.checkout` (`ket checkout`).
pub(crate) fn execute_checkout(
    ws: &mut KetWorkspaceServer,
    req: &WorkspaceCheckoutRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    verify_audit(ws).map_err(WorkspaceError::from_legacy_message)?;
    let graph = if let Some(name) = req.frontier.strip_prefix("track:") {
        crate::plugins::track_graph(ws, name).map_err(WorkspaceError::from_legacy_message)?
    } else {
        match ws
            .release_graph(&req.frontier)
            .map_err(WorkspaceError::from_legacy_message)?
        {
            Some(graph) => graph,
            None => graph_at(ws, &req.frontier).map_err(WorkspaceError::from_legacy_message)?,
        }
    };
    let merkle_root = graph.merkle_root_hex();
    if let Some(ref dir) = req.out_dir {
        for node in graph.nodes.values() {
            ket_core::validate_node_paths(node)
                .map_err(|e| WorkspaceError::invalid_invocation(format!("Unsafe output path: {e}")))?;
        }
        let mut registry = if let Some(portable) = crate::plugins::registry_for(
            &graph,
            crate::plugins::Operation::Project,
            &req.paths,
            req.offline,
        )
        .map_err(WorkspaceError::from_legacy_message)?
        {
            portable
        } else if let Some(ref root) = req.plugin_root {
            let mut registry = ket_lang::create_default_language_registry();
            let lock =
                crate::plugins::Lock::read(root).map_err(WorkspaceError::from_legacy_message)?;
            crate::plugins::register_lock(
                &mut registry,
                &lock,
                req.offline || crate::plugins::offline(),
            )
            .map_err(WorkspaceError::from_legacy_message)?;
            registry
        } else if ws.registry.has_portable_packages() {
            ket_lang::create_default_language_registry()
        } else if req.offline {
            ws.offline_language_registry()
                .map_err(WorkspaceError::from_legacy_message)?
        } else {
            let canonical_cfg = ws
                .effective_canonical_projection_config(
                    &graph,
                    req.canonical_projection.as_ref(),
                )
                .map_err(WorkspaceError::from_legacy_message)?;
            let effective_mode = req.projection_mode.unwrap_or(canonical_cfg.default_mode);
            let proj_opts = if effective_mode.is_canonical() {
                ket_core::CanonicalProjectionOptions::canonical(
                    canonical_cfg,
                    ket_core::CanonicalVisibilityContext::checkout_standard(),
                )
                .map_err(WorkspaceError::from_legacy_message)?
            } else {
                ket_core::CanonicalProjectionOptions::preserved()
            };
            let selected = |name: &str| {
                req.paths.is_empty() || req.paths.iter().any(|p| Path::new(name).starts_with(p))
            };
            for node in graph.nodes.values() {
                if node.file_path.as_deref().is_none_or(selected)
                    && node.kind != NodeKind::Asset
                    && !node.kind.is_resource_semantic()
                    && !node.kind.is_polyglot_resource()
                    && !node.kind.is_secret()
                    && !node.is_opaque_scope()
                {
                    ws.registry
                        .get_adapter(&node.language)
                        .map_err(WorkspaceError::from_legacy_message)?;
                }
            }
            fs::create_dir(dir).map_err(|e| {
                WorkspaceError::invalid_invocation(format!("Choose a new output directory: {e}"))
            })?;
            let export_res = if req.paths.is_empty() {
                ws.registry
                    .export_polyglot_graph_with_options(&graph, dir, &proj_opts)
            } else {
                ws.registry
                    .export_selected_with_options(&graph, dir, &selected, &proj_opts)
            };
            let files = match export_res {
                Ok(files) => files,
                Err(err) => {
                    let _ = fs::remove_dir(dir);
                    return Err(WorkspaceError::from_legacy_message(err));
                }
            };
            return Ok(json!({
                "ok": true,
                "frontier": req.frontier,
                "nodes": graph.nodes.len(),
                "merkleRoot": merkle_root,
                "outDir": dir,
                "projectionMode": effective_mode.as_str(),
                "exportedFiles": files,
            }));
        };
        registry.set_canonical_projection_cache(std::sync::Arc::clone(
            ws.registry.canonical_projection_cache(),
        ));
        let canonical_cfg = ws
            .effective_canonical_projection_config(&graph, req.canonical_projection.as_ref())
            .map_err(WorkspaceError::from_legacy_message)?;
        let effective_mode = req.projection_mode.unwrap_or(canonical_cfg.default_mode);
        let proj_opts = if effective_mode.is_canonical() {
            ket_core::CanonicalProjectionOptions::canonical(
                canonical_cfg,
                ket_core::CanonicalVisibilityContext::checkout_standard(),
            )
            .map_err(WorkspaceError::from_legacy_message)?
        } else {
            ket_core::CanonicalProjectionOptions::preserved()
        };
        let selected = |name: &str| {
            req.paths.is_empty() || req.paths.iter().any(|p| Path::new(name).starts_with(p))
        };
        for node in graph.nodes.values() {
            if node.file_path.as_deref().is_none_or(selected)
                && node.kind != NodeKind::Asset
                && !node.kind.is_resource_semantic()
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                registry
                    .get_adapter(&node.language)
                    .map_err(WorkspaceError::from_legacy_message)?;
            }
        }
        fs::create_dir(dir).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Choose a new output directory: {e}"))
        })?;
        let export_res = if req.paths.is_empty() {
            registry.export_polyglot_graph_with_options(&graph, dir, &proj_opts)
        } else {
            registry.export_selected_with_options(&graph, dir, &selected, &proj_opts)
        };
        let files = match export_res {
            Ok(files) => files,
            Err(err) => {
                let _ = fs::remove_dir(dir);
                return Err(WorkspaceError::from_legacy_message(err));
            }
        };
        return Ok(json!({
            "ok": true,
            "frontier": req.frontier,
            "nodes": graph.nodes.len(),
            "merkleRoot": merkle_root,
            "outDir": dir,
            "exportedFiles": files,
        }));
    }
    let nodes: Vec<Value> = graph
        .nodes
        .values()
        .map(|node| {
            json!({
                "nodeId": node.id,
                "module": node.module,
                "name": node.name,
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "frontier": req.frontier,
        "merkleRoot": merkle_root,
        "nodes": nodes,
    }))
}

/// Execute `workspace.metrics` (`ket metrics`).
pub(crate) fn execute_metrics(ws: &mut KetWorkspaceServer) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    serde_json::to_value(ws.metrics.summarize())
        .map_err(|e| WorkspaceError::general(format!("Encode metrics: {e}")))
}

/// Execute `workspace.goals` (`ket goal list` and `ket goal show`).
pub(crate) fn execute_goals_query(
    ws: &mut KetWorkspaceServer,
    req: &GoalsQueryRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    if let Some(ref slug) = req.slug {
        let view = ws
            .goal_views(None, None)
            .into_iter()
            .find(|v| v["goalId"] == *slug)
            .ok_or_else(|| WorkspaceError::missing_dependency("Unknown Goal"))?;
        return Ok(view);
    }
    Ok(json!(ws.goal_views(
        req.status.as_deref(),
        req.query.as_deref()
    )))
}

/// Execute `goal.policy` (`ket goal policy`).
pub(crate) fn execute_goal_policy(
    ws: &mut KetWorkspaceServer,
    req: &GoalPolicyRequest,
) -> WorkspaceResult<Value> {
    ws.set_goal_policy(req.explicit)
        .map_err(WorkspaceError::from_legacy_message)?;
    Ok(json!({ "ok": true, "explicit": req.explicit }))
}

/// Execute `lens.switch_goal` (`ket goal switch <slug>`).
pub(crate) fn execute_lens_switch_goal(
    ws: &mut KetWorkspaceServer,
    req: &LensSwitchGoalRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    if !ws.goals.contains_key(&req.slug) {
        return Err(WorkspaceError::missing_dependency("Unknown Goal"));
    }
    ensure_in_place_lens(ws, &req.lens_dir).map_err(WorkspaceError::from_legacy_message)?;
    let _lens_lock = LensLock::acquire(&req.lens_dir).map_err(WorkspaceError::from_legacy_message)?;
    let mut manifest =
        LocalLensManifest::load(&req.lens_dir).map_err(WorkspaceError::from_legacy_message)?;
    manifest.goal_id = Some(req.slug.clone());
    manifest
        .save(&req.lens_dir)
        .map_err(WorkspaceError::from_legacy_message)?;
    Ok(json!({ "ok": true, "goalId": req.slug, "lensDir": req.lens_dir }))
}

/// Execute `lens.open` (`ket open`).
pub(crate) fn execute_lens_open(
    ws: &mut KetWorkspaceServer,
    req: &LensOpenRequest,
) -> WorkspaceResult<Value> {
    let snapshot = ws
        .with_snapshot(ket_workspace::LensProjectionSnapshot::capture_locked)
        .map_err(WorkspaceError::from_legacy_message)?;
    let opts = ket_workspace::LensMaterializeOptions::from_env()
        .with_policy(req.filesystem_policy);
    let binding = ket_workspace::LensBinding {
        store_root: Some(snapshot.store_root.clone()),
        source_dir: Some(snapshot.source_dir.clone()),
        ..ket_workspace::LensBinding::default()
    };
    let (manifest, summary) = snapshot
        .materialize_lens_with_options(
            &req.work_dir,
            Some(binding),
            &req.materialization_mode,
            &opts,
        )
        .map_err(WorkspaceError::from_legacy_message)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = register_lens(
        &snapshot.store_root,
        LensRegistryEntry {
            path: req.work_dir.clone(),
            actor_id: None,
            goal_id: None,
            cert_id: None,
            cert_file: None,
            key_file: None,
            allowed_modules: Vec::new(),
            allowed_tracks: Vec::new(),
            created_at: now,
        },
    );
    Ok(json!({
        "ok": true,
        "path": req.work_dir,
        "files": manifest.file_hashes.len(),
        "baseFrontier": manifest.base_frontier,
        "materialization": summary,
    }))
}

fn count_dirty_symbols(
    ws: &KetWorkspaceServer,
    lens_dir: &Path,
    manifest: &LocalLensManifest,
    changed: &BTreeMap<String, Option<String>>,
) -> usize {
    if changed.is_empty() {
        return 0;
    }
    let base = ws
        .load_frontier_snapshot_readonly(&manifest.base_frontier)
        .ok()
        .flatten()
        .unwrap_or_else(|| ws.repo.graph.clone());
    let mut touched_nodes = BTreeSet::new();
    let mut fallback_files = 0usize;
    for (rel, hash) in changed {
        let bytes = if hash.is_some() {
            fs::read(lens_dir.join(rel)).ok()
        } else {
            None
        };
        match manifest.file_ops(&ws.registry, &base, rel, bytes.as_deref()) {
            Ok(ops) if !ops.is_empty() => {
                for op in ops {
                    touched_nodes.insert(op.target_node_id().to_owned());
                }
            }
            _ => {
                fallback_files += 1;
            }
        }
    }
    touched_nodes.len() + fallback_files
}

fn inspect_cert_status(
    ws: &KetWorkspaceServer,
    cert_file: Option<&Path>,
    cert_id: Option<&str>,
    now: u64,
) -> (String, Option<String>, Option<u64>, Option<u64>) {
    let cert: Option<ShortLivedCert> = cert_file
        .and_then(|p| fs::read(p).ok())
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .or_else(|| cert_id.and_then(|id| ws.access.issued_certs.get(id).cloned()));
    let Some(cert) = cert else {
        return ("none".to_owned(), cert_id.map(str::to_owned), None, None);
    };
    let cid = Some(cert.cert_id.clone());
    let exp = Some(cert.not_after);
    match ws.verify_agent_cert(&cert) {
        Ok(()) => (
            "valid".to_owned(),
            cid,
            exp,
            Some(cert.not_after.saturating_sub(now)),
        ),
        Err(CertDecision::DeniedExpired { .. }) => ("expired".to_owned(), cid, exp, Some(0)),
        Err(CertDecision::DeniedRevoked { .. }) => ("revoked".to_owned(), cid, exp, None),
        Err(_) => ("invalid".to_owned(), cid, exp, None),
    }
}

/// Execute `lens.list` (`ket lens list`).
pub(crate) fn execute_lens_list(ws: &mut KetWorkspaceServer) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let registry =
        load_lens_registry(&ws.store_root).map_err(WorkspaceError::from_legacy_message)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut rows = Vec::new();
    for entry in &registry.lenses {
        let manifest_path = entry.path.join(LENS_MANIFEST_REL);
        if !manifest_path.is_file() {
            let (cert_status, cert_id, cert_expires_at, cert_expires_in_secs) = inspect_cert_status(
                ws,
                entry.cert_file.as_deref(),
                entry.cert_id.as_deref(),
                now,
            );
            rows.push(json!({
                "path": entry.path,
                "status": "missing",
                "baseFrontier": null,
                "dirtyFiles": 0,
                "dirtySymbols": 0,
                "actorId": entry.actor_id,
                "goalId": entry.goal_id,
                "certId": cert_id,
                "certStatus": cert_status,
                "certExpiresAt": cert_expires_at,
                "certExpiresInSecs": cert_expires_in_secs,
                "allowedModules": entry.allowed_modules,
                "allowedTracks": entry.allowed_tracks,
                "watching": false,
                "watchPid": null,
            }));
            continue;
        }
        let manifest =
            LocalLensManifest::load(&entry.path).map_err(WorkspaceError::from_legacy_message)?;
        let changed = manifest
            .changed_paths(&entry.path)
            .map_err(WorkspaceError::from_legacy_message)?;
        let dirty_files = changed.len();
        let dirty_symbols = count_dirty_symbols(ws, &entry.path, &manifest, &changed);
        let actor_id = manifest.actor_id.clone().or_else(|| entry.actor_id.clone());
        let goal_id = manifest.goal_id.clone().or_else(|| entry.goal_id.clone());
        let cert_file = manifest.cert_file.as_deref().or(entry.cert_file.as_deref());
        let (cert_status, cert_id, cert_expires_at, cert_expires_in_secs) =
            inspect_cert_status(ws, cert_file, entry.cert_id.as_deref(), now);
        rows.push(json!({
            "path": entry.path,
            "status": "active",
            "baseFrontier": manifest.base_frontier,
            "dirtyFiles": dirty_files,
            "dirtySymbols": dirty_symbols,
            "actorId": actor_id,
            "goalId": goal_id,
            "sessionId": manifest.session_id,
            "metadata": manifest.metadata,
            "certId": cert_id,
            "certStatus": cert_status,
            "certExpiresAt": cert_expires_at,
            "certExpiresInSecs": cert_expires_in_secs,
            "allowedModules": entry.allowed_modules,
            "allowedTracks": entry.allowed_tracks,
            "watching": false,
            "watchPid": null,
        }));
    }
    Ok(json!({
        "frontier": ws.repo.frontier_id(),
        "storeRoot": ws.store_root,
        "lenses": rows,
    }))
}

fn compute_plan_digest(action: &str, canonical_payload: &Value) -> String {
    let encoded = serde_json::to_vec(canonical_payload).unwrap_or_default();
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"ket-plan-v1:");
    hasher.update(action.as_bytes());
    hasher.update(b":");
    hasher.update(&encoded);
    let hex_full = hex::encode(hasher.finalize());
    format!("plan-{}", &hex_full[..16])
}

/// Execute `lens.close` (`ket lens close`).
pub(crate) fn execute_lens_close(
    ws: &mut KetWorkspaceServer,
    req: &LensCloseRequest,
) -> WorkspaceResult<Value> {
    ws.refresh_if_stale()
        .map_err(WorkspaceError::from_legacy_message)?;
    let canon_source = ws
        .source_dir
        .canonicalize()
        .unwrap_or_else(|_| ws.source_dir.clone());
    let canon_store = ws
        .store_root
        .canonicalize()
        .unwrap_or_else(|_| ws.store_root.clone());

    let exists = req
        .dir
        .try_exists()
        .map_err(|e| WorkspaceError::from_io_error("Check lens directory", &e))?;
    let has_manifest = req.dir.join(LENS_MANIFEST_REL).is_file();
    if exists && !has_manifest {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Refusing to remove '{}': not a ket lens directory (missing .ket-lens/manifest.json)",
            req.dir.display()
        )));
    }

    if exists {
        let canon_lens = req
            .dir
            .canonicalize()
            .map_err(|e| WorkspaceError::from_io_error("Canonicalize lens directory", &e))?;
        if canon_lens == canon_source
            || canon_lens == canon_store
            || canon_source.starts_with(&canon_lens)
            || canon_store.starts_with(&canon_lens)
        {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Refusing to close '{}': cannot remove backing workspace directory",
                canon_lens.display()
            )));
        }
        let m =
            LocalLensManifest::load(&canon_lens).map_err(WorkspaceError::from_legacy_message)?;
        let dirty = m
            .changed_paths(&canon_lens)
            .map_err(WorkspaceError::from_legacy_message)?;
        let files: Vec<String> = dirty.keys().cloned().collect();
        let registry =
            load_lens_registry(&canon_store).map_err(WorkspaceError::from_legacy_message)?;
        let reg_actor = registry
            .lenses
            .iter()
            .find(|entry| entry.path == canon_lens)
            .and_then(|entry| entry.actor_id.clone());
        let preview_actor = m.actor_id.clone().or(reg_actor);
        let plan_state = json!({
            "path": canon_lens,
            "baseFrontier": m.base_frontier,
            "dirty": dirty,
            "revoke": req.revoke,
            "actorId": preview_actor,
        });
        let plan_id = compute_plan_digest("lens-close", &plan_state);
        if req.dry_run {
            return Ok(json!({
                "ok": true,
                "dryRun": true,
                "planId": plan_id,
                "path": canon_lens,
                "baseFrontier": m.base_frontier,
                "dirtyFiles": files,
                "dirtyCount": dirty.len(),
                "willRevokeActor": req.revoke.then_some(preview_actor),
            }));
        }
        let plan_authorized = if let Some(ref supplied) = req.plan {
            if supplied.trim() != plan_id {
                return Err(WorkspaceError::stale_state(format!(
                    "Stale plan for lens close: expected '{plan_id}', got '{}'",
                    supplied.trim()
                )));
            }
            true
        } else {
            false
        };
        if !dirty.is_empty() && !req.force && !plan_authorized {
            return Err(WorkspaceError::conflict(format!(
                "Refusing to close lens '{}': {} unlanded edit(s) in [{}]. Run 'ket land' first, authorize with --plan {plan_id}, or pass --force.",
                canon_lens.display(),
                dirty.len(),
                files.join(", ")
            ))
            .with_details(json!({
                "planId": plan_id,
                "dirtyFiles": files,
                "dirtyCount": dirty.len(),
            })));
        }
        let removed_entry = unregister_lens(&canon_store, &canon_lens)
            .map_err(WorkspaceError::from_legacy_message)?;
        let actor_id = m
            .actor_id
            .or_else(|| removed_entry.as_ref().and_then(|e| e.actor_id.clone()));
        let revoked_actor = if req.revoke {
            let actor = actor_id.ok_or_else(|| {
                WorkspaceError::invalid_invocation("Cannot --revoke: lens has no bound actorId")
            })?;
            ws.revoke_actor(&actor)
                .map_err(WorkspaceError::from_legacy_message)?;
            Some(actor)
        } else {
            None
        };
        fs::remove_dir_all(&canon_lens).map_err(|e| {
            WorkspaceError::from_io_error("Remove lens directory", &e)
        })?;
        return Ok(json!({
            "ok": true,
            "path": canon_lens,
            "removed": true,
            "planId": plan_id,
            "revokedActor": revoked_actor,
        }));
    }

    let removed_entry =
        unregister_lens(&canon_store, &req.dir).map_err(WorkspaceError::from_legacy_message)?;
    let Some(entry) = removed_entry else {
        return Err(WorkspaceError::missing_dependency(format!(
            "Lens directory '{}' does not exist and is not registered in .ket/lenses.json",
            req.dir.display()
        )));
    };
    let revoked_actor = if req.revoke {
        let actor = entry.actor_id.ok_or_else(|| {
            WorkspaceError::invalid_invocation(
                "Cannot --revoke: registry entry has no bound actorId",
            )
        })?;
        ws.revoke_actor(&actor)
            .map_err(WorkspaceError::from_legacy_message)?;
        Some(actor)
    } else {
        None
    };
    Ok(json!({
        "ok": true,
        "path": entry.path,
        "removed": false,
        "prunedRegistryEntry": true,
        "revokedActor": revoked_actor,
    }))
}

fn extract_svelte_script(code: &str) -> Option<&str> {
    let tag = code.find("<script")?;
    let start = tag + code[tag..].find('>')? + 1;
    let end = start + code[start..].find("</script>")?;
    Some(&code[start..end])
}

fn extract_symbol_from_source(
    ws: &KetWorkspaceServer,
    sup: &SuperpositionNode,
    source_path: &Path,
) -> Result<String, String> {
    let raw = fs::read_to_string(source_path)
        .map_err(|e| format!("Failed to read {}: {e}", source_path.display()))?;
    if sup.base.kind == NodeKind::Asset
        || sup.base.language == "asset"
        || sup
            .base
            .language
            .starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX)
    {
        return Ok(raw);
    }
    let code_to_bind = if sup.base.language == "svelte" {
        extract_svelte_script(&raw)
            .ok_or_else(|| format!("Missing <script> block in {}", source_path.display()))?
    } else {
        raw.as_str()
    };
    let adapter = ws.registry.get_adapter(&sup.base.language)?;
    let bound = adapter.bind_edit(
        &ws.repo.graph,
        &LanguageBindRequest {
            module: sup.base.module.to_string(),
            code: code_to_bind.to_owned(),
            target_node_id: None,
            behavior_tags: vec![],
        },
    )?;

    let mut matched_rendered = Vec::new();
    for op in &bound.ops {
        match op {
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
            } if *node_id == sup.node_id => {
                let rendered = if let Some(spans) = new_symbol_spans.as_deref() {
                    render_span_indexed(new_body, spans, &ws.repo.graph, Some(&sup.base.name))?
                } else {
                    let mut tmp = sup.base.clone();
                    tmp.body.clone_from(new_body);
                    tmp.span_indexed = false;
                    tmp.symbol_spans.clear();
                    render_node_body(&tmp, &ws.repo.graph)?
                };
                matched_rendered.push(rendered);
            }
            GraphOp::AddNode { node }
                if node.name == sup.base.name && node.module == sup.base.module =>
            {
                matched_rendered.push(render_node_body(node, &ws.repo.graph)?);
            }
            _ => {}
        }
    }
    if matched_rendered.is_empty() {
        return Err(format!(
            "Symbol '{}::{}' ({}) was not found in {}",
            sup.base.module,
            sup.base.name,
            sup.node_id,
            source_path.display()
        ));
    }
    if matched_rendered.len() > 1 {
        return Err(format!(
            "Ambiguous: found {} definitions matching '{}::{}' ({}) in {}",
            matched_rendered.len(),
            sup.base.module,
            sup.base.name,
            sup.node_id,
            source_path.display()
        ));
    }
    Ok(matched_rendered.into_iter().next().unwrap())
}

fn resolve_lens_source_file(
    lens_root: &Path,
    sup: &SuperpositionNode,
) -> Result<(PathBuf, String), String> {
    let rel = if let Some(ref fp) = sup.base.file_path {
        fp.to_string()
    } else {
        let manifest = LocalLensManifest::load(lens_root)?;
        manifest
            .preserved_node_bases
            .get(&sup.node_id)
            .and_then(|pb| pb.file_path.clone())
            .or_else(|| {
                manifest.base_file_nodes.iter().find_map(|(rel, nodes)| {
                    nodes.contains_key(&sup.node_id).then(|| rel.clone())
                })
            })
            .ok_or_else(|| {
                format!(
                    "Cannot determine source file path for '{}' ({}) in lens {}",
                    sup.base.name,
                    sup.node_id,
                    lens_root.display()
                )
            })?
    };
    ket_core::validate_relative_path(&rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let abs = ket_lang::resolve_output_file(lens_root, &rel)?;
    if !abs.is_file() {
        return Err(format!(
            "Lens source file '{}' for '{}' ({}) does not exist",
            abs.display(),
            sup.base.name,
            sup.node_id
        ));
    }
    Ok((abs, rel))
}

/// Execute `superposition.inspect` (`ket resolve` preflight without an embedded CLI workspace).
pub(crate) fn execute_superposition_inspect(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &SuperpositionInspectRequest,
) -> WorkspaceResult<Value> {
    ws.refresh_superpositions()
        .map_err(WorkspaceError::from_legacy_message)?;
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let mut candidates = ws
        .repo
        .active_superpositions
        .iter()
        .filter(|s| matches_superposition(s, &req.target));
    let Some(sup) = candidates.next() else {
        return Err(WorkspaceError::missing_dependency(format!(
            "No active superposition for {}",
            req.target
        )));
    };
    if candidates.next().is_some() {
        return Err(WorkspaceError::invalid_invocation(
            "Ambiguous superposition. Specify a node ID",
        ));
    }
    if !caller_can_read_module(verified, &sup.base.module) {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{}' lacks read access to module '{}'",
            verified.actor_id(),
            sup.base.module
        )));
    }
    let detail =
        superposition_detail_json(ws, sup).map_err(WorkspaceError::from_legacy_message)?;
    let bodies = variant_bodies(ws, sup).map_err(WorkspaceError::from_legacy_message)?;
    let text_merge = if req.include_text_merge {
        Some(ws.text_merge(sup).map_err(WorkspaceError::from_legacy_message)?)
    } else {
        None
    };
    let (extracted_code, lens_rel_path) = if let Some(ref lens_root) = req.from_lens {
        let (source_path, rel) =
            resolve_lens_source_file(lens_root, sup).map_err(WorkspaceError::from_legacy_message)?;
        let code = extract_symbol_from_source(ws, sup, &source_path)
            .map_err(WorkspaceError::from_legacy_message)?;
        (Some(code), Some(rel))
    } else if let Some(ref source_file) = req.from_file {
        let code = extract_symbol_from_source(ws, sup, source_file)
            .map_err(WorkspaceError::from_legacy_message)?;
        (Some(code), None)
    } else {
        (None, None)
    };
    let expected_parents: Vec<String> = sup.variants.iter().map(|v| v.patch_id.clone()).collect();
    Ok(json!({
        "workspaceId": ws.workspace_id(),
        "defaultTrack": ws.default_landing_track(),
        "nodeId": sup.node_id,
        "module": sup.base.module,
        "name": sup.base.name,
        "language": sup.base.language,
        "filePath": sup.base.file_path,
        "frontier": ws.repo.frontier_id(),
        "logTip": ws.log.tip_hash(),
        "sourceDir": ws.source_dir,
        "expectedParents": expected_parents,
        "bodies": bodies,
        "detail": detail,
        "textMerge": text_merge,
        "extractedCode": extracted_code,
        "lensRelPath": lens_rel_path,
        "superposition": sup,
    }))
}

/// Execute `lens.refresh_after_resolve`.
pub(crate) fn execute_lens_refresh_after_resolve(
    ws: &mut KetWorkspaceServer,
    req: &LensRefreshAfterResolveRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    refresh_lens_after_resolve(
        &ws.registry,
        &ws.repo.graph,
        &req.lens_dir,
        &ws.repo.frontier_id(),
        &req.node_id,
    )
    .map_err(WorkspaceError::from_legacy_message)?;
    Ok(json!({
        "ok": true,
        "frontier": ws.repo.frontier_id(),
        "sourceDir": ws.source_dir,
        "relPath": req.rel_path,
    }))
}

fn verified_caller_cert<'a>(
    ws: &'a KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
) -> Option<&'a ShortLivedCert> {
    verified
        .as_agent()
        .and_then(|agent| ws.access.issued_certs.get(&agent.cert_id))
}

/// Execute `workspace.revert.preview` (`ket revert --dry-run`).
pub(crate) fn execute_revert_preview(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &RevertPreviewIpcRequest,
) -> WorkspaceResult<Value> {
    if req.actor_id != verified.actor_id() {
        return Err(WorkspaceError::permission_denied(format!(
            "Revert preview actor '{}' does not match authenticated caller '{}'",
            req.actor_id,
            verified.actor_id()
        )));
    }
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let actor_cert = verified_caller_cert(ws, verified);
    let preview = ws.preview_revert(&RevertPreviewRequest {
        selection: req.selection.clone(),
        actor_id: &req.actor_id,
        actor_cert,
        target_track: req.target_track.as_deref(),
        intent: req.intent.as_deref(),
        run_isolated_verification: req.run_isolated_verification,
    })?;
    serde_json::to_value(preview)
        .map_err(|e| WorkspaceError::general(format!("Encode revert preview: {e}")))
}

/// Execute `workspace.revert.prepare` (`ket revert <patch|patches|--change-set>`).
pub(crate) fn execute_revert_prepare(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &RevertPrepareRequest,
) -> WorkspaceResult<Value> {
    if req.actor_id != verified.actor_id() {
        return Err(WorkspaceError::permission_denied(format!(
            "Revert actor '{}' does not match authenticated caller '{}'",
            req.actor_id,
            verified.actor_id()
        )));
    }
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let actor_cert = verified_caller_cert(ws, verified);
    let selection = req.selection.clone().unwrap_or_else(|| {
        if req.patch_id.starts_with("cs1_") {
            RevertSelection::ChangeSet {
                change_set_id: req.patch_id.clone(),
            }
        } else {
            RevertSelection::Patches {
                patch_ids: vec![req.patch_id.clone()],
            }
        }
    });
    let op_id = req.operation_id.as_deref().unwrap_or("");
    let prepared = ws.prepare_revert_execution(&RevertPrepareOptions {
        selection,
        actor_id: &req.actor_id,
        actor_cert,
        target_track: req.target_track.as_deref(),
        intent: req.intent.as_deref(),
        operation_id: op_id,
        expected_preview_id: req.expected_preview_id.as_deref(),
        expected_frontier: req.expected_frontier.as_deref(),
        expected_log_tip: req.expected_log_tip.as_deref(),
    })?;

    let all_entries = ws
        .audit_entries()
        .map_err(WorkspaceError::from_legacy_message)?;
    let total_entries = all_entries.len();
    if total_entries > MAX_REVERT_EVIDENCE_ENTRIES {
        return Err(WorkspaceError::resource_limit(format!(
            "Audit log length {total_entries} for revert exceeds bounded client verification limit {MAX_REVERT_EVIDENCE_ENTRIES}"
        )));
    }
    let mut v1_entries = Vec::new();
    let mut all_v1 = true;
    let mut audit_jsonl_lines = Vec::with_capacity(all_entries.len());
    for entry in &all_entries {
        let line = entry
            .encode_jsonl_line()
            .map_err(|e| WorkspaceError::integrity_error(format!("Encode audit entry: {e}")))?;
        audit_jsonl_lines.push(line);
        if let AuditLogEntry::V1(v1) = entry {
            v1_entries.push(v1.clone());
        } else {
            all_v1 = false;
        }
    }
    if !all_v1 {
        v1_entries.clear();
    }

    let mut genesis_preimages = BTreeMap::new();
    let mut genesis_proofs = BTreeMap::new();
    let touched: BTreeSet<&str> = prepared
        .preview
        .selected_patches
        .iter()
        .flat_map(|p| p.touched_nodes.iter().map(String::as_str))
        .collect();
    for node_id in touched {
        if let Some(node) = ws.genesis_graph.get_node(node_id) {
            let proof = ws
                .genesis_graph
                .prove_node_inclusion(node_id)
                .ok_or_else(|| {
                    WorkspaceError::integrity_error(format!(
                        "Failed to construct genesis Merkle proof for node '{node_id}'"
                    ))
                })?;
            genesis_preimages.insert(node_id.to_owned(), node.clone());
            genesis_proofs.insert(node_id.to_owned(), proof);
        }
    }

    let (unsigned_patch, prepared_change_set, prepared_v1_patches) = match prepared.payload {
        PreparedRevertPayload::ChangeSet { candidate } => {
            let compat_patch = candidate
                .members
                .first()
                .map(ket_crypto::change_set::MemberPatchPayload::to_causal_patch)
                .ok_or_else(|| {
                    WorkspaceError::integrity_error(
                        "Prepared change-set revert has zero members",
                    )
                })?;
            (compat_patch, Some(*candidate), None)
        }
        PreparedRevertPayload::LegacyV1 { patches } => {
            let first = patches.first().cloned().ok_or_else(|| {
                WorkspaceError::integrity_error("Prepared v1 revert has zero patches")
            })?;
            (first, None, Some(patches))
        }
    };

    let reverted_patch_id = if !req.patch_id.is_empty() {
        req.patch_id.clone()
    } else if let Some(ref cs_id) = prepared.preview.requested_change_set_id {
        cs_id.clone()
    } else {
        prepared
            .preview
            .selected_patches
            .first()
            .map_or_default(|p| p.patch_id.clone())
    };

    serde_json::to_value(RevertPrepareResponse {
        workspace_id: ws.workspace_id(),
        unsigned_patch,
        reverted_patch_id,
        frontier: prepared.preview.pinned_frontier.clone(),
        target_track: prepared.preview.target_track.clone(),
        audit_entries: v1_entries,
        excised_patch_ids: ws.excised_patch_ids.clone(),
        genesis_preimages,
        genesis_proofs,
        preview: Some(prepared.preview),
        prepared_change_set,
        prepared_v1_patches,
        audit_jsonl_lines,
    })
    .map_err(|e| WorkspaceError::general(format!("Encode revert prepare: {e}")))
}

/// Execute `workspace.revert.submit` publishing a client-signed inverse change set or v1 patch(es).
pub(crate) fn execute_revert_submit(
    ws: &mut KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &RevertSubmitRequest,
) -> WorkspaceResult<RevertExecutionOutcome> {
    let actor_cert = verified_caller_cert(ws, verified).cloned();
    if let Some(ref signed) = req.signed_change_set {
        if signed.envelope.header.author != verified.actor_id() {
            return Err(WorkspaceError::permission_denied(format!(
                "Inverse change set author '{}' does not match authenticated caller '{}'",
                signed.envelope.header.author,
                verified.actor_id()
            )));
        }
        let mut pub_opts = ChangeSetPublicationOptions::new(&req.cosigner_certs);
        pub_opts.verify.author_cert = actor_cert.as_ref();
        pub_opts.verify.expected_target_track = Some(&req.target_track);
        pub_opts.remote = true;
        return ws.execute_signed_revert_change_set(
            signed,
            &req.selection,
            req.expected_preview_id.as_deref(),
            &req.expected_frontier,
            req.expected_log_tip.as_deref(),
            &pub_opts,
        );
    }

    if req.signed_v1_patches.is_empty() {
        return Err(WorkspaceError::invalid_invocation(
            "Revert submit requires either signedChangeSet or signedV1Patches",
        ));
    }
    for patch in &req.signed_v1_patches {
        if patch.author != verified.actor_id() {
            return Err(WorkspaceError::permission_denied(format!(
                "Inverse patch author '{}' does not match authenticated caller '{}'",
                patch.author,
                verified.actor_id()
            )));
        }
    }
    ws.execute_signed_v1_revert(
        &req.signed_v1_patches,
        &req.selection,
        &req.target_track,
        actor_cert.as_ref(),
        req.expected_preview_id.as_deref(),
        &req.expected_frontier,
        req.expected_log_tip.as_deref(),
    )
}

/// Execute `proposal.bundle` operations.
pub(crate) fn execute_proposal_bundle(
    ws: &mut KetWorkspaceServer,
    req: &ProposalBundleRequest,
) -> WorkspaceResult<Value> {
    ws.refresh_if_stale()
        .map_err(WorkspaceError::from_legacy_message)?;
    match req {
        ProposalBundleRequest::SignedData { slug, remote } => {
            let url = ws
                .remotes
                .get(remote)
                .map_or(remote.as_str(), |r| &r.url)
                .to_owned();
            let (data, _) = ws
                .signed_proposal(slug)
                .map_err(WorkspaceError::from_legacy_message)?;
            let bundle = std::str::from_utf8(&data)
                .map_err(|e| WorkspaceError::integrity_error(e.to_string()))?;
            Ok(json!({ "url": url, "bundle": bundle }))
        }
        ProposalBundleRequest::Export { slug, out } => ws
            .export_proposal(slug, out)
            .map_err(WorkspaceError::from_legacy_message),
        ProposalBundleRequest::Import { file, target } => ws
            .import_proposal(file, target)
            .map_err(WorkspaceError::from_legacy_message),
        ProposalBundleRequest::ReviewBundle {
            bundle,
            target,
            patches,
        } => ws
            .review_staged(bundle, target, patches)
            .map_err(WorkspaceError::from_legacy_message),
        ProposalBundleRequest::RejectBundle { bundle, target } => {
            ws.reject_bundle(bundle, target)
                .map_err(WorkspaceError::from_legacy_message)?;
            Ok(json!({ "ok": true, "bundle": bundle, "rejected": true }))
        }
        ProposalBundleRequest::Admit {
            bundle,
            target,
            patches,
            expected_revision,
        } => ws
            .admit_bundle(bundle, target, patches, *expected_revision)
            .map_err(WorkspaceError::from_legacy_message),
    }
}

/// Execute `workspace.deps` (`ket deps status` / `ket deps sync`).
pub(crate) fn execute_deps(
    ws: &mut KetWorkspaceServer,
    req: &WorkspaceDepsRequest,
) -> WorkspaceResult<Value> {
    let snap = ws
        .prepare_dependencies_snapshot()
        .map_err(WorkspaceError::from_legacy_message)?;
    let status = snap
        .execute_with_offline(&req.dir, req.sync, req.frontier, req.offline)
        .map_err(WorkspaceError::from_legacy_message)?;
    serde_json::to_value(status)
        .map_err(|e| WorkspaceError::general(format!("Encode deps status: {e}")))
}

/// Execute `workspace.remotes` (`ket remote list|add|set-url|remove`).
pub(crate) fn execute_remotes(
    ws: &mut KetWorkspaceServer,
    req: &WorkspaceRemotesRequest,
) -> WorkspaceResult<Value> {
    ws.refresh_if_stale()
        .map_err(WorkspaceError::from_legacy_message)?;
    if !ws.store_root.join(".ket/config.json").is_file() {
        return Err(WorkspaceError::missing_dependency("Run ket init first"));
    }
    match req {
        WorkspaceRemotesRequest::List => {
            let remotes: BTreeMap<String, String> = ws
                .remotes
                .iter()
                .map(|(k, v)| (k.clone(), v.url.clone()))
                .collect();
            Ok(json!({ "ok": true, "remotes": remotes }))
        }
        WorkspaceRemotesRequest::Add { name, url } => {
            if !crate::remote::valid_remote_name(name) {
                return Err(WorkspaceError::invalid_invocation("Invalid remote name"));
            }
            if ws.remotes.contains_key(name) {
                return Err(WorkspaceError::conflict("Remote already exists"));
            }
            let cfg = crate::remote::remote_config(url.clone())
                .map_err(WorkspaceError::invalid_invocation)?;
            ws.remotes.insert(name.clone(), cfg);
            ws.persist_all()
                .map_err(WorkspaceError::from_legacy_message)?;
            Ok(json!({ "ok": true, "name": name, "url": url }))
        }
        WorkspaceRemotesRequest::SetUrl { name, url } => {
            let cfg = crate::remote::remote_config(url.clone())
                .map_err(WorkspaceError::invalid_invocation)?;
            let slot = ws
                .remotes
                .get_mut(name)
                .ok_or_else(|| WorkspaceError::missing_dependency("Unknown remote"))?;
            *slot = cfg;
            ws.persist_all()
                .map_err(WorkspaceError::from_legacy_message)?;
            Ok(json!({ "ok": true, "name": name, "url": url }))
        }
        WorkspaceRemotesRequest::Remove { name } => {
            ws.remotes
                .remove(name)
                .ok_or_else(|| WorkspaceError::missing_dependency("Unknown remote"))?;
            ws.persist_all()
                .map_err(WorkspaceError::from_legacy_message)?;
            Ok(json!({ "ok": true, "name": name, "removed": true }))
        }
    }
}

/// Execute `workspace.plan_state` (`ket track delete` / `ket excise` preflight).
pub(crate) fn execute_plan_state(
    ws: &mut KetWorkspaceServer,
    req: &WorkspacePlanStateRequest,
) -> WorkspaceResult<Value> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let default_landing = ws.default_landing_track();
    let default_proposal_base = ws.default_proposal_base();
    let track_info = if let Some(ref name) = req.track {
        let track = ws
            .tracks
            .tracks
            .get(name)
            .ok_or_else(|| WorkspaceError::missing_dependency(format!("Unknown track '{name}'")))?;
        let blocking_proposals: Vec<&str> = ws
            .tracks
            .proposals
            .values()
            .filter(|p| p.base_track == *name)
            .map(|p| p.slug.as_str())
            .collect();
        Some(json!({
            "name": name,
            "patchIds": track.patch_ids,
            "protected": track.protected,
            "isDefaultLanding": *name == default_landing,
            "isDefaultProposalBase": *name == default_proposal_base,
            "blockingProposals": blocking_proposals,
        }))
    } else {
        None
    };
    let audit_entries = ws
        .audit_entries()
        .map_err(WorkspaceError::from_legacy_message)?;
    let has_actor_patches = req.actor.as_deref().map(|actor| {
        audit_entries
            .iter()
            .any(|e| e.causal_patches().iter().any(|p| p.author == actor))
            || ws.repo.pending_patches.iter().any(|p| p.author == actor)
    });
    Ok(json!({
        "logTip": ws.audit_tip_hash(),
        "frontier": ws.repo.frontier_id(),
        "defaultLanding": default_landing,
        "defaultProposalBase": default_proposal_base,
        "track": track_info,
        "hasActorPatches": has_actor_patches,
    }))
}
