use super::super::commit::{
    attach_operation_id_metadata, batch_operation_id, clear_pending_lens_submission,
    compute_lens_submission_fingerprint, generate_operation_id, load_pending_lens_submission,
    save_pending_lens_submission, semantic_patch_payload_digest, unix_now_secs as commit_now_secs,
    validate_operation_id, CommitContention, CommitRetryPolicy, LensLock, PendingLensBatch,
    PendingLensSubmission, SubmissionState,
};
use super::reads::{
    clear_lens_reads, load_lens_reads, select_read_deps_for_patch, LensReadsLog,
    DEFAULT_MAX_LENS_READ_ENTRIES,
};
use super::{
    compute_lens_drift, digest, language, merge, reconcile, FrontierId, Hashes, KetWorkspaceServer,
    LensDriftReport, LensMaterializationMode, LocalLensManifest, NodeKind, SemanticGraph,
};
use crate::workspace::candidate::{
    attach_preview_store_if_needed, open_preview_chunk_store, CandidateFingerprint,
    CandidateScopeMode, DetachedLensPreflight, LensCheckOptions,
};
use crate::workspace::DetachedVerifier;
use ket_core::{
    apply_patch_set, extract_contract_refs, extract_span_refs, ActorId, ActorType, Assumption,
    CausalConflict, CausalPatch, ComponentOutcome, GraphOp, NodeId, PatchId, Principal,
    SemanticNode, SolveReport, StructuralConflict, StructuralConflictKind, SuperpositionNode,
    VerificationResult, VerificationTimings, WitnessResult,
};
use ket_crypto::{ActorKeyPair, AuthDecision, ShortLivedCert};
use ket_lang::{
    relink_advanced_frontier_on_repo, try_asset_node, try_asset_node_from_file,
    try_asset_node_with_store, ChunkStore, LanguageBindRequest, LanguageRegistry,
    StorageCodecRegistry, BINARY_INLINE_THRESHOLD,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Compact summary of one competing variant inside a [`SuperpositionDetail`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionVariantSummary {
    #[serde(flatten)]
    pub correlation: ket_core::PatchCorrelation,
    pub patch_id: PatchId,
    pub author: ActorId,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_frontier: Option<FrontierId>,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_ids: Vec<String>,
}

/// Structured summary of an active or prospective superposition on a symbol or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionDetail {
    #[serde(flatten, default)]
    pub resolution: Option<ket_core::ResolutionOwnership>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_secs: Option<u64>,
    pub node_id: NodeId,
    pub module: String,
    pub name: String,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_reason: Option<String>,
    pub variants: Vec<SuperpositionVariantSummary>,
}

impl SuperpositionDetail {
    /// Construct structured superposition details from a core [`SuperpositionNode`].
    pub fn from_node(node: &SuperpositionNode) -> Self {
        let symbol = if node.base.module.is_empty() {
            node.base.name.clone()
        } else {
            format!("{}::{}", node.base.module, node.base.name)
        };
        let variants = node
            .variants
            .iter()
            .map(|v| SuperpositionVariantSummary {
                correlation: ket_core::PatchCorrelation {
                    goal_id: v.goal_id.clone(),
                    session_id: v.session_id.clone(),
                    metadata: v.metadata.clone(),
                },
                patch_id: v.patch_id.clone(),
                author: v.author.clone(),
                intent: v.intent.clone(),
                base_frontier: v.base_frontier.clone(),
                signature: v.contract.signature.clone(),
                witness_ids: v.witnesses.iter().map(|w| w.id.clone()).collect(),
            })
            .collect();
        Self {
            merge_reason: None,
            resolution: node.resolution.clone(),
            age_secs: node
                .resolution
                .as_ref()
                .map(|r| crate::workspace::unix_now_secs().saturating_sub(r.created_at)),
            node_id: node.node_id.clone(),
            module: node.base.module.to_string(),
            name: node.base.name.clone(),
            symbol,
            file_path: node.base.file_path.as_deref().map(str::to_owned),
            variants,
        }
    }

    fn cli_target(&self) -> &str {
        if self.name.is_empty() {
            &self.node_id
        } else {
            &self.name
        }
    }
}

/// Structured summary of a causal assumption conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalConflictDetail {
    pub patch_id: PatchId,
    pub caused_by_patch_ids: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub reason: String,
    pub old_reality: String,
    pub new_reality: String,
    pub assumption: Assumption,
}

fn classify_causal_change_kind(conflict: &CausalConflict) -> &'static str {
    if conflict.new_reality == "<deleted>" {
        return "deleted";
    }
    match &conflict.assumption {
        Assumption::Contract { .. } => "contract_changed",
        Assumption::BehaviorTag { .. } => "behavior_changed",
        Assumption::Query { .. } => "query_changed",
    }
}

fn format_node_symbol_name(node: &SemanticNode) -> String {
    if node.module.is_empty() {
        node.name.clone()
    } else {
        format!("{}::{}", node.module, node.name)
    }
}

impl CausalConflictDetail {
    /// Construct structured causal conflict details with resolved symbol name when available.
    pub fn from_conflict(conflict: &CausalConflict, graph: &SemanticGraph) -> Self {
        Self::from_conflict_with_base(conflict, graph, None)
    }

    /// Construct structured causal conflict details, falling back to `base_graph` to resolve
    /// symbol names when the target node was deleted on the live Frontier.
    pub fn from_conflict_with_base(
        conflict: &CausalConflict,
        graph: &SemanticGraph,
        base_graph: Option<&SemanticGraph>,
    ) -> Self {
        let node_id = match &conflict.assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                Some(node_id.clone())
            }
            Assumption::Query { target, .. } => graph
                .get_node(target)
                .or_else(|| base_graph.and_then(|bg| bg.get_node(target)))
                .map(|n| n.id.clone()),
        };
        let symbol = node_id
            .as_deref()
            .and_then(|id| {
                graph
                    .get_node(id)
                    .or_else(|| base_graph.and_then(|bg| bg.get_node(id)))
            })
            .map(format_node_symbol_name);
        Self {
            patch_id: conflict.patch_id.clone(),
            caused_by_patch_ids: conflict.caused_by_patch_ids.clone(),
            node_id,
            symbol,
            change_kind: Some(classify_causal_change_kind(conflict).to_owned()),
            source: None,
            reason: conflict.reason.clone(),
            old_reality: conflict.old_reality.clone(),
            new_reality: conflict.new_reality.clone(),
            assumption: conflict.assumption.clone(),
        }
    }

    fn cli_target(&self) -> Option<&str> {
        self.symbol
            .as_deref()
            .map(|s| s.rsplit_once("::").map_or(s, |(_, name)| name))
            .filter(|s| !s.is_empty())
            .or(self.node_id.as_deref())
    }
}

fn enrich_causal_conflicts(
    conflicts: &mut [CausalConflictDetail],
    read_dep_only_nodes: &BTreeSet<NodeId>,
    static_assumed_nodes: &BTreeSet<NodeId>,
    base_graph: Option<&SemanticGraph>,
) {
    for c in conflicts {
        if c.symbol.is_none() {
            if let Some(id) = c.node_id.as_deref() {
                c.symbol = base_graph
                    .and_then(|bg| bg.get_node(id))
                    .map(format_node_symbol_name);
            }
        }
        if c.source.is_none() {
            if let Some(id) = c.node_id.as_deref() {
                if read_dep_only_nodes.contains(id) {
                    c.source = Some("read_dep".to_owned());
                } else if static_assumed_nodes.contains(id) {
                    c.source = Some("static_assumption".to_owned());
                }
            }
        }
    }
}

/// Structured summary of a structural conflict (concurrent rename/move, delete vs modify, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuralConflictDetail {
    pub kind: StructuralConflictKind,
    pub node_id: NodeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub patch_ids: Vec<PatchId>,
    pub reason: String,
}

impl StructuralConflictDetail {
    /// Construct structured structural conflict details with resolved symbol name when available.
    pub fn from_conflict(conflict: &StructuralConflict, graph: &SemanticGraph) -> Self {
        let symbol = graph.get_node(&conflict.node_id).map(|n| {
            if n.module.is_empty() {
                n.name.clone()
            } else {
                format!("{}::{}", n.module, n.name)
            }
        });
        Self {
            kind: conflict.kind.clone(),
            node_id: conflict.node_id.clone(),
            symbol,
            patch_ids: conflict.patch_ids.clone(),
            reason: conflict.reason.clone(),
        }
    }
}

/// Structured verification failure diagnostics captured during landing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationFailureDetail {
    pub type_errors: Vec<String>,
    pub witness_results: Vec<WitnessResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl VerificationFailureDetail {
    /// Build verification failure details from a failed [`VerificationResult`].
    pub fn from_result(res: &VerificationResult) -> Self {
        let detail = res.sandbox.as_ref().and_then(|s| s.detail.clone());
        Self {
            type_errors: res.type_errors.clone(),
            witness_results: res.witness_results.clone(),
            detail,
        }
    }

    /// Render a human-readable summary of type errors, failed witnesses, counterexamples, and sandbox details.
    pub fn format_lines(&self) -> Vec<String> {
        let mut errors = self.type_errors.clone();
        for check in self.witness_results.iter().filter(|w| !w.passed) {
            let mut line = format!(
                "{}: {}",
                check.witness_id,
                check.error.as_deref().unwrap_or("failed")
            );
            if let Some(ref ce) = check.counterexample {
                if let Some(ref prop) = ce.property_name {
                    let _ = write!(line, " [property: {prop}]");
                }
                if let Some(ref input) = ce.minimal_input {
                    if !line.contains(input) {
                        let _ = write!(line, " [input: {input}]");
                    }
                }
            }
            errors.push(line);
        }
        if errors.is_empty() {
            if let Some(ref detail) = self.detail {
                errors.push(detail.clone());
            }
        }
        errors
    }
}

/// Typed solver outcome returned by lens patch submission and `/api/lens/land`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum LensPatchOutcome {
    /// No operations were submitted.
    NoOp { frontier: FrontierId },
    /// The patch verified and collapsed cleanly into the Frontier.
    Landed {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
    },
    /// The patch collided with a concurrent edit on the same symbol and formed a superposition.
    Superposition {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
        superpositions: Vec<SuperpositionDetail>,
    },
    /// The patch's causal assumptions were invalidated by a competing Frontier change.
    CausalConflict {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
        #[serde(rename = "causalConflicts")]
        causal_conflicts: Vec<CausalConflictDetail>,
    },
    /// The patch encountered a structural conflict (delete vs modify, concurrent rename/move, etc.).
    StructuralConflict {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
        #[serde(rename = "structuralConflicts")]
        structural_conflicts: Vec<StructuralConflictDetail>,
    },
    /// The patch failed typechecking, behavioral witness execution, or sandbox verification.
    VerificationFailed {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
        #[serde(rename = "typeErrors")]
        type_errors: Vec<String>,
        #[serde(rename = "witnessResults")]
        witness_results: Vec<WitnessResult>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

/// Solver outcome plus optional verification evidence returned by lens patch submission endpoints.
///
/// Uses `#[serde(flatten)]` over [`LensPatchOutcome`] so wire payloads stay backward-compatible
/// with older clients and omit `"evidence"` whenever no verification evidence was produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LensPatchSubmission {
    #[serde(flatten)]
    pub outcome: LensPatchOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ket_core::VerificationEvidenceSummary>,
}

impl LensPatchSubmission {
    /// Construct a submission result, normalizing empty evidence summaries to `None`.
    pub fn new(
        outcome: LensPatchOutcome,
        evidence: Option<ket_core::VerificationEvidenceSummary>,
    ) -> Self {
        Self {
            outcome,
            evidence: evidence.filter(|ev| !ev.is_empty()),
        }
    }

    /// Construct a submission result without verification evidence.
    pub const fn without_evidence(outcome: LensPatchOutcome) -> Self {
        Self {
            outcome,
            evidence: None,
        }
    }
}

impl LensPatchOutcome {
    /// Classify a [`SolveReport`] for `patch_id` into a typed [`LensPatchOutcome`].
    pub fn from_solve_report(
        patch_id: &str,
        report: &SolveReport,
        graph: &SemanticGraph,
    ) -> Self {
        if report.advanced_patch_ids.iter().any(|id| id == patch_id) {
            return Self::Landed {
                patch_id: patch_id.to_owned(),
                frontier: report.new_frontier.clone(),
            };
        }
        let component = report
            .components
            .iter()
            .find(|c| c.patch_ids.iter().any(|id| id == patch_id));
        if let Some(comp) = component {
            if !comp.superpositions.is_empty() || comp.outcome == ComponentOutcome::Superposition {
                let sups = if comp.superpositions.is_empty() {
                    &report.active_superpositions
                } else {
                    &comp.superpositions
                };
                return Self::Superposition {
                    patch_id: patch_id.to_owned(),
                    frontier: report.new_frontier.clone(),
                    superpositions: sups.iter().map(SuperpositionDetail::from_node).collect(),
                };
            }
            if !comp.causal_conflicts.is_empty()
                || comp.outcome == ComponentOutcome::CausalConflict
            {
                let conflicts = if comp.causal_conflicts.is_empty() {
                    &report.active_causal_conflicts
                } else {
                    &comp.causal_conflicts
                };
                return Self::CausalConflict {
                    patch_id: patch_id.to_owned(),
                    frontier: report.new_frontier.clone(),
                    causal_conflicts: conflicts
                        .iter()
                        .map(|c| CausalConflictDetail::from_conflict(c, graph))
                        .collect(),
                };
            }
            if !comp.structural_conflicts.is_empty()
                || comp.outcome == ComponentOutcome::StructuralConflict
            {
                return Self::StructuralConflict {
                    patch_id: patch_id.to_owned(),
                    frontier: report.new_frontier.clone(),
                    structural_conflicts: comp
                        .structural_conflicts
                        .iter()
                        .map(|sc| StructuralConflictDetail::from_conflict(sc, graph))
                        .collect(),
                };
            }
            if comp.outcome == ComponentOutcome::VerificationFailed
                || comp.verification.as_ref().is_some_and(|v| !v.ok)
            {
                let (type_errors, witness_results, detail) =
                    comp.verification.as_ref().map_or_else(
                        || {
                            (
                                Vec::new(),
                                Vec::new(),
                                (!comp.notes.is_empty()).then(|| comp.notes.join("; ")),
                            )
                        },
                        |v| {
                            let vf = VerificationFailureDetail::from_result(v);
                            (vf.type_errors, vf.witness_results, vf.detail)
                        },
                    );
                return Self::VerificationFailed {
                    patch_id: patch_id.to_owned(),
                    frontier: report.new_frontier.clone(),
                    type_errors,
                    witness_results,
                    detail,
                };
            }
        }
        if !report.active_superpositions.is_empty() {
            return Self::Superposition {
                patch_id: patch_id.to_owned(),
                frontier: report.new_frontier.clone(),
                superpositions: report
                    .active_superpositions
                    .iter()
                    .map(SuperpositionDetail::from_node)
                    .collect(),
            };
        }
        if !report.active_causal_conflicts.is_empty() {
            return Self::CausalConflict {
                patch_id: patch_id.to_owned(),
                frontier: report.new_frontier.clone(),
                causal_conflicts: report
                    .active_causal_conflicts
                    .iter()
                    .map(|c| CausalConflictDetail::from_conflict(c, graph))
                    .collect(),
            };
        }
        let detail = component
            .filter(|c| !c.notes.is_empty())
            .map(|c| c.notes.join("; "));
        Self::VerificationFailed {
            patch_id: patch_id.to_owned(),
            frontier: report.new_frontier.clone(),
            type_errors: Vec::new(),
            witness_results: Vec::new(),
            detail,
        }
    }

    /// Return the landed patch ID if this outcome advanced the Frontier.
    pub const fn landed_patch_id(&self) -> Option<&str> {
        match self {
            Self::Landed { patch_id, .. } => Some(patch_id.as_str()),
            _ => None,
        }
    }

    /// Returns `true` when this outcome advanced the Frontier.
    pub const fn is_landed(&self) -> bool {
        matches!(self, Self::Landed { .. })
    }
}

/// Top-level status classification for [`LensLandReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LensLandStatus {
    Landed,
    Superposition,
    CausalConflict,
    StructuralConflict,
    VerificationFailed,
    DepsChanged,
    Contention,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_attempts(v: &usize) -> bool {
    *v == 0
}

/// Structured result of landing all local edits from a human/agent lens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensLandReport {
    #[serde(flatten)]
    pub correlation: ket_core::PatchCorrelation,
    pub ok: bool,
    pub status: LensLandStatus,
    pub partial: bool,
    pub frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_patch_ids: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub finality: BTreeMap<PatchId, ket_core::FinalityRecord>,
    pub landed_patches: Vec<PatchId>,
    pub files: Vec<String>,
    pub outcomes: Vec<LensPatchOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reconciled: bool,
    #[serde(default, skip_serializing_if = "is_zero_attempts")]
    pub attempts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contention: Option<CommitContention>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superpositions: Vec<SuperpositionDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causal_conflicts: Vec<CausalConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structural_conflicts: Vec<StructuralConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_failures: Vec<VerificationFailureDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<CandidateFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ket_core::VerificationEvidenceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<ket_core::DecisionExplanation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<ket_core::VerboseDiagnostics>,
}

fn format_superpositions_human(out: &mut String, superpositions: &[SuperpositionDetail], label: &str) {
    for sup in superpositions {
        let loc = sup
            .file_path
            .as_deref()
            .map_or_else(String::new, |p| format!(" in {p}"));
        let _ = writeln!(out, "{label} on {} ({}){loc}:", sup.symbol, sup.node_id);
        if let Some(state) = &sup.resolution {
            let _ = writeln!(out, "  {state}");
        }
        if let Some(reason) = &sup.merge_reason {
            let _ = writeln!(out, "  {reason}");
        }
        for (idx, v) in sup.variants.iter().enumerate() {
            let base = v
                .base_frontier
                .as_deref()
                .map_or_else(String::new, |f| format!(" @ {f}"));
            let _ = writeln!(
                out,
                "  [{}] {} by {}{base}: {}",
                idx + 1,
                v.patch_id,
                v.author,
                v.intent
            );
        }
        let target = sup.cli_target();
        let _ = writeln!(out, "  Next:");
        let _ = writeln!(out, "    ket diff {target}");
        let _ = writeln!(out, "    ket resolve {target} --from-lens");
    }
}

fn format_causal_conflicts_human(
    out: &mut String,
    conflicts: &[CausalConflictDetail],
    label: &str,
) {
    for c in conflicts {
        let subject = match (c.symbol.as_deref(), c.node_id.as_deref()) {
            (Some(sym), Some(id)) => format!("{sym} ({id})"),
            (Some(sym), None) => sym.to_owned(),
            (None, Some(id)) => id.to_owned(),
            (None, None) => c.patch_id.clone(),
        };
        let mut tags = Vec::new();
        if let Some(ref ck) = c.change_kind {
            tags.push(ck.as_str());
        }
        if let Some(ref src) = c.source {
            tags.push(src.as_str());
        }
        let tag_suffix = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(", "))
        };
        let caused_by = if c.caused_by_patch_ids.is_empty() {
            "live frontier".to_string()
        } else {
            c.caused_by_patch_ids.join(", ")
        };
        let _ = writeln!(
            out,
            "{label} on {subject}{tag_suffix} (caused by [{caused_by}]):"
        );
        let _ = writeln!(out, "  reason:   {}", c.reason);
        let _ = writeln!(out, "  expected: {}", c.old_reality);
        let _ = writeln!(out, "  actual:   {}", c.new_reality);
        if let Some(target) = c.cli_target() {
            let _ = writeln!(
                out,
                "  Next: inspect with `ket diff {target}`, run `ket sync` to pull updated contracts, update callers, then re-run `ket check` / `ket land`."
            );
        } else {
            let _ = writeln!(
                out,
                "  Next: run `ket sync` to pull updated contracts, update callers, then re-run `ket check` / `ket land`."
            );
        }
    }
}

fn format_structural_conflicts_human(
    out: &mut String,
    conflicts: &[StructuralConflictDetail],
    label: &str,
) {
    for sc in conflicts {
        let subject = sc.symbol.as_deref().unwrap_or(&sc.node_id);
        let _ = writeln!(
            out,
            "{label} ({:?}) on {subject} (patches: [{}]):",
            sc.kind,
            sc.patch_ids.join(", ")
        );
        let _ = writeln!(out, "  reason: {}", sc.reason);
        let _ = writeln!(
            out,
            "  Next: run `ket sync` to reconcile structural changes, then re-run `ket check` / `ket land`."
        );
    }
}

impl LensLandReport {
    /// Render actionable, concise human-readable diagnostics for conflicts or verification failures.
    pub fn format_human(&self) -> String {
        if self.ok {
            return format!(
                "Landed {} patch(es) from {} file(s) -> {}",
                self.landed_patches.len(),
                self.files.len(),
                self.frontier
            );
        }
        let mut out = String::new();
        if self.partial {
            let _ = writeln!(
                out,
                "Partially landed {} patch(es) ({}) -> {}; unresolved conflict(s) remain:",
                self.landed_patches.len(),
                self.landed_patches.join(", "),
                self.frontier
            );
        }
        format_superpositions_human(&mut out, &self.superpositions, "Superposition");
        format_causal_conflicts_human(&mut out, &self.causal_conflicts, "Causal conflict");
        format_structural_conflicts_human(
            &mut out,
            &self.structural_conflicts,
            "Structural conflict",
        );
        for vf in &self.verification_failures {
            let lines = vf.format_lines();
            if lines.is_empty() {
                let _ = writeln!(out, "Lens verification failed");
            } else {
                let _ = writeln!(out, "Lens verification failed: {}", lines.join("\n"));
            }
        }
        if let Some(ref contention) = self.contention {
            let _ = writeln!(out, "{contention}");
        }
        out.trim_end().to_owned()
    }
}

/// Structured non-mutating check result combining local verification and live-Frontier dry-solve.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensCheckReport {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    pub dry_run: bool,
    pub checked_against_frontier: bool,
    pub frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_base: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<LensDriftReport>,
    pub clean: bool,
    pub files: Vec<String>,
    pub verification: VerificationResult,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prospective_superpositions: Vec<SuperpositionDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_superpositions: Vec<SuperpositionDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prospective_causal_conflicts: Vec<CausalConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_causal_conflicts: Vec<CausalConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structural_conflicts: Vec<StructuralConflictDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_denial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_decision: Option<AuthDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<CandidateFingerprint>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<ket_core::DecisionExplanation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<ket_core::VerboseDiagnostics>,
}

impl LensCheckReport {
    /// Returns `true` if any active or prospective frontier conflict was detected.
    pub const fn has_conflicts(&self) -> bool {
        !self.prospective_superpositions.is_empty()
            || !self.active_superpositions.is_empty()
            || !self.prospective_causal_conflicts.is_empty()
            || !self.active_causal_conflicts.is_empty()
            || !self.structural_conflicts.is_empty()
    }

    /// Format detected active and prospective conflicts for human-readable CLI output.
    pub fn format_conflicts_human(&self) -> String {
        let mut out = String::new();
        format_superpositions_human(
            &mut out,
            &self.prospective_superpositions,
            "Prospective superposition",
        );
        format_superpositions_human(&mut out, &self.active_superpositions, "Active superposition");
        format_causal_conflicts_human(
            &mut out,
            &self.prospective_causal_conflicts,
            "Prospective causal conflict",
        );
        format_causal_conflicts_human(
            &mut out,
            &self.active_causal_conflicts,
            "Active causal conflict",
        );
        format_structural_conflicts_human(
            &mut out,
            &self.structural_conflicts,
            "Prospective structural conflict",
        );
        out.trim_end().to_owned()
    }
}

#[derive(Default)]
pub(super) struct Edit {
    pub(super) rel: Option<String>,
    pub(super) ops: Vec<GraphOp>,
    pub(super) assumes: Vec<Assumption>,
}

struct PlannedBatch {
    base_frontier: Option<FrontierId>,
    ops: Vec<GraphOp>,
    assumes: Vec<Assumption>,
    read_deps: Vec<NodeId>,
    read_dep_only_nodes: BTreeSet<NodeId>,
    static_assumed_nodes: BTreeSet<NodeId>,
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
    live_graph: Option<&SemanticGraph>,
    manifest: &LocalLensManifest,
    rel: &str,
    mut node: SemanticNode,
    existing: Option<&SemanticNode>,
) -> Edit {
    let op = if let Some(old) = existing {
        let matches_live = manifest.has_preserved_for(rel)
            && live_graph
                .and_then(|live| live.get_node(&old.id))
                .is_some_and(|live_node| {
                    node.body == live_node.body && node.blob_ref == live_node.blob_ref
                });
        if (node.body == old.body && node.blob_ref == old.blob_ref) || matches_live {
            return Edit {
                rel: Some(rel.to_owned()),
                ..Edit::default()
            };
        }
        GraphOp::MutateBody {
            node_id: old.id.clone(),
            new_body: node.body,
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: node.blob_ref.map(|b| *b),
        }
    } else {
        if graph.is_tombstoned(&node.id) || graph.get_node(&node.id).is_some() {
            node.id = graph.allocate_unique_id("asset", &node.module, rel);
        }
        GraphOp::AddNode { node }
    };
    Edit {
        rel: Some(rel.to_owned()),
        ops: vec![op],
        assumes: vec![],
    }
}

#[allow(clippy::too_many_arguments)]
fn asset_edit(
    graph: &SemanticGraph,
    live_graph: Option<&SemanticGraph>,
    manifest: &LocalLensManifest,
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
            existing.and_then(|n| n.blob_ref.as_deref()),
            codecs,
        )?
    } else {
        try_asset_node(rel, bytes)?
    };
    Ok(asset_edit_from_node(
        graph, live_graph, manifest, rel, node, existing,
    ))
}

pub(super) fn node_matches_op(
    node: &SemanticNode,
    graph: &SemanticGraph,
    new_body: &str,
    new_symbol_spans: Option<&[ket_core::SymbolSpanRef]>,
    new_contract: Option<&ket_core::Contract>,
    new_blob_ref: Option<&ket_core::BlobRef>,
) -> bool {
    if let Some(contract) = new_contract {
        if node.contract != *contract {
            return false;
        }
    }
    if node.blob_ref.as_deref() != new_blob_ref {
        return false;
    }
    if node.body == new_body {
        return true;
    }
    ket_core::render_node_body(node, graph)
        .ok()
        .zip(
            new_symbol_spans
                .map(|spans| {
                    ket_core::render_span_indexed(new_body, spans, graph, Some(&node.name))
                })
                .transpose()
                .ok()
                .flatten(),
        )
        .is_some_and(|(old_r, new_r)| old_r == new_r)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_file_with_store(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    live_graph: Option<&SemanticGraph>,
    manifest: &LocalLensManifest,
    rel: &str,
    bytes: Option<&[u8]>,
    chunk_store: Option<&ChunkStore>,
    codecs: &StorageCodecRegistry,
) -> Result<Edit, String> {
    ket_core::validate_relative_path(rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let nodes = manifest.effective_file_nodes(rel);
    let first = nodes.keys().find_map(|id| graph.get_node(id)).or_else(|| {
        (manifest.file_hashes.contains_key(rel) || manifest.preserved_file_bases.contains_key(rel))
            .then(|| graph.find_asset_by_path(rel))
            .flatten()
    });
    let Some(bytes) = bytes else {
        if let Some(id) = first.and_then(|n| ket_lang::adapter_id_from_language(&n.language)) {
            registry.resources().get_adapter(id)?;
        }
        let mut ids: BTreeSet<_> = nodes.keys().cloned().collect();
        if let Some(node) = first {
            ids.insert(node.id.clone());
        }
        return Ok(Edit {
            rel: Some(rel.to_owned()),
            ops: ids
                .into_iter()
                .filter(|id| graph.get_node(id).is_some())
                .map(|node_id| GraphOp::RemoveNode { node_id })
                .collect(),
            assumes: vec![],
        });
    };
    if first.is_some_and(|n| n.kind.is_resource_semantic())
        || (first.is_none()
            && registry.allows_resource(rel)
            && registry.language_for_content(rel, bytes)?.is_none()
            && registry.resources().claims_input(rel, bytes)?)
    {
        let bound = registry
            .resources()
            .bind_edit(graph, rel, bytes, chunk_store, codecs)?;
        return Ok(Edit {
            rel: Some(rel.to_owned()),
            ops: bound.ops,
            assumes: bound.assumes,
        });
    }
    let handler = match first {
        Some(n) if n.kind == NodeKind::Asset || n.kind.is_resource_semantic() => None,
        Some(n) if registry.has_adapter(&n.language) => Some(n.language.as_str()),
        Some(n) => return Err(format!("Missing pinned handler {} for {rel}", n.language)),
        None => registry.language_for_content(rel, bytes)?,
    };
    let Some(lang) = handler.filter(|_| {
        first.map_or_else(
            || {
                bytes.len() < BINARY_INLINE_THRESHOLD
                    && !bytes.contains(&0)
                    && std::str::from_utf8(bytes).is_ok()
            },
            |n| n.kind != NodeKind::Asset,
        )
    }) else {
        let effective;
        let codecs = if registry.allows_resource(rel) {
            effective = registry.resources().asset_codecs(rel, bytes, codecs)?;
            &effective
        } else {
            codecs
        };
        return asset_edit(
            graph,
            live_graph,
            manifest,
            rel,
            bytes,
            first,
            chunk_store,
            codecs,
        );
    };
    let source = std::str::from_utf8(bytes).map_err(|e| format!("{rel}: {e}"))?;
    let script = merge::script(lang, source).ok_or_else(|| format!("Missing script in {rel}"))?;
    let module = first.map_or_else(|| module_name(rel, lang), |n| n.module.to_string());
    let bound = registry.get_adapter(lang)?.bind_edit_for_path(
        graph,
        &LanguageBindRequest {
            module,
            code: source[script].to_owned(),
            target_node_id: None,
            behavior_tags: vec![],
        },
        Some(rel),
    )?;
    let previous = manifest.effective_base_declarations(rel);
    let local = merge::hashes(registry, lang, source);
    let personal_or_formatted_view = matches!(
        manifest.projection_mode,
        super::LensProjectionMode::Personal | super::LensProjectionMode::Canonical
    ) || manifest.projection_hashes.contains_key(rel);
    let mut seen = BTreeSet::new();
    let mut ops = vec![];
    for mut op in bound.ops {
        seen.insert(op.target_node_id().to_owned());
        match &mut op {
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
                new_symbol_spans,
                new_blob_ref,
            } => {
                let unchanged = graph.get_node(node_id).is_some_and(|n| {
                    node_matches_op(
                        n,
                        graph,
                        new_body,
                        new_symbol_spans.as_deref(),
                        None,
                        new_blob_ref.as_ref(),
                    ) || previous
                        .as_ref()
                        .and_then(|p| p.get(&n.name))
                        .is_some_and(|hash| {
                            local.as_ref().and_then(|map| map.get(&n.name)) == Some(hash)
                        })
                        || (personal_or_formatted_view
                            && ket_lang::node_matches_op_semantically(
                                registry,
                                n,
                                new_body,
                                new_edges,
                                new_symbol_spans.as_deref(),
                                None,
                                new_blob_ref.as_ref(),
                            ))
                });
                let matches_live = manifest.preserved_node_bases.contains_key(node_id)
                    && live_graph
                        .and_then(|live| live.get_node(node_id).map(|n| (live, n)))
                        .is_some_and(|(live, n)| {
                            node_matches_op(
                                n,
                                live,
                                new_body,
                                new_symbol_spans.as_deref(),
                                None,
                                new_blob_ref.as_ref(),
                            ) || (personal_or_formatted_view
                                && ket_lang::node_matches_op_semantically(
                                    registry,
                                    n,
                                    new_body,
                                    new_edges,
                                    new_symbol_spans.as_deref(),
                                    None,
                                    new_blob_ref.as_ref(),
                                ))
                        });
                if unchanged || matches_live || nodes.get(node_id) == Some(&digest(new_body)) {
                    continue;
                }
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_edges,
                new_symbol_spans,
                new_blob_ref,
            } => {
                let unchanged = graph.get_node(node_id).is_some_and(|n| {
                    node_matches_op(
                        n,
                        graph,
                        new_body,
                        new_symbol_spans.as_deref(),
                        Some(new_contract),
                        new_blob_ref.as_ref(),
                    ) || previous
                        .as_ref()
                        .and_then(|p| p.get(&n.name))
                        .is_some_and(|hash| {
                            local.as_ref().and_then(|map| map.get(&n.name)) == Some(hash)
                        })
                        || (personal_or_formatted_view
                            && ket_lang::node_matches_op_semantically(
                                registry,
                                n,
                                new_body,
                                new_edges,
                                new_symbol_spans.as_deref(),
                                Some(new_contract),
                                new_blob_ref.as_ref(),
                            ))
                });
                let matches_live = manifest.preserved_node_bases.contains_key(node_id)
                    && live_graph
                        .and_then(|live| live.get_node(node_id).map(|n| (live, n)))
                        .is_some_and(|(live, n)| {
                            node_matches_op(
                                n,
                                live,
                                new_body,
                                new_symbol_spans.as_deref(),
                                Some(new_contract),
                                new_blob_ref.as_ref(),
                            ) || (personal_or_formatted_view
                                && ket_lang::node_matches_op_semantically(
                                    registry,
                                    n,
                                    new_body,
                                    new_edges,
                                    new_symbol_spans.as_deref(),
                                    Some(new_contract),
                                    new_blob_ref.as_ref(),
                                ))
                        });
                if unchanged || matches_live || nodes.get(node_id) == Some(&digest(new_body)) {
                    continue;
                }
            }
            GraphOp::AddNode { node } => node.file_path = Some(ket_core::SharedStr::new(rel)),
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
        rel: Some(rel.to_owned()),
        ops,
        assumes: bound.assumes,
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_lens_path_streaming(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    live_graph: &SemanticGraph,
    manifest: &LocalLensManifest,
    work_dir: &Path,
    rel: &str,
    exists_on_disk: bool,
    chunk_store: Option<&ChunkStore>,
    codecs: &StorageCodecRegistry,
) -> Result<Edit, String> {
    if !exists_on_disk {
        return plan_file_with_store(
            registry,
            graph,
            Some(live_graph),
            manifest,
            rel,
            None,
            chunk_store,
            codecs,
        );
    }
    ket_core::validate_relative_path(rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let nodes = manifest.effective_file_nodes(rel);
    let first = nodes.keys().find_map(|id| graph.get_node(id)).or_else(|| {
        (manifest.file_hashes.contains_key(rel) || manifest.preserved_file_bases.contains_key(rel))
            .then(|| graph.find_asset_by_path(rel))
            .flatten()
    });
    let resource = if let Some(node) = first {
        node.kind.is_resource_semantic()
    } else {
        registry.allows_resource(rel) && registry.resources().claims_file(&path, rel)?
    };
    let treat_as_asset = !resource
        && (meta.len() >= BINARY_INLINE_THRESHOLD as u64
            || (first.is_none()
                && language(registry, rel).is_none()
                && !registry.has_format_matchers())
            || first.is_some_and(|n| n.kind == NodeKind::Asset));
    if treat_as_asset {
        let effective;
        let codecs =
            if registry.allows_resource(rel) && meta.len() <= BINARY_INLINE_THRESHOLD as u64 {
                effective = registry.resources().asset_codecs(rel, &[], codecs)?;
                &effective
            } else {
                codecs
            };
        let node = try_asset_node_from_file(
            &path,
            rel,
            chunk_store,
            first.and_then(|n| n.blob_ref.as_deref()),
            codecs,
        )?;
        return Ok(asset_edit_from_node(
            graph,
            Some(live_graph),
            manifest,
            rel,
            node,
            first,
        ));
    }
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    plan_file_with_store(
        registry,
        graph,
        Some(live_graph),
        manifest,
        rel,
        Some(&bytes),
        chunk_store,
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
        let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
        let store = base
            .store_root()
            .map(|root| ChunkStore::open_readonly(root).preview(scratch.path()));
        let codecs = StorageCodecRegistry::default();
        Ok(plan_file_with_store(
            registry,
            base,
            None,
            self,
            rel,
            bytes,
            store.as_ref(),
            &codecs,
        )?
        .ops)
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
    let (replaced, changes) = ket_lang::plugin::resource::plan_media_moves(
        graph,
        &edits.iter().flat_map(|e| &e.ops).collect::<Vec<_>>(),
    );
    if !changes.is_empty() {
        for edit in &mut *edits {
            edit.ops
                .retain(|op| !replaced.contains(op.target_node_id()));
        }
        edits.retain(|e| !e.ops.is_empty());
        edits.push(Edit {
            ops: changes,
            ..Edit::default()
        });
    }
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
                        target_module: node.module.to_string(),
                        target_file_path: node.file_path.as_deref().map(str::to_owned),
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
                                new_blob_ref: node.blob_ref.map(|b| *b),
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
                            new_blob_ref: node.blob_ref.map(|b| *b),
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
                            new_blob_ref: node.blob_ref.map(|b| *b),
                        });
                    }
                }
                other => batch.ops.push(other),
            }
        }
    }
    edits.push(batch);
}

pub(super) fn effective_op_base_frontier(
    manifest: &LocalLensManifest,
    rel_hint: Option<&str>,
    op: &GraphOp,
) -> FrontierId {
    if let GraphOp::AddNode { node } = op {
        return node
            .file_path
            .as_deref()
            .or(rel_hint)
            .map_or_else(
                || manifest.base_frontier.clone(),
                |rel| manifest.effective_file_base_frontier(rel).to_owned(),
            );
    }
    let id = op.target_node_id();
    if let Some(preserved) = manifest.preserved_node_bases.get(id) {
        return preserved.base_frontier.clone();
    }
    if let Some(rel) = rel_hint {
        if let Some(preserved) = manifest.preserved_file_bases.get(rel) {
            return preserved.base_frontier.clone();
        }
    }
    manifest.base_frontier.clone()
}

pub(super) fn filter_assumes_for_ops(assumes: &[Assumption], ops: &[GraphOp]) -> Vec<Assumption> {
    let mut referenced = BTreeSet::new();
    for op in ops {
        match op {
            GraphOp::AddNode { node } => {
                for edge in &node.edges {
                    referenced.insert(edge.to.as_str());
                }
            }
            GraphOp::MutateBody { new_edges, .. }
            | GraphOp::ChangeContract { new_edges, .. }
            | GraphOp::ResolveSuperposition {
                unified_edges: new_edges,
                ..
            } => {
                for edge in new_edges {
                    referenced.insert(edge.to.as_str());
                }
            }
            _ => {}
        }
    }
    assumes
        .iter()
        .filter(|assumption| match assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                referenced.contains(node_id.as_str())
            }
            Assumption::Query { .. } => true,
        })
        .cloned()
        .collect()
}

fn contains_ident_token(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    haystack.match_indices(ident).any(|(start, m)| {
        let end = start + m.len();
        let left_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let right_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        left_ok && right_ok
    })
}

fn collect_op_direct_refs(op: &GraphOp) -> BTreeSet<NodeId> {
    let mut refs: BTreeSet<NodeId> = BTreeSet::new();
    match op {
        GraphOp::AddNode { node } => {
            for edge in &node.edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            for id in extract_span_refs(&node.symbol_spans) {
                refs.insert(id);
            }
            for id in extract_contract_refs(&node.contract, node.is_span_indexed()) {
                refs.insert(id);
            }
        }
        GraphOp::MutateBody {
            new_edges,
            new_symbol_spans,
            ..
        } => {
            for edge in new_edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            if let Some(spans) = new_symbol_spans {
                for id in extract_span_refs(spans) {
                    refs.insert(id);
                }
            }
        }
        GraphOp::ChangeContract {
            new_contract,
            new_edges,
            new_symbol_spans,
            ..
        } => {
            for edge in new_edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            if let Some(spans) = new_symbol_spans {
                for id in extract_span_refs(spans) {
                    refs.insert(id);
                }
            }
            for id in extract_contract_refs(new_contract, new_symbol_spans.is_some()) {
                refs.insert(id);
            }
        }
        GraphOp::ResolveSuperposition {
            unified_contract,
            unified_edges,
            unified_symbol_spans,
            ..
        } => {
            for edge in unified_edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            if let Some(spans) = unified_symbol_spans {
                for id in extract_span_refs(spans) {
                    refs.insert(id);
                }
            }
            for id in extract_contract_refs(unified_contract, unified_symbol_spans.is_some()) {
                refs.insert(id);
            }
        }
        GraphOp::RemoveNode { .. }
        | GraphOp::RenameSymbol { .. }
        | GraphOp::MoveNode { .. }
        | GraphOp::SetProjection { .. } => {}
    }
    refs.remove(op.target_node_id());
    refs
}

fn op_body_text(op: &GraphOp) -> Option<&str> {
    match op {
        GraphOp::AddNode { node } => Some(&node.body),
        GraphOp::MutateBody { new_body, .. }
        | GraphOp::ChangeContract { new_body, .. }
        | GraphOp::ResolveSuperposition {
            unified_body: new_body,
            ..
        } => Some(new_body.as_str()),
        GraphOp::RemoveNode { .. }
        | GraphOp::RenameSymbol { .. }
        | GraphOp::MoveNode { .. }
        | GraphOp::SetProjection { .. } => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn synthesize_pinned_assumptions(
    ops: &[GraphOp],
    raw_assumes: &[Assumption],
    rel_hint: Option<&str>,
    manifest: &LocalLensManifest,
    frontier_graphs: &BTreeMap<FrontierId, SemanticGraph>,
    planning_graph: &SemanticGraph,
    live_graph: &SemanticGraph,
) -> (Vec<Assumption>, BTreeSet<NodeId>) {
    let own_targets: BTreeSet<&str> = ops.iter().map(GraphOp::target_node_id).collect();
    let mut assumes: Vec<Assumption> = Vec::new();
    let mut static_assumed_nodes: BTreeSet<NodeId> = BTreeSet::new();

    for op in ops {
        let op_base = effective_op_base_frontier(manifest, rel_hint, op);
        let base_graph = frontier_graphs.get(&op_base).unwrap_or(planning_graph);
        let mut referenced = collect_op_direct_refs(op);

        for a in filter_assumes_for_ops(raw_assumes, std::slice::from_ref(op)) {
            if let Assumption::Contract { node_id, .. } = a {
                referenced.insert(node_id);
            }
        }

        if op_base != manifest.base_frontier {
            if let (Some(base_node), Some(body)) =
                (base_graph.get_node(op.target_node_id()), op_body_text(op))
            {
                for edge in &base_node.edges {
                    if edge.to.starts_with("effect:") {
                        continue;
                    }
                    if let Some(old_callee) = base_graph.get_node(&edge.to) {
                        let vanished_or_renamed = live_graph
                            .get_node(&edge.to)
                            .is_none_or(|live_c| live_c.name != old_callee.name);
                        if vanished_or_renamed && contains_ident_token(body, &old_callee.name) {
                            referenced.insert(edge.to.to_string());
                        }
                    }
                }
            }
        }

        for target_id in referenced {
            if own_targets.contains(target_id.as_str()) {
                continue;
            }
            if let Ok(pinned) = base_graph.assume_contract(&target_id) {
                static_assumed_nodes.insert(target_id);
                if !assumes.contains(&pinned) {
                    assumes.push(pinned);
                }
            }
        }
    }

    for assumption in filter_assumes_for_ops(raw_assumes, ops) {
        match &assumption {
            Assumption::Contract { node_id, .. } => {
                if own_targets.contains(node_id.as_str()) {
                    continue;
                }
                if !static_assumed_nodes.contains(node_id) {
                    static_assumed_nodes.insert(node_id.clone());
                    if !assumes.contains(&assumption) {
                        assumes.push(assumption);
                    }
                }
            }
            Assumption::BehaviorTag { node_id, .. } => {
                if !own_targets.contains(node_id.as_str()) && !assumes.contains(&assumption) {
                    static_assumed_nodes.insert(node_id.clone());
                    assumes.push(assumption);
                }
            }
            Assumption::Query { .. } => {
                if !assumes.contains(&assumption) {
                    assumes.push(assumption);
                }
            }
        }
    }

    (assumes, static_assumed_nodes)
}

#[allow(clippy::too_many_arguments)]
fn build_planned_batches(
    work_dir: &Path,
    edits: Vec<Edit>,
    manifest: &LocalLensManifest,
    frontier_graphs: &BTreeMap<FrontierId, SemanticGraph>,
    planning_graph: &SemanticGraph,
    live_graph: &SemanticGraph,
    live_frontier: &str,
    reads_log: Option<&LensReadsLog>,
    combine_clean: bool,
) -> Result<Vec<PlannedBatch>, String> {
    let mut clean_batches: Vec<(Option<FrontierId>, PlannedBatch)> = Vec::new();
    let mut diverged_batches: Vec<PlannedBatch> = Vec::new();

    for edit in edits {
        let mut grouped: BTreeMap<Option<FrontierId>, (BTreeSet<FrontierId>, Vec<GraphOp>)> =
            BTreeMap::new();
        for op in edit.ops {
            let op_base = effective_op_base_frontier(manifest, edit.rel.as_deref(), &op);
            let id = op.target_node_id();
            let target_unchanged = frontier_graphs
                .get(&op_base)
                .is_some_and(|bg| bg.get_node(id) == live_graph.get_node(id));
            let key = if target_unchanged {
                None
            } else {
                Some(op_base.clone())
            };
            let entry = grouped.entry(key).or_default();
            entry.0.insert(op_base);
            entry.1.push(op);
        }
        for (base_frontier, (op_bases, ops)) in grouped {
            let (assumes, static_assumed_nodes) = synthesize_pinned_assumptions(
                &ops,
                &edit.assumes,
                edit.rel.as_deref(),
                manifest,
                frontier_graphs,
                planning_graph,
                live_graph,
            );
            let single_clean_op_base = (op_bases.len() == 1)
                .then(|| op_bases.into_iter().next())
                .flatten();
            let batch = PlannedBatch {
                base_frontier,
                ops,
                assumes,
                read_deps: Vec::new(),
                read_dep_only_nodes: BTreeSet::new(),
                static_assumed_nodes,
            };
            if batch.base_frontier.is_none() {
                clean_batches.push((single_clean_op_base, batch));
            } else {
                diverged_batches.push(batch);
            }
        }
    }

    let mut ordered_batches: Vec<(Option<FrontierId>, PlannedBatch)> = Vec::new();
    if combine_clean && clean_batches.len() > 1 {
        let mut combined_op_bases: BTreeSet<FrontierId> = BTreeSet::new();
        let mut combined = PlannedBatch {
            base_frontier: None,
            ops: Vec::new(),
            assumes: Vec::new(),
            read_deps: Vec::new(),
            read_dep_only_nodes: BTreeSet::new(),
            static_assumed_nodes: BTreeSet::new(),
        };
        for (op_base, batch) in clean_batches {
            if let Some(ob) = op_base {
                combined_op_bases.insert(ob);
            }
            for a in batch.assumes {
                if !combined.assumes.contains(&a) {
                    combined.assumes.push(a);
                }
            }
            combined
                .static_assumed_nodes
                .extend(batch.static_assumed_nodes);
            combined.ops.extend(batch.ops);
        }
        let own_targets: BTreeSet<&str> = combined
            .ops
            .iter()
            .map(GraphOp::target_node_id)
            .collect();
        combined.assumes.retain(|a| match a {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                !own_targets.contains(node_id.as_str())
            }
            Assumption::Query { .. } => true,
        });
        combined
            .static_assumed_nodes
            .retain(|id| !own_targets.contains(id.as_str()));
        let single_op_base = (combined_op_bases.len() == 1)
            .then(|| combined_op_bases.into_iter().next())
            .flatten();
        ordered_batches.push((single_op_base, combined));
    } else {
        ordered_batches.extend(clean_batches);
    }

    for batch in diverged_batches {
        let base_hint = batch.base_frontier.clone();
        ordered_batches.push((base_hint, batch));
    }

    let mut finalized = Vec::with_capacity(ordered_batches.len());
    for (op_base_hint, mut batch) in ordered_batches {
        if let Some(reads) = reads_log {
            let own_targets: BTreeSet<&str> =
                batch.ops.iter().map(GraphOp::target_node_id).collect();
            let selected = select_read_deps_for_patch(
                work_dir,
                reads,
                &own_targets,
                frontier_graphs,
                planning_graph,
                DEFAULT_MAX_LENS_READ_ENTRIES,
            )?;
            if !selected.is_empty() {
                if batch.base_frontier.is_none() {
                    if let Some(ref ob) = op_base_hint {
                        if ob != live_frontier
                            && selected.iter().any(|entry| entry.base_frontier == *ob)
                        {
                            batch.base_frontier = Some(ob.clone());
                        }
                    }
                }
                let effective_batch_base = batch
                    .base_frontier
                    .as_deref()
                    .unwrap_or(live_frontier)
                    .to_owned();
                for entry in &selected {
                    if !batch.static_assumed_nodes.contains(&entry.node_id) {
                        batch.read_dep_only_nodes.insert(entry.node_id.clone());
                    }
                    if entry.base_frontier != effective_batch_base {
                        let dep_graph = frontier_graphs
                            .get(&entry.base_frontier)
                            .unwrap_or(planning_graph);
                        if let Ok(pinned) = dep_graph.assume_contract(&entry.node_id) {
                            if !batch.assumes.contains(&pinned) {
                                batch.assumes.push(pinned);
                            }
                        }
                    }
                    batch.read_deps.push(entry.node_id.clone());
                }
            }
        }
        finalized.push(batch);
    }

    Ok(finalized)
}

#[allow(clippy::too_many_arguments)]
fn reconcile_after_land_snapshot(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    frontier: &str,
    work_dir: &Path,
    manifest: &LocalLensManifest,
    processed: &[String],
    accepted: &Hashes,
    landed_nodes: &BTreeSet<NodeId>,
) -> Result<(), String> {
    let mode = if manifest.lazy_assets.is_empty() {
        LensMaterializationMode::Eager
    } else {
        let mut hydrate_paths = BTreeSet::new();
        for rel in manifest.file_hashes.keys() {
            if !manifest.lazy_assets.contains_key(rel) {
                hydrate_paths.insert(rel.clone());
            }
        }
        for rel in processed {
            hydrate_paths.insert(rel.clone());
        }
        LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths,
        }
    };
    reconcile(
        registry,
        graph,
        work_dir,
        frontier,
        manifest,
        accepted,
        landed_nodes,
        &mode,
    )?;
    Ok(())
}

fn collect_batch_blob_lease_hashes(
    batches: &[PlannedBatch],
    chunk_store: &ChunkStore,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut chunk_hashes = BTreeSet::new();
    let mut manifest_hashes = BTreeSet::new();
    for batch in batches {
        for op in &batch.ops {
            if let Some(blob_ref) = op.blob_ref() {
                if let Some(mf) = blob_ref.chunk_manifest.as_deref() {
                    manifest_hashes.insert(mf.to_owned());
                    if let Ok((manifests, chunks)) = chunk_store.collect_closure_for_manifest(mf) {
                        manifest_hashes.extend(manifests);
                        chunk_hashes.extend(chunks);
                    }
                }
            }
        }
    }
    (chunk_hashes, manifest_hashes)
}

/// Inspect an uncertain lens submission (from explicit `operation_id` or from
/// `<work_dir>/.ket-lens/pending-submission.json`) against the authoritative
/// `.ket/` store without mutating store state.
pub fn reconcile_lens_submission(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: Option<&str>,
    operation_id: Option<&str>,
) -> Result<SubmissionState, String> {
    let _lens_lock = LensLock::acquire(work_dir)?;
    let pending = load_pending_lens_submission(work_dir)?;
    let resolved_actor = actor_id
        .map(str::to_owned)
        .or_else(|| pending.as_ref().map(|p| p.actor_id.clone()))
        .or_else(|| LocalLensManifest::load(work_dir).ok().and_then(|m| m.actor_id))
        .ok_or_else(|| "Cannot determine actorId for lens submission reconciliation".to_string())?;
    let resolved_op = operation_id
        .map(str::to_owned)
        .or_else(|| pending.as_ref().map(|p| p.operation_id.clone()))
        .ok_or_else(|| {
            "No operationId supplied and no pending lens submission recorded".to_string()
        })?;
    server.inspect_submission(&resolved_actor, &resolved_op, None)
}

/// Prepared landing batch planned by an authoritative workspace owner so the CLI
/// can verify and sign patches locally without opening a second workspace instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedLandBatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_frontier: Option<FrontierId>,
    pub ops: Vec<GraphOp>,
    pub assumes: Vec<Assumption>,
    pub read_deps: Vec<NodeId>,
    pub read_dep_only_nodes: BTreeSet<NodeId>,
    pub static_assumed_nodes: BTreeSet<NodeId>,
    pub batch_node_ids: Vec<NodeId>,
    #[serde(default)]
    pub base_symbols: BTreeMap<NodeId, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_reconciled: Option<LensPatchOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_patch: Option<CausalPatch>,
}

/// Request payload for `POST /api/lens/land/prepare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLandPrepareRequest {
    pub work_dir: PathBuf,
    pub actor_id: String,
    pub intent: String,
    pub correlation: ket_core::PatchCorrelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    #[serde(default)]
    pub fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
}

/// Response payload for `POST /api/lens/land/prepare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLandPrepareResponse {
    pub expected_revision: String,
    pub live_frontier: FrontierId,
    pub current: bool,
    pub has_preserved_bases: bool,
    pub correlation: ket_core::PatchCorrelation,
    pub processed: Vec<String>,
    pub accepted: BTreeMap<String, String>,
    pub submitted: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<CandidateFingerprint>,
    pub batches: Vec<PreparedLandBatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_change_set: Option<ket_crypto::change_set::PreparedChangeSetCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_reconciled_change_set: Option<crate::workspace::PublishedChangeSetReport>,
}

/// Request payload for `POST /api/lens/land/patch` (used for multi-batch landings).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLandPatchRequest {
    pub actor_id: String,
    pub intent: String,
    pub correlation: ket_core::PatchCorrelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_frontier: Option<FrontierId>,
    pub assumes: Vec<Assumption>,
    pub ops: Vec<GraphOp>,
    pub read_deps: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
}

/// Request payload for `POST /api/lens/land/clean-resolution`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonCleanResolutionRequest {
    pub outcome: LensPatchOutcome,
    pub actor_id: String,
    pub correlation: ket_core::PatchCorrelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
}

/// Candidate clean auto-resolution prepared by the daemon for client verification and signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonCleanResolutionCandidate {
    pub request: serde_json::Value,
    pub unsigned_patch: CausalPatch,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_intent: Option<String>,
    pub expected_contract: ket_core::Contract,
    pub expected_track: String,
    pub expected_workspace: String,
    pub expected_frontier: FrontierId,
    pub source_merge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_assumes: Option<Vec<Assumption>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_edges: Option<Vec<ket_core::Edge>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_symbol_spans: Option<Option<Vec<ket_core::SymbolSpanRef>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_change_set: Option<ket_crypto::change_set::PreparedChangeSetCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
}

/// Response payload for `POST /api/lens/land/clean-resolution`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonCleanResolutionResponse {
    pub outcome: LensPatchOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<DaemonCleanResolutionCandidate>,
}

/// Request payload for `POST /api/lens/land/reconcile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLandReconcileRequest {
    pub work_dir: PathBuf,
    pub processed: Vec<String>,
    pub accepted: BTreeMap<String, String>,
    pub landed_nodes: BTreeSet<NodeId>,
    pub clear_reads: bool,
}

/// Response payload for `POST /api/lens/land/reconcile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLandReconcileResponse {
    pub frontier: FrontierId,
    pub revision: String,
}

/// Enrich causal conflict details with precomputed base-frontier symbol names and source tags.
pub fn enrich_causal_conflicts_from_symbols(
    conflicts: &mut [CausalConflictDetail],
    read_dep_only_nodes: &BTreeSet<NodeId>,
    static_assumed_nodes: &BTreeSet<NodeId>,
    base_symbols: &BTreeMap<NodeId, String>,
) {
    for c in conflicts {
        if c.symbol.is_none() {
            if let Some(id) = c.node_id.as_deref() {
                c.symbol = base_symbols.get(id).cloned();
            }
        }
        if c.source.is_none() {
            if let Some(id) = c.node_id.as_deref() {
                if read_dep_only_nodes.contains(id) {
                    c.source = Some("read_dep".to_owned());
                } else if static_assumed_nodes.contains(id) {
                    c.source = Some("static_assumption".to_owned());
                }
            }
        }
    }
}

fn frontier_ordinal(frontier: &str) -> Option<u64> {
    frontier.strip_prefix('F')?.parse::<u64>().ok()
}

/// Topologically order planned lens batches ONLY on genuine semantic references between
/// members (never introducing false dependencies between independent sibling modules) and
/// construct a [`ket_crypto::change_set::PreparedChangeSetCandidate`] preserving independent
/// per-member patch identities (`#391`).
#[allow(clippy::too_many_arguments)]
fn build_lens_change_set_candidate_from_batches(
    server: &KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
    correlation: &ket_core::PatchCorrelation,
    operation_id: &str,
    target_track: &str,
    author_cert: Option<&ShortLivedCert>,
    live_frontier: &str,
    batches: &[PlannedBatch],
) -> Result<
    (
        ket_crypto::change_set::PreparedChangeSetCandidate,
        Vec<CausalPatch>,
        Vec<usize>,
        FrontierId,
    ),
    String,
> {
    let base_frontier = batches
        .iter()
        .filter_map(|b| b.base_frontier.as_deref())
        .min_by(|a, b| {
            frontier_ordinal(a)
                .cmp(&frontier_ordinal(b))
                .then_with(|| a.cmp(b))
        })
        .unwrap_or(live_frontier)
        .to_owned();

    let n = batches.len();
    let targets_per_batch: Vec<BTreeSet<String>> = batches
        .iter()
        .map(|b| {
            b.ops
                .iter()
                .map(|op| op.target_node_id().to_owned())
                .collect()
        })
        .collect();
    let refs_per_batch: Vec<BTreeSet<String>> = batches
        .iter()
        .map(|b| {
            let mut refs = BTreeSet::new();
            for op in &b.ops {
                refs.extend(collect_op_direct_refs(op));
            }
            for a in &b.assumes {
                match a {
                    Assumption::Contract { node_id, .. }
                    | Assumption::BehaviorTag { node_id, .. } => {
                        refs.insert(node_id.clone());
                    }
                    Assumption::Query { target, .. } => {
                        refs.insert(target.clone());
                    }
                }
            }
            for rd in &b.read_deps {
                refs.insert(rd.clone());
            }
            refs
        })
        .collect();

    let mut deps_of: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for i in 0..n {
        for j in 0..n {
            if i == j {
                continue;
            }
            let j_refs_i = refs_per_batch[j]
                .iter()
                .any(|r| targets_per_batch[i].contains(r));
            let i_refs_j = refs_per_batch[i]
                .iter()
                .any(|r| targets_per_batch[j].contains(r));
            if j_refs_i && !i_refs_j {
                deps_of[j].insert(i);
            }
        }
    }

    let mut in_degree: Vec<usize> = deps_of.iter().map(BTreeSet::len).collect();
    let mut order: Vec<usize> = Vec::with_capacity(n);
    let mut placed = vec![false; n];
    while order.len() < n {
        let next = (0..n).find(|&idx| !placed[idx] && in_degree[idx] == 0);
        let chosen = match next {
            Some(idx) => idx,
            None => (0..n).find(|&idx| !placed[idx]).unwrap(),
        };
        placed[chosen] = true;
        order.push(chosen);
        for (j, deps) in deps_of.iter().enumerate() {
            if !placed[j] && deps.contains(&chosen) {
                in_degree[j] = in_degree[j].saturating_sub(1);
            }
        }
    }

    let mut pos_of_orig = vec![0usize; n];
    for (pos, &orig_idx) in order.iter().enumerate() {
        pos_of_orig[orig_idx] = pos;
    }

    let external_parents = server.repo.causal_heads_at(&base_frontier);
    let mut member_patches = Vec::with_capacity(n);
    let mut patch_ids_by_pos: Vec<PatchId> = Vec::with_capacity(n);

    for (pos, &orig_idx) in order.iter().enumerate() {
        let batch = &batches[orig_idx];
        let mut parents = external_parents.clone();
        for &dep_orig in &deps_of[orig_idx] {
            let dep_pos = pos_of_orig[dep_orig];
            if dep_pos < pos {
                let dep_pid = &patch_ids_by_pos[dep_pos];
                if !parents.contains(dep_pid) {
                    parents.push(dep_pid.clone());
                }
            }
        }
        let mut patch = server.lens_patch_for_track(
            actor_id,
            intent,
            correlation.clone(),
            base_frontier.clone(),
            batch.assumes.clone(),
            batch.ops.clone(),
            batch.read_deps.clone(),
            Some(target_track),
        )?;
        let pid = format!("p_{}_{}", server.patch_counter + 1 + pos, actor_id);
        patch.id.clone_from(&pid);
        patch.parents = parents;
        patch.signature = None;
        patch_ids_by_pos.push(pid);
        member_patches.push(patch);
    }

    let mut header_meta = correlation.metadata.clone();
    attach_operation_id_metadata(&mut header_meta, operation_id)?;

    let candidate = server
        .build_change_set_candidate(
            actor_id,
            intent,
            correlation.goal_id.clone(),
            header_meta,
            &base_frontier,
            target_track,
            "immediate",
            author_cert,
            &member_patches,
            false,
        )
        .map_err(|e| e.to_string())?;

    Ok((candidate, member_patches, order, base_frontier))
}

/// Plan lens edits and build the first unsigned patch on an authoritative workspace owner
/// so a CLI client can verify and sign locally without opening a second workspace.
pub fn prepare_lens_land(
    server: &mut KetWorkspaceServer,
    req: &DaemonLandPrepareRequest,
) -> Result<DaemonLandPrepareResponse, String> {
    let work_dir = &req.work_dir;
    super::ensure_in_place_lens(server, work_dir)?;
    let manifest = LocalLensManifest::load(work_dir)?;
    manifest.validate_bindings(work_dir, &[&server.source_dir, &server.store_root])?;
    if manifest.metadata.contains_key("privateRevision") {
        return Err("Use ket private-lens checkpoint or integrate for private work".into());
    }
    let correlation = manifest.patch_correlation(req.correlation.clone())?;
    let changed_paths = manifest.changed_paths(work_dir)?;
    let reads_log = load_lens_reads(work_dir)?;
    let input_fingerprint = compute_lens_submission_fingerprint(
        &req.actor_id,
        &manifest.base_frontier,
        &req.intent,
        correlation.goal_id.as_deref(),
        correlation.session_id.as_deref(),
        &changed_paths,
    );
    let existing_pending = load_pending_lens_submission(work_dir)?;
    let operation_id = if let Some(ref explicit) = req.operation_id {
        validate_operation_id(explicit)?;
        explicit.clone()
    } else if let Some(ref prev) = existing_pending {
        if prev.actor_id == req.actor_id
            && prev.base_frontier == manifest.base_frontier
            && prev.input_fingerprint == input_fingerprint
        {
            prev.operation_id.clone()
        } else {
            generate_operation_id("lensop")?
        }
    } else {
        generate_operation_id("lensop")?
    };

    let mut referenced_frontiers = manifest.referenced_base_frontiers();
    if let Some(ref reads) = reads_log {
        for entry in &reads.entries {
            referenced_frontiers.insert(entry.base_frontier.clone());
        }
    }
    let mut frontier_graphs: BTreeMap<FrontierId, SemanticGraph> = BTreeMap::new();
    for fid in referenced_frontiers {
        if let Some(graph) = server.ensure_frontier_snapshot(&fid)? {
            frontier_graphs.insert(fid, graph);
        }
    }
    let mut planning_graph = frontier_graphs
        .get(&manifest.base_frontier)
        .cloned()
        .unwrap_or_else(|| server.repo.graph.clone());
    for (node_id, pb) in &manifest.preserved_node_bases {
        if let Some(pb_node) = frontier_graphs
            .get(&pb.base_frontier)
            .and_then(|g| g.get_node(node_id))
        {
            planning_graph.upsert_node(pb_node.clone());
        }
    }
    let codecs = StorageCodecRegistry::default();
    let mut edits = Vec::new();
    let mut processed = Vec::new();
    let mut accepted = Hashes::new();
    let mut submitted = Hashes::new();
    let live_frontier = server.repo.frontier_id();
    let current = manifest.base_frontier == live_frontier;
    for (rel, file_hash) in &changed_paths {
        let edit = plan_lens_path_streaming(
            &server.registry,
            &planning_graph,
            &server.repo.graph,
            &manifest,
            work_dir,
            rel,
            file_hash.is_some(),
            Some(server.object_store.chunk_store()),
            &codecs,
        )?;
        if !edit.ops.is_empty() {
            if let Some(hash) = file_hash {
                submitted.insert(rel.clone(), hash.clone());
            }
            if current && !manifest.has_preserved_for(rel) {
                if let Some(hash) = file_hash {
                    accepted.insert(rel.clone(), hash.clone());
                }
            }
            processed.push(rel.clone());
            edits.push(edit);
        }
    }
    detect_moves(&mut edits, &planning_graph);
    let v2_active = server.change_set_publication_active();
    let planned = build_planned_batches(
        work_dir,
        edits,
        &manifest,
        &frontier_graphs,
        &planning_graph,
        &server.repo.graph,
        &live_frontier,
        reads_log.as_ref(),
        !v2_active
            && (server.tests.has_configured_runners()
                || processed.iter().any(|path| {
                    path.ends_with(".ket-derived") || super::super::deps::ecosystem(path).is_some()
                })),
    )?;

    let total_batches = planned.len();
    let upload_lease_id = if total_batches > 0 {
        let (chunk_hashes, manifest_hashes) =
            collect_batch_blob_lease_hashes(&planned, server.object_store.chunk_store());
        if !chunk_hashes.is_empty() || !manifest_hashes.is_empty() {
            let (lease, guard) = crate::gc::acquire_upload_lease(
                &server.store_root,
                &format!("lens-land:{}:{operation_id}", req.actor_id),
                crate::gc::DEFAULT_UPLOAD_LEASE_TTL_SECS,
                BTreeSet::new(),
                chunk_hashes,
                manifest_hashes,
                None,
            )?;
            std::mem::forget(guard);
            Some(lease.lease_id)
        } else {
            None
        }
    } else {
        None
    };

    if total_batches > 0 {
        let pending_batches: Vec<PendingLensBatch> = planned
            .iter()
            .enumerate()
            .map(|(idx, batch)| PendingLensBatch {
                batch_index: idx,
                operation_id: batch_operation_id(&operation_id, idx, total_batches),
                patch_id: None,
                patch_digest_sha512: None,
                node_ids: batch
                    .ops
                    .iter()
                    .map(|op| op.target_node_id().to_owned())
                    .collect(),
            })
            .collect();
        save_pending_lens_submission(
            work_dir,
            &PendingLensSubmission {
                operation_id: operation_id.clone(),
                actor_id: req.actor_id.clone(),
                base_frontier: manifest.base_frontier.clone(),
                input_fingerprint,
                created_at_unix: commit_now_secs(),
                batches: pending_batches,
            },
        )?;
    }

    let target_track_str = req
        .target_track
        .clone()
        .unwrap_or_else(|| server.default_landing_track());
    let mut pre_reconciled_change_set = None;
    let mut unsigned_change_set = None;
    if v2_active && total_batches > 0 {
        if let Some(loc) = server
            .change_set_index
            .find_by_operation_id(&req.actor_id, &operation_id)
        {
            if let Ok(Some(entry)) = server.lookup_change_set(&loc.change_set_id) {
                let entry_hash = entry.entry_hash().to_owned();
                pre_reconciled_change_set = Some(crate::workspace::PublishedChangeSetReport {
                    change_set_id: loc.change_set_id.clone(),
                    log_index: loc.log_index,
                    entry_hash,
                    frontier: server.repo.frontier_id(),
                    merkle_root_hex: server.repo.graph.merkle_root_hex(),
                    member_patch_ids: loc.member_patch_ids.clone(),
                    deduplicated: true,
                    attempts: 1,
                });
            }
        }
        if pre_reconciled_change_set.is_none() {
            let (cs_candidate, _cs_members, _order, _cs_base) =
                build_lens_change_set_candidate_from_batches(
                    server,
                    &req.actor_id,
                    &req.intent,
                    &correlation,
                    &operation_id,
                    &target_track_str,
                    req.cert.as_ref(),
                    &live_frontier,
                    &planned,
                )?;
            unsigned_change_set = Some(cs_candidate);
        }
    }

    let mut preview_patches = Vec::with_capacity(total_batches);
    let mut batches = Vec::with_capacity(total_batches);
    for (idx, batch) in planned.into_iter().enumerate() {
        let parent = batch
            .base_frontier
            .clone()
            .unwrap_or_else(|| live_frontier.clone());
        let batch_base_graph = frontier_graphs.get(&parent).unwrap_or(&planning_graph);
        let batch_node_ids: Vec<NodeId> = batch
            .ops
            .iter()
            .map(|op| op.target_node_id().to_owned())
            .collect();
        let mut base_symbols = BTreeMap::new();
        for node_id in batch
            .read_dep_only_nodes
            .iter()
            .chain(batch.static_assumed_nodes.iter())
        {
            if let Some(node) = batch_base_graph.get_node(node_id) {
                base_symbols.insert(node_id.clone(), format_node_symbol_name(node));
            }
        }
        for assumption in &batch.assumes {
            let maybe_id = match assumption {
                Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                    Some(node_id.as_str())
                }
                Assumption::Query { target, .. } => Some(target.as_str()),
            };
            if let Some(id) = maybe_id {
                if let Some(node) = batch_base_graph.get_node(id) {
                    base_symbols.insert(node.id.clone(), format_node_symbol_name(node));
                }
            }
        }
        let batch_op_id = batch_operation_id(&operation_id, idx, total_batches);
        let mut batch_correlation = correlation.clone();
        attach_operation_id_metadata(&mut batch_correlation.metadata, &batch_op_id)?;
        let candidate_patch = server.lens_patch_for_track(
            &req.actor_id,
            &req.intent,
            batch_correlation,
            parent,
            batch.assumes.clone(),
            batch.ops.clone(),
            batch.read_deps.clone(),
            req.target_track.as_deref(),
        )?;
        let semantic_digest = semantic_patch_payload_digest(&candidate_patch)?;
        let pre_reconciled = match server.inspect_submission_locked(
            &req.actor_id,
            &batch_op_id,
            None,
            Some(&semantic_digest),
        )? {
            SubmissionState::Committed {
                patch_id, frontier, ..
            } => Some(LensPatchOutcome::Landed { patch_id, frontier }),
            SubmissionState::Superposition {
                patch_id,
                node_id,
                frontier,
            } => {
                let sups = server
                    .repo
                    .active_superpositions
                    .iter()
                    .filter(|s| s.node_id == node_id)
                    .map(SuperpositionDetail::from_node)
                    .collect();
                Some(LensPatchOutcome::Superposition {
                    patch_id,
                    frontier,
                    superpositions: sups,
                })
            }
            SubmissionState::Conflict { reason, .. } => {
                return Err(format!("operation_id_conflict: {reason}"));
            }
            SubmissionState::Queued { .. }
            | SubmissionState::Quarantined { .. }
            | SubmissionState::NotFound { .. } => None,
        };
        preview_patches.push(candidate_patch.clone());
        let unsigned_patch = if idx == 0 && pre_reconciled.is_none() {
            Some(candidate_patch)
        } else {
            None
        };
        batches.push(PreparedLandBatch {
            base_frontier: batch.base_frontier,
            ops: batch.ops,
            assumes: batch.assumes,
            read_deps: batch.read_deps,
            read_dep_only_nodes: batch.read_dep_only_nodes,
            static_assumed_nodes: batch.static_assumed_nodes,
            batch_node_ids,
            base_symbols,
            operation_id: Some(batch_op_id),
            pre_reconciled,
            unsigned_patch,
        });
    }

    let candidate = server
        .candidate_fingerprint(
            manifest.base_frontier.clone(),
            live_frontier.clone(),
            req.target_track
                .clone()
                .unwrap_or_else(|| server.default_landing_track()),
            req.actor_id.clone(),
            &server.repo.graph,
            &preview_patches,
            req.fresh,
        )
        .ok();

    Ok(DaemonLandPrepareResponse {
        expected_revision: server.revision_id()?,
        live_frontier,
        current,
        has_preserved_bases: manifest.has_preserved_bases(),
        correlation,
        processed,
        accepted,
        submitted,
        operation_id: Some(operation_id),
        upload_lease_id,
        candidate,
        batches,
        unsigned_change_set,
        pre_reconciled_change_set,
    })
}

/// Build an unsigned lens [`CausalPatch`] using the daemon's current patch counter and tips.
pub fn build_next_lens_patch(
    server: &KetWorkspaceServer,
    req: &DaemonLandPatchRequest,
) -> Result<CausalPatch, String> {
    let parent = req
        .base_frontier
        .clone()
        .unwrap_or_else(|| server.repo.frontier_id());
    server.lens_patch_for_track(
        &req.actor_id,
        &req.intent,
        req.correlation.clone(),
        parent,
        req.assumes.clone(),
        req.ops.clone(),
        req.read_deps.clone(),
        req.target_track.as_deref(),
    )
}

/// Prepare a clean auto-resolution candidate on the authoritative daemon so the CLI
/// can verify every field and sign locally before calling `ket_resolve`.
pub fn prepare_clean_resolution(
    server: &mut KetWorkspaceServer,
    req: &DaemonCleanResolutionRequest,
) -> Result<DaemonCleanResolutionResponse, String> {
    let mut outcome = req.outcome.clone();
    let Some((mut resolve_req, code)) =
        server.clean_resolution(&mut outcome, &req.actor_id, &req.correlation)
    else {
        return Ok(DaemonCleanResolutionResponse {
            outcome,
            candidate: None,
        });
    };
    if let Some(ref cert) = req.cert {
        resolve_req["cert"] = serde_json::json!(cert);
    }
    let Some(sup) = server
        .repo
        .active_superpositions
        .iter()
        .find(|s| resolve_req["nodeId"] == s.node_id)
        .cloned()
    else {
        return Ok(DaemonCleanResolutionResponse {
            outcome,
            candidate: None,
        });
    };
    let Some(owner) = sup.resolution.clone() else {
        return Ok(DaemonCleanResolutionResponse {
            outcome,
            candidate: None,
        });
    };
    let source = resolve_req["sourceMerge"] == true;
    let expected_intent = source
        .then(|| {
            KetWorkspaceServer::source_intent(
                &sup.base,
                resolve_req["rationale"].as_str().unwrap_or_default(),
            )
        })
        .transpose()?;
    let (expected_assumes, expected_edges, expected_symbol_spans) = if source {
        let Ok(bound) = server.bind_source_merge(&sup, &code) else {
            return Ok(DaemonCleanResolutionResponse {
                outcome,
                candidate: None,
            });
        };
        let [GraphOp::MutateBody {
            new_edges,
            new_symbol_spans,
            ..
        }] = bound.ops.as_slice()
        else {
            return Ok(DaemonCleanResolutionResponse {
                outcome,
                candidate: None,
            });
        };
        (
            Some(bound.assumes),
            Some(new_edges.clone()),
            Some(new_symbol_spans.clone()),
        )
    } else {
        (None, None, None)
    };
    let merged_path = resolve_req["nodeId"]
        .as_str()
        .and_then(|id| server.repo.graph.get_node(id))
        .and_then(|n| n.file_path.as_deref().map(str::to_owned));
    let expected_frontier = server.repo.frontier_id();
    let expected_workspace = server.workspace_id();
    let prepared = server.call_tool_locked("ket_resolve", &resolve_req)?;
    if prepared["ok"] != true {
        return Ok(DaemonCleanResolutionResponse {
            outcome,
            candidate: None,
        });
    }
    let unsigned_patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone())
        .map_err(|e| format!("Invalid prepared clean-resolution patch: {e}"))?;
    let unsigned_change_set: Option<ket_crypto::change_set::PreparedChangeSetCandidate> =
        if prepared["unsignedChangeSet"].is_object() {
            Some(
                serde_json::from_value(prepared["unsignedChangeSet"].clone())
                    .map_err(|e| format!("Invalid prepared clean-resolution change set: {e}"))?,
            )
        } else {
            None
        };
    Ok(DaemonCleanResolutionResponse {
        outcome,
        candidate: Some(DaemonCleanResolutionCandidate {
            request: resolve_req,
            unsigned_patch,
            code,
            expected_intent,
            expected_contract: sup.base.contract,
            expected_track: owner.target_track,
            expected_workspace,
            expected_frontier,
            source_merge: source,
            expected_assumes,
            expected_edges,
            expected_symbol_spans,
            merged_path,
            unsigned_change_set,
            cert: req.cert.clone(),
        }),
    })
}

/// Locally verify a daemon-prepared clean auto-resolution candidate and produce
/// the signed `ket_resolve` request payload if every invariant matches.
pub fn verify_and_sign_clean_resolution(
    candidate: &DaemonCleanResolutionCandidate,
    signer: &ActorKeyPair,
) -> Result<Option<(serde_json::Value, PatchId)>, String> {
    let mut patch = candidate.unsigned_patch.clone();
    let [GraphOp::ResolveSuperposition {
        node_id,
        unified_body,
        unified_blob_ref,
        supersedes,
        unified_edges,
        unified_contract,
        unified_symbol_spans,
    }] = patch.mutates.as_slice()
    else {
        return Ok(None);
    };
    if patch.correlation() != ket_core::PatchCorrelation::from_args(&candidate.request)?
        || candidate
            .expected_intent
            .as_deref()
            .is_some_and(|intent| intent != patch.intent)
        || patch.author != signer.actor_id
        || patch.base_frontier != candidate.expected_frontier
        || *unified_contract != candidate.expected_contract
        || !patch.read_deps.is_empty()
        || !patch.removed_witnesses.is_empty()
        || !patch.witnesses.is_empty()
        || patch.authorization.as_ref().is_none_or(|auth| {
            auth.target_track != candidate.expected_track
                || auth.workspace_id != candidate.expected_workspace
                || auth.solve_mode != "immediate"
        })
        || candidate.request["nodeId"] != *node_id
        || (if candidate.source_merge {
            &candidate.request["parents"]
        } else {
            &candidate.request["textMerge"]["parents"]
        }) != &serde_json::json!(supersedes)
        || &patch.parents != supersedes
    {
        return Ok(None);
    }
    if candidate.source_merge {
        if candidate.expected_assumes.as_deref() != Some(patch.assumes.as_slice())
            || unified_blob_ref.is_some()
            || candidate.expected_edges.as_deref() != Some(unified_edges.as_slice())
            || candidate.expected_symbol_spans.as_ref() != Some(unified_symbol_spans)
        {
            return Ok(None);
        }
    } else if !unified_edges.is_empty()
        || unified_symbol_spans
            .as_ref()
            .is_some_and(|s| !s.is_empty())
    {
        return Ok(None);
    }
    match unified_blob_ref {
        None if unified_body == &candidate.code => {}
        Some(blob)
            if unified_body.is_empty()
                && blob.sha512 == ket_lang::sha512_hex(candidate.code.as_bytes()) => {}
        _ => return Ok(None),
    }
    let mut signed_req = candidate.request.clone();
    if let Some(ref cs_cand) = candidate.unsigned_change_set {
        let Some(genesis_hex) = candidate
            .expected_workspace
            .strip_prefix(ket_crypto::change_set::WORKSPACE_ID_PREFIX)
        else {
            return Ok(None);
        };
        let Ok(expected_repo) = ket_crypto::change_set::RepositoryBinding::from_genesis_root(genesis_hex)
        else {
            return Ok(None);
        };
        if !verify_clean_resolution_candidate_header(
            cs_cand,
            &patch,
            &expected_repo,
            &candidate.expected_track,
            candidate.cert.as_ref(),
        ) {
            return Ok(None);
        }
        let intended = vec![ket_crypto::change_set::IntendedMemberOperation::from_causal_patch(&patch)];
        let (signed_cs, binding) = cs_cand
            .review_and_sign_with_key(
                signer,
                candidate.cert.as_ref(),
                &expected_repo,
                &candidate.expected_track,
                &intended,
                commit_now_secs(),
            )
            .map_err(|e| format!("Clean resolution change-set signing failed: {e}"))?;
        signed_req["signedChangeSet"] =
            serde_json::to_value(&signed_cs).map_err(|e| e.to_string())?;
        signed_req["expectedChangeSetId"] =
            serde_json::json!(signed_cs.envelope.change_set_id);
        signed_req["expectedCandidateBinding"] =
            serde_json::to_value(&binding).map_err(|e| e.to_string())?;
    } else {
        signed_req["clientSignature"] = ket_crypto::sign_patch(&mut patch, signer)?.into();
    }
    signed_req["prepareOnly"] = false.into();
    Ok(Some((signed_req, patch.id)))
}

fn verify_clean_resolution_candidate_header(
    cs_cand: &ket_crypto::change_set::PreparedChangeSetCandidate,
    patch: &CausalPatch,
    expected_repo: &ket_crypto::change_set::RepositoryBinding,
    expected_track: &str,
    expected_cert: Option<&ShortLivedCert>,
) -> bool {
    let expected_cert_id = expected_cert.map(|c| c.cert_id.as_str());
    let expected_cert_digest = expected_cert.map(ket_crypto::cert_digest_sha256);
    if cs_cand.repository != *expected_repo
        || cs_cand.candidate_binding.author != patch.author
        || cs_cand.intent != patch.intent
        || cs_cand.goal_id != patch.goal_id
        || cs_cand.base_frontier != patch.base_frontier
        || cs_cand.parents != patch.parents
        || cs_cand.metadata != patch.metadata
        || cs_cand.authorization_context.target_track != expected_track
        || cs_cand.authorization_context.solve_mode != "immediate"
        || cs_cand.authorization_context.cert_id.as_deref() != expected_cert_id
        || cs_cand.authorization_context.cert_digest_sha256 != expected_cert_digest
        || cs_cand.authorization_context.policy_context_digest_sha512.is_some()
        || cs_cand.application_constraints
            != ket_crypto::change_set::ApplicationConstraints::atomic_default(
                cs_cand.application_constraints.requires_independent_cosign,
            )
        || cs_cand.members.len() != 1
    {
        return false;
    }
    let member_patch = cs_cand.members[0].to_causal_patch();
    member_patch.id == patch.id
        && member_patch.author == patch.author
        && member_patch.intent == patch.intent
        && member_patch.goal_id == patch.goal_id
        && member_patch.base_frontier == patch.base_frontier
        && member_patch.parents == patch.parents
        && member_patch.metadata == patch.metadata
        && member_patch.principal == patch.principal
        && member_patch.co_signed == patch.co_signed
        && member_patch.mutates == patch.mutates
        && member_patch.assumes == patch.assumes
        && member_patch.read_deps == patch.read_deps
        && member_patch.witnesses == patch.witnesses
        && member_patch.removed_witnesses == patch.removed_witnesses
}

/// Locally verify a daemon-prepared clean auto-resolution candidate against independently
/// established [`LocalLensLandTrust`] before signing (`#391`).
pub fn verify_and_sign_clean_resolution_with_trust(
    candidate: &DaemonCleanResolutionCandidate,
    signer: &ActorKeyPair,
    trust: &LocalLensLandTrust,
) -> Result<Option<(serde_json::Value, PatchId)>, String> {
    if candidate.expected_workspace != trust.expected_repository.workspace_id
        || candidate.expected_track != trust.expected_track
        || candidate.cert.as_ref().map(|c| &c.cert_id) != trust.cert.as_ref().map(|c| &c.cert_id)
    {
        return Err(
            "Prepared clean-resolution candidate disagrees with locally trusted workspace, track, or certificate"
                .into(),
        );
    }
    let patch_corr = candidate.unsigned_patch.correlation();
    if patch_corr.goal_id != trust.expected_correlation.goal_id
        || patch_corr.session_id != trust.expected_correlation.session_id
    {
        return Err(
            "Prepared clean-resolution candidate correlation disagrees with requested goal/session"
                .into(),
        );
    }
    for (k, v) in &trust.expected_correlation.metadata {
        if patch_corr.metadata.get(k) != Some(v) {
            return Err(format!(
                "Prepared clean-resolution candidate metadata disagrees on key '{k}'"
            ));
        }
    }
    if let Some(ref merged_path) = candidate.merged_path {
        let norm = ket_lang::surgical::normalize_rel_path(merged_path);
        if trust.manifest.is_some() && !trust.local_changed_paths.contains_key(&norm) {
            return Err(format!(
                "Prepared clean-resolution candidate targets unchanged file '{norm}'"
            ));
        }
    }
    verify_and_sign_clean_resolution(candidate, signer)
}

/// Independently computed thin-client local trust anchor for verifying service/daemon
/// prepared `ket-change-set-v1` lens landings before ML-DSA-87 signing or local
/// reconciliation (`#391`).
///
/// Computed strictly from CLI inputs, local `.ket/` metadata (read-only, zero
/// `KetWorkspaceServer` opens and zero `.ket/lock` acquisitions), `.ket-lens/manifest.json`,
/// `.ket-lens/pending-land.json`, and local working directory files.
#[derive(Debug, Clone)]
pub struct LocalLensLandTrust {
    pub store_root: PathBuf,
    pub expected_repository: ket_crypto::change_set::RepositoryBinding,
    pub default_landing_track: String,
    pub expected_track: String,
    pub expected_actor: String,
    pub expected_principal: Principal,
    pub expected_intent: String,
    pub expected_correlation: ket_core::PatchCorrelation,
    pub expected_operation_id: String,
    pub expected_header_metadata: BTreeMap<String, String>,
    pub expected_requires_cosign: bool,
    pub cert: Option<ShortLivedCert>,
    pub format_activation_active: bool,
    pub local_log_entry_count: u64,
    pub local_live_frontier_ordinal: u64,
    pub allow_pre_reconciled: bool,
    pub manifest: Option<LocalLensManifest>,
    pub allowed_base_frontiers: BTreeSet<FrontierId>,
    pub has_modified_tracked_file: bool,
    pub has_new_untracked_file: bool,
    pub local_changed_paths: BTreeMap<String, Option<String>>,
    pub local_file_bytes: BTreeMap<String, Vec<u8>>,
    pub manifest_node_to_file: BTreeMap<NodeId, String>,
    pub manifest_node_names: BTreeMap<NodeId, String>,
}

impl LocalLensLandTrust {
    /// Load locally trusted repository/epoch, track, constraints, manifest/source edits,
    /// correlation, principal, and operation ID without opening `KetWorkspaceServer`.
    #[allow(clippy::too_many_arguments)]
    pub fn load(
        store_root: &Path,
        known_workspace_id: Option<&str>,
        work_dir: &Path,
        effective_actor: &str,
        message: &str,
        original_correlation: &ket_core::PatchCorrelation,
        original_operation_id: Option<&str>,
        requested_target_track: Option<&str>,
        cert: Option<&ShortLivedCert>,
    ) -> Result<Self, String> {
        let canonical_store_root = fs::canonicalize(store_root).map_err(|e| {
            format!(
                "Cannot canonicalize local store root {}: {e}",
                store_root.display()
            )
        })?;
        let local_ws_id = crate::engine::read_genesis_workspace_id(&canonical_store_root)?
            .ok_or_else(|| {
                format!(
                    "Cannot read local genesis workspace identity from {}",
                    canonical_store_root.display()
                )
            })?;
        if let Some(known) = known_workspace_id {
            if known != local_ws_id {
                return Err(format!(
                    "Service/store workspace identity '{known}' disagrees with local genesis identity '{local_ws_id}'"
                ));
            }
        }
        let genesis_hex = local_ws_id
            .strip_prefix(ket_crypto::change_set::WORKSPACE_ID_PREFIX)
            .ok_or_else(|| format!("Invalid local workspace identity '{local_ws_id}'"))?;
        let expected_repository =
            ket_crypto::change_set::RepositoryBinding::from_genesis_root(genesis_hex)
                .map_err(|e| format!("Invalid local genesis root: {e}"))?;

        let ket_dir = canonical_store_root.join(".ket");
        let config_json: serde_json::Value = {
            let raw = fs::read(ket_dir.join("config.json")).map_err(|e| {
                format!("Cannot read local store config.json: {e}")
            })?;
            serde_json::from_slice(&raw)
                .map_err(|e| format!("Malformed local store config.json: {e}"))?
        };
        let state_json: Option<serde_json::Value> = {
            let state_path = ket_dir.join("state.json");
            if state_path.is_file() {
                let raw = fs::read(&state_path)
                    .map_err(|e| format!("Cannot read local store state.json: {e}"))?;
                Some(
                    serde_json::from_slice(&raw)
                        .map_err(|e| format!("Malformed local store state.json: {e}"))?,
                )
            } else {
                None
            }
        };

        let default_landing_track = state_json
            .as_ref()
            .and_then(|s| s.get("defaultLanding").and_then(serde_json::Value::as_str))
            .or_else(|| {
                config_json
                    .pointer("/tracks/defaultLanding")
                    .and_then(serde_json::Value::as_str)
            })
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("dev")
            .to_owned();
        let expected_track = requested_target_track
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| default_landing_track.clone(), str::to_owned);

        let track_requires_approval = state_json
            .as_ref()
            .and_then(|s| {
                s.get("tracks")
                    .and_then(|t| t.get(&expected_track))
                    .and_then(|t| t.get("requireApproval"))
                    .and_then(serde_json::Value::as_bool)
            })
            .or_else(|| {
                config_json
                    .pointer("/tracks/tracks")
                    .and_then(|t| t.get(&expected_track))
                    .and_then(|t| t.get("requireApproval"))
                    .and_then(serde_json::Value::as_bool)
            })
            .unwrap_or(false);
        let actor_requires_approval = config_json
            .pointer("/access/requireApproval")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|v| v.as_str() == Some(effective_actor))
            });
        let expected_requires_cosign = track_requires_approval || actor_requires_approval;

        let is_human = config_json
            .get("humanActors")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(effective_actor)));
        let local_log_entry_count = state_json
            .as_ref()
            .and_then(|s| s.get("logEntryCount").and_then(serde_json::Value::as_u64))
            .unwrap_or(0);
        let local_live_frontier_ordinal = state_json
            .as_ref()
            .and_then(|s| s.get("frontierTips").and_then(serde_json::Value::as_object))
            .and_then(|map| map.keys().filter_map(|k| frontier_ordinal(k)).max())
            .unwrap_or(0);

        let cfg_activation: Option<ket_crypto::change_set::FormatActivationRecord> =
            match config_json.get("formatActivation") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                    format!("Malformed local config.json formatActivation: {e}")
                })?),
            };
        let state_activation: Option<ket_crypto::change_set::FormatActivationRecord> =
            match state_json.as_ref().and_then(|s| s.get("formatActivation")) {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                    format!("Malformed local state.json formatActivation: {e}")
                })?),
            };
        if let (Some(ref c_act), Some(ref s_act)) = (&cfg_activation, &state_activation) {
            if c_act != s_act {
                return Err(
                    "Local config.json and state.json formatActivation disagree".into(),
                );
            }
        }
        let format_activation_active = match cfg_activation.or(state_activation) {
            None => false,
            Some(act) => {
                let mut keys = ket_crypto::KeyRegistry::default();
                if let Some(pk_map) = config_json
                    .get("publicKeys")
                    .and_then(serde_json::Value::as_object)
                {
                    for (actor, pk_val) in pk_map {
                        if let Some(pk_b64) = pk_val.as_str() {
                            keys.register_public_key(actor, pk_b64);
                        }
                    }
                }
                ket_crypto::change_set::verify_format_activation_record(
                    &act,
                    &expected_repository,
                    &keys,
                    None,
                )
                .map_err(|e| format!("Local formatActivation verification failed: {e}"))?;
                act.payload.min_write_protocol_version
                    >= ket_crypto::change_set::MIN_WRITE_PROTOCOL_VERSION_V2
                    && local_log_entry_count >= act.payload.activation_log_index
            }
        };

        let manifest_path = work_dir.join(".ket-lens").join("manifest.json");
        let manifest = if manifest_path.is_file() {
            let loaded = LocalLensManifest::load(work_dir)?;
            if let Some(ref bound_store) = loaded.store_root {
                let canonical_bound = fs::canonicalize(bound_store).map_err(|e| {
                    format!(
                        "Cannot canonicalize lens manifest storeRoot {}: {e}",
                        bound_store.display()
                    )
                })?;
                if canonical_bound != canonical_store_root {
                    return Err(format!(
                        "Lens manifest storeRoot {} disagrees with local store {}",
                        canonical_bound.display(),
                        canonical_store_root.display()
                    ));
                }
            }
            Some(loaded)
        } else {
            None
        };

        let expected_correlation = if let Some(ref m) = manifest {
            m.patch_correlation(original_correlation.clone())?
        } else {
            ket_core::validate_metadata(&original_correlation.metadata)?;
            original_correlation.clone()
        };

        let mut local_changed_paths: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut local_file_bytes = BTreeMap::new();
        let mut manifest_node_to_file = BTreeMap::new();
        let mut manifest_node_names = BTreeMap::new();
        let mut allowed_base_frontiers = BTreeSet::new();
        let mut has_modified_tracked_file = false;
        let mut has_new_untracked_file = false;

        let (expected_operation_id, allow_pre_reconciled) = if let Some(ref m) = manifest {
            local_changed_paths = m.changed_paths(work_dir)?;
            for (rel, expected_hash) in &local_changed_paths {
                let is_tracked = m.file_hashes.contains_key(rel)
                    || m.preserved_file_bases.contains_key(rel);
                if is_tracked {
                    has_modified_tracked_file = true;
                } else {
                    has_new_untracked_file = true;
                }
                if let Some(hash) = expected_hash {
                    let path = ket_lang::resolve_output_file(work_dir, rel)?;
                    let bytes = fs::read(&path).map_err(|e| {
                        format!("Cannot read local lens file {}: {e}", path.display())
                    })?;
                    if digest(&bytes) != *hash {
                        return Err(format!(
                            "Local lens file '{rel}' changed while preparing to sign; retry `ket land`"
                        ));
                    }
                    local_file_bytes.insert(rel.clone(), bytes);
                }
            }
            for (rel, nodes) in &m.base_file_nodes {
                for node_id in nodes.keys() {
                    manifest_node_to_file.insert(node_id.clone(), rel.clone());
                }
            }
            for (node_id, pb) in &m.preserved_node_bases {
                if let Some(ref fp) = pb.file_path {
                    manifest_node_to_file
                        .entry(node_id.clone())
                        .or_insert_with(|| ket_lang::surgical::normalize_rel_path(fp));
                }
                if let Some(ref decl_name) = pb.declaration_name {
                    manifest_node_names
                        .entry(node_id.clone())
                        .or_insert_with(|| decl_name.clone());
                }
            }
            for names in m.base_node_names.values() {
                for (node_id, name) in names {
                    manifest_node_names.insert(node_id.clone(), name.clone());
                }
            }
            allowed_base_frontiers = m.referenced_base_frontiers();

            let input_fingerprint = compute_lens_submission_fingerprint(
                effective_actor,
                &m.base_frontier,
                message,
                expected_correlation.goal_id.as_deref(),
                expected_correlation.session_id.as_deref(),
                &local_changed_paths,
            );
            let existing_pending = load_pending_lens_submission(work_dir)?;
            if let Some(explicit) = original_operation_id {
                validate_operation_id(explicit)?;
                (explicit.to_owned(), true)
            } else if let Some(ref prev) = existing_pending {
                if prev.actor_id == effective_actor
                    && prev.base_frontier == m.base_frontier
                    && prev.input_fingerprint == input_fingerprint
                {
                    (prev.operation_id.clone(), true)
                } else {
                    (generate_operation_id("lensop")?, false)
                }
            } else {
                (generate_operation_id("lensop")?, false)
            }
        } else {
            allowed_base_frontiers.insert(format!("F{local_live_frontier_ordinal}"));
            if let Some(explicit) = original_operation_id {
                validate_operation_id(explicit)?;
                (explicit.to_owned(), true)
            } else {
                (generate_operation_id("lensop")?, false)
            }
        };

        let mut expected_header_metadata = expected_correlation.metadata.clone();
        attach_operation_id_metadata(&mut expected_header_metadata, &expected_operation_id)?;

        let expected_principal = Principal {
            actor_id: effective_actor.to_owned(),
            actor_type: if is_human {
                ActorType::Human
            } else {
                ActorType::Agent
            },
            delegated_by: "ket-operator".to_owned(),
            session_id: expected_correlation.session_id.clone(),
        };

        Ok(Self {
            store_root: canonical_store_root,
            expected_repository,
            default_landing_track,
            expected_track,
            expected_actor: effective_actor.to_owned(),
            expected_principal,
            expected_intent: message.to_owned(),
            expected_correlation,
            expected_operation_id,
            expected_header_metadata,
            expected_requires_cosign,
            cert: cert.cloned(),
            format_activation_active,
            local_log_entry_count,
            local_live_frontier_ordinal,
            allow_pre_reconciled,
            manifest,
            allowed_base_frontiers,
            has_modified_tracked_file,
            has_new_untracked_file,
            local_changed_paths,
            local_file_bytes,
            manifest_node_to_file,
            manifest_node_names,
        })
    }
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

enum LocalFileModel {
    Deleted,
    Code {
        module: String,
        by_name: BTreeMap<String, SemanticNode>,
        by_id: BTreeMap<NodeId, SemanticNode>,
        decl_hashes: Option<Hashes>,
    },
    Asset {
        expected_node: Box<SemanticNode>,
        disk_sha512: String,
        disk_len: u64,
    },
}

struct LocalOpVerificationState {
    registry: LanguageRegistry,
    models: BTreeMap<String, LocalFileModel>,
    seen_node_ops: BTreeSet<NodeId>,
    moved_node_targets: BTreeMap<NodeId, String>,
}

impl LocalOpVerificationState {
    fn new() -> Self {
        Self {
            registry: ket_lang::create_default_language_registry(),
            models: BTreeMap::new(),
            seen_node_ops: BTreeSet::new(),
            moved_node_targets: BTreeMap::new(),
        }
    }

    fn file_model(
        &mut self,
        trust: &LocalLensLandTrust,
        work_dir: &Path,
        rel: &str,
    ) -> Result<&LocalFileModel, String> {
        if !self.models.contains_key(rel) {
            let derived = derive_local_file_model(&self.registry, trust, work_dir, rel)?;
            self.models.insert(rel.to_owned(), derived);
        }
        Ok(&self.models[rel])
    }
}

fn derive_local_file_model(
    registry: &LanguageRegistry,
    trust: &LocalLensLandTrust,
    work_dir: &Path,
    rel: &str,
) -> Result<LocalFileModel, String> {
    if trust.manifest.is_some() {
        let Some(entry) = trust.local_changed_paths.get(rel) else {
            return Err(format!(
                "Prepared lens op targets unmodified local file '{rel}'"
            ));
        };
        if entry.is_none() {
            return Ok(LocalFileModel::Deleted);
        }
    }
    let disk_bytes = load_trusted_local_file_bytes(trust, work_dir, rel)?;
    let lang_for_content = registry.language_for_content(rel, &disk_bytes)?;
    if registry.allows_resource(rel)
        && lang_for_content.is_none()
        && registry.resources().claims_input(rel, &disk_bytes)?
    {
        return Err(format!(
            "Cannot independently verify resource-semantic local file '{rel}' without workspace graph"
        ));
    }
    let code_lang = lang_for_content.filter(|_| {
        disk_bytes.len() < BINARY_INLINE_THRESHOLD
            && !disk_bytes.contains(&0)
            && std::str::from_utf8(&disk_bytes).is_ok()
    });
    let Some(lang) = code_lang else {
        let expected_node = try_asset_node(rel, &disk_bytes)?;
        let disk_sha512 = digest(&disk_bytes);
        let disk_len = u64::try_from(disk_bytes.len()).unwrap_or(u64::MAX);
        return Ok(LocalFileModel::Asset {
            expected_node: Box::new(expected_node),
            disk_sha512,
            disk_len,
        });
    };
    let source = std::str::from_utf8(&disk_bytes)
        .map_err(|e| format!("Local code file '{rel}' is not valid UTF-8: {e}"))?;
    let script = merge::script(lang, source)
        .ok_or_else(|| format!("Cannot locate script section in local file '{rel}'"))?;
    let module = module_name(rel, lang);
    let empty = SemanticGraph::default();
    let bound = registry.get_adapter(lang)?.bind_edit_for_path(
        &empty,
        &LanguageBindRequest {
            module: module.clone(),
            code: source[script].to_owned(),
            target_node_id: None,
            behavior_tags: vec![],
        },
        Some(rel),
    )?;
    let mut by_name = BTreeMap::new();
    let mut by_id = BTreeMap::new();
    for op in bound.ops {
        let GraphOp::AddNode { node } = op else {
            return Err(format!(
                "Local declaration extraction for '{rel}' produced non-declaration op"
            ));
        };
        if by_name.contains_key(&node.name) {
            return Err(format!(
                "Ambiguous duplicate declaration '{}' in local file '{rel}'",
                node.name
            ));
        }
        by_id.insert(node.id.clone(), node.clone());
        by_name.insert(node.name.clone(), node);
    }
    let decl_hashes = merge::hashes(registry, lang, source);
    Ok(LocalFileModel::Code {
        module,
        by_name,
        by_id,
        decl_hashes,
    })
}

fn verify_symbol_spans_in_bounds(
    body: &str,
    spans: Option<&[ket_core::SymbolSpanRef]>,
    node_id: &str,
) -> Result<(), String> {
    if let Some(list) = spans {
        for span in list {
            if span.start > span.end || span.end > body.len() {
                return Err(format!(
                    "Prepared lens op for '{node_id}' contains out-of-bounds symbol span"
                ));
            }
        }
    }
    Ok(())
}

fn ensure_code_declaration_changed(
    trust: &LocalLensLandTrust,
    rel: &str,
    node_id: &str,
    decl_name: &str,
    new_body: &str,
    decl_hashes: Option<&Hashes>,
) -> Result<(), String> {
    let Some(m) = trust.manifest.as_ref() else {
        return Ok(());
    };
    if m.effective_file_nodes(rel).get(node_id) == Some(&digest(new_body)) {
        return Err(format!(
            "Prepared lens op targets unchanged declaration '{decl_name}' (node '{node_id}') in '{rel}'"
        ));
    }
    if let (Some(base_decls), Some(local_decls)) =
        (m.effective_base_declarations(rel), decl_hashes)
    {
        if let Some(base_hash) = base_decls.get(decl_name) {
            if local_decls.get(decl_name) == Some(base_hash) {
                return Err(format!(
                    "Prepared lens op targets unchanged declaration '{decl_name}' (node '{node_id}') in '{rel}'"
                ));
            }
        }
    }
    Ok(())
}

fn verify_asset_content_exact(
    rel: &str,
    body: &str,
    blob_ref: Option<&ket_core::BlobRef>,
    expected_node: &SemanticNode,
    disk_sha512: &str,
    disk_len: u64,
) -> Result<(), String> {
    if let Some(blob) = blob_ref {
        if !body.is_empty() {
            return Err(format!(
                "Prepared lens asset op for '{rel}' has both blob_ref and inline body"
            ));
        }
        if blob.sha512 != disk_sha512 || blob.byte_len != disk_len {
            return Err(format!(
                "Prepared lens blob digest or length for '{rel}' does not match local file contents"
            ));
        }
        return Ok(());
    }
    if expected_node.blob_ref.is_some() {
        return Err(format!(
            "Prepared lens asset op for '{rel}' omitted required blob_ref"
        ));
    }
    if body != expected_node.body {
        return Err(format!(
            "Prepared lens asset body for '{rel}' does not match local file contents on disk"
        ));
    }
    Ok(())
}

fn verify_lens_member_ops_against_local_files(
    ops: &[GraphOp],
    trust: &LocalLensLandTrust,
    work_dir: &Path,
    state: &mut LocalOpVerificationState,
    touched_files: &mut BTreeSet<String>,
) -> Result<(), String> {
    if ops.is_empty() {
        return Err("Prepared lens change-set member has zero operations".into());
    }
    for op in ops {
        match op {
            GraphOp::ResolveSuperposition { .. } => {
                return Err(
                    "Prepared lens land candidate cannot contain ResolveSuperposition operations"
                        .into(),
                );
            }
            GraphOp::SetProjection { node_id, .. } => {
                return Err(format!(
                    "Prepared lens land candidate cannot contain unverifiable SetProjection op on '{node_id}'"
                ));
            }
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_symbol_spans,
                new_blob_ref,
                ..
            } => {
                if !state.seen_node_ops.insert(node_id.clone()) {
                    return Err(format!(
                        "Prepared lens candidate contains duplicate conflicting ops on node '{node_id}'"
                    ));
                }
                let was_moved = state.moved_node_targets.contains_key(node_id);
                let rel = state
                    .moved_node_targets
                    .get(node_id)
                    .or_else(|| trust.manifest_node_to_file.get(node_id))
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "Prepared lens MutateBody targets node '{node_id}' not present in local lens manifest"
                        )
                    })?;
                verify_symbol_spans_in_bounds(new_body, new_symbol_spans.as_deref(), node_id)?;
                match state.file_model(trust, work_dir, &rel)? {
                    LocalFileModel::Deleted => {
                        return Err(format!(
                            "Prepared lens MutateBody targets deleted local file '{rel}' (node '{node_id}')"
                        ));
                    }
                    LocalFileModel::Asset {
                        expected_node,
                        disk_sha512,
                        disk_len,
                    } => {
                        verify_asset_content_exact(
                            &rel,
                            new_body,
                            new_blob_ref.as_ref(),
                            expected_node,
                            disk_sha512,
                            *disk_len,
                        )?;
                        if !was_moved && new_blob_ref.is_none() {
                            if let Some(m) = trust.manifest.as_ref() {
                                if m.effective_file_nodes(&rel).get(node_id)
                                    == Some(&digest(new_body))
                                {
                                    return Err(format!(
                                        "Prepared lens MutateBody targets unchanged asset '{rel}' (node '{node_id}')"
                                    ));
                                }
                            }
                        }
                    }
                    LocalFileModel::Code {
                        by_name,
                        by_id,
                        decl_hashes,
                        ..
                    } => {
                        if new_blob_ref.is_some() {
                            return Err(format!(
                                "Prepared lens MutateBody for code file '{rel}' cannot carry blob_ref"
                            ));
                        }
                        let local_node = if let Some(expected_name) =
                            trust.manifest_node_names.get(node_id)
                        {
                            by_name.get(expected_name).ok_or_else(|| {
                                format!(
                                    "Prepared lens MutateBody targets symbol '{expected_name}' (node '{node_id}') not found in local file '{rel}'"
                                )
                            })?
                        } else {
                            by_id.get(node_id).ok_or_else(|| {
                                format!(
                                    "Cannot verify MutateBody for node '{node_id}' in '{rel}': missing manifest declaration name"
                                )
                            })?
                        };
                        if normalize_newlines(new_body) != normalize_newlines(&local_node.body) {
                            return Err(format!(
                                "Prepared lens MutateBody for '{}' in '{rel}' does not match local file contents on disk",
                                local_node.name
                            ));
                        }
                        if !was_moved {
                            ensure_code_declaration_changed(
                                trust,
                                &rel,
                                node_id,
                                &local_node.name,
                                new_body,
                                decl_hashes.as_ref(),
                            )?;
                        }
                    }
                }
                touched_files.insert(rel);
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_symbol_spans,
                new_blob_ref,
                ..
            } => {
                if !state.seen_node_ops.insert(node_id.clone()) {
                    return Err(format!(
                        "Prepared lens candidate contains duplicate conflicting ops on node '{node_id}'"
                    ));
                }
                let was_moved = state.moved_node_targets.contains_key(node_id);
                let rel = state
                    .moved_node_targets
                    .get(node_id)
                    .or_else(|| trust.manifest_node_to_file.get(node_id))
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "Prepared lens ChangeContract targets node '{node_id}' not present in local lens manifest"
                        )
                    })?;
                if new_blob_ref.is_some() {
                    return Err(format!(
                        "Prepared lens ChangeContract for '{rel}' cannot carry blob_ref"
                    ));
                }
                verify_symbol_spans_in_bounds(new_body, new_symbol_spans.as_deref(), node_id)?;
                match state.file_model(trust, work_dir, &rel)? {
                    LocalFileModel::Code {
                        by_name,
                        by_id,
                        decl_hashes,
                        ..
                    } => {
                        let local_node = if let Some(expected_name) =
                            trust.manifest_node_names.get(node_id)
                        {
                            by_name.get(expected_name).ok_or_else(|| {
                                format!(
                                    "Prepared lens ChangeContract targets symbol '{expected_name}' (node '{node_id}') not found in local file '{rel}'"
                                )
                            })?
                        } else {
                            by_id.get(node_id).ok_or_else(|| {
                                format!(
                                    "Cannot verify ChangeContract for node '{node_id}' in '{rel}': missing manifest declaration name"
                                )
                            })?
                        };
                        if normalize_newlines(new_body) != normalize_newlines(&local_node.body) {
                            return Err(format!(
                                "Prepared lens ChangeContract body for '{}' in '{rel}' does not match local file contents on disk",
                                local_node.name
                            ));
                        }
                        if new_contract.signature != local_node.contract.signature {
                            return Err(format!(
                                "Prepared lens ChangeContract signature for '{}' in '{rel}' disagrees with local declaration",
                                local_node.name
                            ));
                        }
                        if !was_moved {
                            ensure_code_declaration_changed(
                                trust,
                                &rel,
                                node_id,
                                &local_node.name,
                                new_body,
                                decl_hashes.as_ref(),
                            )?;
                        }
                    }
                    LocalFileModel::Deleted | LocalFileModel::Asset { .. } => {
                        return Err(format!(
                            "Prepared lens ChangeContract targets non-code or deleted local file '{rel}'"
                        ));
                    }
                }
                touched_files.insert(rel);
            }
            GraphOp::AddNode { node } => {
                let raw_rel = node.file_path.as_deref().ok_or_else(|| {
                    format!(
                        "Prepared lens AddNode '{}' is missing a local file path",
                        node.id
                    )
                })?;
                ket_core::validate_relative_path(raw_rel)
                    .map_err(|e| format!("Unsafe file path in prepared AddNode '{raw_rel}': {e}"))?;
                let rel = ket_lang::surgical::normalize_rel_path(raw_rel);
                match state.file_model(trust, work_dir, &rel)? {
                    LocalFileModel::Deleted => {
                        return Err(format!(
                            "Prepared lens AddNode '{}' targets deleted local file '{rel}'",
                            node.id
                        ));
                    }
                    LocalFileModel::Asset {
                        expected_node,
                        disk_sha512,
                        disk_len,
                    } => {
                        if node.kind != NodeKind::Asset {
                            return Err(format!(
                                "Prepared lens AddNode '{}' for asset file '{rel}' must have kind Asset",
                                node.id
                            ));
                        }
                        verify_asset_content_exact(
                            &rel,
                            &node.body,
                            node.blob_ref.as_deref(),
                            expected_node,
                            disk_sha512,
                            *disk_len,
                        )?;
                    }
                    LocalFileModel::Code {
                        module,
                        by_name,
                        decl_hashes,
                        ..
                    } => {
                        if node.blob_ref.is_some() {
                            return Err(format!(
                                "Prepared lens AddNode '{}' for code file '{rel}' cannot carry blob_ref",
                                node.id
                            ));
                        }
                        if node.module != *module {
                            return Err(format!(
                                "Prepared lens AddNode '{}' module '{}' disagrees with local file '{rel}' (expected '{module}')",
                                node.id, node.module
                            ));
                        }
                        let local_node = by_name.get(&node.name).ok_or_else(|| {
                            format!(
                                "Prepared lens AddNode '{}' declaration '{}' does not exist in local file '{rel}'",
                                node.id, node.name
                            )
                        })?;
                        if node.kind != local_node.kind
                            || normalize_newlines(&node.body)
                                != normalize_newlines(&local_node.body)
                            || node.contract.signature != local_node.contract.signature
                        {
                            return Err(format!(
                                "Prepared lens AddNode '{}' for '{}' in '{rel}' disagrees with extracted local declaration",
                                node.id, node.name
                            ));
                        }
                        if let Some(m) = trust.manifest.as_ref() {
                            let existed_in_base = m
                                .base_node_names
                                .get(&rel)
                                .is_some_and(|names| names.values().any(|n| n == &node.name));
                            if existed_in_base {
                                if let (Some(base_decls), Some(local_decls)) =
                                    (m.effective_base_declarations(&rel), decl_hashes.as_ref())
                                {
                                    if base_decls.contains_key(&node.name)
                                        && base_decls.get(&node.name)
                                            == local_decls.get(&node.name)
                                    {
                                        return Err(format!(
                                            "Prepared lens AddNode '{}' duplicates unchanged base declaration '{}' in '{rel}'",
                                            node.id, node.name
                                        ));
                                    }
                                } else {
                                    return Err(format!(
                                        "Prepared lens AddNode '{}' duplicates existing base declaration '{}' in '{rel}'",
                                        node.id, node.name
                                    ));
                                }
                            }
                        }
                    }
                }
                touched_files.insert(rel);
            }
            GraphOp::RemoveNode { node_id } => {
                if !state.seen_node_ops.insert(node_id.clone()) {
                    return Err(format!(
                        "Prepared lens candidate contains duplicate conflicting ops on node '{node_id}'"
                    ));
                }
                let rel = trust
                    .manifest_node_to_file
                    .get(node_id)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "Prepared lens RemoveNode targets node '{node_id}' not present in local lens manifest"
                        )
                    })?;
                match state.file_model(trust, work_dir, &rel)? {
                    LocalFileModel::Deleted => {}
                    LocalFileModel::Asset { .. } => {
                        return Err(format!(
                            "Prepared lens RemoveNode targets asset '{rel}' (node '{node_id}') that still exists on disk"
                        ));
                    }
                    LocalFileModel::Code { by_name, by_id, .. } => {
                        let expected_name =
                            trust.manifest_node_names.get(node_id).ok_or_else(|| {
                                format!(
                                    "Cannot verify RemoveNode for '{node_id}' in '{rel}': missing manifest declaration name"
                                )
                            })?;
                        if by_id.contains_key(node_id) || by_name.contains_key(expected_name) {
                            return Err(format!(
                                "Prepared lens RemoveNode targets declaration '{expected_name}' (node '{node_id}') that still exists in local file '{rel}'"
                            ));
                        }
                    }
                }
                touched_files.insert(rel);
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
                target_file_path,
            } => {
                let src_rel = trust
                    .manifest_node_to_file
                    .get(node_id)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "Prepared lens MoveNode targets node '{node_id}' not present in local lens manifest"
                        )
                    })?;
                let raw_dst = target_file_path.as_deref().ok_or_else(|| {
                    format!(
                        "Prepared lens MoveNode for '{node_id}' is missing targetFilePath"
                    )
                })?;
                ket_core::validate_relative_path(raw_dst).map_err(|e| {
                    format!("Unsafe targetFilePath in prepared MoveNode '{raw_dst}': {e}")
                })?;
                let dst_rel = ket_lang::surgical::normalize_rel_path(raw_dst);
                if dst_rel == src_rel {
                    return Err(format!(
                        "Prepared lens MoveNode for '{node_id}' must move to a different file"
                    ));
                }
                match state.file_model(trust, work_dir, &src_rel)? {
                    LocalFileModel::Deleted => {}
                    LocalFileModel::Asset { .. } => {
                        return Err(format!(
                            "Prepared lens MoveNode source asset '{src_rel}' still exists on disk"
                        ));
                    }
                    LocalFileModel::Code { by_name, by_id, .. } => {
                        let expected_name =
                            trust.manifest_node_names.get(node_id).ok_or_else(|| {
                                format!(
                                    "Cannot verify MoveNode for '{node_id}' from '{src_rel}': missing manifest declaration name"
                                )
                            })?;
                        if by_id.contains_key(node_id) || by_name.contains_key(expected_name) {
                            return Err(format!(
                                "Prepared lens MoveNode source declaration '{expected_name}' still exists in '{src_rel}'"
                            ));
                        }
                    }
                }
                match state.file_model(trust, work_dir, &dst_rel)? {
                    LocalFileModel::Deleted => {
                        return Err(format!(
                            "Prepared lens MoveNode target file '{dst_rel}' does not exist on disk"
                        ));
                    }
                    LocalFileModel::Asset { .. } => {
                        if target_module != "__assets__" {
                            return Err(format!(
                                "Prepared lens MoveNode asset target module '{target_module}' must be '__assets__'"
                            ));
                        }
                    }
                    LocalFileModel::Code {
                        module, by_name, ..
                    } => {
                        let expected_name =
                            trust.manifest_node_names.get(node_id).ok_or_else(|| {
                                format!(
                                    "Cannot verify MoveNode target for '{node_id}' in '{dst_rel}': missing manifest declaration name"
                                )
                            })?;
                        if target_module != module || !by_name.contains_key(expected_name) {
                            return Err(format!(
                                "Prepared lens MoveNode target '{dst_rel}' does not contain moved declaration '{expected_name}' in module '{target_module}'"
                            ));
                        }
                    }
                }
                state
                    .moved_node_targets
                    .insert(node_id.clone(), dst_rel.clone());
                touched_files.insert(src_rel);
                touched_files.insert(dst_rel);
            }
            GraphOp::RenameSymbol { node_id, new_name } => {
                let dst_rel = state
                    .moved_node_targets
                    .get(node_id)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "Prepared lens RenameSymbol on '{node_id}' without verified MoveNode cannot be verified"
                        )
                    })?;
                match state.file_model(trust, work_dir, &dst_rel)? {
                    LocalFileModel::Asset { expected_node, .. } => {
                        if new_name != &expected_node.name {
                            return Err(format!(
                                "Prepared lens RenameSymbol '{new_name}' disagrees with moved asset '{}'",
                                expected_node.name
                            ));
                        }
                    }
                    LocalFileModel::Deleted | LocalFileModel::Code { .. } => {
                        return Err(format!(
                            "Prepared lens RenameSymbol on non-asset node '{node_id}' cannot be verified"
                        ));
                    }
                }
                touched_files.insert(dst_rel);
            }
        }
    }
    Ok(())
}

fn load_trusted_local_file_bytes(
    trust: &LocalLensLandTrust,
    work_dir: &Path,
    rel: &str,
) -> Result<Vec<u8>, String> {
    if let Some(bytes) = trust.local_file_bytes.get(rel) {
        return Ok(bytes.clone());
    }
    if trust.manifest.is_some() {
        return Err(format!(
            "Prepared lens op targets local file '{rel}' that does not exist on disk"
        ));
    }
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    fs::read(&path).map_err(|e| format!("Cannot read local file {}: {e}", path.display()))
}

fn verify_prepared_paths_against_local_trust(
    prepared: &DaemonLandPrepareResponse,
    trust: &LocalLensLandTrust,
) -> Result<(), String> {
    if trust.manifest.is_none() {
        return Ok(());
    }
    for rel in &prepared.processed {
        if !trust.local_changed_paths.contains_key(rel) {
            return Err(format!(
                "Service/daemon prepared response lists unmodified file '{rel}' in processed"
            ));
        }
    }
    for (rel, hash) in &prepared.submitted {
        match trust.local_changed_paths.get(rel) {
            Some(Some(expected_hash)) if expected_hash == hash => {}
            _ => {
                return Err(format!(
                    "Service/daemon prepared response submitted hash for '{rel}' disagrees with local disk"
                ));
            }
        }
    }
    for (rel, hash) in &prepared.accepted {
        match trust.local_changed_paths.get(rel) {
            Some(Some(expected_hash)) if expected_hash == hash => {}
            _ => {
                return Err(format!(
                    "Service/daemon prepared response accepted hash for '{rel}' disagrees with local disk"
                ));
            }
        }
    }
    Ok(())
}

/// Verify a service/daemon `pre_reconciled_change_set` before local reconciliation (`#391`).
///
/// Cryptographically validates the committed `.ket/log.jsonl` entry (read-only, zero
/// workspace opens) against [`LocalLensLandTrust`] and `signer_key`.
pub fn verify_pre_reconciled_lens_change_set(
    pre_cs: &crate::workspace::PublishedChangeSetReport,
    prepared: &DaemonLandPrepareResponse,
    trust: &LocalLensLandTrust,
    work_dir: &Path,
    signer_key: &ActorKeyPair,
) -> Result<(), String> {
    if !trust.format_activation_active {
        return Err(
            "Refusing pre_reconciled_change_set: local store does not have active v2 change-set format"
                .into(),
        );
    }
    if !trust.allow_pre_reconciled {
        return Err(
            "Refusing pre_reconciled_change_set for a freshly generated operationId".into(),
        );
    }
    if prepared.operation_id.as_deref() != Some(trust.expected_operation_id.as_str()) {
        return Err(
            "Service/daemon pre_reconciled_change_set operationId disagrees with local request"
                .into(),
        );
    }
    if prepared.correlation != trust.expected_correlation {
        return Err(
            "Service/daemon pre_reconciled_change_set correlation disagrees with local request"
                .into(),
        );
    }
    if pre_cs.member_patch_ids.is_empty()
        || !pre_cs
            .change_set_id
            .starts_with(ket_crypto::change_set::CHANGE_SET_ID_PREFIX)
        || pre_cs.change_set_id.len() != ket_crypto::change_set::CHANGE_SET_ID_PREFIX.len() + 128
    {
        return Err("Service/daemon pre_reconciled_change_set has invalid changeSetId or empty members".into());
    }
    verify_prepared_paths_against_local_trust(prepared, trust)?;

    let log_path = trust.store_root.join(".ket").join("log.jsonl");
    let raw = fs::read_to_string(&log_path).map_err(|e| {
        format!(
            "Cannot read local audit log {} to verify pre_reconciled_change_set: {e}",
            log_path.display()
        )
    })?;
    let mut matched_v2: Option<ket_crypto::change_set::LogEntryV2> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(entry) = ket_crypto::change_set::parse_audit_log_line(trimmed.as_bytes()) else {
            continue;
        };
        if let ket_crypto::change_set::AuditLogEntry::V2(v2) = entry {
            if v2.envelope.change_set_id == pre_cs.change_set_id {
                matched_v2 = Some(v2);
                break;
            }
        }
    }
    let Some(v2) = matched_v2 else {
        return Err(format!(
            "Refusing spoofed pre_reconciled_change_set '{}': not found in local .ket/log.jsonl",
            pre_cs.change_set_id
        ));
    };
    if v2.index != pre_cs.log_index {
        return Err(
            "Refusing pre_reconciled_change_set: log index disagrees with local .ket/log.jsonl"
                .into(),
        );
    }
    if v2.entry_hash != pre_cs.entry_hash {
        return Err(
            "Refusing pre_reconciled_change_set: entry hash disagrees with local .ket/log.jsonl"
                .into(),
        );
    }
    let header = &v2.envelope.header;
    let actual_member_ids: Vec<PatchId> = v2.members.iter().map(|m| m.patch_id.clone()).collect();
    if header.repository != trust.expected_repository
        || header.author != trust.expected_actor
        || header.principal.as_ref() != Some(&trust.expected_principal)
        || header.intent != trust.expected_intent
        || header.goal_id != trust.expected_correlation.goal_id
        || header.metadata != trust.expected_header_metadata
        || header.authorization_context.target_track != trust.expected_track
        || header.authorization_context.solve_mode != "immediate"
        || header.authorization_context.cert_id
            != trust.cert.as_ref().map(|c| c.cert_id.clone())
        || actual_member_ids != pre_cs.member_patch_ids
    {
        return Err(
            "Refusing pre_reconciled_change_set: committed change set does not match requested operation, correlation, track, repository, or principal"
                .into(),
        );
    }
    let mut local_keys = ket_crypto::KeyRegistry::default();
    local_keys.register_public_key(&signer_key.actor_id, &signer_key.public_key_b64);
    let signed = ket_crypto::change_set::SignedChangeSet {
        envelope: v2.envelope,
        members: v2.members,
    };
    ket_crypto::change_set::verify_atomic_change_set_crypto(
        &signed,
        &trust.expected_repository,
        &local_keys,
        trust.cert.as_ref(),
        &BTreeMap::new(),
        true,
        None,
    )
    .map_err(|e| {
        format!("Refusing pre_reconciled_change_set: ML-DSA-87 verification failed: {e}")
    })?;
    let mut op_state = LocalOpVerificationState::new();
    let mut touched = BTreeSet::new();
    for member in &signed.members {
        verify_lens_member_ops_against_local_files(
            &member.mutates,
            trust,
            work_dir,
            &mut op_state,
            &mut touched,
        )?;
    }
    for rel in &prepared.processed {
        if !touched.contains(rel) {
            return Err(format!(
                "Refusing pre_reconciled_change_set: processed file '{rel}' is not covered by committed change set"
            ));
        }
    }
    Ok(())
}

/// Verify a prepared lens change-set candidate against [`LocalLensLandTrust`] and sign it (`#391`).
///
/// Independently validates repository/epoch, track, source/manifest edits, frontier,
/// correlation, operation ID, constraints, metadata, and principal before ML-DSA-87 signing.
pub fn verify_and_sign_prepared_lens_change_set(
    cs_cand: &ket_crypto::change_set::PreparedChangeSetCandidate,
    prepared: &DaemonLandPrepareResponse,
    trust: &LocalLensLandTrust,
    work_dir: &Path,
    signer_key: &ActorKeyPair,
) -> Result<
    (
        ket_crypto::change_set::SignedChangeSet,
        ket_crypto::change_set::CandidateContentBinding,
    ),
    String,
> {
    if !trust.format_activation_active {
        return Err(
            "Refusing to sign ket-change-set-v1 candidate: local store does not have active v2 format activation"
                .into(),
        );
    }
    if prepared.operation_id.as_deref() != Some(trust.expected_operation_id.as_str()) {
        return Err(
            "Prepared lens response operationId disagrees with locally requested operationId"
                .into(),
        );
    }
    if prepared.correlation != trust.expected_correlation {
        return Err(
            "Prepared lens response correlation disagrees with locally requested correlation"
                .into(),
        );
    }
    if cs_cand.repository != trust.expected_repository {
        return Err(
            "Prepared lens change set repository disagrees with locally trusted store identity"
                .into(),
        );
    }
    if cs_cand.candidate_binding.author != trust.expected_actor {
        return Err(
            "Prepared lens change set author disagrees with locally resolved actor".into(),
        );
    }
    if cs_cand.intent != trust.expected_intent {
        return Err("Prepared lens change set intent disagrees with requested message".into());
    }
    if cs_cand.goal_id != trust.expected_correlation.goal_id {
        return Err(
            "Prepared lens change set goalId disagrees with locally requested goalId".into(),
        );
    }
    if cs_cand.metadata != trust.expected_header_metadata {
        return Err(
            "Prepared lens change set metadata or operationId disagrees with locally requested values"
                .into(),
        );
    }
    let Some(cand_frontier_ord) = frontier_ordinal(&cs_cand.base_frontier) else {
        return Err(format!(
            "Prepared lens change set has invalid baseFrontier '{}'",
            cs_cand.base_frontier
        ));
    };
    let frontier_ok = if let Some(ref m) = trust.manifest {
        if trust.allowed_base_frontiers.contains(&cs_cand.base_frontier) {
            true
        } else if !trust.has_modified_tracked_file && trust.has_new_untracked_file {
            let min_ord = frontier_ordinal(&m.base_frontier).unwrap_or(0);
            let live_ord = frontier_ordinal(&prepared.live_frontier).unwrap_or(min_ord);
            let matches_live = cs_cand.base_frontier == prepared.live_frontier;
            cand_frontier_ord >= min_ord && cand_frontier_ord <= live_ord && matches_live
        } else {
            false
        }
    } else {
        cand_frontier_ord <= trust.local_live_frontier_ordinal
            || cs_cand.base_frontier == prepared.live_frontier
    };
    if !frontier_ok {
        return Err(format!(
            "Prepared lens change set baseFrontier '{}' disagrees with local lens manifest frontier",
            cs_cand.base_frontier
        ));
    }

    let expected_cert_id = trust.cert.as_ref().map(|c| c.cert_id.as_str());
    let expected_cert_digest = trust.cert.as_ref().map(ket_crypto::cert_digest_sha256);
    if cs_cand.authorization_context.target_track != trust.expected_track
        || cs_cand.authorization_context.solve_mode != "immediate"
        || cs_cand.authorization_context.cert_id.as_deref() != expected_cert_id
        || cs_cand.authorization_context.cert_digest_sha256 != expected_cert_digest
        || cs_cand
            .authorization_context
            .policy_context_digest_sha512
            .is_some()
    {
        return Err(
            "Prepared lens change set authorizationContext disagrees with locally trusted track, solveMode, or certificate"
                .into(),
        );
    }
    let expected_constraints =
        ket_crypto::change_set::ApplicationConstraints::atomic_default(trust.expected_requires_cosign);
    if cs_cand.application_constraints != expected_constraints {
        return Err(
            "Prepared lens change set applicationConstraints disagree with local repository policy"
                .into(),
        );
    }
    if cs_cand.members.is_empty() || cs_cand.members.len() != prepared.batches.len() {
        return Err(
            "Prepared lens change set member count disagrees with prepared batches".into(),
        );
    }
    verify_prepared_paths_against_local_trust(prepared, trust)?;

    let mut unmatched_batches: Vec<bool> = vec![false; prepared.batches.len()];
    let mut op_state = LocalOpVerificationState::new();
    let mut touched_files = BTreeSet::new();
    let mut intended = Vec::with_capacity(cs_cand.members.len());
    for member in &cs_cand.members {
        let matched_idx = prepared.batches.iter().enumerate().find_map(|(i, b)| {
            (!unmatched_batches[i]
                && member.mutates == b.ops
                && member.assumes == b.assumes
                && member.read_deps == b.read_deps)
                .then_some(i)
        });
        let Some(idx) = matched_idx else {
            return Err(
                "Prepared lens change-set member diverged from prepared lens batches".into(),
            );
        };
        unmatched_batches[idx] = true;
        if member.author != trust.expected_actor
            || member.intent != trust.expected_intent
            || member.goal_id != trust.expected_correlation.goal_id
            || member.metadata != trust.expected_correlation.metadata
            || member.principal.as_ref() != Some(&trust.expected_principal)
            || member.base_frontier != cs_cand.base_frontier
            || member.co_signed
            || !member.witnesses.is_empty()
            || !member.removed_witnesses.is_empty()
        {
            return Err(
                "Prepared lens change-set member identity, correlation, frontier, or witness fields failed local verification"
                    .into(),
            );
        }
        verify_lens_member_ops_against_local_files(
            &member.mutates,
            trust,
            work_dir,
            &mut op_state,
            &mut touched_files,
        )?;
        intended.push(ket_crypto::change_set::IntendedMemberOperation {
            author: trust.expected_actor.clone(),
            principal: Some(trust.expected_principal.clone()),
            intent: trust.expected_intent.clone(),
            goal_id: trust.expected_correlation.goal_id.clone(),
            parents: member.parents.clone(),
            assumes: member.assumes.clone(),
            mutates: member.mutates.clone(),
            witnesses: Vec::new(),
            read_deps: member.read_deps.clone(),
            removed_witnesses: Vec::new(),
            co_signed: false,
            metadata: trust.expected_correlation.metadata.clone(),
        });
    }
    for rel in &prepared.processed {
        if !touched_files.contains(rel) {
            return Err(format!(
                "Prepared lens response claims processed file '{rel}' not covered by verified change-set members"
            ));
        }
    }
    for rel in prepared.accepted.keys().chain(prepared.submitted.keys()) {
        if !touched_files.contains(rel) {
            return Err(format!(
                "Prepared lens response claims accepted/submitted file '{rel}' not covered by verified change-set members"
            ));
        }
    }

    cs_cand
        .review_and_sign_with_key(
            signer_key,
            trust.cert.as_ref(),
            &trust.expected_repository,
            &trust.expected_track,
            &intended,
            commit_now_secs(),
        )
        .map_err(|e| format!("Local change-set verification/signing failed: {e}"))
}

/// Reconcile a local lens directory from a snapshotted committed graph without holding `.ket/lock`.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_lens_land_snapshot(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    frontier: &str,
    revision: String,
    source_dir: &Path,
    store_root: &Path,
    req: &DaemonLandReconcileRequest,
) -> Result<DaemonLandReconcileResponse, String> {
    let manifest = LocalLensManifest::load(&req.work_dir)?;
    manifest.validate_bindings(&req.work_dir, &[source_dir, store_root])?;
    reconcile_after_land_snapshot(
        registry,
        graph,
        frontier,
        &req.work_dir,
        &manifest,
        &req.processed,
        &req.accepted,
        &req.landed_nodes,
    )?;
    if req.clear_reads {
        clear_lens_reads(&req.work_dir)?;
    }
    Ok(DaemonLandReconcileResponse {
        frontier: frontier.to_owned(),
        revision,
    })
}

/// Reconcile a local lens directory against the daemon's current committed graph after landing.
pub fn reconcile_lens_land(
    server: &KetWorkspaceServer,
    req: &DaemonLandReconcileRequest,
) -> Result<DaemonLandReconcileResponse, String> {
    let frontier = server.repo.frontier_id();
    let revision = server.revision_id()?;
    reconcile_lens_land_snapshot(
        &server.registry,
        &server.repo.graph,
        &frontier,
        revision,
        &server.source_dir,
        &server.store_root,
        req,
    )
}

pub fn land_human_lens(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
) -> Result<(Vec<String>, Vec<String>, FrontierId), String> {
    let report = land_human_lens_with_transport(
        work_dir,
        server,
        actor_id,
        intent,
        None,
        &LensLandOptions::default(),
    )?;
    if report.ok {
        Ok((report.landed_patches, report.files, report.frontier))
    } else {
        Err(report.format_human())
    }
}

/// Land local lens edits directly into `server` and return the structured [`LensLandReport`].
pub fn land_human_lens_detailed(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
) -> Result<LensLandReport, String> {
    land_human_lens_with_transport(
        work_dir,
        server,
        actor_id,
        intent,
        None,
        &LensLandOptions::default(),
    )
}

/// Optional signing, certificate, narrative goal, idempotency, and retry overrides
/// for lens landing.
#[derive(Debug, Clone, Default)]
pub struct LensLandOptions {
    pub goal_id: Option<String>,
    pub session_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub signer: Option<ActorKeyPair>,
    pub cert: Option<ShortLivedCert>,
    pub operation_id: Option<String>,
    pub retry_policy: Option<CommitRetryPolicy>,
    pub target_track: Option<String>,
    pub fresh: bool,
    pub diagnostic_options: ket_core::DiagnosticOptions,
}

struct PlannedLensCandidate {
    manifest: LocalLensManifest,
    correlation: ket_core::PatchCorrelation,
    frontier_graphs: BTreeMap<FrontierId, SemanticGraph>,
    planning_graph: SemanticGraph,
    live_frontier: FrontierId,
    current: bool,
    processed: Vec<String>,
    accepted: Hashes,
    submitted: Hashes,
    edits_ops: Vec<GraphOp>,
    edits_assumes: Vec<Assumption>,
    batches: Vec<PlannedBatch>,
}

#[allow(clippy::too_many_arguments)]
fn plan_lens_candidate_from_snapshot(
    work_dir: &Path,
    source_dir: &Path,
    store_root: &Path,
    registry: &LanguageRegistry,
    live_graph: &SemanticGraph,
    live_frontier: &str,
    has_test_runners: bool,
    v2_active: bool,
    correlation_overrides: ket_core::PatchCorrelation,
    frontier_graphs: BTreeMap<FrontierId, SemanticGraph>,
    chunk_store: Option<&ChunkStore>,
    reads_log: Option<&LensReadsLog>,
    manifest: LocalLensManifest,
    changed_paths: &BTreeMap<String, Option<String>>,
) -> Result<PlannedLensCandidate, String> {
    manifest.validate_bindings(work_dir, &[source_dir, store_root])?;
    if manifest.metadata.contains_key("privateRevision") {
        return Err("Use ket private-lens checkpoint or integrate for private work".into());
    }
    let correlation = manifest.patch_correlation(correlation_overrides)?;
    let mut planning_graph = frontier_graphs
        .get(&manifest.base_frontier)
        .cloned()
        .unwrap_or_else(|| live_graph.clone());
    for (node_id, pb) in &manifest.preserved_node_bases {
        if let Some(pb_node) = frontier_graphs
            .get(&pb.base_frontier)
            .and_then(|g| g.get_node(node_id))
        {
            planning_graph.upsert_node(pb_node.clone());
        }
    }
    let codecs = StorageCodecRegistry::default();
    let mut edits = Vec::new();
    let mut processed = Vec::new();
    let mut accepted = Hashes::new();
    let mut submitted = Hashes::new();
    let live_frontier = live_frontier.to_owned();
    let current = manifest.base_frontier == live_frontier;
    for (rel, file_hash) in changed_paths {
        let edit = plan_lens_path_streaming(
            registry,
            &planning_graph,
            live_graph,
            &manifest,
            work_dir,
            rel,
            file_hash.is_some(),
            chunk_store,
            &codecs,
        )?;
        if !edit.ops.is_empty() {
            if let Some(hash) = file_hash {
                submitted.insert(rel.clone(), hash.clone());
            }
            if current && !manifest.has_preserved_for(rel) {
                if let Some(hash) = file_hash {
                    accepted.insert(rel.clone(), hash.clone());
                }
            }
            processed.push(rel.clone());
            edits.push(edit);
        }
    }
    detect_moves(&mut edits, &planning_graph);
    let edits_ops: Vec<GraphOp> = edits.iter().flat_map(|e| e.ops.iter().cloned()).collect();
    let edits_assumes: Vec<Assumption> =
        edits.iter().flat_map(|e| e.assumes.iter().cloned()).collect();
    let combine_clean = !v2_active
        && (has_test_runners
            || processed.iter().any(|path| {
                path.ends_with(".ket-derived") || super::super::deps::ecosystem(path).is_some()
            }));
    let batches = build_planned_batches(
        work_dir,
        edits,
        &manifest,
        &frontier_graphs,
        &planning_graph,
        live_graph,
        &live_frontier,
        reads_log,
        combine_clean,
    )?;
    Ok(PlannedLensCandidate {
        manifest,
        correlation,
        frontier_graphs,
        planning_graph,
        live_frontier,
        current,
        processed,
        accepted,
        submitted,
        edits_ops,
        edits_assumes,
        batches,
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_lens_candidate(
    work_dir: &Path,
    server: &KetWorkspaceServer,
    correlation_overrides: ket_core::PatchCorrelation,
    frontier_graphs: BTreeMap<FrontierId, SemanticGraph>,
    chunk_store: Option<&ChunkStore>,
    reads_log: Option<&LensReadsLog>,
    manifest: LocalLensManifest,
    changed_paths: &BTreeMap<String, Option<String>>,
) -> Result<PlannedLensCandidate, String> {
    plan_lens_candidate_from_snapshot(
        work_dir,
        &server.source_dir,
        &server.store_root,
        &server.registry,
        &server.repo.graph,
        &server.repo.frontier_id(),
        server.tests.has_configured_runners(),
        server.change_set_publication_active(),
        correlation_overrides,
        frontier_graphs,
        chunk_store,
        reads_log,
        manifest,
        changed_paths,
    )
}

fn empty_verification_result() -> VerificationResult {
    VerificationResult {
        ok: true,
        type_errors: Vec::new(),
        witness_results: Vec::new(),
        timings: VerificationTimings::default(),
        sandbox: None,
    }
}

fn merge_verification_result(acc: &mut VerificationResult, next: VerificationResult) {
    acc.ok = acc.ok && next.ok;
    for err in next.type_errors {
        if !acc.type_errors.contains(&err) {
            acc.type_errors.push(err);
        }
    }
    for wr in next.witness_results {
        if let Some(existing) = acc
            .witness_results
            .iter_mut()
            .find(|e| e.witness_id == wr.witness_id)
        {
            *existing = wr;
        } else {
            acc.witness_results.push(wr);
        }
    }
    acc.timings.projection_ms += next.timings.projection_ms;
    acc.timings.typecheck_ms += next.timings.typecheck_ms;
    acc.timings.witnesses_ms += next.timings.witnesses_ms;
    acc.timings.total_ms += next.timings.total_ms;
    acc.timings.cache_hits = acc.timings.cache_hits.saturating_add(next.timings.cache_hits);
    acc.timings.cache_misses = acc
        .timings
        .cache_misses
        .saturating_add(next.timings.cache_misses);
    acc.timings.evidence.merge(next.timings.evidence);
    if let Some(rb) = next.timings.runner_breakdown {
        match acc.timings.runner_breakdown {
            Some(ref mut existing) => existing.merge(&rb),
            None => acc.timings.runner_breakdown = Some(rb),
        }
    }
    if next.sandbox.is_some() {
        acc.sandbox = next.sandbox;
    }
}

fn load_key_pair_file(path: &Path) -> Result<ActorKeyPair, String> {
    let raw = fs::read(path).map_err(|e| format!("Read key file {}: {e}", path.display()))?;
    let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
    if key.private_key_b64.is_none() {
        return Err(format!(
            "Key file {} does not contain a private ML-DSA-87 signing key",
            path.display()
        ));
    }
    Ok(key)
}

fn load_cert_file(path: &Path) -> Result<ShortLivedCert, String> {
    let raw = fs::read(path).map_err(|e| format!("Read cert file {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("Invalid cert file {}: {e}", path.display()))
}

fn resolve_land_signer(
    server: &KetWorkspaceServer,
    manifest: &LocalLensManifest,
    actor_id: &str,
    options: &LensLandOptions,
) -> Result<(Option<ActorKeyPair>, Option<ShortLivedCert>), String> {
    if let Some(ref explicit_signer) = options.signer {
        if explicit_signer.actor_id != actor_id {
            return Err(format!(
                "Signing key belongs to '{}', not '{actor_id}'",
                explicit_signer.actor_id
            ));
        }
        if explicit_signer.private_key_b64.is_none() {
            return Err(format!(
                "Signing key for '{actor_id}' does not contain a private key"
            ));
        }
        Ok((Some(explicit_signer.clone()), options.cert.clone()))
    } else if server.keys.has_private_key(actor_id) {
        Ok((None, options.cert.clone()))
    } else if std::env::var_os("KET_SIGNING_KEY").is_none() && manifest.key_file.is_some() {
        let key_path = manifest.key_file.as_ref().unwrap();
        let loaded_key = load_key_pair_file(key_path)?;
        if loaded_key.actor_id != actor_id {
            return Err(format!(
                "Lens keyFile belongs to '{}', not '{actor_id}'",
                loaded_key.actor_id
            ));
        }
        let loaded_cert = match (&options.cert, &manifest.cert_file) {
            (Some(c), _) => Some(c.clone()),
            (None, Some(cf)) => Some(load_cert_file(cf)?),
            (None, None) => None,
        };
        Ok((Some(loaded_key), loaded_cert))
    } else {
        let local = server.local_signer()?;
        if local.actor_id != actor_id {
            return Err(format!(
                "Local signing key belongs to '{}', not '{actor_id}'",
                local.actor_id
            ));
        }
        Ok((Some(local), options.cert.clone()))
    }
}

fn plan_lens_snapshot_locked(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    manifest: &LocalLensManifest,
    reads_log: Option<&LensReadsLog>,
    changed_paths: &BTreeMap<String, Option<String>>,
) -> Result<PlannedLensCandidate, String> {
    let mut referenced_frontiers = manifest.referenced_base_frontiers();
    if let Some(reads) = reads_log {
        for entry in &reads.entries {
            referenced_frontiers.insert(entry.base_frontier.clone());
        }
    }
    let mut frontier_graphs: BTreeMap<FrontierId, SemanticGraph> = BTreeMap::new();
    for fid in referenced_frontiers {
        if let Some(graph) = server.ensure_frontier_snapshot(&fid)? {
            frontier_graphs.insert(fid, graph);
        }
    }
    plan_lens_candidate(
        work_dir,
        server,
        ket_core::PatchCorrelation::default(),
        frontier_graphs,
        Some(server.object_store.chunk_store()),
        reads_log,
        manifest.clone(),
        changed_paths,
    )
}

/// Land local lens edits directly against `.ket/` or through a [`crate::engine::WorkspaceSubmissionTransport`].
///
/// Supports optional `goalId`, client signing key, short-lived certificate,
/// idempotent `operationId`, and bounded retry policy.
/// Obeys the global lock hierarchy (`Level 1 .ket-lens/lock` -> `Level 2 transport submission lock` ->
/// `Level 3 .ket/lock`). In standalone mode (`transport.is_none()`), plans against a consistent
/// snapshot under a brief `.ket/lock`, holds an upload lease for any staged binary chunks,
/// runs expensive verification completely outside `.ket/lock`, then rechecks snapshot,
/// frontier, assumptions, and authority under `.ket/lock` with bounded contention retries.
pub fn land_human_lens_with_transport(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
    transport: Option<&dyn crate::engine::WorkspaceSubmissionTransport>,
    options: &LensLandOptions,
) -> Result<LensLandReport, String> {
    let diag_opts = options.diagnostic_options;
    let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
    let base_frontier_before = diag_opts
        .wants_explain()
        .then(|| server.repo.frontier_id());
    let landed_len_before = if diag_opts.wants_explain() {
        server.repo.landed_patches.len()
    } else {
        0
    };
    let mut report = land_human_lens_with_transport_inner(
        work_dir,
        server,
        actor_id,
        intent,
        transport,
        options,
    )?;
    if let Some(start) = diag_start {
        let total_ms = start.elapsed().as_secs_f64() * 1000.0;
        let base_graph = base_frontier_before
            .as_deref()
            .and_then(|f| server.repo.frontier_snapshots.get(f))
            .unwrap_or(&server.repo.graph);
        let patches: Vec<CausalPatch> = if server.repo.landed_patches.len() > landed_len_before {
            server.repo.landed_patches[landed_len_before..].to_vec()
        } else {
            Vec::new()
        };
        let selected_witnesses = if patches.is_empty() {
            Vec::new()
        } else {
            server
                .repo
                .select_witnesses_for_patches(&server.repo.graph, &patches)
        };
        let actor_policy = Some(server.diagnostic_policy_for_actor(actor_id, options.cert.as_ref()));
        let target_track = options
            .target_track
            .clone()
            .unwrap_or_else(|| server.default_landing_track());
        let redaction = server.redaction_snapshot();
        super::super::explain::attach_lens_land_diagnostics(
            &mut report,
            diag_opts,
            if transport.is_some() {
                "active_daemon"
            } else {
                "standalone"
            },
            total_ms,
            &server.repo,
            base_graph,
            &server.repo.graph,
            &patches,
            &selected_witnesses,
            None,
            options.fresh,
            actor_policy.as_ref(),
            Some(actor_id),
            Some(&target_track),
            &redaction,
        );
    }
    Ok(report)
}

fn land_human_lens_with_transport_inner(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
    transport: Option<&dyn crate::engine::WorkspaceSubmissionTransport>,
    options: &LensLandOptions,
) -> Result<LensLandReport, String> {
    let retry_policy = options
        .retry_policy
        .unwrap_or_else(|| server.commit_retry_policy());

    let _lens_lock = LensLock::acquire_with_timeout(work_dir, retry_policy.lock_timeout())?;
    let manifest = LocalLensManifest::load(work_dir)?;
    manifest.validate_bindings(work_dir, &[&server.source_dir, &server.store_root])?;
    if manifest.metadata.contains_key("privateRevision") {
        return Err("Use ket private-lens checkpoint or integrate for private work".into());
    }
    let correlation = manifest.patch_correlation(ket_core::PatchCorrelation {
        goal_id: options.goal_id.clone(),
        session_id: options.session_id.clone(),
        metadata: options.metadata.clone(),
    })?;
    let changed_paths = manifest.changed_paths(work_dir)?;
    let reads_log = load_lens_reads(work_dir)?;
    let input_fingerprint = compute_lens_submission_fingerprint(
        actor_id,
        &manifest.base_frontier,
        intent,
        correlation.goal_id.as_deref(),
        correlation.session_id.as_deref(),
        &changed_paths,
    );

    let existing_pending = load_pending_lens_submission(work_dir)?;
    let operation_id = if let Some(ref explicit) = options.operation_id {
        validate_operation_id(explicit)?;
        explicit.clone()
    } else if let Some(ref prev) = existing_pending {
        if prev.actor_id == actor_id
            && prev.base_frontier == manifest.base_frontier
            && prev.input_fingerprint == input_fingerprint
        {
            prev.operation_id.clone()
        } else {
            generate_operation_id("lensop")?
        }
    } else {
        generate_operation_id("lensop")?
    };

    if transport.is_none() {
        server.ensure_legacy_tentative_resolved_before_land()?;
    }

    let _submission = if let Some(lock_name) =
        transport.and_then(crate::engine::WorkspaceSubmissionTransport::submission_lock_name)
    {
        let lock_path = server.store_root.join(".ket").join(lock_name);
        Some(ket_crypto::persistence::WorkspaceLock::acquire_file(
            &lock_path,
            retry_policy.lock_timeout(),
        )?)
    } else {
        None
    };

    let mut initial_frontier: Option<FrontierId> = None;
    let mut latest_frontier: Option<FrontierId> = None;
    let max_attempts = if transport.is_some() {
        1
    } else {
        retry_policy.max_attempts()
    };

    for attempt in 0..max_attempts {
        let mut lock = server.lock_current()?;
        initial_frontier.get_or_insert_with(|| server.repo.frontier_id());

        let mut plan = plan_lens_snapshot_locked(
            work_dir,
            server,
            &manifest,
            reads_log.as_ref(),
            &changed_paths,
        )?;
        let mut submitted_patches = Vec::new();
        let total_batches = plan.batches.len();
        let fingerprint = |ws: &KetWorkspaceServer, patches: &[CausalPatch]| {
            ws.candidate_fingerprint(
                manifest.base_frontier.clone(),
                plan.live_frontier.clone(),
                options.target_track.clone().unwrap_or_else(|| ws.default_landing_track()),
                actor_id.to_owned(),
                &ws.repo.graph,
                patches,
                options.fresh,
            ).ok()
        };

        if total_batches == 0 {
            let frontier = server.repo.frontier_id();
            let should_reconcile = !plan.current || manifest.has_preserved_bases();
            let snap = should_reconcile
                .then(|| (std::sync::Arc::clone(&server.registry), server.repo.graph.clone()));
            drop(lock);
            if let Some((registry, graph)) = snap {
                reconcile_after_land_snapshot(
                    &registry,
                    &graph,
                    &frontier,
                    work_dir,
                    &manifest,
                    &plan.processed,
                    &plan.accepted,
                    &BTreeSet::new(),
                )?;
            }
            clear_pending_lens_submission(work_dir)?;
            return Ok(LensLandReport {
                candidate: fingerprint(server, &[]),
                correlation,
                ok: true,
                status: LensLandStatus::Landed,
                partial: false,
                frontier,
                change_set_id: None,
                member_patch_ids: Vec::new(),
                finality: BTreeMap::new(),
                landed_patches: Vec::new(),
                files: plan.processed,
                outcomes: Vec::new(),
                operation_id: Some(operation_id),
                reconciled: false,
                attempts: attempt + 1,
                contention: None,
                superpositions: Vec::new(),
                causal_conflicts: Vec::new(),
                structural_conflicts: Vec::new(),
                verification_failures: Vec::new(),
                evidence: None,
                explanation: None,
                diagnostics: None,
            });
        }

        let (chunk_hashes, manifest_hashes) =
            collect_batch_blob_lease_hashes(&plan.batches, server.object_store.chunk_store());
        let upload_lease = if !chunk_hashes.is_empty() || !manifest_hashes.is_empty() {
            let (_, guard) = crate::gc::acquire_upload_lease(
                &server.store_root,
                &format!("lens-land:{actor_id}:{operation_id}"),
                crate::gc::DEFAULT_UPLOAD_LEASE_TTL_SECS,
                BTreeSet::new(),
                chunk_hashes,
                manifest_hashes,
                None,
            )?;
            Some(guard)
        } else {
            None
        };

        if attempt == 0 {
            let pending_batches: Vec<PendingLensBatch> = plan
                .batches
                .iter()
                .enumerate()
                .map(|(idx, batch)| PendingLensBatch {
                    batch_index: idx,
                    operation_id: batch_operation_id(&operation_id, idx, total_batches),
                    patch_id: None,
                    patch_digest_sha512: None,
                    node_ids: batch
                        .ops
                        .iter()
                        .map(|op| op.target_node_id().to_owned())
                        .collect(),
                })
                .collect();
            save_pending_lens_submission(
                work_dir,
                &PendingLensSubmission {
                    operation_id: operation_id.clone(),
                    actor_id: actor_id.to_owned(),
                    base_frontier: manifest.base_frontier.clone(),
                    input_fingerprint: input_fingerprint.clone(),
                    created_at_unix: commit_now_secs(),
                    batches: pending_batches,
                },
            )?;
        }

        let (signer, cert) = resolve_land_signer(server, &manifest, actor_id, options)?;
        if transport.is_none() && server.change_set_publication_active() {
            let signing_key = signer
                .as_ref()
                .or_else(|| server.keys.get(actor_id))
                .ok_or_else(|| format!("Unknown actor {actor_id}: actor is not registered"))?
                .clone();
            if signing_key.private_key_b64.is_none() {
                return Err(format!(
                    "Actor {actor_id} is registered public-key-only and requires a signed change set"
                ));
            }
            let target_track = options
                .target_track
                .clone()
                .unwrap_or_else(|| server.default_landing_track());
            let (cs_candidate, member_patches, order, cs_base_frontier) =
                build_lens_change_set_candidate_from_batches(
                    server,
                    actor_id,
                    intent,
                    &correlation,
                    &operation_id,
                    &target_track,
                    cert.as_ref(),
                    &plan.live_frontier,
                    &plan.batches,
                )?;
            let repo_binding = server.repository_binding().map_err(|e| e.to_string())?;
            let intended: Vec<ket_crypto::change_set::IntendedMemberOperation> = member_patches
                .iter()
                .map(ket_crypto::change_set::IntendedMemberOperation::from_causal_patch)
                .collect();
            let (signed_cs, binding) = cs_candidate
                .review_and_sign_with_key(
                    &signing_key,
                    cert.as_ref(),
                    &repo_binding,
                    &target_track,
                    &intended,
                    commit_now_secs(),
                )
                .map_err(|e| e.to_string())?;
            let all_landed_nodes: BTreeSet<NodeId> = plan
                .batches
                .iter()
                .flat_map(|b| b.ops.iter().map(|op| op.target_node_id().to_owned()))
                .collect();
            let mut all_read_dep_only = BTreeSet::new();
            let mut all_static_assumed = BTreeSet::new();
            for b in &plan.batches {
                all_read_dep_only.extend(b.read_dep_only_nodes.iter().cloned());
                all_static_assumed.extend(b.static_assumed_nodes.iter().cloned());
            }
            let cs_base_graph = plan
                .frontier_graphs
                .get(&cs_base_frontier)
                .or(Some(&plan.planning_graph));
            let candidate_fp = fingerprint(server, &member_patches);
            let _ = order;
            drop(lock);

            let empty_cosig_certs = BTreeMap::new();
            let mut pub_opts =
                crate::workspace::ChangeSetPublicationOptions::new(&empty_cosig_certs);
            pub_opts.verify.expected_target_track = Some(&target_track);
            pub_opts.verify.expected_base_frontier = Some(&cs_base_frontier);
            pub_opts.verify.author_cert = cert.as_ref();
            pub_opts.verify.expected_candidate_binding = Some(&binding);
            pub_opts.retry_policy = retry_policy;
            pub_opts.bypass_verification_cache = options.fresh;
            pub_opts.require_can_land_lens = true;

            let pub_outcome = server
                .land_signed_change_set_for_publication(&signed_cs, &pub_opts)
                .map_err(|e| e.to_string())?;

            match pub_outcome {
                crate::workspace::ChangeSetPublicationOutcome::Landed {
                    report,
                    finality,
                    evidence,
                    ..
                } => {
                    let needs_reconcile = !report.member_patch_ids.is_empty()
                        || !plan.current
                        || manifest.has_preserved_bases();
                    let snap = needs_reconcile.then(|| {
                        (
                            std::sync::Arc::clone(&server.registry),
                            server.repo.graph.clone(),
                        )
                    });
                    drop(upload_lease);
                    if let Some((registry, graph)) = snap {
                        reconcile_after_land_snapshot(
                            &registry,
                            &graph,
                            &report.frontier,
                            work_dir,
                            &manifest,
                            &plan.processed,
                            &plan.accepted,
                            &all_landed_nodes,
                        )?;
                    }
                    if !report.member_patch_ids.is_empty() {
                        clear_lens_reads(work_dir)?;
                    }
                    clear_pending_lens_submission(work_dir)?;
                    let outcomes: Vec<LensPatchOutcome> = report
                        .member_patch_ids
                        .iter()
                        .map(|pid| LensPatchOutcome::Landed {
                            patch_id: pid.clone(),
                            frontier: report.frontier.clone(),
                        })
                        .collect();
                    return Ok(LensLandReport {
                        candidate: candidate_fp,
                        correlation,
                        ok: true,
                        status: LensLandStatus::Landed,
                        partial: false,
                        frontier: report.frontier,
                        change_set_id: Some(report.change_set_id),
                        member_patch_ids: report.member_patch_ids.clone(),
                        finality,
                        landed_patches: report.member_patch_ids,
                        files: plan.processed,
                        outcomes,
                        operation_id: Some(operation_id),
                        reconciled: report.deduplicated,
                        attempts: report.attempts,
                        contention: None,
                        superpositions: Vec::new(),
                        causal_conflicts: Vec::new(),
                        structural_conflicts: Vec::new(),
                        verification_failures: Vec::new(),
                        evidence,
                        explanation: None,
                        diagnostics: None,
                    });
                }
                crate::workspace::ChangeSetPublicationOutcome::Superposition {
                    change_set_id,
                    member_patch_ids,
                    frontier,
                    superpositions,
                    deduplicated,
                    ..
                } => {
                    drop(upload_lease);
                    clear_pending_lens_submission(work_dir)?;
                    let sup_details: Vec<SuperpositionDetail> = superpositions
                        .iter()
                        .map(SuperpositionDetail::from_node)
                        .collect();
                    let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
                    let mut outcome = LensPatchOutcome::Superposition {
                        patch_id: primary_pid,
                        frontier: frontier.clone(),
                        superpositions: sup_details.clone(),
                    };
                    if member_patch_ids.len() == 1 {
                        if let Some((mut req_val, code)) =
                            server.clean_resolution(&mut outcome, actor_id, &correlation)
                        {
                            if let Some(ref c) = cert {
                                req_val["cert"] = serde_json::json!(c);
                            }
                            let clean_resp = prepare_clean_resolution(
                                server,
                                &DaemonCleanResolutionRequest {
                                    outcome: outcome.clone(),
                                    actor_id: actor_id.to_owned(),
                                    correlation: correlation.clone(),
                                    cert: cert.clone(),
                                },
                            )?;
                            if let Some(cand) = clean_resp.candidate {
                                if let Some((signed_req, resolved_pid)) =
                                    verify_and_sign_clean_resolution(&cand, &signing_key)?
                                {
                                    let resolved = server.call_tool("ket_resolve", &signed_req)?;
                                    if resolved["ok"] == true {
                                        let next_frontier = resolved["frontier"]
                                            .as_str()
                                            .map_or_else(|| server.repo.frontier_id(), str::to_owned);
                                        let resolved_cs_id = resolved["changeSetId"]
                                            .as_str()
                                            .map(str::to_owned);
                                        let mut resolved_finality = BTreeMap::new();
                                        if let Some(rec) = server.finality.records.get(&resolved_pid) {
                                            resolved_finality.insert(resolved_pid.clone(), rec.clone());
                                        }
                                        if let Some(path) = cand.merged_path {
                                            if let Some(hash) = plan.submitted.remove(&path) {
                                                plan.accepted.insert(path, hash);
                                            }
                                        }
                                        reconcile_after_land_snapshot(
                                            &server.registry,
                                            &server.repo.graph,
                                            &next_frontier,
                                            work_dir,
                                            &manifest,
                                            &plan.processed,
                                            &plan.accepted,
                                            &all_landed_nodes,
                                        )?;
                                        clear_lens_reads(work_dir)?;
                                        let _ = code;
                                        return Ok(LensLandReport {
                                            candidate: candidate_fp,
                                            correlation,
                                            ok: true,
                                            status: LensLandStatus::Landed,
                                            partial: false,
                                            frontier: next_frontier.clone(),
                                            change_set_id: resolved_cs_id,
                                            member_patch_ids: vec![resolved_pid.clone()],
                                            finality: resolved_finality,
                                            landed_patches: vec![resolved_pid.clone()],
                                            files: plan.processed,
                                            outcomes: vec![LensPatchOutcome::Landed {
                                                patch_id: resolved_pid,
                                                frontier: next_frontier,
                                            }],
                                            operation_id: Some(operation_id),
                                            reconciled: deduplicated,
                                            attempts: attempt + 1,
                                            contention: None,
                                            superpositions: Vec::new(),
                                            causal_conflicts: Vec::new(),
                                            structural_conflicts: Vec::new(),
                                            verification_failures: Vec::new(),
                                            evidence: None,
                                            explanation: None,
                                            diagnostics: None,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    return Ok(LensLandReport {
                        candidate: candidate_fp,
                        correlation,
                        ok: false,
                        status: LensLandStatus::Superposition,
                        partial: false,
                        frontier,
                        change_set_id: Some(change_set_id),
                        member_patch_ids,
                        finality: BTreeMap::new(),
                        landed_patches: Vec::new(),
                        files: plan.processed,
                        outcomes: vec![outcome],
                        operation_id: Some(operation_id),
                        reconciled: deduplicated,
                        attempts: attempt + 1,
                        contention: None,
                        superpositions: sup_details,
                        causal_conflicts: Vec::new(),
                        structural_conflicts: Vec::new(),
                        verification_failures: Vec::new(),
                        evidence: None,
                        explanation: None,
                        diagnostics: None,
                    });
                }
                crate::workspace::ChangeSetPublicationOutcome::CausalConflict {
                    change_set_id,
                    member_patch_ids,
                    frontier,
                    causal_conflicts: raw_cc,
                    ..
                } => {
                    drop(upload_lease);
                    clear_pending_lens_submission(work_dir)?;
                    let mut details: Vec<CausalConflictDetail> = raw_cc
                        .iter()
                        .map(|c| CausalConflictDetail::from_conflict_with_base(c, &server.repo.graph, cs_base_graph))
                        .collect();
                    enrich_causal_conflicts(
                        &mut details,
                        &all_read_dep_only,
                        &all_static_assumed,
                        cs_base_graph,
                    );
                    let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
                    return Ok(LensLandReport {
                        candidate: candidate_fp,
                        correlation,
                        ok: false,
                        status: LensLandStatus::CausalConflict,
                        partial: false,
                        frontier: frontier.clone(),
                        change_set_id: Some(change_set_id),
                        member_patch_ids,
                        finality: BTreeMap::new(),
                        landed_patches: Vec::new(),
                        files: plan.processed,
                        outcomes: vec![LensPatchOutcome::CausalConflict {
                            patch_id: primary_pid,
                            frontier,
                            causal_conflicts: details.clone(),
                        }],
                        operation_id: Some(operation_id),
                        reconciled: false,
                        attempts: attempt + 1,
                        contention: None,
                        superpositions: Vec::new(),
                        causal_conflicts: details,
                        structural_conflicts: Vec::new(),
                        verification_failures: Vec::new(),
                        evidence: None,
                        explanation: None,
                        diagnostics: None,
                    });
                }
                crate::workspace::ChangeSetPublicationOutcome::StructuralConflict {
                    change_set_id,
                    member_patch_ids,
                    frontier,
                    structural_conflicts: raw_sc,
                    ..
                } => {
                    drop(upload_lease);
                    clear_pending_lens_submission(work_dir)?;
                    let details: Vec<StructuralConflictDetail> = raw_sc
                        .iter()
                        .map(|c| StructuralConflictDetail::from_conflict(c, &server.repo.graph))
                        .collect();
                    let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
                    return Ok(LensLandReport {
                        candidate: candidate_fp,
                        correlation,
                        ok: false,
                        status: LensLandStatus::StructuralConflict,
                        partial: false,
                        frontier: frontier.clone(),
                        change_set_id: Some(change_set_id),
                        member_patch_ids,
                        finality: BTreeMap::new(),
                        landed_patches: Vec::new(),
                        files: plan.processed,
                        outcomes: vec![LensPatchOutcome::StructuralConflict {
                            patch_id: primary_pid,
                            frontier,
                            structural_conflicts: details.clone(),
                        }],
                        operation_id: Some(operation_id),
                        reconciled: false,
                        attempts: attempt + 1,
                        contention: None,
                        superpositions: Vec::new(),
                        causal_conflicts: Vec::new(),
                        structural_conflicts: details,
                        verification_failures: Vec::new(),
                        evidence: None,
                        explanation: None,
                        diagnostics: None,
                    });
                }
                crate::workspace::ChangeSetPublicationOutcome::VerificationFailed {
                    change_set_id,
                    member_patch_ids,
                    frontier,
                    verification,
                    is_deps_changed,
                    ..
                } => {
                    drop(upload_lease);
                    clear_pending_lens_submission(work_dir)?;
                    let vf = VerificationFailureDetail::from_result(&verification);
                    let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
                    return Ok(LensLandReport {
                        candidate: candidate_fp,
                        correlation,
                        ok: false,
                        status: if is_deps_changed {
                            LensLandStatus::DepsChanged
                        } else {
                            LensLandStatus::VerificationFailed
                        },
                        partial: false,
                        frontier: frontier.clone(),
                        change_set_id: Some(change_set_id),
                        member_patch_ids,
                        finality: BTreeMap::new(),
                        landed_patches: Vec::new(),
                        files: plan.processed,
                        outcomes: vec![LensPatchOutcome::VerificationFailed {
                            patch_id: primary_pid,
                            frontier,
                            type_errors: vf.type_errors.clone(),
                            witness_results: vf.witness_results.clone(),
                            detail: vf.detail.clone(),
                        }],
                        operation_id: Some(operation_id),
                        reconciled: false,
                        attempts: attempt + 1,
                        contention: None,
                        superpositions: Vec::new(),
                        causal_conflicts: Vec::new(),
                        structural_conflicts: Vec::new(),
                        verification_failures: vec![vf],
                        evidence: None,
                        explanation: None,
                        diagnostics: None,
                    });
                }
                crate::workspace::ChangeSetPublicationOutcome::Cancelled { reason, .. } => {
                    drop(upload_lease);
                    return Err(reason);
                }
                crate::workspace::ChangeSetPublicationOutcome::Contention {
                    change_set_id,
                    member_patch_ids,
                    contention,
                    ..
                } => {
                    drop(upload_lease);
                    clear_pending_lens_submission(work_dir)?;
                    return Ok(LensLandReport {
                        candidate: None,
                        correlation,
                        ok: false,
                        status: LensLandStatus::Contention,
                        partial: false,
                        frontier: contention.latest_frontier.clone(),
                        change_set_id: Some(change_set_id),
                        member_patch_ids,
                        finality: BTreeMap::new(),
                        landed_patches: Vec::new(),
                        files: plan.processed,
                        outcomes: Vec::new(),
                        operation_id: Some(operation_id),
                        reconciled: false,
                        attempts: contention.attempts,
                        contention: Some(contention),
                        superpositions: Vec::new(),
                        causal_conflicts: Vec::new(),
                        structural_conflicts: Vec::new(),
                        verification_failures: Vec::new(),
                        evidence: None,
                        explanation: None,
                        diagnostics: None,
                    });
                }
                crate::workspace::ChangeSetPublicationOutcome::Queued { .. } => {
                    drop(upload_lease);
                    return Err("Unexpected queued outcome for immediate lens landing".into());
                }
            }
        }
        let mut landed = Vec::new();
        let mut landed_nodes = BTreeSet::new();
        let mut outcomes = Vec::new();
        let mut superpositions_by_node: BTreeMap<NodeId, SuperpositionDetail> = BTreeMap::new();
        let mut causal_conflicts = Vec::new();
        let mut structural_conflicts = Vec::new();
        let mut verification_failures = Vec::new();
        let mut unresolved_status: Option<LensLandStatus> = None;
        let mut reconciled_any = false;
        let mut retry_needed = false;
        let mut combined_evidence = ket_core::VerificationEvidenceSummary::default();

        for (batch_idx, batch) in plan.batches.into_iter().enumerate() {
            let parent = batch
                .base_frontier
                .unwrap_or_else(|| server.repo.frontier_id());
            let batch_base_graph = plan
                .frontier_graphs
                .get(&parent)
                .or(Some(&plan.planning_graph));
            let batch_node_ids: Vec<NodeId> = batch
                .ops
                .iter()
                .map(|op| op.target_node_id().to_owned())
                .collect();
            let read_dep_only_nodes = batch.read_dep_only_nodes;
            let static_assumed_nodes = batch.static_assumed_nodes;
            let batch_op_id = batch_operation_id(&operation_id, batch_idx, total_batches);
            let mut batch_correlation = correlation.clone();
            attach_operation_id_metadata(&mut batch_correlation.metadata, &batch_op_id)?;

            let mut patch = server.lens_patch_for_track(
                actor_id,
                intent,
                batch_correlation.clone(),
                parent,
                batch.assumes,
                batch.ops,
                batch.read_deps,
                options.target_track.as_deref(),
            )?;
            submitted_patches.push(patch.clone());
            let semantic_digest = semantic_patch_payload_digest(&patch)?;

            let pre_reconcile = match server.inspect_submission_locked(
                actor_id,
                &batch_op_id,
                None,
                Some(&semantic_digest),
            )? {
                SubmissionState::Committed {
                    patch_id, frontier, ..
                } => Some(Ok((LensPatchOutcome::Landed { patch_id, frontier }, None))),
                SubmissionState::Superposition {
                    patch_id,
                    node_id,
                    frontier,
                } => {
                    let sups = server
                        .repo
                        .active_superpositions
                        .iter()
                        .filter(|s| s.node_id == node_id)
                        .map(SuperpositionDetail::from_node)
                        .collect();
                    Some(Ok((
                        LensPatchOutcome::Superposition {
                            patch_id,
                            frontier,
                            superpositions: sups,
                        },
                        None,
                    )))
                }
                SubmissionState::Conflict { reason, .. } => {
                    Some(Err(format!("operation_id_conflict: {reason}")))
                }
                SubmissionState::Queued { .. }
                | SubmissionState::Quarantined { .. }
                | SubmissionState::NotFound { .. } => None,
            };

            let result = if let Some(reconciled_res) = pre_reconcile {
                if reconciled_res.is_ok() {
                    reconciled_any = true;
                }
                reconciled_res
            } else if let Some(client) = transport {
                let signing_key = signer
                    .as_ref()
                    .ok_or("A local signing key is required for transport landing")?;
                ket_crypto::sign_patch(&mut patch, signing_key)?;
                drop(lock);
                let res = client
                    .land_signed_patch_with_evidence(&patch, cert.as_ref(), options.fresh)
                    .map(|sub| (sub.outcome, sub.evidence.filter(|ev| !ev.is_empty())));
                lock = server.lock_current()?;
                res
            } else {
                let signing_key = signer
                    .as_ref()
                    .or_else(|| server.keys.get(actor_id))
                    .ok_or_else(|| format!("Unknown actor {actor_id}: actor is not registered"))?;
                if signing_key.private_key_b64.is_none() {
                    return Err(format!(
                        "Actor {actor_id} is registered public-key-only and requires a signed patch"
                    ));
                }
                ket_crypto::sign_patch(&mut patch, signing_key)?;

                let mut already_committed = false;
                let mut saved_disk_rev = None;
                let job = server.prepare_speculative_lens_locked_with_options(
                    &patch,
                    cert.as_ref(),
                    options.fresh,
                );
                let submitted = if let Some(job) = job {
                    drop(lock);
                    let preverified = job.execute();
                    if ket_lang::is_cancelled() {
                        return Err("Command cancelled by signal".into());
                    }

                    lock = server.lock_current()?;

                    match server.inspect_submission_locked(
                        actor_id,
                        &batch_op_id,
                        None,
                        Some(&semantic_digest),
                    )? {
                        SubmissionState::Committed {
                            patch_id, frontier, ..
                        } => {
                            reconciled_any = true;
                            already_committed = true;
                            Ok((LensPatchOutcome::Landed { patch_id, frontier }, None))
                        }
                        SubmissionState::Superposition {
                            patch_id,
                            node_id,
                            frontier,
                        } => {
                            reconciled_any = true;
                            already_committed = true;
                            let sups = server
                                .repo
                                .active_superpositions
                                .iter()
                                .filter(|s| s.node_id == node_id)
                                .map(SuperpositionDetail::from_node)
                                .collect();
                            Ok((
                                LensPatchOutcome::Superposition {
                                    patch_id,
                                    frontier,
                                    superpositions: sups,
                                },
                                None,
                            ))
                        }
                        SubmissionState::Conflict { reason, .. } => {
                            Err(format!("operation_id_conflict: {reason}"))
                        }
                        SubmissionState::Queued { .. }
                        | SubmissionState::Quarantined { .. }
                        | SubmissionState::NotFound { .. } => {
                            if !server.matches_preverified(&preverified) {
                                latest_frontier = Some(server.repo.frontier_id());
                                retry_needed = true;
                                break;
                            }
                            saved_disk_rev = server.disk_revision.get();
                            server.disk_revision.set(None);
                            server.with_preverified_results(preverified.results, |ws| {
                                ws.submit_lens_patch_with_evidence(
                                    patch,
                                    cert.as_ref(),
                                    options.fresh,
                                )
                            })
                        }
                    }
                } else {
                    if ket_lang::is_cancelled() {
                        return Err("Command cancelled by signal".into());
                    }
                    saved_disk_rev = server.disk_revision.get();
                    server.disk_revision.set(None);
                    server.submit_lens_patch_with_evidence(patch, cert.as_ref(), options.fresh)
                };
                let should_persist = !already_committed
                    && matches!(
                        &submitted,
                        Ok((outcome, _)) if !matches!(
                            outcome,
                            LensPatchOutcome::NoOp { .. }
                                | LensPatchOutcome::VerificationFailed { .. }
                                | LensPatchOutcome::CausalConflict { .. }
                                | LensPatchOutcome::StructuralConflict { .. }
                        )
                    );
                if should_persist {
                    let job = server.reconcile(false)?;
                    server.persist_metadata()?;
                    server.persist_checkpoint()?;
                    if job.is_some() {
                        drop(lock);
                        server.run_decisions(job)?;
                        lock = server.lock_current()?;
                    }
                } else if !already_committed {
                    if let (Some(rev), Ok(_)) = (saved_disk_rev, &submitted) {
                        server.disk_revision.set(Some(rev));
                    }
                    server.clear_staged_webhooks();
                    if matches!(&submitted, Ok((LensPatchOutcome::VerificationFailed { .. }, _))) {
                        server.persist_metadata()?;
                    }
                }
                submitted
            };
            match result {
                Ok((mut outcome, batch_evidence)) => {
                    if let Some(ev) = batch_evidence {
                        combined_evidence.merge(ev);
                    }
                    if let Some((mut request, code)) =
                        server.clean_resolution(&mut outcome, actor_id, &correlation)
                    {
                        if let Some(key) = signer
                            .as_ref()
                            .or_else(|| server.keys.get(actor_id))
                            .cloned()
                        {
                            if let Some(cert) = &cert {
                                request["cert"] = serde_json::json!(cert);
                            }
                            let merged_path = request["nodeId"]
                                .as_str()
                                .and_then(|id| server.repo.graph.get_node(id))
                                .and_then(|n| n.file_path.as_deref().map(str::to_owned));
                            drop(lock);
                            let resolved =
                                server.submit_clean_resolution(transport, &key, request, &code);
                            lock = server.lock_current()?;
                            if let Some(patch_id) = resolved? {
                                if let Some(path) = merged_path {
                                    if let Some(hash) = plan.submitted.remove(&path) {
                                        plan.accepted.insert(path, hash);
                                    }
                                }
                                if let LensPatchOutcome::Superposition { patch_id, .. } = &outcome {
                                    landed.push(patch_id.clone());
                                }
                                outcome = LensPatchOutcome::Landed {
                                    patch_id,
                                    frontier: server.repo.frontier_id(),
                                };
                            }
                        }
                    }
                    if let LensPatchOutcome::CausalConflict {
                        causal_conflicts: ref mut cc,
                        ..
                    } = outcome
                    {
                        enrich_causal_conflicts(
                            cc,
                            &read_dep_only_nodes,
                            &static_assumed_nodes,
                            batch_base_graph,
                        );
                    }
                    match &outcome {
                        LensPatchOutcome::NoOp { .. } => {}
                        LensPatchOutcome::Landed { patch_id, .. } => {
                            landed.push(patch_id.clone());
                            landed_nodes.extend(batch_node_ids);
                        }
                        LensPatchOutcome::Superposition { superpositions, .. } => {
                            unresolved_status.get_or_insert(LensLandStatus::Superposition);
                            for sup in superpositions {
                                superpositions_by_node.insert(sup.node_id.clone(), sup.clone());
                            }
                        }
                        LensPatchOutcome::CausalConflict {
                            causal_conflicts: cc,
                            ..
                        } => {
                            unresolved_status.get_or_insert(LensLandStatus::CausalConflict);
                            causal_conflicts.extend(cc.iter().cloned());
                        }
                        LensPatchOutcome::StructuralConflict {
                            structural_conflicts: sc,
                            ..
                        } => {
                            if !matches!(
                                unresolved_status,
                                Some(
                                    LensLandStatus::StructuralConflict
                                        | LensLandStatus::CausalConflict
                                        | LensLandStatus::Superposition
                                )
                            ) {
                                unresolved_status = Some(LensLandStatus::StructuralConflict);
                            }
                            structural_conflicts.extend(sc.iter().cloned());
                        }
                        LensPatchOutcome::VerificationFailed {
                            type_errors,
                            witness_results,
                            detail,
                            ..
                        } => {
                            unresolved_status.get_or_insert_with(|| {
                                if super::super::deps::diagnostic(type_errors).is_some() {
                                    LensLandStatus::DepsChanged
                                } else {
                                    LensLandStatus::VerificationFailed
                                }
                            });
                            verification_failures.push(VerificationFailureDetail {
                                type_errors: type_errors.clone(),
                                witness_results: witness_results.clone(),
                                detail: detail.clone(),
                            });
                        }
                    }
                    outcomes.push(outcome);
                }
                Err(err) => {
                    let snap = (!landed.is_empty()).then(|| {
                        (
                            std::sync::Arc::clone(&server.registry),
                            server.repo.graph.clone(),
                            server.repo.frontier_id(),
                        )
                    });
                    drop(lock);
                    drop(upload_lease);
                    if let Some((registry, graph, frontier)) = snap {
                        reconcile_after_land_snapshot(
                            &registry,
                            &graph,
                            &frontier,
                            work_dir,
                            &manifest,
                            &plan.processed,
                            &Hashes::new(),
                            &landed_nodes,
                        )?;
                    }
                    clear_pending_lens_submission(work_dir)?;
                    return Err(err);
                }
            }
        }

        if retry_needed {
            let partial_snap = (attempt + 1 >= max_attempts && !landed.is_empty()).then(|| {
                (
                    std::sync::Arc::clone(&server.registry),
                    server.repo.graph.clone(),
                    server.repo.frontier_id(),
                )
            });
            drop(lock);
            drop(upload_lease);
            if attempt + 1 < max_attempts {
                retry_policy.sleep_backoff(attempt);
                continue;
            }
            if let Some((registry, graph, frontier)) = partial_snap {
                reconcile_after_land_snapshot(
                    &registry,
                    &graph,
                    &frontier,
                    work_dir,
                    &manifest,
                    &plan.processed,
                    &Hashes::new(),
                    &landed_nodes,
                )?;
            }
            clear_pending_lens_submission(work_dir)?;
            let final_frontier = latest_frontier.unwrap_or_else(|| server.repo.frontier_id());
            let contention = CommitContention {
                attempts: attempt + 1,
                retries_exhausted: retry_policy.max_retries,
                initial_frontier: initial_frontier.unwrap_or_else(|| final_frontier.clone()),
                latest_frontier: final_frontier.clone(),
                reason: "Concurrent workspace updates invalidated pre-verified lens snapshot before commit".to_owned(),
            };
            return Ok(LensLandReport {
                candidate: None,
                correlation,
                ok: false,
                status: LensLandStatus::Contention,
                partial: !landed.is_empty(),
                frontier: final_frontier,
                change_set_id: None,
                member_patch_ids: Vec::new(),
                finality: BTreeMap::new(),
                landed_patches: landed,
                files: plan.processed,
                outcomes,
                operation_id: Some(operation_id),
                reconciled: reconciled_any,
                attempts: attempt + 1,
                contention: Some(contention),
                superpositions: superpositions_by_node.into_values().collect(),
                causal_conflicts,
                structural_conflicts,
                verification_failures,
                evidence: (!combined_evidence.is_empty()).then_some(combined_evidence),
                explanation: None,
                diagnostics: None,
            });
        }

        let frontier = server.repo.frontier_id();
        let ok = unresolved_status.is_none();
        let needs_reconcile = if ok {
            !landed.is_empty() || !plan.current || manifest.has_preserved_bases()
        } else {
            !landed.is_empty()
        };
        let snap = needs_reconcile
            .then(|| (std::sync::Arc::clone(&server.registry), server.repo.graph.clone()));
        drop(lock);
        drop(upload_lease);

        if let Some((registry, graph)) = snap {
            let empty_hashes = Hashes::new();
            let accepted_ref = if ok { &plan.accepted } else { &empty_hashes };
            reconcile_after_land_snapshot(
                &registry,
                &graph,
                &frontier,
                work_dir,
                &manifest,
                &plan.processed,
                accepted_ref,
                &landed_nodes,
            )?;
        }
        if ok && !landed.is_empty() {
            clear_lens_reads(work_dir)?;
        }
        clear_pending_lens_submission(work_dir)?;

        let candidate = fingerprint(server, &submitted_patches);
        return Ok(LensLandReport {
            candidate,
            correlation,
            ok,
            status: unresolved_status.unwrap_or(LensLandStatus::Landed),
            partial: !ok && !landed.is_empty(),
            frontier,
            change_set_id: None,
            member_patch_ids: Vec::new(),
            finality: BTreeMap::new(),
            landed_patches: landed,
            files: plan.processed,
            outcomes,
            operation_id: Some(operation_id),
            reconciled: reconciled_any,
            attempts: attempt + 1,
            contention: None,
            superpositions: superpositions_by_node.into_values().collect(),
            causal_conflicts,
            structural_conflicts,
            verification_failures,
            evidence: (!combined_evidence.is_empty()).then_some(combined_evidence),
            explanation: None,
            diagnostics: None,
        });
    }

    unreachable!("max_attempts is always >= 1")
}

/// Prepared lens dry-run check ready for detached execution.
///
/// Either resolved immediately under the brief snapshot lock (for example, an actor/policy
/// preflight denial) or ready to execute file ingestion, candidate planning, dry-solve,
/// and verification completely outside `.ket/lock` and workspace mutexes.
#[derive(Debug)]
pub enum PreparedLensDryCheck {
    Immediate(Box<LensCheckReport>),
    NeedsVerification(Box<DetachedLensDryCheckJob>),
}

/// Immutable, revision-consistent lens dry-check job that runs completely outside
/// `.ket/lock` and workspace mutexes.
pub struct DetachedLensDryCheckJob {
    inner: DetachedLensDryCheckKind,
}

impl std::fmt::Debug for DetachedLensDryCheckJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            DetachedLensDryCheckKind::NoManifest(job) => f
                .debug_struct("DetachedLensDryCheckJob::NoManifest")
                .field("work_dir", &job.work_dir)
                .field("frontier", &job.frontier)
                .field("against_frontier", &job.against_frontier)
                .finish_non_exhaustive(),
            DetachedLensDryCheckKind::Lens(job) => f
                .debug_struct("DetachedLensDryCheckJob::Lens")
                .field("work_dir", &job.work_dir)
                .field("live_frontier", &job.live_frontier)
                .field("against_frontier", &job.against_frontier)
                .finish_non_exhaustive(),
        }
    }
}

enum DetachedLensDryCheckKind {
    NoManifest(Box<DetachedNoManifestCheckJob>),
    Lens(Box<DetachedManifestLensCheckJob>),
}

struct DetachedNoManifestCheckJob {
    work_dir: PathBuf,
    against_frontier: bool,
    fresh: bool,
    frontier: FrontierId,
    registry: std::sync::Arc<LanguageRegistry>,
    repo: ket_core::KetRepo,
    verifier: DetachedVerifier,
    active_superpositions: Vec<SuperpositionDetail>,
    active_causal_conflicts: Vec<CausalConflictDetail>,
    log_integrity_error: Option<String>,
    diagnostic_options: ket_core::DiagnosticOptions,
    target_track: String,
    effective_actor: Option<String>,
    actor_policy: Option<ket_crypto::CapabilityPolicy>,
}

struct DetachedManifestLensCheckJob {
    work_dir: PathBuf,
    source_dir: PathBuf,
    store_root: PathBuf,
    workspace_id: String,
    patch_counter: usize,
    human_actors: BTreeSet<String>,
    has_test_runners: bool,
    v2_active: bool,
    against_frontier: bool,
    fresh: bool,
    diagnostic_options: ket_core::DiagnosticOptions,
    actor_policy: Option<ket_crypto::CapabilityPolicy>,
    target_track: String,
    live_frontier: FrontierId,
    working_base: Option<FrontierId>,
    drift: Option<LensDriftReport>,
    manifest: LocalLensManifest,
    reads_log: Option<LensReadsLog>,
    changed_paths: BTreeMap<String, Option<String>>,
    correlation_overrides: ket_core::PatchCorrelation,
    effective_actor: Option<String>,
    effective_cert: Option<ShortLivedCert>,
    preflight: Option<DetachedLensPreflight>,
    frontier_graphs: BTreeMap<FrontierId, SemanticGraph>,
    registry: std::sync::Arc<LanguageRegistry>,
    live_graph: SemanticGraph,
    dry_repo: ket_core::KetRepo,
    full_repo_for_local_fallback: Option<ket_core::KetRepo>,
    verifier: DetachedVerifier,
    active_superpositions: Vec<SuperpositionDetail>,
    active_causal_conflicts: Vec<CausalConflictDetail>,
    log_integrity_error: Option<String>,
}

struct PreloadedLensInputs {
    manifest: LocalLensManifest,
    reads_log: Option<LensReadsLog>,
    changed_paths: BTreeMap<String, Option<String>>,
    effective_actor: Option<String>,
    effective_cert: Option<ShortLivedCert>,
    referenced_frontiers: BTreeSet<FrontierId>,
}

enum PreloadedLensCheckInputs {
    NoManifest,
    Lens(Box<PreloadedLensInputs>),
}

fn preload_lens_check_inputs(
    work_dir: &Path,
    options: &LensCheckOptions,
) -> Result<PreloadedLensCheckInputs, String> {
    let manifest_path = work_dir.join(".ket-lens/manifest.json");
    let has_manifest = manifest_path.try_exists().map_err(|e| e.to_string())?;
    if !has_manifest {
        return Ok(PreloadedLensCheckInputs::NoManifest);
    }
    let manifest = LocalLensManifest::load(work_dir)?;
    let reads_log = load_lens_reads(work_dir)?;
    let changed_paths = manifest.changed_paths(work_dir)?;
    let effective_actor = options
        .actor_id
        .clone()
        .or_else(|| manifest.actor_id.clone());
    let effective_cert = match (&options.cert, &manifest.cert_file) {
        (Some(c), _) => Some(c.clone()),
        (None, Some(cf)) => Some(load_cert_file(cf)?),
        (None, None) => None,
    };
    let mut referenced_frontiers = manifest.referenced_base_frontiers();
    if let Some(ref reads) = reads_log {
        for entry in &reads.entries {
            referenced_frontiers.insert(entry.base_frontier.clone());
        }
    }
    Ok(PreloadedLensCheckInputs::Lens(Box::new(
        PreloadedLensInputs {
            manifest,
            reads_log,
            changed_paths,
            effective_actor,
            effective_cert,
            referenced_frontiers,
        },
    )))
}

#[allow(clippy::too_many_arguments)]
fn build_detached_candidate_fingerprint(
    workspace_id: &str,
    base_frontier: FrontierId,
    live_frontier: FrontierId,
    target_track: String,
    actor_id: String,
    candidate_graph: &SemanticGraph,
    patches: &[CausalPatch],
    fresh: bool,
) -> Result<CandidateFingerprint, String> {
    let mut patch_digests = Vec::with_capacity(patches.len());
    for patch in patches {
        patch_digests.push(ket_crypto::patch_digest_sha512(patch)?);
    }
    Ok(CandidateFingerprint {
        workspace_id: workspace_id.to_owned(),
        base_frontier,
        live_frontier,
        target_track,
        actor_id,
        candidate_merkle_root: candidate_graph.merkle_root_hex(),
        patch_digests,
        fresh,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_detached_lens_patch(
    workspace_id: &str,
    patch_counter: usize,
    is_human: bool,
    actor_id: &str,
    intent: &str,
    correlation: ket_core::PatchCorrelation,
    base_frontier: FrontierId,
    parents: Vec<PatchId>,
    assumes: Vec<Assumption>,
    mutates: Vec<GraphOp>,
    read_deps: Vec<NodeId>,
    target_track: &str,
) -> Result<CausalPatch, String> {
    let patch_id = format!("p_{}_{}", patch_counter + 1, actor_id);
    let mut patch = CausalPatch {
        metadata: correlation.metadata,
        id: patch_id,
        author: actor_id.to_string(),
        intent: intent.to_string(),
        goal_id: correlation.goal_id,
        base_frontier,
        parents,
        assumes,
        mutates,
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: actor_id.to_string(),
            actor_type: if is_human {
                ActorType::Human
            } else {
                ActorType::Agent
            },
            delegated_by: "ket-operator".to_string(),
            session_id: correlation.session_id,
        }),
        signature: None,
        read_deps,
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };
    patch.authorization = Some(ket_core::LandingAuthorization {
        version: 1,
        patch_digest_sha512: ket_crypto::patch_digest_sha512(&patch)?,
        workspace_id: workspace_id.to_owned(),
        target_track: target_track.to_owned(),
        solve_mode: "immediate".to_string(),
        cosigner_id: None,
        cosignature: None,
    });
    Ok(patch)
}

fn check_dir_detached(
    registry: &LanguageRegistry,
    repo: &ket_core::KetRepo,
    verifier: &DetachedVerifier,
    dir: &Path,
    log_integrity_error: Option<&str>,
) -> Result<VerificationResult, String> {
    let _check_guard = ket_core::startup_profile_guard("verify.check_dir", String::new);
    let codecs = StorageCodecRegistry::default();
    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
    let chunks = ket_lang::ChunkStore::open(scratch.path())?;
    let project = registry.ingest_polyglot_repo_with_store(dir, Some(&chunks), &codecs)?;
    let candidate = crate::git::align_with_registry(
        &repo.graph,
        &project.graph,
        &BTreeSet::new(),
        Some(registry),
    )
    .with_project_root(dir)
    .with_store_root(scratch.path());
    let changed = repo.graph.diff_node_ids(&candidate);
    let raw_witnesses: Vec<_> = repo
        .select_affected_witnesses(&candidate, &changed)
        .witnesses
        .into_iter()
        .cloned()
        .collect();
    let witnesses = ket_lang::filter_witnesses_for_semantic_diff(
        registry,
        &repo.graph,
        &candidate,
        &raw_witnesses,
        &BTreeSet::new(),
    );
    if !witnesses.is_empty() {
        if let Some(err) = log_integrity_error {
            return Err(err.to_owned());
        }
    }
    Ok(verifier.verify(repo, &candidate, &witnesses, &[]))
}

impl DetachedLensDryCheckJob {
    /// Attach a cooperative cancellation flag to this detached lens dry-check job.
    pub fn with_cancel(mut self, cancel: ket_lang::CancelFlag) -> Self {
        match &mut self.inner {
            DetachedLensDryCheckKind::NoManifest(job) => job.verifier.cancel = Some(cancel),
            DetachedLensDryCheckKind::Lens(job) => job.verifier.cancel = Some(cancel),
        }
        self
    }

    /// Execute file ingestion, candidate planning, dry-solve, and verification against the
    /// captured immutable snapshot completely outside `.ket/lock` and workspace mutexes.
    pub fn execute(self) -> Result<LensCheckReport, String> {
        match self.inner {
            DetachedLensDryCheckKind::NoManifest(job) => job.execute(),
            DetachedLensDryCheckKind::Lens(job) => job.execute(),
        }
    }
}

impl DetachedNoManifestCheckJob {
    fn execute(self) -> Result<LensCheckReport, String> {
        let diag_start = (!self.diagnostic_options.is_disabled()).then(std::time::Instant::now);
        let verification = check_dir_detached(
            &self.registry,
            &self.repo,
            &self.verifier,
            &self.work_dir,
            self.log_integrity_error.as_deref(),
        )?;
        let status = super::super::deps::diagnostic(&verification.type_errors);
        let ok = verification.ok
            && self.active_superpositions.is_empty()
            && self.active_causal_conflicts.is_empty();
        let mut report = LensCheckReport {
            ok,
            status,
            dry_run: true,
            checked_against_frontier: self.against_frontier,
            frontier: self.frontier,
            working_base: None,
            drift: None,
            clean: true,
            files: Vec::new(),
            verification,
            prospective_superpositions: Vec::new(),
            active_superpositions: self.active_superpositions,
            prospective_causal_conflicts: Vec::new(),
            active_causal_conflicts: self.active_causal_conflicts,
            structural_conflicts: Vec::new(),
            policy_denial: None,
            auth_decision: None,
            candidate: None,
            fresh: self.fresh,
            explanation: None,
            diagnostics: None,
        };
        if let Some(start) = diag_start {
            super::super::explain::attach_lens_check_diagnostics(
                &mut report,
                self.diagnostic_options,
                "standalone",
                start.elapsed().as_secs_f64() * 1000.0,
                &self.repo,
                &self.repo.graph,
                &self.repo.graph,
                &[],
                &[],
                self.actor_policy.as_ref(),
                self.effective_actor.as_deref(),
                Some(&self.target_track),
                &self.verifier.redaction,
            );
        }
        Ok(report)
    }
}

impl DetachedManifestLensCheckJob {
    fn execute(self) -> Result<LensCheckReport, String> {
        let Self {
            work_dir,
            source_dir,
            store_root,
            workspace_id,
            patch_counter,
            human_actors,
            has_test_runners,
            v2_active,
            against_frontier,
            fresh,
            diagnostic_options,
            actor_policy,
            target_track,
            live_frontier,
            working_base,
            drift,
            manifest,
            reads_log,
            changed_paths,
            correlation_overrides,
            effective_actor,
            effective_cert,
            preflight,
            frontier_graphs,
            registry,
            live_graph,
            mut dry_repo,
            full_repo_for_local_fallback,
            verifier,
            active_superpositions,
            active_causal_conflicts,
            log_integrity_error,
        } = self;

        let diag_start = (!diagnostic_options.is_disabled()).then(std::time::Instant::now);
        let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
        let base_chunk_store = ChunkStore::open_readonly(&store_root);
        let preview = open_preview_chunk_store(&base_chunk_store, scratch.path());
        let planned = plan_lens_candidate_from_snapshot(
            &work_dir,
            &source_dir,
            &store_root,
            &registry,
            &live_graph,
            &live_frontier,
            has_test_runners,
            v2_active,
            correlation_overrides,
            frontier_graphs,
            Some(&preview),
            reads_log.as_ref(),
            manifest,
            &changed_paths,
        )?;
        let PlannedLensCandidate {
            manifest,
            correlation,
            frontier_graphs,
            planning_graph,
            live_frontier,
            processed,
            edits_ops,
            edits_assumes,
            batches,
            ..
        } = planned;

        if !against_frontier {
            let local_verifier = verifier.with_bypass_cache(true);
            if !frontier_graphs.contains_key(&manifest.base_frontier) {
                let fallback_repo = full_repo_for_local_fallback.as_ref().unwrap_or(&dry_repo);
                let verification = check_dir_detached(
                    &registry,
                    fallback_repo,
                    &local_verifier,
                    &work_dir,
                    log_integrity_error.as_deref(),
                )?;
                let status = super::super::deps::diagnostic(&verification.type_errors);
                let mut report = LensCheckReport {
                    drift,
                    ok: verification.ok,
                    status,
                    dry_run: true,
                    checked_against_frontier: false,
                    frontier: live_frontier,
                    working_base,
                    clean: processed.is_empty(),
                    files: processed,
                    verification,
                    prospective_superpositions: Vec::new(),
                    active_superpositions: Vec::new(),
                    prospective_causal_conflicts: Vec::new(),
                    active_causal_conflicts: Vec::new(),
                    structural_conflicts: Vec::new(),
                    policy_denial: None,
                    auth_decision: None,
                    candidate: None,
                    fresh,
                    explanation: None,
                    diagnostics: None,
                };
                if let Some(start) = diag_start {
                    super::super::explain::attach_lens_check_diagnostics(
                        &mut report,
                        diagnostic_options,
                        "standalone",
                        start.elapsed().as_secs_f64() * 1000.0,
                        fallback_repo,
                        &fallback_repo.graph,
                        &fallback_repo.graph,
                        &[],
                        &[],
                        actor_policy.as_ref(),
                        effective_actor.as_deref(),
                        Some(&target_track),
                        &local_verifier.redaction,
                    );
                }
                return Ok(report);
            }
            let mut local_graph = planning_graph.clone();
            let mut local_patches = Vec::new();
            if !edits_ops.is_empty() {
                let dry_actor = effective_actor.as_deref().unwrap_or("local-lens");
                let local_patch = CausalPatch {
                    metadata: correlation.metadata.clone(),
                    id: "__ket_check_local__".to_string(),
                    author: dry_actor.to_owned(),
                    intent: "Local lens check".to_owned(),
                    goal_id: correlation.goal_id.clone(),
                    base_frontier: manifest.base_frontier.clone(),
                    parents: Vec::new(),
                    assumes: edits_assumes,
                    mutates: edits_ops,
                    witnesses: Vec::new(),
                    principal: Some(Principal {
                        actor_id: dry_actor.to_owned(),
                        actor_type: ActorType::Human,
                        delegated_by: "ket-operator".to_owned(),
                        session_id: correlation.session_id,
                    }),
                    signature: None,
                    read_deps: Vec::new(),
                    removed_witnesses: Vec::new(),
                    co_signed: false,
                    authorization: None,
                };
                let touched_ids: BTreeSet<NodeId> = local_patch
                    .mutates
                    .iter()
                    .map(|op| op.target_node_id().to_string())
                    .collect();
                let applied = apply_patch_set(&planning_graph, std::slice::from_ref(&local_patch));
                if !applied.structural_conflicts.is_empty() {
                    let structural_conflicts: Vec<StructuralConflictDetail> = applied
                        .structural_conflicts
                        .iter()
                        .map(|c| StructuralConflictDetail::from_conflict(c, &planning_graph))
                        .collect();
                    let mut base_repo = full_repo_for_local_fallback.unwrap_or(dry_repo);
                    base_repo.graph = planning_graph;
                    let candidate = build_detached_candidate_fingerprint(
                        &workspace_id,
                        manifest.base_frontier,
                        live_frontier.clone(),
                        target_track.clone(),
                        dry_actor.to_owned(),
                        &base_repo.graph,
                        std::slice::from_ref(&local_patch),
                        fresh,
                    )
                    .ok();
                    let mut report = LensCheckReport {
                        drift,
                        ok: false,
                        status: None,
                        dry_run: true,
                        checked_against_frontier: false,
                        frontier: live_frontier,
                        working_base,
                        clean: processed.is_empty(),
                        files: processed,
                        verification: empty_verification_result(),
                        prospective_superpositions: Vec::new(),
                        active_superpositions: Vec::new(),
                        prospective_causal_conflicts: Vec::new(),
                        active_causal_conflicts: Vec::new(),
                        structural_conflicts,
                        policy_denial: None,
                        auth_decision: None,
                        candidate,
                        fresh,
                        explanation: None,
                        diagnostics: None,
                    };
                    if let Some(start) = diag_start {
                        super::super::explain::attach_lens_check_diagnostics(
                            &mut report,
                            diagnostic_options,
                            "standalone",
                            start.elapsed().as_secs_f64() * 1000.0,
                            &base_repo,
                            &base_repo.graph,
                            &base_repo.graph,
                            std::slice::from_ref(&local_patch),
                            &[],
                            actor_policy.as_ref(),
                            effective_actor.as_deref(),
                            Some(&target_track),
                            &local_verifier.redaction,
                        );
                    }
                    return Ok(report);
                }
                local_graph = applied.graph;
                attach_preview_store_if_needed(
                    &mut local_graph,
                    &base_chunk_store,
                    scratch.path(),
                )?;
                let _ = registry.relink_incremental(&mut local_graph, &touched_ids)?;
                local_patches.push(local_patch);
            }
            let mut base_repo = full_repo_for_local_fallback.unwrap_or(dry_repo);
            base_repo.graph = planning_graph;
            let witnesses: Vec<_> = if local_patches.is_empty() {
                Vec::new()
            } else {
                ket_lang::select_semantic_witnesses_for_patches(
                    &registry,
                    &base_repo.graph,
                    &local_graph,
                    &base_repo.registered_witnesses,
                    &base_repo.active_superpositions,
                    &local_patches,
                )
            };
            if !witnesses.is_empty() {
                if let Some(err) = log_integrity_error {
                    return Err(err);
                }
            }
            let patch_verifier = local_verifier.with_lens_patch_certs(
                &local_patches,
                effective_cert.as_ref(),
                &target_track,
            );
            let verification = patch_verifier.verify_for_track(
                &base_repo,
                &local_graph,
                &witnesses,
                &local_patches,
                Some(&target_track),
            );
            let status = super::super::deps::diagnostic(&verification.type_errors);
            let candidate = build_detached_candidate_fingerprint(
                &workspace_id,
                manifest.base_frontier,
                live_frontier.clone(),
                target_track.clone(),
                effective_actor
                    .clone()
                    .unwrap_or_else(|| "local-lens".to_string()),
                &local_graph,
                &local_patches,
                fresh,
            )
            .ok();
            let mut report = LensCheckReport {
                drift,
                ok: verification.ok,
                status,
                dry_run: true,
                checked_against_frontier: false,
                frontier: live_frontier,
                working_base,
                clean: processed.is_empty(),
                files: processed,
                verification,
                prospective_superpositions: Vec::new(),
                active_superpositions: Vec::new(),
                prospective_causal_conflicts: Vec::new(),
                active_causal_conflicts: Vec::new(),
                structural_conflicts: Vec::new(),
                policy_denial: None,
                auth_decision: None,
                candidate,
                fresh,
                explanation: None,
                diagnostics: None,
            };
            if let Some(start) = diag_start {
                super::super::explain::attach_lens_check_diagnostics(
                    &mut report,
                    diagnostic_options,
                    "standalone",
                    start.elapsed().as_secs_f64() * 1000.0,
                    &base_repo,
                    &base_repo.graph,
                    &local_graph,
                    &local_patches,
                    &witnesses,
                    actor_policy.as_ref(),
                    effective_actor.as_deref(),
                    Some(&target_track),
                    &patch_verifier.redaction,
                );
            }
            return Ok(report);
        }

        let existing_sup_nodes: BTreeSet<NodeId> = active_superpositions
            .iter()
            .map(|s| s.node_id.clone())
            .collect();

        for (fid, g) in &frontier_graphs {
            dry_repo
                .frontier_snapshots
                .entry(fid.clone())
                .or_insert_with(|| g.clone());
        }

        if batches.is_empty() {
            let verification = verifier.verify_for_track(
                &dry_repo,
                &dry_repo.graph,
                &[],
                &[],
                Some(&target_track),
            );
            let status = super::super::deps::diagnostic(&verification.type_errors);
            let candidate = build_detached_candidate_fingerprint(
                &workspace_id,
                manifest.base_frontier,
                live_frontier.clone(),
                target_track.clone(),
                effective_actor
                    .clone()
                    .unwrap_or_else(|| "local-lens".to_string()),
                &dry_repo.graph,
                &[],
                fresh,
            )
            .ok();
            let ok = verification.ok
                && active_superpositions.is_empty()
                && active_causal_conflicts.is_empty();
            let mut report = LensCheckReport {
                drift,
                ok,
                status,
                dry_run: true,
                checked_against_frontier: true,
                frontier: live_frontier,
                working_base,
                clean: true,
                files: processed,
                verification,
                prospective_superpositions: Vec::new(),
                active_superpositions,
                prospective_causal_conflicts: Vec::new(),
                active_causal_conflicts,
                structural_conflicts: Vec::new(),
                policy_denial: None,
                auth_decision: effective_actor.is_some().then_some(AuthDecision::Allowed),
                candidate,
                fresh,
                explanation: None,
                diagnostics: None,
            };
            if let Some(start) = diag_start {
                super::super::explain::attach_lens_check_diagnostics(
                    &mut report,
                    diagnostic_options,
                    "standalone",
                    start.elapsed().as_secs_f64() * 1000.0,
                    &dry_repo,
                    &dry_repo.graph,
                    &dry_repo.graph,
                    &[],
                    &[],
                    actor_policy.as_ref(),
                    effective_actor.as_deref(),
                    Some(&target_track),
                    &verifier.redaction,
                );
            }
            return Ok(report);
        }

        let dry_actor = effective_actor.as_deref().unwrap_or("local-lens");
        let is_human = human_actors.contains(dry_actor);
        let mut prospective_sups: BTreeMap<NodeId, SuperpositionDetail> = BTreeMap::new();
        let mut prospective_causal: Vec<CausalConflictDetail> = Vec::new();
        let mut structural: Vec<StructuralConflictDetail> = Vec::new();
        let mut combined_verification = empty_verification_result();
        let mut verified_any = false;
        let mut checked_patches: Vec<CausalPatch> = Vec::new();

        for (idx, batch) in batches.into_iter().enumerate() {
            let parent = batch
                .base_frontier
                .unwrap_or_else(|| dry_repo.frontier_id());
            let batch_base_graph = frontier_graphs.get(&parent).unwrap_or(&planning_graph);
            let read_dep_only_nodes = batch.read_dep_only_nodes;
            let static_assumed_nodes = batch.static_assumed_nodes;
            let parents = dry_repo.causal_heads_at(&parent);
            let mut dry_patch = build_detached_lens_patch(
                &workspace_id,
                patch_counter,
                is_human,
                dry_actor,
                "Local lens dry-run check",
                correlation.clone(),
                parent.clone(),
                parents,
                batch.assumes,
                batch.ops,
                batch.read_deps,
                &target_track,
            )?;
            let dry_patch_id = format!("__ket_check_dry_run_{}__", idx + 1);
            dry_patch.id.clone_from(&dry_patch_id);
            let patch_digest = ket_crypto::patch_digest_sha512(&dry_patch)?;
            if let Some(ref mut auth) = dry_patch.authorization {
                auth.patch_digest_sha512 = patch_digest;
            }

            if let Some(ref preflight_snap) = preflight {
                if let Err(denial) = preflight_snap.preflight_patch(
                    &dry_patch,
                    &target_track,
                    batch_base_graph,
                    &dry_repo,
                    &registry,
                ) {
                    let mut report = LensCheckReport {
                        drift,
                        ok: false,
                        status: Some("security_rejected".to_string()),
                        dry_run: true,
                        checked_against_frontier: true,
                        frontier: live_frontier,
                        working_base,
                        clean: processed.is_empty(),
                        files: processed,
                        verification: empty_verification_result(),
                        prospective_superpositions: Vec::new(),
                        active_superpositions,
                        prospective_causal_conflicts: Vec::new(),
                        active_causal_conflicts,
                        structural_conflicts: Vec::new(),
                        policy_denial: Some(denial.message),
                        auth_decision: denial.auth_decision,
                        candidate: None,
                        fresh,
                        explanation: None,
                        diagnostics: None,
                    };
                    if let Some(start) = diag_start {
                        super::super::explain::attach_lens_check_diagnostics(
                            &mut report,
                            diagnostic_options,
                            "standalone",
                            start.elapsed().as_secs_f64() * 1000.0,
                            &dry_repo,
                            batch_base_graph,
                            &dry_repo.graph,
                            std::slice::from_ref(&dry_patch),
                            &[],
                            actor_policy.as_ref(),
                            effective_actor.as_deref(),
                            Some(&target_track),
                            &verifier.redaction,
                        );
                    }
                    return Ok(report);
                }
            }

            checked_patches.push(dry_patch.clone());
            let repo_before = dry_repo.clone();
            dry_repo.submit_patch(dry_patch.clone());
            let report = dry_repo.solve_with_context(Some(&|repo, graph, witnesses, patches| {
                let mut candidate_graph = graph.clone();
                if let Err(err) = attach_preview_store_if_needed(
                    &mut candidate_graph,
                    &base_chunk_store,
                    scratch.path(),
                ) {
                    return VerificationResult {
                        ok: false,
                        type_errors: vec![err],
                        witness_results: Vec::new(),
                        timings: VerificationTimings::default(),
                        sandbox: None,
                    };
                }
                let patch_verifier = verifier.with_lens_patch_certs(
                    patches,
                    effective_cert.as_ref(),
                    &target_track,
                );
                patch_verifier.verify_for_track(
                    repo,
                    &candidate_graph,
                    witnesses,
                    patches,
                    Some(&target_track),
                )
            }));
            let batch_ver = report
                .components
                .iter()
                .find(|c| c.patch_ids.iter().any(|id| id == &dry_patch_id))
                .and_then(|c| c.verification.clone());
            if let Some(ver) = batch_ver {
                verified_any = true;
                merge_verification_result(&mut combined_verification, ver);
            }
            match LensPatchOutcome::from_solve_report(&dry_patch_id, &report, &dry_repo.graph) {
                LensPatchOutcome::Landed { .. } => {
                    let _ = relink_advanced_frontier_on_repo(
                        &registry,
                        &mut dry_repo,
                        std::slice::from_ref(&dry_patch),
                    )?;
                }
                LensPatchOutcome::Superposition { superpositions, .. } => {
                    for sup in superpositions {
                        if !existing_sup_nodes.contains(&sup.node_id)
                            || sup.variants.iter().any(|v| v.patch_id == dry_patch_id)
                        {
                            prospective_sups.insert(sup.node_id.clone(), sup);
                        }
                    }
                }
                LensPatchOutcome::CausalConflict {
                    mut causal_conflicts,
                    ..
                } => {
                    enrich_causal_conflicts(
                        &mut causal_conflicts,
                        &read_dep_only_nodes,
                        &static_assumed_nodes,
                        Some(batch_base_graph),
                    );
                    for cc in causal_conflicts {
                        if cc.patch_id == dry_patch_id {
                            prospective_causal.push(cc);
                        }
                    }
                    if report.advanced_patch_ids.is_empty() {
                        dry_repo = repo_before;
                    } else {
                        dry_repo.withdraw_patch(&dry_patch_id);
                    }
                }
                LensPatchOutcome::StructuralConflict {
                    structural_conflicts,
                    ..
                } => {
                    structural.extend(structural_conflicts);
                    if report.advanced_patch_ids.is_empty() {
                        dry_repo = repo_before;
                    } else {
                        dry_repo.withdraw_patch(&dry_patch_id);
                    }
                }
                LensPatchOutcome::VerificationFailed {
                    type_errors,
                    witness_results,
                    detail,
                    ..
                } => {
                    combined_verification.ok = false;
                    if !verified_any {
                        combined_verification.type_errors.extend(type_errors);
                        combined_verification.witness_results.extend(witness_results);
                        if combined_verification.type_errors.is_empty() {
                            if let Some(d) = detail {
                                combined_verification.type_errors.push(d);
                            }
                        }
                    }
                    if report.advanced_patch_ids.is_empty() {
                        dry_repo = repo_before;
                    } else {
                        dry_repo.withdraw_patch(&dry_patch_id);
                    }
                }
                LensPatchOutcome::NoOp { .. } => {}
            }
        }

        for stale in dry_repo.graph.collect_stale_assumption_conflicts(&[]) {
            if let Assumption::Contract { node_id, .. } = &stale.assumption {
                if planning_graph.get_node(node_id).is_some_and(|n| {
                    n.language.starts_with(ket_lang::plugin::resource::PREFIX)
                        && planning_graph.check_assumption(&stale.assumption).is_ok()
                }) {
                    prospective_causal
                        .push(CausalConflictDetail::from_conflict(&stale, &dry_repo.graph));
                }
            }
        }

        let prospective_superpositions: Vec<SuperpositionDetail> =
            prospective_sups.into_values().collect();
        let status = super::super::deps::diagnostic(&combined_verification.type_errors);
        let candidate = build_detached_candidate_fingerprint(
            &workspace_id,
            manifest.base_frontier,
            live_frontier.clone(),
            target_track.clone(),
            dry_actor.to_owned(),
            &dry_repo.graph,
            &checked_patches,
            fresh,
        )
        .ok();
        let ok = combined_verification.ok
            && prospective_superpositions.is_empty()
            && active_superpositions.is_empty()
            && prospective_causal.is_empty()
            && active_causal_conflicts.is_empty()
            && structural.is_empty();

        let mut report = LensCheckReport {
            ok,
            status,
            dry_run: true,
            checked_against_frontier: true,
            frontier: live_frontier,
            working_base,
            drift,
            clean: processed.is_empty(),
            files: processed,
            verification: combined_verification,
            prospective_superpositions,
            active_superpositions,
            prospective_causal_conflicts: prospective_causal,
            active_causal_conflicts,
            structural_conflicts: structural,
            policy_denial: None,
            auth_decision: effective_actor.is_some().then_some(AuthDecision::Allowed),
            candidate,
            fresh,
            explanation: None,
            diagnostics: None,
        };
        if let Some(start) = diag_start {
            let selected_witnesses =
                dry_repo.select_witnesses_for_patches(&dry_repo.graph, &checked_patches);
            super::super::explain::attach_lens_check_diagnostics(
                &mut report,
                diagnostic_options,
                "standalone",
                start.elapsed().as_secs_f64() * 1000.0,
                &dry_repo,
                &planning_graph,
                &dry_repo.graph,
                &checked_patches,
                &selected_witnesses,
                actor_policy.as_ref(),
                effective_actor.as_deref(),
                Some(&target_track),
                &verifier.redaction,
            );
        }
        Ok(report)
    }
}

fn prepare_dry_check_human_lens_locked(
    work_dir: &Path,
    server: &KetWorkspaceServer,
    options: &LensCheckOptions,
    preloaded: PreloadedLensCheckInputs,
) -> Result<PreparedLensDryCheck, String> {
    let against_frontier = options.scope == CandidateScopeMode::Frontier;
    let frontier = server.repo.frontier_id();
    let target_track = options
        .target_track
        .clone()
        .unwrap_or_else(|| server.default_landing_track());

    let diag_opts = super::super::explain::check_diagnostic_options(options);
    match preloaded {
        PreloadedLensCheckInputs::NoManifest => {
            if against_frontier {
                if let Some(actor) = options.actor_id.as_deref() {
                    if let Err(denial) =
                        server.preflight_lens_actor(actor, options.cert.as_ref(), &target_track)
                    {
                        let mut report = LensCheckReport {
                            drift: None,
                            ok: false,
                            status: Some("security_rejected".to_string()),
                            dry_run: true,
                            checked_against_frontier: against_frontier,
                            frontier,
                            working_base: None,
                            clean: true,
                            files: Vec::new(),
                            verification: empty_verification_result(),
                            prospective_superpositions: Vec::new(),
                            active_superpositions: Vec::new(),
                            prospective_causal_conflicts: Vec::new(),
                            active_causal_conflicts: Vec::new(),
                            structural_conflicts: Vec::new(),
                            policy_denial: Some(denial.message),
                            auth_decision: denial.auth_decision,
                            candidate: None,
                            fresh: options.fresh,
                            explanation: None,
                            diagnostics: None,
                        };
                        if !diag_opts.is_disabled() {
                            let actor_policy = Some(server.diagnostic_policy_for_actor(actor, options.cert.as_ref()));
                            super::super::explain::attach_lens_check_diagnostics(
                                &mut report,
                                diag_opts,
                                "standalone",
                                0.0,
                                &server.repo,
                                &server.repo.graph,
                                &server.repo.graph,
                                &[],
                                &[],
                                actor_policy.as_ref(),
                                Some(actor),
                                Some(&target_track),
                                &server.redaction_snapshot(),
                            );
                        }
                        return Ok(PreparedLensDryCheck::Immediate(Box::new(report)));
                    }
                }
            }
            let active_superpositions: Vec<SuperpositionDetail> = if against_frontier {
                server
                    .repo
                    .active_superpositions
                    .iter()
                    .map(SuperpositionDetail::from_node)
                    .collect()
            } else {
                Vec::new()
            };
            let active_causal_conflicts: Vec<CausalConflictDetail> = if against_frontier {
                server
                    .repo
                    .active_causal_conflicts
                    .iter()
                    .map(|c| CausalConflictDetail::from_conflict(c, &server.repo.graph))
                    .collect()
            } else {
                Vec::new()
            };
            let log_integrity_error = if server.repo.registered_witnesses.is_empty() {
                None
            } else {
                let audit = server.log.verify_integrity(Some(&server.keys));
                (!audit.ok).then(|| audit.errors.join(", "))
            };
            let verifier = server.detached_verifier_for_lens_check(
                Some(work_dir),
                options.actor_id.as_deref(),
                options.cert.as_ref(),
                options.fresh,
            );
            let actor_policy = if diag_opts.is_disabled() {
                None
            } else {
                options
                    .actor_id
                    .as_deref()
                    .map(|a| server.diagnostic_policy_for_actor(a, options.cert.as_ref()))
            };
            Ok(PreparedLensDryCheck::NeedsVerification(Box::new(
                DetachedLensDryCheckJob {
                    inner: DetachedLensDryCheckKind::NoManifest(Box::new(
                        DetachedNoManifestCheckJob {
                            work_dir: work_dir.to_path_buf(),
                            against_frontier,
                            fresh: options.fresh,
                            frontier,
                            registry: std::sync::Arc::clone(&server.registry),
                            repo: server.repo.clone(),
                            verifier,
                            active_superpositions,
                            active_causal_conflicts,
                            log_integrity_error,
                            diagnostic_options: diag_opts,
                            target_track,
                            effective_actor: options.actor_id.clone(),
                            actor_policy,
                        },
                    )),
                },
            )))
        }
        PreloadedLensCheckInputs::Lens(preloaded_lens) => {
            let PreloadedLensInputs {
                manifest,
                reads_log,
                changed_paths,
                effective_actor,
                effective_cert,
                referenced_frontiers,
            } = *preloaded_lens;
            manifest.validate_bindings(work_dir, &[&server.source_dir, &server.store_root])?;
            if manifest.metadata.contains_key("privateRevision") {
                return Err("Use ket private-lens checkpoint or integrate for private work".into());
            }
            let drift = Some(compute_lens_drift(&manifest, &frontier, false));
            let working_base = Some(manifest.base_frontier.clone());
            let preflight = if against_frontier {
                if let Some(actor) = effective_actor.as_deref() {
                    match server.capture_detached_lens_preflight(
                        actor,
                        effective_cert.as_ref(),
                        &target_track,
                    ) {
                        Ok(snap) => Some(snap),
                        Err(denial) => {
                            let files: Vec<String> = changed_paths.keys().cloned().collect();
                            let mut report = LensCheckReport {
                                drift,
                                ok: false,
                                status: Some("security_rejected".to_string()),
                                dry_run: true,
                                checked_against_frontier: true,
                                frontier,
                                working_base,
                                clean: files.is_empty(),
                                files,
                                verification: empty_verification_result(),
                                prospective_superpositions: Vec::new(),
                                active_superpositions: Vec::new(),
                                prospective_causal_conflicts: Vec::new(),
                                active_causal_conflicts: Vec::new(),
                                structural_conflicts: Vec::new(),
                                policy_denial: Some(denial.message),
                                auth_decision: denial.auth_decision,
                                candidate: None,
                                fresh: options.fresh,
                                explanation: None,
                                diagnostics: None,
                            };
                            if !diag_opts.is_disabled() {
                                let actor_policy = Some(server.diagnostic_policy_for_actor(actor, effective_cert.as_ref()));
                                super::super::explain::attach_lens_check_diagnostics(
                                    &mut report,
                                    diag_opts,
                                    "standalone",
                                    0.0,
                                    &server.repo,
                                    &server.repo.graph,
                                    &server.repo.graph,
                                    &[],
                                    &[],
                                    actor_policy.as_ref(),
                                    Some(actor),
                                    Some(&target_track),
                                    &server.redaction_snapshot(),
                                );
                            }
                            return Ok(PreparedLensDryCheck::Immediate(Box::new(report)));
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut frontier_graphs: BTreeMap<FrontierId, SemanticGraph> = BTreeMap::new();
            for fid in referenced_frontiers {
                if let Some(graph) = server.load_frontier_snapshot_readonly(&fid)? {
                    frontier_graphs.insert(fid, graph);
                }
            }

            let active_superpositions: Vec<SuperpositionDetail> = if against_frontier {
                server
                    .repo
                    .active_superpositions
                    .iter()
                    .map(SuperpositionDetail::from_node)
                    .collect()
            } else {
                Vec::new()
            };
            let active_causal_conflicts: Vec<CausalConflictDetail> = if against_frontier {
                server
                    .repo
                    .active_causal_conflicts
                    .iter()
                    .map(|c| CausalConflictDetail::from_conflict(c, &server.repo.graph))
                    .collect()
            } else {
                Vec::new()
            };
            let log_integrity_error =
                if !against_frontier && !server.repo.registered_witnesses.is_empty() {
                    let audit = server.log.verify_integrity(Some(&server.keys));
                    (!audit.ok).then(|| audit.errors.join(", "))
                } else {
                    None
                };
            let verifier = server.detached_verifier_for_lens_check(
                Some(work_dir),
                effective_actor.as_deref(),
                effective_cert.as_ref(),
                options.fresh,
            );
            let dry_repo = server.clone_speculative_repo_without_stale_pending();
            let full_repo_for_local_fallback = (!against_frontier).then(|| server.repo.clone());
            let actor_policy = if diag_opts.is_disabled() {
                None
            } else {
                effective_actor
                    .as_deref()
                    .map(|a| server.diagnostic_policy_for_actor(a, effective_cert.as_ref()))
            };
            Ok(PreparedLensDryCheck::NeedsVerification(Box::new(
                DetachedLensDryCheckJob {
                    inner: DetachedLensDryCheckKind::Lens(Box::new(DetachedManifestLensCheckJob {
                        work_dir: work_dir.to_path_buf(),
                        source_dir: server.source_dir.clone(),
                        store_root: server.store_root.clone(),
                        workspace_id: server.workspace_id(),
                        patch_counter: server.patch_counter,
                        human_actors: server.human_actors.clone(),
                        has_test_runners: server.tests.has_configured_runners(),
                        v2_active: server.change_set_publication_active(),
                        against_frontier,
                        fresh: options.fresh,
                        diagnostic_options: diag_opts,
                        actor_policy,
                        target_track,
                        live_frontier: frontier,
                        working_base,
                        drift,
                        manifest,
                        reads_log,
                        changed_paths,
                        correlation_overrides: ket_core::PatchCorrelation {
                            goal_id: options.goal_id.clone(),
                            session_id: options.session_id.clone(),
                            metadata: options.metadata.clone(),
                        },
                        effective_actor,
                        effective_cert,
                        preflight,
                        frontier_graphs,
                        registry: std::sync::Arc::clone(&server.registry),
                        live_graph: server.repo.graph.clone(),
                        dry_repo,
                        full_repo_for_local_fallback,
                        verifier,
                        active_superpositions,
                        active_causal_conflicts,
                        log_integrity_error,
                    })),
                },
            )))
        }
    }
}

/// Prepare a detached lens dry-run check under a brief snapshot lock.
///
/// Captures an immutable, revision-consistent workspace snapshot (or runs read-only when
/// `server` is opened read-only), validates actor authority fresh under lock, and releases
/// `.ket/lock` before slow file ingestion, candidate planning, or verification runs.
pub fn prepare_dry_check_human_lens(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    options: &LensCheckOptions,
) -> Result<PreparedLensDryCheck, String> {
    let preloaded = preload_lens_check_inputs(work_dir, options)?;
    server.with_snapshot(|ws| prepare_dry_check_human_lens_locked(work_dir, ws, options, preloaded))
}

/// Bind local lens edits (respecting preserved per-symbol base frontiers) and run a
/// non-mutating `KetRepo` dry-solve plus verification on the exact reconciled candidate.
pub fn dry_check_human_lens(
    work_dir: &Path,
    server: &KetWorkspaceServer,
    actor_id: Option<&str>,
    against_frontier: bool,
) -> Result<LensCheckReport, String> {
    dry_check_human_lens_with_options(
        work_dir,
        server,
        &LensCheckOptions {
            scope: if against_frontier {
                CandidateScopeMode::Frontier
            } else {
                CandidateScopeMode::LocalOnly
            },
            actor_id: actor_id.map(str::to_owned),
            ..LensCheckOptions::default()
        },
    )
}

/// Prepare and verify a lens candidate without mutating workspace or working state.
///
/// Reconciles against the live Frontier by default, or checks local working files only when
/// [`CandidateScopeMode::LocalOnly`] is selected, without signing or publishing.
pub fn dry_check_human_lens_with_options(
    work_dir: &Path,
    server: &KetWorkspaceServer,
    options: &LensCheckOptions,
) -> Result<LensCheckReport, String> {
    let preloaded = preload_lens_check_inputs(work_dir, options)?;
    match prepare_dry_check_human_lens_locked(work_dir, server, options, preloaded)? {
        PreparedLensDryCheck::Immediate(report) => Ok(*report),
        PreparedLensDryCheck::NeedsVerification(job) => job.execute(),
    }
}
