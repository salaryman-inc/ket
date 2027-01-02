//! Shared candidate preparation, authority/policy preflight, and candidate fingerprinting
//! for `ket check` and `ket land` across engine, CLI, and MCP.

use super::{
    access, diagnostics, edit, parse_explicit_parents, parse_witnesses_arg, reject_read,
    unix_now_secs, KetWorkspaceServer, Kind,
};
use ket_core::{
    ActorId, ActorType, CausalPatch, CounterexampleTrace, FrontierId, LandingAuthorization, NodeId,
    PatchId, Principal, RedactionRegistry, SemanticGraph, VerificationResult,
};
use ket_crypto::{patch_digest_sha512, ActorKeyPair, AuthDecision, ShortLivedCert};
use ket_lang::{suites::TestPolicy, ChunkStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_BLOCKED_LANDING_RECORDS: usize = 32;
const BLOCKED_LANDINGS_REL_PATH: &str = ".ket/recovery/blocked-landings.json";

/// Non-authoritative local recovery record for a blocked local landing.
///
/// Stored under `.ket/recovery/blocked-landings.json` completely outside `log.jsonl`,
/// `state.json`, and `disk_revision` so failed/cancelled/timed-out candidates never pollute
/// consensus or `fsck`, while still preserving non-confidential patch payloads and captured
/// [`CounterexampleTrace`]s for recovery and `ket witness pin-counterexample`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedLandingRecord {
    pub patch_id: PatchId,
    pub actor_id: ActorId,
    pub base_frontier: FrontierId,
    pub target_track: String,
    pub reason: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<CausalPatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counterexamples: Vec<CounterexampleTrace>,
}

/// Stable fingerprint of the active [`TestPolicy`] for commit-time revalidation.
pub(crate) fn tests_policy_fingerprint(tests: &TestPolicy) -> String {
    let encoded = serde_json::to_vec(tests).unwrap_or_default();
    hex::encode(Sha256::digest(encoded))
}

fn blocked_landings_path(store_root: &Path) -> PathBuf {
    store_root.join(BLOCKED_LANDINGS_REL_PATH)
}

fn redact_counterexample(
    trace: &CounterexampleTrace,
    redaction: &RedactionRegistry,
) -> CounterexampleTrace {
    CounterexampleTrace {
        runner_kind: trace.runner_kind.clone(),
        probe_id: trace.probe_id.clone(),
        property_name: trace.property_name.clone(),
        seed: trace.seed.clone(),
        minimal_input: trace
            .minimal_input
            .as_deref()
            .map(|s| redaction.redact_text(s)),
        steps: trace
            .steps
            .iter()
            .map(|step| ket_core::CounterexampleStep {
                step: step.step,
                action: step.action.as_deref().map(|s| redaction.redact_text(s)),
                state: redaction.redact_text(&step.state),
            })
            .collect(),
        shrunk: trace.shrunk,
        invariant_violated: trace
            .invariant_violated
            .as_deref()
            .map(|s| redaction.redact_text(s)),
        spec_file: trace.spec_file.clone(),
        target_nodes: trace.target_nodes.clone(),
        replay_code: trace
            .replay_code
            .as_deref()
            .map(|s| redaction.redact_text(s)),
        raw_excerpt: trace
            .raw_excerpt
            .as_deref()
            .map(|s| redaction.redact_text(s)),
    }
}

fn patch_touches_confidential(
    patch: &CausalPatch,
    bind_graph: Option<&SemanticGraph>,
    live_graph: &SemanticGraph,
) -> bool {
    patch.mutates.iter().any(|op| {
        let id = op.target_node_id();
        let added_conf = matches!(op, ket_core::GraphOp::AddNode { node } if node.is_confidential());
        let bind_conf = bind_graph
            .and_then(|g| g.get_node(id))
            .is_some_and(ket_core::SemanticNode::is_confidential);
        let live_conf = live_graph
            .get_node(id)
            .is_some_and(ket_core::SemanticNode::is_confidential);
        added_conf || bind_conf || live_conf
    })
}

fn format_blocked_verification_reason(verification: &VerificationResult) -> String {
    let mut parts = verification.type_errors.clone();
    for wr in verification.witness_results.iter().filter(|w| !w.passed) {
        parts.push(format!(
            "{}: {}",
            wr.witness_id,
            wr.error.as_deref().unwrap_or("failed")
        ));
    }
    if parts.is_empty() {
        if let Some(detail) = verification
            .sandbox
            .as_ref()
            .and_then(|s| s.detail.as_deref())
        {
            parts.push(detail.to_string());
        }
    }
    if parts.is_empty() {
        "Candidate verification failed".to_string()
    } else {
        parts.join("; ")
    }
}

/// Execution scope for candidate preparation and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateScopeMode {
    /// Reconcile local changes against the live Frontier (default for lenses and MCP).
    #[default]
    Frontier,
    /// Verify local working files without Frontier reconciliation.
    LocalOnly,
}

/// Content-addressed identity of a prepared candidate state, usable for verification evidence
/// binding and commit-time revalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateFingerprint {
    pub workspace_id: String,
    pub base_frontier: FrontierId,
    pub live_frontier: FrontierId,
    pub target_track: String,
    pub actor_id: String,
    pub candidate_merkle_root: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patch_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh: bool,
}

/// Options controlling non-mutating lens candidate preparation, authority preflight, and checks.
#[derive(Debug, Clone, Default)]
pub struct LensCheckOptions {
    pub scope: CandidateScopeMode,
    pub fresh: bool,
    pub actor_id: Option<String>,
    pub cert: Option<ShortLivedCert>,
    pub goal_id: Option<String>,
    pub session_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub target_track: Option<String>,
    pub diagnostic_options: ket_core::DiagnosticOptions,
}

/// Structured authority or policy denial shared between `ket check` and `ket land`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyPreflightDenial {
    pub(crate) message: String,
    pub(crate) auth_decision: Option<AuthDecision>,
}

impl PolicyPreflightDenial {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            auth_decision: None,
        }
    }

    pub(crate) fn with_decision(message: impl Into<String>, decision: AuthDecision) -> Self {
        Self {
            message: message.into(),
            auth_decision: Some(decision),
        }
    }
}

/// Planning mode for shared MCP edit candidate preparation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum McpEditPlanMode {
    Check,
    PrepareOnly,
    Land,
}

/// Fully preflighted MCP edit candidate ready for dry-run check, prepareOnly, or signed landing.
pub(super) struct PreparedMcpEditCandidate {
    pub(super) actor_id: String,
    pub(super) key: ActorKeyPair,
    pub(super) effective_policy: access::EffectivePolicy,
    pub(super) target_track: String,
    pub(super) default_track: String,
    pub(super) solve_mode: String,
    pub(super) bind_graph: SemanticGraph,
    pub(super) patch: CausalPatch,
    pub(super) bound_symbols: Vec<ket_lang::BoundSymbol>,
    pub(super) touched_base_node_ids: BTreeSet<NodeId>,
    pub(super) rendered_codes: Vec<String>,
    pub(super) auth: LandingAuthorization,
    pub(super) cosigner_grant: Option<(ActorKeyPair, Option<ShortLivedCert>)>,
    pub(super) fresh: bool,
    pub(super) preview_dir: Option<tempfile::TempDir>,
}

/// Result of shared MCP edit candidate planning and policy preflight.
pub(super) enum McpEditPlanOutcome {
    Rejected(Value),
    Ready(Box<PreparedMcpEditCandidate>),
}

/// Open a read-only preview chunk store overlay rooted inside `scratch_root/.ket/objects/chunks`.
pub(crate) fn open_preview_chunk_store(
    base_store: &ChunkStore,
    scratch_root: &Path,
) -> ChunkStore {
    base_store.preview(&scratch_root.join(".ket/objects/chunks"))
}

fn dir_has_any_file(path: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(path) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if dir_has_any_file(&p) {
                return true;
            }
        } else {
            return true;
        }
    }
    false
}

/// When a non-mutating check wrote new preview chunks into `scratch_root`, hydrate any
/// additional chunks referenced by `graph` from `base_store` into `scratch_root` and point
/// `graph` at `scratch_root` so verification reads both committed and preview blobs without
/// mutating `.ket/objects/`.
pub(crate) fn attach_preview_store_if_needed(
    graph: &mut SemanticGraph,
    base_store: &ChunkStore,
    scratch_root: &Path,
) -> Result<(), String> {
    let preview_chunks = scratch_root.join(".ket/objects/chunks");
    if !dir_has_any_file(&preview_chunks) {
        return Ok(());
    }
    let scratch_store = ChunkStore::open(scratch_root)?;
    for node in graph.nodes.values() {
        let Some(blob_ref) = node.blob_ref.as_deref() else {
            continue;
        };
        if blob_ref
            .chunk_manifest
            .as_deref()
            .is_some_and(|m| scratch_store.has_manifest_file(m))
        {
            continue;
        }
        let Ok((manifest_hashes, chunk_hashes)) = base_store.collect_closure_for_blob_ref(blob_ref)
        else {
            continue;
        };
        for manifest_sha in &manifest_hashes {
            if !scratch_store.has_manifest_file(manifest_sha) {
                if let Ok(raw) = base_store.get_manifest_raw(manifest_sha) {
                    scratch_store.put_manifest_raw(manifest_sha, &raw)?;
                }
            }
        }
        for chunk_sha in &chunk_hashes {
            if !scratch_store.has_chunk_file(chunk_sha) {
                if let Ok(bytes) = base_store.get_chunk_verified(chunk_sha) {
                    scratch_store.put_chunk(chunk_sha, &bytes)?;
                }
            }
        }
    }
    *graph = std::mem::take(graph).with_store_root(scratch_root);
    Ok(())
}

impl KetWorkspaceServer {
    /// Load non-authoritative blocked-landing recovery records (newest last).
    ///
    /// Returns an empty list if no recovery file exists or if it is unreadable/corrupt so
    /// non-authoritative recovery state can never break workspace startup or consensus.
    /// Records whose patch ID belongs to a published patch are dropped so recovery never
    /// attributes a blocked candidate to an authoritative patch.
    pub fn load_blocked_landings(&self) -> Vec<BlockedLandingRecord> {
        let path = blocked_landings_path(&self.store_root);
        let Ok(raw) = fs::read(&path) else {
            return Vec::new();
        };
        let mut records: Vec<BlockedLandingRecord> =
            serde_json::from_slice(&raw).unwrap_or_default();
        records.retain(|rec| {
            !self.has_committed_patch(&rec.patch_id)
                && !self.finality.records.contains_key(&rec.patch_id)
        });
        records
    }

    /// Persist a redacted, non-authoritative recovery record when a local landing is blocked
    /// before publication (e.g. probe failure, timeout, cancellation, or missing runner).
    ///
    /// Never modifies `.ket/state.json`, `.ket/log.jsonl`, or `disk_revision`, and omits
    /// patch payloads whenever any mutated node is confidential.
    pub(crate) fn record_blocked_landing(
        &self,
        patch: &CausalPatch,
        target_track: &str,
        verification: &VerificationResult,
    ) {
        let ket_dir = self.store_root.join(".ket");
        if !ket_dir.is_dir() {
            return;
        }
        let redaction = self.redaction_snapshot();
        let reason = redaction.redact_text(&format_blocked_verification_reason(verification));
        let counterexamples: Vec<CounterexampleTrace> = verification
            .witness_results
            .iter()
            .filter_map(|w| w.counterexample.as_ref())
            .map(|ce| redact_counterexample(ce, &redaction))
            .collect();
        let bind_graph = self.repo.graph_at_frontier(&patch.base_frontier);
        let preserved_patch = (!patch_touches_confidential(patch, bind_graph, &self.repo.graph))
            .then(|| patch.clone());
        let record = BlockedLandingRecord {
            patch_id: patch.id.clone(),
            actor_id: patch.author.clone(),
            base_frontier: patch.base_frontier.clone(),
            target_track: target_track.to_string(),
            reason,
            created_at: unix_now_secs(),
            patch: preserved_patch,
            counterexamples,
        };
        let mut records = self.load_blocked_landings();
        records.retain(|existing| existing.patch_id != record.patch_id);
        records.push(record);
        if records.len() > MAX_BLOCKED_LANDING_RECORDS {
            let drain = records.len() - MAX_BLOCKED_LANDING_RECORDS;
            records.drain(0..drain);
        }
        let recovery_file = blocked_landings_path(&self.store_root);
        if let Some(parent) = recovery_file.parent() {
            if fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        if let Ok(encoded) = serde_json::to_vec_pretty(&records) {
            let _ = crate::write_atomic(&recovery_file, &encoded);
        }
    }

    /// Format a lens authority lookup error identically for `ket check` and `ket land`.
    pub(crate) fn format_lens_authority_error(
        actor_id: &str,
        reason: &str,
        decision: Option<ket_crypto::CertDecision>,
    ) -> String {
        match (reason, decision) {
            (_, Some(d)) => format!("Certificate rejected: {}", d.as_oracle_str()),
            ("actor_revoked", _) => format!("Actor {actor_id} is revoked"),
            ("certificate_required", _) => "Actor revoked or requires a certificate".to_string(),
            ("cert_actor_mismatch", _) => format!("Certificate does not match actor {actor_id}"),
            _ => format!("Unknown actor {actor_id}: actor is not registered"),
        }
    }

    /// Resolve lens actor credentials and verify base landing authority (`canLandLens` and track).
    pub(crate) fn preflight_lens_actor(
        &self,
        actor_id: &str,
        cert: Option<&ShortLivedCert>,
        target_track: &str,
    ) -> Result<(ActorKeyPair, access::EffectivePolicy), PolicyPreflightDenial> {
        let cert_val = match cert {
            Some(c) => serde_json::to_value(c).map_err(|e| PolicyPreflightDenial::new(e.to_string()))?,
            None => Value::Null,
        };
        let (key, eff) = self
            .resolve_actor_authority(actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                PolicyPreflightDenial::new(Self::format_lens_authority_error(
                    actor_id, &reason, decision,
                ))
            })?;
        if !eff.policy.can_land_lens {
            return Err(PolicyPreflightDenial::new(format!(
                "Actor {actor_id} lacks local lens landing capability (canLandLens)"
            )));
        }
        if !self.tracks.tracks.contains_key(target_track) {
            return Err(PolicyPreflightDenial::new(format!(
                "Unknown track: {target_track}"
            )));
        }
        Ok((key, eff))
    }

    /// Execute the complete authority and policy preflight shared by lens `ket check` and
    /// `ket land`, excluding cryptographic signature verification and state publication.
    pub(crate) fn preflight_lens_patch(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        target_track: &str,
        bind_graph: &SemanticGraph,
        candidate: &ket_core::KetRepo,
    ) -> Result<(ActorKeyPair, access::EffectivePolicy), PolicyPreflightDenial> {
        let actor_id = &patch.author;
        let (key, eff) = self.preflight_lens_actor(actor_id, cert, target_track)?;
        self.validate_patch_paths(patch)
            .map_err(PolicyPreflightDenial::new)?;
        self.validate_causal_parents_in(patch, candidate)
            .map_err(PolicyPreflightDenial::new)?;
        edit::postcheck_ops_policy(
            bind_graph,
            &self.repo.graph,
            &patch.mutates,
            &eff.policy,
            actor_id,
        )
        .map_err(PolicyPreflightDenial::new)?;
        if let Err(detail) = self
            .validate_patch_info_flow_against(bind_graph, patch)
            .and_then(|()| self.validate_patch_info_flow_against(&self.repo.graph, patch))
        {
            let red = self.redaction_snapshot();
            return Err(PolicyPreflightDenial::new(format!(
                "Information-flow violation rejected patch: {}",
                red.redact_text(&detail)
            )));
        }
        self.verify_lens_effect_edges(patch)
            .map_err(PolicyPreflightDenial::new)?;
        self.check_pending_authorization(patch)
            .map_err(PolicyPreflightDenial::new)?;
        if self
            .tracks
            .tracks
            .get(target_track)
            .is_some_and(|t| t.require_approval)
            && !patch.co_signed
        {
            return Err(PolicyPreflightDenial::new(format!(
                "Direct landing into {target_track} requires independent approval"
            )));
        }
        let decision = eff.authorize(self, patch, target_track);
        if decision != AuthDecision::Allowed {
            return Err(PolicyPreflightDenial::with_decision(
                format!("Security policy rejected lens patch: {decision:?}"),
                decision,
            ));
        }
        Ok((key, eff))
    }
}

/// Immutable, revision-consistent policy/authority snapshot captured under `.ket/lock`
/// so lens dry-run preflight (`preflight_lens_patch`) can run completely outside
/// `.ket/lock` and workspace mutexes (including effect-edge re-derivation via language workers).
#[derive(Clone)]
pub(crate) struct DetachedLensPreflight {
    eff: access::EffectivePolicy,
    stepped_with_cert: bool,
    stepped_without_cert: bool,
    actor_requires_approval: bool,
    track_requires_approval: bool,
    protected_spec_patterns: Vec<String>,
    goals: super::GoalRegistry,
    require_explicit_goals: bool,
    info_flow_ctx: super::InfoFlowContext,
    redaction: ket_core::RedactionRegistry,
    workspace_id: String,
    excised_patch_ids: BTreeSet<String>,
    live_graph: SemanticGraph,
}

impl std::fmt::Debug for DetachedLensPreflight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedLensPreflight")
            .field("workspace_id", &self.workspace_id)
            .field("track_requires_approval", &self.track_requires_approval)
            .finish_non_exhaustive()
    }
}

impl DetachedLensPreflight {
    pub(crate) fn preflight_patch(
        &self,
        patch: &CausalPatch,
        target_track: &str,
        bind_graph: &SemanticGraph,
        candidate: &ket_core::KetRepo,
        registry: &ket_lang::LanguageRegistry,
    ) -> Result<(), PolicyPreflightDenial> {
        let actor_id = &patch.author;
        super::validate_patch_paths_on_graph(&self.live_graph, patch)
            .map_err(PolicyPreflightDenial::new)?;
        let mut seen = BTreeSet::new();
        for parent in &patch.parents {
            if parent.is_empty() {
                return Err(PolicyPreflightDenial::new(format!(
                    "Invalid causal parent of {}: parent ID cannot be empty",
                    patch.id
                )));
            }
            if parent == &patch.id {
                return Err(PolicyPreflightDenial::new(format!(
                    "Invalid causal parent {parent} of {}: self-reference is not permitted",
                    patch.id
                )));
            }
            if !seen.insert(parent.as_str()) {
                return Err(PolicyPreflightDenial::new(format!(
                    "Invalid causal parent {parent} of {}: duplicate parent ID",
                    patch.id
                )));
            }
            if !candidate.dag.parents_by_patch.contains_key(parent)
                && !self.excised_patch_ids.contains(parent)
            {
                return Err(PolicyPreflightDenial::new(format!(
                    "Invalid causal parent {parent} of {}: unknown patch ID",
                    patch.id
                )));
            }
        }
        edit::postcheck_ops_policy(
            bind_graph,
            &self.live_graph,
            &patch.mutates,
            &self.eff.policy,
            actor_id,
        )
        .map_err(PolicyPreflightDenial::new)?;
        if let Err(detail) = ket_core::validate_patch_info_flow(
            bind_graph,
            patch,
            Some(&self.info_flow_ctx),
        )
        .and_then(|()| {
            ket_core::validate_patch_info_flow(
                &self.live_graph,
                patch,
                Some(&self.info_flow_ctx),
            )
        })
        .map_err(|violations| ket_core::format_info_flow_violations(&violations))
        {
            return Err(PolicyPreflightDenial::new(format!(
                "Information-flow violation rejected patch: {}",
                self.redaction.redact_text(&detail)
            )));
        }
        KetWorkspaceServer::verify_lens_effect_edges_on(candidate, registry, patch)
            .map_err(PolicyPreflightDenial::new)?;
        if let Some(ref auth) = patch.authorization {
            if auth.version != 1 || auth.workspace_id != self.workspace_id {
                return Err(PolicyPreflightDenial::new(format!(
                    "Invalid workspace or authorization version for pending patch {}",
                    patch.id
                )));
            }
            let digest = patch_digest_sha512(patch).map_err(PolicyPreflightDenial::new)?;
            if auth.patch_digest_sha512 != digest {
                return Err(PolicyPreflightDenial::new(format!(
                    "Authorization digest mismatch for pending patch {}",
                    patch.id
                )));
            }
        } else if patch.co_signed {
            return Err(PolicyPreflightDenial::new(format!(
                "Pending patch {} sets co_signed without a LandingAuthorization envelope",
                patch.id
            )));
        }
        if self.track_requires_approval && !patch.co_signed {
            return Err(PolicyPreflightDenial::new(format!(
                "Direct landing into {target_track} requires independent approval"
            )));
        }
        let decision = self.authorize_detached(patch, target_track);
        if decision != AuthDecision::Allowed {
            return Err(PolicyPreflightDenial::with_decision(
                format!("Security policy rejected lens patch: {decision:?}"),
                decision,
            ));
        }
        Ok(())
    }

    fn authorize_detached(&self, patch: &CausalPatch, track: &str) -> AuthDecision {
        if self.stepped_with_cert && !patch.co_signed {
            return access::deny("approval_required");
        }
        if let Some(scope) = self.eff.cert.as_ref().and_then(|c| c.scope.as_ref()) {
            if scope.check_goal(patch).is_err() {
                return access::deny("goal_out_of_scope");
            }
            if !access::allows(&scope.allowed_tracks, track) {
                return access::deny("track_out_of_scope");
            }
            if scope.require_approval && !patch.co_signed {
                return access::deny("approval_required");
            }
            if !self.eff.covers_patch_modules_on_graph(&self.live_graph, patch) {
                return access::deny("module_out_of_scope");
            }
        }
        if patch.goal_id.as_ref().is_some_and(|id| {
            !super::goals::valid(id)
                || self
                    .goals
                    .get(id)
                    .map_or(self.require_explicit_goals, |g| {
                        g.status == super::GoalStatus::Aborted
                    })
        }) {
            return access::deny("unknown_or_aborted_goal");
        }
        if (self.stepped_without_cert || self.actor_requires_approval) && !patch.co_signed {
            return access::deny("approval_required");
        }
        let mut touched = BTreeSet::new();
        for op in &patch.mutates {
            let target_id = op.target_node_id();
            touched.insert(target_id.to_string());
            if let ket_core::GraphOp::AddNode { node } = op {
                if let Some(ref fp) = node.file_path {
                    touched.insert(fp.to_string());
                    touched.insert(format!("suite:{fp}"));
                }
                if node.kind == ket_core::NodeKind::Asset {
                    touched.insert(node.name.clone());
                    touched.insert(format!("suite:{}", node.name));
                }
            }
            if let Some(node) = self.live_graph.get_node(target_id) {
                if let Some(ref fp) = node.file_path {
                    touched.insert(fp.to_string());
                    touched.insert(format!("suite:{fp}"));
                }
                if node.kind == ket_core::NodeKind::Asset {
                    touched.insert(node.name.clone());
                    touched.insert(format!("suite:{}", node.name));
                }
            }
        }
        let touched_vec: Vec<String> = touched.into_iter().collect();
        ket_crypto::authorize_patch_with_context(
            &self.eff.policy,
            patch,
            &self.protected_spec_patterns,
            &touched_vec,
        )
    }
}

impl KetWorkspaceServer {
    pub(crate) fn capture_detached_lens_preflight(
        &self,
        actor_id: &str,
        cert: Option<&ShortLivedCert>,
        target_track: &str,
    ) -> Result<DetachedLensPreflight, PolicyPreflightDenial> {
        let (_key, eff) = self.preflight_lens_actor(actor_id, cert, target_track)?;
        let stepped_with_cert = self.stepped(actor_id, eff.cert.as_ref());
        let stepped_without_cert = self.stepped(actor_id, None);
        let actor_requires_approval = self.access.require_approval.contains(actor_id);
        let track_requires_approval = self
            .tracks
            .tracks
            .get(target_track)
            .is_some_and(|t| t.require_approval);
        Ok(DetachedLensPreflight {
            eff,
            stepped_with_cert,
            stepped_without_cert,
            actor_requires_approval,
            track_requires_approval,
            protected_spec_patterns: self.protected_spec_patterns(),
            goals: self.goals.clone(),
            require_explicit_goals: self.require_explicit_goals,
            info_flow_ctx: self.build_info_flow_context(),
            redaction: self.redaction_snapshot(),
            workspace_id: self.workspace_id(),
            excised_patch_ids: self.excised_patch_ids.clone(),
            live_graph: self.repo.graph.clone(),
        })
    }

    /// Build a [`CandidateFingerprint`] describing a prepared candidate graph and its patches.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn candidate_fingerprint(
        &self,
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
            patch_digests.push(patch_digest_sha512(patch)?);
        }
        Ok(CandidateFingerprint {
            workspace_id: self.workspace_id(),
            base_frontier,
            live_frontier,
            target_track,
            actor_id,
            candidate_merkle_root: candidate_graph.merkle_root_hex(),
            patch_digests,
            fresh,
        })
    }

    /// Shared candidate planning and authority/policy preflight for MCP `ket_check` (edit mode)
    /// and `ket_land` / `ket_edit`, keeping signing and publication exclusive to `ket_land`.
    pub(super) fn prepare_mcp_edit_candidate(
        &mut self,
        tool_name: &str,
        args: &Value,
        mode: McpEditPlanMode,
    ) -> Result<McpEditPlanOutcome, String> {
        let is_check = mode == McpEditPlanMode::Check;
        let prepare_only = mode == McpEditPlanMode::PrepareOnly;
        let actor_id = match args["actorId"]
            .as_str()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            Some(id) => id.to_string(),
            None if is_check => "agent".to_string(),
            None => return Ok(McpEditPlanOutcome::Rejected(self.reject("", "actorId is required"))),
        };

        let access_start = Instant::now();
        let (key, effective_policy) = match self.actor_credentials(&actor_id, args) {
            Ok(credentials) => credentials,
            Err(mut rejection) => {
                self.last_phase_timings.access_check_us +=
                    ket_core::PhaseTimings::elapsed_us(access_start);
                if is_check {
                    let reason = rejection["reason"]
                        .as_str()
                        .unwrap_or("security_rejected")
                        .to_string();
                    rejection["dryRun"] = json!(true);
                    rejection["summary"] =
                        json!(diagnostics::format_rejection_summary(&reason, None));
                }
                return Ok(McpEditPlanOutcome::Rejected(rejection));
            }
        };
        self.last_phase_timings.access_check_us +=
            ket_core::PhaseTimings::elapsed_us(access_start);

        if args["injectSecrets"].as_bool() == Some(true)
            && effective_policy.policy.allowed_secret_scopes.is_empty()
        {
            let mut rejection = reject_read("secret_injection_denied", None);
            if is_check {
                rejection["dryRun"] = json!(true);
                rejection["summary"] = json!(diagnostics::format_rejection_summary(
                    "secret_injection_denied",
                    None
                ));
            }
            return Ok(McpEditPlanOutcome::Rejected(rejection));
        }

        let specs = ket_lang::surgical::parse_change_specs(args, tool_name)?;
        let intent = args["intent"]
            .as_str()
            .unwrap_or(if is_check {
                "dry_run_check"
            } else {
                "Semantic edit"
            })
            .to_string();
        let solve_mode = args["solveMode"].as_str().unwrap_or_else(|| {
            if args["solve"].as_bool() == Some(false) {
                "queue"
            } else {
                "immediate"
            }
        });
        if !matches!(solve_mode, "immediate" | "queue") {
            return Err(format!(
                "Unsupported solveMode '{solve_mode}': expected 'immediate' or 'queue'"
            ));
        }
        let default_track = self.default_landing_track();
        let target_track = args["targetTrack"]
            .as_str()
            .unwrap_or(default_track.as_str())
            .to_string();
        let fresh = match args.get("fresh") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(format!("{tool_name}: `fresh` must be a boolean")),
        };

        let actor_reads = self.read_tracking.for_actor(&actor_id);
        let effective_base_frontier = edit::resolve_batch_base_frontier(
            &self.repo,
            &specs,
            &actor_reads,
            args["baseFrontier"].as_str(),
        );
        let bind_graph = if let Some(g) = self.repo.graph_at_frontier(&effective_base_frontier) {
            g.clone()
        } else {
            self.load_frontier_snapshot_readonly(&effective_base_frontier)?
                .unwrap_or_else(|| self.repo.graph.clone())
        };

        if let Err(reason) = edit::precheck_change_specs_policy(
            &self.repo.graph,
            &specs,
            &effective_policy.policy,
            &actor_id,
        )
        .and_then(|()| {
            edit::precheck_change_specs_policy(
                &bind_graph,
                &specs,
                &effective_policy.policy,
                &actor_id,
            )
        }) {
            if is_check {
                self.metrics.record("security_rejected", None, &actor_id);
                self.security.send(
                    Kind::CapabilityDenial,
                    &actor_id,
                    &self.security_context(&actor_id),
                    "check_denied",
                );
                let mut rejection = reject_read(&reason, None);
                rejection["dryRun"] = json!(true);
                rejection["summary"] =
                    json!(diagnostics::format_rejection_summary(&reason, None));
                return Ok(McpEditPlanOutcome::Rejected(rejection));
            }
            return Ok(McpEditPlanOutcome::Rejected(self.reject(&actor_id, &reason)));
        }

        let parents = match parse_explicit_parents(args)? {
            Some(explicit) => explicit,
            None => self.repo.causal_heads_at(&effective_base_frontier),
        };

        let preserve_source = args["preserveSource"].as_bool().unwrap_or_else(|| {
            args["projectionMode"]
                .as_str()
                .is_none_or(|mode| !mode.eq_ignore_ascii_case("personal"))
        });
        let compile_start = Instant::now();
        let (preview_dir, compiled) = if is_check {
            let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
            let preview_store =
                open_preview_chunk_store(self.object_store.chunk_store(), scratch.path());
            let compiled = ket_lang::surgical::compile_change_specs_with_mode(
                &self.registry,
                &bind_graph,
                &specs,
                Some(&preview_store),
                preserve_source,
            )?;
            (Some(scratch), compiled)
        } else {
            let compiled = ket_lang::surgical::compile_change_specs_with_mode(
                &self.registry,
                &bind_graph,
                &specs,
                Some(self.object_store.chunk_store()),
                preserve_source,
            )?;
            (None, compiled)
        };
        self.last_phase_timings.preparation_us +=
            ket_core::PhaseTimings::elapsed_us(compile_start);

        if let Err(reason) = edit::postcheck_ops_policy(
            &bind_graph,
            &self.repo.graph,
            &compiled.ops,
            &effective_policy.policy,
            &actor_id,
        ) {
            if is_check {
                self.metrics.record("security_rejected", None, &actor_id);
                self.security.send(
                    Kind::CapabilityDenial,
                    &actor_id,
                    &self.security_context(&actor_id),
                    "check_denied",
                );
                let mut rejection = reject_read(&reason, None);
                rejection["dryRun"] = json!(true);
                rejection["summary"] =
                    json!(diagnostics::format_rejection_summary(&reason, None));
                return Ok(McpEditPlanOutcome::Rejected(rejection));
            }
            return Ok(McpEditPlanOutcome::Rejected(self.reject(&actor_id, &reason)));
        }

        let correlation = ket_core::PatchCorrelation::from_args(args)?;
        let patch_id = if is_check {
            "__ket_check_dry_run__".to_string()
        } else {
            correlation
                .operation_patch_id(&actor_id)
                .unwrap_or_else(|| format!("p_{}_{}", self.patch_counter + 1, actor_id))
        };
        let read_deps: Vec<NodeId> = actor_reads.into_keys().collect();
        let removed_witnesses: Vec<String> =
            if let Some(arr) = args["removedWitnesses"].as_array() {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            } else {
                Vec::new()
            };
        let mut patch = CausalPatch {
            metadata: correlation.metadata,
            id: patch_id.clone(),
            author: actor_id.clone(),
            intent,
            goal_id: correlation.goal_id,
            base_frontier: effective_base_frontier,
            parents,
            assumes: compiled.assumes,
            mutates: compiled.ops,
            witnesses: parse_witnesses_arg(args)?,
            principal: Some(Principal {
                actor_id: actor_id.clone(),
                actor_type: if self.human_actors.contains(&actor_id) {
                    ActorType::Human
                } else {
                    ActorType::Agent
                },
                delegated_by: "ket-operator".to_string(),
                session_id: correlation.session_id,
            }),
            signature: if is_check {
                None
            } else {
                args["clientSignature"].as_str().map(String::from)
            },
            read_deps,
            removed_witnesses,
            co_signed: false,
            authorization: None,
        };

        self.validate_patch_paths(&patch)?;
        self.validate_causal_parents(&patch)?;
        if !prepare_only {
            self.inspect_effects(&patch, effective_policy.cert.as_ref())?;
        }
        if let Err(detail) = self
            .validate_patch_info_flow_against(&bind_graph, &patch)
            .and_then(|()| self.validate_patch_info_flow_against(&self.repo.graph, &patch))
        {
            let red = self.redaction_snapshot();
            let redacted_detail = red.redact_text(&detail);
            self.metrics
                .record_redacted("security_rejected", None, &patch_id, &red);
            if is_check {
                return Ok(McpEditPlanOutcome::Rejected(json!({
                    "ok": false,
                    "dryRun": true,
                    "status": "security_rejected",
                    "reason": "information_flow_violation",
                    "detail": redacted_detail,
                    "summary": diagnostics::format_rejection_summary(
                        "information_flow_violation",
                        Some(&redacted_detail),
                    ),
                })));
            }
            return Ok(McpEditPlanOutcome::Rejected(json!({
                "ok": false,
                "status": "security_rejected",
                "patchId": patch_id,
                "reason": "information_flow_violation",
                "detail": redacted_detail,
            })));
        }

        let (auth, cosigner_grant) = match self.bind_landing_authorization(
            &effective_policy,
            &mut patch,
            &target_track,
            solve_mode,
            args,
            prepare_only,
        ) {
            Ok(res) => res,
            Err(reason) => {
                if is_check {
                    return Ok(McpEditPlanOutcome::Rejected(json!({
                        "ok": false,
                        "dryRun": true,
                        "status": "security_rejected",
                        "reason": reason,
                        "summary": diagnostics::format_rejection_summary(&reason, None),
                    })));
                }
                self.metrics.record("security_rejected", None, &actor_id);
                return Ok(McpEditPlanOutcome::Rejected(json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": reason,
                })));
            }
        };

        if self
            .tracks
            .tracks
            .get(&target_track)
            .is_some_and(|t| t.require_approval)
            && !patch.co_signed
        {
            let reason = format!("Direct landing into {target_track} requires independent approval");
            self.metrics.record("security_rejected", None, &actor_id);
            if is_check {
                return Ok(McpEditPlanOutcome::Rejected(json!({
                    "ok": false,
                    "dryRun": true,
                    "status": "security_rejected",
                    "reason": reason,
                    "summary": diagnostics::format_rejection_summary(&reason, None),
                })));
            }
            return Ok(McpEditPlanOutcome::Rejected(json!({
                "ok": false,
                "status": "security_rejected",
                "reason": reason,
            })));
        }

        let decision = effective_policy.authorize(self, &patch, &target_track);
        if decision != AuthDecision::Allowed {
            let mut ctx = self
                .security_context(&actor_id)
                .certificate(effective_policy.cert.as_ref());
            if !is_check {
                ctx.patch_id = Some(patch_id.clone());
            }
            self.security.send(
                if matches!(decision, AuthDecision::DeniedProtectedWitness { .. }) {
                    Kind::ProtectedWitnessAttempt
                } else {
                    Kind::CapabilityDenial
                },
                &actor_id,
                &ctx,
                if is_check {
                    "check_denied"
                } else {
                    "patch_denied"
                },
            );
            if is_check {
                let reason = format!("{decision:?}");
                return Ok(McpEditPlanOutcome::Rejected(json!({
                    "ok": false,
                    "dryRun": true,
                    "status": "security_rejected",
                    "opCount": patch.mutates.len(),
                    "boundSymbols": compiled.bound_symbols,
                    "authDecision": decision,
                    "summary": diagnostics::format_rejection_summary(
                        "authorization_denied",
                        Some(&reason),
                    ),
                })));
            }
            self.metrics.record("security_rejected", None, &patch_id);
            return Ok(McpEditPlanOutcome::Rejected(json!({
                "ok": false,
                "status": "security_rejected",
                "patchId": patch_id,
                "decision": decision,
            })));
        }

        if !self.tracks.tracks.contains_key(&target_track) {
            return Err(format!("Unknown track: {target_track}"));
        }

        Ok(McpEditPlanOutcome::Ready(Box::new(
            PreparedMcpEditCandidate {
                actor_id,
                key,
                effective_policy,
                target_track,
                default_track,
                solve_mode: solve_mode.to_string(),
                bind_graph,
                patch,
                bound_symbols: compiled.bound_symbols,
                touched_base_node_ids: compiled.touched_base_node_ids,
                rendered_codes: compiled.rendered_codes,
                auth,
                cosigner_grant,
                fresh,
                preview_dir,
            },
        )))
    }
}
