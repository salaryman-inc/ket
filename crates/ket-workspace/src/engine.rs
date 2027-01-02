//! Transport-independent Ket workspace engine interfaces.
//!
//! This module defines the shared contract consumed by embedded CLI commands,
//! foreground MCP servers, local services (`ket-daemon`), and hosted adapters
//! (`ket-server`). Graph algebra stays in `ket-core`; caller signing keys stay
//! outside hosting interfaces; read-only review runs without starting workers
//! or requiring a local listener/service.

use crate::error::{WorkspaceError, WorkspaceResult};
use crate::transaction::{self, Transaction};
use crate::workspace::bundles::ProposalReviewView;
use crate::workspace::{
    check_tool_profile, classify_node_read_access, dry_check_human_lens, evaluate_lens_check_edit,
    KetWorkspaceServer, LensCheckEditReport, LensCheckEditRequest, LensCheckReport,
    LensPatchOutcome, LensPatchSubmission, NodeReadAccess, ReadOnlyWorkspaceSnapshot,
    ReviewedOffer,
};
use ket_core::{
    CausalPatch, FrontierId, PersistedTrackState, RedactionRegistry, SemanticGraph, SemanticNode,
    TrackManager, VerificationResult, Witness,
};
use ket_crypto::persistence::WorkspaceLock;
use ket_crypto::{CapabilityPolicy, LogEntry, ShortLivedCert};
use ket_lang::suites::TestPolicy;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Compute the canonical workspace identifier for a genesis [`SemanticGraph`].
pub fn workspace_id_for_genesis(genesis_graph: &SemanticGraph) -> String {
    format!("ket-ws-v1:{}", genesis_graph.merkle_root_hex())
}

/// Read the canonical genesis workspace identifier (`ket-ws-v1:<merkle_root>`) in O(1).
///
/// Inspects `.ket/checkpoints/genesis.json` strictly read-only without hydrating node
/// headers, acquiring `.ket/lock`, or mutating disk state.
pub fn read_genesis_workspace_id(store_root: &Path) -> Result<Option<String>, String> {
    let ket_dir = store_root.join(".ket");
    if !ket_dir.is_dir() {
        return Ok(None);
    }
    let object_store = crate::object_store::ContentObjectStore::open_readonly(store_root)?;
    let Some(cp) = object_store.load_checkpoint_meta("genesis")? else {
        return Ok(None);
    };
    if cp.merkle_root_hex.is_empty() {
        return Ok(None);
    }
    Ok(Some(format!("ket-ws-v1:{}", cp.merkle_root_hex)))
}

/// Recover any pending `.ket/transaction.json` journal on disk using crash-safe
/// idempotent redo/rollback semantics.
pub fn recover_workspace_transaction(
    store_root: &Path,
    key_home: Option<&Path>,
) -> Result<(), String> {
    recover_workspace_transaction_typed(store_root, key_home).map_err(WorkspaceError::into_message)
}

/// Recover any pending `.ket/transaction.json` journal on disk, returning a typed
/// [`WorkspaceError`] on lock contention or storage integrity failure.
pub fn recover_workspace_transaction_typed(
    store_root: &Path,
    key_home: Option<&Path>,
) -> WorkspaceResult<()> {
    let ket_dir = store_root.join(".ket");
    if !ket_dir.is_dir() {
        return Err(WorkspaceError::missing_dependency(format!(
            "No .ket workspace found at {}",
            store_root.display()
        )));
    }
    let lock = WorkspaceLock::acquire(&ket_dir).map_err(|err| {
        if err.to_ascii_lowercase().contains("lock") {
            WorkspaceError::resource_limit(err)
        } else {
            WorkspaceError::from_legacy_message(err)
        }
    })?;
    let res = Transaction::recover_with_key_home(store_root, key_home)
        .map_err(WorkspaceError::integrity_error);
    drop(lock);
    res
}

/// Return `true` when `store_root/.ket/transaction.json` exists and awaits recovery.
pub fn has_pending_transaction(store_root: &Path) -> bool {
    transaction::has_pending_journal(&store_root.join(".ket"))
}

/// Compute the on-disk SHA-512 workspace revision digest across committed `.ket/` files.
pub fn workspace_revision(store_root: &Path) -> Result<[u8; 64], String> {
    transaction::revision(&store_root.join(".ket"))
}

/// Compute the hex-encoded on-disk workspace revision identifier.
pub fn workspace_revision_id(store_root: &Path) -> Result<String, String> {
    workspace_revision(store_root).map(hex::encode)
}

/// Transport-independent submission channel for landing pre-signed patches and
/// invoking workspace tools (for example via a local loopback daemon or custom adapter).
///
/// Caller signing keys remain strictly outside this interface; only already-signed
/// patches and prepared/signed tool arguments cross the transport boundary.
pub trait WorkspaceSubmissionTransport {
    /// Submit a caller-signed [`CausalPatch`] (with optional short-lived certificate)
    /// to be reconciled, verified, and committed by the workspace host.
    fn land_signed_patch(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String>;

    /// Submit a signed patch, rejecting unsupported fresh verification requests.
    fn land_signed_patch_with_options(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        if fresh {
            return Err("This transport does not support fresh verification".into());
        }
        self.land_signed_patch(patch, cert)
    }

    /// Submit a caller-signed [`CausalPatch`] (with optional short-lived certificate)
    /// returning a structured [`WorkspaceError`] on failure.
    fn land_signed_patch_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> WorkspaceResult<LensPatchOutcome> {
        self.land_signed_patch(patch, cert)
            .map_err(WorkspaceError::from_legacy_message)
    }

    /// Submit a signed patch with options, returning a structured [`WorkspaceError`] on failure.
    fn land_signed_patch_with_options_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> WorkspaceResult<LensPatchOutcome> {
        self.land_signed_patch_with_options(patch, cert, fresh)
            .map_err(WorkspaceError::from_legacy_message)
    }

    /// Submit a signed patch with options and return any actual verification evidence reported by
    /// the transport. Transports that do not report evidence leave `evidence` as `None`.
    fn land_signed_patch_with_evidence(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        self.land_signed_patch_with_options(patch, cert, fresh)
            .map(LensPatchSubmission::without_evidence)
    }

    /// Submit a signed patch with options and return any actual verification evidence, returning a
    /// structured [`WorkspaceError`] on failure.
    fn land_signed_patch_with_evidence_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> WorkspaceResult<LensPatchSubmission> {
        self.land_signed_patch_with_evidence(patch, cert, fresh)
            .map_err(WorkspaceError::from_legacy_message)
    }

    /// Invoke a workspace MCP tool by name with JSON arguments.
    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String>;

    /// Invoke a workspace MCP tool by name returning a structured [`WorkspaceError`] on failure.
    fn call_tool_typed(&self, name: &str, args: &Value) -> WorkspaceResult<Value> {
        self.call_tool(name, args)
            .map_err(WorkspaceError::from_legacy_message)
    }

    /// Optional lock filename inside `.ket/` to serialize concurrent submissions
    /// through an out-of-process host (e.g., `Some("daemon.land.lock")`).
    fn submission_lock_name(&self) -> Option<&str> {
        None
    }
}

/// Transport-independent storage, locking, transaction recovery, and persistence API.
pub trait WorkspaceTransactionApi {
    /// Acquire the workspace lock, recover any pending journal, and reload if disk changed.
    fn lock_current_transaction(&mut self) -> Result<WorkspaceLock, String>;

    /// Return the hex-encoded revision digest of the current durable `.ket/` state.
    fn disk_revision_id(&self) -> Result<String, String>;

    /// Atomically commit metadata, audit log, and checkpoints to durable storage.
    fn persist_workspace_transaction(&self) -> Result<(), String>;
}

/// Transport-independent history and deterministic frontier replay API.
pub trait WorkspaceHistoryApi {
    /// Return the current frontier label (for example `"F0"`, `"F1"`).
    fn frontier_id(&self) -> FrontierId;

    /// Return the current monotonic frontier index.
    fn frontier_index(&self) -> usize;

    /// Return the hex-encoded Merkle root of the current frontier graph.
    fn merkle_root_hex(&self) -> String;

    /// Reconstruct or fetch the [`SemanticGraph`] at historical `frontier`.
    fn replay_frontier_graph(&self, frontier: &str) -> Result<Option<SemanticGraph>, String>;

    /// Return committed audit log entries in causal append order.
    fn committed_log_entries(&self) -> Result<Vec<LogEntry>, String>;
}

/// Transport-independent authorization and granular read-filtering API.
pub trait WorkspaceAuthorizationApi {
    /// Resolve the effective [`CapabilityPolicy`] for `actor_id` given request arguments
    /// (including optional short-lived certificates and CRL checks).
    fn resolve_actor_policy(&self, actor_id: &str, args: &Value)
        -> Result<CapabilityPolicy, String>;

    /// Classify read visibility for `node` under an optional effective read policy.
    fn classify_node_read(
        &self,
        node: &SemanticNode,
        policy: Option<&CapabilityPolicy>,
    ) -> NodeReadAccess;

    /// Verify whether `tool_name` is permitted under this workspace's MCP profile.
    fn authorize_tool(&self, tool_name: &str) -> Result<(), String>;
}

/// Transport-independent lens reconciliation and conflict/superposition API.
pub trait WorkspaceReconciliationApi {
    /// Evaluate a single-file lens edit against the current frontier without mutating state.
    fn check_lens_edit(&self, req: &LensCheckEditRequest) -> Result<LensCheckEditReport, String>;

    /// Dry-check all local changes in `work_dir` against the current frontier.
    fn dry_check_lens(
        &mut self,
        work_dir: &Path,
        actor_id: Option<&str>,
        against_frontier: bool,
    ) -> Result<LensCheckReport, String>;

    /// Reconcile, verify, and land a caller-signed lens patch without holding caller keys.
    fn submit_signed_lens_patch(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String>;

    /// Refresh active superpositions against the latest frontier state.
    fn refresh_active_superpositions(&mut self) -> Result<(), String>;
}

/// Transport-independent verification API.
pub trait WorkspaceVerificationApi {
    /// Run on-demand `ket_check` verification against the current frontier or candidate edit.
    fn verify_on_demand(&mut self, args: &Value) -> Result<Value, String>;

    /// Verify all registered witnesses on the current frontier graph.
    fn verify_current_frontier(&mut self) -> Result<VerificationResult, String>;
}

impl WorkspaceTransactionApi for KetWorkspaceServer {
    fn lock_current_transaction(&mut self) -> Result<WorkspaceLock, String> {
        self.lock_current()
    }

    fn disk_revision_id(&self) -> Result<String, String> {
        self.revision_id()
    }

    fn persist_workspace_transaction(&self) -> Result<(), String> {
        self.persist_all()
    }
}

impl WorkspaceHistoryApi for KetWorkspaceServer {
    fn frontier_id(&self) -> FrontierId {
        self.repo.frontier_id()
    }

    fn frontier_index(&self) -> usize {
        self.repo.frontier_index
    }

    fn merkle_root_hex(&self) -> String {
        self.repo.graph.merkle_root_hex()
    }

    fn replay_frontier_graph(&self, frontier: &str) -> Result<Option<SemanticGraph>, String> {
        if frontier == self.repo.frontier_id() {
            return Ok(Some(self.repo.graph.clone()));
        }
        if let Some(graph) = self.repo.frontier_snapshots.get(frontier) {
            return Ok(Some(graph.clone()));
        }
        let entries = self.authenticated_audit_entries()?;
        crate::workspace::replay_frontier_graph_from_audit_readonly(
            &self.registry,
            &self.genesis_graph,
            &self.store_root,
            &entries,
            &self.excised_patch_ids,
            &self.repo.frontier_tips,
            self.repo.frontier_index,
            frontier,
        )
    }

    fn committed_log_entries(&self) -> Result<Vec<LogEntry>, String> {
        if self.log.entries.prefix_len() == 0 {
            return Ok(self.log.entries.suffix().to_vec());
        }
        crate::log_pack::read_combined_log_entries_readonly(&self.store_root.join(".ket"))
    }
}

impl WorkspaceHistoryApi for ReadOnlyWorkspaceSnapshot {
    fn frontier_id(&self) -> FrontierId {
        self.frontier.clone()
    }

    fn frontier_index(&self) -> usize {
        self.frontier_index
    }

    fn merkle_root_hex(&self) -> String {
        self.merkle_root.clone()
    }

    fn replay_frontier_graph(&self, frontier: &str) -> Result<Option<SemanticGraph>, String> {
        let registry = ket_lang::create_default_language_registry();
        self.load_frontier_graph(&registry, frontier)
    }

    fn committed_log_entries(&self) -> Result<Vec<LogEntry>, String> {
        Ok(self.log_entries.clone())
    }
}

impl WorkspaceAuthorizationApi for KetWorkspaceServer {
    fn resolve_actor_policy(
        &self,
        actor_id: &str,
        args: &Value,
    ) -> Result<CapabilityPolicy, String> {
        self.resolve_actor_authority_from_args(actor_id, args)
            .map(|(_, eff, _)| eff.policy)
            .map_err(|(err, _)| err)
    }

    fn classify_node_read(
        &self,
        node: &SemanticNode,
        policy: Option<&CapabilityPolicy>,
    ) -> NodeReadAccess {
        classify_node_read_access(node, policy)
    }

    fn authorize_tool(&self, tool_name: &str) -> Result<(), String> {
        check_tool_profile(self.profile, tool_name)
    }
}

impl WorkspaceReconciliationApi for KetWorkspaceServer {
    fn check_lens_edit(&self, req: &LensCheckEditRequest) -> Result<LensCheckEditReport, String> {
        let audit_entries = self.authenticated_audit_entries()?;
        let provenance = crate::workspace::compute_node_provenance_from_audit(
            &audit_entries,
            &self.excised_patch_ids,
            &self.repo.frontier_tips,
        );
        let live_frontier = self.repo.frontier_id();
        evaluate_lens_check_edit(
            &self.registry,
            &live_frontier,
            &self.repo.graph,
            &self.repo.active_superpositions,
            &provenance,
            false,
            req,
            |fid| {
                if fid == live_frontier {
                    return Ok(Some(self.repo.graph.clone()));
                }
                if let Some(graph) = self.repo.frontier_snapshots.get(fid) {
                    return Ok(Some(graph.clone()));
                }
                crate::workspace::replay_frontier_graph_from_audit_readonly(
                    &self.registry,
                    &self.genesis_graph,
                    &self.store_root,
                    &audit_entries,
                    &self.excised_patch_ids,
                    &self.repo.frontier_tips,
                    self.repo.frontier_index,
                    fid,
                )
            },
        )
    }

    fn dry_check_lens(
        &mut self,
        work_dir: &Path,
        actor_id: Option<&str>,
        against_frontier: bool,
    ) -> Result<LensCheckReport, String> {
        dry_check_human_lens(work_dir, self, actor_id, against_frontier)
    }

    fn submit_signed_lens_patch(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        self.land_signed_lens_with_options(patch, cert, false)
    }

    fn refresh_active_superpositions(&mut self) -> Result<(), String> {
        self.refresh_superpositions()
    }
}

impl WorkspaceVerificationApi for KetWorkspaceServer {
    fn verify_on_demand(&mut self, args: &Value) -> Result<Value, String> {
        self.call_tool("ket_check", args)
    }

    fn verify_current_frontier(&mut self) -> Result<VerificationResult, String> {
        let witnesses: Vec<Witness> = self.repo.registered_witnesses.iter().cloned().collect();
        Ok(self.verify_graph(&self.repo.graph, &witnesses))
    }
}

/// Pure, in-memory, read-only Proposal review context shared by embedded CLI,
/// read-only snapshots, local services, and hosted `ket-server` intake.
///
/// Never acquires `.ket/lock`, never writes to disk, never loads external plugins,
/// never starts background workers, and never accesses caller signing keys.
#[derive(Debug)]
pub struct ProposalReviewContext {
    genesis_graph: SemanticGraph,
    latest_graph: SemanticGraph,
    tracks: TrackManager,
    excised_patch_ids: BTreeSet<String>,
    redaction: RedactionRegistry,
    tests: TestPolicy,
    registered_witnesses: Vec<Witness>,
}

impl ProposalReviewContext {
    /// Construct a pure in-memory review context from persisted track state and
    /// genesis/latest graphs (used by hosted `ket-server` intake with zero tempdirs
    /// or local filesystem state).
    pub fn from_persisted_state(
        genesis_graph: SemanticGraph,
        latest_graph: SemanticGraph,
        track_state: PersistedTrackState,
        excised_patch_ids: BTreeSet<String>,
    ) -> Self {
        let mut tracks = TrackManager::new(genesis_graph.clone());
        tracks.restore_persisted_state(track_state);
        let mut redaction = RedactionRegistry::new();
        redaction.register_graph_opaque_nodes(&latest_graph);
        Self {
            genesis_graph,
            latest_graph,
            tracks,
            excised_patch_ids,
            redaction,
            tests: TestPolicy::default(),
            registered_witnesses: Vec::new(),
        }
    }

    /// Construct a strictly read-only review context from a [`ReadOnlyWorkspaceSnapshot`]
    /// without acquiring locks, running recovery writes, or starting workers.
    pub fn from_readonly_snapshot(snapshot: &ReadOnlyWorkspaceSnapshot) -> Self {
        let tracks = snapshot.track_manager();
        let mut redaction = RedactionRegistry::new();
        redaction.register_graph_opaque_nodes(&snapshot.graph);
        let mut registered_witnesses = Vec::new();
        let mut removed_ids = BTreeSet::new();
        for entry in &snapshot.log_entries {
            if snapshot.excised_patch_ids.contains(&entry.patch.id) {
                continue;
            }
            for id in &entry.patch.removed_witnesses {
                removed_ids.insert(id.clone());
            }
        }
        for entry in &snapshot.log_entries {
            if snapshot.excised_patch_ids.contains(&entry.patch.id) {
                continue;
            }
            for w in &entry.patch.witnesses {
                if !removed_ids.contains(&w.id)
                    && !registered_witnesses
                        .iter()
                        .any(|existing: &Witness| existing.id == w.id)
                {
                    registered_witnesses.push(w.clone());
                }
            }
        }
        Self {
            genesis_graph: snapshot.genesis_graph.clone(),
            latest_graph: snapshot.graph.clone(),
            tracks,
            excised_patch_ids: snapshot.excised_patch_ids.clone(),
            redaction,
            tests: TestPolicy::default(),
            registered_witnesses,
        }
    }

    /// Construct a read-only review context from an open [`KetWorkspaceServer`].
    pub fn from_workspace(ws: &KetWorkspaceServer) -> Self {
        let mut tracks = TrackManager::new(ws.genesis_graph.clone());
        tracks.restore_persisted_state(ws.tracks.export_persisted_state());
        Self {
            genesis_graph: ws.genesis_graph.clone(),
            latest_graph: ws.repo.graph.clone(),
            tracks,
            excised_patch_ids: ws.excised_patch_ids.clone(),
            redaction: ws.redaction_snapshot(),
            tests: ws.tests.clone(),
            registered_witnesses: ws.repo.registered_witnesses.iter().cloned().collect(),
        }
    }

    /// Return the canonical workspace identifier derived from the genesis graph.
    pub fn workspace_id(&self) -> String {
        workspace_id_for_genesis(&self.genesis_graph)
    }

    /// Attach test policy metadata for accurate `requiredChecks` reporting.
    pub fn with_test_policy(mut self, tests: TestPolicy) -> Self {
        self.tests = tests;
        self
    }

    /// Attach registered witnesses for accurate `requiredChecks` reporting.
    pub fn with_registered_witnesses(mut self, witnesses: Vec<Witness>) -> Self {
        self.registered_witnesses = witnesses;
        self
    }

    /// Validate and review an untrusted Proposal bundle under `policy`, returning
    /// the sanitized view, selected patches, and author public keys without
    /// modifying trust state or running untrusted code.
    pub fn review_offer(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        policy: &CapabilityPolicy,
    ) -> Result<ReviewedOffer, String> {
        let view = ProposalReviewView {
            genesis_graph: &self.genesis_graph,
            latest_graph: &self.latest_graph,
            tracks: &self.tracks,
            excised_patch_ids: &self.excised_patch_ids,
            redaction: self.redaction.clone(),
            test_suites: self.tests.configured_runner_count(),
            has_integration_probes: self.tests.has_integration_probes(target),
            witness_count: self.registered_witnesses.len(),
        };
        view.review_offer(data, target, selection, policy)
    }

    /// Convenience wrapper returning only the JSON review payload for `data`.
    pub fn review_bundle_view(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        policy: &CapabilityPolicy,
    ) -> Result<Value, String> {
        self.review_offer(data, target, selection, policy)
            .map(|offer| offer.view)
    }
}

/// Transport-independent hosted workspace handle that keeps caller signing keys
/// strictly outside the hosting boundary.
#[derive(Debug)]
pub struct HostedWorkspaceEngine {
    inner: KetWorkspaceServer,
}

impl HostedWorkspaceEngine {
    /// Open a local `.ket/` workspace in hosted mode: public keys only, zero caller
    /// signing key access.
    pub fn open(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: crate::workspace::McpProfile,
    ) -> Result<Self, String> {
        let inner = KetWorkspaceServer::open_hosted(source_dir, store_root, profile)?;
        Ok(Self { inner })
    }

    /// Open a local `.ket/` workspace in hosted mode with an explicit trust-anchor
    /// `key_home` while still forbidding all caller signing key access.
    pub fn open_with_key_home(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: crate::workspace::McpProfile,
        key_home: Option<PathBuf>,
    ) -> Result<Self, String> {
        let inner =
            KetWorkspaceServer::open_hosted_with_key_home(source_dir, store_root, profile, key_home)?;
        Ok(Self { inner })
    }

    /// Open a workspace in hosted review mode without starting background probe,
    /// decision, or webhook workers, and with zero caller signing keys.
    pub fn open_review_only(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: crate::workspace::McpProfile,
    ) -> Result<Self, String> {
        let inner = KetWorkspaceServer::open_hosted_for_review(source_dir, store_root, profile)?;
        Ok(Self { inner })
    }

    /// Wrap an existing [`KetWorkspaceServer`] in hosted mode by enabling hosted
    /// isolation and stripping any caller private signing keys from memory.
    pub fn from_workspace(mut ws: KetWorkspaceServer) -> Self {
        ws.enter_hosted_mode();
        Self { inner: ws }
    }

    /// Return `true` only if any private signing key material is resident in this host
    /// (guaranteed `false` for [`HostedWorkspaceEngine`]).
    pub fn has_caller_signing_keys(&self) -> bool {
        self.inner.has_caller_signing_keys()
    }

    /// Borrow the underlying [`KetWorkspaceServer`] for read-only inspection.
    pub const fn workspace(&self) -> &KetWorkspaceServer {
        &self.inner
    }

    /// Mutably borrow the underlying hosted [`KetWorkspaceServer`].
    pub const fn workspace_mut(&mut self) -> &mut KetWorkspaceServer {
        &mut self.inner
    }

    /// Consume the wrapper and return the hosted [`KetWorkspaceServer`].
    pub fn into_workspace(self) -> KetWorkspaceServer {
        self.inner
    }

    /// Build a pure in-memory [`ProposalReviewContext`] from this hosted workspace.
    pub fn proposal_review_context(&self) -> ProposalReviewContext {
        ProposalReviewContext::from_workspace(&self.inner)
    }

    /// Invoke an MCP tool through the hosted engine (caller signatures required for writes).
    pub fn call_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        self.inner.call_tool(name, args)
    }
}

impl WorkspaceTransactionApi for HostedWorkspaceEngine {
    fn lock_current_transaction(&mut self) -> Result<WorkspaceLock, String> {
        self.inner.lock_current_transaction()
    }

    fn disk_revision_id(&self) -> Result<String, String> {
        self.inner.disk_revision_id()
    }

    fn persist_workspace_transaction(&self) -> Result<(), String> {
        self.inner.persist_workspace_transaction()
    }
}

impl WorkspaceHistoryApi for HostedWorkspaceEngine {
    fn frontier_id(&self) -> FrontierId {
        self.inner.frontier_id()
    }

    fn frontier_index(&self) -> usize {
        self.inner.frontier_index()
    }

    fn merkle_root_hex(&self) -> String {
        self.inner.merkle_root_hex()
    }

    fn replay_frontier_graph(&self, frontier: &str) -> Result<Option<SemanticGraph>, String> {
        self.inner.replay_frontier_graph(frontier)
    }

    fn committed_log_entries(&self) -> Result<Vec<LogEntry>, String> {
        self.inner.committed_log_entries()
    }
}

impl WorkspaceAuthorizationApi for HostedWorkspaceEngine {
    fn resolve_actor_policy(
        &self,
        actor_id: &str,
        args: &Value,
    ) -> Result<CapabilityPolicy, String> {
        self.inner.resolve_actor_policy(actor_id, args)
    }

    fn classify_node_read(
        &self,
        node: &SemanticNode,
        policy: Option<&CapabilityPolicy>,
    ) -> NodeReadAccess {
        self.inner.classify_node_read(node, policy)
    }

    fn authorize_tool(&self, tool_name: &str) -> Result<(), String> {
        self.inner.authorize_tool(tool_name)
    }
}

impl WorkspaceReconciliationApi for HostedWorkspaceEngine {
    fn check_lens_edit(&self, req: &LensCheckEditRequest) -> Result<LensCheckEditReport, String> {
        self.inner.check_lens_edit(req)
    }

    fn dry_check_lens(
        &mut self,
        work_dir: &Path,
        actor_id: Option<&str>,
        against_frontier: bool,
    ) -> Result<LensCheckReport, String> {
        self.inner
            .dry_check_lens(work_dir, actor_id, against_frontier)
    }

    fn submit_signed_lens_patch(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        self.inner.submit_signed_lens_patch(patch, cert)
    }

    fn refresh_active_superpositions(&mut self) -> Result<(), String> {
        self.inner.refresh_active_superpositions()
    }
}

impl WorkspaceVerificationApi for HostedWorkspaceEngine {
    fn verify_on_demand(&mut self, args: &Value) -> Result<Value, String> {
        self.inner.verify_on_demand(args)
    }

    fn verify_current_frontier(&mut self) -> Result<VerificationResult, String> {
        self.inner.verify_current_frontier()
    }
}
