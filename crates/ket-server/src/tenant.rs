//! Multi-tenant repository orchestration and sync engine.
//!
//! Provides zero-trust sync verification, per-repo shared proposals,
//! MCP Streamable HTTP dispatch, live SSE fanout, and SLSA v1.0 provenance export.

mod advisory;
mod change_set;
pub(crate) mod intake;
pub mod verifier;
use crate::oidc::{CaError, CaService};
pub(crate) use crate::outbox::policy_is_unrestricted_for_reads;
pub use crate::outbox::RepoSseEvent;
use crate::outbox::{
    DurableReplayPlan, EventOutboxMetricsSnapshot, IntakeStreamMetricsSnapshot, OutboxRetention,
    PendingRepoEvent, RepoEventScope, DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
};
use crate::plan::{
    compute_server_plan_digest, sha256_canonical_json, verify_server_plan,
    ConfirmationRequiredError, ServerActorRevokePreview, ServerCaRevokePreview,
    ServerOrgPolicyUpdatePreview, ServerReleaseRootRevokePreview, ServerRepoPolicyUpdatePreview,
    ServerTokenRevokePreview, ServerTokenRevokeResult, StalePlanError,
};
use crate::storage::{
    hash_bearer_token, validate_identifier, AuditIndexEntry, MetadataStore, ObjectStore, OrgRecord,
    RepoGcState, RepoRecord, RepoRetentionQuotaOverride, RepoTipVerificationState,
    RetentionQuotaPolicy, StorageError, SyncCommit, TenantTokenRecord,
};
use ket_core::{
    event_types, BlobRef, CacheMetricsSnapshot, CausalPatch, ConfidentialityEnvelope,
    ConfidentialityMode, GraphOp, HostedCacheBudgets, KetEvent, KetRepo, NodeKind,
    PersistedTrackState, Proposal, ProposalApprovalRecord, SemanticGraph, SemanticNode, SseCursor,
    StreamConnectedPayload, TelemetryCollector, TenantBoundedArcLru, TrackManager, TracksConfig,
    DEFAULT_EVENT_REPLAY_CAPACITY,
};
use ket_crypto::{
    allows_pattern, authorize_cosigner_with_context, authorize_patch_with_context,
    build_slsa_provenance_bundle, canonical_proposal_approval_payload, verify_cert_pop_request,
    verify_confidential_node_envelope, verify_landing_approval,
    verify_lms_release_against_pinned_roots, verify_patch_signature,
    verify_release_rotation_attestation, verify_secret_node_envelopes, ActorKeyPair, AuthDecision,
    CapabilityPolicy, KeyRegistry, LmsReleaseAttestation, LogEntry, OrgCapabilityPolicy,
    PatchLogStore, ProvenanceBuildInput, ReleaseTrustRoot, ReleaseTrustRootStatus,
    RepoCapabilityOverride, ShortLivedCert, SignedCrl, SlsaProvenanceBundle,
};
use ket_workspace::object_store::FrontierCheckpoint;
use ket_workspace::remote::{
    verify_excision_sync_records, MissingChunksRequest, MissingChunksResponse, SyncPushRequest,
    SyncPushResponse, SyncRefsResponse,
};
use ket_workspace::workspace::private_lens::PrivateLens;
use ket_lang::{
    encode_legacy_binary_asset_body, legacy_binary_asset_digest, sha512_hex, validate_sha512_hex,
    ChunkManifest, ChunkResolver, StorageCodecRegistry, DEFAULT_MAX_DELTA_CHAIN_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{broadcast, watch};

const LIVE_BROADCAST_CAPACITY: usize = 128;
const MAX_INTAKE_STREAMS_PER_REPO: usize = 32;
const DEFAULT_INTAKE_FALLBACK_INTERVAL_MS: u64 = 5_000;
const MIN_INTAKE_FALLBACK_INTERVAL_MS: u64 = 50;
const MAX_INTAKE_FALLBACK_INTERVAL_MS: u64 = 60_000;
const CERT_POP_MAX_SKEW_SECS: u64 = 300;
const MAX_POP_NONCE_CACHE: usize = 65_536;
/// Default tenant bearer token lifetime in seconds (24 hours).
pub const DEFAULT_TENANT_TOKEN_TTL_SECS: u64 = 86_400;
/// Maximum tenant bearer token lifetime in seconds (30 days).
pub const MAX_TENANT_TOKEN_TTL_SECS: u64 = 30 * 86_400;

/// Tenant operation error mapped to structured HTTP status codes.
#[derive(Debug, Error)]
pub enum TenantError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("{0}")]
    StalePlan(StalePlanError),
    #[error("{0}")]
    ConfirmationRequired(ConfirmationRequiredError),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("ca error: {0}")]
    Ca(#[from] CaError),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Authenticated caller identity scoped to a specific `<org>/<repo>` tenant.
#[derive(Debug, Clone)]
pub struct TenantCaller {
    pub actor_id: String,
    pub org: String,
    pub repo: String,
    pub can_write: bool,
    pub can_manage_policy: bool,
    pub is_admin: bool,
    pub cert: Option<ShortLivedCert>,
    pub cert_chain: Vec<ShortLivedCert>,
}

/// Proof-of-possession material accompanying an `X-Ket-Cert` authenticated HTTP request.
#[derive(Debug, Clone)]
pub struct CertPopAuth<'a> {
    pub cert: ShortLivedCert,
    pub cert_chain: Vec<ShortLivedCert>,
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub body: &'a [u8],
    pub timestamp: u64,
    pub nonce: &'a str,
    pub signature_b64: &'a str,
}

/// Result returned when issuing a repo-scoped tenant bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedTenantToken {
    pub token: String,
    pub token_id: String,
    pub org: String,
    pub repo: String,
    pub actor_id: String,
    pub can_write: bool,
    pub can_manage_policy: bool,
    pub expires_at: u64,
}

/// Canonical workspace identifier bound into hosted proposal approval payloads for `<org>/<repo>`.
pub fn hosted_workspace_id(org: &str, repo: &str) -> String {
    ket_workspace_host::hosted_store_id_string(org, repo)
}

/// Request to create a shared proposal inside a hosted repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateProposalRequest {
    pub slug: String,
    #[serde(default)]
    pub author: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_track: Option<String>,
    #[serde(default)]
    pub patch_ids: Vec<String>,
}

/// Request to approve a shared proposal (`approver != author`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveProposalRequest {
    pub approver_id: String,
    pub approver_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    pub nonce: String,
    pub timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_cert: Option<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approver_cert_chain: Vec<ShortLivedCert>,
}

/// Request to register a release trust root or attach an RFC 8554 LMS/HSS release attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachReleaseRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root: Option<ReleaseTrustRoot>,
    pub attestation: LmsReleaseAttestation,
}

/// Verification mode for [`TenantManager::commit_sync_push_with_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncVerificationMode {
    /// Use `O(new_entries)` incremental tip verification on eligible fast-forward pushes,
    /// falling back automatically to full genesis replay on bootstrap or authorized excisions.
    Auto,
    /// Always run full genesis replay from index 0 (used for audits and differential parity tests).
    ForceFullReplay,
}

#[derive(Debug, Clone)]
struct CachedRepoTip {
    tip_entry_count: usize,
    tip_entry_hash: String,
    tip_frontier_index: usize,
    tip_checkpoint_hash: String,
    tip_merkle_root: String,
    tip_graph: SemanticGraph,
    committed_patch_ids: HashSet<String>,
}

impl CachedRepoTip {
    fn approx_heap_bytes(&self) -> usize {
        let (_, graph_bytes) = self.tip_graph.baseline_memory_bytes();
        let ids_bytes = self.committed_patch_ids.len().saturating_mul(64);
        (graph_bytes as usize)
            .saturating_add(ids_bytes)
            .saturating_add(512)
    }
}

#[derive(Debug, Default)]
pub(crate) struct OutboxCounters {
    pub committed: AtomicU64,
    pub relayed: AtomicU64,
    pub replayed: AtomicU64,
    pub stream_resets: AtomicU64,
    pub subscriber_lags: AtomicU64,
}

struct CollectingSecuritySink {
    tenant: String,
    events: Mutex<Vec<PendingRepoEvent>>,
}

impl ket_workspace::security::SecuritySink for CollectingSecuritySink {
    fn emit(
        &self,
        kind: ket_workspace::security::Kind,
        actor: Option<String>,
        context: &ket_workspace::security::Context,
        detail: &'static str,
    ) {
        let (name, payload) = ket_workspace::security::signal(kind, context, detail);
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(PendingRepoEvent::public(
                self.tenant.clone(),
                name,
                actor,
                None,
                payload,
            ));
    }
}

struct RepoEventHubInner {
    last_relayed_seq: u64,
    last_intake_wake_seq: u64,
    tx: broadcast::Sender<RepoSseEvent>,
}

#[derive(Debug)]
struct IntakeWakeHub {
    repo_tx: watch::Sender<u64>,
    slugs: Mutex<BTreeMap<String, Weak<watch::Sender<u64>>>>,
    active_subscribers: AtomicUsize,
}

impl IntakeWakeHub {
    fn new() -> Self {
        let (repo_tx, _) = watch::channel(0u64);
        Self {
            repo_tx,
            slugs: Mutex::new(BTreeMap::new()),
            active_subscribers: AtomicUsize::new(0),
        }
    }

    fn subscribe(self: &Arc<Self>, slug: &str) -> IntakeWakeSubscription {
        let mut map = self
            .slugs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slug_tx = map.get(slug).and_then(Weak::upgrade).unwrap_or_else(|| {
            let (tx, _) = watch::channel(0u64);
            let tx = Arc::new(tx);
            map.insert(slug.to_owned(), Arc::downgrade(&tx));
            tx
        });
        let slug_rx = slug_tx.subscribe();
        let repo_rx = self.repo_tx.subscribe();
        self.active_subscribers.fetch_add(1, Ordering::AcqRel);
        IntakeWakeSubscription {
            slug_tx: Some(slug_tx),
            slug_rx,
            repo_rx,
            hub: Arc::clone(self),
            slug: slug.to_owned(),
        }
    }

    fn has_subscribers(&self) -> bool {
        self.active_subscribers.load(Ordering::Acquire) > 0
    }

    fn wake_slug(&self, slug: &str) {
        let mut map = self
            .slugs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(weak) = map.get(slug) {
            if let Some(tx) = weak.upgrade() {
                tx.send_modify(|v| *v = v.wrapping_add(1));
            } else {
                map.remove(slug);
            }
        }
    }

    fn wake_repo(&self) {
        self.repo_tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

/// Scoped live wake handle for an open intake SSE stream.
///
/// Created strictly before taking the initial committed snapshot so any commit
/// racing with the read leaves either `slug_rx` or `repo_rx` dirty.
#[derive(Debug)]
pub(crate) struct IntakeWakeSubscription {
    slug_tx: Option<Arc<watch::Sender<u64>>>,
    slug_rx: watch::Receiver<u64>,
    repo_rx: watch::Receiver<u64>,
    hub: Arc<IntakeWakeHub>,
    slug: String,
}

impl IntakeWakeSubscription {
    /// Mark current wake versions as observed strictly before reading committed state.
    pub(crate) fn mark_seen(&mut self) {
        let _ = self.slug_rx.borrow_and_update();
        let _ = self.repo_rx.borrow_and_update();
    }

    /// Wait for either a slug-scoped commit wake or a repo-wide authorization/outbox wake.
    pub(crate) async fn wait(&mut self) -> bool {
        tokio::select! {
            res = self.slug_rx.changed() => res.is_ok(),
            res = self.repo_rx.changed() => res.is_ok(),
        }
    }
}

impl Drop for IntakeWakeSubscription {
    fn drop(&mut self) {
        let _ = self.slug_tx.take();
        self.hub.active_subscribers.fetch_sub(1, Ordering::AcqRel);
        let mut map = self
            .hub
            .slugs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map
            .get(&self.slug)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            map.remove(&self.slug);
        }
    }
}

/// Per-repository monotonic `KetEvent` relay backed by the durable [`MetadataStore`] outbox
/// with non-blocking bounded live fanout.
pub struct RepoEventHub {
    intake_streams: Arc<tokio::sync::Semaphore>,
    intake_wake: Arc<IntakeWakeHub>,
    metadata: Arc<dyn MetadataStore>,
    counters: Arc<OutboxCounters>,
    suppress_live_broadcast: Arc<AtomicBool>,
    retention_max_events: Arc<AtomicUsize>,
    retention_max_age_secs: Arc<Mutex<Option<u64>>>,
    org: String,
    repo: String,
    tenant: String,
    inner: Mutex<RepoEventHubInner>,
}

impl fmt::Debug for RepoEventHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoEventHub")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// Subscription handle capturing filtered replay/reset events and live broadcasts atomically.
#[derive(Debug)]
pub struct RepoEventSubscription {
    pub initial: VecDeque<RepoSseEvent>,
    pub rx: broadcast::Receiver<RepoSseEvent>,
    pub last_seq: u64,
    pub replay_pending: bool,
    pub hub: Arc<RepoEventHub>,
}

impl RepoEventHub {
    fn new(
        metadata: Arc<dyn MetadataStore>,
        counters: Arc<OutboxCounters>,
        suppress_live_broadcast: Arc<AtomicBool>,
        retention_max_events: Arc<AtomicUsize>,
        retention_max_age_secs: Arc<Mutex<Option<u64>>>,
        tenant: impl Into<String>,
        broadcast_capacity: usize,
    ) -> Self {
        let tenant = tenant.into();
        let (org, repo) = tenant.split_once('/').map_or_else(
            || (tenant.clone(), String::new()),
            |(o, r)| (o.to_string(), r.to_string()),
        );
        let initial_latest = if !org.is_empty() && !repo.is_empty() {
            metadata
                .read_repo_events_after(&org, &repo, i64::MAX as u64, 1)
                .map_or(0, |(window, _)| window.latest_seq)
        } else {
            0
        };
        let initial_intake_wake = if !org.is_empty() && !repo.is_empty() {
            metadata.latest_intake_wake_seq(&org, &repo).unwrap_or(0)
        } else {
            0
        };
        let (tx, _) = broadcast::channel(LIVE_BROADCAST_CAPACITY);
        let _ = broadcast_capacity;
        Self {
            metadata,
            counters,
            suppress_live_broadcast,
            retention_max_events,
            retention_max_age_secs,
            org,
            repo,
            tenant,
            intake_streams: Arc::new(tokio::sync::Semaphore::new(MAX_INTAKE_STREAMS_PER_REPO)),
            intake_wake: Arc::new(IntakeWakeHub::new()),
            inner: Mutex::new(RepoEventHubInner {
                last_relayed_seq: initial_latest,
                last_intake_wake_seq: initial_intake_wake,
                tx,
            }),
        }
    }

    fn current_retention(&self) -> OutboxRetention {
        let max_events = self.retention_max_events.load(Ordering::Relaxed);
        let max_age_secs = *self
            .retention_max_age_secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        OutboxRetention::new(max_events, max_age_secs)
    }

    fn active_subscriber_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tx
            .receiver_count()
    }

    fn active_intake_stream_count(&self) -> usize {
        MAX_INTAKE_STREAMS_PER_REPO.saturating_sub(self.intake_streams.available_permits())
    }

    fn subscribe_intake_wake(&self, slug: &str) -> IntakeWakeSubscription {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.intake_wake.has_subscribers()
            && !self.org.is_empty()
            && !self.repo.is_empty()
            && self.metadata.supports_fast_outbox_poll()
        {
            if let Ok(latest) = self.metadata.latest_intake_wake_seq(&self.org, &self.repo) {
                guard.last_intake_wake_seq = latest;
            }
            if guard.tx.receiver_count() == 0 {
                if let Ok((window, _)) = self.metadata.read_repo_events_after(
                    &self.org,
                    &self.repo,
                    i64::MAX as u64,
                    1,
                ) {
                    guard.last_relayed_seq = window.latest_seq;
                }
            }
        }
        self.intake_wake.subscribe(slug)
    }

    fn relay_intake_wakes_locked(
        &self,
        guard: &mut RepoEventHubInner,
    ) -> Result<usize, StorageError> {
        let batch = self.metadata.read_intake_wakes_after(
            &self.org,
            &self.repo,
            guard.last_intake_wake_seq,
        )?;
        if batch.overflowed {
            guard.last_intake_wake_seq = batch.latest_seq;
            self.intake_wake.wake_repo();
            return Ok(1);
        }
        if batch.latest_seq > guard.last_intake_wake_seq {
            guard.last_intake_wake_seq = batch.latest_seq;
        }
        let mut woken = 0usize;
        for slug in &batch.slugs {
            self.intake_wake.wake_slug(slug);
            woken += 1;
        }
        Ok(woken)
    }

    pub(crate) fn relay_intake_wakes(&self, active_only: bool) -> Result<usize, StorageError> {
        if self.suppress_live_broadcast.load(Ordering::Acquire) {
            return Ok(0);
        }
        if self.org.is_empty()
            || self.repo.is_empty()
            || !self.metadata.supports_fast_outbox_poll()
        {
            return Ok(0);
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if active_only && !self.intake_wake.has_subscribers() {
            return Ok(0);
        }
        self.relay_intake_wakes_locked(&mut guard)
    }

    fn last_relayed_seq(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_relayed_seq
    }

    fn publish_scoped(
        &self,
        event_type: impl Into<String>,
        actor_id: Option<String>,
        correlation: Option<ket_core::PatchCorrelation>,
        payload: Value,
        scope: RepoEventScope,
    ) {
        let pending = PendingRepoEvent::scoped(
            self.tenant.clone(),
            event_type,
            actor_id,
            correlation,
            payload,
            scope,
        );
        match self
            .metadata
            .append_repo_events(vec![pending], self.current_retention())
        {
            Ok(committed) => {
                self.counters
                    .committed
                    .fetch_add(committed.len() as u64, Ordering::Relaxed);
                if let Err(e) = self.relay_pending(false) {
                    tracing::error!(%e, tenant = %self.tenant, "outbox relay failed after append");
                }
            }
            Err(e) => {
                tracing::error!(%e, tenant = %self.tenant, "durable event append failed");
            }
        }
    }

    fn wake_intake_for_outbox_event(&self, event: &KetEvent) {
        if event.event_type.starts_with("security.")
            || event.event_type == event_types::CRL_EXCISION
        {
            self.intake_wake.wake_repo();
            return;
        }
        if event.event_type.starts_with("proposal.") {
            if let Some(slug) = event.payload["slug"].as_str() {
                self.intake_wake.wake_slug(slug);
            }
        }
    }

    /// Drain committed durable outbox records strictly in sequence order into the bounded
    /// in-memory live broadcast channel without blocking writers.
    pub(crate) fn relay_pending(&self, active_only: bool) -> Result<usize, StorageError> {
        if self.suppress_live_broadcast.load(Ordering::Acquire) {
            return Ok(0);
        }
        if self.org.is_empty() || self.repo.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let watch_intake =
            self.intake_wake.has_subscribers() && self.metadata.supports_fast_outbox_poll();
        if active_only && guard.tx.receiver_count() == 0 && !watch_intake {
            return Ok(0);
        }
        let mut relayed = 0usize;
        loop {
            let (window, batch) = self.metadata.read_repo_events_after(
                &self.org,
                &self.repo,
                guard.last_relayed_seq,
                DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
            )?;
            if batch.is_empty() {
                if window.latest_seq > guard.last_relayed_seq {
                    guard.last_relayed_seq = window.latest_seq;
                    if guard.tx.receiver_count() > 0 {
                        let reset = window.reset_payload("shared_history_evicted");
                        self.counters.stream_resets.fetch_add(1, Ordering::Relaxed);
                        let _ = guard.tx.send(RepoSseEvent::public(KetEvent::stream_reset(
                            self.tenant.clone(),
                            reset,
                        )));
                    }
                    self.intake_wake.wake_repo();
                }
                break;
            }
            if batch[0].event.seq > guard.last_relayed_seq.saturating_add(1) {
                if guard.tx.receiver_count() > 0 {
                    let reset = window.reset_payload("shared_history_evicted");
                    self.counters.stream_resets.fetch_add(1, Ordering::Relaxed);
                    let _ = guard.tx.send(RepoSseEvent::public(KetEvent::stream_reset(
                        self.tenant.clone(),
                        reset,
                    )));
                }
                self.intake_wake.wake_repo();
            }
            let batch_len = batch.len();
            for item in batch {
                guard.last_relayed_seq = item.event.seq;
                let _ = guard.tx.send(item.clone());
                self.wake_intake_for_outbox_event(&item.event);
                ket_workspace::security::export(&item.event);
                relayed += 1;
            }
            let reached_head = guard.last_relayed_seq >= window.latest_seq;
            if reached_head || batch_len < DEFAULT_OUTBOX_REPLAY_BATCH_SIZE {
                break;
            }
        }
        if relayed > 0 {
            self.counters
                .relayed
                .fetch_add(relayed as u64, Ordering::Relaxed);
        }
        if watch_intake || (!active_only && self.metadata.supports_fast_outbox_poll()) {
            self.relay_intake_wakes_locked(&mut guard)?;
        }
        Ok(relayed)
    }

    fn subscribe_live(&self) -> broadcast::Receiver<RepoSseEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tx
            .subscribe()
    }

    /// Fetch the next bounded replay page strictly after `after_seq` directly from the durable
    /// outbox, filtering every item with `policy`.
    pub fn next_replay_page(
        &self,
        after_seq: u64,
        policy: &CapabilityPolicy,
        batch_size: usize,
        reset_reason_override: Option<&str>,
    ) -> (VecDeque<RepoSseEvent>, u64, bool) {
        let Ok((window, batch)) = self.metadata.read_repo_events_after(
            &self.org,
            &self.repo,
            after_seq,
            batch_size.max(1),
        ) else {
            return (VecDeque::new(), after_seq, false);
        };
        match window.plan_replay(after_seq, batch) {
            DurableReplayPlan::Replay {
                events,
                resume_after_seq,
                has_more,
                ..
            } => {
                let filtered: VecDeque<RepoSseEvent> = events
                    .into_iter()
                    .filter(|ev| ev.is_permitted_for(policy))
                    .collect();
                if !filtered.is_empty() {
                    self.counters
                        .replayed
                        .fetch_add(filtered.len() as u64, Ordering::Relaxed);
                }
                (filtered, resume_after_seq, has_more)
            }
            DurableReplayPlan::Reset {
                mut payload,
                window,
            } => {
                if let Some(reason) = reset_reason_override {
                    payload.reason = Some(reason.to_string());
                }
                self.counters.stream_resets.fetch_add(1, Ordering::Relaxed);
                (
                    VecDeque::from(vec![RepoSseEvent::public(KetEvent::stream_reset(
                        self.tenant.clone(),
                        payload,
                    ))]),
                    window.latest_seq,
                    false,
                )
            }
        }
    }

    /// Atomically subscribe to live broadcasts and resolve `cursor` against the durable outbox
    /// using current read-policy filtering.
    pub fn subscribe_with_cursor(
        self: &Arc<Self>,
        cursor: SseCursor,
        frontier: String,
        policy: &CapabilityPolicy,
    ) -> RepoEventSubscription {
        let rx = self.subscribe_live();
        match cursor {
            SseCursor::None => {
                let window = self
                    .metadata
                    .read_repo_events_after(&self.org, &self.repo, i64::MAX as u64, 1)
                    .map_or_else(|_| crate::outbox::RepoEventWindow::default(), |(w, _)| w);
                RepoEventSubscription {
                    initial: VecDeque::from(vec![RepoSseEvent::public(
                        KetEvent::stream_connected(
                            self.tenant.clone(),
                            StreamConnectedPayload {
                                frontier,
                                latest_seq: window.latest_seq,
                                earliest_available_seq: window.earliest_available_seq,
                            },
                        ),
                    )]),
                    rx,
                    last_seq: window.latest_seq,
                    replay_pending: false,
                    hub: Arc::clone(self),
                }
            }
            SseCursor::Seq(requested) => {
                let (initial, last_seq, replay_pending) = self.next_replay_page(
                    requested,
                    policy,
                    DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
                    None,
                );
                RepoEventSubscription {
                    initial,
                    rx,
                    last_seq,
                    replay_pending,
                    hub: Arc::clone(self),
                }
            }
            SseCursor::Invalid => {
                let window = self
                    .metadata
                    .read_repo_events_after(&self.org, &self.repo, i64::MAX as u64, 1)
                    .map_or_else(|_| crate::outbox::RepoEventWindow::default(), |(w, _)| w);
                self.counters.stream_resets.fetch_add(1, Ordering::Relaxed);
                RepoEventSubscription {
                    initial: VecDeque::from(vec![RepoSseEvent::public(KetEvent::stream_reset(
                        self.tenant.clone(),
                        window.reset_payload("invalid_cursor"),
                    ))]),
                    rx,
                    last_seq: window.latest_seq,
                    replay_pending: false,
                    hub: Arc::clone(self),
                }
            }
        }
    }

    /// Recover missed events after a live broadcast lag directly from the durable outbox,
    /// enforcing `policy` on replayed items or emitting a structured `stream.reset` if evicted.
    pub fn recover_after_lag(
        &self,
        last_seq: u64,
        policy: &CapabilityPolicy,
    ) -> (VecDeque<RepoSseEvent>, u64, bool) {
        self.counters
            .subscriber_lags
            .fetch_add(1, Ordering::Relaxed);
        self.next_replay_page(
            last_seq,
            policy,
            DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
            Some("broadcast_lagged"),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TenantNodeReadAccess {
    Full,
    ContractStub,
    Denied,
}

fn classify_tenant_node_access(
    node: &SemanticNode,
    policy: &CapabilityPolicy,
) -> TenantNodeReadAccess {
    if let Some(scope_id) = node.confidentiality_scope() {
        if node.is_opaque_scope() {
            return if policy.allows_secret_scope(scope_id) {
                TenantNodeReadAccess::Full
            } else {
                TenantNodeReadAccess::Denied
            };
        }
        if node.is_body_only() {
            if !policy.allows_read_module(&node.module) {
                return TenantNodeReadAccess::Denied;
            }
            return if policy.allows_secret_scope(scope_id) {
                TenantNodeReadAccess::Full
            } else {
                TenantNodeReadAccess::ContractStub
            };
        }
    }
    if node.kind.is_secret() {
        if let Some(ref meta) = node.secret_metadata {
            if !policy.allows_secret_scope(&meta.scope_id) {
                return TenantNodeReadAccess::Denied;
            }
        }
        return TenantNodeReadAccess::Full;
    }
    if node.kind == NodeKind::Asset
        || node.kind.is_polyglot_resource()
        || policy.allows_read_module(&node.module)
    {
        TenantNodeReadAccess::Full
    } else {
        TenantNodeReadAccess::Denied
    }
}

pub(crate) enum WriteLock {
    Shared { _guard: Box<dyn Send> },
    Local(Arc<Mutex<()>>),
}

impl WriteLock {
    pub(crate) fn enter(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        match self {
            Self::Shared { .. } => None,
            Self::Local(mutex) => Some(
                mutex
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
        }
    }
}

/// Core multi-tenant coordinator holding pluggable storage, CA, telemetry, and per-repo SSE channels.
pub struct TenantManager {
    pub objects: Arc<dyn ObjectStore>,
    pub metadata: Arc<dyn MetadataStore>,
    pub ca: Arc<CaService>,
    pub telemetry: Arc<TelemetryCollector>,
    registry: ket_lang::LanguageRegistry,
    admin_token_sha256: String,
    repo_events: Arc<Mutex<BTreeMap<String, Arc<RepoEventHub>>>>,
    event_replay_capacity: Arc<AtomicUsize>,
    event_retention_secs: Arc<Mutex<Option<u64>>>,
    outbox_counters: Arc<OutboxCounters>,
    suppress_live_broadcast: Arc<AtomicBool>,
    intake_fallback_interval_ms: AtomicU64,
    pub(crate) intake_stream_reads: AtomicU64,
    write_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    pop_nonces: Mutex<BTreeMap<(String, String), u64>>,
    preview_challenges: Mutex<BTreeMap<String, u64>>,
    tip_cache: Mutex<TenantBoundedArcLru<CachedRepoTip>>,
    auto_upload_leases: Mutex<BTreeMap<String, BTreeMap<String, u64>>>,
    incremental_push_count: AtomicU64,
    full_replay_push_count: AtomicU64,
}

impl fmt::Debug for TenantManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantManager")
            .field("ca", &self.ca)
            .finish_non_exhaustive()
    }
}

impl TenantManager {
    /// Construct a new [`TenantManager`].
    pub fn new(
        objects: Arc<dyn ObjectStore>,
        metadata: Arc<dyn MetadataStore>,
        ca: Arc<CaService>,
        telemetry: Arc<TelemetryCollector>,
        admin_token: &str,
    ) -> Self {
        let default_replay_capacity = std::env::var("KET_EVENT_REPLAY_CAPACITY")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&c| c > 0)
            .unwrap_or(DEFAULT_EVENT_REPLAY_CAPACITY);
        let default_retention_secs = std::env::var("KET_EVENT_RETENTION_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&s| s > 0);
        if let Some(s3) = objects.s3() {
            s3.bind_metadata(&metadata);
        }
        let repo_events = Arc::new(Mutex::new(BTreeMap::<String, Arc<RepoEventHub>>::new()));
        let event_replay_capacity = Arc::new(AtomicUsize::new(default_replay_capacity));
        let event_retention_secs = Arc::new(Mutex::new(default_retention_secs));
        let fallback_ms = if metadata.supports_fast_outbox_poll() {
            1_000
        } else {
            DEFAULT_INTAKE_FALLBACK_INTERVAL_MS
        };
        let default_intake_fallback_ms = std::env::var("KET_INTAKE_FALLBACK_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(fallback_ms, |ms| {
                ms.clamp(
                    MIN_INTAKE_FALLBACK_INTERVAL_MS,
                    MAX_INTAKE_FALLBACK_INTERVAL_MS,
                )
            });
        let outbox_counters = Arc::new(OutboxCounters::default());
        let suppress_live_broadcast = Arc::new(AtomicBool::new(false));
        let hubs = Arc::downgrade(&repo_events);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let Some(hubs) = hubs.upgrade() else { break };
            let active: Vec<_> = hubs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .cloned()
                .collect();
            for hub in active {
                if let Err(e) = hub.relay_pending(true) {
                    tracing::warn!(%e, "outbox relay tick failed");
                }
            }
        });
        Self {
            objects,
            metadata,
            ca,
            telemetry,
            registry: ket_lang::create_default_language_registry(),
            admin_token_sha256: hash_bearer_token(admin_token),
            repo_events,
            event_replay_capacity,
            event_retention_secs,
            outbox_counters,
            suppress_live_broadcast,
            intake_fallback_interval_ms: AtomicU64::new(default_intake_fallback_ms),
            intake_stream_reads: AtomicU64::new(0),
            write_locks: Mutex::new(BTreeMap::new()),
            pop_nonces: Mutex::new(BTreeMap::new()),
            preview_challenges: Mutex::new(BTreeMap::new()),
            tip_cache: Mutex::new(TenantBoundedArcLru::new(HostedCacheBudgets::from_env())),
            auto_upload_leases: Mutex::new(BTreeMap::new()),
            incremental_push_count: AtomicU64::new(0),
            full_replay_push_count: AtomicU64::new(0),
        }
    }

    /// Return the current durable outbox retention policy (count and optional age).
    pub fn outbox_retention(&self) -> OutboxRetention {
        let max_events = self.event_replay_capacity.load(Ordering::Relaxed);
        let max_age_secs = *self
            .event_retention_secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        OutboxRetention::new(max_events, max_age_secs)
    }

    /// Configure the bounded per-repository outbox retention capacity and prune active hubs.
    pub fn set_event_replay_capacity(&self, capacity: usize) {
        let cap = capacity.max(1);
        self.event_replay_capacity.store(cap, Ordering::Relaxed);
        let retention = self.outbox_retention();
        let now = unix_now();
        let namespaces: Vec<String> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        for ns in namespaces {
            if let Some((org, repo)) = ns.split_once('/') {
                let _ = self.metadata.prune_repo_events(org, repo, retention, now);
            }
        }
    }

    /// Configure optional age-based retention (in seconds) for durable repository outbox events.
    pub fn set_event_retention_secs(&self, max_age_secs: Option<u64>) {
        *self
            .event_retention_secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = max_age_secs.filter(|&s| s > 0);
        let retention = self.outbox_retention();
        let now = unix_now();
        let namespaces: Vec<String> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        for ns in namespaces {
            if let Some((org, repo)) = ns.split_once('/') {
                let _ = self.metadata.prune_repo_events(org, repo, retention, now);
            }
        }
    }

    /// Current optional age-based outbox retention window in seconds.
    pub fn event_retention_secs(&self) -> Option<u64> {
        *self
            .event_retention_secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Explicitly prune expired or over-capacity outbox records for `<org>/<repo>`.
    pub fn prune_repo_events(
        &self,
        org_id: &str,
        repo_name: &str,
        now_unix: Option<u64>,
    ) -> Result<usize, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        self.metadata
            .prune_repo_events(
                org_id,
                repo_name,
                self.outbox_retention(),
                now_unix.unwrap_or_else(unix_now),
            )
            .map_err(map_storage_error)
    }

    /// Suppress in-process live broadcast after durable outbox commit to simulate a crash
    /// between commit and broadcast in tests.
    pub fn set_suppress_live_broadcast(&self, suppress: bool) {
        self.suppress_live_broadcast
            .store(suppress, Ordering::Release);
    }

    /// Current bounded fallback reconciliation interval for live intake SSE streams.
    pub fn intake_fallback_interval(&self) -> Duration {
        Duration::from_millis(self.intake_fallback_interval_ms.load(Ordering::Relaxed))
    }

    /// Configure the bounded fallback reconciliation interval for live intake SSE streams
    /// (clamped to `[50ms, 60s]`).
    pub fn set_intake_fallback_interval(&self, interval: Duration) {
        let ms = u64::try_from(interval.as_millis())
            .unwrap_or(MAX_INTAKE_FALLBACK_INTERVAL_MS)
            .clamp(
                MIN_INTAKE_FALLBACK_INTERVAL_MS,
                MAX_INTAKE_FALLBACK_INTERVAL_MS,
            );
        self.intake_fallback_interval_ms
            .store(ms, Ordering::Relaxed);
    }

    /// Total number of read-only metadata snapshots performed by live intake SSE streams.
    pub fn intake_stream_read_count(&self) -> u64 {
        self.intake_stream_reads.load(Ordering::Relaxed)
    }

    /// Current number of active live intake SSE streams attached to this replica.
    pub fn active_intake_stream_count(&self) -> u64 {
        let hubs: Vec<Arc<RepoEventHub>> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        hubs.iter().fold(0u64, |acc, hub| {
            acc.saturating_add(hub.active_intake_stream_count() as u64)
        })
    }

    /// Aggregate live intake SSE stream telemetry with no repository, slug, or actor identifiers.
    pub fn intake_stream_metrics(&self) -> IntakeStreamMetricsSnapshot {
        IntakeStreamMetricsSnapshot {
            active_streams: self.active_intake_stream_count(),
            stream_reads_total: self.intake_stream_read_count(),
        }
    }

    /// Manually relay pending committed outbox records for `<org>/<repo>` into the live channel.
    pub fn relay_repo_events(&self, org_id: &str, repo_name: &str) -> Result<usize, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        self.repo_event_hub(&ns)
            .relay_pending(false)
            .map_err(map_storage_error)
    }

    /// Snapshot current outbox retention, relay backlog, and SSE delivery metrics.
    pub fn event_outbox_metrics(&self) -> EventOutboxMetricsSnapshot {
        let stats = self.metadata.event_outbox_stats().unwrap_or_default();
        let hubs: BTreeMap<String, Arc<RepoEventHub>> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut active_subscribers = 0u64;
        let mut pending_relay_events = 0u64;
        for (ns, latest_seq) in &stats.latest_seq_by_repo {
            let relayed = hubs.get(ns).map_or(0, |hub| hub.last_relayed_seq());
            pending_relay_events =
                pending_relay_events.saturating_add(latest_seq.saturating_sub(relayed));
        }
        for hub in hubs.values() {
            active_subscribers =
                active_subscribers.saturating_add(hub.active_subscriber_count() as u64);
        }
        let now = unix_now();
        let oldest_event_age_secs = stats
            .oldest_event_timestamp_unix
            .map_or(0, |ts| now.saturating_sub(ts));
        let retention = self.outbox_retention();
        EventOutboxMetricsSnapshot {
            retained_events: stats.retained_events,
            repositories_with_events: stats.repositories_with_events,
            pending_relay_events,
            committed_total: self.outbox_counters.committed.load(Ordering::Relaxed),
            relayed_total: self.outbox_counters.relayed.load(Ordering::Relaxed),
            replayed_total: self.outbox_counters.replayed.load(Ordering::Relaxed),
            stream_resets_total: self.outbox_counters.stream_resets.load(Ordering::Relaxed),
            subscriber_lags_total: self.outbox_counters.subscriber_lags.load(Ordering::Relaxed),
            active_subscribers,
            oldest_event_age_secs,
            retention_max_events: retention.max_events,
            retention_max_age_secs: retention.max_age_secs,
        }
    }

    pub(crate) fn notify_committed_events(&self, committed: &[RepoSseEvent]) {
        if committed.is_empty() {
            return;
        }
        self.outbox_counters
            .committed
            .fetch_add(committed.len() as u64, Ordering::Relaxed);
        if self.suppress_live_broadcast.load(Ordering::Acquire) {
            return;
        }
        let mut touched = BTreeSet::new();
        for ev in committed {
            touched.insert(ev.event.tenant.as_str());
        }
        for ns in touched {
            let hub = self.repo_event_hub(ns);
            if let Err(e) = hub.relay_pending(false) {
                tracing::warn!(%e, tenant = %ns, "outbox relay after commit failed");
            }
        }
    }

    /// Current per-repository SSE replay ring buffer capacity.
    pub fn event_replay_capacity(&self) -> usize {
        self.event_replay_capacity.load(Ordering::Relaxed)
    }

    /// Number of pushes verified via the `O(new_entries)` incremental fast-forward path.
    pub fn incremental_push_count(&self) -> u64 {
        self.incremental_push_count.load(Ordering::Relaxed)
    }

    /// Number of pushes verified via full genesis replay (bootstrap, excision, or forced audit).
    pub fn full_replay_push_count(&self) -> u64 {
        self.full_replay_push_count.load(Ordering::Relaxed)
    }

    /// Clear the in-memory tip cache (useful for testing cold-cache incremental restarts).
    pub fn clear_tip_cache(&self) {
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Update hosted cache budgets (global and per-tenant caps) and immediately enforce limits.
    pub fn set_cache_budgets(&self, budgets: HostedCacheBudgets) {
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_budgets(budgets);
    }

    /// Return the active hosted cache budgets.
    pub fn cache_budgets(&self) -> HostedCacheBudgets {
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .budgets()
    }

    /// Return numeric cache usage, hit/miss, eviction, and over-budget metrics without source content.
    pub fn tip_cache_metrics(&self) -> CacheMetricsSnapshot {
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot("hosted_repo_tips")
    }

    /// Return resident tip-cache bytes currently attributed to `<org>/<repo>`.
    pub fn tenant_tip_cache_bytes(&self, org: &str, repo: &str) -> usize {
        let ns = format!("{org}/{repo}");
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tenant_resident_bytes(&ns)
    }

    /// Explicitly invalidate a single tenant repository's cached tip.
    pub fn invalidate_tenant_tip_cache(&self, org: &str, repo: &str) -> bool {
        let ns = format!("{org}/{repo}");
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_tenant(&ns)
    }

    pub(crate) fn repo_active_subscriber_count(&self, org: &str, repo: &str) -> usize {
        let ns = format!("{org}/{repo}");
        self.repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ns)
            .map_or(0, |hub| hub.active_subscriber_count())
    }

    pub(crate) fn repo_active_intake_stream_count(&self, org: &str, repo: &str) -> usize {
        let ns = format!("{org}/{repo}");
        self.repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ns)
            .map_or(0, |hub| hub.active_intake_stream_count())
    }

    /// Check whether a raw bearer token matches the server admin token.
    pub fn is_admin_token(&self, bearer_token: &str) -> bool {
        use subtle::ConstantTimeEq;
        let cand = hash_bearer_token(bearer_token);
        bool::from(cand.as_bytes().ct_eq(self.admin_token_sha256.as_bytes()))
    }

    /// Create or update an organization record and its [`OrgCapabilityPolicy`].
    pub fn create_or_update_org(
        &self,
        org_id: &str,
        display_name: &str,
        policy: OrgCapabilityPolicy,
    ) -> Result<OrgRecord, TenantError> {
        validate_identifier(org_id, "org")?;
        if policy.org_id != org_id {
            return Err(TenantError::BadRequest(
                "org policy orgId does not match path org".into(),
            ));
        }
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let mut existing_repos = self.metadata.list_repos(org_id)?;
        existing_repos.sort_by(|a, b| a.repo.cmp(&b.repo));
        self.validate_org_policy_against_repos(&policy, &existing_repos)?;
        let now = unix_now();
        let existing_org = self.metadata.get_org(org_id)?;
        if let Some(existing) = existing_org {
            let expected_version = existing.version;
            let expected_repo_versions: Vec<(String, u64)> = existing_repos
                .iter()
                .map(|r| (r.repo.clone(), r.version))
                .collect();
            let record = OrgRecord {
                org_id: org_id.to_string(),
                display_name: display_name.to_string(),
                version: existing.version,
                policy,
                retention_policy: existing.retention_policy,
                created_at: existing.created_at,
            };
            let staged_events = existing_repos
                .into_iter()
                .map(|r| {
                    PendingRepoEvent::public(
                        r.namespace(),
                        event_types::SECURITY_ACCESS_CHANGED,
                        Some("admin".to_string()),
                        None,
                        json!({
                            "action": "org_policy_updated",
                            "org": org_id,
                        }),
                    )
                })
                .collect();
            let (updated, committed) = self
                .metadata
                .compare_and_swap_org_with_repo_checks_and_events(
                    expected_version,
                    record,
                    &expected_repo_versions,
                    staged_events,
                    self.outbox_retention(),
                )
                .map_err(map_storage_error)?;
            self.notify_committed_events(&committed);
            Ok(updated)
        } else {
            let record = OrgRecord {
                org_id: org_id.to_string(),
                display_name: display_name.to_string(),
                version: 0,
                policy,
                retention_policy: RetentionQuotaPolicy::default(),
                created_at: now,
            };
            if !self
                .metadata
                .create_org_if_absent(record.clone())
                .map_err(map_storage_error)?
            {
                return Err(TenantError::Conflict(format!(
                    "org '{org_id}' already exists"
                )));
            }
            Ok(record)
        }
    }

    fn validate_org_policy_against_repos(
        &self,
        policy: &OrgCapabilityPolicy,
        existing_repos: &[RepoRecord],
    ) -> Result<(), TenantError> {
        for repo in existing_repos {
            if let Err(err) = policy.merge_repo_override(&repo.repo, &repo.repo_override) {
                self.record_security_denial(
                    "capability_escalation",
                    "admin",
                    &err,
                    Some(repo.namespace()),
                );
                return Err(TenantError::Forbidden(err));
            }
            if repo.head.is_some() || repo.inventory.is_some() {
                let (allowed_tracks, _) = policy
                    .effective_scope_bounds(&repo.repo, &repo.repo_override)
                    .map_err(TenantError::Forbidden)?;
                let repo_track_cfg = repo.track_state.to_config();
                if let Err(err) =
                    policy.validate_tracks_config(&repo.repo, &repo_track_cfg, &allowed_tracks)
                {
                    self.record_security_denial(
                        "capability_escalation",
                        "admin",
                        &err,
                        Some(repo.namespace()),
                    );
                    return Err(TenantError::Forbidden(err));
                }
            }
        }
        Ok(())
    }

    fn compute_org_policy_update_state(
        &self,
        org_id: &str,
        policy: &OrgCapabilityPolicy,
    ) -> Result<(OrgRecord, Vec<RepoRecord>, ServerOrgPolicyUpdatePreview), TenantError> {
        if policy.org_id != org_id {
            return Err(TenantError::BadRequest(
                "org policy orgId does not match path org".into(),
            ));
        }
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let mut existing_repos = self.metadata.list_repos(org_id)?;
        existing_repos.sort_by(|a, b| a.repo.cmp(&b.repo));
        self.validate_org_policy_against_repos(policy, &existing_repos)?;
        let current_policy_digest = sha256_canonical_json(&org.policy);
        let proposed_policy_digest = sha256_canonical_json(policy);
        let repo_states: Vec<Value> = existing_repos
            .iter()
            .map(|r| {
                json!({
                    "repo": r.repo,
                    "version": r.version,
                    "repoOverrideDigest": sha256_canonical_json(&r.repo_override),
                })
            })
            .collect();
        let affected_repos: Vec<String> = existing_repos.iter().map(RepoRecord::namespace).collect();
        let canonical = json!({
            "org": org_id,
            "orgVersion": org.version,
            "currentPolicyDigest": current_policy_digest,
            "proposedPolicyDigest": proposed_policy_digest,
            "retentionPolicyDigest": sha256_canonical_json(&org.retention_policy),
            "repos": repo_states,
        });
        let plan_id = compute_server_plan_digest("server-org-policy-update", &canonical);
        let preview = ServerOrgPolicyUpdatePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            org_version: org.version,
            unchanged: org.policy == *policy,
            current_policy: org.policy.clone(),
            proposed_policy: policy.clone(),
            current_policy_digest,
            proposed_policy_digest,
            affected_repo_count: affected_repos.len(),
            affected_repos,
        };
        Ok((org, existing_repos, preview))
    }

    /// Preview updating an organization's [`OrgCapabilityPolicy`], validating all existing
    /// repository ceilings and emitting a deterministic server-side `planId` without mutating state.
    pub fn preview_update_org_policy(
        &self,
        org_id: &str,
        policy: &OrgCapabilityPolicy,
    ) -> Result<ServerOrgPolicyUpdatePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let (_, _, preview) = self.compute_org_policy_update_state(org_id, policy)?;
        Ok(preview)
    }

    /// Update an organization's [`OrgCapabilityPolicy`], atomically revalidating repo ceilings
    /// and `expected_plan_id` (when supplied) under versioned org CAS.
    pub fn update_org_policy_with_plan(
        &self,
        org_id: &str,
        policy: &OrgCapabilityPolicy,
        expected_plan_id: Option<&str>,
    ) -> Result<(OrgRecord, String), TenantError> {
        validate_identifier(org_id, "org")?;
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let (mut org, existing_repos, preview) =
            self.compute_org_policy_update_state(org_id, policy)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server org policy", supplied, &preview.plan_id)?;
        }
        let expected_version = org.version;
        let expected_repo_versions: Vec<(String, u64)> = existing_repos
            .iter()
            .map(|r| (r.repo.clone(), r.version))
            .collect();
        org.policy = policy.clone();
        let staged_events = existing_repos
            .into_iter()
            .map(|r| {
                PendingRepoEvent::public(
                    r.namespace(),
                    event_types::SECURITY_ACCESS_CHANGED,
                    Some("admin".to_string()),
                    None,
                    json!({
                        "action": "org_policy_updated",
                        "org": org_id,
                    }),
                )
            })
            .collect();
        let (updated, committed) = match self
            .metadata
            .compare_and_swap_org_with_repo_checks_and_events(
                expected_version,
                org,
                &expected_repo_versions,
                staged_events,
                self.outbox_retention(),
            ) {
            Ok(res) => res,
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let (_, _, fresh) = self.compute_org_policy_update_state(org_id, policy)?;
                verify_server_plan(
                    "server org policy",
                    expected_plan_id.unwrap_or_default(),
                    &fresh.plan_id,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent metadata update on org '{org_id}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        };
        self.notify_committed_events(&committed);
        Ok((updated, preview.plan_id))
    }

    /// Create a repository namespace under `org` after verifying its [`RepoCapabilityOverride`]
    /// against the organization's [`OrgCapabilityPolicy`].
    pub fn create_repo(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: RepoCapabilityOverride,
    ) -> Result<RepoRecord, TenantError> {
        self.create_repo_with_tracks(org_id, repo_name, repo_override, None)
    }

    /// Create a repository namespace under `org` with an optional declarative [`TracksConfig`],
    /// validating both [`RepoCapabilityOverride`] and track topology against org ceilings.
    #[allow(clippy::needless_pass_by_value)]
    pub fn create_repo_with_tracks(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: RepoCapabilityOverride,
        tracks: Option<&TracksConfig>,
    ) -> Result<RepoRecord, TenantError> {
        const MAX_CREATE_REPO_CAS_ATTEMPTS: usize = 8;
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        for attempt in 0..MAX_CREATE_REPO_CAS_ATTEMPTS {
            let org = self
                .metadata
                .get_org(org_id)?
                .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
            let expected_org_version = org.version;
            if let Err(err) = org.policy.merge_repo_override(repo_name, &repo_override) {
                self.record_security_denial(
                    "capability_escalation",
                    "admin",
                    &err,
                    Some(format!("{org_id}/{repo_name}")),
                );
                return Err(TenantError::Forbidden(err));
            }
            let track_mgr = if let Some(track_cfg) = tracks {
                let (allowed_tracks, _) = org
                    .policy
                    .effective_scope_bounds(repo_name, &repo_override)
                    .map_err(TenantError::Forbidden)?;
                if let Err(err) =
                    org.policy
                        .validate_tracks_config(repo_name, track_cfg, &allowed_tracks)
                {
                    self.record_security_denial(
                        "capability_escalation",
                        "admin",
                        &err,
                        Some(format!("{org_id}/{repo_name}")),
                    );
                    return Err(TenantError::Forbidden(err));
                }
                TrackManager::from_config(SemanticGraph::default(), track_cfg)
                    .map_err(TenantError::BadRequest)?
            } else {
                TrackManager::new(SemanticGraph::default())
            };
            let record = RepoRecord {
                advisory_leases: BTreeMap::new(),
                intake: crate::tenant::intake::Intake::default(),
                private_lenses: BTreeMap::new(),
                retired_lenses: std::collections::BTreeSet::new(),
                restrictions: ket_workspace::security::Restrictions::default(),
                org: org_id.to_string(),
                repo: repo_name.to_string(),
                version: 0,
                repo_override: repo_override.clone(),
                retention_override: RepoRetentionQuotaOverride::default(),
                gc_state: RepoGcState::default(),
                head: None,
                inventory: None,
                latest_frontier: None,
                latest_merkle_root: None,
                audit_tip_hash: None,
                audit_entry_count: 0,
                tip_state: None,
                release_trust_roots: Vec::new(),
                release_attestations: Vec::new(),
                track_state: track_mgr.export_persisted_state(),
                github_repository_id: None,
                enrolled_keys: BTreeMap::new(),
                enrolled_policies: BTreeMap::new(),
                format_activation: None,
                partial_sync_policy: ket_workspace::remote::change_set::PartialSyncDisclosurePolicy::default(),
                verifier: crate::tenant::verifier::Queue::default(),
                created_at: unix_now(),
            };
            match self
                .metadata
                .create_repo_if_absent_with_org_cas(expected_org_version, record.clone())
            {
                Ok(true) => return Ok(record),
                Ok(false) => {
                    return Err(TenantError::Conflict(format!(
                        "repo '{org_id}/{repo_name}' already exists"
                    )));
                }
                Err(StorageError::Conflict(_)) if attempt + 1 < MAX_CREATE_REPO_CAS_ATTEMPTS => {}
                Err(err) => return Err(map_storage_error(err)),
            }
        }
        Err(TenantError::Conflict(format!(
            "concurrent metadata update on org '{org_id}' while creating '{org_id}/{repo_name}'"
        )))
    }

    /// Return the active declarative [`TracksConfig`] and [`PersistedTrackState`] for `<org>/<repo>`.
    pub fn get_repo_tracks(
        &self,
        org_id: &str,
        repo_name: &str,
    ) -> Result<(TracksConfig, PersistedTrackState), TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        Ok((repo.track_state.to_config(), repo.track_state))
    }

    /// Update a repository's declarative [`TracksConfig`], failing closed on any violation
    /// of org `allowedTracks` or glob-matched `trackPolicies` ceilings.
    pub fn update_repo_tracks(
        &self,
        org_id: &str,
        repo_name: &str,
        tracks: &TracksConfig,
    ) -> Result<RepoRecord, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let mut repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        let (allowed_tracks, _) = org
            .policy
            .effective_scope_bounds(repo_name, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        if let Err(err) = org
            .policy
            .validate_tracks_config(repo_name, tracks, &allowed_tracks)
        {
            self.record_security_denial("capability_escalation", "admin", &err, Some(ns));
            return Err(TenantError::Forbidden(err));
        }
        let mut mgr = TrackManager::new(SemanticGraph::default());
        mgr.restore_persisted_state(repo.track_state.clone());
        mgr.apply_config(tracks).map_err(TenantError::BadRequest)?;
        repo.track_state = mgr.export_persisted_state();
        let invalidated = repo.invalidate_changed_submissions();
        let (committed, _) = self
            .metadata
            .compare_and_swap_repo_with_events_and_intake_wakes(
                expected_version,
                repo,
                Vec::new(),
                self.outbox_retention(),
                invalidated.clone(),
            )
            .map_err(map_storage_error)?;
        self.notify_intake_slugs(&ns, &invalidated);
        Ok(committed)
    }

    fn compute_repo_policy_update_state(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: &RepoCapabilityOverride,
    ) -> Result<(OrgRecord, RepoRecord, ServerRepoPolicyUpdatePreview), TenantError> {
        let ns = format!("{org_id}/{repo_name}");
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let (effective_policy, effective_require_approval) = org
            .policy
            .merge_repo_override(repo_name, repo_override)
            .map_err(|err| {
                self.record_security_denial("capability_escalation", "admin", &err, Some(ns));
                TenantError::Forbidden(err)
            })?;
        let canonical = json!({
            "org": org_id,
            "repo": repo_name,
            "orgVersion": org.version,
            "orgPolicyDigest": sha256_canonical_json(&org.policy),
            "repoVersion": repo.version,
            "currentRepoOverrideDigest": sha256_canonical_json(&repo.repo_override),
            "proposedRepoOverrideDigest": sha256_canonical_json(repo_override),
        });
        let plan_id = compute_server_plan_digest("server-repo-policy-update", &canonical);
        let preview = ServerRepoPolicyUpdatePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            repo: repo_name.to_owned(),
            org_version: org.version,
            repo_version: repo.version,
            unchanged: repo.repo_override == *repo_override,
            current_repo_override: repo.repo_override.clone(),
            proposed_repo_override: repo_override.clone(),
            effective_policy,
            effective_require_approval,
        };
        Ok((org, repo, preview))
    }

    /// Preview updating a repository's [`RepoCapabilityOverride`], validating against the live
    /// organization ceiling and returning a deterministic server-side `planId` without mutating state.
    pub fn preview_update_repo_policy(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: &RepoCapabilityOverride,
    ) -> Result<ServerRepoPolicyUpdatePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (_, _, preview) =
            self.compute_repo_policy_update_state(org_id, repo_name, repo_override)?;
        Ok(preview)
    }

    /// Update a repository's [`RepoCapabilityOverride`], failing closed on any escalation beyond org policy.
    #[allow(clippy::needless_pass_by_value)]
    pub fn update_repo_policy(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: RepoCapabilityOverride,
    ) -> Result<RepoRecord, TenantError> {
        self.update_repo_policy_with_plan(org_id, repo_name, &repo_override, None)
            .map(|(record, _)| record)
    }

    /// Update a repository's [`RepoCapabilityOverride`], atomically revalidating org ceilings and
    /// `expected_plan_id` (when supplied) against live org and repository versions.
    pub fn update_repo_policy_with_plan(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: &RepoCapabilityOverride,
        expected_plan_id: Option<&str>,
    ) -> Result<(RepoRecord, String), TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (org, mut repo, preview) =
            self.compute_repo_policy_update_state(org_id, repo_name, repo_override)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server repo policy", supplied, &preview.plan_id)?;
        }
        let expected_version = repo.version;
        let expected_org_version = org.version;
        repo.repo_override = repo_override.clone();
        let staged = vec![PendingRepoEvent::public(
            ns.clone(),
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "repo_policy_updated",
                "org": org_id,
                "repo": repo_name,
            }),
        )];
        let (updated, committed) = match self
            .metadata
            .compare_and_swap_repo_with_org_check_and_events(
                expected_version,
                expected_org_version,
                repo,
                staged,
                self.outbox_retention(),
            ) {
            Ok(res) => res,
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let (_, _, fresh) =
                    self.compute_repo_policy_update_state(org_id, repo_name, repo_override)?;
                verify_server_plan(
                    "server repo policy",
                    expected_plan_id.unwrap_or_default(),
                    &fresh.plan_id,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent metadata update on '{ns}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        };
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_tenant(&ns);
        self.notify_committed_events(&committed);
        Ok((updated, preview.plan_id))
    }

    /// Enroll an actor's public ML-DSA-87 key (and optional attenuated capability policy)
    /// into `<org>/<repo>` so synced heads, patches, and co-signatures from that actor
    /// are cryptographically trusted without relying on self-supplied keys.
    pub fn enroll_repo_actor(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
        public_key_b64: &str,
        policy: Option<CapabilityPolicy>,
    ) -> Result<RepoRecord, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        if actor_id.trim().is_empty() {
            return Err(TenantError::BadRequest("actorId must not be empty".into()));
        }
        let check = ActorKeyPair {
            actor_id: actor_id.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: public_key_b64.to_string(),
            private_key_b64: None,
        };
        check
            .validate_public()
            .map_err(|e| TenantError::BadRequest(format!("invalid ML-DSA-87 public key: {e}")))?;

        let ns = format!("{org_id}/{repo_name}");
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let mut repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;

        if let Some(existing_pk) = repo.enrolled_keys.get(actor_id) {
            if existing_pk != public_key_b64 {
                return Err(TenantError::Conflict(format!(
                    "actor '{actor_id}' is already enrolled in '{ns}' with a different public key"
                )));
            }
        }
        let (repo_policy, _) = org
            .policy
            .merge_repo_override(repo_name, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        if let Some(actor_policy) = policy {
            if let Err(err) = org.policy.merge_policy(repo_name, &actor_policy, false) {
                self.record_security_denial("capability_escalation", actor_id, &err, Some(ns));
                return Err(TenantError::Forbidden(err));
            }
            let effective = intersect_policies(&repo_policy, &actor_policy);
            repo.enrolled_policies
                .insert(actor_id.to_string(), effective);
        }
        repo.enrolled_keys
            .insert(actor_id.to_string(), public_key_b64.to_string());
        let staged = vec![PendingRepoEvent::public(
            ns,
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "actor_enrolled",
                "actorId": actor_id,
            }),
        )];
        let ns_for_inval = format!("{org_id}/{repo_name}");
        let (updated, committed) = self
            .metadata
            .compare_and_swap_repo_with_events(
                expected_version,
                repo,
                staged,
                self.outbox_retention(),
            )
            .map_err(map_storage_error)?;
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_tenant(&ns_for_inval);
        self.notify_committed_events(&committed);
        Ok(updated)
    }

    /// List all repositories belonging to `org_id`.
    pub fn list_repos(&self, org_id: &str) -> Result<Vec<RepoRecord>, TenantError> {
        validate_identifier(org_id, "org")?;
        if self.metadata.get_org(org_id)?.is_none() {
            return Err(TenantError::NotFound(format!("org '{org_id}' not found")));
        }
        self.metadata.list_repos(org_id).map_err(map_storage_error)
    }

    fn compute_actor_revoke_state(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
    ) -> Result<(RepoRecord, ServerActorRevokePreview), TenantError> {
        let ns = format!("{org_id}/{repo_name}");
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let mut active_token_ids: Vec<String> = self
            .metadata
            .list_tenant_tokens(org_id, repo_name)?
            .into_iter()
            .filter(|t| t.actor_id == actor_id && !t.revoked)
            .map(|t| {
                if t.token_id.is_empty() {
                    format!("sha256:{}", &t.token_sha256[..t.token_sha256.len().min(12)])
                } else {
                    t.token_id
                }
            })
            .collect();
        active_token_ids.sort();
        let has_public_key = repo.enrolled_keys.contains_key(actor_id);
        let has_policy = repo.enrolled_policies.contains_key(actor_id);
        let enrolled = has_public_key || has_policy;
        let canonical = json!({
            "org": org_id,
            "repo": repo_name,
            "actorId": actor_id,
            "repoVersion": repo.version,
            "orgPolicyDigest": sha256_canonical_json(&org.policy),
            "repoOverrideDigest": sha256_canonical_json(&repo.repo_override),
            "enrolled": enrolled,
            "enrolledPublicKeyB64": repo.enrolled_keys.get(actor_id),
            "enrolledPolicyDigest": repo
                .enrolled_policies
                .get(actor_id)
                .map(sha256_canonical_json),
            "activeTokenIds": active_token_ids,
        });
        let plan_id = compute_server_plan_digest("server-actor-revoke", &canonical);
        let preview = ServerActorRevokePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            repo: repo_name.to_owned(),
            actor_id: actor_id.to_owned(),
            repo_version: repo.version,
            enrolled,
            has_public_key,
            has_policy,
            active_token_count: active_token_ids.len(),
            active_token_ids,
        };
        Ok((repo, preview))
    }

    /// Preview removing an enrolled actor's public key and per-actor policy from `<org>/<repo>`,
    /// returning a deterministic server-side `planId` without mutating state.
    pub fn preview_revoke_repo_actor(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
    ) -> Result<ServerActorRevokePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        if actor_id.trim().is_empty() {
            return Err(TenantError::BadRequest("actorId must not be empty".into()));
        }
        let ns = format!("{org_id}/{repo_name}");
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (_, preview) = self.compute_actor_revoke_state(org_id, repo_name, actor_id)?;
        if !preview.enrolled {
            return Err(TenantError::NotFound(format!(
                "actor '{actor_id}' is not enrolled in '{ns}'"
            )));
        }
        Ok(preview)
    }

    /// Remove an enrolled actor's public key and per-actor policy from `<org>/<repo>`
    /// (preventing future sync pushes/co-signs by that enrolled key).
    pub fn revoke_repo_actor(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
    ) -> Result<RepoRecord, TenantError> {
        self.revoke_repo_actor_with_plan(org_id, repo_name, actor_id, None)
            .map(|(record, _)| record)
    }

    /// Remove an enrolled actor's public key and per-actor policy from `<org>/<repo>`, atomically
    /// verifying `expected_plan_id` against live repository/policy state when supplied.
    pub fn revoke_repo_actor_with_plan(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
        expected_plan_id: Option<&str>,
    ) -> Result<(RepoRecord, String), TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        if actor_id.trim().is_empty() {
            return Err(TenantError::BadRequest("actorId must not be empty".into()));
        }
        let ns = format!("{org_id}/{repo_name}");
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (mut repo, preview) = self.compute_actor_revoke_state(org_id, repo_name, actor_id)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server actor revoke", supplied, &preview.plan_id)?;
        }
        let expected_version = repo.version;
        let removed_key = repo.enrolled_keys.remove(actor_id).is_some();
        let removed_policy = repo.enrolled_policies.remove(actor_id).is_some();
        if !removed_key && !removed_policy {
            return Err(TenantError::NotFound(format!(
                "actor '{actor_id}' is not enrolled in '{ns}'"
            )));
        }
        let staged = vec![PendingRepoEvent::public(
            ns.clone(),
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "actor_revoked",
                "actorId": actor_id,
            }),
        )];
        let (updated, committed) = match self.metadata.compare_and_swap_repo_with_events(
            expected_version,
            repo,
            staged,
            self.outbox_retention(),
        ) {
            Ok(res) => res,
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let fresh_plan = self
                    .compute_actor_revoke_state(org_id, repo_name, actor_id)
                    .map_or_else(|_| "unknown".to_owned(), |(_, p)| p.plan_id);
                verify_server_plan(
                    "server actor revoke",
                    expected_plan_id.unwrap_or_default(),
                    &fresh_plan,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent metadata update on '{ns}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        };
        self.tip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_tenant(&ns);
        self.notify_committed_events(&committed);
        Ok((updated, preview.plan_id))
    }

    /// Issue a repo-scoped bearer token strictly bound to `(org, repo)` with the default 24h TTL.
    pub fn issue_tenant_token(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
        can_write: bool,
    ) -> Result<String, TenantError> {
        let issued = self.issue_tenant_token_with_options(
            org_id,
            repo_name,
            actor_id,
            can_write,
            false,
            DEFAULT_TENANT_TOKEN_TTL_SECS,
        )?;
        Ok(issued.token)
    }

    /// Issue a repo-scoped bearer token with explicit policy capability and TTL bounds.
    pub fn issue_tenant_token_with_options(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
        can_write: bool,
        can_manage_policy: bool,
        ttl_secs: u64,
    ) -> Result<IssuedTenantToken, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        if self.metadata.get_repo(org_id, repo_name)?.is_none() {
            return Err(TenantError::NotFound(format!(
                "repo '{org_id}/{repo_name}' not found"
            )));
        }
        if ttl_secs == 0 || ttl_secs > MAX_TENANT_TOKEN_TTL_SECS {
            return Err(TenantError::BadRequest(format!(
                "token ttlSecs must be between 1 and {MAX_TENANT_TOKEN_TTL_SECS}"
            )));
        }
        let mut raw = [0u8; 24];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut raw)
            .map_err(|e| TenantError::Internal(e.to_string()))?;
        let mut id_bytes = [0u8; 8];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut id_bytes)
            .map_err(|e| TenantError::Internal(e.to_string()))?;
        let token = format!("ket_tok_{}", hex::encode(raw));
        let token_id = format!("tok_{}", hex::encode(id_bytes));
        let now = unix_now();
        let expires_at = now.saturating_add(ttl_secs);
        let staged = vec![PendingRepoEvent::public(
            ns,
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "token_issued",
                "tokenId": token_id,
                "actorId": actor_id,
                "canWrite": can_write,
                "canManagePolicy": can_manage_policy,
            }),
        )];
        let committed = self.metadata.register_tenant_token_with_events(
            TenantTokenRecord {
                token_sha256: hash_bearer_token(&token),
                token_id: token_id.clone(),
                org: org_id.to_string(),
                repo: repo_name.to_string(),
                actor_id: actor_id.to_string(),
                can_write,
                can_manage_policy,
                created_at: now,
                expires_at: Some(expires_at),
                revoked: false,
                revoked_at: None,
            },
            staged,
            self.outbox_retention(),
        )?;
        self.notify_committed_events(&committed);
        Ok(IssuedTenantToken {
            token,
            token_id,
            org: org_id.to_string(),
            repo: repo_name.to_string(),
            actor_id: actor_id.to_string(),
            can_write,
            can_manage_policy,
            expires_at,
        })
    }

    fn compute_token_revoke_state(
        &self,
        org_id: &str,
        repo_name: &str,
        token_id_or_raw: &str,
    ) -> Result<(String, TenantTokenRecord, ServerTokenRevokePreview), TenantError> {
        let ns = format!("{org_id}/{repo_name}");
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let lookup = if token_id_or_raw.starts_with("ket_tok_") {
            hash_bearer_token(token_id_or_raw)
        } else {
            token_id_or_raw.to_string()
        };
        let matched = self
            .metadata
            .list_tenant_tokens(org_id, repo_name)?
            .into_iter()
            .find(|t| t.token_sha256 == lookup || (!t.token_id.is_empty() && t.token_id == lookup))
            .ok_or_else(|| {
                TenantError::NotFound(format!("tenant token not found in '{org_id}/{repo_name}'"))
            })?;
        let canonical = json!({
            "org": org_id,
            "repo": repo_name,
            "repoVersion": repo.version,
            "orgPolicyDigest": sha256_canonical_json(&org.policy),
            "repoOverrideDigest": sha256_canonical_json(&repo.repo_override),
            "tokenId": matched.token_id,
            "tokenSha256": matched.token_sha256,
            "actorId": matched.actor_id,
            "canWrite": matched.can_write,
            "canManagePolicy": matched.can_manage_policy,
            "createdAt": matched.created_at,
            "expiresAt": matched.expires_at,
            "revoked": matched.revoked,
            "revokedAt": matched.revoked_at,
        });
        let plan_id = compute_server_plan_digest("server-token-revoke", &canonical);
        let preview = ServerTokenRevokePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            repo: repo_name.to_owned(),
            token_id: matched.token_id.clone(),
            actor_id: matched.actor_id.clone(),
            can_write: matched.can_write,
            can_manage_policy: matched.can_manage_policy,
            expires_at: matched.expires_at,
            already_revoked: matched.revoked,
            revoked_at: matched.revoked_at,
            repo_version: repo.version,
        };
        Ok((lookup, matched, preview))
    }

    /// Preview revoking a repo-scoped bearer token without mutating state or echoing secret values.
    pub fn preview_revoke_tenant_token(
        &self,
        org_id: &str,
        repo_name: &str,
        token_id_or_raw: &str,
    ) -> Result<ServerTokenRevokePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (_, _, preview) =
            self.compute_token_revoke_state(org_id, repo_name, token_id_or_raw)?;
        Ok(preview)
    }

    /// Revoke a previously issued repo-scoped bearer token by `token_id`, raw token, or SHA-256 digest.
    pub fn revoke_tenant_token(
        &self,
        org_id: &str,
        repo_name: &str,
        token_id_or_raw: &str,
    ) -> Result<(), TenantError> {
        self.revoke_tenant_token_with_plan(org_id, repo_name, token_id_or_raw, None)
            .map(|_| ())
    }

    /// Revoke a previously issued repo-scoped bearer token, atomically verifying `expected_plan_id`
    /// against live repository, policy, and token state when supplied.
    pub fn revoke_tenant_token_with_plan(
        &self,
        org_id: &str,
        repo_name: &str,
        token_id_or_raw: &str,
        expected_plan_id: Option<&str>,
    ) -> Result<ServerTokenRevokeResult, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (lookup, matched, preview) =
            self.compute_token_revoke_state(org_id, repo_name, token_id_or_raw)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server token revoke", supplied, &preview.plan_id)?;
        }
        let staged = vec![PendingRepoEvent::public(
            ns.clone(),
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "token_revoked",
                "tokenId": matched.token_id,
                "actorId": matched.actor_id,
            }),
        )];
        let (found, committed) = match self.metadata.revoke_tenant_token_if_current(
            org_id,
            repo_name,
            &lookup,
            expected_plan_id.map(|_| &matched),
            unix_now(),
            staged,
            self.outbox_retention(),
        ) {
            Ok(res) => res,
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let fresh_plan = self
                    .compute_token_revoke_state(org_id, repo_name, token_id_or_raw)
                    .map_or_else(|_| "unknown".to_owned(), |(_, _, p)| p.plan_id);
                verify_server_plan(
                    "server token revoke",
                    expected_plan_id.unwrap_or_default(),
                    &fresh_plan,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent token update on '{ns}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        };
        if !found {
            return Err(TenantError::NotFound(format!(
                "tenant token not found in '{org_id}/{repo_name}'"
            )));
        }
        self.notify_committed_events(&committed);
        Ok(ServerTokenRevokeResult {
            ok: true,
            revoked: true,
            token_id: preview.token_id,
            actor_id: preview.actor_id,
            plan_id: preview.plan_id,
        })
    }

    /// Authenticate a request targeting `<org>/<repo>` via either a CA-signed ML-DSA-87
    /// `ShortLivedCert` with per-request proof-of-possession or a non-expired, non-revoked
    /// repo-scoped tenant bearer token, enforcing strict tenant isolation.
    pub fn authenticate_tenant(
        &self,
        org_id: &str,
        repo_name: &str,
        bearer_token: Option<&str>,
        cert_pop: Option<CertPopAuth<'_>>,
        require_write: bool,
    ) -> Result<TenantCaller, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        if self.metadata.get_repo(org_id, repo_name)?.is_none() {
            return Err(TenantError::NotFound(format!("repo '{ns}' not found")));
        }

        if let Some(pop) = cert_pop {
            let now = unix_now();
            if pop.nonce.is_empty()
                || pop.nonce.len() > 128
                || !pop
                    .nonce
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
            {
                let msg = "invalid X-Ket-Cert-Nonce header";
                self.record_security_denial("invalid_signature", &pop.cert.actor_id, msg, Some(ns));
                return Err(TenantError::Unauthorized(msg.into()));
            }
            if now.abs_diff(pop.timestamp) > CERT_POP_MAX_SKEW_SECS {
                let msg = format!(
                    "X-Ket-Cert-Timestamp {} outside replay window ({}s)",
                    pop.timestamp, CERT_POP_MAX_SKEW_SECS
                );
                self.record_security_denial("replay_attack", &pop.cert.actor_id, &msg, Some(ns));
                return Err(TenantError::Unauthorized(msg));
            }
            if let Err(err) =
                self.ca
                    .verify_cert_with_chain(&pop.cert, &pop.cert_chain, now, Some(&ns))
            {
                let category = match &err {
                    CaError::InvalidCert(msg)
                        if msg.contains("revoked") || msg.contains("stale_crl") =>
                    {
                        "revoked_crl"
                    }
                    CaError::Forbidden(_) => "unauthorized_tenant",
                    _ => "invalid_signature",
                };
                self.record_security_denial(
                    category,
                    &pop.cert.actor_id,
                    &err.to_string(),
                    Some(ns),
                );
                return Err(match err {
                    CaError::Forbidden(msg) => TenantError::Forbidden(msg),
                    _ => TenantError::Unauthorized(err.to_string()),
                });
            }
            if !verify_cert_pop_request(
                &pop.cert,
                pop.method,
                pop.path_and_query,
                pop.body,
                pop.timestamp,
                pop.nonce,
                pop.signature_b64,
            ) {
                let msg = format!(
                    "Invalid ML-DSA-87 proof-of-possession signature for certificate '{}'",
                    pop.cert.cert_id
                );
                self.denial_context(
                    "invalid_signature",
                    &pop.cert.actor_id,
                    &msg,
                    Some(ns),
                    Some(&pop.cert),
                );
                return Err(TenantError::Unauthorized(msg));
            }
            {
                let nonce_key = (pop.cert.cert_id.clone(), pop.nonce.to_string());
                if !self.claim_nonce(nonce_key, pop.timestamp, now)? {
                    let msg = format!(
                        "Replayed X-Ket-Cert proof-of-possession nonce for '{}'",
                        pop.cert.cert_id
                    );
                    self.denial_context(
                        "replay_attack",
                        &pop.cert.actor_id,
                        &msg,
                        Some(ns),
                        Some(&pop.cert),
                    );
                    return Err(TenantError::Unauthorized(msg));
                }
            }
            let can_write = pop.cert.scope.as_ref().is_some_and(|s| s.can_sync_remote);
            if require_write && !can_write {
                let msg = format!(
                    "Certificate '{}' for '{}' lacks canSyncRemote capability",
                    pop.cert.cert_id, pop.cert.actor_id
                );
                self.denial_context(
                    "capability_escalation",
                    &pop.cert.actor_id,
                    &msg,
                    Some(ns),
                    Some(&pop.cert),
                );
                return Err(TenantError::Forbidden(msg));
            }
            return Ok(TenantCaller {
                actor_id: pop.cert.actor_id.clone(),
                org: org_id.to_string(),
                repo: repo_name.to_string(),
                can_write,
                can_manage_policy: false,
                is_admin: false,
                cert: Some(pop.cert),
                cert_chain: pop.cert_chain,
            });
        }

        let Some(token) = bearer_token else {
            self.record_security_denial(
                "unauthorized_tenant",
                "anonymous",
                "missing bearer token or certificate",
                Some(ns),
            );
            return Err(TenantError::Unauthorized(
                "missing Authorization bearer token or X-Ket-Cert".into(),
            ));
        };

        let digest = hash_bearer_token(token);
        let Some(record) = self.metadata.find_tenant_token(&digest)? else {
            self.record_security_denial(
                "unauthorized_tenant",
                "unknown",
                "invalid tenant token",
                Some(ns),
            );
            return Err(TenantError::Unauthorized("invalid tenant token".into()));
        };
        if record.revoked {
            let msg = format!("Tenant token for '{}' has been revoked", record.actor_id);
            self.record_security_denial("revoked_token", &record.actor_id, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }
        let now = unix_now();
        if record.expires_at.is_some_and(|exp| now >= exp) {
            let msg = format!("Tenant token for '{}' has expired", record.actor_id);
            self.record_security_denial("expired_token", &record.actor_id, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }
        if record.org != org_id || record.repo != repo_name {
            let msg = format!(
                "Cross-tenant access denied: token for '{}/{}' cannot access '{ns}'",
                record.org, record.repo
            );
            self.record_security_denial("unauthorized_tenant", &record.actor_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        if require_write && !record.can_write {
            let msg = format!("Token for '{}' is read-only on '{ns}'", record.actor_id);
            self.record_security_denial("capability_escalation", &record.actor_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        Ok(TenantCaller {
            actor_id: record.actor_id,
            org: record.org,
            repo: record.repo,
            can_write: record.can_write,
            can_manage_policy: record.can_manage_policy,
            is_admin: false,
            cert: None,
            cert_chain: Vec::new(),
        })
    }

    /// Store a content-addressed `SHA-384` object in `<org>/<repo>` after verifying its digest.
    pub fn put_sync_object(
        &self,
        caller: &TenantCaller,
        hash: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<bool, TenantError> {
        validate_sha384(hash)?;
        if !matches!(ext, "json" | "bin") {
            return Err(TenantError::BadRequest(format!(
                "unsupported object extension '{ext}'"
            )));
        }
        let actual = sha384_hex(bytes);
        if actual != hash {
            self.record_security_denial(
                "invalid_signature",
                &caller.actor_id,
                &format!("object SHA-384 mismatch for {hash}"),
                Some(format!("{}/{}", caller.org, caller.repo)),
            );
            return Err(TenantError::BadRequest(format!(
                "SHA-384 digest mismatch for object {hash}"
            )));
        }
        let key = format!("{hash}.{ext}");
        self.put_object_with_quota_and_lease(caller, &key, bytes)
    }

    /// Compute the effective read [`CapabilityPolicy`] for `caller` within `<org>/<repo>`,
    /// intersecting org/repo policy guardrails, enrolled per-actor policy, and any caller cert.
    pub fn effective_read_policy(
        &self,
        caller: &TenantCaller,
    ) -> Result<CapabilityPolicy, TenantError> {
        if caller.is_admin {
            return Ok(CapabilityPolicy::operator_full());
        }
        let org = self
            .metadata
            .get_org(&caller.org)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{}' not found", caller.org)))?;
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| {
                TenantError::NotFound(format!("repo '{}/{}' not found", caller.org, caller.repo))
            })?;
        let (repo_policy, _) = org
            .policy
            .merge_repo_override(&repo.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        Ok(effective_sync_actor_policy(
            &repo_policy,
            repo.enrolled_policies.get(&caller.actor_id),
            caller.cert.as_ref(),
        ))
    }

    fn log_entry_is_permitted_for_policy(
        entry: &LogEntry,
        graph: &SemanticGraph,
        policy: &CapabilityPolicy,
    ) -> bool {
        for op in &entry.patch.mutates {
            match op {
                GraphOp::AddNode { node } => {
                    if classify_tenant_node_access(node, policy) != TenantNodeReadAccess::Full {
                        return false;
                    }
                }
                GraphOp::MutateBody { new_body, .. }
                | GraphOp::ChangeContract { new_body, .. }
                | GraphOp::ResolveSuperposition {
                    unified_body: new_body,
                    ..
                } => {
                    if let Some(conf) = ConfidentialityEnvelope::try_parse_from_body(new_body) {
                        if !policy.allows_secret_scope(&conf.scope_id) {
                            return false;
                        }
                    }
                    if let Some(node) = graph.get_node(op.target_node_id()) {
                        if classify_tenant_node_access(node, policy) != TenantNodeReadAccess::Full {
                            return false;
                        }
                    }
                }
                GraphOp::MoveNode { target_module, .. } => {
                    if !policy.allows_read_module(target_module) {
                        return false;
                    }
                    if let Some(node) = graph.get_node(op.target_node_id()) {
                        if classify_tenant_node_access(node, policy) != TenantNodeReadAccess::Full {
                            return false;
                        }
                    }
                }
                _ => {
                    if let Some(node) = graph.get_node(op.target_node_id()) {
                        if classify_tenant_node_access(node, policy) != TenantNodeReadAccess::Full {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    /// Operator-retained objects are opaque to replay. Clients verify the signed lock.
    pub fn plugin_artifact(
        &self,
        caller: &TenantCaller,
        hash: &str,
        upload: Option<&[u8]>,
    ) -> Result<Vec<u8>, TenantError> {
        if !policy_is_unrestricted_for_reads(&self.effective_read_policy(caller)?) {
            return Err(TenantError::Forbidden("Restricted plugin mirror".into()));
        }
        validate_sha512_hex(hash).map_err(TenantError::BadRequest)?;
        let key = format!("plugin-{hash}.bin");
        if let Some(bytes) = upload {
            if !caller.can_manage_policy || !self.effective_read_policy(caller)?.can_manage_policy {
                return Err(TenantError::Forbidden(
                    "Mirror retention requires policy manager".into(),
                ));
            }
            if ket_lang::sha512_hex(bytes) != hash {
                return Err(TenantError::BadRequest("Plugin digest mismatch".into()));
            }
            self.put_object_with_quota_and_lease(caller, &key, bytes)?;
            return Ok(vec![]);
        }
        let ns = format!("{}/{}", caller.org, caller.repo);
        let bytes = self
            .objects
            .get_object(&ns, &key)?
            .ok_or_else(|| TenantError::NotFound("Plugin unavailable".into()))?;
        if ket_lang::sha512_hex(&bytes) != hash {
            return Err(TenantError::Internal("Corrupt retained plugin".into()));
        }
        Ok(bytes)
    }

    /// Retrieve a content-addressed `SHA-384` object from `<org>/<repo>`, enforcing
    /// `allowed_read_modules` and `allowed_secret_scopes` on JSON graph/audit objects.
    pub fn get_sync_object(
        &self,
        caller: &TenantCaller,
        hash: &str,
        ext: &str,
    ) -> Result<Vec<u8>, TenantError> {
        validate_sha384(hash)?;
        if !matches!(ext, "json" | "bin") {
            return Err(TenantError::BadRequest(format!(
                "unsupported object extension '{ext}'"
            )));
        }
        let policy = self.effective_read_policy(caller)?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let key = format!("{hash}.{ext}");
        let Some(bytes) = self.objects.get_object(&ns, &key)? else {
            return Err(TenantError::NotFound(format!(
                "object {hash}.{ext} not found"
            )));
        };
        if sha384_hex(&bytes) != hash {
            return Err(TenantError::Internal(format!(
                "corrupt stored object {hash}.{ext}"
            )));
        }
        if ext == "json" && !policy_is_unrestricted_for_reads(&policy) {
            if serde_json::from_slice::<ket_workspace::remote::SyncInventory>(&bytes)
                .is_ok_and(|inv| !inv.releases.is_empty())
            {
                return Err(TenantError::Forbidden(
                    "Restricted release inventory".into(),
                ));
            }
            if let Ok(node) = serde_json::from_slice::<SemanticNode>(&bytes) {
                if classify_tenant_node_access(&node, &policy) != TenantNodeReadAccess::Full {
                    self.record_security_denial(
                        "read_access_denied",
                        &caller.actor_id,
                        &format!("restricted node object '{}' denied", node.id),
                        Some(ns),
                    );
                    return Err(TenantError::Forbidden(format!(
                        "read access denied for restricted node object '{hash}'"
                    )));
                }
            } else if ket_crypto::change_set::inspect_audit_log_schema_version(&bytes)
                .is_ok_and(|v| v == 2)
            {
                let entry = ket_crypto::change_set::parse_audit_log_object(&bytes)
                    .map_err(TenantError::Internal)?;
                let repo = self.metadata.get_repo(&caller.org, &caller.repo)?;
                let allowed = repo.as_ref().is_some_and(|r| {
                    self.v2_audit_entry_fully_permitted_for_policy(&ns, r, &entry, &policy)
                });
                if !allowed {
                    self.record_security_denial(
                        "read_access_denied",
                        &caller.actor_id,
                        &format!("restricted v2 change-set audit entry '{hash}' denied"),
                        Some(ns),
                    );
                    return Err(TenantError::Forbidden(format!(
                        "read access denied for restricted change-set audit entry '{hash}'; use authenticated /sync/partial"
                    )));
                }
            } else if let Ok(entry) = serde_json::from_slice::<LogEntry>(&bytes) {
                let repo = self.metadata.get_repo(&caller.org, &caller.repo)?;
                let graph = match repo {
                    Some(ref r) => self.load_repo_latest_graph(&ns, r).unwrap_or_default(),
                    None => SemanticGraph::default(),
                };
                if !Self::log_entry_is_permitted_for_policy(&entry, &graph, &policy) {
                    self.record_security_denial(
                        "read_access_denied",
                        &caller.actor_id,
                        &format!("restricted audit entry '{}' denied", entry.patch.id),
                        Some(ns),
                    );
                    return Err(TenantError::Forbidden(format!(
                        "read access denied for restricted audit entry '{hash}'"
                    )));
                }
            } else if serde_json::from_slice::<FrontierCheckpoint>(&bytes).is_ok() {
                if let Some(repo) = self.metadata.get_repo(&caller.org, &caller.repo)? {
                    if let Ok(graph) = self.load_repo_latest_graph(&ns, &repo) {
                        let has_restricted = graph.nodes.values().any(|n| {
                            classify_tenant_node_access(n, &policy) != TenantNodeReadAccess::Full
                        });
                        if has_restricted {
                            return Err(TenantError::Forbidden(
                                "checkpoint contains restricted nodes; use filtered /sync/pull"
                                    .into(),
                            ));
                        }
                    }
                }
            }
        }
        if ext == "json"
            && serde_json::from_slice::<SemanticNode>(&bytes)
                .is_ok_and(|node| ket_workspace::security::sensitive_read(&node))
        {
            let ctx = ket_workspace::security::Context::default().certificate(caller.cert.as_ref());
            self.security_forwarder(caller).send(
                ket_workspace::security::Kind::ReadProbe,
                &caller.actor_id,
                &ctx,
                "sensitive_read",
            );
        }
        Ok(bytes)
    }

    /// Report which chunk and manifest `SHA-512` addresses are absent in `<org>/<repo>`
    /// so resumable/incremental pushes upload only missing chunks and manifests.
    pub fn find_missing_sync_chunks_and_manifests(
        &self,
        caller: &TenantCaller,
        req: MissingChunksRequest,
    ) -> Result<MissingChunksResponse, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let known = if self.objects.s3().is_some() && !req.chunks.is_empty() {
            Some(
                self.objects
                    .list_objects(&ns, "chunk-")?
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
            )
        } else {
            None
        };
        let mut missing_chunks = Vec::new();
        for ch in req.chunks {
            validate_sha512_hex(&ch).map_err(TenantError::BadRequest)?;
            let key = format!("chunk-{ch}.bin");
            if !match &known {
                Some(keys) => keys.contains(&key),
                None => self.objects.has_object(&ns, &key)?,
            } {
                missing_chunks.push(ch);
            }
        }
        let mut missing_manifests = Vec::new();
        for mf in req.manifests {
            validate_sha512_hex(&mf).map_err(TenantError::BadRequest)?;
            let key = format!("manifest-{mf}.json");
            if !self.objects.has_object(&ns, &key)? {
                missing_manifests.push(mf);
            }
        }
        Ok(MissingChunksResponse {
            missing_chunks,
            missing_manifests,
        })
    }

    /// Check whether a content-addressed `SHA-512` chunk exists in `<org>/<repo>`.
    pub fn has_sync_chunk(&self, caller: &TenantCaller, sha512: &str) -> Result<bool, TenantError> {
        validate_sha512_hex(sha512).map_err(TenantError::BadRequest)?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let key = format!("chunk-{sha512}.bin");
        Ok(self.objects.has_object(&ns, &key)?)
    }

    /// Store a content-addressed `SHA-512` chunk in `<org>/<repo>` after verifying its digest.
    pub fn put_sync_chunk(
        &self,
        caller: &TenantCaller,
        sha512: &str,
        bytes: &[u8],
    ) -> Result<bool, TenantError> {
        validate_sha512_hex(sha512).map_err(TenantError::BadRequest)?;
        let actual = sha512_hex(bytes);
        if actual != sha512 {
            self.record_security_denial(
                "invalid_signature",
                &caller.actor_id,
                &format!("chunk SHA-512 mismatch for {sha512}"),
                Some(format!("{}/{}", caller.org, caller.repo)),
            );
            return Err(TenantError::BadRequest(format!(
                "SHA-512 digest mismatch for chunk {sha512}"
            )));
        }
        let key = format!("chunk-{sha512}.bin");
        self.put_object_with_quota_and_lease(caller, &key, bytes)
    }

    /// Retrieve and verify a content-addressed `SHA-512` chunk from `<org>/<repo>`.
    pub fn get_sync_chunk(
        &self,
        caller: &TenantCaller,
        sha512: &str,
    ) -> Result<Vec<u8>, TenantError> {
        validate_sha512_hex(sha512).map_err(TenantError::BadRequest)?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let key = format!("chunk-{sha512}.bin");
        let Some(bytes) = self.objects.get_object(&ns, &key)? else {
            return Err(TenantError::NotFound(format!("chunk {sha512} not found")));
        };
        if sha512_hex(&bytes) != sha512 {
            return Err(TenantError::Internal(format!(
                "corrupt stored chunk {sha512}"
            )));
        }
        Ok(bytes)
    }

    /// Store a validated content-addressed `SHA-512` [`ChunkManifest`] in `<org>/<repo>`.
    pub fn put_sync_manifest(
        &self,
        caller: &TenantCaller,
        sha512: &str,
        bytes: &[u8],
    ) -> Result<bool, TenantError> {
        validate_sha512_hex(sha512).map_err(TenantError::BadRequest)?;
        let actual = sha512_hex(bytes);
        if actual != sha512 {
            self.record_security_denial(
                "invalid_signature",
                &caller.actor_id,
                &format!("chunk manifest SHA-512 mismatch for {sha512}"),
                Some(format!("{}/{}", caller.org, caller.repo)),
            );
            return Err(TenantError::BadRequest(format!(
                "SHA-512 digest mismatch for chunk manifest {sha512}"
            )));
        }
        let manifest: ChunkManifest = serde_json::from_slice(bytes).map_err(|e| {
            TenantError::BadRequest(format!("invalid ChunkManifest JSON {sha512}: {e}"))
        })?;
        manifest
            .validate_structure()
            .map_err(TenantError::BadRequest)?;
        let key = format!("manifest-{sha512}.json");
        self.put_object_with_quota_and_lease(caller, &key, bytes)
    }

    /// Retrieve and verify a content-addressed `SHA-512` [`ChunkManifest`] from `<org>/<repo>`.
    pub fn get_sync_manifest(
        &self,
        caller: &TenantCaller,
        sha512: &str,
    ) -> Result<Vec<u8>, TenantError> {
        validate_sha512_hex(sha512).map_err(TenantError::BadRequest)?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let key = format!("manifest-{sha512}.json");
        let Some(bytes) = self.objects.get_object(&ns, &key)? else {
            return Err(TenantError::NotFound(format!(
                "chunk manifest {sha512} not found"
            )));
        };
        if sha512_hex(&bytes) != sha512 {
            return Err(TenantError::Internal(format!(
                "corrupt stored chunk manifest {sha512}"
            )));
        }
        Ok(bytes)
    }

    /// Reconstruct a non-streaming (e.g. `ZstdCausalDelta` or `Custom`) blob manifest in `<org>/<repo>`.
    pub fn reconstruct_sync_blob(
        &self,
        caller: &TenantCaller,
        manifest_sha512: &str,
    ) -> Result<(ChunkManifest, Vec<u8>), TenantError> {
        let raw = self.get_sync_manifest(caller, manifest_sha512)?;
        let manifest: ChunkManifest = serde_json::from_slice(&raw).map_err(|e| {
            TenantError::Internal(format!("corrupt manifest {manifest_sha512}: {e}"))
        })?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let resolver = ObjectStoreChunkResolver {
            objects: &self.objects,
            ns: &ns,
        };
        let bytes = StorageCodecRegistry::default()
            .reconstruct_from_manifest(&manifest, &resolver)
            .map_err(TenantError::Internal)?;
        Ok((manifest, bytes))
    }

    /// Verify a [`BlobRef`] against stored manifests and chunks in `ns` without buffering
    /// entire multi-MB files in RAM.
    fn verify_blob_ref_in_objects(&self, ns: &str, blob_ref: &BlobRef) -> Result<(), TenantError> {
        blob_ref.validate().map_err(TenantError::BadRequest)?;
        let manifest_hash = blob_ref.chunk_manifest.as_deref().ok_or_else(|| {
            TenantError::BadRequest(format!(
                "BlobRef {} missing chunk_manifest address",
                blob_ref.sha512
            ))
        })?;
        let mut seen = BTreeSet::new();
        let mut cur_hash = manifest_hash.to_string();
        let mut prev_depth: Option<u32> = None;
        let max_depth = DEFAULT_MAX_DELTA_CHAIN_DEPTH * 4;
        let mut is_root = true;

        loop {
            if !seen.insert(cur_hash.clone()) {
                return Err(TenantError::BadRequest(format!(
                    "cycle in chunk manifest delta chain at {cur_hash}"
                )));
            }
            let key = format!("manifest-{cur_hash}.json");
            let raw = self.objects.get_object(ns, &key)?.ok_or_else(|| {
                TenantError::BadRequest(format!("missing chunk manifest {cur_hash}"))
            })?;
            if sha512_hex(&raw) != cur_hash {
                return Err(TenantError::BadRequest(format!(
                    "corrupt chunk manifest {cur_hash}"
                )));
            }
            let manifest: ChunkManifest = serde_json::from_slice(&raw).map_err(|e| {
                TenantError::BadRequest(format!("invalid chunk manifest {cur_hash}: {e}"))
            })?;
            manifest
                .validate_structure()
                .map_err(TenantError::BadRequest)?;
            if is_root {
                manifest
                    .verify_matches_blob_ref(&cur_hash, blob_ref)
                    .map_err(TenantError::BadRequest)?;
                is_root = false;
            }
            let depth = manifest.recipe.delta_chain_depth();
            if depth > max_depth {
                return Err(TenantError::BadRequest(format!(
                    "delta chain depth {depth} exceeds maximum {max_depth} at {cur_hash}"
                )));
            }
            if let Some(child_depth) = prev_depth {
                if child_depth != depth + 1 {
                    return Err(TenantError::BadRequest(format!(
                        "inconsistent delta chain depth at {cur_hash}"
                    )));
                }
            }
            for ch in manifest.referenced_chunks() {
                let ckey = format!("chunk-{ch}.bin");
                let cbytes = self
                    .objects
                    .get_object(ns, &ckey)?
                    .ok_or_else(|| TenantError::BadRequest(format!("missing binary chunk {ch}")))?;
                if sha512_hex(&cbytes) != ch {
                    return Err(TenantError::BadRequest(format!(
                        "corrupt binary chunk {ch}"
                    )));
                }
            }
            match manifest.recipe.parent_manifest() {
                Some(parent_mf) => {
                    prev_depth = Some(depth);
                    cur_hash = parent_mf.to_string();
                }
                None => break,
            }
        }
        Ok(())
    }

    /// Return current signed head, inventory, latest Frontier ID, and signed CRL for `<org>/<repo>`,
    /// enforcing defense-in-depth `allowed_read_modules` and `allowed_secret_scopes` read filtering.
    pub fn get_sync_refs(&self, caller: &TenantCaller) -> Result<SyncRefsResponse, TenantError> {
        let (repo, event_window) = self
            .metadata
            .get_repo_with_event_window(&caller.org, &caller.repo)?
            .ok_or_else(|| {
                TenantError::NotFound(format!("repo '{}/{}' not found", caller.org, caller.repo))
            })?;
        let policy = self.effective_read_policy(caller)?;
        let ns = format!("{}/{}", caller.org, caller.repo);

        if repo.inventory.is_none() {
            return Ok(SyncRefsResponse {
                head: repo.head,
                inventory: repo.inventory,
                frontier: repo.latest_frontier,
                crl: Some(self.ca.checked_crl()?),
                filtered: None,
                filtered_nodes: None,
                contract_stubs: None,
                event_seq: Some(event_window.latest_seq),
            });
        }

        let latest_graph = self.load_repo_latest_graph(&ns, &repo)?;
        let needs_filtering = latest_graph
            .nodes
            .values()
            .any(|n| classify_tenant_node_access(n, &policy) != TenantNodeReadAccess::Full);

        let restricted_releases = !policy_is_unrestricted_for_reads(&policy)
            && repo
                .inventory
                .as_ref()
                .is_some_and(|inv| !inv.releases.is_empty());
        if !needs_filtering && !restricted_releases {
            return Ok(SyncRefsResponse {
                head: repo.head,
                inventory: repo.inventory,
                frontier: repo.latest_frontier,
                crl: Some(self.ca.checked_crl()?),
                filtered: None,
                filtered_nodes: None,
                contract_stubs: None,
                event_seq: Some(event_window.latest_seq),
            });
        }

        let mut filtered_nodes = Vec::new();
        let mut stub_groups: BTreeSet<(String, String)> = BTreeSet::new();
        for node in latest_graph.nodes.values() {
            match classify_tenant_node_access(node, &policy) {
                TenantNodeReadAccess::Full => filtered_nodes.push(node.clone()),
                TenantNodeReadAccess::ContractStub => {
                    stub_groups.insert((node.module.to_string(), node.language.to_string()));
                    let stub_body = ket_lang::render_node_contract_stub(node, &latest_graph)
                        .unwrap_or_else(|_| node.contract.signature.clone());
                    let mut stub_node = node.clone();
                    stub_node.body = stub_body;
                    stub_node.symbol_spans.clear();
                    stub_node.leading_trivia = None;
                    stub_node.confidentiality = None;
                    stub_node.source_layout = None;
                    filtered_nodes.push(stub_node);
                }
                TenantNodeReadAccess::Denied => {}
            }
        }
        let mut contract_stubs = Vec::new();
        for (module, language) in stub_groups {
            if let Some(projected) =
                ket_lang::project_contract_stub_module(&latest_graph, &module, &language)
                    .map_err(TenantError::Internal)?
            {
                contract_stubs.push(projected);
            }
        }

        let filtered_inventory = repo.inventory.clone().map(|mut inv| {
            inv.goals.clear();
            inv.releases.clear();
            let mut visible_patch_ids = BTreeSet::new();
            let mut restricted_patch_ids = BTreeSet::new();
            inv.audit.retain(|hash| {
                let key = format!("{hash}.json");
                let Ok(Some(raw)) = self.objects.get_object(&ns, &key) else {
                    return false;
                };
                if sha384_hex(&raw) != *hash {
                    return false;
                }
                match ket_crypto::change_set::parse_audit_log_object(&raw) {
                    Ok(ket_crypto::change_set::AuditLogEntry::V1(entry)) => {
                        if Self::log_entry_is_permitted_for_policy(&entry, &latest_graph, &policy) {
                            visible_patch_ids.insert(entry.patch.id);
                            true
                        } else {
                            restricted_patch_ids.insert(entry.patch.id);
                            false
                        }
                    }
                    Ok(v2_entry) => {
                        if self.v2_audit_entry_fully_permitted_for_policy(
                            &ns,
                            &repo,
                            &v2_entry,
                            &policy,
                        ) {
                            visible_patch_ids.extend(v2_entry.patch_ids());
                            true
                        } else {
                            restricted_patch_ids.extend(v2_entry.patch_ids());
                            false
                        }
                    }
                    Err(_) => false,
                }
            });
            for tips in inv.frontier_tips.values_mut() {
                tips.retain(|pid| visible_patch_ids.contains(pid));
            }
            inv.frontier_tips.retain(|_, tips| !tips.is_empty());
            for heads in inv.track_heads.values_mut() {
                heads.retain(|pid| visible_patch_ids.contains(pid));
            }
            inv.track_heads.retain(|_, heads| !heads.is_empty());
            if let Ok(filtered_excisions) =
                ket_workspace::remote::change_set::filter_excision_records_for_partial(
                    &inv.excision_records,
                    &visible_patch_ids,
                    &restricted_patch_ids,
                    &repo.partial_sync_policy,
                )
            {
                inv.excision_records = filtered_excisions;
            } else {
                inv.excision_records.clear();
            }
            inv
        });

        Ok(SyncRefsResponse {
            head: repo.head,
            inventory: filtered_inventory,
            frontier: repo.latest_frontier,
            crl: Some(self.ca.checked_crl()?),
            filtered: Some(true),
            filtered_nodes: Some(filtered_nodes),
            contract_stubs: Some(contract_stubs),
            event_seq: Some(event_window.latest_seq),
        })
    }

    /// Zero-trust verified push for `<org>/<repo>`.
    ///
    /// Validates `SyncHead` ML-DSA-87 signature, optional cert + CRL, fast-forward
    /// audit chain, every new `LogEntry`'s SHA-512 link & ML-DSA-87 patch signature,
    /// Commit a zero-trust push after verifying ML-DSA-87 signatures, hash chains,
    /// capability policies, and checkpoint Merkle roots before advancing the repository head.
    pub fn commit_sync_push(
        &self,
        caller: &TenantCaller,
        req: SyncPushRequest,
    ) -> Result<SyncPushResponse, TenantError> {
        self.commit_sync_push_with_mode(caller, req, SyncVerificationMode::Auto)
    }

    /// Variant of [`Self::commit_sync_push`] accepting an explicit [`SyncVerificationMode`]
    /// (allowing full genesis replay audits and differential parity tests).
    pub fn commit_sync_push_with_mode(
        &self,
        caller: &TenantCaller,
        req: SyncPushRequest,
        mode: SyncVerificationMode,
    ) -> Result<SyncPushResponse, TenantError> {
        self.checked_push(caller, req, mode, None)
    }

    fn checked_push(
        &self,
        caller: &TenantCaller,
        req: SyncPushRequest,
        mode: SyncVerificationMode,
        remote: Option<(bool, &mut Value)>,
    ) -> Result<SyncPushResponse, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let push_span = tracing::info_span!(
            "ket.server.sync_push",
            tenant = %ns,
            actor = %caller.actor_id,
            signer = %req.head.signer,
            goalId = tracing::field::Empty,
            sessionId = tracing::field::Empty,
        )
        .entered();

        let repo_lock = self.write_lock(&ns)?;
        let _guard = repo_lock.enter();

        if !caller.is_admin && caller.actor_id != req.head.signer {
            let msg = format!(
                "Push caller '{}' does not match HEAD signer '{}'",
                caller.actor_id, req.head.signer
            );
            self.record_security_denial("invalid_signature", &caller.actor_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }

        let org = self
            .metadata
            .get_org(&caller.org)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{}' not found", caller.org)))?;
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        let expected_head_manifest = repo.head.as_ref().map(|h| h.manifest.clone());

        let (repo_policy, repo_require_approval) = org
            .policy
            .merge_repo_override(&caller.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        let (allowed_tracks, allowed_modules) = org
            .policy
            .effective_scope_bounds(&caller.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;

        if let Some(ref pushed_tracks) = req.inventory.tracks {
            if let Err(err) =
                org.policy
                    .validate_tracks_config(&caller.repo, pushed_tracks, &allowed_tracks)
            {
                self.record_security_denial(
                    "capability_escalation",
                    &caller.actor_id,
                    &err,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(err));
            }
        }
        let default_landing = req
            .inventory
            .tracks
            .as_ref()
            .and_then(|cfg| cfg.default_landing.clone())
            .or_else(|| repo.track_state.to_config().default_landing)
            .or_else(|| repo.track_state.tracks.keys().next().cloned())
            .unwrap_or_default();

        let crl = self.ca.checked_crl()?;
        let now = unix_now();
        if let (Some(req_cert), Some(caller_cert)) =
            (req.signer_cert.as_ref(), caller.cert.as_ref())
        {
            if req_cert.cert_id != caller_cert.cert_id {
                let msg = "Push signerCert does not match authenticated X-Ket-Cert";
                self.record_security_denial("invalid_signature", &caller.actor_id, msg, Some(ns));
                return Err(TenantError::Forbidden(msg.into()));
            }
        }

        let mut all_certs_by_id: BTreeMap<String, ShortLivedCert> = BTreeMap::new();
        for c in caller
            .cert
            .iter()
            .chain(caller.cert_chain.iter())
            .chain(req.signer_cert.iter())
            .chain(req.signer_cert_chain.iter())
            .chain(req.actor_certs.iter())
            .chain(req.inventory.certs.iter())
        {
            all_certs_by_id.insert(c.cert_id.clone(), c.clone());
        }
        let all_certs_vec: Vec<ShortLivedCert> = all_certs_by_id.values().cloned().collect();

        if let Some(cert) = req.signer_cert.as_ref().or(caller.cert.as_ref()) {
            if let Err(err) = self
                .ca
                .verify_cert_with_chain(cert, &all_certs_vec, now, Some(&ns))
            {
                let cat = if err.to_string().contains("revoked")
                    || err.to_string().contains("stale_crl")
                {
                    "revoked_crl"
                } else {
                    "invalid_signature"
                };
                self.record_security_denial(cat, &cert.actor_id, &err.to_string(), Some(ns));
                return Err(TenantError::Unauthorized(err.to_string()));
            }
            if !cert.scope.as_ref().is_some_and(|s| s.can_sync_remote) {
                let msg = format!(
                    "Signer certificate '{}' lacks canSyncRemote capability",
                    cert.cert_id
                );
                self.record_security_denial(
                    "capability_escalation",
                    &cert.actor_id,
                    &msg,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(msg));
            }
            if cert.actor_id != req.head.signer {
                let msg = "HEAD signer does not match authenticated certificate actorId";
                self.record_security_denial("invalid_signature", &cert.actor_id, msg, Some(ns));
                return Err(TenantError::Forbidden(msg.into()));
            }
            if req
                .inventory
                .public_keys
                .get(&req.head.signer)
                .map(String::as_str)
                != Some(cert.subject_public_key_b64.as_str())
            {
                let msg = "HEAD signer public key does not match certificate subject public key";
                self.record_security_denial("invalid_signature", &cert.actor_id, msg, Some(ns));
                return Err(TenantError::Forbidden(msg.into()));
            }
        }

        let mut verified_certs: BTreeMap<String, ShortLivedCert> = BTreeMap::new();
        for cert in &all_certs_vec {
            if self
                .ca
                .verify_cert_with_chain(cert, &all_certs_vec, now, Some(&ns))
                .is_ok()
            {
                if let Some(existing_pk) = repo.enrolled_keys.get(&cert.actor_id) {
                    if existing_pk != &cert.subject_public_key_b64 {
                        let msg = format!(
                            "Certificate public key for '{}' conflicts with enrolled repo key",
                            cert.actor_id
                        );
                        self.record_security_denial(
                            "invalid_signature",
                            &cert.actor_id,
                            &msg,
                            Some(ns),
                        );
                        return Err(TenantError::Conflict(msg));
                    }
                }
                if let Some(prev_cert) = verified_certs.get(&cert.actor_id) {
                    if prev_cert.subject_public_key_b64 != cert.subject_public_key_b64 {
                        let msg = format!(
                            "Conflicting certificates supplied for actor '{}'",
                            cert.actor_id
                        );
                        self.record_security_denial(
                            "invalid_signature",
                            &cert.actor_id,
                            &msg,
                            Some(ns),
                        );
                        return Err(TenantError::Forbidden(msg));
                    }
                }
                verified_certs.insert(cert.actor_id.clone(), cert.clone());
            }
        }

        if crl
            .entries
            .iter()
            .any(|e| e.actor_id.as_deref() == Some(req.head.signer.as_str()) && now >= e.revoked_at)
        {
            let msg = format!("HEAD signer '{}' is revoked in CA CRL", req.head.signer);
            self.record_security_denial("revoked_crl", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }

        if !matches!(req.inventory.version, 1 | 2) {
            return Err(TenantError::BadRequest(format!(
                "UNSUPPORTED_PROTOCOL_VERSION: unsupported Ket sync inventory version {}",
                req.inventory.version
            )));
        }
        if let Err(err) = ket_workspace::remote::verify_format_activation_ratchet(
            repo.inventory.as_ref().map(|inv| inv.version),
            repo.format_activation.as_ref(),
            req.inventory.version,
            req.inventory.format_activation.as_ref(),
        ) {
            self.record_security_denial(
                "protocol_downgrade",
                &req.head.signer,
                &err,
                Some(ns),
            );
            return Err(TenantError::Forbidden(err));
        }
        let inv_bytes =
            serde_json::to_vec(&req.inventory).map_err(|e| TenantError::Internal(e.to_string()))?;
        let expected_manifest = sha384_hex(&inv_bytes);
        if expected_manifest != req.head.manifest {
            return Err(TenantError::BadRequest(
                "HEAD manifest digest does not match inventory".into(),
            ));
        }

        let mut trusted_keys = KeyRegistry::default();
        for (actor, pk) in &repo.enrolled_keys {
            trusted_keys.register_public_key(actor, pk);
        }
        for (actor, cert) in &verified_certs {
            trusted_keys.register_public_key(actor, &cert.subject_public_key_b64);
        }

        let mut historical_keys = trusted_keys.clone();
        if let Some(ref prev_inv) = repo.inventory {
            for (actor, pk) in &prev_inv.public_keys {
                if historical_keys.get(actor).is_none() {
                    historical_keys.register_public_key(actor, pk);
                }
            }
        }

        for (actor, pk) in &req.inventory.public_keys {
            let check = ActorKeyPair {
                actor_id: actor.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: pk.clone(),
                private_key_b64: None,
            };
            if let Err(err) = check.validate_public() {
                self.record_security_denial("invalid_signature", actor, &err, Some(ns));
                return Err(TenantError::BadRequest(format!(
                    "invalid ML-DSA-87 public key for '{actor}': {err}"
                )));
            }
            if let Some(expected_kp) = trusted_keys.get(actor) {
                if expected_kp.public_key_b64 != *pk {
                    let msg = format!(
                        "inventory public key for '{actor}' does not match enrolled/certified key"
                    );
                    self.record_security_denial("invalid_signature", actor, &msg, Some(ns));
                    return Err(TenantError::Conflict(msg));
                }
            } else if let Some(prev_pk) = repo
                .inventory
                .as_ref()
                .and_then(|inv| inv.public_keys.get(actor))
            {
                if prev_pk != pk {
                    let msg = format!("push attempted to mutate audit public key for '{actor}'");
                    self.record_security_denial("invalid_signature", actor, &msg, Some(ns));
                    return Err(TenantError::Conflict(msg));
                }
            } else {
                let msg = format!(
                    "Untrusted actor '{actor}' in push inventory: not enrolled in '{ns}' or backed by a valid CA certificate"
                );
                self.record_security_denial("invalid_signature", actor, &msg, Some(ns));
                return Err(TenantError::Unauthorized(msg));
            }
        }

        if self.ca.has_issued_cert_for_actor(&req.head.signer)
            && !verified_certs.contains_key(&req.head.signer)
        {
            let msg = format!(
                "HEAD signer '{}' is certificate-scoped and must present a valid certificate",
                req.head.signer
            );
            self.record_security_denial("capability_escalation", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        let signer_key = trusted_keys.get(&req.head.signer).ok_or_else(|| {
            let msg = format!(
                "HEAD signer '{}' is not enrolled in '{ns}' or backed by a valid CA certificate",
                req.head.signer
            );
            self.record_security_denial(
                "invalid_signature",
                &req.head.signer,
                &msg,
                Some(ns.clone()),
            );
            TenantError::Unauthorized(msg)
        })?;
        let signer_policy = effective_sync_actor_policy(
            &repo_policy,
            repo.enrolled_policies.get(&req.head.signer),
            verified_certs.get(&req.head.signer),
        );
        if !signer_policy.can_sync_remote {
            let msg = format!(
                "HEAD signer '{}' lacks remote sync capability (canSyncRemote) on '{ns}'",
                req.head.signer
            );
            self.record_security_denial("capability_escalation", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        let head_payload = ket_workspace::remote::sync_head_signing_payload(
            req.inventory.version,
            &req.head.manifest,
        )
        .map_err(TenantError::BadRequest)?;
        if !signer_key.verify_bytes(&head_payload, &req.head.signature) {
            let msg = format!("invalid ML-DSA-87 HEAD signature for '{}'", req.head.signer);
            self.record_security_denial("invalid_signature", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }

        let empty_releases = ket_workspace::releases::Releases::new();
        let old_releases = repo
            .inventory
            .as_ref()
            .map_or(&empty_releases, |inv| &inv.releases);
        ket_workspace::releases::ensure_extension(old_releases, &req.inventory.releases)
            .map_err(TenantError::BadRequest)?;
        let mut release_events = Vec::new();
        for (kind, label, proof) in
            ket_workspace::releases::additions(old_releases, &req.inventory.releases)
        {
            let actor = &proof.issuer;
            if trusted_keys.get(actor).is_none()
                || crl
                    .entries
                    .iter()
                    .any(|e| e.actor_id.as_ref() == Some(actor))
                || !effective_sync_actor_policy(
                    &repo_policy,
                    repo.enrolled_policies.get(actor),
                    verified_certs.get(actor),
                )
                .can_manage_policy
            {
                return Err(TenantError::Forbidden("Unauthorized release issuer".into()));
            }
            proof
                .require_active(&repo.release_trust_roots)
                .map_err(TenantError::Forbidden)?;
            req.inventory.releases[label]
                .validate(label, &historical_keys)
                .map_err(TenantError::BadRequest)?;
            release_events.push((kind, actor.clone(), label.to_owned()));
        }
        let prev_audit_len = if let Some(ref prev_inv) = repo.inventory {
            let authorized_excision_advance = req.inventory.excision_epoch
                > prev_inv.excision_epoch
                && req
                    .inventory
                    .excision_records
                    .starts_with(&prev_inv.excision_records);
            if prev_inv
                .goals
                .iter()
                .any(|(id, g)| req.inventory.goals.get(id).is_none_or(|n| !n.succeeds(g)))
                || prev_inv.genesis != req.inventory.genesis
                || !req.inventory.audit.starts_with(&prev_inv.audit)
                || req.inventory.excision_epoch < prev_inv.excision_epoch
                || !req
                    .inventory
                    .excision_records
                    .starts_with(&prev_inv.excision_records)
                || (req.inventory.audit == prev_inv.audit
                    && prev_inv.latest != req.inventory.latest
                    && !authorized_excision_advance)
            {
                return Err(TenantError::Conflict(
                    "push would rewrite existing repository history".into(),
                ));
            }
            for (actor, old_pk) in &prev_inv.public_keys {
                if req
                    .inventory
                    .public_keys
                    .get(actor)
                    .is_some_and(|new_pk| new_pk != old_pk)
                {
                    let msg = format!("push attempted to mutate audit public key for '{actor}'");
                    self.record_security_denial("invalid_signature", actor, &msg, Some(ns));
                    return Err(TenantError::Conflict(msg));
                }
            }
            if *prev_inv == req.inventory {
                return Ok(SyncPushResponse {
                    ok: true,
                    frontier: repo
                        .latest_frontier
                        .clone()
                        .unwrap_or_else(|| "F0".to_string()),
                    new_entries: 0,
                    unchanged: true,
                });
            }
            prev_inv.audit.len()
        } else {
            0
        };

        let latest_cp: FrontierCheckpoint =
            self.load_verified_json_object(&ns, &req.inventory.latest)?;
        if latest_cp.log_entry_count != req.inventory.audit.len()
            || latest_cp.frontier_id != format!("F{}", latest_cp.frontier_index)
            || latest_cp.frontier_index > latest_cp.log_entry_count
        {
            return Err(TenantError::BadRequest(
                "inconsistent latest checkpoint metadata".into(),
            ));
        }

        if req.inventory.version == 2
            || req.inventory.format_activation.is_some()
            || repo.format_activation.is_some()
        {
            return self.commit_mixed_v2_sync_push(
                caller,
                &ns,
                &org.policy,
                repo,
                expected_version,
                expected_head_manifest,
                &repo_policy,
                repo_require_approval,
                &allowed_tracks,
                &allowed_modules,
                &default_landing,
                &crl,
                &trusted_keys,
                &historical_keys,
                &verified_certs,
                &all_certs_by_id,
                req,
                &inv_bytes,
                prev_audit_len,
                latest_cp,
            );
        }

        let gated = |t: &ket_core::TrackState| {
            !t.min_verification_tier.is_none() || !t.allowed_builder_ids.is_empty()
        };
        for (name, t) in repo.track_state.tracks.iter().filter(|(_, t)| gated(t)) {
            if let Some(cfg) = &req.inventory.tracks {
                if cfg.definitions.get(name).is_none_or(|d| {
                    d.min_verification_tier < t.min_verification_tier
                        || d.allowed_builder_ids != t.allowed_builder_ids
                }) {
                    return Err(TenantError::Forbidden(
                        "Use policy administration to change verification gates".into(),
                    ));
                }
            }
        }
        let previous_tracks = repo.track_state.tracks.clone();
        let can_incremental = !previous_tracks.values().any(gated)
            && remote.is_none()
            && req.inventory.tracks.as_ref().is_none_or(|c| {
                c.definitions
                    .values()
                    .all(|t| t.min_verification_tier.is_none() && t.allowed_builder_ids.is_empty())
            })
            && release_events.is_empty()
            && mode == SyncVerificationMode::Auto
            && repo.inventory.as_ref().is_some_and(|prev_inv| {
                req.inventory.excision_epoch == prev_inv.excision_epoch
                    && req.inventory.excision_records == prev_inv.excision_records
                    && repo.tip_state.as_ref().is_some_and(|ts| {
                        ts.tip_entry_count == prev_inv.audit.len()
                            && ts.tip_checkpoint_hash == prev_inv.latest
                            && repo.audit_tip_hash.as_deref() == Some(ts.tip_entry_hash.as_str())
                            && repo.latest_merkle_root.as_deref()
                                == Some(ts.tip_merkle_root.as_str())
                            && latest_cp.frontier_index >= ts.tip_frontier_index
                            && (1..=ts.tip_frontier_index).all(|idx| {
                                let fid = format!("F{idx}");
                                req.inventory.frontier_tips.get(&fid)
                                    == prev_inv.frontier_tips.get(&fid)
                            })
                    })
            });

        let commit_now = unix_now();
        let (
            new_entries,
            new_tip_hash,
            new_tip_state,
            new_tip_graph,
            committed_ids_for_cache,
            verified_excised,
            genesis_for_tracks,
        ) = if can_incremental {
            let prev_inv = repo
                .inventory
                .as_ref()
                .ok_or_else(|| TenantError::Internal("missing prev inventory".into()))?;
            let prev_ts = repo
                .tip_state
                .as_ref()
                .ok_or_else(|| TenantError::Internal("missing tip state".into()))?;

            for crl_entry in &crl.entries {
                let Some(revoked_actor) = crl_entry.actor_id.as_deref() else {
                    continue;
                };
                if crl_entry.excise_history && prev_ts.non_excised_actors.contains(revoked_actor) {
                    let msg = format!(
                        "Historical patch involving excised actor '{revoked_actor}' requires excision"
                    );
                    self.record_security_denial("revoked_crl", revoked_actor, &msg, Some(ns));
                    return Err(TenantError::Unauthorized(msg));
                }
                if prev_ts
                    .actor_max_recorded_at
                    .get(revoked_actor)
                    .is_some_and(|&max_recorded_at| max_recorded_at > crl_entry.revoked_at)
                {
                    let msg = format!(
                        "Historical patch involving '{revoked_actor}' was recorded after revocation at {}",
                        crl_entry.revoked_at
                    );
                    self.record_security_denial("revoked_crl", revoked_actor, &msg, Some(ns));
                    return Err(TenantError::Unauthorized(msg));
                }
            }

            let cached_opt = {
                let mut cache = self
                    .tip_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache
                    .get(&ns)
                    .filter(|c| {
                        c.tip_entry_count == prev_ts.tip_entry_count
                            && c.tip_entry_hash == prev_ts.tip_entry_hash
                            && c.tip_frontier_index == prev_ts.tip_frontier_index
                            && c.tip_checkpoint_hash == prev_ts.tip_checkpoint_hash
                            && c.tip_merkle_root == prev_ts.tip_merkle_root
                    })
            };
            let (mut working_graph, prior_committed_ids) = if let Some(cached) = cached_opt {
                (cached.tip_graph.clone(), cached.committed_patch_ids.clone())
            } else {
                let t_reload = std::time::Instant::now();
                let prev_cp: FrontierCheckpoint =
                    self.load_verified_json_object(&ns, &prev_inv.latest)?;
                let hydrated_prev = self.hydrate_checkpoint_graph(&ns, &prev_cp)?;
                if hydrated_prev.merkle_root_hex() != prev_ts.tip_merkle_root {
                    return Err(TenantError::Internal(
                        "cached tip checkpoint Merkle root mismatch".into(),
                    ));
                }
                let mut ids: HashSet<String> =
                    prev_inv.frontier_tips.values().flatten().cloned().collect();
                for rec in &prev_inv.excision_records {
                    ids.extend(rec.all_removed_patch_ids());
                }
                let reload_bytes = hydrated_prev.baseline_memory_bytes().1;
                let elapsed_us = t_reload.elapsed().as_micros() as u64;
                self.tip_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_miss(&ns, reload_bytes, elapsed_us);
                (hydrated_prev, ids)
            };

            let new_hashes = &req.inventory.audit[prev_audit_len..];
            let mut new_entries = Vec::with_capacity(new_hashes.len());
            let mut new_unique_ids = HashSet::with_capacity(new_hashes.len());
            for hash in new_hashes {
                let entry: LogEntry = self.load_verified_json_object(&ns, hash)?;
                self.validate_new_entry_security_and_sigs(
                    &ns,
                    &entry,
                    &crl,
                    now,
                    &trusted_keys,
                    &verified_certs,
                )?;
                if prior_committed_ids.contains(&entry.patch.id)
                    || !new_unique_ids.insert(entry.patch.id.clone())
                {
                    return Err(TenantError::BadRequest(format!(
                        "duplicate patch id '{}'",
                        entry.patch.id
                    )));
                }
                validate_patch_causal_parents(&entry.patch, &prior_committed_ids, &new_unique_ids)
                    .map_err(TenantError::BadRequest)?;
                new_entries.push(entry);
            }

            let suffix_integrity = PatchLogStore::verify_suffix_integrity(
                prev_audit_len,
                &prev_ts.tip_entry_hash,
                &new_entries,
                Some(&trusted_keys),
            );
            if !suffix_integrity.ok {
                let msg = format!(
                    "audit log integrity failed: {}",
                    suffix_integrity.errors.join("; ")
                );
                self.record_security_denial("invalid_signature", &req.head.signer, &msg, Some(ns));
                return Err(TenantError::Unauthorized(msg));
            }

            let verified_excised: BTreeSet<String> = req
                .inventory
                .excision_records
                .iter()
                .flat_map(ket_workspace::remote::ExcisionSyncRecord::all_removed_patch_ids)
                .collect();

            let mut iter = new_entries
                .iter()
                .filter(|e| !verified_excised.contains(&e.patch.id));
            for index in (prev_ts.tip_frontier_index + 1)..=latest_cp.frontier_index {
                let fid = format!("F{index}");
                let tips = req
                    .inventory
                    .frontier_tips
                    .get(&fid)
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        TenantError::BadRequest(format!("missing frontier tips for {fid}"))
                    })?;
                let mut batch = Vec::with_capacity(tips.len());
                for pid in tips {
                    let entry = iter.next().filter(|e| e.patch.id == *pid).ok_or_else(|| {
                        TenantError::BadRequest(format!("inconsistent frontier {fid}"))
                    })?;
                    if let Err(violations) =
                        ket_core::validate_patch_info_flow(&working_graph, &entry.patch, None)
                    {
                        let err = ket_core::format_info_flow_violations(&violations);
                        self.record_security_denial(
                            "information_flow_violation",
                            &entry.patch.author,
                            &err,
                            Some(ns),
                        );
                        return Err(TenantError::Forbidden(err));
                    }
                    if let Err(err) = authorize_hosted_synced_patch(
                        &repo,
                        &org.policy,
                        req.inventory.tracks.as_ref(),
                        &default_landing,
                        &repo_policy,
                        repo_require_approval,
                        &allowed_tracks,
                        &allowed_modules,
                        &verified_certs,
                        &working_graph,
                        &entry.patch,
                    ) {
                        self.record_security_denial(
                            "capability_escalation",
                            &entry.patch.author,
                            &err,
                            Some(ns),
                        );
                        return Err(TenantError::Forbidden(err));
                    }
                    batch.push(entry.patch.clone());
                }
                let (next_graph, _) = ket_lang::replay_frontier_batch_on_graph(
                    &self.registry,
                    &working_graph,
                    &batch,
                )
                .map_err(TenantError::BadRequest)?;
                working_graph = next_graph;
            }

            let latest_graph = self.hydrate_checkpoint_graph(&ns, &latest_cp)?;
            if iter.next().is_some()
                || working_graph.merkle_root_hex() != latest_graph.merkle_root_hex()
            {
                return Err(TenantError::BadRequest(
                    "signed audit history does not reproduce pushed checkpoint Merkle root".into(),
                ));
            }
            for node in latest_graph.nodes.values() {
                if node.kind.is_secret() {
                    verify_secret_node_envelopes(node, None, &trusted_keys)
                        .map_err(TenantError::BadRequest)?;
                }
                if node.is_confidential() {
                    verify_confidential_node_envelope(node, None, &trusted_keys)
                        .map_err(TenantError::BadRequest)?;
                }
            }

            let mut updated_ts = prev_ts.clone();
            updated_ts.tip_entry_count = req.inventory.audit.len();
            updated_ts
                .tip_entry_hash
                .clone_from(&suffix_integrity.tip_hash);
            updated_ts.tip_frontier_index = latest_cp.frontier_index;
            updated_ts
                .tip_checkpoint_hash
                .clone_from(&req.inventory.latest);
            updated_ts
                .tip_merkle_root
                .clone_from(&latest_cp.merkle_root_hex);
            for entry in &new_entries {
                for actor in collect_entry_actors(entry) {
                    let slot = updated_ts
                        .actor_max_recorded_at
                        .entry(actor.to_string())
                        .or_insert(0);
                    *slot = (*slot).max(commit_now);
                    if !verified_excised.contains(&entry.patch.id) {
                        updated_ts.non_excised_actors.insert(actor.to_string());
                    }
                }
            }

            let genesis_for_tracks = if repo.track_state.proposals.is_empty() {
                SemanticGraph::default()
            } else {
                let genesis_cp: FrontierCheckpoint =
                    self.load_verified_json_object(&ns, &req.inventory.genesis)?;
                self.hydrate_checkpoint_graph(&ns, &genesis_cp)?
            };

            let mut next_committed = prior_committed_ids;
            next_committed.extend(new_unique_ids);
            self.incremental_push_count.fetch_add(1, Ordering::Relaxed);
            (
                new_entries,
                suffix_integrity.tip_hash,
                updated_ts,
                working_graph,
                next_committed,
                verified_excised,
                genesis_for_tracks,
            )
        } else {
            let genesis_cp: FrontierCheckpoint =
                self.load_verified_json_object(&ns, &req.inventory.genesis)?;
            if genesis_cp.frontier_id != "F0" || genesis_cp.log_entry_count != 0 {
                return Err(TenantError::BadRequest(
                    "inconsistent genesis checkpoint metadata".into(),
                ));
            }

            let existing_audit_rows = self
                .metadata
                .list_audit_entries(&caller.org, &caller.repo)?;
            let recorded_at_by_index: BTreeMap<usize, u64> = existing_audit_rows
                .into_iter()
                .map(|row| (row.index, row.recorded_at))
                .collect();

            let mut all_entries = Vec::with_capacity(req.inventory.audit.len());
            let mut committed_ids = HashSet::with_capacity(req.inventory.audit.len());
            for (idx, hash) in req.inventory.audit.iter().enumerate() {
                let entry: LogEntry = self.load_verified_json_object(&ns, hash)?;
                let is_historical = idx < prev_audit_len;
                if is_historical {
                    if entry
                        .patch
                        .principal
                        .as_ref()
                        .is_some_and(|p| p.actor_id != entry.patch.author)
                    {
                        let msg = format!(
                            "Patch '{}' principal.actor_id disagrees with patch.author",
                            entry.patch.id
                        );
                        self.record_security_denial(
                            "invalid_signature",
                            &entry.patch.author,
                            &msg,
                            Some(ns),
                        );
                        return Err(TenantError::Unauthorized(msg));
                    }
                    if entry.patch.co_signed && entry.patch.authorization.is_none() {
                        let msg = format!(
                            "Patch '{}' sets co_signed without a LandingAuthorization envelope",
                            entry.patch.id
                        );
                        self.record_security_denial(
                            "capability_escalation",
                            &entry.patch.author,
                            &msg,
                            Some(ns),
                        );
                        return Err(TenantError::Forbidden(msg));
                    }
                    let actors = collect_entry_actors(&entry);
                    for crl_entry in &crl.entries {
                        let Some(revoked) = crl_entry.actor_id.as_deref() else {
                            continue;
                        };
                        if !actors.contains(&revoked) {
                            continue;
                        }
                        let recorded_at = recorded_at_by_index
                            .get(&idx)
                            .copied()
                            .unwrap_or(repo.created_at);
                        let covered_by_excision = req
                            .inventory
                            .excision_records
                            .iter()
                            .any(|r| r.removes_patch(&entry.patch.id));
                        if crl_entry.excise_history && !covered_by_excision {
                            let msg = format!(
                                "Historical patch '{}' involving excised actor '{revoked}' requires excision",
                                entry.patch.id
                            );
                            self.record_security_denial("revoked_crl", revoked, &msg, Some(ns));
                            return Err(TenantError::Unauthorized(msg));
                        }
                        if recorded_at > crl_entry.revoked_at {
                            let msg = format!(
                                "Patch '{}' involving '{revoked}' was recorded after revocation at {}",
                                entry.patch.id, crl_entry.revoked_at
                            );
                            self.record_security_denial("revoked_crl", revoked, &msg, Some(ns));
                            return Err(TenantError::Unauthorized(msg));
                        }
                    }
                    let author_kp = historical_keys.get(&entry.patch.author).ok_or_else(|| {
                        let msg = format!(
                            "Untrusted patch author '{}': not enrolled in '{ns}' or backed by a valid CA certificate",
                            entry.patch.author
                        );
                        self.record_security_denial(
                            "invalid_signature",
                            &entry.patch.author,
                            &msg,
                            Some(ns.clone()),
                        );
                        TenantError::Unauthorized(msg)
                    })?;
                    if !verify_patch_signature(&entry.patch, author_kp) {
                        let msg = format!(
                            "invalid ML-DSA-87 signature on patch '{}' by '{}'",
                            entry.patch.id, entry.patch.author
                        );
                        self.record_security_denial(
                            "invalid_signature",
                            &entry.patch.author,
                            &msg,
                            Some(ns),
                        );
                        return Err(TenantError::Unauthorized(msg));
                    }
                } else {
                    self.validate_new_entry_security_and_sigs(
                        &ns,
                        &entry,
                        &crl,
                        now,
                        &trusted_keys,
                        &verified_certs,
                    )?;
                }
                if !committed_ids.insert(entry.patch.id.clone()) {
                    return Err(TenantError::BadRequest(format!(
                        "duplicate patch id '{}'",
                        entry.patch.id
                    )));
                }
                validate_patch_causal_parents(&entry.patch, &committed_ids, &HashSet::new())
                    .map_err(TenantError::BadRequest)?;
                all_entries.push(entry);
            }

            let log_store =
                PatchLogStore::from_entries(std::path::PathBuf::new(), all_entries.clone());
            let integrity = log_store.verify_integrity(Some(&historical_keys));
            if !integrity.ok {
                let msg = format!(
                    "audit log integrity failed: {}",
                    integrity.errors.join("; ")
                );
                self.record_security_denial("invalid_signature", &req.head.signer, &msg, Some(ns));
                return Err(TenantError::Unauthorized(msg));
            }

            let genesis_graph = self.hydrate_checkpoint_graph(&ns, &genesis_cp)?;
            let latest_graph = self.hydrate_checkpoint_graph(&ns, &latest_cp)?;

            let verified_excised = verify_excision_sync_records(
                &genesis_graph,
                &all_entries,
                req.inventory.excision_epoch,
                &req.inventory.excision_records,
                &trusted_keys,
                |signer_id| {
                    let revoked = crl
                        .entries
                        .iter()
                        .any(|e| e.actor_id.as_deref() == Some(signer_id));
                    if revoked {
                        return false;
                    }
                    if self.ca.has_issued_cert_for_actor(signer_id)
                        && !verified_certs.contains_key(signer_id)
                    {
                        return false;
                    }
                    effective_sync_actor_policy(
                        &repo_policy,
                        repo.enrolled_policies.get(signer_id),
                        verified_certs.get(signer_id),
                    )
                    .can_excise_actors
                },
            )
            .map_err(|msg| {
                self.record_security_denial(
                    "capability_escalation",
                    &req.head.signer,
                    &msg,
                    Some(ns.clone()),
                );
                TenantError::Forbidden(msg)
            })?;

            if !release_events.is_empty() {
                let tracks = TrackManager::new(genesis_graph.clone());
                let history = ket_workspace::range::History {
                    registry: &self.registry,
                    tracks: &tracks,
                    genesis: &genesis_graph,
                    entries: &all_entries,
                    tips: &req.inventory.frontier_tips,
                    latest: latest_cp.frontier_index,
                    excised: &verified_excised,
                };
                for (_, _, label) in &release_events {
                    history
                        .verify_release(&req.inventory.releases[label])
                        .map_err(TenantError::BadRequest)?;
                }
            }
            let mut replay_repo = KetRepo::new(genesis_graph.clone(), vec![]);
            let mut iter = all_entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !verified_excised.contains(&e.patch.id));
            for index in 1..=latest_cp.frontier_index {
                let fid = format!("F{index}");
                let tips = req
                    .inventory
                    .frontier_tips
                    .get(&fid)
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        TenantError::BadRequest(format!("missing frontier tips for {fid}"))
                    })?;
                let mut batch = Vec::with_capacity(tips.len());
                for pid in tips {
                    let (entry_idx, entry) = iter
                        .next()
                        .filter(|(_, e)| e.patch.id == *pid)
                        .ok_or_else(|| {
                            TenantError::BadRequest(format!("inconsistent frontier {fid}"))
                        })?;
                    if entry_idx >= prev_audit_len {
                        if let Err(violations) = ket_core::validate_patch_info_flow(
                            &replay_repo.graph,
                            &entry.patch,
                            None,
                        ) {
                            let err = ket_core::format_info_flow_violations(&violations);
                            self.record_security_denial(
                                "information_flow_violation",
                                &entry.patch.author,
                                &err,
                                Some(ns),
                            );
                            return Err(TenantError::Forbidden(err));
                        }
                        if let Err(err) = authorize_hosted_synced_patch(
                            &repo,
                            &org.policy,
                            req.inventory.tracks.as_ref(),
                            &default_landing,
                            &repo_policy,
                            repo_require_approval,
                            &allowed_tracks,
                            &allowed_modules,
                            &verified_certs,
                            &replay_repo.graph,
                            &entry.patch,
                        ) {
                            self.record_security_denial(
                                "capability_escalation",
                                &entry.patch.author,
                                &err,
                                Some(ns),
                            );
                            return Err(TenantError::Forbidden(err));
                        }
                    }
                    batch.push(entry.patch.clone());
                }
                ket_lang::replay_frontier_batch_on_repo(&self.registry, &mut replay_repo, &batch)
                    .map_err(TenantError::BadRequest)?;
            }
            if iter.next().is_some()
                || replay_repo.graph.merkle_root_hex() != latest_graph.merkle_root_hex()
            {
                return Err(TenantError::BadRequest(
                    "signed audit history does not reproduce pushed checkpoint Merkle root".into(),
                ));
            }
            let expected_ws_id = format!("ket-ws-v1:{}", genesis_graph.merkle_root_hex());
            for node in latest_graph.nodes.values() {
                if node.kind.is_secret() {
                    verify_secret_node_envelopes(node, Some(&expected_ws_id), &historical_keys)
                        .map_err(TenantError::BadRequest)?;
                }
                if node.is_confidential() {
                    verify_confidential_node_envelope(
                        node,
                        Some(&expected_ws_id),
                        &historical_keys,
                    )
                    .map_err(TenantError::BadRequest)?;
                }
            }

            let mut actor_max_recorded_at: BTreeMap<String, u64> = BTreeMap::new();
            let mut non_excised_actors: BTreeSet<String> = BTreeSet::new();
            for (idx, entry) in all_entries.iter().enumerate() {
                let ts = if idx < prev_audit_len {
                    recorded_at_by_index
                        .get(&idx)
                        .copied()
                        .unwrap_or(repo.created_at)
                } else {
                    commit_now
                };
                for actor in collect_entry_actors(entry) {
                    let slot = actor_max_recorded_at.entry(actor.to_string()).or_insert(0);
                    *slot = (*slot).max(ts);
                    if !verified_excised.contains(&entry.patch.id) {
                        non_excised_actors.insert(actor.to_string());
                    }
                }
            }

            let tip_hash = log_store.tip_hash();
            let new_ts = RepoTipVerificationState {
                tip_entry_count: all_entries.len(),
                tip_entry_hash: tip_hash.clone(),
                tip_frontier_index: latest_cp.frontier_index,
                tip_checkpoint_hash: req.inventory.latest.clone(),
                tip_merkle_root: latest_cp.merkle_root_hex.clone(),
                actor_max_recorded_at,
                non_excised_actors,
            };
            let new_entries: Vec<LogEntry> = all_entries.into_iter().skip(prev_audit_len).collect();
            self.full_replay_push_count.fetch_add(1, Ordering::Relaxed);
            (
                new_entries,
                tip_hash,
                new_ts,
                replay_repo.graph,
                committed_ids,
                verified_excised,
                genesis_graph,
            )
        };

        self.objects
            .put_object(&ns, &format!("{}.json", req.head.manifest), &inv_bytes)?;

        let mut track_mgr = TrackManager::new(genesis_for_tracks);
        track_mgr.restore_persisted_state(std::mem::take(&mut repo.track_state));
        if new_entries
            .iter()
            .any(|entry| track_mgr.patch_catalog.contains_key(&entry.patch.id))
        {
            return Err(TenantError::Conflict(
                "Patch ID already present in hosted history".into(),
            ));
        }
        if let Some(ref pushed_tracks) = req.inventory.tracks {
            if !pushed_tracks.definitions.is_empty() {
                track_mgr
                    .apply_config(pushed_tracks)
                    .map_err(TenantError::BadRequest)?;
            }
        }
        let active_default_landing = track_mgr.default_landing(None);
        if req.inventory.track_heads.is_empty() {
            for entry in &new_entries {
                if verified_excised.contains(&entry.patch.id) {
                    track_mgr.record_patch(entry.patch.clone());
                } else {
                    let target_track = entry
                        .patch
                        .authorization
                        .as_ref()
                        .map(|a| a.target_track.as_str())
                        .filter(|name| track_mgr.tracks.contains_key(*name))
                        .unwrap_or(active_default_landing.as_str())
                        .to_string();
                    if can_incremental {
                        track_mgr
                            .land_preverified_in_track(&target_track, entry.patch.clone())
                            .map_err(TenantError::BadRequest)?;
                    } else {
                        track_mgr
                            .land_in_track(&target_track, entry.patch.clone())
                            .map_err(TenantError::BadRequest)?;
                    }
                }
            }
        } else {
            for entry in &new_entries {
                track_mgr.record_patch(entry.patch.clone());
            }
            for (track_name, head_ids) in &req.inventory.track_heads {
                if !track_mgr.tracks.contains_key(track_name) {
                    return Err(TenantError::BadRequest(format!(
                        "Synced track_heads references unknown track '{track_name}'"
                    )));
                }
                for pid in head_ids {
                    if !committed_ids_for_cache.contains(pid) || verified_excised.contains(pid) {
                        return Err(TenantError::BadRequest(format!(
                            "Synced track_heads for '{track_name}' references unknown or excised patch '{pid}'"
                        )));
                    }
                }
                if !can_incremental {
                    let _ = track_mgr
                        .materialize_graph(head_ids)
                        .map_err(TenantError::BadRequest)?;
                }
                if previous_tracks.get(track_name).is_some_and(|track| {
                    track
                        .patch_ids
                        .iter()
                        .any(|pid| !committed_ids_for_cache.contains(pid))
                }) {
                    let previous = repo
                        .inventory
                        .as_ref()
                        .and_then(|i| i.track_heads.get(track_name))
                        .map_or(&[][..], Vec::as_slice);
                    if previous != head_ids {
                        return Err(TenantError::Conflict(
                            "Hosted Track has advanced independently".into(),
                        ));
                    }
                    continue;
                }
                if let Some(track_state) = track_mgr.tracks.get_mut(track_name) {
                    if track_state.patch_ids != *head_ids {
                        track_state.patch_ids.clone_from(head_ids);
                        track_state.frontier_index = head_ids.len();
                    }
                }
            }
            if !track_mgr.proposals.is_empty() {
                track_mgr.refresh_all_proposals();
            }
        }
        if !verified_excised.is_empty() {
            track_mgr.excise_patches(&verified_excised);
        }
        let mut changes = vec![];
        for (id, g) in &req.inventory.goals {
            let previous = repo.inventory.as_ref().and_then(|inv| inv.goals.get(id));
            if previous != Some(g) {
                changes.push((id.clone(), g.status));
                for p in track_mgr.proposals.values_mut().filter(|p| {
                    (g.status != ket_workspace::workspace::GoalStatus::Complete
                        || previous.is_some_and(|old| old.patch_ids != g.patch_ids))
                        && p.patch_ids.iter().any(|pid| g.patch_ids.contains(pid))
                }) {
                    p.clear_approvals();
                }
            }
        }
        if !req.inventory.goals.is_empty()
            || (!req.inventory.track_heads.is_empty()
                && track_mgr
                    .patch_catalog
                    .values()
                    .any(|patch| patch.goal_id.is_some()))
        {
            let genesis: FrontierCheckpoint =
                self.load_verified_json_object(&ns, &req.inventory.genesis)?;
            req.inventory
                .validate_goals(
                    &track_mgr.patch_catalog,
                    &verified_excised,
                    &historical_keys,
                    &genesis.merkle_root_hex,
                )
                .map_err(TenantError::BadRequest)?;
        }
        if self.push_gate(
            &repo,
            &track_mgr,
            &req,
            &new_tip_graph,
            &latest_cp.frontier_id,
            &new_tip_hash,
            remote,
            &previous_tracks,
        )? {
            return Ok(SyncPushResponse {
                ok: true,
                frontier: latest_cp.frontier_id,
                new_entries: 0,
                unchanged: true,
            });
        }
        repo.track_state = track_mgr.into_persisted_state();
        let invalidated_intake = repo.invalidate_changed_submissions();

        for entry in &new_entries {
            let patch = &entry.patch;
            if let Some(tip) = patch.metadata.get("declassification") {
                let (scope, lens) = repo
                    .private_lenses
                    .iter()
                    .find(|(_, l)| l.tip().ok() == Some(tip.as_str()))
                    .ok_or_else(|| {
                        TenantError::Conflict("Unknown or stale private revision".into())
                    })?;
                if !repo
                    .enrolled_policies
                    .get(&patch.author)
                    .is_some_and(|p| p.can_declassify)
                    || patch
                        .authorization
                        .as_ref()
                        .and_then(|a| a.cosigner_id.as_ref())
                        .is_some_and(|id| {
                            repo.enrolled_keys.get(id) == repo.enrolled_keys.get(&patch.author)
                        })
                    || !lens.certificate.permits(&patch.author, commit_now)
                    || lens.certificate.expires.contains_key(&patch.author)
                    || repo.retired_lenses.contains(scope)
                {
                    return Err(TenantError::Forbidden("Invalid release principal".into()));
                }
                if patch.metadata.get("released").is_some_and(|v| v == "true") {
                    repo.retired_lenses.insert(scope.clone());
                }
            }
        }
        let new_entries_count = new_entries.len();
        let new_index_rows: Vec<AuditIndexEntry> = new_entries
            .iter()
            .map(|e| AuditIndexEntry {
                org: caller.org.clone(),
                repo: caller.repo.clone(),
                index: e.index,
                patch_id: e.patch.id.clone(),
                author: e.patch.author.clone(),
                entry_hash: e.entry_hash.clone(),
                recorded_at: commit_now,
            })
            .collect();

        let previous = if new_entries.is_empty() {
            None
        } else if repo.inventory.is_some() {
            self.load_repo_latest_graph(&ns, &repo).ok()
        } else {
            self.load_verified_json_object::<FrontierCheckpoint>(&ns, &req.inventory.genesis)
                .and_then(|cp| self.hydrate_checkpoint_graph(&ns, &cp))
                .ok()
        };
        let frontier = latest_cp.frontier_id.clone();
        let total_entries = req.inventory.audit.len();
        let excision_advanced =
            req.inventory.excision_epoch > repo.inventory.as_ref().map_or(0, |i| i.excision_epoch);
        repo.head = Some(req.head);
        repo.inventory = Some(req.inventory);
        repo.latest_frontier = Some(frontier.clone());
        repo.latest_merkle_root = Some(latest_cp.merkle_root_hex);
        repo.audit_tip_hash = Some(new_tip_hash.clone());
        repo.audit_entry_count = total_entries;
        repo.tip_state = Some(new_tip_state.clone());
        let mut touched_modules = BTreeSet::new();
        let mut touched_secret_scopes = BTreeSet::new();
        let mut opaque_scopes = BTreeSet::new();
        for entry in &new_entries {
            for op in &entry.patch.mutates {
                let target_id = op.target_node_id();
                if let GraphOp::AddNode { node } = op {
                    if node.is_opaque_scope() {
                        if let Some(scope) = node.confidentiality_scope() {
                            opaque_scopes.insert(scope.to_string());
                        }
                    } else if node.kind.is_secret() {
                        if let Some(ref meta) = node.secret_metadata {
                            touched_secret_scopes.insert(meta.scope_id.clone());
                        }
                    } else {
                        touched_modules.insert(node.module.clone());
                    }
                } else if let Some(node) = new_tip_graph.get_node(target_id) {
                    if node.is_opaque_scope() {
                        if let Some(scope) = node.confidentiality_scope() {
                            opaque_scopes.insert(scope.to_string());
                        }
                    } else if node.kind.is_secret() {
                        if let Some(ref meta) = node.secret_metadata {
                            touched_secret_scopes.insert(meta.scope_id.clone());
                        }
                    } else {
                        touched_modules.insert(node.module.clone());
                    }
                }
                match op {
                    GraphOp::MutateBody { new_body, .. }
                    | GraphOp::ChangeContract { new_body, .. }
                    | GraphOp::ResolveSuperposition {
                        unified_body: new_body,
                        ..
                    } => {
                        if let Some(conf) =
                            ConfidentialityEnvelope::try_parse_from_body(new_body.as_str())
                        {
                            if conf.mode == ConfidentialityMode::OpaqueScope {
                                opaque_scopes.insert(conf.scope_id);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut staged_events = Vec::new();
        if excision_advanced {
            staged_events.push(PendingRepoEvent::public(
                ns.clone(),
                event_types::FINALITY_EXCISED,
                Some(caller.actor_id.clone()),
                None,
                json!({"frontier": frontier}),
            ));
        }
        for (kind, actor, label) in release_events {
            staged_events.push(PendingRepoEvent::public(
                ns.clone(),
                kind,
                Some(actor),
                None,
                json!({"label": label}),
            ));
        }
        if let Some(previous) = previous {
            let patch = if let [entry] = new_entries.as_slice() {
                Some(&entry.patch)
            } else {
                None
            };
            let actor = patch.map_or(&caller.actor_id, |p| &p.author);
            let mut red = self.telemetry.redaction_snapshot();
            red.register_graph_opaque_nodes(&previous);
            red.register_graph_opaque_nodes(&new_tip_graph);
            let ctx = ket_workspace::security::Context {
                frontier_id: Some(frontier.clone()),
                patch_id: patch.map(|p| red.redact_text(&p.id)),
                ..Default::default()
            }
            .certificate(verified_certs.get(actor));
            let touched = new_entries
                .iter()
                .flat_map(|e| &e.patch.mutates)
                .map(|op| op.target_node_id().to_owned())
                .collect();
            let collector = Arc::new(CollectingSecuritySink {
                tenant: ns.clone(),
                events: Mutex::new(Vec::new()),
            });
            ket_workspace::security::Forwarder(Some(collector.clone())).graph_change(
                &previous,
                &new_tip_graph,
                actor,
                ctx,
                &red,
                &touched,
            );
            staged_events.extend(
                collector
                    .events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .drain(..),
            );
        }
        for (id, status) in changes {
            staged_events.push(PendingRepoEvent::public(
                ns.clone(),
                "goal.updated",
                Some(caller.actor_id.clone()),
                Some(id),
                json!({"status": status, "frontier": frontier}),
            ));
        }
        let latest = new_entries.last().map(|entry| entry.patch.correlation());
        if let Some(tags) = &latest {
            if let Some(goal) = &tags.goal_id {
                push_span.record("goalId", goal);
            }
            if let Some(session) = &tags.session_id {
                push_span.record("sessionId", session);
            }
        }
        let touched_modules: BTreeSet<String> =
            touched_modules.into_iter().map(|m| m.to_string()).collect();
        if new_entries.iter().any(|e| {
            e.patch
                .mutates
                .iter()
                .any(|op| matches!(op, GraphOp::ResolveSuperposition { .. }))
        }) {
            staged_events.push(PendingRepoEvent::scoped(
                ns.clone(),
                event_types::SUPERPOSITION_RESOLVED,
                Some(caller.actor_id.clone()),
                latest.clone(),
                json!({"frontier": frontier}),
                RepoEventScope {
                    touched_modules: touched_modules.clone(),
                    touched_secret_scopes: touched_secret_scopes.clone(),
                    opaque_scopes: opaque_scopes.clone(),
                },
            ));
        }
        staged_events.push(PendingRepoEvent::scoped(
            ns.clone(),
            event_types::FRONTIER_ADVANCED,
            Some(caller.actor_id.clone()),
            latest,
            json!({
                "frontier": frontier,
                "newEntries": new_entries_count,
                "auditTipHash": new_tip_hash,
            }),
            RepoEventScope {
                touched_modules,
                touched_secret_scopes,
                opaque_scopes,
            },
        ));

        let (_, committed_events) = self
            .metadata
            .commit_sync_atomic_with_events_and_intake_wakes(
                SyncCommit {
                    expected_version,
                    expected_head_manifest,
                    updated_repo: repo,
                    new_audit_entries: new_index_rows,
                },
                staged_events,
                self.outbox_retention(),
                invalidated_intake.clone(),
            )
            .map_err(map_storage_error)?;

        for node in new_tip_graph.nodes.values() {
            if ket_core::node_confidentiality_level(node).is_restricted_target() {
                self.telemetry.register_opaque_identifier(&node.id);
                if let Some(ref fp) = node.file_path {
                    self.telemetry.register_opaque_identifier(fp);
                }
            }
        }
        {
            let entry = CachedRepoTip {
                tip_entry_count: new_tip_state.tip_entry_count,
                tip_entry_hash: new_tip_state.tip_entry_hash,
                tip_frontier_index: new_tip_state.tip_frontier_index,
                tip_checkpoint_hash: new_tip_state.tip_checkpoint_hash,
                tip_merkle_root: new_tip_state.tip_merkle_root,
                tip_graph: new_tip_graph,
                committed_patch_ids: committed_ids_for_cache,
            };
            let cost = entry.approx_heap_bytes();
            let mut cache = self
                .tip_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(ns.clone(), Arc::new(entry), cost);
        }
        self.notify_committed_events(&committed_events);
        self.notify_intake_slugs(&ns, &invalidated_intake);

        Ok(SyncPushResponse {
            ok: true,
            frontier,
            new_entries: new_entries_count,
            unchanged: false,
        })
    }

    fn validate_new_entry_security_and_sigs(
        &self,
        ns: &str,
        entry: &LogEntry,
        crl: &SignedCrl,
        now: u64,
        trusted_keys: &KeyRegistry,
        verified_certs: &BTreeMap<String, ShortLivedCert>,
    ) -> Result<(), TenantError> {
        if entry
            .patch
            .principal
            .as_ref()
            .is_some_and(|p| p.actor_id != entry.patch.author)
        {
            let msg = format!(
                "Patch '{}' principal.actor_id disagrees with patch.author",
                entry.patch.id
            );
            self.record_security_denial(
                "invalid_signature",
                &entry.patch.author,
                &msg,
                Some(ns.to_string()),
            );
            return Err(TenantError::Unauthorized(msg));
        }
        if entry.patch.co_signed && entry.patch.authorization.is_none() {
            let msg = format!(
                "Patch '{}' sets co_signed without a LandingAuthorization envelope",
                entry.patch.id
            );
            self.record_security_denial(
                "capability_escalation",
                &entry.patch.author,
                &msg,
                Some(ns.to_string()),
            );
            return Err(TenantError::Forbidden(msg));
        }
        for op in &entry.patch.mutates {
            if let Some(blob_ref) = op.blob_ref() {
                self.verify_blob_ref_in_objects(ns, blob_ref)?;
            }
        }
        for op in &entry.patch.mutates {
            ket_core::validate_graph_op_paths(op, None).map_err(TenantError::BadRequest)?;
        }
        let actors = collect_entry_actors(entry);
        for crl_entry in &crl.entries {
            let Some(revoked) = crl_entry.actor_id.as_deref() else {
                continue;
            };
            if actors.contains(&revoked) && now >= crl_entry.revoked_at {
                let msg = format!(
                    "New patch '{}' signed or co-signed by CRL-revoked actor '{revoked}'",
                    entry.patch.id
                );
                self.record_security_denial("revoked_crl", revoked, &msg, Some(ns.to_string()));
                return Err(TenantError::Unauthorized(msg));
            }
        }
        if self.ca.has_issued_cert_for_actor(&entry.patch.author)
            && !verified_certs.contains_key(&entry.patch.author)
        {
            let msg = format!(
                "Patch '{}' author '{}' is certificate-scoped and must present a valid certificate",
                entry.patch.id, entry.patch.author
            );
            self.record_security_denial(
                "capability_escalation",
                &entry.patch.author,
                &msg,
                Some(ns.to_string()),
            );
            return Err(TenantError::Forbidden(msg));
        }
        let author_kp = trusted_keys.get(&entry.patch.author).ok_or_else(|| {
            let msg = format!(
                "Untrusted patch author '{}': not enrolled in '{ns}' or backed by a valid CA certificate",
                entry.patch.author
            );
            self.record_security_denial(
                "invalid_signature",
                &entry.patch.author,
                &msg,
                Some(ns.to_string()),
            );
            TenantError::Unauthorized(msg)
        })?;
        if !verify_patch_signature(&entry.patch, author_kp) {
            let msg = format!(
                "invalid ML-DSA-87 signature on patch '{}' by '{}'",
                entry.patch.id, entry.patch.author
            );
            self.record_security_denial(
                "invalid_signature",
                &entry.patch.author,
                &msg,
                Some(ns.to_string()),
            );
            return Err(TenantError::Unauthorized(msg));
        }
        let needs_cosign = entry.patch.co_signed
            || entry
                .patch
                .authorization
                .as_ref()
                .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());
        if needs_cosign {
            let auth = entry.patch.authorization.as_ref().ok_or_else(|| {
                let msg = format!(
                    "Co-signed patch '{}' missing LandingAuthorization envelope",
                    entry.patch.id
                );
                self.record_security_denial(
                    "capability_escalation",
                    &entry.patch.author,
                    &msg,
                    Some(ns.to_string()),
                );
                TenantError::Forbidden(msg)
            })?;
            let cid = auth.cosigner_id.as_deref().ok_or_else(|| {
                let msg = format!("Co-signed patch '{}' missing cosignerId", entry.patch.id);
                self.record_security_denial(
                    "capability_escalation",
                    &entry.patch.author,
                    &msg,
                    Some(ns.to_string()),
                );
                TenantError::Forbidden(msg)
            })?;
            if self.ca.has_issued_cert_for_actor(cid) && !verified_certs.contains_key(cid) {
                let msg = format!(
                    "Co-signer '{cid}' for patch '{}' is certificate-scoped and must present a valid certificate",
                    entry.patch.id
                );
                self.record_security_denial(
                    "capability_escalation",
                    cid,
                    &msg,
                    Some(ns.to_string()),
                );
                return Err(TenantError::Forbidden(msg));
            }
            let cosigner_kp = trusted_keys.get(cid).ok_or_else(|| {
                let msg = format!(
                    "Untrusted co-signer '{cid}' on patch '{}': not enrolled in '{ns}' or backed by a valid CA certificate",
                    entry.patch.id
                );
                self.record_security_denial(
                    "invalid_signature",
                    cid,
                    &msg,
                    Some(ns.to_string()),
                );
                TenantError::Unauthorized(msg)
            })?;
            if !verify_landing_approval(auth, cosigner_kp) {
                let msg = format!(
                    "Invalid ML-DSA-87 co-signature on patch '{}' by '{cid}'",
                    entry.patch.id
                );
                self.record_security_denial("invalid_signature", cid, &msg, Some(ns.to_string()));
                return Err(TenantError::Unauthorized(msg));
            }
        }
        Ok(())
    }

    /// Subscribe to isolated live SSE events for `<org>/<repo>`.
    pub fn subscribe_repo_events(
        &self,
        org: &str,
        repo: &str,
    ) -> broadcast::Receiver<RepoSseEvent> {
        let ns = format!("{org}/{repo}");
        let hub = self.repo_event_hub(&ns);
        if let Err(e) = hub.relay_pending(false) {
            tracing::warn!(%e, "outbox relay on subscribe failed");
        }
        hub.subscribe_live()
    }

    /// Atomically subscribe to `<org>/<repo>` events with optional cursor replay and read filtering.
    pub fn subscribe_repo_events_with_cursor(
        &self,
        org: &str,
        repo: &str,
        cursor: SseCursor,
        frontier: String,
        policy: &CapabilityPolicy,
    ) -> RepoEventSubscription {
        let ns = format!("{org}/{repo}");
        let hub = self.repo_event_hub(&ns);
        if let Err(e) = hub.relay_pending(false) {
            tracing::warn!(%e, "outbox relay on cursor subscribe failed");
        }
        hub.subscribe_with_cursor(cursor, frontier, policy)
    }

    /// Verify an OIDC token, mint a scoped [`ShortLivedCert`], and commit its `cert_lifecycle`
    /// outbox event atomically with certificate persistence.
    pub fn issue_cert_from_oidc(
        &self,
        req: &crate::oidc::OidcIssueRequest,
        org: &OrgRecord,
        repo: &RepoRecord,
        now_unix: u64,
    ) -> Result<crate::oidc::OidcIssueResponse, CaError> {
        let ns = format!("{}/{}", req.org, req.repo);
        let (resp, committed) = self.ca.issue_from_oidc_with_events(
            req,
            org,
            repo,
            now_unix,
            |cert| {
                let (name, payload) = ket_workspace::security::signal(
                    ket_workspace::security::Kind::CertLifecycle,
                    &ket_workspace::security::Context::default().certificate(Some(cert)),
                    "issued",
                );
                vec![PendingRepoEvent::public(
                    ns.clone(),
                    name,
                    Some(cert.actor_id.clone()),
                    None,
                    payload,
                )]
            },
            self.outbox_retention(),
        )?;
        self.notify_committed_events(&committed);
        Ok(resp)
    }

    /// Verify and persist a delegated certificate chain together with its repo-scoped lifecycle
    /// outbox events in one atomic transaction.
    pub fn delegate_cert(
        &self,
        req: &crate::oidc::SubDelegateRequest,
        now_unix: u64,
    ) -> Result<(), CaError> {
        let staged: Vec<PendingRepoEvent> = req
            .child_cert
            .scope
            .iter()
            .flat_map(|s| &s.allowed_repos)
            .filter(|s| s.contains('/') && !s.contains('*'))
            .map(|ns| {
                let (name, payload) = ket_workspace::security::signal(
                    ket_workspace::security::Kind::CertLifecycle,
                    &ket_workspace::security::Context::default().certificate(Some(&req.child_cert)),
                    "delegated",
                );
                PendingRepoEvent::public(
                    ns.clone(),
                    name,
                    Some(req.child_cert.actor_id.clone()),
                    None,
                    payload,
                )
            })
            .collect();
        let committed = self.ca.verify_sub_delegation_with_events(
            req,
            now_unix,
            None,
            staged,
            self.outbox_retention(),
        )?;
        self.notify_committed_events(&committed);
        Ok(())
    }

    fn compute_ca_revoke_state(
        &self,
        req: &crate::oidc::RevokeCertRequest,
        crl: &SignedCrl,
        cert: Option<&ShortLivedCert>,
        cert_org: Option<&str>,
    ) -> Result<(Option<String>, Vec<String>, ServerCaRevokePreview), TenantError> {
        if req.cert_id.trim().is_empty() {
            return Err(TenantError::BadRequest("certId must not be empty".into()));
        }
        if let Some(ref org) = req.org {
            validate_identifier(org, "org")?;
            if let Some(known_org) = cert_org {
                if org != known_org {
                    return Err(TenantError::BadRequest(format!(
                        "requested org '{org}' does not match certificate organization '{known_org}'"
                    )));
                }
            }
        }
        let target_org = req.org.clone().or_else(|| cert_org.map(str::to_owned));
        let org_version = match target_org.as_deref() {
            Some(org) => self.metadata.get_org(org)?.map(|o| o.version),
            None => None,
        };
        let mut org_repos: Vec<String> = match target_org.as_deref() {
            Some(org) => self
                .metadata
                .list_repos(org)?
                .into_iter()
                .map(|r| r.namespace())
                .collect(),
            None => Vec::new(),
        };
        org_repos.sort();

        let mut affected_set: BTreeSet<String> = org_repos.iter().cloned().collect();
        if let Some(cert) = cert {
            for ns in cert
                .scope
                .iter()
                .flat_map(|s| &s.allowed_repos)
                .filter(|s| s.contains('/') && !s.contains('*'))
            {
                affected_set.insert(ns.clone());
            }
        }
        let affected_repos: Vec<String> = affected_set.into_iter().collect();
        let resolved_actor_id = req
            .actor_id
            .clone()
            .or_else(|| cert.map(|c| c.actor_id.clone()));
        let resolved_expires_at = req.expires_at.or_else(|| {
            if req.actor_id.is_none() && !req.excise_history {
                cert.map(|c| c.not_after)
            } else {
                None
            }
        });
        let existing_entry = crl.entries.iter().find(|e| e.cert_id == req.cert_id);
        let canonical = json!({
            "certId": req.cert_id,
            "actorId": req.actor_id,
            "resolvedActorId": resolved_actor_id,
            "reason": req.reason,
            "org": target_org,
            "orgVersion": org_version,
            "expiresAt": resolved_expires_at,
            "exciseHistory": req.excise_history,
            "crlIssuerId": crl.issuer_id,
            "crlSequence": crl.sequence,
            "crlEntriesDigest": sha256_canonical_json(&crl.entries),
            "alreadyRevoked": existing_entry.is_some(),
            "existingEntryDigest": existing_entry.map(sha256_canonical_json),
            "knownCertificate": cert.is_some(),
            "affectedRepos": affected_repos,
        });
        let plan_id = compute_server_plan_digest("server-ca-revoke", &canonical);
        let preview = ServerCaRevokePreview {
            ok: true,
            dry_run: true,
            plan_id,
            cert_id: req.cert_id.clone(),
            actor_id: req.actor_id.clone(),
            resolved_actor_id,
            org: target_org.clone(),
            org_version,
            reason: req.reason.clone(),
            expires_at: resolved_expires_at,
            excise_history: req.excise_history,
            crl_issuer_id: crl.issuer_id.clone(),
            crl_sequence: crl.sequence,
            already_revoked: existing_entry.is_some(),
            known_certificate: cert.is_some(),
            affected_repo_count: affected_repos.len(),
            affected_repos,
        };
        Ok((target_org, org_repos, preview))
    }

    /// Preview revoking an OIDC/SSO short-lived certificate without mutating the signed CRL,
    /// returning a deterministic server-side `planId`.
    pub fn preview_revoke_cert(
        &self,
        req: &crate::oidc::RevokeCertRequest,
    ) -> Result<ServerCaRevokePreview, TenantError> {
        if req.cert_id.trim().is_empty() {
            return Err(TenantError::BadRequest("certId must not be empty".into()));
        }
        let (crl, cert, cert_org) = self.ca.inspect_crl_and_cert(&req.cert_id)?;
        let (_, _, preview) =
            self.compute_ca_revoke_state(req, &crl, cert.as_ref(), cert_org.as_deref())?;
        Ok(preview)
    }

    /// Revoke a certificate and persist the signed CRL together with org-scoped `crl.excision`
    /// and repo-scoped `security.cert_lifecycle` outbox events in one atomic transaction.
    pub fn revoke_cert(&self, req: crate::oidc::RevokeCertRequest) -> Result<SignedCrl, CaError> {
        self.revoke_cert_with_plan(req, None)
            .map(|(crl, _)| crl)
            .map_err(|err| match err {
                TenantError::Ca(ca_err) => ca_err,
                TenantError::BadRequest(msg) => CaError::BadRequest(msg),
                TenantError::Forbidden(msg) => CaError::Forbidden(msg),
                other => CaError::Internal(other.to_string()),
            })
    }

    /// Revoke a certificate and persist the signed CRL atomically, verifying `expected_plan_id`
    /// against live CRL and organization state under CAS when supplied.
    pub fn revoke_cert_with_plan(
        &self,
        req: crate::oidc::RevokeCertRequest,
        expected_plan_id: Option<&str>,
    ) -> Result<(SignedCrl, String), TenantError> {
        let req_for_plan = req.clone();
        let req_for_conflict = req.clone();
        let actor_for_broadcast = req.actor_id.clone();
        let (crl, committed, (target_org, _org_repos, _cert, plan_id)) =
            self.ca.revoke_cert_atomic_with_events(
                &req.cert_id,
                req.actor_id,
                req.reason,
                req.expires_at,
                req.excise_history,
                |live_crl, cert, cert_org| {
                    let (target_org, org_repos, preview) =
                        self.compute_ca_revoke_state(&req_for_plan, live_crl, cert, cert_org)?;
                    if let Some(supplied) = expected_plan_id {
                        verify_server_plan("server ca revoke", supplied, &preview.plan_id)?;
                    }
                    Ok((target_org, org_repos, cert.cloned(), preview.plan_id))
                },
                |signed_crl, (target_org, org_repos, cert, _plan_id)| {
                    let mut staged = Vec::new();
                    if let Some(target_org) = target_org.as_deref() {
                        let payload = json!({
                            "org": target_org,
                            "sequence": signed_crl.sequence,
                            "issuerId": signed_crl.issuer_id,
                            "excisedActor": actor_for_broadcast.as_deref(),
                        });
                        for ns in org_repos {
                            staged.push(PendingRepoEvent::public(
                                ns.clone(),
                                event_types::CRL_EXCISION,
                                Some(signed_crl.issuer_id.clone()),
                                None,
                                payload.clone(),
                            ));
                        }
                    }
                    if let Some(cert) = cert {
                        let (name, payload) = ket_workspace::security::signal(
                            ket_workspace::security::Kind::CertLifecycle,
                            &ket_workspace::security::Context::default().certificate(Some(cert)),
                            "revoked",
                        );
                        for ns in cert
                            .scope
                            .iter()
                            .flat_map(|s| &s.allowed_repos)
                            .filter(|s| s.contains('/') && !s.contains('*'))
                        {
                            staged.push(PendingRepoEvent::public(
                                ns.clone(),
                                name.clone(),
                                Some(cert.actor_id.clone()),
                                None,
                                payload.clone(),
                            ));
                        }
                    }
                    staged
                },
                |fresh_crl, fresh_cert, fresh_org| {
                    if let Some(supplied) = expected_plan_id {
                        let fresh_plan = self
                            .compute_ca_revoke_state(
                                &req_for_conflict,
                                fresh_crl,
                                fresh_cert,
                                fresh_org,
                            )
                            .map_or_else(|_| "unknown".to_owned(), |(_, _, p)| p.plan_id);
                        match verify_server_plan("server ca revoke", supplied, &fresh_plan) {
                            Err(err) => err,
                            Ok(()) => TenantError::Conflict("concurrent CRL update".into()),
                        }
                    } else {
                        TenantError::Conflict("concurrent CRL update".into())
                    }
                },
                self.outbox_retention(),
            )?;
        if let Some(ref org) = target_org {
            self.tip_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .invalidate_org(org);
        } else {
            self.tip_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        self.notify_committed_events(&committed);
        if target_org.is_none() {
            self.notify_all_intake_repos();
        }
        Ok((crl, plan_id))
    }

    /// Broadcast an emergency actor excision / CRL update strictly scoped to channels within `org`.
    ///
    /// Never broadcasts actor identifiers across unrelated tenant organizations.
    pub fn broadcast_crl_excision(
        &self,
        org: Option<&str>,
        crl: &SignedCrl,
        excised_actor: Option<&str>,
    ) {
        let Some(target_org) = org else {
            return;
        };
        let prefix = format!("{target_org}/");
        let payload = json!({
            "org": target_org,
            "sequence": crl.sequence,
            "issuerId": crl.issuer_id,
            "excisedActor": excised_actor,
        });
        let mut target_namespaces: BTreeSet<String> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .filter(|ns| ns.starts_with(&prefix))
            .cloned()
            .collect();
        if let Ok(repos) = self.metadata.list_repos(target_org) {
            for repo in repos {
                target_namespaces.insert(repo.namespace());
            }
        }
        let staged: Vec<PendingRepoEvent> = target_namespaces
            .into_iter()
            .map(|ns| {
                PendingRepoEvent::public(
                    ns,
                    event_types::CRL_EXCISION,
                    Some(crl.issuer_id.clone()),
                    None,
                    payload.clone(),
                )
            })
            .collect();
        match self
            .metadata
            .append_repo_events(staged, self.outbox_retention())
        {
            Ok(committed) => self.notify_committed_events(&committed),
            Err(e) => tracing::error!(%e, "CRL fanout outbox append failed"),
        }
    }

    pub fn range_diff(
        &self,
        caller: &TenantCaller,
        query: &ket_core::diff::DiffQuery,
    ) -> Result<ket_workspace::range::RangeDiff, TenantError> {
        self.with_history(caller, false, |history, records, policy, opaque, _, ns| {
            let resolver = ObjectStoreChunkResolver {
                objects: &self.objects,
                ns,
            };
            history
                .compare_releases(
                    query,
                    records,
                    |node| {
                        classify_tenant_node_access(node, policy) == TenantNodeReadAccess::Full
                            && policy.allows_read_module(&node.module)
                    },
                    &|node| {
                        let path = node.file_path.as_deref().ok_or("opaque")?;
                        if opaque.contains(&sha512_hex(path.as_bytes())) {
                            return Err("opaque");
                        }
                        ket_workspace::range::read_text(&self.registry, &resolver, node)
                    },
                )
                .map_err(TenantError::BadRequest)
        })
    }

    pub fn dependency_inventory(
        &self,
        caller: &TenantCaller,
        query: &ket_workspace::range::inventory::Query,
    ) -> Result<ket_workspace::range::inventory::Page, TenantError> {
        use ket_workspace::range::inventory::{Access, UNAVAILABLE};
        use rand_core::RngCore;
        static KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
            let mut key = [0; 32];
            rand_core::OsRng.fill_bytes(&mut key);
            key
        });
        self.with_history(
            caller,
            true,
            |history, records, policy, opaque, current, ns| {
                history
                    .inventory(
                        query,
                        records,
                        &Access {
                            key: &*KEY,
                            namespace: ns,
                            actor: &caller.actor_id,
                            policy,
                            current,
                            opaque: &|p| opaque.contains(&sha512_hex(p.as_bytes())),
                        },
                    )
                    .map_err(TenantError::BadRequest)
            },
        )
        .map_err(|_| TenantError::BadRequest(UNAVAILABLE.into()))
    }

    fn with_history<T>(
        &self,
        caller: &TenantCaller,
        inventory: bool,
        read: impl FnOnce(
            &ket_workspace::range::History<'_>,
            &ket_workspace::releases::Releases,
            &CapabilityPolicy,
            &BTreeSet<String>,
            &SemanticGraph,
            &str,
        ) -> Result<T, TenantError>,
    ) -> Result<T, TenantError> {
        let policy = self.effective_read_policy(caller)?;
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound("Repository not found".into()))?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let genesis = self.load_repo_genesis_graph(&ns, &repo)?;
        let entries = self.load_repo_audit_entries(&ns, &repo)?;
        let mut latest_graph = SemanticGraph::default();
        let mut tracks = TrackManager::new(genesis.clone());
        tracks.restore_persisted_state(repo.track_state);
        let mut excised = BTreeSet::new();
        let mut records = ket_workspace::releases::Releases::new();
        let (latest, tips, opaque) = if let Some(inv) = repo.inventory {
            if policy_is_unrestricted_for_reads(&policy) {
                records = inv.releases;
            }
            let cp: FrontierCheckpoint = self.load_verified_json_object(&ns, &inv.latest)?;
            if inventory {
                latest_graph = self.hydrate_checkpoint_graph(&ns, &cp)?;
            }
            for record in &inv.excision_records {
                excised.extend(record.all_removed_patch_ids());
            }
            (cp.frontier_index, inv.frontier_tips, inv.opaque_path_hashes)
        } else {
            (0, BTreeMap::new(), BTreeSet::new())
        };
        let history = ket_workspace::range::History {
            registry: &self.registry,
            tracks: &tracks,
            genesis: &genesis,
            entries: &entries,
            latest,
            tips: &tips,
            excised: &excised,
        };
        read(&history, &records, &policy, &opaque, &latest_graph, &ns)
    }

    pub fn list_goals(
        &self,
        caller: &TenantCaller,
        status: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<Value>, TenantError> {
        let Some(inv) = self.get_sync_refs(caller)?.inventory else {
            return Ok(vec![]);
        };
        let proposals = self.list_proposals(caller)?;
        Ok(inv
            .goals
            .values()
            .filter(|g| g.matches(status, query))
            .map(|g| {
                let slugs: Vec<_> = proposals
                    .iter()
                    .filter(|p| p.patch_ids.iter().any(|pid| g.patch_ids.contains(pid)))
                    .map(|p| p.slug.clone())
                    .collect();
                g.view(&inv.track_heads, &slugs)
            })
            .collect())
    }

    pub fn list_releases(
        &self,
        caller: &TenantCaller,
        label: Option<&str>,
    ) -> Result<Vec<serde_json::Value>, TenantError> {
        if !policy_is_unrestricted_for_reads(&self.effective_read_policy(caller)?) {
            return Err(TenantError::Forbidden(
                "Restricted release inventory".into(),
            ));
        }
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound("Repository not found".into()))?;
        let records = repo.inventory.map_or_else(BTreeMap::new, |i| i.releases);
        if let Some(label) = label {
            return Ok(vec![records
                .get(label)
                .ok_or_else(|| TenantError::NotFound("Unknown release".into()))?
                .inspect(&repo.release_trust_roots)]);
        }
        Ok(records
            .values()
            .map(|r| r.summary(&repo.release_trust_roots))
            .collect())
    }

    /// Sync opaque proposals separately from public objects, notifications and indexes.
    pub fn private_lenses(
        &self,
        caller: &TenantCaller,
        update: Option<PrivateLens>,
    ) -> Result<Vec<PrivateLens>, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound("Repository".into()))?;
        let mut keys = ket_crypto::KeyRegistry::default();
        for (actor, pk) in &repo.enrolled_keys {
            keys.register_public_key(actor, pk);
        }
        let now = unix_now();
        let actor = &caller.actor_id;
        let tenant = hosted_workspace_id(&caller.org, &caller.repo);
        let denied = || TenantError::NotFound("Private proposal unavailable".into());
        if !keys.keys.contains_key(actor)
            || caller
                .cert
                .as_ref()
                .is_some_and(|c| repo.enrolled_keys.get(actor) != Some(&c.subject_public_key_b64))
        {
            return Err(denied());
        }
        let covers = |scope: &str| {
            caller.cert.as_ref().is_none_or(|c| {
                c.scope
                    .as_ref()
                    .is_some_and(|s| allows_pattern(&s.allowed_secret_scopes, scope))
            })
        };
        if let Some(lens) = update {
            let scope = &lens.certificate.scope;
            let head = lens.revisions.last().ok_or_else(denied)?;
            if !covers(scope)
                || &head.author != actor
                || !lens.certificate.permits(actor, now)
                || repo.retired_lenses.contains(scope)
                || head.updated_at_unix.abs_diff(now) > 300
            {
                return Err(denied());
            }
            lens.verify(&tenant, &keys).map_err(|_| denied())?;
            let policy = self.effective_read_policy(caller)?;
            let org_ttl = self
                .metadata
                .get_org(&caller.org)?
                .ok_or_else(denied)?
                .policy
                .max_cert_ttl_secs;
            if let Some(old) = repo.private_lenses.get(scope) {
                if (!caller.can_write && !old.certificate.expires.contains_key(actor))
                    || !old.certificate.permits(actor, now)
                    || old.certificate != lens.certificate
                {
                    return Err(denied());
                }
                if lens.revisions.len() != old.revisions.len() + 1
                    || !lens.revisions.starts_with(&old.revisions)
                {
                    return Err(TenantError::Conflict("Private revision changed".into()));
                }
            } else if !caller.can_write
                || lens.revisions.len() != 1
                || !policy.can_manage_scopes
                || !repo
                    .enrolled_policies
                    .get(actor)
                    .is_some_and(|p| p.can_manage_scopes)
                || lens.certificate.ring.updated_at_unix.abs_diff(now) > 300
                || lens.certificate.expires.values().any(|t| *t <= now)
                || (!lens.certificate.expires.is_empty()
                    && lens
                        .certificate
                        .expires
                        .values()
                        .any(|t| t.saturating_sub(lens.certificate.ring.updated_at_unix) > org_ttl))
                || (!lens.certificate.expires.is_empty() && !policy.can_issue_certs)
                || lens.certificate.ring.encryption_keys.iter().any(|(a, k)| {
                    repo.private_lenses.values().any(|other| {
                        (lens.certificate.expires.contains_key(a)
                            || other.certificate.expires.contains_key(a))
                            && other
                                .certificate
                                .ring
                                .encryption_keys
                                .get(a)
                                .is_some_and(|old| {
                                    old.encapsulation_key_b64 == k.encapsulation_key_b64
                                })
                    })
                })
            {
                return Err(denied());
            }
            repo.private_lenses.insert(scope.clone(), lens);
            self.metadata
                .compare_and_swap_repo(repo.version, repo)
                .map_err(map_storage_error)?;
            return Ok(vec![]);
        }
        Ok(repo
            .private_lenses
            .into_iter()
            .filter_map(|(scope, lens)| {
                let allowed = covers(&scope)
                    && lens.certificate.permits(actor, now)
                    && (!repo.retired_lenses.contains(&scope)
                        || !lens.certificate.expires.contains_key(actor))
                    && lens
                        .certificate
                        .ring
                        .encryption_keys
                        .get(actor)
                        .is_some_and(|k| {
                            repo.enrolled_keys.get(actor) == Some(&k.signer_public_key_b64)
                        });
                allowed.then_some(lens)
            })
            .collect())
    }

    /// List shared proposals for `<org>/<repo>`.
    pub fn list_proposals(&self, caller: &TenantCaller) -> Result<Vec<Proposal>, TenantError> {
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| {
                TenantError::NotFound(format!("repo '{}/{}' not found", caller.org, caller.repo))
            })?;
        let policy = self.effective_read_policy(caller)?;
        Ok(repo
            .track_state
            .proposals
            .into_values()
            .filter(|p| {
                !repo.intake.items.contains_key(&p.slug)
                    || intake::reviewer(caller, &policy, &p.base_track)
            })
            .collect())
    }

    /// Create a shared proposal inside `<org>/<repo>`, deriving authors from
    /// verified patch signatures and rejecting silent slug overwrites.
    pub fn create_proposal(
        &self,
        caller: &TenantCaller,
        req: CreateProposalRequest,
    ) -> Result<Proposal, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        if !caller.can_write {
            return Err(TenantError::Forbidden(format!(
                "Caller '{}' lacks write permission on '{ns}'",
                caller.actor_id
            )));
        }
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        if req.slug.starts_with("external-") || repo.track_state.proposals.contains_key(&req.slug) {
            return Err(TenantError::Conflict(format!(
                "Proposal '{}' already exists in '{ns}'",
                req.slug
            )));
        }
        let base_graph = self.load_repo_genesis_graph(&ns, &repo)?;
        let genesis_root_hex = base_graph.merkle_root_hex();
        let excised = std::mem::take(&mut repo.track_state.excised_patch_ids);
        let mut mgr = TrackManager::new(base_graph);
        mgr.restore_persisted_state(std::mem::take(&mut repo.track_state));
        let base_track = mgr.default_proposal_base(req.base_track.as_deref());
        let mixed_entries = self.load_repo_mixed_audit_entries(&ns, &repo)?;
        if let Some(inv) = repo.inventory.as_ref().filter(|i| {
            !i.goals.is_empty() || mgr.patch_catalog.values().any(|p| p.goal_id.is_some())
        }) {
            let owned_patches: Vec<CausalPatch> = mixed_entries
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .filter(|p| !excised.contains(&p.id))
                .collect();
            let patches: Vec<&CausalPatch> = owned_patches.iter().collect();
            inv.guard_selection(&req.patch_ids, &base_track, &patches, &mgr.base_graph)
                .map_err(TenantError::BadRequest)?;
        }
        if let Some(scope) = caller.cert.as_ref().and_then(|c| c.scope.as_ref()) {
            if !allows_pattern(&scope.allowed_tracks, &base_track) {
                return Err(TenantError::Forbidden(format!(
                    "Caller '{}' certificate scope does not cover baseTrack '{base_track}'",
                    caller.actor_id
                )));
            }
        }

        let mut key_registry = KeyRegistry::default();
        if let Some(ref inv) = repo.inventory {
            for (actor, pk) in &inv.public_keys {
                key_registry.register_public_key(actor, pk);
            }
        }
        for (actor, pk) in &repo.enrolled_keys {
            if key_registry.get(actor).is_none() {
                key_registry.register_public_key(actor, pk);
            }
        }
        let repo_binding = ket_crypto::change_set::RepositoryBinding::from_genesis_root(
            genesis_root_hex,
        )
        .map_err(|e| TenantError::Internal(e.to_string()))?;
        let mut derived_authors = BTreeSet::new();
        for pid in &req.patch_ids {
            if repo.restrictions.held.contains_key(pid) {
                return Err(TenantError::Forbidden("Patch held".into()));
            }
            if excised.contains(pid) {
                return Err(TenantError::BadRequest(format!(
                    "Patch '{pid}' has been excised in '{ns}'"
                )));
            }
            let patch = mgr.patch_catalog.get(pid).ok_or_else(|| {
                TenantError::BadRequest(format!("Unknown patch '{pid}' in '{ns}'"))
            })?;
            let signer_id = patch
                .principal
                .as_ref()
                .map_or(&patch.author, |p| &p.actor_id);
            if signer_id != &patch.author {
                return Err(TenantError::Unauthorized(format!(
                    "Signer and author disagree for patch '{pid}'"
                )));
            }
            let v2_entry = mixed_entries
                .iter()
                .find(|entry| entry.is_v2() && entry.find_member(pid).is_some());
            if let Some(entry) = v2_entry {
                match entry {
                    ket_crypto::change_set::AuditLogEntry::V2(v2) => {
                        let signed = ket_crypto::change_set::SignedChangeSet {
                            envelope: v2.envelope.clone(),
                            members: v2.members.clone(),
                        };
                        let empty_cosigners = BTreeMap::new();
                        ket_crypto::change_set::verify_atomic_change_set_crypto(
                            &signed,
                            &repo_binding,
                            &key_registry,
                            None,
                            &empty_cosigners,
                            false,
                            None,
                        )
                        .map_err(|e| {
                            TenantError::Unauthorized(format!(
                                "Invalid ML-DSA-87 change-set envelope for patch '{pid}': {e}"
                            ))
                        })?;
                    }
                    ket_crypto::change_set::AuditLogEntry::V2Shredded(shredded) => {
                        let empty_cosigners = BTreeMap::new();
                        ket_crypto::change_set::verify_envelope_crypto(
                            &shredded.envelope,
                            &repo_binding,
                            &key_registry,
                            None,
                            &empty_cosigners,
                            false,
                            None,
                        )
                        .map_err(|e| {
                            TenantError::Unauthorized(format!(
                                "Invalid ML-DSA-87 shredded change-set envelope for patch '{pid}': {e}"
                            ))
                        })?;
                    }
                    ket_crypto::change_set::AuditLogEntry::V1(_) => {}
                }
            } else {
                let key = key_registry.get(signer_id).ok_or_else(|| {
                    TenantError::Unauthorized(format!(
                        "Missing public key for patch signer '{signer_id}' of '{pid}'"
                    ))
                })?;
                if !verify_patch_signature(patch, key) {
                    return Err(TenantError::Unauthorized(format!(
                        "Invalid ML-DSA-87 signature on patch '{pid}'"
                    )));
                }
            }
            derived_authors.insert(patch.author.clone());
        }
        if derived_authors.is_empty() {
            derived_authors.insert(caller.actor_id.clone());
        }

        let prop = mgr
            .create_proposal_with_authors(
                &req.slug,
                derived_authors.into_iter().collect(),
                &base_track,
                req.patch_ids,
            )
            .map_err(TenantError::BadRequest)?;
        repo.track_state = mgr.into_persisted_state();
        repo.track_state.excised_patch_ids = excised;
        let invalidated_intake = repo.invalidate_changed_submissions();
        let staged = vec![PendingRepoEvent::public(
            ns.clone(),
            event_types::PROPOSAL_CREATED,
            Some(caller.actor_id.clone()),
            None,
            json!({
                "kind": "created",
                "slug": prop.slug,
                "baseTrack": prop.base_track,
                "baseFrontier": prop.base_frontier,
                "patchIds": prop.patch_ids,
                "rebaseCount": prop.rebase_count,
            }),
        )];
        let (_, committed) = self
            .metadata
            .compare_and_swap_repo_with_events_and_intake_wakes(
                expected_version,
                repo,
                staged,
                self.outbox_retention(),
                invalidated_intake.clone(),
            )
            .map_err(map_storage_error)?;
        self.notify_committed_events(&committed);
        self.notify_intake_slugs(&ns, &invalidated_intake);
        Ok(prop)
    }

    /// Approve a shared proposal using separation of duties against all verified
    /// patch authors, org/repo/cert capability and CRL checks, replay protection, and
    /// cryptographically bound ML-DSA-87 signature verification.
    pub fn approve_proposal(
        &self,
        caller: &TenantCaller,
        slug: &str,
        req: &ApproveProposalRequest,
    ) -> Result<Proposal, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        if !caller.can_write {
            return Err(TenantError::Forbidden(format!(
                "Caller '{}' lacks write permission on '{ns}'",
                caller.actor_id
            )));
        }
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let org = self
            .metadata
            .get_org(&caller.org)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{}' not found", caller.org)))?;
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;

        let (repo_policy, _) = org
            .policy
            .merge_repo_override(&caller.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        let (allowed_tracks, _) = org
            .policy
            .effective_scope_bounds(&caller.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;

        let proposal = repo
            .track_state
            .proposals
            .get(slug)
            .cloned()
            .ok_or_else(|| TenantError::NotFound(format!("Unknown proposal: {slug}")))?;
        if let Some(item) = repo.intake.items.get(slug) {
            item.authorize_review(caller, req, &repo, &self.effective_read_policy(caller)?)?;
        }
        if proposal
            .patch_ids
            .iter()
            .any(|p| repo.restrictions.held.contains_key(p))
        {
            return Err(TenantError::Forbidden("Patch held".into()));
        }
        let target_track = req
            .target_track
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&proposal.base_track)
            .to_string();
        if !repo.track_state.tracks.contains_key(&target_track) {
            return Err(TenantError::BadRequest(format!(
                "Unknown target track: {target_track}"
            )));
        }

        let mixed_entries = self.load_repo_mixed_audit_entries(&ns, &repo)?;
        if let Some(inv) = repo.inventory.as_ref().filter(|i| {
            !i.goals.is_empty()
                || repo
                    .track_state
                    .patch_catalog
                    .values()
                    .any(|p| p.goal_id.is_some())
        }) {
            let owned_patches: Vec<CausalPatch> = mixed_entries
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .filter(|p| !repo.track_state.excised_patch_ids.contains(&p.id))
                .collect();
            let patches: Vec<&CausalPatch> = owned_patches.iter().collect();
            inv.guard_selection(
                &proposal.patch_ids,
                &target_track,
                &patches,
                &self.load_repo_genesis_graph(&ns, &repo)?,
            )
            .map_err(TenantError::BadRequest)?;
        }
        let mut all_authors = proposal.all_authors();
        for pid in &proposal.patch_ids {
            if let Some(patch) = repo.track_state.patch_catalog.get(pid) {
                all_authors.insert(patch.author.clone());
                if let Some(ref principal) = patch.principal {
                    all_authors.insert(principal.actor_id.clone());
                }
            }
        }
        if all_authors.contains(&req.approver_id) {
            let msg = format!(
                "Proposal author '{}' cannot self-approve proposal:{slug}",
                req.approver_id
            );
            self.record_security_denial("capability_escalation", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }

        let now = unix_now();
        let crl = self.ca.checked_crl()?;
        if crl
            .entries
            .iter()
            .any(|e| e.actor_id.as_deref() == Some(req.approver_id.as_str()) && now >= e.revoked_at)
        {
            let msg = format!("Approver '{}' is revoked in CA CRL", req.approver_id);
            self.record_security_denial("revoked_crl", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }

        if !repo_policy.can_approve_proposals {
            let msg = format!(
                "Repository '{ns}' policy forbids proposal approvals (canApproveProposals)"
            );
            self.record_security_denial("capability_escalation", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        if !allows_pattern(&repo_policy.can_approve_tracks, &target_track)
            || !allows_pattern(&allowed_tracks, &target_track)
        {
            let msg = format!(
                "Repository '{ns}' policy forbids proposal approval targeting track '{target_track}'"
            );
            self.record_security_denial("capability_escalation", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }

        if let (Some(req_cert), Some(caller_cert)) =
            (req.approver_cert.as_ref(), caller.cert.as_ref())
        {
            let same_actor = caller_cert.actor_id == req.approver_id;
            if same_actor && req_cert.cert_id != caller_cert.cert_id {
                let msg = "approverCert does not match authenticated X-Ket-Cert";
                self.record_security_denial("invalid_signature", &req.approver_id, msg, Some(ns));
                return Err(TenantError::Forbidden(msg.into()));
            }
        }
        let effective_cert = req.approver_cert.as_ref().or_else(|| {
            caller
                .cert
                .as_ref()
                .filter(|c| c.actor_id == req.approver_id)
        });

        let (approver_key, cert_id) = if let Some(cert) = effective_cert {
            let mut chain = caller.cert_chain.clone();
            chain.extend(req.approver_cert_chain.iter().cloned());
            if let Err(err) = self.ca.verify_cert_with_chain(cert, &chain, now, Some(&ns)) {
                let category = match &err {
                    CaError::InvalidCert(msg)
                        if msg.contains("revoked") || msg.contains("stale_crl") =>
                    {
                        "revoked_crl"
                    }
                    CaError::Forbidden(_) => "unauthorized_tenant",
                    _ => "invalid_signature",
                };
                self.record_security_denial(category, &cert.actor_id, &err.to_string(), Some(ns));
                return Err(match err {
                    CaError::Forbidden(msg) => TenantError::Forbidden(msg),
                    _ => TenantError::Unauthorized(err.to_string()),
                });
            }
            if cert.actor_id != req.approver_id {
                return Err(TenantError::Forbidden(
                    "approver cert actorId mismatch".into(),
                ));
            }
            let Some(scope) = cert.scope.as_ref() else {
                let msg = "approver certificate missing scope";
                self.record_security_denial(
                    "capability_escalation",
                    &req.approver_id,
                    msg,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(msg.into()));
            };
            if !scope.can_approve_proposals {
                let msg = "approver certificate lacks canApproveProposals capability";
                self.record_security_denial(
                    "capability_escalation",
                    &req.approver_id,
                    msg,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(msg.into()));
            }
            if !allows_pattern(&scope.can_approve_tracks, &target_track)
                || !allows_pattern(&scope.allowed_tracks, &target_track)
            {
                let msg =
                    format!("approver certificate scope does not authorize track '{target_track}'");
                self.record_security_denial(
                    "capability_escalation",
                    &req.approver_id,
                    &msg,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(msg));
            }
            (
                ActorKeyPair {
                    actor_id: cert.actor_id.clone(),
                    algorithm: "ML-DSA-87".to_string(),
                    public_key_b64: cert.subject_public_key_b64.clone(),
                    private_key_b64: None,
                },
                Some(cert.cert_id.clone()),
            )
        } else {
            if self.ca.has_issued_cert_for_actor(&req.approver_id) {
                let msg = format!(
                    "Approver '{}' is certificate-scoped and must present approverCert",
                    req.approver_id
                );
                self.record_security_denial(
                    "capability_escalation",
                    &req.approver_id,
                    &msg,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(msg));
            }
            let pk = repo
                .enrolled_keys
                .get(&req.approver_id)
                .or_else(|| {
                    repo.inventory
                        .as_ref()
                        .and_then(|inv| inv.public_keys.get(&req.approver_id))
                })
                .ok_or_else(|| {
                    TenantError::Unauthorized(format!(
                        "unknown approver '{}' in repo '{ns}'",
                        req.approver_id
                    ))
                })?;
            (
                ActorKeyPair {
                    actor_id: req.approver_id.clone(),
                    algorithm: "ML-DSA-87".to_string(),
                    public_key_b64: pk.clone(),
                    private_key_b64: None,
                },
                None,
            )
        };

        if req.nonce.is_empty()
            || req.nonce.len() > 128
            || !req
                .nonce
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(TenantError::BadRequest(
                "invalid proposal approval replay-protection nonce".into(),
            ));
        }
        if now.abs_diff(req.timestamp) > CERT_POP_MAX_SKEW_SECS {
            let msg = format!(
                "proposal approval timestamp {} outside replay window ({}s)",
                req.timestamp, CERT_POP_MAX_SKEW_SECS
            );
            self.record_security_denial("replay_attack", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }
        let nonce_key = (
            format!("proposal-approve:{ns}:{}", req.approver_id),
            req.nonce.clone(),
        );
        let key_alias_conflict = all_authors.iter().any(|author| {
            repo.enrolled_keys
                .get(author)
                .or_else(|| {
                    repo.inventory
                        .as_ref()
                        .and_then(|inv| inv.public_keys.get(author))
                })
                .is_some_and(|pk| pk == &approver_key.public_key_b64)
        });
        if key_alias_conflict {
            let msg = format!(
                "COSIGNER_KEY_ALIAS_FORBIDDEN: Approver '{}' shares signing key with a proposal author",
                req.approver_id
            );
            self.record_security_denial("capability_escalation", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }

        let base_graph = self.load_repo_genesis_graph(&ns, &repo)?;
        let genesis_root_hex = base_graph.merkle_root_hex();
        let workspace_id = hosted_workspace_id(&caller.org, &caller.repo);
        let patch_ids_digest = proposal.patch_ids_digest();

        let (v3_selection_opt, has_v2) =
            build_hosted_proposal_selection(&proposal.patch_ids, &mixed_entries, &repo.track_state.patch_catalog);
        let mut verified_v3_meta: Option<(String, String, Option<String>, String)> = None;
        if let Some(ref selection) = v3_selection_opt {
            if let Ok(sel_digest) = ket_crypto::change_set::proposal_selection_digest(selection) {
                if let Ok(repo_binding) =
                    ket_crypto::change_set::RepositoryBinding::from_genesis_root(
                        genesis_root_hex.clone(),
                    )
                {
                    let cert_digest = effective_cert.map(ket_crypto::cert_digest_sha256);
                    let v3_payload = ket_crypto::change_set::ProposalApprovalV3Payload {
                        approver_cert_digest_sha256: cert_digest.clone(),
                        approver_cert_id: cert_id.clone(),
                        approver_id: req.approver_id.clone(),
                        base_frontier: proposal.base_frontier.clone(),
                        genesis_merkle_root_sha512: repo_binding.genesis_merkle_root_sha512.clone(),
                        nonce: req.nonce.clone(),
                        protocol_version: ket_crypto::change_set::PROPOSAL_APPROVAL_V3_VERSION,
                        revision: proposal.revision.unwrap_or(1),
                        selection_digest_sha512: sel_digest.clone(),
                        slug: slug.to_string(),
                        target_track: target_track.clone(),
                        timestamp: req.timestamp,
                        workspace_id: repo_binding.workspace_id.clone(),
                    };
                    if let Ok(v3_bytes) =
                        ket_crypto::change_set::proposal_approval_v3_signing_payload(&v3_payload)
                    {
                        if approver_key.verify_bytes(&v3_bytes, &req.approver_signature) {
                            let pk_sha512 =
                                ket_crypto::change_set::public_key_sha512_hex(&approver_key)
                                    .map_err(|e| TenantError::Internal(e.to_string()))?;
                            verified_v3_meta = Some((
                                repo_binding.workspace_id,
                                sel_digest,
                                cert_digest,
                                pk_sha512,
                            ));
                        }
                    }
                }
            }
        }
        if verified_v3_meta.is_none() {
            if has_v2 {
                self.record_security_denial(
                    "invalid_signature",
                    &req.approver_id,
                    "invalid proposal approval v3 ML-DSA-87 signature",
                    Some(ns),
                );
                return Err(TenantError::Unauthorized(
                    "invalid proposal approval v3 ML-DSA-87 signature".into(),
                ));
            }
            let payload = canonical_proposal_approval_payload(
                &workspace_id,
                slug,
                &target_track,
                &proposal.base_frontier,
                &patch_ids_digest,
                &req.approver_id,
                cert_id.as_deref(),
                &req.nonce,
                req.timestamp,
            )
            .map_err(TenantError::Internal)?;
            if !approver_key.verify_bytes(&payload, &req.approver_signature) {
                self.record_security_denial(
                    "invalid_signature",
                    &req.approver_id,
                    "invalid proposal approval ML-DSA-87 signature",
                    Some(ns),
                );
                return Err(TenantError::Unauthorized(
                    "invalid proposal approval ML-DSA-87 signature".into(),
                ));
            }
        }

        if !self.claim_nonce(nonce_key, req.timestamp, now)? {
            let msg = format!(
                "Replayed proposal approval nonce '{}' for '{}'",
                req.nonce, req.approver_id
            );
            self.record_security_denial("replay_attack", &req.approver_id, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }
        let record = if let Some((v3_ws_id, sel_digest, cert_digest, pk_sha512)) = verified_v3_meta
        {
            ProposalApprovalRecord {
                workspace_id: v3_ws_id,
                slug: slug.to_string(),
                target_track: target_track.clone(),
                base_frontier: proposal.base_frontier,
                patch_ids_digest,
                approver_id: req.approver_id.clone(),
                cert_id,
                nonce: req.nonce.clone(),
                timestamp: req.timestamp,
                signature: req.approver_signature.clone(),
                approval_version: Some(3),
                revision: Some(proposal.revision.unwrap_or(1)),
                genesis_merkle_root_sha512: Some(genesis_root_hex),
                selection_digest_sha512: Some(sel_digest),
                approver_cert_digest_sha256: cert_digest,
                approver_public_key_sha512: Some(pk_sha512),
                integration_context_digest_sha512: None,
            }
        } else {
            ProposalApprovalRecord {
                workspace_id,
                slug: slug.to_string(),
                target_track: target_track.clone(),
                base_frontier: proposal.base_frontier,
                patch_ids_digest,
                approver_id: req.approver_id.clone(),
                cert_id,
                nonce: req.nonce.clone(),
                timestamp: req.timestamp,
                signature: req.approver_signature.clone(),
                approval_version: Some(2),
                revision: proposal.revision,
                genesis_merkle_root_sha512: None,
                selection_digest_sha512: None,
                approver_cert_digest_sha256: None,
                approver_public_key_sha512: None,
                integration_context_digest_sha512: None,
            }
        };

        let excised = std::mem::take(&mut repo.track_state.excised_patch_ids);
        let mut mgr = TrackManager::new(base_graph);
        mgr.restore_persisted_state(std::mem::take(&mut repo.track_state));
        let prop = mgr
            .record_proposal_approval(slug, record)
            .map_err(TenantError::Forbidden)?;
        repo.track_state = mgr.into_persisted_state();
        repo.track_state.excised_patch_ids = excised;
        let is_external_intake = repo.intake.items.contains_key(slug);
        repo.intake.feedback(slug, "approved");
        let (integrated, invalidated_intake) = self.finish_verified_proposal(&mut repo, slug)?;
        let mut staged = Vec::new();
        if !is_external_intake {
            if integrated {
                staged.push(PendingRepoEvent::public(
                    ns.clone(),
                    event_types::PROPOSAL_INTEGRATED,
                    None,
                    None,
                    json!({"slug": slug}),
                ));
            }
            staged.push(PendingRepoEvent::public(
                ns.clone(),
                event_types::PROPOSAL_APPROVED,
                Some(req.approver_id.clone()),
                None,
                json!({
                    "kind": "approved",
                    "slug": prop.slug,
                    "targetTrack": target_track,
                    "approver": req.approver_id,
                    "baseTrack": prop.base_track,
                    "baseFrontier": prop.base_frontier,
                    "patchIds": prop.patch_ids,
                    "rebaseCount": prop.rebase_count,
                }),
            ));
        }
        let mut intake_wake_slugs = invalidated_intake;
        if is_external_intake {
            intake_wake_slugs.push(slug.to_owned());
        }
        let (_, committed) = self
            .metadata
            .compare_and_swap_repo_with_events_and_intake_wakes(
                expected_version,
                repo,
                staged,
                self.outbox_retention(),
                intake_wake_slugs.clone(),
            )
            .map_err(map_storage_error)?;
        self.notify_committed_events(&committed);
        self.notify_intake_slugs(&ns, &intake_wake_slugs);
        Ok(prop)
    }

    /// Pin an initial or rotated RFC 8554 / NIST SP 800-208 [`ReleaseTrustRoot`] on `<org>/<repo>`
    /// (requires server/org policy administrator authority).
    pub fn pin_release_trust_root(
        &self,
        org_id: &str,
        repo_name: &str,
        root: ReleaseTrustRoot,
    ) -> Result<ReleaseTrustRoot, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        validate_release_trust_root(&root)?;
        let ns = format!("{org_id}/{repo_name}");
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        if repo.release_trust_roots.iter().any(|existing| {
            existing.key_id == root.key_id || existing.hss_public_key_hex == root.hss_public_key_hex
        }) {
            return Err(TenantError::Conflict(format!(
                "Release trust root '{}' (or its public key) is already pinned on '{ns}'",
                root.key_id
            )));
        }
        if let Some(ref rot) = root.rotation_attestation {
            apply_verified_root_rotation(&mut repo.release_trust_roots, &root, rot)?;
        } else {
            repo.release_trust_roots.push(root.clone());
        }
        let staged = vec![PendingRepoEvent::public(
            ns,
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "release_root_pinned",
                "keyId": root.key_id,
            }),
        )];
        let (_, committed) = self
            .metadata
            .compare_and_swap_repo_with_events(
                expected_version,
                repo,
                staged,
                self.outbox_retention(),
            )
            .map_err(map_storage_error)?;
        self.notify_committed_events(&committed);
        Ok(root)
    }

    fn compute_release_root_revoke_state(
        &self,
        org_id: &str,
        repo_name: &str,
        key_id: &str,
    ) -> Result<(RepoRecord, ServerReleaseRootRevokePreview), TenantError> {
        let ns = format!("{org_id}/{repo_name}");
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let root = repo
            .release_trust_roots
            .iter()
            .find(|r| r.key_id == key_id)
            .ok_or_else(|| {
                TenantError::NotFound(format!("Release trust root '{key_id}' not found on '{ns}'"))
            })?;
        let attestation_count = repo
            .release_attestations
            .iter()
            .filter(|a| a.key_id == key_id)
            .count();
        let canonical = json!({
            "org": org_id,
            "repo": repo_name,
            "keyId": key_id,
            "repoVersion": repo.version,
            "orgPolicyDigest": sha256_canonical_json(&org.policy),
            "repoOverrideDigest": sha256_canonical_json(&repo.repo_override),
            "rootDigest": sha256_canonical_json(root),
            "status": root.status,
            "attestationCount": attestation_count,
            "totalAttestations": repo.release_attestations.len(),
        });
        let plan_id = compute_server_plan_digest("server-release-root-revoke", &canonical);
        let preview = ServerReleaseRootRevokePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            repo: repo_name.to_owned(),
            key_id: key_id.to_owned(),
            status: root.status,
            algorithm: root.algorithm.clone(),
            already_revoked: root.status == ReleaseTrustRootStatus::Revoked,
            attestation_count,
            repo_version: repo.version,
        };
        Ok((repo, preview))
    }

    /// Preview revoking a pinned [`ReleaseTrustRoot`] on `<org>/<repo>` without mutating state.
    pub fn preview_revoke_release_trust_root(
        &self,
        org_id: &str,
        repo_name: &str,
        key_id: &str,
    ) -> Result<ServerReleaseRootRevokePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let (_, preview) = self.compute_release_root_revoke_state(org_id, repo_name, key_id)?;
        Ok(preview)
    }

    /// Revoke a pinned [`ReleaseTrustRoot`] on `<org>/<repo>`.
    pub fn revoke_release_trust_root(
        &self,
        org_id: &str,
        repo_name: &str,
        key_id: &str,
    ) -> Result<ReleaseTrustRoot, TenantError> {
        self.revoke_release_trust_root_with_plan(org_id, repo_name, key_id, None)
            .map(|(root, _)| root)
    }

    /// Revoke a pinned [`ReleaseTrustRoot`] on `<org>/<repo>`, atomically verifying
    /// `expected_plan_id` against live repository and trust-root state when supplied.
    pub fn revoke_release_trust_root_with_plan(
        &self,
        org_id: &str,
        repo_name: &str,
        key_id: &str,
        expected_plan_id: Option<&str>,
    ) -> Result<(ReleaseTrustRoot, String), TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let (mut repo, preview) =
            self.compute_release_root_revoke_state(org_id, repo_name, key_id)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server release-root revoke", supplied, &preview.plan_id)?;
        }
        let expected_version = repo.version;
        let target = repo
            .release_trust_roots
            .iter_mut()
            .find(|r| r.key_id == key_id)
            .ok_or_else(|| {
                TenantError::NotFound(format!("Release trust root '{key_id}' not found on '{ns}'"))
            })?;
        target.status = ReleaseTrustRootStatus::Revoked;
        let updated = target.clone();
        let staged = vec![PendingRepoEvent::public(
            ns.clone(),
            event_types::SECURITY_ACCESS_CHANGED,
            Some("admin".to_string()),
            None,
            json!({
                "action": "release_root_revoked",
                "keyId": key_id,
            }),
        )];
        let (_, committed) = match self.metadata.compare_and_swap_repo_with_events(
            expected_version,
            repo,
            staged,
            self.outbox_retention(),
        ) {
            Ok(res) => res,
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let fresh_plan = self
                    .compute_release_root_revoke_state(org_id, repo_name, key_id)
                    .map_or_else(|_| "unknown".to_owned(), |(_, p)| p.plan_id);
                verify_server_plan(
                    "server release-root revoke",
                    expected_plan_id.unwrap_or_default(),
                    &fresh_plan,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent metadata update on '{ns}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        };
        self.notify_committed_events(&committed);
        Ok((updated, preview.plan_id))
    }

    /// Attach and verify an RFC 8554 / NIST SP 800-208 LMS/HSS release attestation to `<org>/<repo>`.
    ///
    /// Rejects unpinned caller-supplied trust roots unless authorized by policy admin privileges
    /// or accompanied by a cryptographically verified [`ket_crypto::ReleaseRotationAttestation`]
    /// signed by an already-pinned active root, and verifies `manifest.graph_sha512`,
    /// `manifest.log_tip_sha512`, and `manifest.frontier_id` against the repository's verified frontier.
    pub fn attach_release_attestation(
        &self,
        caller: &TenantCaller,
        req: AttachReleaseRequest,
    ) -> Result<usize, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;

        if let Some(root) = req.trust_root {
            validate_release_trust_root(&root)?;
            if let Some(existing) = repo
                .release_trust_roots
                .iter()
                .find(|existing| existing.key_id == root.key_id)
            {
                if existing.hss_public_key_hex != root.hss_public_key_hex {
                    let msg = format!(
                        "Conflicting HSS public key supplied for already-pinned release trust root '{}'",
                        root.key_id
                    );
                    self.record_security_denial(
                        "capability_escalation",
                        &caller.actor_id,
                        &msg,
                        Some(ns),
                    );
                    return Err(TenantError::Conflict(msg));
                }
            } else if let Some(ref rot) = root.rotation_attestation {
                if let Err(err) =
                    apply_verified_root_rotation(&mut repo.release_trust_roots, &root, rot)
                {
                    self.record_security_denial(
                        "invalid_signature",
                        &caller.actor_id,
                        &err.to_string(),
                        Some(ns),
                    );
                    return Err(err);
                }
            } else if caller.is_admin || caller.can_manage_policy {
                if repo
                    .release_trust_roots
                    .iter()
                    .any(|existing| existing.hss_public_key_hex == root.hss_public_key_hex)
                {
                    return Err(TenantError::Conflict(format!(
                        "Release trust root public key is already pinned on '{ns}'"
                    )));
                }
                repo.release_trust_roots.push(root);
            } else {
                let msg = format!(
                    "Pinning unpinned release trust root '{}' requires admin/policy authorization or a valid signed ReleaseRotationAttestation",
                    root.key_id
                );
                self.record_security_denial(
                    "capability_escalation",
                    &caller.actor_id,
                    &msg,
                    Some(ns),
                );
                return Err(TenantError::Forbidden(msg));
            }
        }
        verify_lms_release_against_pinned_roots(&repo.release_trust_roots, &req.attestation)
            .map_err(|err| {
                self.record_security_denial(
                    "invalid_signature",
                    &caller.actor_id,
                    &err,
                    Some(ns.clone()),
                );
                TenantError::Unauthorized(err)
            })?;

        self.verify_release_manifest_against_repo(&ns, &repo, &req.attestation.manifest)
            .inspect_err(|err| {
                self.record_security_denial(
                    "invalid_signature",
                    &caller.actor_id,
                    &err.to_string(),
                    Some(ns.clone()),
                );
            })?;

        for track in repo
            .track_state
            .tracks
            .values()
            .filter(|t| !t.min_verification_tier.is_none() || !t.allowed_builder_ids.is_empty())
        {
            let job = self.frontier_job(&repo)?;
            let local = track.min_verification_tier == ket_core::VerificationTier::SelfAttested
                && self
                    .local_evidence(&repo, &job.subject, &track.allowed_builder_ids)
                    .is_some();
            if job.subject.state_sha512 != req.attestation.manifest.log_tip_sha512
                || (!local && self.evidence(&repo, &job.subject, Some(track)).is_none())
            {
                return Err(TenantError::Forbidden(
                    "Release requires verification evidence for this Frontier".into(),
                ));
            }
        }
        let attestation_frontier = req.attestation.manifest.frontier_id.clone();
        let attestation_key_id = req.attestation.key_id.clone();
        repo.release_attestations.push(req.attestation);
        let count = repo.release_attestations.len();
        let staged = vec![PendingRepoEvent::public(
            ns,
            event_types::ATTESTATION_RECORDED,
            Some(caller.actor_id.clone()),
            None,
            json!({
                "frontierId": attestation_frontier,
                "keyId": attestation_key_id,
                "attestationCount": count,
            }),
        )];
        let (_, committed) = self
            .metadata
            .compare_and_swap_repo_with_events(
                expected_version,
                repo,
                staged,
                self.outbox_retention(),
            )
            .map_err(map_storage_error)?;
        self.notify_committed_events(&committed);
        Ok(count)
    }

    fn verify_release_manifest_against_repo(
        &self,
        ns: &str,
        repo: &RepoRecord,
        manifest: &ket_crypto::ReleaseManifest,
    ) -> Result<(), TenantError> {
        let latest_tip = repo
            .audit_tip_hash
            .clone()
            .unwrap_or_else(PatchLogStore::genesis_hash);
        if manifest.log_tip_sha512 == latest_tip {
            let expected_merkle = repo
                .latest_merkle_root
                .clone()
                .unwrap_or_else(|| SemanticGraph::default().merkle_root_hex());
            let expected_graph_sha512 = frontier_graph_sha512(&expected_merkle);
            if manifest.graph_sha512 != expected_graph_sha512 {
                return Err(TenantError::BadRequest(
                    "Release attestation graphSha512 does not match repository frontier digest"
                        .into(),
                ));
            }
            let expected_fid = repo.latest_frontier.as_deref().unwrap_or("F0");
            if !frontier_id_matches(&manifest.frontier_id, expected_fid) {
                return Err(TenantError::BadRequest(format!(
                    "Release attestation frontierId '{}' does not match repository frontier '{expected_fid}'",
                    manifest.frontier_id
                )));
            }
            return Ok(());
        }

        let genesis_graph = self.load_repo_genesis_graph(ns, repo)?;
        if manifest.log_tip_sha512 == PatchLogStore::genesis_hash() {
            let expected_graph_sha512 = frontier_graph_sha512(&genesis_graph.merkle_root_hex());
            if manifest.graph_sha512 != expected_graph_sha512 {
                return Err(TenantError::BadRequest(
                    "Release attestation graphSha512 does not match genesis frontier digest".into(),
                ));
            }
            if !frontier_id_matches(&manifest.frontier_id, "F0") {
                return Err(TenantError::BadRequest(format!(
                    "Release attestation frontierId '{}' does not match genesis frontier 'F0'",
                    manifest.frontier_id
                )));
            }
            return Ok(());
        }

        let Some(ref inv) = repo.inventory else {
            return Err(TenantError::BadRequest(
                "Release attestation logTipSha512 does not match any verified audit entry in this repo"
                    .into(),
            ));
        };
        let entries = self.load_repo_audit_entries(ns, repo)?;
        let latest_cp: FrontierCheckpoint = self.load_verified_json_object(ns, &inv.latest)?;
        let mut replay_repo = KetRepo::new(genesis_graph, vec![]);
        let mut iter = entries.iter();
        for index in 1..=latest_cp.frontier_index {
            let fid = format!("F{index}");
            let tips = inv
                .frontier_tips
                .get(&fid)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    TenantError::Internal(format!("missing stored frontier tips for {fid}"))
                })?;
            let mut last_tip_hash = None;
            let mut batch = Vec::with_capacity(tips.len());
            for pid in tips {
                let entry = iter.next().filter(|e| e.patch.id == *pid).ok_or_else(|| {
                    TenantError::Internal(format!("inconsistent stored frontier {fid}"))
                })?;
                batch.push(entry.patch.clone());
                last_tip_hash = Some(entry.entry_hash.as_str());
            }
            ket_lang::replay_frontier_batch_on_repo(&self.registry, &mut replay_repo, &batch)
                .map_err(TenantError::Internal)?;
            if last_tip_hash == Some(manifest.log_tip_sha512.as_str()) {
                let expected_graph_sha512 =
                    frontier_graph_sha512(&replay_repo.graph.merkle_root_hex());
                if manifest.graph_sha512 != expected_graph_sha512 {
                    return Err(TenantError::BadRequest(format!(
                        "Release attestation graphSha512 does not match historical frontier {fid} digest"
                    )));
                }
                if !frontier_id_matches(&manifest.frontier_id, &fid) {
                    return Err(TenantError::BadRequest(format!(
                        "Release attestation frontierId '{}' does not match historical frontier '{fid}'",
                        manifest.frontier_id
                    )));
                }
                return Ok(());
            }
        }

        Err(TenantError::BadRequest(
            "Release attestation logTipSha512 does not match any verified frontier in this repo"
                .into(),
        ))
    }

    /// Export a SLSA v1.0 / audit provenance bundle for `<org>/<repo>` linking the verified
    /// `SHA-512` audit log and RFC 8554 / SP 800-208 LMS/HSS release attestations.
    pub fn export_provenance(
        &self,
        caller: &TenantCaller,
    ) -> Result<SlsaProvenanceBundle, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let entries = self.load_repo_audit_entries(&ns, &repo)?;
        let mut registry = KeyRegistry::default();
        if let Some(ref inv) = repo.inventory {
            for (actor, pk) in &inv.public_keys {
                registry.register_public_key(actor, pk);
            }
        }
        let frontier_id = repo
            .latest_frontier
            .clone()
            .unwrap_or_else(|| "F0".to_string());
        let frontier_index = frontier_id
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let merkle_root_hex = repo
            .latest_merkle_root
            .clone()
            .unwrap_or_else(|| SemanticGraph::default().merkle_root_hex());
        let node_count = match repo.inventory.as_ref() {
            Some(inv) => self
                .load_verified_json_object::<FrontierCheckpoint>(&ns, &inv.latest)
                .map_or(0, |cp| cp.node_headers.len()),
            None => 0,
        };
        let temp_log = PatchLogStore::from_entries(std::path::PathBuf::new(), entries.clone());
        let integrity = temp_log.verify_integrity(Some(&registry));
        if !integrity.ok {
            return Err(TenantError::Internal(format!(
                "refusing to sign provenance bundle for unverified audit log in '{ns}': {}",
                integrity.errors.join("; ")
            )));
        }
        let tip_attestation = self.ca.sign_log_tip(&temp_log)?;
        let mut bundle = build_slsa_provenance_bundle(ProvenanceBuildInput {
            builder_id: "https://ket.dev/ket-server/v1",
            repo_uri: &format!("ket://{ns}"),
            frontier_id: &frontier_id,
            frontier_index,
            merkle_root_hex: &merkle_root_hex,
            node_count,
            generated_at_unix: unix_now(),
            entries: &entries,
            registry: Some(&registry),
            tip_attestation: Some(tip_attestation),
            release_attestations: repo.release_attestations.clone(),
        });
        if let Some(a) = self.evidence(
            &repo,
            &bundle
                .verification_subject()
                .map_err(TenantError::Internal)?,
            None,
        ) {
            bundle.verification_tier = "runner_attested".into();
            bundle.verification_attestation = Some(a);
        } else if let Some(a) = self.local_evidence(
            &repo,
            &bundle
                .verification_subject()
                .map_err(TenantError::Internal)?,
            &[],
        ) {
            bundle.verification_tier = "self_attested".into();
            bundle.verification_attestation = Some(a);
        }
        self.ca.sign_provenance_bundle(&mut bundle)?;
        Ok(bundle)
    }

    /// Handle a multi-tenant MCP JSON-RPC 2.0 request strictly isolated to `<org>/<repo>`.
    pub fn handle_mcp_rpc(&self, caller: &TenantCaller, req: &Value) -> Result<Value, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req["method"].as_str().unwrap_or_default();
        match method {
            "initialize" => Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {
                        "name": "ket-server",
                        "version": env!("CARGO_PKG_VERSION"),
                        "tenant": ns,
                    },
                    "capabilities": {
                        "resources":{}, "tools": {}
                    }
                }
            })),
            "resources/list" => Ok(
                json!({"jsonrpc":"2.0","id":id,"result":{"resources":[{"uri":"ket://releases","name":"Signed releases","mimeType":"application/json"},{"uri":"ket://goals","name":"Goals","mimeType":"application/json"}]}}),
            ),
            "resources/read" if req["params"]["uri"] == "ket://goals" => {
                let goals = self.list_goals(caller, None, None)?;
                Ok(
                    json!({"jsonrpc":"2.0","id":id,"result":{"contents":[{"uri":"ket://goals","mimeType":"application/json","text":json!(goals).to_string()}]}}),
                )
            }
            "resources/read" if req["params"]["uri"] == "ket://releases" => {
                let records = self.list_releases(caller, None)?;
                Ok(
                    json!({"jsonrpc":"2.0","id":id,"result":{"contents":[{"uri":"ket://releases","mimeType":"application/json","text":json!({"releases":records}).to_string()}]}}),
                )
            }
            "tools/list" => Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "ket_status",
                            "description": "Return tenant repository Frontier status, Merkle root, and audit count",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "ket_explore",
                            "description": "Explore semantic nodes visible under caller read capabilities",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "ket_read",
                            "description": "Read a semantic node by ID or symbol name from this tenant repository",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "nodeId": { "type": "string" },
                                    "symbol": { "type": "string" }
                                }
                            }
                        },
                        {
                            "name":"ket_proposal_submit","description":"Submit a canonical signed bundle for upstream admission","inputSchema":{"type":"object","required":["repository","target","bundle"],"properties":{"repository":{"type":"string"},"target":{"type":"string"},"bundle":{"type":"string"}}}
                        },
                        {
                            "name":"ket_proposal_status","description":"Replay authorized revision feedback after an exclusive cursor","inputSchema":{"type":"object","required":["slug"],"properties":{"slug":{"type":"string"},"after":{"type":"integer","minimum":0}}}
                        },
                        {
                            "name":"ket_check","description":"Check a Frontier, admitted proposal or signed push on an enrolled runner","inputSchema":{"type":"object","properties":{"slug":{"type":"string"},"push":{"type":"object"}}}
                        },
                        {"name":"ket_land","description":"Publish a checked signed push","inputSchema":{"type":"object","required":["push"],"properties":{"push":{"type":"object"}}}},
                        {"name":"ket_resolve","description":"Verify a signed resolution candidate","inputSchema":{"type":"object","required":["push"],"properties":{"push":{"type":"object"}}}},
                        {
                            "name":"ket_releases",
                            "description":"List signed releases or inspect a label",
                            "inputSchema":{"type":"object","properties":{"label":{"type":"string","description":"Exact release label"}}}
                        },
                        {
                            "name": "ket_tracks",
                            "description": "List tracks and shared proposals for this tenant repository",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "ket_provenance",
                            "description": "Export SLSA v1.0 / audit provenance bundle for this tenant repository",
                            "inputSchema": { "type": "object", "properties": {} }
                        }
                    ]
                }
            })),
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or_default();
                let args = &req["params"]["arguments"];
                let policy = self.effective_read_policy(caller)?;
                let payload = match name {
                    "ket_proposal_submit" => self.intake_rpc(caller, "submit", args)?,
                    "ket_proposal_status" => self.intake_rpc(caller, "status", args)?,
                    "ket_check" | "ket_land" | "ket_resolve" => {
                        self.delegate(caller, name, args, &policy)?
                    }
                    "ket_status" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| {
                                TenantError::NotFound(format!("repo '{ns}' not found"))
                            })?;
                        let mut filtered = false;
                        let mut visible_node_count = 0usize;
                        if repo.inventory.is_some() {
                            let graph = self.load_repo_latest_graph(&ns, &repo)?;
                            for n in graph.nodes.values() {
                                if classify_tenant_node_access(n, &policy)
                                    == TenantNodeReadAccess::Denied
                                {
                                    filtered = true;
                                } else {
                                    visible_node_count += 1;
                                }
                            }
                        }
                        json!({
                            "tenant": ns,
                            "frontier": repo.latest_frontier.unwrap_or_else(|| "F0".to_string()),
                            "merkleRoot": repo.latest_merkle_root,
                            "auditEntryCount": repo.audit_entry_count,
                            "auditTipHash": repo.audit_tip_hash,
                            "proposalCount": repo.track_state.proposals.iter().filter(|(slug,p)|
                                !repo.intake.items.contains_key(*slug) || intake::reviewer(caller,&policy,&p.base_track)).count(),
                            "visibleNodeCount": visible_node_count,
                            "filtered": filtered,
                        })
                    }
                    "ket_explore" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| {
                                TenantError::NotFound(format!("repo '{ns}' not found"))
                            })?;
                        let graph = self.load_repo_latest_graph(&ns, &repo)?;
                        let mut nodes = Vec::new();
                        let mut filtered = false;
                        for n in graph.nodes.values() {
                            match classify_tenant_node_access(n, &policy) {
                                TenantNodeReadAccess::Denied => {
                                    filtered = true;
                                }
                                TenantNodeReadAccess::ContractStub => {
                                    nodes.push(json!({
                                        "id": n.id,
                                        "symbol": format!("{}::{}", n.module, n.name),
                                        "module": n.module,
                                        "name": n.name,
                                        "kind": n.kind,
                                        "language": n.language,
                                        "signature": n.contract.signature,
                                        "redacted": true,
                                        "confidentialityMode": n.confidentiality_mode().as_str(),
                                    }));
                                }
                                TenantNodeReadAccess::Full => {
                                    let mut item = json!({
                                        "id": n.id,
                                        "symbol": format!("{}::{}", n.module, n.name),
                                        "module": n.module,
                                        "name": n.name,
                                        "kind": n.kind,
                                        "language": n.language,
                                        "signature": n.contract.signature,
                                    });
                                    if n.kind.is_secret() || n.is_confidential() {
                                        item["redacted"] = json!(true);
                                        item["confidentialityMode"] =
                                            json!(n.confidentiality_mode().as_str());
                                    }
                                    nodes.push(item);
                                }
                            }
                        }
                        json!({
                            "ok": true,
                            "tenant": ns,
                            "frontier": repo.latest_frontier.unwrap_or_else(|| "F0".to_string()),
                            "goals":self.list_goals(caller,args["goalStatus"].as_str(),args["goalQuery"].as_str())?,
                            "nodeCount": nodes.len(),
                            "nodes": nodes,
                            "filtered": filtered,
                        })
                    }
                    "ket_read" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| {
                                TenantError::NotFound(format!("repo '{ns}' not found"))
                            })?;
                        let graph = self.load_repo_latest_graph(&ns, &repo)?;
                        let node = if let Some(nid) = args["nodeId"].as_str() {
                            graph.get_node(nid)
                        } else if let Some(sym) = args["symbol"].as_str() {
                            graph.nodes.values().find(|n| {
                                n.name == sym || format!("{}::{}", n.module, n.name) == sym
                            })
                        } else {
                            None
                        };
                        match node {
                            Some(n) => match classify_tenant_node_access(n, &policy) {
                                TenantNodeReadAccess::Denied => {
                                    let reason = if n.is_opaque_scope() {
                                        "opaque_scope_read_denied"
                                    } else if n.kind.is_secret() {
                                        "secret_scope_read_denied"
                                    } else {
                                        "read_module_denied"
                                    };
                                    self.record_security_denial(
                                        "read_access_denied",
                                        &caller.actor_id,
                                        &format!("MCP ket_read denied for '{}': {reason}", n.id),
                                        Some(ns.clone()),
                                    );
                                    json!({
                                        "ok": false,
                                        "status": "security_rejected",
                                        "reason": reason,
                                        "tenant": ns,
                                    })
                                }
                                TenantNodeReadAccess::ContractStub => {
                                    let stub = ket_lang::render_node_contract_stub(n, &graph)
                                        .unwrap_or_else(|_| n.contract.signature.clone());
                                    json!({
                                        "ok": true,
                                        "tenant": ns,
                                        "nodeId": n.id,
                                        "module": n.module,
                                        "name": n.name,
                                        "redacted": true,
                                        "confidentialityMode": n.confidentiality_mode().as_str(),
                                        "body": stub,
                                        "contractStub": stub,
                                        "contract": n.contract,
                                    })
                                }
                                TenantNodeReadAccess::Full => {
                                    if n.kind.is_secret() {
                                        let schema_view = n.secret_metadata.as_deref().map_or_else(
                                            || format!("{}=<REDACTED>", n.name),
                                            ket_core::SecretMetadata::redacted_schema_view,
                                        );
                                        json!({
                                            "ok": true,
                                            "tenant": ns,
                                            "nodeId": n.id,
                                            "module": n.module,
                                            "name": n.name,
                                            "redacted": true,
                                            "body": schema_view,
                                            "contract": n.contract,
                                        })
                                    } else if n.is_body_only() {
                                        let stub = ket_lang::render_node_contract_stub(n, &graph)
                                            .unwrap_or_else(|_| n.contract.signature.clone());
                                        json!({
                                            "ok": true,
                                            "tenant": ns,
                                            "nodeId": n.id,
                                            "module": n.module,
                                            "name": n.name,
                                            "redacted": true,
                                            "confidentialityMode": n.confidentiality_mode().as_str(),
                                            "body": stub,
                                            "contractStub": stub,
                                            "contract": n.contract,
                                        })
                                    } else {
                                        json!({
                                            "tenant": ns,
                                            "nodeId": n.id,
                                            "module": n.module,
                                            "name": n.name,
                                            "body": n.body,
                                            "contract": n.contract,
                                        })
                                    }
                                }
                            },
                            None => json!({ "error": "node_not_found", "tenant": ns }),
                        }
                    }
                    "ket_releases" => {
                        json!({"releases":self.list_releases(caller,args["label"].as_str())?})
                    }
                    "ket_tracks" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| {
                                TenantError::NotFound(format!("repo '{ns}' not found"))
                            })?;
                        let cfg = repo.track_state.to_config();
                        let mut proposals = repo.track_state.proposals;
                        proposals.retain(|slug, p| {
                            !repo.intake.items.contains_key(slug)
                                || intake::reviewer(caller, &policy, &p.base_track)
                        });
                        json!({
                            "tenant": ns,
                            "defaultLanding": cfg.default_landing,
                            "defaultProposalBase": cfg.default_proposal_base,
                            "tracks": repo.track_state.tracks,
                            "proposals": proposals,
                        })
                    }
                    "ket_provenance" => serde_json::to_value(self.export_provenance(caller)?)
                        .map_err(|e| TenantError::Internal(e.to_string()))?,
                    other => {
                        return Ok(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("Unknown tool '{other}'") }
                        }));
                    }
                };
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": payload.to_string()
                        }]
                    }
                }))
            }
            _ => Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Unsupported MCP method '{method}'") }
            })),
        }
    }

    pub(crate) fn record_security_denial_metric(
        &self,
        category: &str,
        actor: &str,
        reason: &str,
        tenant: Option<String>,
    ) {
        self.record_security_denial(category, actor, reason, tenant);
    }

    pub(crate) fn record_auto_upload_lease(&self, ns: &str, key: &str, expires_at_unix: u64) {
        let mut guard = self
            .auto_upload_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry(ns.to_string())
            .or_default()
            .insert(key.to_string(), expires_at_unix);
    }

    pub(crate) fn snapshot_auto_upload_leases(&self, ns: &str) -> BTreeMap<String, u64> {
        self.auto_upload_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(ns)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn prune_expired_auto_upload_leases(&self, ns: &str, now_unix: u64) -> usize {
        let mut guard = self
            .auto_upload_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entries) = guard.get_mut(ns) else {
            return 0;
        };
        let before = entries.len();
        entries.retain(|_, exp| *exp > now_unix);
        before.saturating_sub(entries.len())
    }

    fn record_security_denial(
        &self,
        category: &str,
        actor: &str,
        reason: &str,
        tenant: Option<String>,
    ) {
        self.denial_context(category, actor, reason, tenant, None);
    }

    fn denial_context(
        &self,
        category: &str,
        actor: &str,
        reason: &str,
        tenant: Option<String>,
        cert: Option<&ShortLivedCert>,
    ) {
        let tenant_label = tenant.clone().unwrap_or_default();
        if tenant_label
            .split_once('/')
            .is_some_and(|(org, repo)| !org.is_empty() && !repo.is_empty())
        {
            use ket_workspace::security::{signal, Context, Kind};
            let kind = match category {
                "capability_escalation" if reason.contains("DeniedProtectedWitness") => {
                    Kind::ProtectedWitnessAttempt
                }
                "read_access_denied" => Kind::ReadProbe,
                "capability_escalation" | "information_flow_violation" => Kind::CapabilityDenial,
                _ => Kind::AuthFailure,
            };
            let context = Context::default().certificate(cert);
            let verified_actor = cert.map(|c| c.actor_id.clone()).or_else(|| {
                matches!(category, "read_access_denied" | "capability_escalation")
                    .then(|| self.telemetry.redaction_snapshot().redact_text(actor))
            });
            let (name, mut payload) = signal(
                kind,
                &context,
                match category {
                    "replay_attack" => "replay",
                    "invalid_signature" => "invalid_signature",
                    "revoked_crl" => "revoked",
                    "read_access_denied" => "read_denied",
                    _ => "denied",
                },
            );
            self.telemetry
                .redaction_snapshot()
                .redact_json_value(&mut payload);
            self.broadcast_repo_event(&tenant_label, &name, verified_actor, None, payload);
        }
        self.telemetry
            .record_security_denial(category, actor, reason, tenant);
        tracing::warn!(
            target: "ket.telemetry",
            event = "security_denial",
            category = category,
            actor = actor,
            reason = reason,
            tenant = %tenant_label,
        );
    }

    fn claim_nonce(
        &self,
        key: (String, String),
        timestamp: u64,
        now: u64,
    ) -> Result<bool, TenantError> {
        let expiry = timestamp.saturating_add(CERT_POP_MAX_SKEW_SECS);
        if let Some(shared) = self.metadata.coordination() {
            return Ok(shared.claim(&key.0, &key.1, expiry)?);
        }
        let mut cache = self
            .pop_nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, exp| *exp >= now);
        if cache.contains_key(&key) || cache.len() >= MAX_POP_NONCE_CACHE {
            return Ok(false);
        }
        cache.insert(key, expiry);
        Ok(true)
    }

    /// Organization identifiers never contain a slash. Repository keys always contain one.
    pub(crate) fn write_lock(&self, resource: &str) -> Result<WriteLock, TenantError> {
        if let Some(shared) = self.metadata.coordination() {
            return Ok(WriteLock::Shared {
                _guard: shared.lock(resource)?,
            });
        }
        let mut locks = self
            .write_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(WriteLock::Local(
            locks.entry(resource.to_owned()).or_default().clone(),
        ))
    }

    pub(crate) fn intake_stream(
        &self,
        ns: &str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, TenantError> {
        self.repo_event_hub(ns)
            .intake_streams
            .clone()
            .try_acquire_owned()
            .map_err(|_| TenantError::QuotaExceeded("Proposal stream limit reached".into()))
    }

    pub(crate) fn subscribe_intake_wake(&self, ns: &str, slug: &str) -> IntakeWakeSubscription {
        self.repo_event_hub(ns).subscribe_intake_wake(slug)
    }

    pub(crate) fn notify_intake_slugs(&self, ns: &str, slugs: &[String]) {
        if slugs.is_empty() || self.suppress_live_broadcast.load(Ordering::Acquire) {
            return;
        }
        let hub = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(ns)
            .cloned();
        if let Some(hub) = hub {
            if self.metadata.supports_fast_outbox_poll() {
                if let Err(e) = hub.relay_intake_wakes(false) {
                    tracing::warn!(%e, tenant = %ns, "intake wake relay after commit failed");
                    for slug in slugs {
                        hub.intake_wake.wake_slug(slug);
                    }
                }
            } else {
                for slug in slugs {
                    hub.intake_wake.wake_slug(slug);
                }
            }
        }
    }

    pub(crate) fn notify_all_intake_repos(&self) {
        if self.suppress_live_broadcast.load(Ordering::Acquire) {
            return;
        }
        let hubs: Vec<_> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for hub in hubs {
            hub.intake_wake.wake_repo();
        }
    }

    fn repo_event_hub(&self, ns: &str) -> Arc<RepoEventHub> {
        let mut hubs = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cap = self.event_replay_capacity.load(Ordering::Relaxed);
        hubs.entry(ns.to_string())
            .or_insert_with(|| {
                Arc::new(RepoEventHub::new(
                    self.metadata.clone(),
                    self.outbox_counters.clone(),
                    self.suppress_live_broadcast.clone(),
                    self.event_replay_capacity.clone(),
                    self.event_retention_secs.clone(),
                    ns.to_string(),
                    cap,
                ))
            })
            .clone()
    }

    pub(crate) fn broadcast_repo_event(
        &self,
        ns: &str,
        event_type: &str,
        actor_id: Option<String>,
        goal_id: Option<String>,
        payload: Value,
    ) {
        self.broadcast_repo_event_scoped(
            ns,
            event_type,
            actor_id,
            goal_id.map(|id| ket_core::PatchCorrelation {
                goal_id: Some(id),
                ..Default::default()
            }),
            payload,
            RepoEventScope::default(),
        );
    }

    fn broadcast_repo_event_scoped(
        &self,
        ns: &str,
        event_type: &str,
        actor_id: Option<String>,
        correlation: Option<ket_core::PatchCorrelation>,
        payload: Value,
        scope: RepoEventScope,
    ) {
        let hub = self.repo_event_hub(ns);
        hub.publish_scoped(event_type, actor_id, correlation, payload, scope);
    }

    fn load_verified_json_object<T: serde::de::DeserializeOwned>(
        &self,
        ns: &str,
        hash: &str,
    ) -> Result<T, TenantError> {
        validate_sha384(hash)?;
        let key = format!("{hash}.json");
        let bytes = self
            .objects
            .get_object(ns, &key)?
            .ok_or_else(|| TenantError::BadRequest(format!("missing required object {hash}")))?;
        if sha384_hex(&bytes) != hash {
            return Err(TenantError::BadRequest(format!(
                "corrupt object {hash} in namespace {ns}"
            )));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| TenantError::BadRequest(format!("invalid JSON in object {hash}: {e}")))
    }

    fn hydrate_checkpoint_graph(
        &self,
        ns: &str,
        cp: &FrontierCheckpoint,
    ) -> Result<SemanticGraph, TenantError> {
        let mut nodes = Vec::with_capacity(cp.node_headers.len());
        for (id, header) in &cp.node_headers {
            let mut node: SemanticNode = self.load_verified_json_object(ns, &header.blob_hash)?;
            if node.id != *id || node.id != header.id {
                return Err(TenantError::BadRequest(format!(
                    "node id mismatch in checkpoint for '{id}'"
                )));
            }
            if let Some(ref blob_ref) = node.blob_ref {
                self.verify_blob_ref_in_objects(ns, blob_ref)?;
            } else if let Some(asset_hash) = legacy_binary_asset_digest(&node) {
                validate_sha384(asset_hash)?;
                let asset_key = format!("{asset_hash}.bin");
                let asset_bytes = self.objects.get_object(ns, &asset_key)?.ok_or_else(|| {
                    TenantError::BadRequest(format!("missing binary asset {asset_hash}"))
                })?;
                if sha384_hex(&asset_bytes) != asset_hash {
                    return Err(TenantError::BadRequest(format!(
                        "corrupt binary asset {asset_hash}"
                    )));
                }
                node.body = encode_legacy_binary_asset_body(&asset_bytes);
            }
            nodes.push(node);
        }
        let graph = SemanticGraph::new(nodes);
        if graph.merkle_root_hex() != cp.merkle_root_hex {
            return Err(TenantError::BadRequest(
                "checkpoint Merkle root mismatch".into(),
            ));
        }
        Ok(graph)
    }

    fn load_repo_genesis_graph(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<SemanticGraph, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(SemanticGraph::default());
        };
        let cp: FrontierCheckpoint = self.load_verified_json_object(ns, &inv.genesis)?;
        self.hydrate_checkpoint_graph(ns, &cp)
    }

    fn load_repo_latest_graph(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<SemanticGraph, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(SemanticGraph::default());
        };
        let cp: FrontierCheckpoint = self.load_verified_json_object(ns, &inv.latest)?;
        self.hydrate_checkpoint_graph(ns, &cp)
    }

    fn load_repo_audit_entries(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<Vec<LogEntry>, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(inv.audit.len());
        for hash in &inv.audit {
            out.push(self.load_verified_json_object(ns, hash)?);
        }
        Ok(out)
    }

    pub(super) fn load_repo_mixed_audit_entries(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<Vec<ket_crypto::change_set::AuditLogEntry>, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(inv.audit.len());
        for hash in &inv.audit {
            let key = format!("{hash}.json");
            let bytes = self.objects.get_object(ns, &key)?.ok_or_else(|| {
                TenantError::Internal(format!("Missing audit object '{hash}' in '{ns}'"))
            })?;
            let entry = ket_crypto::change_set::parse_audit_log_object(&bytes)
                .map_err(TenantError::Internal)?;
            out.push(entry);
        }
        Ok(out)
    }
}

pub(super) fn build_hosted_proposal_selection(
    patch_ids: &[String],
    mixed_entries: &[ket_crypto::change_set::AuditLogEntry],
    catalog: &BTreeMap<String, CausalPatch>,
) -> (Option<ket_crypto::change_set::ProposalSelection>, bool) {
    if patch_ids.is_empty() {
        return (None, false);
    }
    let mut v2_meta: BTreeMap<String, (String, u32, String)> = BTreeMap::new();
    for entry in mixed_entries {
        match entry {
            ket_crypto::change_set::AuditLogEntry::V2(v2) => {
                for (idx, m) in v2.members.iter().enumerate() {
                    if let Ok(d) = ket_crypto::change_set::member_patch_digest_hex(m) {
                        v2_meta.insert(
                            m.patch_id.clone(),
                            (v2.envelope.change_set_id.clone(), idx as u32, d),
                        );
                    }
                }
            }
            ket_crypto::change_set::AuditLogEntry::V2Shredded(shredded) => {
                for (idx, m) in &shredded.retained_members {
                    if let Ok(d) = ket_crypto::change_set::member_patch_digest_hex(m) {
                        v2_meta.insert(
                            m.patch_id.clone(),
                            (shredded.envelope.change_set_id.clone(), *idx, d),
                        );
                    }
                }
            }
            ket_crypto::change_set::AuditLogEntry::V1(_) => {}
        }
    }
    let mut has_v2 = false;
    let mut members = Vec::with_capacity(patch_ids.len());
    for pid in patch_ids {
        if let Some((cs_id, member_index, patch_digest_sha512)) = v2_meta.get(pid) {
            has_v2 = true;
            members.push(ket_crypto::change_set::ProposalSelectionMember {
                change_set_id: cs_id.clone(),
                member_index: *member_index,
                patch_digest_sha512: patch_digest_sha512.clone(),
                patch_id: pid.clone(),
            });
        } else if let Some(patch) = catalog.get(pid) {
            let Ok(patch_digest_sha512) = ket_crypto::patch_digest_sha512(patch) else {
                return (None, has_v2);
            };
            members.push(ket_crypto::change_set::ProposalSelectionMember {
                change_set_id: format!("v1:{pid}"),
                member_index: 0,
                patch_digest_sha512,
                patch_id: pid.clone(),
            });
        } else {
            return (None, has_v2);
        }
    }
    (
        Some(ket_crypto::change_set::ProposalSelection {
            members,
            protocol_version: ket_crypto::change_set::PROTOCOL_VERSION,
        }),
        has_v2,
    )
}

fn map_storage_error(err: StorageError) -> TenantError {
    match err {
        StorageError::Conflict(msg) => TenantError::Conflict(msg),
        StorageError::NotFound(msg) => TenantError::NotFound(msg),
        StorageError::InvalidIdentifier(msg) => TenantError::BadRequest(msg),
        other => TenantError::Storage(other),
    }
}

fn validate_release_trust_root(root: &ReleaseTrustRoot) -> Result<(), TenantError> {
    if root.key_id.trim().is_empty() {
        return Err(TenantError::BadRequest(
            "Release trust root keyId must not be empty".into(),
        ));
    }
    if root.status != ReleaseTrustRootStatus::Active {
        return Err(TenantError::BadRequest(format!(
            "New release trust root '{}' must have active status",
            root.key_id
        )));
    }
    if root.total_capacity == 0 {
        return Err(TenantError::BadRequest(format!(
            "Release trust root '{}' must have non-zero totalCapacity",
            root.key_id
        )));
    }
    root.decode_wire().map_err(|e| {
        TenantError::BadRequest(format!("Invalid release trust root wire key: {e}"))
    })?;
    Ok(())
}

fn apply_verified_root_rotation(
    pinned: &mut Vec<ReleaseTrustRoot>,
    next_root: &ReleaseTrustRoot,
    rot: &ket_crypto::ReleaseRotationAttestation,
) -> Result<(), TenantError> {
    if rot.payload.new_key_id != next_root.key_id
        || rot.payload.new_hss_public_key_hex != next_root.hss_public_key_hex
    {
        return Err(TenantError::Forbidden(
            "Release rotation attestation successor does not match supplied trust root".into(),
        ));
    }
    let active_exists = pinned
        .iter()
        .any(|r| r.status == ReleaseTrustRootStatus::Active);
    let predecessor = pinned
        .iter()
        .find(|r| {
            let eligible = if active_exists {
                r.status == ReleaseTrustRootStatus::Active
            } else {
                r.status != ReleaseTrustRootStatus::Revoked
            };
            eligible
                && r.key_id == rot.payload.previous_key_id
                && r.hss_public_key_hex == rot.payload.previous_hss_public_key_hex
        })
        .ok_or_else(|| {
            TenantError::Forbidden(format!(
                "Release rotation attestation predecessor '{}' is not a currently pinned active trust root",
                rot.payload.previous_key_id
            ))
        })?;
    if !verify_release_rotation_attestation(&predecessor.hss_public_key_hex, rot) {
        return Err(TenantError::Forbidden(
            "Release rotation attestation cryptographic verification failed".into(),
        ));
    }
    for existing in pinned.iter_mut() {
        if existing.status == ReleaseTrustRootStatus::Active {
            existing.status = ReleaseTrustRootStatus::Archived;
            existing.rotated_at_unix = Some(rot.payload.rotated_at_unix);
            existing.superseded_by = Some(next_root.key_id.clone());
        }
    }
    pinned.push(next_root.clone());
    Ok(())
}

fn frontier_graph_sha512(merkle_root_hex: &str) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-merkle-frontier-v1:");
    h.update(merkle_root_hex.as_bytes());
    hex::encode(h.finalize())
}

fn frontier_id_matches(manifest_frontier_id: &str, expected_fid: &str) -> bool {
    manifest_frontier_id == expected_fid
        || manifest_frontier_id
            .rsplit_once('@')
            .is_some_and(|(env, fid)| !env.is_empty() && fid == expected_fid)
}

fn validate_sha384(hash: &str) -> Result<(), TenantError> {
    if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TenantError::BadRequest(format!(
            "invalid SHA-384 hash '{hash}'"
        )));
    }
    Ok(())
}

fn sha384_hex(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}

fn intersect_policies(a: &CapabilityPolicy, b: &CapabilityPolicy) -> CapabilityPolicy {
    ket_crypto::intersect_capability_policies(a, b)
}

fn policy_from_cert(cert: &ShortLivedCert) -> CapabilityPolicy {
    if let Some(ref scope) = cert.scope {
        CapabilityPolicy {
            allowed_nodes: if cert.allowed_nodes.is_empty() {
                vec!["*".to_string()]
            } else {
                cert.allowed_nodes.clone()
            },
            allowed_read_modules: scope.allowed_read_modules.clone(),
            allowed_secret_scopes: scope.allowed_secret_scopes.clone(),
            allow_new_network_effect: scope.allow_network_effects,
            allow_new_db_effect: scope.allow_db_effects,
            protected_witnesses: vec![],
            allow_protected_witness_edits: scope.allow_protected_witness_edits,
            can_approve_effects: scope.can_approve_effects,
            can_approve_protected_witnesses: scope.can_approve_protected_witnesses,
            can_approve_proposals: scope.can_approve_proposals,
            can_approve_tracks: scope.can_approve_tracks.clone(),
            can_issue_certs: scope.can_issue_certs,
            can_land_lens: scope.can_land_lens,
            can_sync_remote: scope.can_sync_remote,
            can_excise_actors: scope.can_excise_actors,
            can_manage_policy: false,
            can_attest_verification: false,
            can_manage_scopes: scope.can_manage_scopes,
            can_declassify: false,
            can_rotate_deks: scope.can_rotate_deks,
        }
    } else {
        CapabilityPolicy {
            allowed_nodes: if cert.allowed_nodes.is_empty() {
                vec!["*".to_string()]
            } else {
                cert.allowed_nodes.clone()
            },
            ..CapabilityPolicy::default()
        }
    }
}

fn effective_sync_actor_policy(
    repo_policy: &CapabilityPolicy,
    enrolled_policy: Option<&CapabilityPolicy>,
    cert: Option<&ShortLivedCert>,
) -> CapabilityPolicy {
    let mut pol = repo_policy.clone();
    if let Some(enrolled) = enrolled_policy {
        pol = intersect_policies(&pol, enrolled);
    }
    if let Some(c) = cert {
        pol = intersect_policies(&pol, &policy_from_cert(c));
    }
    pol
}

fn touched_targets_in_graph(graph: &SemanticGraph, patch: &CausalPatch) -> Vec<String> {
    let mut out = BTreeSet::new();
    for op in &patch.mutates {
        let target_id = op.target_node_id();
        out.insert(target_id.to_string());
        if let GraphOp::AddNode { node } = op {
            if let Some(ref fp) = node.file_path {
                out.insert(fp.to_string());
                out.insert(format!("suite:{fp}"));
            }
            if node.kind == NodeKind::Asset {
                out.insert(node.name.clone());
                out.insert(format!("suite:{}", node.name));
            }
        }
        if let Some(node) = graph.get_node(target_id) {
            if let Some(ref fp) = node.file_path {
                out.insert(fp.to_string());
                out.insert(format!("suite:{fp}"));
            }
            if node.kind == NodeKind::Asset {
                out.insert(node.name.clone());
                out.insert(format!("suite:{}", node.name));
            }
        }
    }
    out.into_iter().collect()
}

fn modules_covered(graph: &SemanticGraph, allowed_modules: &[String], patch: &CausalPatch) -> bool {
    let allowed = |module: &str| allows_pattern(allowed_modules, module);
    for op in &patch.mutates {
        let in_scope = match op {
            GraphOp::AddNode { node } => allowed(&node.module),
            _ => graph
                .get_node(op.target_node_id())
                .is_some_and(|node| allowed(&node.module)),
        };
        if !in_scope
            || matches!(op, GraphOp::MoveNode { target_module, .. } if !allowed(target_module))
        {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn authorize_hosted_synced_patch(
    repo: &RepoRecord,
    org_policy: &OrgCapabilityPolicy,
    pushed_tracks: Option<&TracksConfig>,
    default_landing: &str,
    repo_policy: &CapabilityPolicy,
    repo_require_approval: bool,
    allowed_tracks: &[String],
    allowed_modules: &[String],
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    graph: &SemanticGraph,
    patch: &CausalPatch,
) -> Result<(), String> {
    let target_track = patch
        .authorization
        .as_ref()
        .map_or(default_landing, |a| a.target_track.as_str());
    if !allows_pattern(allowed_tracks, target_track) {
        return Err(format!(
            "Patch '{}' targets track '{target_track}' outside org/repo allowedTracks",
            patch.id
        ));
    }
    if !modules_covered(graph, allowed_modules, patch) {
        return Err(format!(
            "Patch '{}' mutates module outside org/repo allowedModules",
            patch.id
        ));
    }

    let author_cert = verified_certs.get(&patch.author);
    if let Some(scope) = author_cert.and_then(|c| c.scope.as_ref()) {
        scope.check_goal(patch)?;
        if !allows_pattern(&scope.allowed_tracks, target_track) {
            return Err(format!(
                "Patch '{}' targets track '{target_track}' outside author certificate scope",
                patch.id
            ));
        }
        if !modules_covered(graph, &scope.allowed_modules, patch) {
            return Err(format!(
                "Patch '{}' mutates module outside author certificate scope",
                patch.id
            ));
        }
    }

    let author_policy = effective_sync_actor_policy(
        repo_policy,
        repo.enrolled_policies.get(&patch.author),
        author_cert,
    );
    if repo.restrictions.held.contains_key(&patch.id) {
        return Err("Patch held".into());
    }
    let chain = verified_certs
        .values()
        .map(|c| (c.cert_id.clone(), c.clone()))
        .collect();
    let author_requires_approval =
        repo.restrictions
            .stepped(&patch.author, author_cert, &chain, unix_now())
            || repo_require_approval
            || author_cert
                .and_then(|c| c.scope.as_ref())
                .is_some_and(|s| s.require_approval);
    let track_requires_approval = pushed_tracks
        .and_then(|cfg| cfg.definitions.get(target_track))
        .map_or_else(
            || {
                repo.track_state
                    .tracks
                    .get(target_track)
                    .is_some_and(|t| t.require_approval)
            },
            |def| def.require_approval,
        )
        || org_policy
            .effective_track_policy(target_track)
            .require_approval;

    if (author_requires_approval || track_requires_approval) && !patch.co_signed {
        return Err(format!(
            "Patch '{}' requires independent co-signer approval",
            patch.id
        ));
    }

    let touched = touched_targets_in_graph(graph, patch);
    let decision = authorize_patch_with_context(&author_policy, patch, &[], &touched);
    if decision != AuthDecision::Allowed {
        return Err(format!(
            "Capability policy rejected synced patch '{}': {decision:?}",
            patch.id
        ));
    }

    let needs_cosign = patch.co_signed
        || patch
            .authorization
            .as_ref()
            .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());
    if needs_cosign {
        let auth = patch.authorization.as_ref().ok_or_else(|| {
            format!(
                "Co-signed patch '{}' missing LandingAuthorization envelope",
                patch.id
            )
        })?;
        let cosigner_id = auth
            .cosigner_id
            .as_deref()
            .ok_or_else(|| format!("Co-signed patch '{}' missing cosignerId", patch.id))?;
        let cosigner_cert = verified_certs.get(cosigner_id);
        if let Some(scope) = cosigner_cert.and_then(|c| c.scope.as_ref()) {
            if !modules_covered(graph, &scope.allowed_modules, patch) {
                return Err(format!(
                    "Co-signer '{cosigner_id}' certificate module scope does not cover patch '{}'",
                    patch.id
                ));
            }
            if !allows_pattern(&scope.allowed_tracks, target_track) {
                return Err(format!(
                    "Co-signer '{cosigner_id}' certificate track scope does not cover '{target_track}' for patch '{}'",
                    patch.id
                ));
            }
        }
        let cosigner_policy = effective_sync_actor_policy(
            repo_policy,
            repo.enrolled_policies.get(cosigner_id),
            cosigner_cert,
        );
        authorize_cosigner_with_context(
            &author_policy,
            author_requires_approval,
            cosigner_id,
            &cosigner_policy,
            patch,
            target_track,
            track_requires_approval,
            &[],
            &touched,
        )?;
    }

    Ok(())
}

fn collect_entry_actors(entry: &LogEntry) -> Vec<&str> {
    let mut actors = Vec::with_capacity(4);
    actors.push(entry.patch.author.as_str());
    if let Some(ref principal) = entry.patch.principal {
        if !principal.actor_id.is_empty() && !actors.contains(&principal.actor_id.as_str()) {
            actors.push(principal.actor_id.as_str());
        }
        if !principal.delegated_by.is_empty() && !actors.contains(&principal.delegated_by.as_str())
        {
            actors.push(principal.delegated_by.as_str());
        }
    }
    if let Some(cosigner) = entry
        .patch
        .authorization
        .as_ref()
        .and_then(|a| a.cosigner_id.as_deref())
        .filter(|s| !s.is_empty())
    {
        if !actors.contains(&cosigner) {
            actors.push(cosigner);
        }
    }
    actors
}

fn validate_patch_causal_parents(
    patch: &CausalPatch,
    committed_ids: &HashSet<String>,
    batch_ids: &HashSet<String>,
) -> Result<(), String> {
    ket_core::validate_metadata(&patch.metadata)?;
    let superseded: BTreeSet<&str> = patch
        .mutates
        .iter()
        .filter_map(|op| match op {
            GraphOp::ResolveSuperposition { supersedes, .. } => {
                Some(supersedes.iter().map(String::as_str))
            }
            _ => None,
        })
        .flatten()
        .collect();
    for parent in &patch.parents {
        if !committed_ids.contains(parent)
            && !batch_ids.contains(parent)
            && !superseded.contains(parent.as_str())
        {
            return Err(format!(
                "Patch '{}' references unknown causal parent '{parent}'",
                patch.id
            ));
        }
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct ObjectStoreChunkResolver<'a> {
    objects: &'a Arc<dyn ObjectStore>,
    ns: &'a str,
}

impl ChunkResolver for ObjectStoreChunkResolver<'_> {
    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>, String> {
        validate_sha512_hex(sha512)?;
        let key = format!("chunk-{sha512}.bin");
        let bytes = self
            .objects
            .get_object(self.ns, &key)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("missing chunk {sha512}"))?;
        if sha512_hex(&bytes) != sha512 {
            return Err(format!("corrupt chunk {sha512}"));
        }
        Ok(bytes)
    }

    fn get_manifest(&self, manifest_sha512: &str) -> Result<ChunkManifest, String> {
        validate_sha512_hex(manifest_sha512)?;
        let key = format!("manifest-{manifest_sha512}.json");
        let raw = self
            .objects
            .get_object(self.ns, &key)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("missing manifest {manifest_sha512}"))?;
        if sha512_hex(&raw) != manifest_sha512 {
            return Err(format!("corrupt manifest {manifest_sha512}"));
        }
        let manifest: ChunkManifest = serde_json::from_slice(&raw)
            .map_err(|e| format!("invalid manifest {manifest_sha512}: {e}"))?;
        manifest.validate_structure()?;
        Ok(manifest)
    }

    fn has_chunk(&self, sha512: &str) -> bool {
        validate_sha512_hex(sha512).is_ok()
            && self
                .objects
                .has_object(self.ns, &format!("chunk-{sha512}.bin"))
                .unwrap_or(false)
    }

    fn reconstruct_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, String> {
        blob_ref.validate()?;
        let mf_hash = blob_ref
            .chunk_manifest
            .as_deref()
            .ok_or_else(|| format!("BlobRef {} missing chunk_manifest", blob_ref.sha512))?;
        let manifest = self.get_manifest(mf_hash)?;
        manifest.verify_matches_blob_ref(mf_hash, blob_ref)?;
        StorageCodecRegistry::default().reconstruct_from_manifest(&manifest, self)
    }
}

impl ket_workspace::security::SecuritySink for RepoEventHub {
    fn emit(
        &self,
        kind: ket_workspace::security::Kind,
        actor: Option<String>,
        context: &ket_workspace::security::Context,
        detail: &'static str,
    ) {
        let (name, payload) = ket_workspace::security::signal(kind, context, detail);
        self.publish_scoped(name, actor, None, payload, RepoEventScope::default());
    }
}

impl TenantManager {
    pub fn security_forwarder(&self, caller: &TenantCaller) -> ket_workspace::security::Forwarder {
        ket_workspace::security::Forwarder(Some(
            self.repo_event_hub(&format!("{}/{}", caller.org, caller.repo)),
        ))
    }

    pub fn security_response(
        &self,
        caller: &TenantCaller,
        args: &Value,
    ) -> Result<Value, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let invalid = || TenantError::BadRequest("Invalid security action or target".into());
        let denied = || TenantError::Forbidden("Independent authorized signature required".into());
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(invalid)?;
        let who = &caller.actor_id;
        if self.ca.cert_scoped_in_repo(who, &ns) {
            return Err(denied());
        }
        let pk = repo.enrolled_keys.get(who).ok_or_else(denied)?;
        let mut keys = KeyRegistry::default();
        keys.register_public_key(who, pk);
        let key = keys.get(who).ok_or_else(denied)?;
        let policy = self.effective_read_policy(caller)?;
        if self.ca.checked_crl()?.entries.iter().any(|entry| {
            entry.actor_id.as_deref() == Some(who.as_str()) && entry.revoked_at <= unix_now()
        }) {
            return Err(denied());
        }
        let action = args["action"].as_str().ok_or_else(invalid)?;
        let preview = action == "preview";
        if !caller.can_write
            || !caller.can_manage_policy
            || if preview {
                !policy.can_excise_actors || !policy_is_unrestricted_for_reads(&policy)
            } else {
                !policy.can_manage_policy
            }
        {
            return Err(denied());
        }
        let id = args["target"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or_else(invalid)?;
        let now = unix_now();
        let until = if args["expiresAt"].is_null() {
            u64::MAX
        } else {
            args["expiresAt"]
                .as_u64()
                .filter(|t| *t > now)
                .ok_or_else(invalid)?
        };
        let owner = match action {
            "quarantine" => {
                if repo.restrictions.held.contains_key(id) {
                    return Err(invalid());
                }
                if let Some(p) = repo.track_state.patch_catalog.get(id) {
                    p.author.clone()
                } else {
                    let patch: CausalPatch =
                        serde_json::from_value(args["patch"].clone()).map_err(|_| invalid())?;
                    if patch.id != id {
                        return Err(invalid());
                    }
                    let mut authors = KeyRegistry::default();
                    authors.register_public_key(
                        &patch.author,
                        repo.enrolled_keys.get(&patch.author).ok_or_else(denied)?,
                    );
                    if !verify_patch_signature(
                        &patch,
                        authors.get(&patch.author).ok_or_else(denied)?,
                    ) {
                        return Err(denied());
                    }
                    patch.author
                }
            }
            "release" => repo
                .restrictions
                .held
                .get(id)
                .cloned()
                .ok_or_else(invalid)?,
            "step-up" | "preview" => id.to_owned(),
            "step-up-cert" => {
                self.ca
                    .certificate(id)
                    .filter(|c| {
                        c.scope
                            .as_ref()
                            .is_some_and(|scope| allows_pattern(&scope.allowed_repos, &ns))
                    })
                    .or_else(|| {
                        repo.inventory
                            .as_ref()
                            .and_then(|inv| inv.certs.iter().find(|c| c.cert_id == id))
                            .cloned()
                    })
                    .ok_or_else(invalid)?
                    .actor_id
            }
            _ => return Err(invalid()),
        };
        if &owner == who || repo.enrolled_keys.get(&owner) == Some(pk) {
            return Err(denied());
        }
        let workspace = hosted_workspace_id(&caller.org, &caller.repo);
        let frontier = repo
            .latest_frontier
            .clone()
            .unwrap_or_else(|| "genesis".into());
        let target = json!({"action":action,"target":id,"owner":owner,"expiresAt":until,"version":repo.version});
        let prepare = args["prepareOnly"] == true;
        let (nonce, timestamp) = if prepare {
            (
                ket_workspace::workspace::generate_action_nonce().map_err(TenantError::Internal)?,
                now,
            )
        } else {
            (
                args["nonce"]
                    .as_str()
                    .filter(|n| {
                        !n.is_empty() && n.len() <= 128 && n.bytes().all(|b| b.is_ascii_graphic())
                    })
                    .ok_or_else(invalid)?
                    .to_owned(),
                args["timestamp"].as_u64().ok_or_else(invalid)?,
            )
        };
        let bytes = ket_crypto::canonical_rpc_action_payload(
            "ket_security_response",
            &workspace,
            &frontier,
            who,
            &target,
            &nonce,
            timestamp,
        )
        .map_err(TenantError::BadRequest)?;
        if prepare {
            use base64::Engine as _;
            if preview {
                let mut challenges = self
                    .preview_challenges
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                challenges.retain(|_, expiry| *expiry >= now);
                if challenges.len() >= MAX_POP_NONCE_CACHE {
                    return Err(denied());
                }
                challenges.insert(
                    hex::encode(Sha384::digest(&bytes)),
                    timestamp.saturating_add(CERT_POP_MAX_SKEW_SECS),
                );
            }
            return Ok(
                json!({"ok":true,"workspaceId":workspace,"frontier":frontier,"target":target,"nonce":nonce,"timestamp":timestamp,"canonicalPayloadB64":base64::engine::general_purpose::STANDARD.encode(bytes)}),
            );
        }
        if timestamp.abs_diff(now) > CERT_POP_MAX_SKEW_SECS
            || !key.verify_bytes(&bytes, args["signature"].as_str().ok_or_else(denied)?)
        {
            return Err(denied());
        }
        repo.restrictions.nonces.retain(|_, expiry| *expiry >= now);
        if repo
            .restrictions
            .nonces
            .insert(nonce, timestamp.saturating_add(CERT_POP_MAX_SKEW_SECS))
            .is_some()
        {
            return Err(denied());
        }
        let result = if preview {
            let challenge = hex::encode(Sha384::digest(&bytes));
            if self
                .preview_challenges
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&challenge)
                .is_none_or(|expiry| expiry < now)
            {
                return Err(denied());
            }
            let genesis = self.load_repo_genesis_graph(&ns, &repo)?;
            let entries = self.load_repo_audit_entries(&ns, &repo)?;
            let part = ket_crypto::partition_entries_for_excision(Some(&genesis), &entries, id);
            ket_workspace::security::preview(
                &part,
                &repo.track_state.tracks,
                &repo.track_state.proposals,
            )
        } else {
            match action {
                "quarantine" => {
                    repo.restrictions.held.insert(id.into(), owner);
                }
                "release" => {
                    repo.restrictions.held.remove(id);
                }
                _ => repo.restrictions.tighten(
                    &owner,
                    (action == "step-up-cert").then_some(id),
                    until,
                ),
            }
            json!({"ok":true,"target":target})
        };
        if !preview {
            let (name, payload) = ket_workspace::security::signal(
                ket_workspace::security::Kind::Response,
                &ket_workspace::security::Context {
                    frontier_id: Some(frontier),
                    ..Default::default()
                },
                "signed_response",
            );
            let staged = vec![PendingRepoEvent::public(
                ns,
                name,
                Some(who.clone()),
                None,
                payload,
            )];
            let (_, committed) = self
                .metadata
                .compare_and_swap_repo_with_events(
                    repo.version,
                    repo,
                    staged,
                    self.outbox_retention(),
                )
                .map_err(map_storage_error)?;
            self.notify_committed_events(&committed);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod intake_wake_tests {
    use super::IntakeWakeHub;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn intake_wake_hub_is_scoped_race_free_and_cleans_up_on_drop() {
        let hub = Arc::new(IntakeWakeHub::new());
        assert!(!hub.has_subscribers());

        let mut sub_a = hub.subscribe("external-a");
        let mut sub_b = hub.subscribe("external-b");
        assert!(hub.has_subscribers());
        assert_eq!(hub.slugs.lock().unwrap().len(), 2);

        hub.wake_slug("external-a");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sub_a.wait())
                .await
                .is_ok_and(|ok| ok),
            "slug-a must wake immediately when notified between subscribe and wait"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), sub_b.wait())
                .await
                .is_err(),
            "slug-b must not wake for slug-a updates"
        );

        sub_a.mark_seen();
        hub.wake_slug("external-a");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sub_a.wait())
                .await
                .is_ok_and(|ok| ok),
            "slug-a must wake immediately when notified after mark_seen"
        );

        sub_a.mark_seen();
        sub_b.mark_seen();
        hub.wake_repo();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sub_a.wait())
                .await
                .is_ok_and(|ok| ok)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sub_b.wait())
                .await
                .is_ok_and(|ok| ok)
        );

        drop(sub_a);
        assert!(hub.has_subscribers());
        assert_eq!(hub.slugs.lock().unwrap().len(), 1);
        drop(sub_b);
        assert!(!hub.has_subscribers());
        assert!(hub.slugs.lock().unwrap().is_empty());
    }
}
