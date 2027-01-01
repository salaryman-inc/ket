//! Durable per-store committed-state semantic event journal, scoped filtering, live
//! permission redaction, and bounded backpressure replay for the optional per-user service (`#415`).
//!
//! All committed workspace transitions—symbols, dependencies, verifications, proposals,
//! superpositions, goals, releases, security/excision changes, and registered lens drift—flow
//! through one strictly ordered per-store journal (`.ket/service-events.json`, Level 4 leaf lock
//! `.ket/service-events.lock`) mirrored into the store's MCP [`EventHub`] with identical
//! `streamEpoch`, monotonic `seq`, and stable `eventId` values.

use super::operations::SubscribeResponse;
use super::paths::refuse_symlink;
use crate::server::{EventHub, EventRecord, EventScopeMetadata, LifecycleClock, Snapshot};
use crate::service_ipc::{
    compute_subscription_scope_digest_for_filter, encode_sealed_cursor_token,
    plan_bound_cursor_resume, validate_caller_id, validate_workspace_id, BoundSubscriptionCursor,
    CursorResetReason, CursorResumeContext, CursorResumeDecision, DecodedCursorToken,
    ResumeSubscriptionResponse, SealedCursorPayload, SemanticEventCategory, SubscriptionFilter,
    VerifiedCallerAuthority,
};
use crate::workspace::{
    classify_node_read_access, compute_lens_drift, effective_file_path, finality_events,
    load_lens_registry, valid_goal_id, KetWorkspaceServer, LensDriftReport, LensDriftState,
    LocalLensManifest, NodeReadAccess,
};
use crate::{WorkspaceError, WorkspaceResult};
use ket_core::{
    event_types, finality_event_type, EdgeKind, EventReplayBuffer, FrontierId, KetEvent, NodeId,
    ReplayPlan, SemanticGraph, SemanticNode, KET_EVENT_SCHEMA_VERSION,
};
use ket_crypto::persistence::write_private;
use ket_crypto::{allows_pattern, fast_sha256, CapabilityPolicy, CertScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

/// Schema version for `.ket/service-events.json`.
pub const SERVICE_EVENTS_SCHEMA_VERSION: u32 = 1;

/// Default bounded maximum number of events delivered in one `/v1/subscriptions/resume` batch.
pub const DEFAULT_RESUME_MAX_EVENTS: usize = 64;

/// Hard upper bound on `maxEvents` accepted by `/v1/subscriptions/resume`.
pub const MAX_RESUME_MAX_EVENTS: usize = 256;

/// Default bounded serialized byte budget for one `/v1/subscriptions/resume` batch.
pub const DEFAULT_RESUME_MAX_BYTES: usize = 65_536;

/// Minimum serialized byte budget accepted by `/v1/subscriptions/resume`.
pub const MIN_RESUME_MAX_BYTES: usize = 512;

/// Hard upper bound on `maxBytes` accepted by `/v1/subscriptions/resume`.
pub const MAX_RESUME_MAX_BYTES: usize = 512_000;

const SERVICE_EVENTS_FILE: &str = "service-events.json";
const SERVICE_EVENTS_LOCK: &str = "service-events.lock";
const LENS_MANIFEST_REL: &str = ".ket-lens/manifest.json";
const SCOPED_FRONTIER_LABEL: &str = "scoped";

/// Compute a stable opaque lens identifier (`lens_<16 hex>`) that never leaks host paths.
pub fn opaque_lens_id(workspace_id: &str, canonical_lens_path: &Path) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"ket-lens-id-v1:");
    input.extend_from_slice(workspace_id.as_bytes());
    input.push(0);
    input.extend_from_slice(canonical_lens_path.to_string_lossy().as_bytes());
    let digest = fast_sha256(&input);
    format!("lens_{}", hex::encode(&digest[..8]))
}

/// Persisted snapshot of one registered lens's drift state (free of filesystem paths or key paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensDriftSnapshot {
    pub lens_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tracks: Vec<String>,
    pub report: LensDriftReport,
}

/// Per-node access classification metadata stored on events so confidentiality and opaque rules
/// remain enforced even after a workspace unloads or a node is later removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredNodeAccess {
    pub node_id: String,
    pub symbol: String,
    pub module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidentiality_scope: Option<String>,
    #[serde(default)]
    pub is_opaque: bool,
    #[serde(default)]
    pub is_secret: bool,
    #[serde(default)]
    pub is_confidential: bool,
}

impl StoredNodeAccess {
    fn from_node(node: &SemanticNode) -> Self {
        let confidentiality_scope = node.confidentiality_scope().map(str::to_owned).or_else(|| {
            node.secret_metadata
                .as_ref()
                .map(|m| m.scope_id.clone())
        });
        Self {
            node_id: node.id.clone(),
            symbol: format!("{}::{}", node.module, node.name),
            module: node.module.to_string(),
            confidentiality_scope,
            is_opaque: node.is_opaque_scope(),
            is_secret: node.kind.is_secret(),
            is_confidential: node.is_confidential(),
        }
    }

    fn permitted_for(&self, policy: &CapabilityPolicy, cert_scope: Option<&CertScope>) -> bool {
        if !module_readable_by_caller(policy, cert_scope, &self.module) {
            return false;
        }
        if self.is_opaque || self.is_secret {
            if let Some(ref scope_id) = self.confidentiality_scope {
                return policy.allows_secret_scope(scope_id);
            }
            return false;
        }
        true
    }
}

/// Structured committed symbol change item stored in `symbol.changed` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSymbolChange {
    pub change_kind: String,
    pub access: StoredNodeAccess,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_module: Option<String>,
    #[serde(default)]
    pub signature_changed: bool,
    #[serde(default)]
    pub contract_changed: bool,
}

/// Structured committed dependency change item stored in `dependency.changed` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDependencyChange {
    pub change_kind: String,
    pub edge_kind: String,
    pub from: StoredNodeAccess,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<StoredNodeAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_specifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_clause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_name: Option<String>,
}

/// Per-goal access metadata stored on events so restricted subscribers never learn hidden
/// `goalId` values or metadata for Goals touching restricted modules or opaque nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGoalAccess {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affected_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_access: Vec<StoredNodeAccess>,
}

impl StoredGoalAccess {
    fn permitted_for(&self, policy: &CapabilityPolicy, cert_scope: Option<&CertScope>) -> bool {
        let all_nodes_ok = self
            .node_access
            .iter()
            .all(|na| na.permitted_for(policy, cert_scope));
        if !all_nodes_ok {
            return false;
        }
        if caller_has_wildcard_read(policy, cert_scope) {
            return true;
        }
        !self.affected_modules.is_empty()
            && self
                .affected_modules
                .iter()
                .all(|m| module_readable_by_caller(policy, cert_scope, m))
    }
}

/// Serializable per-event scope metadata persisted alongside each [`StoredSemanticEvent`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredEventScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_frontier: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub changed_node_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub removed_node_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_symbols: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_tracks: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_goal_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub goal_access: BTreeMap<String, StoredGoalAccess>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_proposals: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_patch_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_owner_actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lens_allowed_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lens_allowed_tracks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_access: Vec<StoredNodeAccess>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_changes: Vec<StoredSymbolChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_changes: Vec<StoredDependencyChange>,
    #[serde(default)]
    pub history_rewritten: bool,
    #[serde(default)]
    pub access_changed: bool,
    #[serde(default)]
    pub offline_gap: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub confidentiality_touched_modules: BTreeSet<String>,
    #[serde(default)]
    pub global_crl_or_policy_change: bool,
}

/// Durably persisted committed semantic event record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSemanticEvent {
    pub schema_version: u32,
    pub seq: u64,
    pub event_id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub category: SemanticEventCategory,
    pub workspace_id: String,
    pub timestamp_unix_secs: u64,
    pub frontier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    pub payload: Value,
    #[serde(default)]
    pub scope: StoredEventScope,
}

impl StoredSemanticEvent {
    /// Convert into an [`EventRecord`] for the unified MCP [`EventHub`].
    pub(crate) fn to_event_record(&self) -> EventRecord {
        let mut event = KetEvent {
            schema_version: self.schema_version,
            seq: self.seq,
            event_id: self.event_id.clone(),
            event_type: self.event_type.clone(),
            timestamp_unix_secs: self.timestamp_unix_secs,
            tenant: self.workspace_id.clone(),
            actor_id: self.actor_id.clone(),
            goal_id: self.goal_id.clone(),
            session_id: None,
            metadata: BTreeMap::new(),
            payload: self.payload.clone(),
        };
        if event.schema_version == 0 {
            event.schema_version = KET_EVENT_SCHEMA_VERSION;
        }
        let mut touched_lens_ids = BTreeSet::new();
        if let Some(ref lid) = self.scope.lens_id {
            touched_lens_ids.insert(lid.clone());
        }
        EventRecord {
            event,
            scope: EventScopeMetadata {
                frontier: self.frontier.clone(),
                previous_frontier: self.scope.previous_frontier.clone(),
                changed_node_ids: self.scope.changed_node_ids.clone(),
                removed_node_ids: self.scope.removed_node_ids.clone(),
                touched_symbols: self.scope.touched_symbols.clone(),
                touched_modules: self.scope.touched_modules.clone(),
                touched_tracks: self.scope.touched_tracks.clone(),
                touched_goal_ids: self.scope.touched_goal_ids.clone(),
                touched_proposals: self.scope.touched_proposals.clone(),
                touched_patch_ids: self.scope.touched_patch_ids.clone(),
                touched_lens_ids,
                history_rewritten: self.scope.history_rewritten,
                access_changed: self.scope.access_changed,
            },
        }
    }
}

/// Persisted committed-state watermarks checked on store reload.
///
/// Detects offline proposal, verification, finality, goal, superposition, track, or release
/// transitions that cannot be losslessly reconstructed without an explicit gap reset.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedStateWatermarks {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposals_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracks_topology_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_journal_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality_digests: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goals_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superpositions_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_patches_digest: Option<String>,
}

impl PersistedStateWatermarks {
    fn from_snapshot(snap: &Snapshot) -> Self {
        let proposals_val = json!({
            "proposals": snap.tracks["proposals"],
            "emittedEvents": snap.tracks["emittedEvents"],
            "feedbackCount": snap.proposal_feedback_count,
        });
        let tracks_topology_val = json!({
            "defaultLanding": snap.tracks["defaultLanding"],
            "defaultProposalBase": snap.tracks["defaultProposalBase"],
            "tracks": snap.tracks["tracks"].as_array().map(|arr| {
                arr.iter()
                    .map(|t| {
                        json!({
                            "name": t["name"],
                            "requireApproval": t["requireApproval"],
                            "integrateFrom": t["integrateFrom"],
                            "downstreamTracks": t["downstreamTracks"],
                            "minVerificationTier": t["minVerificationTier"],
                            "allowedBuilderIds": t["allowedBuilderIds"],
                            "secretScope": t["secretScope"],
                        })
                    })
                    .collect::<Vec<_>>()
            }),
        });
        let mut finality_digests = BTreeMap::new();
        for (pid, rec) in &snap.finality.records {
            finality_digests.insert(pid.clone(), digest_serializable(rec));
        }
        let superpositions_val = json!({
            "activeSuperpositions": snap.active_superpositions,
            "activeCausalConflicts": snap.active_causal_conflicts,
            "escalations": snap.escalations,
        });
        Self {
            proposals_digest: Some(digest_serializable(&proposals_val)),
            tracks_topology_digest: Some(digest_serializable(&tracks_topology_val)),
            proposal_journal_digest: Some(digest_serializable(&snap.proposal_journal_events)),
            finality_digests: Some(finality_digests),
            quarantined_digest: Some(digest_serializable(&snap.quarantined_patches)),
            goals_digest: Some(digest_serializable(&snap.goals)),
            superpositions_digest: Some(digest_serializable(&superpositions_val)),
            releases_digest: Some(digest_serializable(&snap.releases)),
            pending_patches_digest: Some(digest_serializable(&snap.pending_patch_ids)),
        }
    }

    const fn is_complete(&self) -> bool {
        self.proposals_digest.is_some()
            && self.tracks_topology_digest.is_some()
            && self.proposal_journal_digest.is_some()
            && self.finality_digests.is_some()
            && self.quarantined_digest.is_some()
            && self.goals_digest.is_some()
            && self.superpositions_digest.is_some()
            && self.releases_digest.is_some()
            && self.pending_patches_digest.is_some()
    }
}

fn digest_serializable<T: Serialize>(value: &T) -> String {
    let raw = serde_json::to_vec(value).unwrap_or_default();
    hex::encode(fast_sha256(&raw))
}

fn parse_frontier_step(frontier: &str) -> Option<u64> {
    frontier.strip_prefix('F')?.parse::<u64>().ok()
}

/// Durable on-disk bounded event log state persisted at `<store_root>/.ket/service-events.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DurableEventLogState {
    pub schema_version: u32,
    pub workspace_id: String,
    pub stream_epoch: String,
    pub latest_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_authority_fingerprint: Option<String>,
    #[serde(default)]
    pub last_excised_count: usize,
    #[serde(default)]
    pub last_watermarks: PersistedStateWatermarks,
    #[serde(default)]
    pub last_lens_drifts: BTreeMap<String, LensDriftSnapshot>,
    pub capacity: usize,
    #[serde(default)]
    pub events: Vec<StoredSemanticEvent>,
}

/// Read-only committed workspace capture acquired under Level 3 `.ket/lock` and released
/// before acquiring Level 4 `.ket/service-events.lock`.
pub(crate) struct CommittedWorkspaceCapture {
    pub(crate) snapshot: Snapshot,
    pub(crate) lens_drifts: BTreeMap<String, LensDriftSnapshot>,
}

/// Capture an immutable [`Snapshot`] and read-only registered lens drift snapshots under `.ket/lock`.
pub(crate) fn capture_committed_workspace(
    ws: &mut KetWorkspaceServer,
) -> WorkspaceResult<CommittedWorkspaceCapture> {
    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
    let snapshot = Snapshot::capture(ws).map_err(WorkspaceError::from_legacy_message)?;
    let lens_drifts = capture_lens_drift_snapshots(ws);
    Ok(CommittedWorkspaceCapture {
        snapshot,
        lens_drifts,
    })
}

fn capture_lens_drift_snapshots(ws: &KetWorkspaceServer) -> BTreeMap<String, LensDriftSnapshot> {
    let mut out = BTreeMap::new();
    let Ok(registry) = load_lens_registry(&ws.store_root) else {
        return out;
    };
    let workspace_id = ws.workspace_id();
    let local_frontier = ws.repo.frontier_id();
    for entry in registry.lenses {
        let manifest_path = entry.path.join(LENS_MANIFEST_REL);
        if !manifest_path.is_file() {
            continue;
        }
        let Ok(manifest) = LocalLensManifest::load(&entry.path) else {
            continue;
        };
        let excision_predates_base = !ws.excised_patch_ids.is_empty()
            && !ws.repo.frontier_snapshots.contains_key(&manifest.base_frontier)
            && !ws.repo.frontier_tips.contains_key(&manifest.base_frontier);
        let report = compute_lens_drift(&manifest, &local_frontier, excision_predates_base);
        let lens_id = opaque_lens_id(&workspace_id, &entry.path);
        let actor_id = manifest.actor_id.or(entry.actor_id);
        let goal_id = manifest.goal_id.or(entry.goal_id);
        out.insert(
            lens_id.clone(),
            LensDriftSnapshot {
                lens_id,
                actor_id,
                goal_id,
                allowed_modules: entry.allowed_modules,
                allowed_tracks: entry.allowed_tracks,
                report,
            },
        );
    }
    out
}

fn acquire_event_journal_lock(store_root: &Path) -> WorkspaceResult<File> {
    let ket_dir = store_root.join(".ket");
    fs::create_dir_all(&ket_dir)
        .map_err(|e| WorkspaceError::from_io_error("Create .ket directory for service events", &e))?;
    let lock_path = ket_dir.join(SERVICE_EVENTS_LOCK);
    refuse_symlink(&lock_path)?;
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| WorkspaceError::from_io_error("Open .ket/service-events.lock", &e))?;
    file.lock()
        .map_err(|e| WorkspaceError::from_io_error("Lock .ket/service-events.lock", &e))?;
    Ok(file)
}

fn event_journal_path(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join(SERVICE_EVENTS_FILE)
}

/// Unified per-store durable event journal and synchronized MCP [`EventHub`].
pub(crate) struct StoreEventStream {
    store_root: PathBuf,
    workspace_id: String,
    stream_epoch: String,
    capacity: usize,
    buffer: EventReplayBuffer<StoredSemanticEvent>,
    event_hub: EventHub,
    last_snapshot: Option<Snapshot>,
    last_observed_revision: Option<String>,
    last_observed_frontier: Option<String>,
    last_observed_merkle_root: Option<String>,
    last_authority_fingerprint: Option<String>,
    last_excised_count: usize,
    last_watermarks: PersistedStateWatermarks,
    last_lens_drifts: BTreeMap<String, LensDriftSnapshot>,
}

impl StoreEventStream {
    /// Load durable per-store event journal state from `<store_root>/.ket/service-events.json`
    /// or initialize a fresh stream if none exists yet.
    pub(crate) fn open_or_load(
        store_root: &Path,
        workspace_id: &str,
        capacity: usize,
    ) -> WorkspaceResult<Self> {
        let cap = capacity.max(1);
        let _lock = acquire_event_journal_lock(store_root)?;
        let path = event_journal_path(store_root);
        refuse_symlink(&path)?;

        if path.is_file() {
            let bytes = fs::read(&path)
                .map_err(|e| WorkspaceError::from_io_error("Read .ket/service-events.json", &e))?;
            if let Ok(state) = serde_json::from_slice::<DurableEventLogState>(&bytes) {
                if state.schema_version == SERVICE_EVENTS_SCHEMA_VERSION
                    && state.workspace_id == workspace_id
                    && !state.stream_epoch.trim().is_empty()
                {
                    let persisted_pairs: Vec<(u64, StoredSemanticEvent)> =
                        state.events.into_iter().map(|e| (e.seq, e)).collect();
                    let buffer =
                        EventReplayBuffer::from_persisted(cap, state.latest_seq, persisted_pairs);
                    let hub_pairs: Vec<(u64, EventRecord)> = buffer
                        .entries_snapshot()
                        .into_iter()
                        .map(|(seq, ev)| (seq, ev.to_event_record()))
                        .collect();
                    let event_hub = EventHub::from_persisted(
                        workspace_id,
                        state.stream_epoch.clone(),
                        cap,
                        buffer.latest_seq(),
                        hub_pairs,
                    );
                    return Ok(Self {
                        store_root: store_root.to_path_buf(),
                        workspace_id: workspace_id.to_owned(),
                        stream_epoch: state.stream_epoch,
                        capacity: cap,
                        buffer,
                        event_hub,
                        last_snapshot: None,
                        last_observed_revision: state.last_observed_revision,
                        last_observed_frontier: state.last_observed_frontier,
                        last_observed_merkle_root: state.last_observed_merkle_root,
                        last_authority_fingerprint: state.last_authority_fingerprint,
                        last_excised_count: state.last_excised_count,
                        last_watermarks: state.last_watermarks,
                        last_lens_drifts: state.last_lens_drifts,
                    });
                }
            }
        }

        let event_hub = EventHub::new(workspace_id, cap);
        let stream_epoch = crate::service_ipc::random_hex(8)
            .unwrap_or_else(|_| event_hub.stream_epoch().to_owned());
        let synced_hub = EventHub::from_persisted(workspace_id, stream_epoch.clone(), cap, 0, Vec::new());
        let stream = Self {
            store_root: store_root.to_path_buf(),
            workspace_id: workspace_id.to_owned(),
            stream_epoch,
            capacity: cap,
            buffer: EventReplayBuffer::new(cap),
            event_hub: synced_hub,
            last_snapshot: None,
            last_observed_revision: None,
            last_observed_frontier: None,
            last_observed_merkle_root: None,
            last_authority_fingerprint: None,
            last_excised_count: 0,
            last_watermarks: PersistedStateWatermarks::default(),
            last_lens_drifts: BTreeMap::new(),
        };
        stream.persist_locked()?;
        Ok(stream)
    }

    pub(crate) fn stream_epoch(&self) -> &str {
        &self.stream_epoch
    }

    pub(crate) const fn event_hub(&self) -> &EventHub {
        &self.event_hub
    }

    pub(crate) const fn buffer(&self) -> &EventReplayBuffer<StoredSemanticEvent> {
        &self.buffer
    }

    pub(crate) fn cursor_window(&self) -> (String, u64, u64) {
        (
            self.stream_epoch.clone(),
            self.buffer.earliest_available_seq(),
            self.buffer.latest_seq(),
        )
    }

    pub(crate) const fn has_baseline_snapshot(&self) -> bool {
        self.last_snapshot.is_some()
    }

    pub(crate) const fn last_snapshot(&self) -> Option<&Snapshot> {
        self.last_snapshot.as_ref()
    }

    fn persist_locked(&self) -> WorkspaceResult<()> {
        let path = event_journal_path(&self.store_root);
        refuse_symlink(&path)?;
        let events: Vec<StoredSemanticEvent> = self
            .buffer
            .entries_snapshot()
            .into_iter()
            .map(|(_, ev)| ev)
            .collect();
        let state = DurableEventLogState {
            schema_version: SERVICE_EVENTS_SCHEMA_VERSION,
            workspace_id: self.workspace_id.clone(),
            stream_epoch: self.stream_epoch.clone(),
            latest_seq: self.buffer.latest_seq(),
            last_observed_revision: self.last_observed_revision.clone(),
            last_observed_frontier: self.last_observed_frontier.clone(),
            last_observed_merkle_root: self.last_observed_merkle_root.clone(),
            last_authority_fingerprint: self.last_authority_fingerprint.clone(),
            last_excised_count: self.last_excised_count,
            last_watermarks: self.last_watermarks.clone(),
            last_lens_drifts: self.last_lens_drifts.clone(),
            capacity: self.capacity,
            events,
        };
        let encoded = serde_json::to_vec(&state)
            .map_err(|e| WorkspaceError::general(format!("Encode service-events.json: {e}")))?;
        write_private(&path, &encoded, true).map_err(WorkspaceError::from_legacy_message)
    }

    fn append_event(&mut self, draft: DraftSemanticEvent, now_unix: u64) {
        let workspace_id = self.workspace_id.clone();
        let event_type = draft.event_type;
        let category = draft.category;
        let frontier = draft.frontier;
        let merkle_root = draft.merkle_root;
        let actor_id = draft.actor_id;
        let goal_id = draft.goal_id;
        let payload = draft.payload;
        let scope = draft.scope;
        let (_seq, stored) = self.buffer.push_with(|seq| {
            let event_id = ket_core::generate_event_id(&workspace_id, seq, &event_type, now_unix);
            StoredSemanticEvent {
                schema_version: KET_EVENT_SCHEMA_VERSION,
                seq,
                event_id,
                event_type,
                category,
                workspace_id,
                timestamp_unix_secs: now_unix,
                frontier,
                merkle_root,
                actor_id,
                goal_id,
                payload,
                scope,
            }
        });
        self.event_hub.push_persisted_record(stored.to_event_record());
    }

    /// Observe committed workspace state and emit strictly ordered semantic events for any
    /// newly committed symbol, dependency, verification, proposal, superposition, goal, release,
    /// security/excision, or lens drift transitions.
    pub(crate) fn sync_committed_state(
        &mut self,
        capture: CommittedWorkspaceCapture,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<usize> {
        let now_unix = clock.now_unix_secs();
        let curr_merkle = capture.snapshot.graph.nodes.merkle_root_hex();
        let curr_watermarks = PersistedStateWatermarks::from_snapshot(&capture.snapshot);
        let mut drafts: Vec<DraftSemanticEvent> = Vec::new();
        let mut state_changed = false;

        if let Some(ref prev) = self.last_snapshot {
            let prev_merkle = prev.graph.nodes.merkle_root_hex();
            if prev.revision != capture.snapshot.revision
                || prev_merkle != curr_merkle
                || prev.authority_fingerprint != capture.snapshot.authority_fingerprint
                || prev.excised != capture.snapshot.excised
                || self.last_watermarks != curr_watermarks
            {
                derive_snapshot_diff_events(prev, &capture.snapshot, &mut drafts);
                state_changed = true;
            }
        } else if let Some(ref prev_rev) = self.last_observed_revision {
            let watermarks_changed = self.last_watermarks != curr_watermarks;
            if prev_rev != &capture.snapshot.revision
                || self.last_observed_frontier.as_deref()
                    != Some(capture.snapshot.frontier.as_str())
                || self.last_observed_merkle_root.as_deref() != Some(curr_merkle.as_str())
                || self.last_authority_fingerprint.as_deref()
                    != Some(capture.snapshot.authority_fingerprint.as_str())
                || self.last_excised_count != capture.snapshot.excised.len()
                || watermarks_changed
            {
                derive_reloaded_transition_events(
                    prev_rev,
                    self.last_observed_frontier.as_deref(),
                    self.last_observed_merkle_root.as_deref(),
                    self.last_authority_fingerprint.as_deref(),
                    self.last_excised_count,
                    &self.last_watermarks,
                    &curr_watermarks,
                    &capture.snapshot,
                    &mut drafts,
                );
                state_changed = true;
            }
        } else {
            state_changed = true;
        }

        let lens_changed = derive_lens_drift_events(
            &self.last_lens_drifts,
            &capture.lens_drifts,
            &capture.snapshot.frontier,
            &curr_merkle,
            &mut drafts,
        );
        if lens_changed {
            state_changed = true;
        }

        let emitted = drafts.len();
        if emitted > 0 || state_changed {
            let _lock = acquire_event_journal_lock(&self.store_root)?;
            for draft in drafts {
                self.append_event(draft, now_unix);
            }
            self.last_observed_revision = Some(capture.snapshot.revision.clone());
            self.last_observed_frontier = Some(capture.snapshot.frontier.clone());
            self.last_observed_merkle_root = Some(curr_merkle);
            self.last_authority_fingerprint = Some(capture.snapshot.authority_fingerprint.clone());
            self.last_excised_count = capture.snapshot.excised.len();
            self.last_watermarks = curr_watermarks;
            self.last_lens_drifts = capture.lens_drifts;
            self.persist_locked()?;
        }
        self.last_snapshot = Some(capture.snapshot);
        Ok(emitted)
    }

    /// Persist and broadcast an authorized background synchronization event (`sync.*`)
    /// directly through this store's ordered durable journal and live MCP [`EventHub`].
    pub(crate) fn append_external_sync_event(
        &mut self,
        event_type: String,
        category: SemanticEventCategory,
        frontier: String,
        merkle_root: Option<String>,
        payload: Value,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<()> {
        let now_unix = clock.now_unix_secs();
        let draft = DraftSemanticEvent {
            event_type,
            category,
            frontier,
            merkle_root,
            actor_id: None,
            goal_id: None,
            payload,
            scope: StoredEventScope::default(),
        };
        let _lock = acquire_event_journal_lock(&self.store_root)?;
        self.append_event(draft, now_unix);
        self.persist_locked()?;
        Ok(())
    }
}

struct DraftSemanticEvent {
    event_type: String,
    category: SemanticEventCategory,
    frontier: String,
    merkle_root: Option<String>,
    actor_id: Option<String>,
    goal_id: Option<String>,
    payload: Value,
    scope: StoredEventScope,
}

fn is_dependency_manifest_name(file_path: &str) -> bool {
    let base = Path::new(file_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(file_path);
    matches!(
        base,
        "Cargo.toml"
            | "Cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "pyproject.toml"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "Gemfile"
            | "Gemfile.lock"
    )
}

const fn edge_kind_str(kind: &EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Calls => "calls",
        EdgeKind::UsesType => "uses_type",
        EdgeKind::Reads => "reads",
        EdgeKind::Implements => "implements",
        EdgeKind::UsesResource => "uses_resource",
        EdgeKind::OrderedAfter => "ordered_after",
        EdgeKind::EffectNet => "effect_net",
        EdgeKind::EffectDb => "effect_db",
        EdgeKind::EffectFs => "effect_fs",
        EdgeKind::EffectEnv => "effect_env",
        EdgeKind::References => "references",
        EdgeKind::DerivedFrom => "derived_from",
    }
}

fn index_nodes_into_scope(
    curr: &Snapshot,
    prev_graph: Option<&SemanticGraph>,
    node_ids: impl IntoIterator<Item = NodeId>,
    scope: &mut StoredEventScope,
) {
    let mut seen_access: BTreeSet<String> = scope
        .node_access
        .iter()
        .map(|a| a.node_id.clone())
        .collect();
    for nid in node_ids {
        let curr_node = curr.graph.get_node(&nid);
        let prev_node = prev_graph.and_then(|g| g.get_node(&nid));
        if let Some(node) = curr_node {
            scope.changed_node_ids.insert(nid.clone());
            scope.touched_modules.insert(node.module.to_string());
            scope
                .touched_symbols
                .insert(format!("{}::{}", node.module, node.name));
            scope.touched_symbols.insert(node.name.clone());
            for old_name in &node.previous_names {
                scope
                    .touched_symbols
                    .insert(format!("{}::{old_name}", node.module));
                scope.touched_symbols.insert(old_name.clone());
            }
            if seen_access.insert(node.id.clone()) {
                scope.node_access.push(StoredNodeAccess::from_node(node));
            }
        } else if prev_node.is_some() {
            scope.removed_node_ids.insert(nid.clone());
        }
        if let Some(old) = prev_node {
            scope.touched_modules.insert(old.module.to_string());
            scope
                .touched_symbols
                .insert(format!("{}::{}", old.module, old.name));
            scope.touched_symbols.insert(old.name.clone());
            if seen_access.insert(old.id.clone()) {
                scope.node_access.push(StoredNodeAccess::from_node(old));
            }
        }
    }
}

fn index_goal_into_scope(
    curr: &Snapshot,
    prev: Option<&Snapshot>,
    goal_id: &str,
    scope: &mut StoredEventScope,
) {
    scope.touched_goal_ids.insert(goal_id.to_owned());
    let mut ga = scope.goal_access.remove(goal_id).unwrap_or_default();
    let mut seen_nodes: BTreeSet<String> = ga.node_access.iter().map(|n| n.node_id.clone()).collect();
    let mut snaps: Vec<&Snapshot> = vec![curr];
    if let Some(p) = prev {
        snaps.push(p);
    }
    for snap in snaps {
        if let Some(goals) = snap.goals.as_array() {
            for goal in goals {
                if goal["goalId"].as_str() != Some(goal_id) {
                    continue;
                }
                if let Some(mods) = goal["affectedModules"].as_array() {
                    for m in mods.iter().filter_map(Value::as_str) {
                        ga.affected_modules.insert(m.to_owned());
                    }
                }
                if let Some(pids) = goal["patchIds"].as_array() {
                    for pid in pids.iter().filter_map(Value::as_str) {
                        if let Some(targets) = snap.patch_targets.get(pid) {
                            for nid in targets {
                                if let Some(node) = snap.graph.get_node(nid) {
                                    ga.affected_modules.insert(node.module.to_string());
                                    if seen_nodes.insert(node.id.clone()) {
                                        ga.node_access.push(StoredNodeAccess::from_node(node));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    scope.goal_access.insert(goal_id.to_owned(), ga);
}

fn index_patch_into_scope(
    curr: &Snapshot,
    prev: Option<&Snapshot>,
    patch_id: &str,
    scope: &mut StoredEventScope,
) {
    scope.touched_patch_ids.insert(patch_id.to_owned());
    let patch_goal_id = curr
        .patch_meta
        .get(patch_id)
        .or_else(|| prev.and_then(|p| p.patch_meta.get(patch_id)))
        .and_then(|(_, tags)| tags.goal_id.clone());
    if let Some(ref gid) = patch_goal_id {
        index_goal_into_scope(curr, prev, gid, scope);
    }
    let targets: Vec<NodeId> = curr
        .patch_targets
        .get(patch_id)
        .or_else(|| prev.and_then(|p| p.patch_targets.get(patch_id)))
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    if let Some(ref gid) = patch_goal_id {
        let ga = scope.goal_access.entry(gid.clone()).or_default();
        let mut seen: BTreeSet<String> = ga.node_access.iter().map(|n| n.node_id.clone()).collect();
        for nid in &targets {
            if let Some(node) = curr
                .graph
                .get_node(nid)
                .or_else(|| prev.and_then(|p| p.graph.get_node(nid)))
            {
                ga.affected_modules.insert(node.module.to_string());
                if seen.insert(node.id.clone()) {
                    ga.node_access.push(StoredNodeAccess::from_node(node));
                }
            }
        }
    }
    index_nodes_into_scope(curr, prev.map(|p| &p.graph), targets, scope);
    let mut snaps: Vec<&Snapshot> = vec![curr];
    if let Some(p) = prev {
        snaps.push(p);
    }
    for snap in snaps {
        if let Some(tracks) = snap.tracks["tracks"].as_array() {
            for track in tracks {
                let Some(name) = track["name"].as_str() else {
                    continue;
                };
                if track["patchIds"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(patch_id)))
                {
                    scope.touched_tracks.insert(name.to_owned());
                }
            }
        }
        if let Some(proposals) = snap.tracks["proposals"].as_array() {
            for prop in proposals {
                if prop["patchIds"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(patch_id)))
                {
                    if let Some(slug) = prop["slug"].as_str() {
                        scope.touched_proposals.insert(slug.to_owned());
                    }
                    if let Some(track) = prop["baseTrack"].as_str() {
                        scope.touched_tracks.insert(track.to_owned());
                    }
                }
            }
        }
    }
}

fn index_proposal_slug_into_scope(
    curr: &Snapshot,
    prev: Option<&Snapshot>,
    slug: &str,
    scope: &mut StoredEventScope,
) {
    scope.touched_proposals.insert(slug.to_owned());
    let mut snaps: Vec<&Snapshot> = vec![curr];
    if let Some(p) = prev {
        snaps.push(p);
    }
    for snap in snaps {
        if let Some(proposals) = snap.tracks["proposals"].as_array() {
            for prop in proposals {
                if prop["slug"].as_str() != Some(slug) {
                    continue;
                }
                if let Some(track) = prop["baseTrack"].as_str() {
                    scope.touched_tracks.insert(track.to_owned());
                }
                if let Some(patch_ids) = prop["patchIds"].as_array() {
                    for pid in patch_ids.iter().filter_map(Value::as_str) {
                        index_patch_into_scope(curr, prev, pid, scope);
                    }
                }
            }
        }
        if let Some(goals) = snap.goals.as_array() {
            for goal in goals {
                if goal["proposalSlugs"]
                    .as_array()
                    .is_some_and(|slugs| slugs.iter().any(|s| s.as_str() == Some(slug)))
                {
                    if let Some(gid) = goal["goalId"].as_str() {
                        index_goal_into_scope(curr, prev, gid, scope);
                    }
                }
            }
        }
    }
}

fn compute_symbol_and_dependency_diffs(
    prev_graph: &SemanticGraph,
    curr_graph: &SemanticGraph,
    diff_node_ids: &BTreeSet<NodeId>,
) -> (Vec<StoredSymbolChange>, Vec<StoredDependencyChange>) {
    let mut symbol_changes = Vec::new();
    let mut dep_changes = Vec::new();

    for nid in diff_node_ids {
        let prev_node = prev_graph.get_node(nid);
        let curr_node = curr_graph.get_node(nid);

        match (prev_node, curr_node) {
            (None, Some(curr)) => {
                let access = StoredNodeAccess::from_node(curr);
                symbol_changes.push(StoredSymbolChange {
                    change_kind: "added".to_owned(),
                    access: access.clone(),
                    previous_symbol: None,
                    previous_module: None,
                    signature_changed: true,
                    contract_changed: true,
                });
                for edge in &curr.edges {
                    let to_access = curr_graph
                        .get_node(&edge.to)
                        .or_else(|| prev_graph.get_node(&edge.to))
                        .map(StoredNodeAccess::from_node);
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "added".to_owned(),
                        edge_kind: edge_kind_str(&edge.kind).to_owned(),
                        from: access.clone(),
                        to: to_access,
                        external_specifier: if curr_graph.get_node(&edge.to).is_none() {
                            Some(edge.to.to_string())
                        } else {
                            None
                        },
                        external_clause: None,
                        manifest_name: None,
                    });
                }
                for imp in &curr.external_imports {
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "added".to_owned(),
                        edge_kind: "external_import".to_owned(),
                        from: access.clone(),
                        to: None,
                        external_specifier: Some(imp.specifier.to_string()),
                        external_clause: Some(imp.clause.to_string()),
                        manifest_name: None,
                    });
                }
                if let Some(fp) = effective_file_path(curr) {
                    if is_dependency_manifest_name(&fp) {
                        let base = Path::new(&fp)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&fp)
                            .to_owned();
                        dep_changes.push(StoredDependencyChange {
                            change_kind: "manifest_added".to_owned(),
                            edge_kind: "manifest".to_owned(),
                            from: access,
                            to: None,
                            external_specifier: None,
                            external_clause: None,
                            manifest_name: Some(base),
                        });
                    }
                }
            }
            (Some(prev), None) => {
                let access = StoredNodeAccess::from_node(prev);
                symbol_changes.push(StoredSymbolChange {
                    change_kind: "removed".to_owned(),
                    access: access.clone(),
                    previous_symbol: None,
                    previous_module: None,
                    signature_changed: true,
                    contract_changed: true,
                });
                for edge in &prev.edges {
                    let to_access = curr_graph
                        .get_node(&edge.to)
                        .or_else(|| prev_graph.get_node(&edge.to))
                        .map(StoredNodeAccess::from_node);
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "removed".to_owned(),
                        edge_kind: edge_kind_str(&edge.kind).to_owned(),
                        from: access.clone(),
                        to: to_access,
                        external_specifier: if curr_graph.get_node(&edge.to).is_none()
                            && prev_graph.get_node(&edge.to).is_none()
                        {
                            Some(edge.to.to_string())
                        } else {
                            None
                        },
                        external_clause: None,
                        manifest_name: None,
                    });
                }
                for imp in &prev.external_imports {
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "removed".to_owned(),
                        edge_kind: "external_import".to_owned(),
                        from: access.clone(),
                        to: None,
                        external_specifier: Some(imp.specifier.to_string()),
                        external_clause: Some(imp.clause.to_string()),
                        manifest_name: None,
                    });
                }
                if let Some(fp) = effective_file_path(prev) {
                    if is_dependency_manifest_name(&fp) {
                        let base = Path::new(&fp)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&fp)
                            .to_owned();
                        dep_changes.push(StoredDependencyChange {
                            change_kind: "manifest_removed".to_owned(),
                            edge_kind: "manifest".to_owned(),
                            from: access,
                            to: None,
                            external_specifier: None,
                            external_clause: None,
                            manifest_name: Some(base),
                        });
                    }
                }
            }
            (Some(prev), Some(curr)) => {
                let access = StoredNodeAccess::from_node(curr);
                let change_kind = if prev.module != curr.module {
                    "moved"
                } else if prev.name != curr.name {
                    "renamed"
                } else {
                    "modified"
                };
                let prev_sym = (prev.module != curr.module || prev.name != curr.name)
                    .then(|| format!("{}::{}", prev.module, prev.name));
                let prev_mod = (prev.module != curr.module).then(|| prev.module.to_string());
                symbol_changes.push(StoredSymbolChange {
                    change_kind: change_kind.to_owned(),
                    access: access.clone(),
                    previous_symbol: prev_sym,
                    previous_module: prev_mod,
                    signature_changed: prev.contract.signature != curr.contract.signature,
                    contract_changed: prev.contract != curr.contract,
                });

                let prev_edges: BTreeSet<(String, &'static str)> = prev
                    .edges
                    .iter()
                    .map(|e| (e.to.to_string(), edge_kind_str(&e.kind)))
                    .collect();
                let curr_edges: BTreeSet<(String, &'static str)> = curr
                    .edges
                    .iter()
                    .map(|e| (e.to.to_string(), edge_kind_str(&e.kind)))
                    .collect();

                for (to_id, kind_str) in curr_edges.difference(&prev_edges) {
                    let to_access = curr_graph
                        .get_node(to_id)
                        .or_else(|| prev_graph.get_node(to_id))
                        .map(StoredNodeAccess::from_node);
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "added".to_owned(),
                        edge_kind: (*kind_str).to_owned(),
                        from: access.clone(),
                        to: to_access.clone(),
                        external_specifier: to_access.is_none().then(|| to_id.clone()),
                        external_clause: None,
                        manifest_name: None,
                    });
                }
                for (to_id, kind_str) in prev_edges.difference(&curr_edges) {
                    let to_access = curr_graph
                        .get_node(to_id)
                        .or_else(|| prev_graph.get_node(to_id))
                        .map(StoredNodeAccess::from_node);
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "removed".to_owned(),
                        edge_kind: (*kind_str).to_owned(),
                        from: access.clone(),
                        to: to_access.clone(),
                        external_specifier: to_access.is_none().then(|| to_id.clone()),
                        external_clause: None,
                        manifest_name: None,
                    });
                }

                let prev_imps: BTreeSet<(String, String)> = prev
                    .external_imports
                    .iter()
                    .map(|i| (i.specifier.to_string(), i.clause.to_string()))
                    .collect();
                let curr_imps: BTreeSet<(String, String)> = curr
                    .external_imports
                    .iter()
                    .map(|i| (i.specifier.to_string(), i.clause.to_string()))
                    .collect();
                for (spec, clause) in curr_imps.difference(&prev_imps) {
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "added".to_owned(),
                        edge_kind: "external_import".to_owned(),
                        from: access.clone(),
                        to: None,
                        external_specifier: Some(spec.clone()),
                        external_clause: Some(clause.clone()),
                        manifest_name: None,
                    });
                }
                for (spec, clause) in prev_imps.difference(&curr_imps) {
                    dep_changes.push(StoredDependencyChange {
                        change_kind: "removed".to_owned(),
                        edge_kind: "external_import".to_owned(),
                        from: access.clone(),
                        to: None,
                        external_specifier: Some(spec.clone()),
                        external_clause: Some(clause.clone()),
                        manifest_name: None,
                    });
                }

                if let Some(fp) = effective_file_path(curr) {
                    if is_dependency_manifest_name(&fp) && prev.body != curr.body {
                        let base = Path::new(&fp)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&fp)
                            .to_owned();
                        dep_changes.push(StoredDependencyChange {
                            change_kind: "manifest_modified".to_owned(),
                            edge_kind: "manifest".to_owned(),
                            from: access,
                            to: None,
                            external_specifier: None,
                            external_clause: None,
                            manifest_name: Some(base),
                        });
                    }
                }
            }
            (None, None) => {}
        }
    }

    (symbol_changes, dep_changes)
}

fn diff_track_names_between(curr: &Snapshot, prev: &Snapshot) -> BTreeSet<String> {
    let mut prev_map: BTreeMap<&str, &Value> = BTreeMap::new();
    if let Some(arr) = prev.tracks["tracks"].as_array() {
        for t in arr {
            if let Some(name) = t["name"].as_str() {
                prev_map.insert(name, t);
            }
        }
    }
    let mut curr_map: BTreeMap<&str, &Value> = BTreeMap::new();
    if let Some(arr) = curr.tracks["tracks"].as_array() {
        for t in arr {
            if let Some(name) = t["name"].as_str() {
                curr_map.insert(name, t);
            }
        }
    }
    let mut changed = BTreeSet::new();
    for (name, val) in &curr_map {
        if prev_map.get(name) != Some(val) {
            changed.insert((*name).to_owned());
        }
    }
    for name in prev_map.keys() {
        if !curr_map.contains_key(name) {
            changed.insert((*name).to_owned());
        }
    }
    changed
}

fn diff_goal_ids_between(curr: &Snapshot, prev: &Snapshot) -> BTreeSet<String> {
    let mut prev_map: BTreeMap<&str, &Value> = BTreeMap::new();
    if let Some(arr) = prev.goals.as_array() {
        for g in arr {
            if let Some(id) = g["goalId"].as_str() {
                prev_map.insert(id, g);
            }
        }
    }
    let mut curr_map: BTreeMap<&str, &Value> = BTreeMap::new();
    if let Some(arr) = curr.goals.as_array() {
        for g in arr {
            if let Some(id) = g["goalId"].as_str() {
                curr_map.insert(id, g);
            }
        }
    }
    let mut changed = BTreeSet::new();
    for (id, val) in &curr_map {
        if prev_map.get(id) != Some(val) {
            changed.insert((*id).to_owned());
        }
    }
    for id in prev_map.keys() {
        if !curr_map.contains_key(id) {
            changed.insert((*id).to_owned());
        }
    }
    changed
}

#[allow(clippy::too_many_lines)]
fn derive_snapshot_diff_events(
    prev: &Snapshot,
    curr: &Snapshot,
    out: &mut Vec<DraftSemanticEvent>,
) {
    let (latest_actor, latest_goal) = if curr.latest_patch_id == prev.latest_patch_id {
        (None, None)
    } else {
        curr.latest_patch_id
            .as_deref()
            .and_then(|pid| curr.patch_meta.get(pid))
            .map_or((None, None), |(actor, tags)| {
                (Some(actor.clone()), tags.goal_id.clone())
            })
    };
    let pending_id = curr
        .pending_patch_ids
        .iter()
        .rev()
        .find(|id| !prev.patch_meta.contains_key(*id))
        .cloned();
    let pending_meta = pending_id.as_deref().and_then(|id| curr.patch_meta.get(id));
    let changed_tracks = diff_track_names_between(curr, prev);
    let changed_goals = diff_goal_ids_between(curr, prev);
    let curr_merkle = curr.graph.nodes.merkle_root_hex();
    let prev_merkle = prev.graph.nodes.merkle_root_hex();
    let diff_node_ids = if curr_merkle == prev_merkle {
        BTreeSet::new()
    } else {
        prev.graph.diff_node_ids(&curr.graph)
    };
    let (symbol_changes, dep_changes) = if diff_node_ids.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        compute_symbol_and_dependency_diffs(&prev.graph, &curr.graph, &diff_node_ids)
    };

    for bundle in &curr.escalations {
        if !prev.escalations.iter().any(|old| {
            old["nodeId"] == bundle["nodeId"]
                && old["createdAt"] == bundle["createdAt"]
                && old["variants"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|v| &v["patchId"])
                    .eq(bundle["variants"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|v| &v["patchId"]))
        }) {
            let mut scope = StoredEventScope {
                previous_frontier: Some(prev.frontier.clone()),
                ..StoredEventScope::default()
            };
            if let Some(nid) = bundle["nodeId"].as_str() {
                index_nodes_into_scope(curr, Some(&prev.graph), [nid.to_owned()], &mut scope);
            }
                if let Some(variants) = bundle["variants"].as_array() {
                for variant in variants {
                    if let Some(pid) = variant["patchId"].as_str() {
                        index_patch_into_scope(curr, Some(prev), pid, &mut scope);
                    }
                    if let Some(gid) = variant["goalId"].as_str() {
                        index_goal_into_scope(curr, Some(prev), gid, &mut scope);
                    }
                }
            }
            out.push(DraftSemanticEvent {
                event_type: event_types::SUPERPOSITION_ESCALATED.to_owned(),
                category: SemanticEventCategory::Superposition,
                frontier: curr.frontier.clone(),
                merkle_root: Some(curr_merkle.clone()),
                actor_id: bundle["ownerActorId"].as_str().map(str::to_owned),
                goal_id: None,
                payload: bundle.clone(),
                scope,
            });
        }
    }

    if curr.frontier != prev.frontier {
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            ..StoredEventScope::default()
        };
        index_nodes_into_scope(
            curr,
            Some(&prev.graph),
            diff_node_ids.iter().cloned(),
            &mut scope,
        );
        scope.touched_tracks.extend(changed_tracks.iter().cloned());
        for gid in &changed_goals {
            index_goal_into_scope(curr, Some(prev), gid, &mut scope);
        }
        for (pid, (_, tags)) in &curr.patch_meta {
            if !prev.patch_meta.contains_key(pid) {
                scope.touched_patch_ids.insert(pid.clone());
                if let Some(ref gid) = tags.goal_id {
                    index_goal_into_scope(curr, Some(prev), gid, &mut scope);
                }
            }
        }
        if let Some(ref gid) = latest_goal {
            index_goal_into_scope(curr, Some(prev), gid, &mut scope);
        }
        if let Some(ref pid) = curr.latest_patch_id {
            index_patch_into_scope(curr, Some(prev), pid, &mut scope);
        }
        out.push(DraftSemanticEvent {
            event_type: event_types::FRONTIER_ADVANCED.to_owned(),
            category: SemanticEventCategory::Frontier,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: latest_actor.clone(),
            goal_id: latest_goal.clone(),
            payload: json!({
                "frontier": curr.frontier,
                "previousFrontier": prev.frontier,
                "merkleRoot": curr_merkle,
                "previousMerkleRoot": prev_merkle,
                "tips": curr.tips,
            }),
            scope: scope.clone(),
        });

        if !symbol_changes.is_empty() {
            let mut sym_scope = scope.clone();
            sym_scope.symbol_changes = symbol_changes;
            out.push(DraftSemanticEvent {
                event_type: event_types::SYMBOL_CHANGED.to_owned(),
                category: SemanticEventCategory::Symbol,
                frontier: curr.frontier.clone(),
                merkle_root: Some(curr_merkle.clone()),
                actor_id: latest_actor.clone(),
                goal_id: latest_goal.clone(),
                payload: json!({
                    "frontier": curr.frontier,
                    "previousFrontier": prev.frontier,
                    "merkleRoot": curr_merkle,
                }),
                scope: sym_scope,
            });
        }

        if !dep_changes.is_empty() {
            let mut dep_scope = StoredEventScope {
                previous_frontier: Some(prev.frontier.clone()),
                touched_tracks: scope.touched_tracks.clone(),
                touched_goal_ids: scope.touched_goal_ids.clone(),
                goal_access: scope.goal_access.clone(),
                touched_patch_ids: scope.touched_patch_ids.clone(),
                ..StoredEventScope::default()
            };
            for dep in &dep_changes {
                dep_scope.changed_node_ids.insert(dep.from.node_id.clone());
                dep_scope.touched_modules.insert(dep.from.module.clone());
                dep_scope.touched_symbols.insert(dep.from.symbol.clone());
                dep_scope.node_access.push(dep.from.clone());
                if let Some(ref to) = dep.to {
                    dep_scope.changed_node_ids.insert(to.node_id.clone());
                    dep_scope.touched_modules.insert(to.module.clone());
                    dep_scope.touched_symbols.insert(to.symbol.clone());
                    dep_scope.node_access.push(to.clone());
                }
            }
            dep_scope.dependency_changes = dep_changes;
            out.push(DraftSemanticEvent {
                event_type: event_types::DEPENDENCY_CHANGED.to_owned(),
                category: SemanticEventCategory::Dependency,
                frontier: curr.frontier.clone(),
                merkle_root: Some(curr_merkle.clone()),
                actor_id: latest_actor.clone(),
                goal_id: latest_goal.clone(),
                payload: json!({
                    "frontier": curr.frontier,
                    "previousFrontier": prev.frontier,
                    "merkleRoot": curr_merkle,
                }),
                scope: dep_scope,
            });
        }
    }

    if curr.active_superpositions != prev.active_superpositions
        || curr.active_causal_conflicts != prev.active_causal_conflicts
    {
        let prev_total = prev.active_superpositions.len() + prev.active_causal_conflicts.len();
        let curr_total = curr.active_superpositions.len() + curr.active_causal_conflicts.len();
        let event_type = if curr_total > prev_total {
            event_types::SUPERPOSITION_OPENED
        } else if curr_total == 0 && prev_total > 0 {
            event_types::SUPERPOSITION_RESOLVED
        } else {
            event_types::SUPERPOSITION_UPDATED
        };
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            ..StoredEventScope::default()
        };
        let mut sup_node_ids = BTreeSet::new();
        for sup in &curr.active_superpositions {
            if !prev.active_superpositions.contains(sup) {
                sup_node_ids.insert(sup.node_id.clone());
                for variant in &sup.variants {
                    index_patch_into_scope(curr, Some(prev), &variant.patch_id, &mut scope);
                    if let Some(ref gid) = variant.goal_id {
                        index_goal_into_scope(curr, Some(prev), gid, &mut scope);
                    }
                }
            }
        }
        for sup in &prev.active_superpositions {
            if !curr.active_superpositions.contains(sup) {
                sup_node_ids.insert(sup.node_id.clone());
                for variant in &sup.variants {
                    index_patch_into_scope(curr, Some(prev), &variant.patch_id, &mut scope);
                    if let Some(ref gid) = variant.goal_id {
                        index_goal_into_scope(curr, Some(prev), gid, &mut scope);
                    }
                }
            }
        }
        index_nodes_into_scope(curr, Some(&prev.graph), sup_node_ids, &mut scope);
        scope.touched_tracks.extend(changed_tracks.iter().cloned());
        out.push(DraftSemanticEvent {
            event_type: event_type.to_owned(),
            category: SemanticEventCategory::Superposition,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: pending_meta
                .map(|(a, _)| a.clone())
                .or_else(|| latest_actor.clone()),
            goal_id: pending_meta
                .and_then(|(_, t)| t.goal_id.clone())
                .or_else(|| latest_goal.clone()),
            payload: json!({
                "frontier": curr.frontier,
            }),
            scope,
        });
    }

    if curr.frontier == prev.frontier && curr.pending_patch_ids != prev.pending_patch_ids {
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            ..StoredEventScope::default()
        };
        if let Some(ref pid) = pending_id {
            index_patch_into_scope(curr, Some(prev), pid, &mut scope);
        }
        scope.touched_tracks.extend(changed_tracks.iter().cloned());
        out.push(DraftSemanticEvent {
            event_type: event_types::FRONTIER_PENDING.to_owned(),
            category: SemanticEventCategory::Frontier,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: pending_meta.map(|(a, _)| a.clone()),
            goal_id: pending_meta.and_then(|(_, t)| t.goal_id.clone()),
            payload: json!({ "frontier": curr.frontier }),
            scope,
        });
    }

    for (kind, label, proof) in crate::releases::additions(&prev.releases, &curr.releases) {
        out.push(DraftSemanticEvent {
            event_type: kind.to_owned(),
            category: SemanticEventCategory::Release,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: Some(proof.issuer.clone()),
            goal_id: None,
            payload: json!({ "label": label, "frontier": curr.frontier }),
            scope: StoredEventScope {
                previous_frontier: Some(prev.frontier.clone()),
                ..StoredEventScope::default()
            },
        });
    }

    let mut emitted_proposal_event = false;
    if let Some(curr_events) = curr.tracks["emittedEvents"].as_array() {
        let prev_len = prev.tracks["emittedEvents"].as_array().map_or(0, Vec::len);
        if curr_events.len() > prev_len {
            for ev in &curr_events[prev_len..] {
                let name = match ev["kind"].as_str() {
                    Some("created") => event_types::PROPOSAL_CREATED,
                    Some("revised") => event_types::PROPOSAL_REVISED,
                    Some("refreshed") => event_types::PROPOSAL_REFRESHED,
                    Some("approved") => event_types::PROPOSAL_APPROVED,
                    Some("integrated") => event_types::PROPOSAL_INTEGRATED,
                    Some("deleted") => event_types::PROPOSAL_DELETED,
                    _ => event_types::PROPOSAL_UPDATED,
                };
                let mut scope = StoredEventScope {
                    previous_frontier: Some(prev.frontier.clone()),
                    ..StoredEventScope::default()
                };
                if let Some(slug) = ev["slug"].as_str() {
                    index_proposal_slug_into_scope(curr, Some(prev), slug, &mut scope);
                }
                if let Some(track) = ev["baseTrack"]
                    .as_str()
                    .or_else(|| ev["track"].as_str())
                    .or_else(|| ev["toTrack"].as_str())
                {
                    scope.touched_tracks.insert(track.to_owned());
                }
                if let Some(gid) = ev["goalId"].as_str() {
                    index_goal_into_scope(curr, Some(prev), gid, &mut scope);
                }
                scope.touched_tracks.extend(changed_tracks.iter().cloned());
                out.push(DraftSemanticEvent {
                    event_type: name.to_owned(),
                    category: SemanticEventCategory::Proposal,
                    frontier: curr.frontier.clone(),
                    merkle_root: Some(curr_merkle.clone()),
                    actor_id: ev["actorId"]
                        .as_str()
                        .or_else(|| ev["approverId"].as_str())
                        .or_else(|| ev["author"].as_str())
                        .map(str::to_owned),
                    goal_id: ev["goalId"].as_str().map(str::to_owned),
                    payload: ev.clone(),
                    scope,
                });
                emitted_proposal_event = true;
            }
        }
    }

    for (slug, curr_journal) in &curr.proposal_journal_events {
        let prev_len = prev.proposal_journal_events.get(slug).map_or(0, Vec::len);
        if curr_journal.len() > prev_len {
            for ev in &curr_journal[prev_len..] {
                let mut scope = StoredEventScope {
                    previous_frontier: Some(prev.frontier.clone()),
                    ..StoredEventScope::default()
                };
                index_proposal_slug_into_scope(curr, Some(prev), slug, &mut scope);
                if let Some(ref gid) = ev.goal_id {
                    index_goal_into_scope(curr, Some(prev), gid, &mut scope);
                }
                if let Some(syms) = ev.payload["affectedSymbols"].as_array() {
                    let node_ids: Vec<NodeId> = syms
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect();
                    index_nodes_into_scope(curr, Some(&prev.graph), node_ids, &mut scope);
                }
                let mut payload = ev.payload.clone();
                if let Some(obj) = payload.as_object_mut() {
                    obj.entry("slug".to_owned()).or_insert_with(|| json!(slug));
                    obj.entry("frontier".to_owned())
                        .or_insert_with(|| json!(curr.frontier));
                }
                let category = SemanticEventCategory::from_event_type(&ev.event_type)
                    .unwrap_or(SemanticEventCategory::Proposal);
                out.push(DraftSemanticEvent {
                    event_type: ev.event_type.clone(),
                    category,
                    frontier: curr.frontier.clone(),
                    merkle_root: Some(curr_merkle.clone()),
                    actor_id: ev.actor_id.clone(),
                    goal_id: ev.goal_id.clone(),
                    payload,
                    scope,
                });
                emitted_proposal_event = true;
            }
        }
    }

    if !emitted_proposal_event
        && curr.frontier == prev.frontier
        && (curr.tracks != prev.tracks
            || curr.proposal_feedback_count != prev.proposal_feedback_count)
    {
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            ..StoredEventScope::default()
        };
        scope.touched_tracks.extend(changed_tracks.iter().cloned());
        for gid in &changed_goals {
            index_goal_into_scope(curr, Some(prev), gid, &mut scope);
        }
        let mut prev_props: BTreeMap<&str, &Value> = BTreeMap::new();
        if let Some(arr) = prev.tracks["proposals"].as_array() {
            for p in arr {
                if let Some(slug) = p["slug"].as_str() {
                    prev_props.insert(slug, p);
                }
            }
        }
        if let Some(arr) = curr.tracks["proposals"].as_array() {
            for p in arr {
                if let Some(slug) = p["slug"].as_str() {
                    if prev_props.get(slug) != Some(&p) {
                        index_proposal_slug_into_scope(curr, Some(prev), slug, &mut scope);
                    }
                }
            }
        }
        out.push(DraftSemanticEvent {
            event_type: event_types::PROPOSAL_UPDATED.to_owned(),
            category: SemanticEventCategory::Proposal,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: None,
            goal_id: None,
            payload: json!({
                "frontier": curr.frontier,
                "tracks": changed_tracks.iter().cloned().collect::<Vec<_>>(),
            }),
            scope,
        });
    }

    if curr.frontier == prev.frontier && curr.goals != prev.goals {
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            ..StoredEventScope::default()
        };
        for gid in &changed_goals {
            index_goal_into_scope(curr, Some(prev), gid, &mut scope);
            if let Some(ga) = scope.goal_access.get(gid).cloned() {
                scope.touched_modules.extend(ga.affected_modules);
                for na in ga.node_access {
                    if !scope.node_access.iter().any(|existing| existing.node_id == na.node_id) {
                        scope.changed_node_ids.insert(na.node_id.clone());
                        scope.node_access.push(na);
                    }
                }
            }
        }
        out.push(DraftSemanticEvent {
            event_type: event_types::GOAL_UPDATED.to_owned(),
            category: SemanticEventCategory::Goal,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: None,
            goal_id: (changed_goals.len() == 1)
                .then(|| changed_goals.iter().next().cloned())
                .flatten(),
            payload: json!({
                "frontier": curr.frontier,
                "goalIds": changed_goals.iter().cloned().collect::<Vec<_>>(),
            }),
            scope,
        });
    }

    if let (Some(prev_q), Some(curr_q)) = (
        prev.quarantined_patches.as_array(),
        curr.quarantined_patches.as_array(),
    ) {
        if curr_q.len() > prev_q.len() {
            for entry in &curr_q[prev_q.len()..] {
                let mut scope = StoredEventScope {
                    previous_frontier: Some(prev.frontier.clone()),
                    ..StoredEventScope::default()
                };
                if let Some(pid) = entry["patchId"].as_str() {
                    index_patch_into_scope(curr, Some(prev), pid, &mut scope);
                }
                out.push(DraftSemanticEvent {
                    event_type: event_types::VERIFICATION_QUARANTINED.to_owned(),
                    category: SemanticEventCategory::Verification,
                    frontier: curr.frontier.clone(),
                    merkle_root: Some(curr_merkle.clone()),
                    actor_id: entry["author"].as_str().map(str::to_owned),
                    goal_id: None,
                    payload: json!({
                        "frontier": curr.frontier,
                        "patchId": entry["patchId"],
                        "reason": entry["reason"],
                    }),
                    scope,
                });
            }
        }
    }

    for (event_type, payload_json) in finality_events(&prev.finality, &curr.finality) {
        let payload = serde_json::from_str::<Value>(&payload_json).unwrap_or(Value::Null);
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            history_rewritten: event_type == event_types::FINALITY_EXCISED,
            ..StoredEventScope::default()
        };
        let (actor_id, goal_id) = payload["patchId"].as_str().map_or((None, None), |pid| {
            index_patch_into_scope(curr, Some(prev), pid, &mut scope);
            curr.patch_meta
                .get(pid)
                .map_or((None, None), |(actor, tags)| {
                    (Some(actor.clone()), tags.goal_id.clone())
                })
        });
        out.push(DraftSemanticEvent {
            event_type: event_type.to_owned(),
            category: SemanticEventCategory::Verification,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id,
            goal_id,
            payload,
            scope,
        });
    }

    if curr.excised != prev.excised {
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            history_rewritten: true,
            ..StoredEventScope::default()
        };
        let newly_excised: Vec<String> = curr.excised.difference(&prev.excised).cloned().collect();
        for pid in &newly_excised {
            index_patch_into_scope(curr, Some(prev), pid, &mut scope);
        }
        index_nodes_into_scope(
            curr,
            Some(&prev.graph),
            diff_node_ids.iter().cloned(),
            &mut scope,
        );
        scope.touched_tracks.extend(changed_tracks.iter().cloned());
        scope.touched_goal_ids.extend(changed_goals.iter().cloned());
        out.push(DraftSemanticEvent {
            event_type: event_types::SECURITY_EXCISION.to_owned(),
            category: SemanticEventCategory::Security,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: None,
            goal_id: None,
            payload: json!({
                "frontier": curr.frontier,
                "isGlobalReset": true,
            }),
            scope,
        });
    }

    let mut conf_touched_modules = BTreeSet::new();
    for nid in &diff_node_ids {
        let prev_node = prev.graph.get_node_arc(nid);
        let curr_node = curr.graph.get_node_arc(nid);
        let prev_conf = prev_node.as_ref().map(|n| {
            (
                n.confidentiality_mode(),
                n.confidentiality_scope().map(str::to_owned),
            )
        });
        let curr_conf = curr_node.as_ref().map(|n| {
            (
                n.confidentiality_mode(),
                n.confidentiality_scope().map(str::to_owned),
            )
        });
        if prev_conf != curr_conf {
            if let Some(n) = curr_node {
                conf_touched_modules.insert(n.module.to_string());
            }
            if let Some(n) = prev_node {
                conf_touched_modules.insert(n.module.to_string());
            }
        }
    }
    let confidentiality_changed = !conf_touched_modules.is_empty();
    let authority_changed = curr.authority_fingerprint != prev.authority_fingerprint;
    let same_frontier_merkle_changed = curr.frontier == prev.frontier && curr_merkle != prev_merkle;
    if authority_changed || confidentiality_changed || same_frontier_merkle_changed {
        let mut scope = StoredEventScope {
            previous_frontier: Some(prev.frontier.clone()),
            access_changed: true,
            confidentiality_touched_modules: conf_touched_modules,
            global_crl_or_policy_change: same_frontier_merkle_changed,
            ..StoredEventScope::default()
        };
        index_nodes_into_scope(curr, Some(&prev.graph), diff_node_ids, &mut scope);
        out.push(DraftSemanticEvent {
            event_type: event_types::SECURITY_ACCESS_CHANGED.to_owned(),
            category: SemanticEventCategory::Security,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle),
            actor_id: None,
            goal_id: None,
            payload: json!({
                "frontier": curr.frontier,
                "isGlobalReset": true,
            }),
            scope,
        });
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn derive_reloaded_transition_events(
    prev_rev: &str,
    prev_frontier: Option<&str>,
    prev_merkle: Option<&str>,
    prev_authority_fp: Option<&str>,
    prev_excised_count: usize,
    prev_watermarks: &PersistedStateWatermarks,
    curr_watermarks: &PersistedStateWatermarks,
    curr: &Snapshot,
    out: &mut Vec<DraftSemanticEvent>,
) {
    let curr_merkle = curr.graph.nodes.merkle_root_hex();
    let prev_graph = prev_frontier.and_then(|pf| curr.frontier_snapshots.get(pf));

    if curr.excised.len() > prev_excised_count {
        out.push(DraftSemanticEvent {
            event_type: event_types::SECURITY_EXCISION.to_owned(),
            category: SemanticEventCategory::Security,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: None,
            goal_id: None,
            payload: json!({
                "frontier": curr.frontier,
                "isGlobalReset": true,
            }),
            scope: StoredEventScope {
                previous_frontier: prev_frontier.map(str::to_owned),
                history_rewritten: true,
                ..StoredEventScope::default()
            },
        });
    }

    if prev_authority_fp.is_some_and(|fp| fp != curr.authority_fingerprint) {
        out.push(DraftSemanticEvent {
            event_type: event_types::SECURITY_ACCESS_CHANGED.to_owned(),
            category: SemanticEventCategory::Security,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle.clone()),
            actor_id: None,
            goal_id: None,
            payload: json!({
                "frontier": curr.frontier,
                "isGlobalReset": true,
            }),
            scope: StoredEventScope {
                previous_frontier: prev_frontier.map(str::to_owned),
                access_changed: true,
                global_crl_or_policy_change: true,
                ..StoredEventScope::default()
            },
        });
    }

    let frontier_changed = prev_frontier.is_some_and(|pf| pf != curr.frontier);
    let merkle_changed = prev_merkle.is_some_and(|pm| pm != curr_merkle);
    let single_frontier_step = prev_frontier
        .and_then(parse_frontier_step)
        .zip(parse_frontier_step(&curr.frontier))
        .is_some_and(|(prev_step, curr_step)| curr_step == prev_step.saturating_add(1));

    let missing_watermarks = !prev_watermarks.is_complete();
    let proposals_changed = prev_watermarks.proposals_digest != curr_watermarks.proposals_digest;
    let tracks_topology_changed =
        prev_watermarks.tracks_topology_digest != curr_watermarks.tracks_topology_digest;
    let proposal_journal_changed =
        prev_watermarks.proposal_journal_digest != curr_watermarks.proposal_journal_digest;
    let quarantined_changed =
        prev_watermarks.quarantined_digest != curr_watermarks.quarantined_digest;
    let goals_changed = prev_watermarks.goals_digest != curr_watermarks.goals_digest;
    let superpositions_changed =
        prev_watermarks.superpositions_digest != curr_watermarks.superpositions_digest;
    let releases_changed = prev_watermarks.releases_digest != curr_watermarks.releases_digest;
    let pending_changed =
        prev_watermarks.pending_patches_digest != curr_watermarks.pending_patches_digest;

    let mut reconstructable_finality_patch: Option<String> = None;
    let finality_unreconstructable = match (
        prev_watermarks.finality_digests.as_ref(),
        curr_watermarks.finality_digests.as_ref(),
    ) {
        (Some(prev_fin), Some(curr_fin)) if prev_fin != curr_fin => {
            let existing_mutated_or_removed = prev_fin
                .iter()
                .any(|(pid, digest)| curr_fin.get(pid) != Some(digest));
            let added_patches: Vec<&String> = curr_fin
                .keys()
                .filter(|pid| !prev_fin.contains_key(*pid))
                .collect();
            if !existing_mutated_or_removed
                && added_patches.len() == 1
                && frontier_changed
                && single_frontier_step
                && curr.latest_patch_id.as_ref() == Some(added_patches[0])
            {
                reconstructable_finality_patch = Some(added_patches[0].clone());
                false
            } else {
                true
            }
        }
        (None, Some(_)) => true,
        _ => false,
    };

    let graph_unreconstructable = (frontier_changed || merkle_changed)
        && (prev_graph.is_none() || (frontier_changed && !single_frontier_step));

    let revision_unexplained = prev_rev != curr.revision
        && !frontier_changed
        && !merkle_changed
        && prev_authority_fp == Some(curr.authority_fingerprint.as_str())
        && curr.excised.len() == prev_excised_count;

    let needs_offline_gap = missing_watermarks
        || proposals_changed
        || tracks_topology_changed
        || proposal_journal_changed
        || quarantined_changed
        || goals_changed
        || superpositions_changed
        || releases_changed
        || pending_changed
        || finality_unreconstructable
        || graph_unreconstructable
        || revision_unexplained;

    if needs_offline_gap {
        out.push(DraftSemanticEvent {
            event_type: event_types::STREAM_RESET.to_owned(),
            category: SemanticEventCategory::Frontier,
            frontier: curr.frontier.clone(),
            merkle_root: Some(curr_merkle),
            actor_id: None,
            goal_id: None,
            payload: json!({
                "frontier": curr.frontier,
                "reason": "offline_gap",
                "isGlobalReset": true,
            }),
            scope: StoredEventScope {
                previous_frontier: prev_frontier.map(str::to_owned),
                offline_gap: true,
                ..StoredEventScope::default()
            },
        });
        return;
    }

    if frontier_changed || merkle_changed {
        let diff_node_ids = prev_graph.map_or_else(BTreeSet::new, |bg| bg.diff_node_ids(&curr.graph));
        let mut scope = StoredEventScope {
            previous_frontier: prev_frontier.map(str::to_owned),
            ..StoredEventScope::default()
        };
        index_nodes_into_scope(curr, prev_graph, diff_node_ids.iter().cloned(), &mut scope);
        if let Some(ref pid) = curr.latest_patch_id {
            index_patch_into_scope(curr, None, pid, &mut scope);
        }
        let (actor_id, goal_id) = curr
            .latest_patch_id
            .as_deref()
            .and_then(|pid| curr.patch_meta.get(pid))
            .map_or((None, None), |(a, t)| (Some(a.clone()), t.goal_id.clone()));
        if let Some(ref gid) = goal_id {
            index_goal_into_scope(curr, None, gid, &mut scope);
        }

        if frontier_changed {
            out.push(DraftSemanticEvent {
                event_type: event_types::FRONTIER_ADVANCED.to_owned(),
                category: SemanticEventCategory::Frontier,
                frontier: curr.frontier.clone(),
                merkle_root: Some(curr_merkle.clone()),
                actor_id: actor_id.clone(),
                goal_id: goal_id.clone(),
                payload: json!({
                    "frontier": curr.frontier,
                    "previousFrontier": prev_frontier,
                    "merkleRoot": curr_merkle,
                    "previousMerkleRoot": prev_merkle,
                    "tips": curr.tips,
                }),
                scope: scope.clone(),
            });
        }
        if let Some(bg) = prev_graph {
            let (sym_changes, dep_changes) =
                compute_symbol_and_dependency_diffs(bg, &curr.graph, &diff_node_ids);
            if !sym_changes.is_empty() {
                let mut sym_scope = scope.clone();
                sym_scope.symbol_changes = sym_changes;
                out.push(DraftSemanticEvent {
                    event_type: event_types::SYMBOL_CHANGED.to_owned(),
                    category: SemanticEventCategory::Symbol,
                    frontier: curr.frontier.clone(),
                    merkle_root: Some(curr_merkle.clone()),
                    actor_id: actor_id.clone(),
                    goal_id: goal_id.clone(),
                    payload: json!({
                        "frontier": curr.frontier,
                        "previousFrontier": prev_frontier,
                        "merkleRoot": curr_merkle,
                    }),
                    scope: sym_scope,
                });
            }
            if !dep_changes.is_empty() {
                let mut dep_scope = StoredEventScope {
                    previous_frontier: prev_frontier.map(str::to_owned),
                    touched_tracks: scope.touched_tracks.clone(),
                    touched_goal_ids: scope.touched_goal_ids.clone(),
                    goal_access: scope.goal_access.clone(),
                    touched_patch_ids: scope.touched_patch_ids.clone(),
                    ..StoredEventScope::default()
                };
                for dep in &dep_changes {
                    dep_scope.changed_node_ids.insert(dep.from.node_id.clone());
                    dep_scope.touched_modules.insert(dep.from.module.clone());
                    dep_scope.touched_symbols.insert(dep.from.symbol.clone());
                    dep_scope.node_access.push(dep.from.clone());
                    if let Some(ref to) = dep.to {
                        dep_scope.changed_node_ids.insert(to.node_id.clone());
                        dep_scope.touched_modules.insert(to.module.clone());
                        dep_scope.touched_symbols.insert(to.symbol.clone());
                        dep_scope.node_access.push(to.clone());
                    }
                }
                dep_scope.dependency_changes = dep_changes;
                out.push(DraftSemanticEvent {
                    event_type: event_types::DEPENDENCY_CHANGED.to_owned(),
                    category: SemanticEventCategory::Dependency,
                    frontier: curr.frontier.clone(),
                    merkle_root: Some(curr_merkle.clone()),
                    actor_id: actor_id.clone(),
                    goal_id: goal_id.clone(),
                    payload: json!({
                        "frontier": curr.frontier,
                        "previousFrontier": prev_frontier,
                        "merkleRoot": curr_merkle,
                    }),
                    scope: dep_scope,
                });
            }
        }
        if let Some(pid) = reconstructable_finality_patch {
            if let Some(rec) = curr.finality.records.get(&pid) {
                let mut fin_scope = StoredEventScope {
                    previous_frontier: prev_frontier.map(str::to_owned),
                    ..StoredEventScope::default()
                };
                index_patch_into_scope(curr, None, &pid, &mut fin_scope);
                out.push(DraftSemanticEvent {
                    event_type: finality_event_type(&rec.state).to_owned(),
                    category: SemanticEventCategory::Verification,
                    frontier: curr.frontier.clone(),
                    merkle_root: Some(curr_merkle),
                    actor_id,
                    goal_id,
                    payload: json!(rec),
                    scope: fin_scope,
                });
            }
        }
    }
}

fn derive_lens_drift_events(
    prev: &BTreeMap<String, LensDriftSnapshot>,
    curr: &BTreeMap<String, LensDriftSnapshot>,
    current_frontier: &str,
    curr_merkle: &str,
    out: &mut Vec<DraftSemanticEvent>,
) -> bool {
    let mut changed = prev.len() != curr.len();
    for (lens_id, snap) in curr {
        let emit = match prev.get(lens_id) {
            None => snap.report.drifted,
            Some(old) => {
                if old.report == snap.report {
                    false
                } else {
                    changed = true;
                    old.report.drifted || snap.report.drifted
                }
            }
        };
        if !prev.contains_key(lens_id) {
            changed = true;
        }
        if emit {
            let mut touched_modules = BTreeSet::new();
            for m in &snap.allowed_modules {
                touched_modules.insert(m.clone());
            }
            let mut touched_tracks = BTreeSet::new();
            for t in &snap.allowed_tracks {
                touched_tracks.insert(t.clone());
            }
            let mut touched_goal_ids = BTreeSet::new();
            let mut goal_access = BTreeMap::new();
            if let Some(ref gid) = snap.goal_id {
                touched_goal_ids.insert(gid.clone());
                goal_access.insert(
                    gid.clone(),
                    StoredGoalAccess {
                        affected_modules: touched_modules.clone(),
                        node_access: Vec::new(),
                    },
                );
            }
            let state_str = match snap.report.state {
                LensDriftState::UpToDate => "up_to_date",
                LensDriftState::Behind => "behind",
                LensDriftState::PreservedBehind => "preserved_behind",
                LensDriftState::Diverged => "diverged",
            };
            out.push(DraftSemanticEvent {
                event_type: event_types::LENS_DRIFT.to_owned(),
                category: SemanticEventCategory::LensDrift,
                frontier: current_frontier.to_owned(),
                merkle_root: Some(curr_merkle.to_owned()),
                actor_id: snap.actor_id.clone(),
                goal_id: snap.goal_id.clone(),
                payload: json!({
                    "lensId": lens_id,
                    "state": state_str,
                    "drifted": snap.report.drifted,
                    "baselineFrontier": snap.report.baseline_frontier,
                    "localFrontier": snap.report.local_frontier,
                    "behindFrontiers": snap.report.behind_frontiers,
                    "incomingChangesAvailable": snap.report.incoming_changes_available,
                    "preservedNodeCount": snap.report.preserved_node_count,
                    "preservedFileCount": snap.report.preserved_file_count,
                    "oldestPreservedBase": snap.report.oldest_preserved_base,
                    "excisionPredatesBase": snap.report.excision_predates_base,
                    "goalId": snap.goal_id,
                }),
                scope: StoredEventScope {
                    previous_frontier: Some(snap.report.baseline_frontier.clone()),
                    touched_modules,
                    touched_tracks,
                    touched_goal_ids,
                    goal_access,
                    lens_id: Some(lens_id.clone()),
                    lens_owner_actor_id: snap.actor_id.clone(),
                    lens_allowed_modules: snap.allowed_modules.clone(),
                    lens_allowed_tracks: snap.allowed_tracks.clone(),
                    ..StoredEventScope::default()
                },
            });
        }
    }
    changed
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

fn allows_module_pattern(patterns: &[String], module: &str) -> bool {
    if allows_pattern(patterns, module) {
        return true;
    }
    if module.contains("__") {
        let slash = module.replace("__", "/");
        if allows_pattern(patterns, &slash) {
            return true;
        }
    }
    if module.contains('/') {
        let dunder = module.replace('/', "__");
        if allows_pattern(patterns, &dunder) {
            return true;
        }
    }
    false
}

fn module_readable_by_caller(
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    module: &str,
) -> bool {
    policy.allows_read_module(module)
        && cert_scope.is_none_or(|s| allows_module_pattern(&s.allowed_read_modules, module))
}

fn track_permitted_by_caller(cert_scope: Option<&CertScope>, track: &str) -> bool {
    cert_scope.is_none_or(|s| allows_pattern(&s.allowed_tracks, track))
}

fn caller_has_wildcard_read(policy: &CapabilityPolicy, cert_scope: Option<&CertScope>) -> bool {
    allows_pattern(&policy.allowed_read_modules, "*")
        && cert_scope.is_none_or(|s| allows_pattern(&s.allowed_read_modules, "*"))
}

/// Return `true` when `verified` has restricted read visibility in `snapshot` (module-,
/// track-, node-, or unheld-confidentiality-scope-restricted), requiring AEAD-sealed
/// cursors, caller-local virtual sequences, and zero global count or frontier exposure.
pub(crate) fn caller_has_restricted_visibility(
    verified: &VerifiedCallerAuthority,
    snapshot: Option<&Snapshot>,
) -> bool {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    if !caller_has_wildcard_read(policy, cert_scope) {
        return true;
    }
    if !allows_pattern(&policy.allowed_nodes, "*") {
        return true;
    }
    if let Some(scope) = cert_scope {
        if !allows_pattern(&scope.allowed_tracks, "*") {
            return true;
        }
    }
    if let Some(snap) = snapshot {
        for node in snap.graph.nodes.values() {
            if classify_node_read_access(node, Some(policy)) == NodeReadAccess::Denied {
                return true;
            }
        }
    }
    false
}

fn scoped_event_id(workspace_id: &str, actor_id: &str, internal_event_id: &str) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"ket-scoped-evt-v1:");
    input.extend_from_slice(workspace_id.as_bytes());
    input.push(0);
    input.extend_from_slice(actor_id.as_bytes());
    input.push(0);
    input.extend_from_slice(internal_event_id.as_bytes());
    let digest = fast_sha256(&input);
    format!("evt_{}", hex::encode(&digest[..12]))
}

fn goal_visible_to_caller(
    event: &StoredSemanticEvent,
    goal_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    caller_id: &str,
    wildcard_read: bool,
) -> bool {
    if event.event_type == event_types::LENS_DRIFT
        && event.scope.lens_owner_actor_id.as_deref() == Some(caller_id)
    {
        return true;
    }
    if let Some(ga) = event.scope.goal_access.get(goal_id) {
        return ga.permitted_for(policy, cert_scope);
    }
    if !wildcard_read {
        return false;
    }
    event
        .scope
        .node_access
        .iter()
        .all(|na| na.permitted_for(policy, cert_scope))
}

fn project_wire_event_for_restricted_caller(
    wire_ev: &mut Value,
    workspace_id: &str,
    actor_id: &str,
    internal_event_id: &str,
    visible_seq: u64,
) {
    let scoped_id = scoped_event_id(workspace_id, actor_id, internal_event_id);
    if let Some(obj) = wire_ev.as_object_mut() {
        obj.insert("seq".to_owned(), json!(visible_seq));
        obj.insert("eventId".to_owned(), json!(scoped_id));
        obj.insert("frontier".to_owned(), json!(SCOPED_FRONTIER_LABEL));
        obj.remove("merkleRoot");
        if let Some(payload) = obj.get_mut("payload").and_then(Value::as_object_mut) {
            if payload.contains_key("frontier") {
                payload.insert("frontier".to_owned(), json!(SCOPED_FRONTIER_LABEL));
            }
            for hidden_key in [
                "previousFrontier",
                "merkleRoot",
                "previousMerkleRoot",
                "tips",
                "behindFrontiers",
                "baselineFrontier",
                "localFrontier",
                "oldestPreservedBase",
                "targetFrontier",
                "changeSetIds",
                "patchIds",
                "finalitySeparation",
                "counterexample",
            ] {
                payload.remove(hidden_key);
            }
        }
    }
}

fn restricted_display_mac_key(mac_key: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(28 + mac_key.len());
    input.extend_from_slice(b"ket-ipc-cursor-display-v2:");
    input.extend_from_slice(mac_key);
    fast_sha256(&input)
}

/// Issue an initial [`SubscribeResponse`] for `verified`, returning an AEAD-sealed `ket-cur-v2.`
/// cursor with caller-local sequence `0` and redacted frontier for restricted subscribers, or
/// a standard `ket-cur-v1.` cursor for unrestricted subscribers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn issue_subscription_response(
    mac_key: &[u8; 32],
    workspace_id: &str,
    service_epoch: u64,
    stream_epoch: &str,
    verified: &VerifiedCallerAuthority,
    scope_digest: &str,
    earliest_available_seq: u64,
    latest_seq: u64,
    current_frontier: FrontierId,
    snapshot: Option<&Snapshot>,
) -> WorkspaceResult<SubscribeResponse> {
    let actor_id = verified.actor_id();
    if caller_has_restricted_visibility(verified, snapshot) {
        let public_frontier = SCOPED_FRONTIER_LABEL.to_owned();
        let display_key = restricted_display_mac_key(mac_key);
        let cursor = BoundSubscriptionCursor::issue(
            &display_key,
            workspace_id,
            service_epoch,
            stream_epoch,
            actor_id,
            scope_digest,
            0,
            public_frontier.clone(),
        )?;
        let cursor_token = encode_sealed_cursor_token(
            mac_key,
            workspace_id,
            service_epoch,
            actor_id,
            &SealedCursorPayload {
                stream_epoch: stream_epoch.to_owned(),
                scope_digest_sha256: scope_digest.to_owned(),
                store_seq: latest_seq,
                visible_seq: 0,
                frontier: public_frontier.clone(),
            },
        )?;
        Ok(SubscribeResponse {
            cursor_token,
            cursor,
            current_frontier: public_frontier,
            earliest_available_seq: 0,
            latest_seq: 0,
        })
    } else {
        let cursor = BoundSubscriptionCursor::issue(
            mac_key,
            workspace_id,
            service_epoch,
            stream_epoch,
            actor_id,
            scope_digest,
            latest_seq,
            current_frontier.clone(),
        )?;
        let cursor_token = cursor.encode_token()?;
        Ok(SubscribeResponse {
            cursor_token,
            cursor,
            current_frontier,
            earliest_available_seq,
            latest_seq,
        })
    }
}

fn module_matches_filter(filter: &SubscriptionFilter, module: &str) -> bool {
    let patterns = filter.all_module_patterns();
    if patterns.is_empty() {
        return true;
    }
    let owned: Vec<String> = patterns.into_iter().map(str::to_owned).collect();
    allows_module_pattern(&owned, module)
        || owned.iter().any(|p| module.starts_with(&format!("{p}__")))
}

fn symbol_or_node_matches_filter(
    filter: &SubscriptionFilter,
    node_id: &str,
    symbol: &str,
) -> bool {
    if filter.symbols.is_empty() && filter.node_ids.is_empty() {
        return true;
    }
    if filter.node_ids.contains(node_id) {
        return true;
    }
    if filter.symbols.contains(symbol) {
        return true;
    }
    if let Some((_, short_name)) = symbol.split_once("::") {
        if filter.symbols.contains(short_name) {
            return true;
        }
    }
    false
}

/// Enforce live read/track/confidentiality scope on every target inside a [`SubscriptionFilter`]
/// against `ws` at both `subscription.subscribe` and `/v1/subscriptions/resume`.
pub(crate) fn enforce_subscription_filter_scope(
    ws: &KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    filter: &SubscriptionFilter,
) -> WorkspaceResult<()> {
    filter.validate()?;
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    let actor_id = verified.actor_id();

    if policy.allowed_read_modules.is_empty()
        || cert_scope.is_some_and(|s| s.allowed_read_modules.is_empty())
    {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{actor_id}' has no permitted read modules for subscriptions"
        ))
        .with_details(json!({
            "kind": "capability_denied",
            "operation": "subscribe_events",
        })));
    }

    for module_pat in filter.all_module_patterns() {
        if !module_readable_by_caller(policy, cert_scope, module_pat) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks read permission to subscribe to module '{module_pat}'"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "subscribe_events",
                "module": module_pat,
            })));
        }
    }

    if let Some(ref track) = filter.track {
        if !track_permitted_by_caller(cert_scope, track) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks access to subscribe to track '{track}'"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "subscribe_events",
                "track": track,
            })));
        }
    }

    if let Some(ref gid) = filter.goal_id {
        if !valid_goal_id(gid) {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Invalid goalId '{gid}'"
            )));
        }
    }

    for raw_ref in filter.symbols.iter().chain(filter.node_ids.iter()) {
        if let Some((explicit_module, _)) = raw_ref.split_once("::") {
            if !module_readable_by_caller(policy, cert_scope, explicit_module) {
                return Err(WorkspaceError::permission_denied(format!(
                    "Actor '{actor_id}' lacks read permission to subscribe to target '{raw_ref}'"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "subscribe_events",
                    "module": explicit_module,
                })));
            }
        }
        let resolved_node = ws
            .resolve_symbol_alias(raw_ref)
            .and_then(|nid| ws.repo.graph.get_node(&nid))
            .or_else(|| ws.repo.graph.get_node(raw_ref));
        if let Some(node) = resolved_node {
            if !module_readable_by_caller(policy, cert_scope, &node.module)
                || classify_node_read_access(node, Some(policy)) == NodeReadAccess::Denied
            {
                return Err(WorkspaceError::permission_denied(format!(
                    "Actor '{actor_id}' lacks read permission to subscribe to target '{raw_ref}'"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "subscribe_events",
                })));
            }
        } else if raw_ref.split_once("::").is_none()
            && !caller_has_wildcard_read(policy, cert_scope)
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' cannot subscribe to unresolved target '{raw_ref}' outside permitted modules"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "subscribe_events",
            })));
        }
    }

    Ok(())
}

fn lens_event_permitted_for_caller(
    event: &StoredSemanticEvent,
    verified: &VerifiedCallerAuthority,
) -> bool {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    let caller_id = verified.actor_id();
    let owner = event.scope.lens_owner_actor_id.as_deref();
    if owner == Some(caller_id) {
        return true;
    }
    let has_modules = !event.scope.lens_allowed_modules.is_empty();
    let all_modules_readable = if has_modules {
        event
            .scope
            .lens_allowed_modules
            .iter()
            .all(|m| module_readable_by_caller(policy, cert_scope, m))
    } else {
        caller_has_wildcard_read(policy, cert_scope)
    };
    let all_tracks_readable = event
        .scope
        .lens_allowed_tracks
        .iter()
        .all(|t| track_permitted_by_caller(cert_scope, t));
    if !all_modules_readable || !all_tracks_readable {
        return false;
    }
    match verified {
        VerifiedCallerAuthority::Human(_) => true,
        VerifiedCallerAuthority::Agent(_) => {
            if owner.is_some() {
                policy.can_manage_policy
            } else {
                caller_has_wildcard_read(policy, cert_scope)
            }
        }
    }
}

/// Filter and redact one [`StoredSemanticEvent`] against live caller authority and `filter`.
///
/// Returns `None` when the event is unauthorized or does not match `filter`, ensuring
/// restricted identities, paths, modules, nodes, edges, lenses, and unfiltered counts never leak.
#[allow(clippy::too_many_lines)]
pub(crate) fn filter_and_redact_semantic_event(
    event: &StoredSemanticEvent,
    verified: &VerifiedCallerAuthority,
    filter: &SubscriptionFilter,
    stream_epoch: &str,
) -> Option<Value> {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    let caller_id = verified.actor_id();
    let wildcard_read = caller_has_wildcard_read(policy, cert_scope);

    if !filter.matches_event_type(&event.event_type) {
        return None;
    }

    if let Some(ref filter_goal) = filter.goal_id {
        let hit = event.goal_id.as_deref() == Some(filter_goal.as_str())
            || event.scope.touched_goal_ids.contains(filter_goal);
        if !hit
            || !goal_visible_to_caller(
                event,
                filter_goal,
                policy,
                cert_scope,
                caller_id,
                wildcard_read,
            )
        {
            return None;
        }
    }

    if let Some(ref filter_track) = filter.track {
        if !event.scope.touched_tracks.contains(filter_track) {
            return None;
        }
    }

    if let Some(ref filter_lens_id) = filter.lens_id {
        if event.scope.lens_id.as_deref() != Some(filter_lens_id.as_str()) {
            return None;
        }
    }

    let visible_goal = event
        .goal_id
        .as_deref()
        .filter(|gid| {
            goal_visible_to_caller(event, gid, policy, cert_scope, caller_id, wildcard_read)
        })
        .map(str::to_owned);

    if event.event_type.starts_with("sync.") {
        if !filter.all_module_patterns().is_empty()
            || !filter.symbols.is_empty()
            || !filter.node_ids.is_empty()
            || filter.goal_id.is_some()
            || filter.lens_id.is_some()
        {
            return None;
        }
        let mut payload = event.payload.clone();
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("path");
            obj.remove("certFile");
            obj.remove("keyFile");
            obj.remove("tokenFile");
            if !wildcard_read {
                obj.remove("localFrontier");
                obj.remove("remoteFrontier");
                obj.remove("localAheadEntries");
                obj.remove("remoteAheadEntries");
                obj.remove("newEntries");
                obj.remove("updatedFileCount");
                obj.remove("preservedFileCount");
            }
        }
        return Some(build_wire_event_envelope(
            event,
            stream_epoch,
            None,
            None,
            &payload,
        ));
    }

    if event.event_type == event_types::LENS_DRIFT {
        if !lens_event_permitted_for_caller(event, verified) {
            return None;
        }
        let module_patterns = filter.all_module_patterns();
        if !module_patterns.is_empty() {
            let matches_mod = if event.scope.lens_allowed_modules.is_empty() {
                false
            } else {
                event
                    .scope
                    .lens_allowed_modules
                    .iter()
                    .any(|m| module_matches_filter(filter, m))
            };
            if !matches_mod {
                return None;
            }
        }
        if !filter.symbols.is_empty() || !filter.node_ids.is_empty() {
            return None;
        }
        let mut payload = event.payload.clone();
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("path");
            obj.remove("certFile");
            obj.remove("keyFile");
            if !wildcard_read && event.scope.lens_owner_actor_id.as_deref() != Some(caller_id) {
                obj.remove("actorId");
            }
            if visible_goal.is_none() {
                obj.remove("goalId");
            }
        }
        let visible_actor = if event.scope.lens_owner_actor_id.as_deref() == Some(caller_id)
            || wildcard_read
        {
            event.actor_id.clone()
        } else {
            None
        };
        return Some(build_wire_event_envelope(
            event,
            stream_epoch,
            visible_actor,
            visible_goal,
            &payload,
        ));
    }

    if event.event_type == event_types::GOAL_UPDATED {
        if !filter.symbols.is_empty() || !filter.node_ids.is_empty() {
            return None;
        }
        let raw_goal_ids: Vec<String> = event
            .payload
            .get("goalIds")
            .and_then(Value::as_array)
            .map_or_else(
                || event.scope.touched_goal_ids.iter().cloned().collect(),
                |arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                },
            );
        let visible_goal_ids: Vec<String> = raw_goal_ids
            .into_iter()
            .filter(|gid| {
                if let Some(ref fg) = filter.goal_id {
                    if gid != fg {
                        return false;
                    }
                }
                if !goal_visible_to_caller(event, gid, policy, cert_scope, caller_id, wildcard_read)
                {
                    return false;
                }
                if !filter.all_module_patterns().is_empty() {
                    let Some(ga) = event.scope.goal_access.get(gid) else {
                        return false;
                    };
                    if !ga
                        .affected_modules
                        .iter()
                        .any(|m| module_matches_filter(filter, m))
                    {
                        return false;
                    }
                }
                true
            })
            .collect();
        if visible_goal_ids.is_empty() {
            return None;
        }
        let single_goal = (visible_goal_ids.len() == 1).then(|| visible_goal_ids[0].clone());
        let payload = json!({
            "frontier": event.frontier,
            "goalIds": visible_goal_ids,
        });
        return Some(build_wire_event_envelope(
            event,
            stream_epoch,
            None,
            single_goal,
            &payload,
        ));
    }

    if event.event_type == event_types::SYMBOL_CHANGED {
        let mut visible_changes = Vec::new();
        let mut affected_modules = BTreeSet::new();
        let mut affected_nodes = BTreeSet::new();
        let mut affected_symbols = BTreeSet::new();

        for ch in &event.scope.symbol_changes {
            if !ch.access.permitted_for(policy, cert_scope) {
                continue;
            }
            if !module_matches_filter(filter, &ch.access.module) {
                continue;
            }
            if !symbol_or_node_matches_filter(filter, &ch.access.node_id, &ch.access.symbol) {
                continue;
            }
            let prev_mod_visible = ch
                .previous_module
                .as_deref()
                .is_none_or(|pm| module_readable_by_caller(policy, cert_scope, pm));
            let change_kind = if ch.change_kind == "moved" && !prev_mod_visible {
                "added"
            } else {
                ch.change_kind.as_str()
            };
            let mut item = json!({
                "changeKind": change_kind,
                "nodeId": ch.access.node_id,
                "symbol": ch.access.symbol,
                "module": ch.access.module,
                "signatureChanged": ch.signature_changed,
                "contractChanged": ch.contract_changed,
            });
            if prev_mod_visible {
                if let Some(ref ps) = ch.previous_symbol {
                    item["previousSymbol"] = json!(ps);
                }
                if let Some(ref pm) = ch.previous_module {
                    item["previousModule"] = json!(pm);
                }
            }
            if ch.access.is_confidential {
                item["redacted"] = json!(true);
            }
            affected_modules.insert(ch.access.module.clone());
            affected_nodes.insert(ch.access.node_id.clone());
            affected_symbols.insert(ch.access.symbol.clone());
            visible_changes.push(item);
        }
        if visible_changes.is_empty() {
            return None;
        }
        let mut payload = json!({
            "frontier": event.frontier,
            "previousFrontier": event.scope.previous_frontier,
            "merkleRoot": event.merkle_root,
            "changes": visible_changes,
            "affectedModules": affected_modules.into_iter().collect::<Vec<_>>(),
            "affectedNodes": affected_nodes.into_iter().collect::<Vec<_>>(),
            "affectedSymbols": affected_symbols.into_iter().collect::<Vec<_>>(),
        });
        if let Some(ref gid) = visible_goal {
            payload["goalId"] = json!(gid);
        }
        let visible_actor = visible_actor_for_event(event, caller_id, wildcard_read);
        return Some(build_wire_event_envelope(
            event,
            stream_epoch,
            visible_actor,
            visible_goal,
            &payload,
        ));
    }

    if event.event_type == event_types::DEPENDENCY_CHANGED {
        let mut visible_deps = Vec::new();
        let mut affected_modules = BTreeSet::new();
        let mut affected_nodes = BTreeSet::new();
        let mut affected_symbols = BTreeSet::new();

        for dep in &event.scope.dependency_changes {
            if !dep.from.permitted_for(policy, cert_scope) {
                continue;
            }
            if let Some(ref to) = dep.to {
                if !to.permitted_for(policy, cert_scope) {
                    continue;
                }
            }
            let mod_hit = module_matches_filter(filter, &dep.from.module)
                || dep
                    .to
                    .as_ref()
                    .is_some_and(|to| module_matches_filter(filter, &to.module));
            if !mod_hit {
                continue;
            }
            let sym_hit = symbol_or_node_matches_filter(filter, &dep.from.node_id, &dep.from.symbol)
                || dep
                    .to
                    .as_ref()
                    .is_some_and(|to| symbol_or_node_matches_filter(filter, &to.node_id, &to.symbol));
            if !sym_hit {
                continue;
            }
            let mut item = json!({
                "changeKind": dep.change_kind,
                "edgeKind": dep.edge_kind,
                "fromNodeId": dep.from.node_id,
                "fromSymbol": dep.from.symbol,
                "fromModule": dep.from.module,
            });
            if let Some(ref to) = dep.to {
                item["toNodeId"] = json!(to.node_id);
                item["toSymbol"] = json!(to.symbol);
                item["toModule"] = json!(to.module);
                affected_modules.insert(to.module.clone());
                affected_nodes.insert(to.node_id.clone());
                affected_symbols.insert(to.symbol.clone());
            }
            if let Some(ref spec) = dep.external_specifier {
                item["externalSpecifier"] = json!(spec);
            }
            if let Some(ref clause) = dep.external_clause {
                item["externalClause"] = json!(clause);
            }
            if let Some(ref manifest) = dep.manifest_name {
                item["manifestName"] = json!(manifest);
            }
            affected_modules.insert(dep.from.module.clone());
            affected_nodes.insert(dep.from.node_id.clone());
            affected_symbols.insert(dep.from.symbol.clone());
            visible_deps.push(item);
        }
        if visible_deps.is_empty() {
            return None;
        }
        let mut payload = json!({
            "frontier": event.frontier,
            "previousFrontier": event.scope.previous_frontier,
            "merkleRoot": event.merkle_root,
            "dependencies": visible_deps,
            "affectedModules": affected_modules.into_iter().collect::<Vec<_>>(),
            "affectedNodes": affected_nodes.into_iter().collect::<Vec<_>>(),
            "affectedSymbols": affected_symbols.into_iter().collect::<Vec<_>>(),
        });
        if let Some(ref gid) = visible_goal {
            payload["goalId"] = json!(gid);
        }
        let visible_actor = visible_actor_for_event(event, caller_id, wildcard_read);
        return Some(build_wire_event_envelope(
            event,
            stream_epoch,
            visible_actor,
            visible_goal,
            &payload,
        ));
    }

    if event.scope.history_rewritten || event.scope.access_changed || event.scope.offline_gap {
        if event.scope.access_changed && !event.scope.global_crl_or_policy_change {
            let touches_readable = event
                .scope
                .confidentiality_touched_modules
                .iter()
                .any(|m| module_readable_by_caller(policy, cert_scope, m));
            if !touches_readable && !wildcard_read {
                return None;
            }
        }
        return Some(build_wire_event_envelope(
            event,
            stream_epoch,
            None,
            None,
            &json!({
                "frontier": event.frontier,
                "isGlobalReset": true,
            }),
        ));
    }

    if event.event_type.starts_with("proposal.")
        && event.scope.node_access.is_empty()
        && event.scope.touched_modules.is_empty()
        && !wildcard_read
    {
        return None;
    }

    if !event.scope.touched_tracks.is_empty()
        && !event
            .scope
            .touched_tracks
            .iter()
            .any(|t| track_permitted_by_caller(cert_scope, t))
    {
        return None;
    }

    let allowed_node_access: Vec<&StoredNodeAccess> = event
        .scope
        .node_access
        .iter()
        .filter(|na| na.permitted_for(policy, cert_scope))
        .collect();
    if !event.scope.node_access.is_empty() && allowed_node_access.is_empty() {
        return None;
    }

    let allowed_modules: Vec<String> = if event.scope.node_access.is_empty() {
        event
            .scope
            .touched_modules
            .iter()
            .filter(|m| module_readable_by_caller(policy, cert_scope, m))
            .cloned()
            .collect()
    } else {
        allowed_node_access
            .iter()
            .map(|na| na.module.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    if !event.scope.touched_modules.is_empty() && allowed_modules.is_empty() {
        return None;
    }

    if !filter.all_module_patterns().is_empty()
        && (allowed_modules.is_empty()
            || !allowed_modules.iter().any(|m| module_matches_filter(filter, m)))
    {
        return None;
    }

    if !filter.symbols.is_empty() || !filter.node_ids.is_empty() {
        let sym_hit = allowed_node_access
            .iter()
            .any(|na| symbol_or_node_matches_filter(filter, &na.node_id, &na.symbol));
        if !sym_hit {
            return None;
        }
    }

    let allowed_tracks: Vec<String> = event
        .scope
        .touched_tracks
        .iter()
        .filter(|t| track_permitted_by_caller(cert_scope, t))
        .cloned()
        .collect();

    let allowed_nodes: Vec<String> = allowed_node_access
        .iter()
        .filter(|na| {
            module_matches_filter(filter, &na.module)
                && symbol_or_node_matches_filter(filter, &na.node_id, &na.symbol)
        })
        .map(|na| na.node_id.clone())
        .collect();
    let allowed_symbols: Vec<String> = allowed_node_access
        .iter()
        .filter(|na| {
            module_matches_filter(filter, &na.module)
                && symbol_or_node_matches_filter(filter, &na.node_id, &na.symbol)
        })
        .map(|na| na.symbol.clone())
        .collect();
    let filtered_modules: Vec<String> = allowed_modules
        .into_iter()
        .filter(|m| module_matches_filter(filter, m))
        .collect();

    let payload = sanitize_generic_payload(
        event,
        &allowed_node_access,
        &filtered_modules,
        &allowed_nodes,
        &allowed_symbols,
        &allowed_tracks,
        policy,
        cert_scope,
        wildcard_read,
        caller_id,
        visible_goal.as_deref(),
    );
    let visible_actor = visible_actor_for_event(event, caller_id, wildcard_read);

    Some(build_wire_event_envelope(
        event,
        stream_epoch,
        visible_actor,
        visible_goal,
        &payload,
    ))
}

fn visible_actor_for_event(
    event: &StoredSemanticEvent,
    caller_id: &str,
    wildcard_read: bool,
) -> Option<String> {
    let raw = event.actor_id.as_deref()?;
    if raw == caller_id || wildcard_read {
        return Some(raw.to_owned());
    }
    if event.scope.node_access.iter().any(|na| na.is_opaque || na.is_secret) {
        return None;
    }
    Some(raw.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn sanitize_generic_payload(
    event: &StoredSemanticEvent,
    allowed_access: &[&StoredNodeAccess],
    allowed_modules: &[String],
    allowed_nodes: &[String],
    allowed_symbols: &[String],
    allowed_tracks: &[String],
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    wildcard_read: bool,
    caller_id: &str,
    visible_goal: Option<&str>,
) -> Value {
    let mut obj = event
        .payload
        .as_object()
        .cloned()
        .unwrap_or_else(Map::new);

    for secret_key in [
        "privateKeyB64",
        "sharedSecretHex",
        "controlSecretHex",
        "storeRoot",
        "sourceDir",
        "certFile",
        "keyFile",
    ] {
        obj.remove(secret_key);
    }

    if !wildcard_read {
        obj.remove("count");
        obj.remove("causalConflictCount");
        obj.remove("excisedPatchIds");
        obj.remove("totalCount");
        obj.remove("omittedCount");
        if obj.get("actorId").and_then(Value::as_str).is_some_and(|a| a != caller_id)
            && event.scope.node_access.iter().any(|na| na.is_opaque || na.is_secret)
        {
            obj.remove("actorId");
        }
    }

    if let Some(raw_gid) = obj.get("goalId").and_then(Value::as_str).map(str::to_owned) {
        if !goal_visible_to_caller(event, &raw_gid, policy, cert_scope, caller_id, wildcard_read) {
            obj.remove("goalId");
        }
    }
    if let Some(arr) = obj.get_mut("goalIds").and_then(Value::as_array_mut) {
        arr.retain(|v| {
            v.as_str().is_some_and(|gid| {
                goal_visible_to_caller(event, gid, policy, cert_scope, caller_id, wildcard_read)
            })
        });
    }
    if let Some(variants) = obj.get_mut("variants").and_then(Value::as_array_mut) {
        for variant in variants {
            if let Some(v_obj) = variant.as_object_mut() {
                if let Some(gid) = v_obj.get("goalId").and_then(Value::as_str).map(str::to_owned) {
                    if !goal_visible_to_caller(
                        event,
                        &gid,
                        policy,
                        cert_scope,
                        caller_id,
                        wildcard_read,
                    ) {
                        v_obj.remove("goalId");
                    }
                }
            }
        }
    }

    let allowed_node_set: BTreeSet<&str> = allowed_access.iter().map(|a| a.node_id.as_str()).collect();
    if let Some(arr) = obj.get_mut("affectedSymbols").and_then(Value::as_array_mut) {
        arr.retain(|v| v.as_str().is_some_and(|s| allowed_node_set.contains(s) || allowed_symbols.iter().any(|x| x == s)));
    }
    if let Some(arr) = obj.get_mut("tracks").and_then(Value::as_array_mut) {
        arr.retain(|v| v.as_str().is_some_and(|t| allowed_tracks.iter().any(|x| x == t)));
    }

    if event.event_type == event_types::SUPERPOSITION_ESCALATED {
        let any_confidential = allowed_access.iter().any(|a| a.is_confidential || a.is_secret);
        if any_confidential {
            obj.insert("renderedBase".to_owned(), json!("<REDACTED>"));
            if let Some(variants) = obj.get_mut("variants").and_then(Value::as_array_mut) {
                for variant in variants {
                    if variant.get("code").is_some() {
                        variant["code"] = json!("<REDACTED>");
                    }
                }
            }
        }
    }

    obj.entry("frontier".to_owned())
        .or_insert_with(|| json!(event.frontier));
    if !allowed_modules.is_empty() {
        obj.insert("affectedModules".to_owned(), json!(allowed_modules));
    }
    if !allowed_nodes.is_empty() {
        obj.insert("affectedNodes".to_owned(), json!(allowed_nodes));
    }
    if !allowed_symbols.is_empty() {
        obj.insert("affectedSymbols".to_owned(), json!(allowed_symbols));
    }
    if !allowed_tracks.is_empty() {
        obj.insert("affectedTracks".to_owned(), json!(allowed_tracks));
    }
    if let Some(gid) = visible_goal {
        obj.entry("goalId".to_owned()).or_insert_with(|| json!(gid));
    }
    Value::Object(obj)
}

fn build_wire_event_envelope(
    event: &StoredSemanticEvent,
    stream_epoch: &str,
    visible_actor: Option<String>,
    visible_goal: Option<String>,
    payload: &Value,
) -> Value {
    let mut envelope = json!({
        "schemaVersion": event.schema_version,
        "seq": event.seq,
        "eventId": event.event_id,
        "type": event.event_type,
        "category": event.category,
        "workspaceId": event.workspace_id,
        "streamEpoch": stream_epoch,
        "frontier": event.frontier,
        "timestampUnixSecs": event.timestamp_unix_secs,
        "timestampUnix": event.timestamp_unix_secs,
        "payload": payload,
    });
    if let Some(obj) = envelope.as_object_mut() {
        if let Some(ref mr) = event.merkle_root {
            obj.insert("merkleRoot".to_owned(), json!(mr));
        }
        if let Some(actor) = visible_actor {
            obj.insert("actorId".to_owned(), json!(actor));
        }
        if let Some(gid) = visible_goal {
            obj.insert("goalId".to_owned(), json!(gid));
        }
    }
    envelope
}

#[allow(clippy::too_many_arguments)]
fn build_reset_response(
    reason: CursorResetReason,
    restricted: bool,
    cursor_mac_key: &[u8; 32],
    workspace_id: &str,
    service_epoch: u64,
    stream_epoch: &str,
    actor_id: &str,
    current_scope_digest: &str,
    earliest_available_seq: u64,
    global_latest_seq: u64,
    visible_seq: u64,
    current_frontier: FrontierId,
) -> WorkspaceResult<ResumeSubscriptionResponse> {
    if restricted {
        let public_frontier = SCOPED_FRONTIER_LABEL.to_owned();
        let redacted_reason = match reason {
            CursorResetReason::EpochRolledOver {
                previous_service_epoch,
                current_service_epoch,
                ..
            } => CursorResetReason::EpochRolledOver {
                previous_service_epoch,
                current_service_epoch,
                previous_stream_epoch: String::new(),
                current_stream_epoch: stream_epoch.to_owned(),
                previous_frontier: public_frontier.clone(),
            },
            CursorResetReason::WindowEvicted { .. } => CursorResetReason::WindowEvicted {
                requested_seq: visible_seq,
                earliest_available_seq: visible_seq,
                latest_seq: visible_seq,
            },
            other => other,
        };
        let display_key = restricted_display_mac_key(cursor_mac_key);
        let fresh_cursor = BoundSubscriptionCursor::issue(
            &display_key,
            workspace_id,
            service_epoch,
            stream_epoch,
            actor_id,
            current_scope_digest,
            visible_seq,
            public_frontier.clone(),
        )?;
        let fresh_cursor_token = encode_sealed_cursor_token(
            cursor_mac_key,
            workspace_id,
            service_epoch,
            actor_id,
            &SealedCursorPayload {
                stream_epoch: stream_epoch.to_owned(),
                scope_digest_sha256: current_scope_digest.to_owned(),
                store_seq: global_latest_seq,
                visible_seq,
                frontier: public_frontier.clone(),
            },
        )?;
        Ok(ResumeSubscriptionResponse::ResetRequired {
            reason: redacted_reason,
            current_frontier: public_frontier,
            earliest_available_seq: 0,
            latest_seq: visible_seq,
            fresh_cursor_token,
            fresh_cursor,
        })
    } else {
        let fresh_cursor = BoundSubscriptionCursor::issue(
            cursor_mac_key,
            workspace_id,
            service_epoch,
            stream_epoch,
            actor_id,
            current_scope_digest,
            global_latest_seq,
            current_frontier.clone(),
        )?;
        let fresh_cursor_token = fresh_cursor.encode_token()?;
        Ok(ResumeSubscriptionResponse::ResetRequired {
            reason,
            current_frontier,
            earliest_available_seq,
            latest_seq: global_latest_seq,
            fresh_cursor_token,
            fresh_cursor,
        })
    }
}

/// Validate `cursor_token`, check excision/access/offline-gap resets, filter and redact events
/// for `verified` and `effective_filter`, enforce bounded `max_events`/`max_bytes` backpressure
/// (including explicit recovery when the first single event exceeds `max_bytes`), and conceal
/// global sequence numbers, frontiers, and hidden counts from restricted subscribers.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn resume_bounded_events(
    stream: &StoreEventStream,
    cursor_token: &DecodedCursorToken,
    cursor_mac_key: &[u8; 32],
    workspace_id: &str,
    service_epoch: u64,
    verified: &VerifiedCallerAuthority,
    effective_filter: &SubscriptionFilter,
    current_frontier: FrontierId,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
) -> WorkspaceResult<ResumeSubscriptionResponse> {
    let actor_id = verified.actor_id();
    validate_workspace_id(workspace_id)?;
    validate_caller_id(actor_id)?;

    let current_scope_digest = compute_subscription_scope_digest_for_filter(
        workspace_id,
        actor_id,
        verified.effective_policy_fingerprint(),
        effective_filter,
    )?;

    let restricted = caller_has_restricted_visibility(verified, stream.last_snapshot());
    let earliest_available_seq = stream.buffer().earliest_available_seq();
    let latest_seq = stream.buffer().latest_seq();

    let (events, start_store_seq, prev_visible_seq) = match cursor_token {
        DecodedCursorToken::Plain(cursor) => {
            let resume_ctx = CursorResumeContext {
                mac_key: cursor_mac_key,
                workspace_id,
                service_epoch,
                stream_epoch: stream.stream_epoch(),
                authenticated_actor_id: actor_id,
                current_scope_digest_sha256: &current_scope_digest,
                current_frontier: current_frontier.clone(),
            };
            match plan_bound_cursor_resume(cursor, &resume_ctx, stream.buffer())? {
                CursorResumeDecision::ResetRequired { reason, .. } => {
                    return build_reset_response(
                        reason,
                        restricted,
                        cursor_mac_key,
                        workspace_id,
                        service_epoch,
                        stream.stream_epoch(),
                        actor_id,
                        &current_scope_digest,
                        earliest_available_seq,
                        latest_seq,
                        0,
                        current_frontier,
                    );
                }
                CursorResumeDecision::Replay { events, .. } => {
                    if restricted {
                        return build_reset_response(
                            CursorResetReason::ScopeChanged,
                            true,
                            cursor_mac_key,
                            workspace_id,
                            service_epoch,
                            stream.stream_epoch(),
                            actor_id,
                            &current_scope_digest,
                            earliest_available_seq,
                            latest_seq,
                            0,
                            current_frontier,
                        );
                    }
                    (events, cursor.seq, cursor.seq)
                }
            }
        }
        DecodedCursorToken::Sealed(header) => {
            if header.actor_id != actor_id {
                return Err(WorkspaceError::permission_denied(format!(
                    "Subscription cursor belongs to actor '{}', not authenticated actor '{actor_id}'",
                    header.actor_id
                ))
                .with_details(json!({
                    "kind": "cursor_actor_mismatch",
                    "cursorActorId": header.actor_id,
                    "authenticatedActorId": actor_id,
                })));
            }
            if header.workspace_id != workspace_id {
                return Err(WorkspaceError::permission_denied(format!(
                    "Subscription cursor belongs to workspace '{}', not target workspace '{workspace_id}'",
                    header.workspace_id
                ))
                .with_details(json!({
                    "kind": "cursor_workspace_mismatch",
                    "cursorWorkspaceId": header.workspace_id,
                    "targetWorkspaceId": workspace_id,
                })));
            }
            if header.service_epoch > service_epoch {
                return Err(WorkspaceError::integrity_error(format!(
                    "Subscription cursor claims future serviceEpoch {} (active epoch is {service_epoch})",
                    header.service_epoch
                ))
                .with_details(json!({
                    "kind": "cursor_future_epoch",
                    "cursorEpoch": header.service_epoch,
                    "activeEpoch": service_epoch,
                })));
            }
            if header.service_epoch < service_epoch {
                return build_reset_response(
                    CursorResetReason::EpochRolledOver {
                        previous_service_epoch: header.service_epoch,
                        current_service_epoch: service_epoch,
                        previous_stream_epoch: String::new(),
                        current_stream_epoch: stream.stream_epoch().to_owned(),
                        previous_frontier: SCOPED_FRONTIER_LABEL.to_owned(),
                    },
                    restricted,
                    cursor_mac_key,
                    workspace_id,
                    service_epoch,
                    stream.stream_epoch(),
                    actor_id,
                    &current_scope_digest,
                    earliest_available_seq,
                    latest_seq,
                    0,
                    current_frontier,
                );
            }

            let sealed_payload = header.decrypt(cursor_mac_key)?;
            if sealed_payload.stream_epoch != stream.stream_epoch() {
                return build_reset_response(
                    CursorResetReason::EpochRolledOver {
                        previous_service_epoch: header.service_epoch,
                        current_service_epoch: service_epoch,
                        previous_stream_epoch: sealed_payload.stream_epoch,
                        current_stream_epoch: stream.stream_epoch().to_owned(),
                        previous_frontier: sealed_payload.frontier,
                    },
                    restricted,
                    cursor_mac_key,
                    workspace_id,
                    service_epoch,
                    stream.stream_epoch(),
                    actor_id,
                    &current_scope_digest,
                    earliest_available_seq,
                    latest_seq,
                    sealed_payload.visible_seq,
                    current_frontier,
                );
            }
            if sealed_payload.scope_digest_sha256 != current_scope_digest {
                return build_reset_response(
                    CursorResetReason::ScopeChanged,
                    restricted,
                    cursor_mac_key,
                    workspace_id,
                    service_epoch,
                    stream.stream_epoch(),
                    actor_id,
                    &current_scope_digest,
                    earliest_available_seq,
                    latest_seq,
                    sealed_payload.visible_seq,
                    current_frontier,
                );
            }

            match stream.buffer().plan_replay(sealed_payload.store_seq) {
                ReplayPlan::Replay { events, .. } => {
                    (events, sealed_payload.store_seq, sealed_payload.visible_seq)
                }
                ReplayPlan::Reset(reset) => {
                    return build_reset_response(
                        CursorResetReason::WindowEvicted {
                            requested_seq: sealed_payload.store_seq,
                            earliest_available_seq: reset.earliest_available_seq,
                            latest_seq: reset.latest_seq,
                        },
                        restricted,
                        cursor_mac_key,
                        workspace_id,
                        service_epoch,
                        stream.stream_epoch(),
                        actor_id,
                        &current_scope_digest,
                        reset.earliest_available_seq,
                        reset.latest_seq,
                        sealed_payload.visible_seq,
                        current_frontier,
                    );
                }
            }
        }
    };

    let (policy, cert_scope) = caller_policy_and_scope(verified);
    for ev in &events {
        if ev.scope.history_rewritten
            || ev.event_type == event_types::SECURITY_EXCISION
            || ev.event_type == event_types::FINALITY_EXCISED
        {
            return build_reset_response(
                CursorResetReason::HistoryExcised,
                restricted,
                cursor_mac_key,
                workspace_id,
                service_epoch,
                stream.stream_epoch(),
                actor_id,
                &current_scope_digest,
                earliest_available_seq,
                latest_seq,
                prev_visible_seq,
                current_frontier,
            );
        }
        if ev.scope.offline_gap || ev.event_type == event_types::STREAM_RESET {
            return build_reset_response(
                CursorResetReason::OfflineGap,
                restricted,
                cursor_mac_key,
                workspace_id,
                service_epoch,
                stream.stream_epoch(),
                actor_id,
                &current_scope_digest,
                earliest_available_seq,
                latest_seq,
                prev_visible_seq,
                current_frontier,
            );
        }
        if ev.scope.access_changed {
            let touches_caller = ev.scope.global_crl_or_policy_change
                || ev
                    .scope
                    .confidentiality_touched_modules
                    .iter()
                    .any(|m| module_readable_by_caller(policy, cert_scope, m));
            if touches_caller {
                return build_reset_response(
                    CursorResetReason::ScopeChanged,
                    restricted,
                    cursor_mac_key,
                    workspace_id,
                    service_epoch,
                    stream.stream_epoch(),
                    actor_id,
                    &current_scope_digest,
                    earliest_available_seq,
                    latest_seq,
                    prev_visible_seq,
                    current_frontier,
                );
            }
        }
    }

    let limit = max_events
        .map_or(DEFAULT_RESUME_MAX_EVENTS, |v| v.clamp(1, MAX_RESUME_MAX_EVENTS));
    let byte_budget = max_bytes.map_or(DEFAULT_RESUME_MAX_BYTES, |v| {
        v.clamp(MIN_RESUME_MAX_BYTES, MAX_RESUME_MAX_BYTES)
    });

    let mut delivered = Vec::new();
    let mut delivered_bytes = 0usize;
    let mut delivered_store_seq = start_store_seq;
    let mut visible_seq = prev_visible_seq;
    let mut cap_reached = false;
    let mut has_more = false;
    let mut truncated = false;

    for ev in &events {
        let Some(mut wire_ev) = filter_and_redact_semantic_event(
            ev,
            verified,
            effective_filter,
            stream.stream_epoch(),
        ) else {
            if !cap_reached {
                delivered_store_seq = ev.seq;
            }
            continue;
        };

        if cap_reached {
            has_more = true;
            truncated = true;
            break;
        }

        let next_visible_seq = if restricted {
            visible_seq.saturating_add(1)
        } else {
            ev.seq
        };
        if restricted {
            project_wire_event_for_restricted_caller(
                &mut wire_ev,
                workspace_id,
                actor_id,
                &ev.event_id,
                next_visible_seq,
            );
        }

        let ev_bytes = serde_json::to_vec(&wire_ev).map_or(0, |b| b.len());
        if delivered.is_empty() && ev_bytes > byte_budget {
            return build_reset_response(
                CursorResetReason::EventExceedsByteBudget {
                    required_bytes: ev_bytes,
                    max_bytes: byte_budget,
                },
                restricted,
                cursor_mac_key,
                workspace_id,
                service_epoch,
                stream.stream_epoch(),
                actor_id,
                &current_scope_digest,
                earliest_available_seq,
                latest_seq,
                visible_seq,
                current_frontier,
            );
        }
        if delivered.len() >= limit || delivered_bytes.saturating_add(ev_bytes) > byte_budget {
            has_more = true;
            truncated = true;
            break;
        }

        delivered_bytes = delivered_bytes.saturating_add(ev_bytes);
        delivered_store_seq = ev.seq;
        visible_seq = next_visible_seq;
        delivered.push(wire_ev);

        if delivered.len() >= limit || delivered_bytes >= byte_budget {
            cap_reached = true;
        }
    }

    let final_store_seq = if has_more {
        delivered_store_seq
    } else {
        latest_seq
    };
    if restricted {
        let public_frontier = SCOPED_FRONTIER_LABEL.to_owned();
        let display_key = restricted_display_mac_key(cursor_mac_key);
        let next_cursor = BoundSubscriptionCursor::issue(
            &display_key,
            workspace_id,
            service_epoch,
            stream.stream_epoch(),
            actor_id,
            &current_scope_digest,
            visible_seq,
            public_frontier.clone(),
        )?;
        let next_cursor_token = encode_sealed_cursor_token(
            cursor_mac_key,
            workspace_id,
            service_epoch,
            actor_id,
            &SealedCursorPayload {
                stream_epoch: stream.stream_epoch().to_owned(),
                scope_digest_sha256: current_scope_digest,
                store_seq: final_store_seq,
                visible_seq,
                frontier: public_frontier,
            },
        )?;
        Ok(ResumeSubscriptionResponse::Replay {
            events: delivered,
            next_cursor_token,
            next_cursor,
            has_more,
            truncated,
            earliest_available_seq: 0,
            latest_seq: visible_seq,
        })
    } else {
        let next_cursor = BoundSubscriptionCursor::issue(
            cursor_mac_key,
            workspace_id,
            service_epoch,
            stream.stream_epoch(),
            actor_id,
            &current_scope_digest,
            final_store_seq,
            current_frontier,
        )?;
        let next_cursor_token = next_cursor.encode_token()?;
        Ok(ResumeSubscriptionResponse::Replay {
            events: delivered,
            next_cursor_token,
            next_cursor,
            has_more,
            truncated,
            earliest_available_seq,
            latest_seq,
        })
    }
}

#[cfg(test)]
mod proposal_projection_tests {
    use super::*;

    #[test]
    fn restricted_replay_preserves_review_status_without_revision_wide_evidence() {
        let mut event = json!({
            "type": "proposal.created",
            "payload": {
                "reviewStatus": "pending",
                "targetFrontier": "private-frontier",
                "changeSetIds": ["private-set"],
                "patchIds": ["private-patch"],
                "counterexample": "private-probe",
                "finalitySeparation": {"localTentativeCount": 2}
            }
        });
        project_wire_event_for_restricted_caller(&mut event, "workspace", "reader", "id", 1);
        assert_eq!(event["payload"], json!({"reviewStatus": "pending"}));
    }
}
