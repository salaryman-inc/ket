use super::descriptor::{
    DaemonLensSpawnRequest, DaemonLensSpawnResponse, DaemonRemoteSyncRequest,
    DaemonRemoteSyncResponse, DaemonSignerCallback, DaemonSyncWorktreeRequest,
    DaemonSyncWorktreeResponse, DaemonWorkspaceContext, RemoteSignRequest, RemoteSignResponse,
};
use super::freshness::SessionWatermark;
use super::handle_json_rpc;
use super::http::Activity;
use super::lifecycle::{
    LifecycleClock, LifecycleEvaluation, MemoryPressureSignal, WorkspaceLifecyclePolicy,
    WorkspaceLifecycleReport, WorkspaceResidencyState, WorkspaceWakeHook,
};
use super::mcp::Sessions;
use crate::workspace::{
    add_goals_bounded, bound_tracks_response, build_explore_direct, build_explore_unfiltered,
    build_list_nodes_response, build_next_lens_patch, build_status_response,
    capture_conflicts_sidecar_snapshot_locked, check_lens_edit_offline, check_tool_profile,
    compute_node_provenance_from_audit, compute_remote_freshness, derive_snapshot_index,
    evaluate_lens_check_edit, execute_search_with_index, has_explore_options, has_status_options,
    human_lens_status, prepare_clean_resolution, prepare_lens_land, reconcile_lens_land_snapshot,
    refresh_lens_conflicts_sidecar_from_snapshot, reject_read, render_safe_node_code,
    replay_frontier_graph_from_audit_readonly, unix_now_secs, DaemonCleanResolutionRequest, DaemonCleanResolutionResponse,
    DaemonLandPatchRequest, DaemonLandPrepareRequest, DaemonLandPrepareResponse,
    DaemonLandReconcileRequest, DaemonLandReconcileResponse, DirectExploreInput, DirectStatusInput,
    DiscoveredWitnessIndex, KetWorkspaceServer, LensCheckEditReport, LensCheckEditRequest,
    LensPatchSubmission, LensProjectionSnapshot, McpProfile, NodeChangeProvenance,
    ObservedUpstreamFrontier, PreparedCheck, ReadAuthoritySnapshot, ReadContextData,
    ReadOnlyWorkspaceSnapshot, ReadTracking, RegisteredWitnesses, SearchIndexCache,
    WorkspaceDirFingerprint, WorkspaceOpenSpec, DEFAULT_STATUS_INLINE_NODE_THRESHOLD,
};
use ket_core::{
    event_types, CacheMetricsSnapshot, CacheSlotId, CausalPatch, EdgeKind, EventReplayBuffer,
    FrontierId, GraphOp, KetEvent, NodeId, PatchId, PhaseTimings, ReplayPlan, SemanticGraph,
    SharedBoundedCache, SseCursor, StreamConnectedPayload, SuperpositionNode,
    WorkspaceCacheBudgets, WorkspaceMemoryReport,
};
use ket_crypto::{verify_landing_approval, verify_patch_signature};
use ket_lang::{create_default_language_registry, LanguageRegistry};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex, Semaphore};

const MIN_BROADCAST_CAPACITY: usize = 128;

/// Structured scope and history metadata indexed alongside each [`KetEvent`] for
/// scoped MCP subscriptions and bounded `ket_changes` replay.
#[derive(Debug, Clone, Default)]
pub(crate) struct EventScopeMetadata {
    pub(crate) frontier: String,
    pub(crate) previous_frontier: Option<String>,
    pub(crate) changed_node_ids: BTreeSet<NodeId>,
    pub(crate) removed_node_ids: BTreeSet<NodeId>,
    pub(crate) touched_symbols: BTreeSet<String>,
    pub(crate) touched_modules: BTreeSet<String>,
    pub(crate) touched_tracks: BTreeSet<String>,
    pub(crate) touched_goal_ids: BTreeSet<String>,
    pub(crate) touched_proposals: BTreeSet<String>,
    pub(crate) touched_patch_ids: BTreeSet<PatchId>,
    pub(crate) touched_lens_ids: BTreeSet<String>,
    pub(crate) history_rewritten: bool,
    pub(crate) access_changed: bool,
}

/// Replayable workspace event pairing a canonical [`KetEvent`] with internal scope metadata.
#[derive(Debug, Clone)]
pub(crate) struct EventRecord {
    pub(crate) event: KetEvent,
    pub(crate) scope: EventScopeMetadata,
}

impl EventRecord {
    pub(super) fn unscoped(event: KetEvent) -> Self {
        Self {
            event,
            scope: EventScopeMetadata::default(),
        }
    }
}

struct EventHubInner {
    upstream: Option<Value>,
    buffer: EventReplayBuffer<EventRecord>,
    tx: broadcast::Sender<EventRecord>,
}

/// Subscription handle capturing both initial replay/reset frames and live broadcasts atomically.
pub(super) struct EventSubscription {
    pub(super) initial: VecDeque<EventRecord>,
    pub(super) rx: broadcast::Receiver<EventRecord>,
    pub(super) last_seq: u64,
}

fn generate_stream_epoch() -> String {
    super::descriptor::random_token().map_or_else(
        |_| {
            let now = unix_now_secs();
            format!("{now:016x}")
        },
        |tok| tok.chars().take(16).collect(),
    )
}

/// Per-workspace monotonic `KetEvent` hub with bounded replay ring buffer and live broadcast.
pub(crate) struct EventHub {
    tenant: String,
    stream_epoch: String,
    inner: Mutex<EventHubInner>,
}

impl EventHub {
    pub(crate) fn new(tenant: impl Into<String>, replay_capacity: usize) -> Self {
        let capacity = replay_capacity.max(1);
        let (tx, _) = broadcast::channel(capacity.max(MIN_BROADCAST_CAPACITY));
        Self {
            tenant: tenant.into(),
            stream_epoch: generate_stream_epoch(),
            inner: Mutex::new(EventHubInner {
                upstream: None,
                buffer: EventReplayBuffer::new(capacity),
                tx,
            }),
        }
    }

    pub(crate) fn from_persisted(
        tenant: impl Into<String>,
        stream_epoch: impl Into<String>,
        replay_capacity: usize,
        latest_seq: u64,
        persisted: Vec<(u64, EventRecord)>,
    ) -> Self {
        let capacity = replay_capacity.max(1);
        let (tx, _) = broadcast::channel(capacity.max(MIN_BROADCAST_CAPACITY));
        Self {
            tenant: tenant.into(),
            stream_epoch: stream_epoch.into(),
            inner: Mutex::new(EventHubInner {
                upstream: None,
                buffer: EventReplayBuffer::from_persisted(capacity, latest_seq, persisted),
                tx,
            }),
        }
    }

    pub(crate) fn push_persisted_record(&self, record: EventRecord) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = record.event.seq;
        if guard.buffer.push_with_seq(seq, record.clone()) {
            if record.event.event_type == "upstream.frontier" {
                guard.upstream = Some(record.event.payload.clone());
            }
            let _ = guard.tx.send(record);
        }
    }

    pub(crate) fn stream_epoch(&self) -> &str {
        &self.stream_epoch
    }

    pub(crate) fn cursor_window(&self) -> (String, u64, u64) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            self.stream_epoch.clone(),
            guard.buffer.earliest_available_seq(),
            guard.buffer.latest_seq(),
        )
    }

    pub(super) fn plan_replay_records(
        &self,
        since_seq: u64,
    ) -> (String, u64, u64, ReplayPlan<EventRecord>) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let earliest = guard.buffer.earliest_available_seq();
        let latest = guard.buffer.latest_seq();
        let plan = guard.buffer.plan_replay(since_seq);
        (self.stream_epoch.clone(), earliest, latest, plan)
    }

    pub(super) fn publish(
        &self,
        event_type: impl Into<String>,
        actor_id: Option<String>,
        correlation: Option<ket_core::PatchCorrelation>,
        payload: Value,
    ) -> KetEvent {
        self.publish_scoped(
            event_type,
            actor_id,
            correlation,
            payload,
            EventScopeMetadata::default(),
        )
    }

    pub(super) fn publish_scoped(
        &self,
        event_type: impl Into<String>,
        actor_id: Option<String>,
        correlation: Option<ket_core::PatchCorrelation>,
        payload: Value,
        scope: EventScopeMetadata,
    ) -> KetEvent {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tenant = self.tenant.clone();
        let (_seq, record) = guard.buffer.push_with(|seq| {
            let event = KetEvent::new(seq, event_type, tenant, payload)
                .with_actor_id(actor_id)
                .with_correlation(correlation);
            EventRecord { event, scope }
        });
        if record.event.event_type == "upstream.frontier" {
            guard.upstream = Some(record.event.payload.clone());
        }
        let _ = guard.tx.send(record.clone());
        record.event
    }

    pub(super) fn upstream(&self) -> Option<Value> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .upstream
            .clone()
    }

    pub(super) fn subscribe_live(&self) -> broadcast::Receiver<EventRecord> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tx
            .subscribe()
    }

    pub(super) fn live_subscriber_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tx
            .receiver_count()
    }

    pub(super) fn subscribe_with_cursor(
        &self,
        cursor: SseCursor,
        frontier: String,
    ) -> EventSubscription {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rx = guard.tx.subscribe();
        let latest_seq = guard.buffer.latest_seq();
        let earliest_available_seq = guard.buffer.earliest_available_seq();
        let (initial, last_seq) = match cursor {
            SseCursor::None => (
                vec![EventRecord::unscoped(KetEvent::stream_connected(
                    self.tenant.clone(),
                    StreamConnectedPayload {
                        frontier,
                        latest_seq,
                        earliest_available_seq,
                    },
                ))],
                latest_seq,
            ),
            SseCursor::Seq(requested) => match guard.buffer.plan_replay(requested) {
                ReplayPlan::Replay {
                    events,
                    resume_after_seq,
                } => (events, resume_after_seq),
                ReplayPlan::Reset(reset_payload) => (
                    vec![EventRecord::unscoped(KetEvent::stream_reset(
                        self.tenant.clone(),
                        reset_payload,
                    ))],
                    latest_seq,
                ),
            },
            SseCursor::Invalid => (
                vec![EventRecord::unscoped(KetEvent::stream_reset(
                    self.tenant.clone(),
                    guard.buffer.reset_payload("invalid_cursor"),
                ))],
                latest_seq,
            ),
        };
        EventSubscription {
            initial: VecDeque::from(initial),
            rx,
            last_seq,
        }
    }

    pub(super) fn recover_after_lag(&self, last_seq: u64) -> (VecDeque<EventRecord>, u64) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.buffer.plan_replay(last_seq) {
            ReplayPlan::Replay {
                events,
                resume_after_seq,
            } => (VecDeque::from(events), resume_after_seq),
            ReplayPlan::Reset(mut reset_payload) => {
                reset_payload.reason = Some("broadcast_lagged".to_string());
                let latest = reset_payload.latest_seq;
                (
                    VecDeque::from(vec![EventRecord::unscoped(KetEvent::stream_reset(
                        self.tenant.clone(),
                        reset_payload,
                    ))]),
                    latest,
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SnapshotViewKind {
    Status,
    UiState,
}

fn approx_json_bytes(val: &Value) -> usize {
    match val {
        Value::Null | Value::Bool(_) => 16,
        Value::Number(_) => 24,
        Value::String(s) => 32 + s.len(),
        Value::Array(items) => {
            32 + items
                .iter()
                .map(approx_json_bytes)
                .fold(0usize, usize::saturating_add)
        }
        Value::Object(map) => {
            48 + map
                .iter()
                .map(|(k, v)| 32 + k.len() + approx_json_bytes(v))
                .fold(0usize, usize::saturating_add)
        }
    }
}

/// A structurally shared graph and its matching metadata, published as one unit.
/// Reads never acquire the solver's workspace mutex or the cross-process file lock.
pub(crate) struct Snapshot {
    pub(crate) proposal_feedback_count: usize,
    view_cache: SharedBoundedCache<SnapshotViewKind, Value>,
    pub(crate) pending_patch_ids: Vec<String>,
    pub(crate) active_causal_conflicts: Vec<ket_core::CausalConflict>,
    pub(crate) quarantined_patches: Value,
    log_integrity: Value,
    secret_audit: Value,
    registry: Arc<LanguageRegistry>,
    historical_witnesses: SharedBoundedCache<String, DiscoveredWitnessIndex>,
    pub(crate) releases: crate::releases::Releases,
    pub(crate) release_roots: Vec<ket_crypto::ReleaseTrustRoot>,
    pub(crate) tracks: Value,
    pub(crate) goals: Value,
    pub(super) status_provenance: Value,
    pub(crate) frontier: String,
    pub(crate) graph: SemanticGraph,
    pub(crate) tips: Vec<String>,
    tracking: ReadTracking,
    search_index: SearchIndexCache,
    read_context: ReadContextData,
    authority: ReadAuthoritySnapshot,
    pub(crate) authority_fingerprint: String,
    pub(crate) excised: BTreeSet<String>,
    pub(crate) finality: ket_core::FinalityController,
    pub(crate) patch_meta: BTreeMap<String, (String, ket_core::PatchCorrelation)>,
    pub(crate) patch_targets: BTreeMap<PatchId, BTreeSet<NodeId>>,
    pub(crate) proposal_journal_events: BTreeMap<String, Vec<KetEvent>>,
    pub(crate) latest_patch_id: Option<String>,
    pub(crate) store_root: PathBuf,
    fingerprint: WorkspaceDirFingerprint,
    frontier_index: usize,
    log_entry_count: usize,
    pub(crate) frontier_snapshots: BTreeMap<FrontierId, SemanticGraph>,
    pub(crate) frontier_tips: BTreeMap<FrontierId, Vec<PatchId>>,
    pub(crate) active_superpositions: Vec<SuperpositionNode>,
    pub(crate) escalations: Vec<Value>,
    node_provenance: BTreeMap<NodeId, NodeChangeProvenance>,
    pub(crate) revision: String,
}

const fn op_kind_name(op: &GraphOp) -> &'static str {
    match op {
        GraphOp::SetProjection { .. } => "SetProjection",
        GraphOp::AddNode { .. } => "AddNode",
        GraphOp::RemoveNode { .. } => "RemoveNode",
        GraphOp::MutateBody { .. } => "MutateBody",
        GraphOp::ChangeContract { .. } => "ChangeContract",
        GraphOp::RenameSymbol { .. } => "RenameSymbol",
        GraphOp::MoveNode { .. } => "MoveNode",
        GraphOp::ResolveSuperposition { .. } => "ResolveSuperposition",
    }
}

mod resource_review;

fn build_ui_state(
    ws: &KetWorkspaceServer,
    status: &Value,
    tracks: &Value,
    frontier: &str,
    tips: &[String],
) -> Result<Value, String> {
    let merkle_root = ws.repo.graph.merkle_root_hex();
    let mut latest_provenance: BTreeMap<String, Value> = BTreeMap::new();
    let entries = ws.log.entries.try_as_slice()?;
    let mut audit_entries = Vec::with_capacity(entries.len());

    let mut schemas = super::resource_review::initial(&ws.genesis_graph);
    let mut history_frontiers = resource_review::HistoryFrontiers::new(ws, entries);
    let mut review_budget = 8;
    for (position, entry) in entries.iter().enumerate() {
        let patch = &entry.patch;
        let has_signature = patch.signature.is_some();
        let author_sig_ok = ws
            .keys
            .get(&patch.author)
            .is_some_and(|kp| verify_patch_signature(patch, kp));
        let cosign_needed = patch.co_signed
            || patch
                .authorization
                .as_ref()
                .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());
        let cosign_ok = !cosign_needed
            || patch.authorization.as_ref().is_some_and(|auth| {
                auth.cosigner_id
                    .as_deref()
                    .filter(|id| *id != patch.author.as_str())
                    .and_then(|id| ws.keys.get(id))
                    .is_some_and(|cosigner| verify_landing_approval(auth, cosigner))
            });
        let signature_verified = author_sig_ok && cosign_ok;
        let mutated_nodes: Vec<String> = patch
            .mutates
            .iter()
            .map(|op| op.target_node_id().to_string())
            .collect();
        let op_kinds: Vec<&'static str> = patch.mutates.iter().map(op_kind_name).collect();
        let excised = ws.excised_patch_ids.contains(&patch.id);
        let finality = ws.finality.records.get(&patch.id).map(|r| &r.state);
        let cosigner_id = patch
            .authorization
            .as_ref()
            .and_then(|a| a.cosigner_id.clone());

        if !excised {
            let prov = json!({
                "patchId": patch.id,
                "author": patch.author,
                "intent": patch.intent,
                "goalId": patch.goal_id,
                "sessionId": patch.session_id(),
                "metadata": patch.metadata,
                "baseFrontier": patch.base_frontier,
                "signatureVerified": signature_verified,
            });
            for nid in &mutated_nodes {
                latest_provenance.insert(nid.clone(), prov.clone());
            }
        }

        let summaries = if !excised && entries.len() - position <= 8 {
            resource_review::history(&mut history_frontiers, patch, &mut review_budget)
        } else {
            BTreeMap::new()
        };
        audit_entries.push(json!({
            "resourceSummaries": summaries,
            "index": entry.index,
            "prevHash": entry.prev_hash,
            "entryHash": entry.entry_hash,
            "patchId": patch.id,
            "author": patch.author,
            "intent": patch.intent,
            "goalId": patch.goal_id,
            "sessionId": patch.session_id(),
            "metadata": patch.metadata,
            "baseFrontier": patch.base_frontier,
            "parents": patch.parents,
            "mutatedNodes": mutated_nodes,
            "opKinds": op_kinds,
            "resourceChanges": super::resource_review::changes(&mut schemas, &patch.mutates, excised),
            "coSigned": patch.co_signed,
            "cosignerId": cosigner_id,
            "hasSignature": has_signature,
            "signatureVerified": signature_verified,
            "excised": excised,
            "finality": finality,
        }));
    }

    let mut variant_budget = 8;
    let superpositions: Vec<Value> = ws
        .repo
        .active_superpositions
        .iter()
        .map(|sup| {
            let base_code = render_safe_node_code(&sup.base, &ws.repo.graph)
                .unwrap_or_else(|_| sup.base.body.clone());
            let variants: Vec<Value> = sup
                .variants
                .iter()
                .map(|v| {
                    let rendered = ket_core::render_variant_body(v, &ws.repo.graph, &sup.base)
                        .unwrap_or_else(|_| v.body.clone());
                    let contract_changed = v.contract.signature != sup.base.contract.signature
                        || v.contract.behavior_tags != sup.base.contract.behavior_tags;
                    let has_effect_net = v.edges.iter().any(|e| e.kind == EdgeKind::EffectNet);
                    let has_effect_db = v.edges.iter().any(|e| e.kind == EdgeKind::EffectDb);
                    let summary = resource_review::summarize(
                        ws,
                        &sup.base,
                        &v.body,
                        v.blob_ref.as_ref(),
                        &mut variant_budget,
                    );
                    json!({
                        "patchId": v.patch_id,
                        "author": v.author,
                        "intent": v.intent,
                        "baseFrontier": v.base_frontier,
                        "signature": v.contract.signature,
                        "behaviorTags": v.contract.behavior_tags,
                        "contractChanged": contract_changed,
                        "renderedCode": rendered,
                        "resourceSummary": summary,
                        "edges": v.edges,
                        "hasEffectNet": has_effect_net,
                        "hasEffectDb": has_effect_db,
                        "witnesses": v.witnesses,
                    })
                })
                .collect();
            let mut item = json!({
                "nodeId": sup.node_id,
                "symbol": format!("{}::{}", sup.base.module, sup.base.name),
                "module": sup.base.module,
                "name": sup.base.name,
                "kind": sup.base.kind,
                "language": sup.base.language,
                "filePath": sup.base.file_path,
                "baseSignature": sup.base.contract.signature,
                "baseBehaviorTags": sup.base.contract.behavior_tags,
                "baseCode": base_code,
                "baseEdges": sup.base.edges,
                "variants": variants,
            });
            crate::workspace::add_ownership(&mut item, sup);
            item
        })
        .collect();

    let pending_patches: Vec<Value> = ws
        .repo
        .pending_patches
        .iter()
        .map(|p| {
            let has_net = p
                .mutates
                .iter()
                .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectNet));
            let has_db = p
                .mutates
                .iter()
                .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectDb));
            json!({
                "id": p.id,
                "author": p.author,
                "intent": p.intent,
                "goalId": p.goal_id,
                "sessionId": p.session_id(),
                "metadata": p.metadata,
                "baseFrontier": p.base_frontier,
                "parents": p.parents,
                "mutatedNodes": p.mutates.iter().map(GraphOp::target_node_id).collect::<Vec<_>>(),
                "hasEffectNet": has_net,
                "hasEffectDb": has_db,
                "coSigned": p.co_signed,
            })
        })
        .collect();

    let mut narrative_goals: BTreeMap<String, Vec<&ket_core::NarrativeEntry>> = BTreeMap::new();
    for item in &ws.narrative.entries {
        narrative_goals
            .entry(item.goal_id.clone())
            .or_default()
            .push(item);
    }

    let mut actor_ids: BTreeSet<&String> = ws.keys.keys.keys().collect();
    actor_ids.extend(ws.policies.keys());
    actor_ids.extend(ws.access.active_certs.keys());
    let actors: Vec<Value> = actor_ids
        .into_iter()
        .map(|id| {
            let pol = ws.effective_actor_policy(id);
            json!({
                "actorId": id,
                "role": ws.actor_role(id),
                "revoked": ws.access.revoked_actors.contains_key(id),
                "enrolled": ws.policies.contains_key(id),
                "activeCertId": ws.access.active_certs.get(id),
                "capabilities": pol.map(|p| json!({
                    "allowedNodes": p.allowed_nodes,
                    "allowedReadModules": p.allowed_read_modules,
                    "allowedSecretScopes": p.allowed_secret_scopes,
                    "allowNewNetworkEffect": p.allow_new_network_effect,
                    "allowNewDbEffect": p.allow_new_db_effect,
                    "allowProtectedWitnessEdits": p.allow_protected_witness_edits,
                    "canApproveProposals": p.can_approve_proposals,
                    "canApproveEffects": p.can_approve_effects,
                    "canApproveProtectedWitnesses": p.can_approve_protected_witnesses,
                    "canApproveTracks": p.can_approve_tracks,
                    "canIssueCerts": p.can_issue_certs,
                    "canLandLens": p.can_land_lens,
                    "canSyncRemote": p.can_sync_remote,
                    "canExciseActors": p.can_excise_actors,
                    "canManagePolicy": p.can_manage_policy,
                    "canManageScopes": p.can_manage_scopes,
                    "canDeclassify": p.can_declassify,
                    "canRotateDeks": p.can_rotate_deks,
                    "requireApproval": ws.access.require_approval.contains(id),
                })),
            })
        })
        .collect();

    let nodes: Vec<Value> = ws
        .repo
        .graph
        .nodes
        .values()
        .map(|n| {
            let mut item = json!({
                "id": n.id,
                "symbol": format!("{}::{}", n.module, n.name),
                "module": n.module,
                "name": n.name,
                "kind": n.kind,
                "language": n.language,
                "filePath": n.file_path,
                "signature": n.contract.signature,
                "behaviorTags": n.contract.behavior_tags,
                "edges": n.edges,
                "recentProvenance": latest_provenance.get(&n.id),
            });
            if n.is_confidential() {
                item["redacted"] = json!(true);
                item["confidentialityMode"] = json!(n.confidentiality_mode().as_str());
            }
            item
        })
        .collect();

    Ok(json!({
        "ok": true,
        "frontier": frontier,
        "merkleRoot": merkle_root,
        "workspaceId": ws.workspace_id(),
        "sourceDir": ws.source_dir.to_string_lossy(),
        "nodeCount": ws.repo.graph.nodes.len(),
        "tips": tips,
        "status": status,
        "tracks": tracks,
        "superpositions": superpositions,
        "causalConflicts": ws.repo.active_causal_conflicts,
        "pendingPatches": pending_patches,
        "auditLog": {
            "integrity": status["logIntegrity"],
            "entries": audit_entries,
        },
        "narrative": {
            "entries": ws.narrative.entries,
            "goals": narrative_goals,
        },
        "actors": actors,
        "nodes": nodes,
    }))
}

impl Snapshot {
    pub(crate) fn capture(ws: &KetWorkspaceServer) -> Result<Self, String> {
        let tracks = ws.tracks_full_snapshot_json();
        let (status_provenance, _) = ws.build_status_provenance_summary(None, false);
        let frontier = ws.repo.frontier_id();
        let tips = ws.repo.tip_patch_ids_at(&frontier);
        let read_context = ws.build_read_context_data();
        let mixed_entries = ws.authenticated_audit_entries()?;
        let mut patch_meta = BTreeMap::new();
        let mut patch_targets: BTreeMap<PatchId, BTreeSet<NodeId>> = BTreeMap::new();
        for audit_entry in &mixed_entries {
            for patch in audit_entry.causal_patches() {
                let targets: BTreeSet<NodeId> = patch
                    .mutates
                    .iter()
                    .map(|op| op.target_node_id().to_owned())
                    .collect();
                patch_meta.insert(patch.id.clone(), (patch.author.clone(), patch.correlation()));
                patch_targets.insert(patch.id, targets);
            }
        }
        for patch in &ws.repo.pending_patches {
            patch_meta.insert(
                patch.id.clone(),
                (patch.author.clone(), patch.correlation()),
            );
            let targets: BTreeSet<NodeId> = patch
                .mutates
                .iter()
                .map(|op| op.target_node_id().to_owned())
                .collect();
            patch_targets.insert(patch.id.clone(), targets);
        }
        let latest_patch_id = mixed_entries
            .last()
            .and_then(|e| e.patch_ids().into_iter().last());
        let log_entry_count = mixed_entries.len();
        let node_provenance = compute_node_provenance_from_audit(
            &mixed_entries,
            &ws.excised_patch_ids,
            &ws.repo.frontier_tips,
        );
        let mut frontier_snapshots = ws.repo.frontier_snapshots.clone();
        frontier_snapshots
            .entry("F0".to_string())
            .or_insert_with(|| ws.genesis_graph.clone().with_store_root(&ws.store_root));
        frontier_snapshots.insert(frontier.clone(), ws.repo.graph.clone());
        let store_root = ws.store_root.clone();
        let fingerprint = WorkspaceDirFingerprint::capture(&store_root);
        let authority = ReadAuthoritySnapshot::from_workspace(ws);
        let authority_fingerprint = authority.fingerprint();
        let pending_patch_ids: Vec<String> = ws
            .repo
            .pending_patches
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let active_causal_conflicts = ws.repo.active_causal_conflicts.clone();
        let quarantined_patches = json!(ws.quarantined_patches);
        let log_integrity = json!(ws.log.verify_integrity(Some(&ws.keys)));
        let secret_audit = json!(ws.audit_secrets().ok());
        let budgets = ws.cache_budgets();
        let pool = ws.cache_pool();
        let view_cache =
            SharedBoundedCache::new(CacheSlotId::SnapshotViews, budgets.snapshot_view_bytes);
        view_cache.attach_pool(&pool);
        let historical_witnesses = SharedBoundedCache::new(
            CacheSlotId::WitnessSnapshots,
            budgets.witness_snapshot_bytes,
        );
        historical_witnesses.attach_pool(&pool);
        Ok(Self {
            proposal_feedback_count: ws.proposal_feedback_count(),
            goals: json!(ws.goal_views(None, None)),
            view_cache,
            pending_patch_ids,
            active_causal_conflicts,
            quarantined_patches,
            log_integrity,
            secret_audit,
            registry: Arc::clone(&ws.registry),
            historical_witnesses,
            releases: ws.releases.clone(),
            release_roots: ws.release_trust_roots.clone(),
            tracks,
            status_provenance,
            frontier,
            graph: ws.repo.graph.clone(),
            tips,
            tracking: ws.read_tracking.clone(),
            search_index: ws.search_index.clone(),
            read_context,
            authority,
            authority_fingerprint,
            excised: ws.excised_patch_ids.clone(),
            finality: ws.finality.clone(),
            patch_meta,
            patch_targets,
            proposal_journal_events: ws.proposal_journal_snapshot(),
            latest_patch_id,
            store_root,
            fingerprint,
            frontier_index: ws.repo.frontier_index,
            log_entry_count,
            frontier_snapshots,
            frontier_tips: ws.repo.frontier_tips.clone(),
            active_superpositions: ws.repo.active_superpositions.clone(),
            escalations: ws
                .repo
                .active_superpositions
                .iter()
                .filter(|s| s.resolution.as_ref().is_some_and(|r| r.escalated))
                .filter_map(|s| ws.escalation_bundle(s))
                .collect(),
            node_provenance,
            revision: ws.revision_id()?,
        })
    }

    pub(super) fn discovered_witnesses(&self) -> Result<Arc<DiscoveredWitnessIndex>, String> {
        if let Some(existing) = self.read_context.discovered_witnesses.get() {
            return Ok(Arc::clone(existing));
        }
        let mut slot = None;
        let genesis = self
            .frontier_snapshots
            .get("F0")
            .unwrap_or(&self.graph);
        let (idx, _) = crate::workspace::resolve_live_witness_index(
            &mut slot,
            &self.store_root,
            &self.registry,
            &self.graph,
            genesis,
            &self.frontier_snapshots,
        )?;
        let _ = self.read_context.discovered_witnesses.set(Arc::clone(&idx));
        Ok(self
            .read_context
            .discovered_witnesses
            .get()
            .map_or(idx, Arc::clone))
    }

    pub(super) fn view_cache_metrics(&self, shared_holders: usize) -> CacheMetricsSnapshot {
        self.view_cache.snapshot("snapshot_views", shared_holders)
    }

    pub(super) fn apply_cache_budgets(&self, budgets: &WorkspaceCacheBudgets) {
        self.view_cache.set_max_bytes(budgets.snapshot_view_bytes);
        self.historical_witnesses
            .set_max_bytes(budgets.witness_snapshot_bytes);
    }

    fn with_status_input<R>(&self, f: impl FnOnce(&DirectStatusInput<'_>) -> R) -> R {
        let discovered = self.discovered_witnesses().ok();
        let input = DirectStatusInput {
            frontier: &self.frontier,
            graph: &self.graph,
            pending_patch_ids: &self.pending_patch_ids,
            quarantined_patches: &self.quarantined_patches,
            active_superpositions: &self.active_superpositions,
            active_causal_conflicts: &self.active_causal_conflicts,
            log_integrity: &self.log_integrity,
            finality: &self.finality,
            secret_audit: (!self.secret_audit.is_null()).then_some(&self.secret_audit),
            registered_witnesses: RegisteredWitnesses::Summaries(
                &self.read_context.registered_witnesses,
            ),
            discovered_witnesses: discovered.as_deref(),
        };
        f(&input)
    }

    fn build_status_for_args_uncached(
        &self,
        policy: Option<&ket_crypto::CapabilityPolicy>,
        args: &Value,
    ) -> Result<Value, String> {
        let mut status = self.with_status_input(|input| build_status_response(input, policy, args))?;
        if policy.is_none() {
            self.append_blocked_counterexamples(&mut status);
        }
        if status.get("section").is_none() {
            self.merge_scoped_status_provenance(&mut status, policy);
        }
        Ok(status)
    }

    pub(super) fn patch_fully_visible_for_policy(
        &self,
        pid: &str,
        pol: &ket_crypto::CapabilityPolicy,
    ) -> bool {
        if pol.allowed_read_modules.is_empty() {
            return false;
        }
        let Some(targets) = self.patch_targets.get(pid) else {
            return false;
        };
        !targets.is_empty()
            && targets.iter().all(|nid| {
                self.graph.get_node(nid).is_some_and(|n| {
                    crate::workspace::classify_node_read_access(n, Some(pol))
                        == crate::workspace::NodeReadAccess::Full
                })
            })
    }

    pub(super) fn proposal_fully_visible_for_policy(
        &self,
        prop: &Value,
        pol: &ket_crypto::CapabilityPolicy,
    ) -> bool {
        let Some(ids) = prop["patchIds"].as_array() else {
            return false;
        };
        !ids.is_empty()
            && ids
                .iter()
                .all(|id| id.as_str().is_some_and(|pid| self.patch_fully_visible_for_policy(pid, pol)))
    }

    pub(super) fn tracks_for_policy(
        &self,
        policy: Option<&ket_crypto::CapabilityPolicy>,
    ) -> Value {
        let Some(pol) = policy else {
            return self.tracks.clone();
        };
        let mut raw = self.tracks.clone();
        let mut acl_filtered = false;
        if let Some(arr) = raw["proposals"].as_array_mut() {
            let before = arr.len();
            arr.retain(|prop| self.proposal_fully_visible_for_policy(prop, pol));
            if arr.len() < before {
                acl_filtered = true;
            }
        }
        if let Some(obj) = raw.as_object_mut() {
            obj.remove("emittedEvents");
        }
        if acl_filtered {
            raw["filtered"] = json!(true);
        }
        raw
    }

    fn merge_scoped_status_provenance(
        &self,
        status: &mut Value,
        policy: Option<&ket_crypto::CapabilityPolicy>,
    ) {
        let Some(dst) = status.as_object_mut() else {
            return;
        };
        let Some(src) = self.status_provenance.as_object() else {
            return;
        };
        let Some(pol) = policy else {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
            return;
        };
        let mut filtered = false;
        let visible_patches: Vec<Value> = src
            .get("patchSummaries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| {
                let ok = item["patchId"]
                    .as_str()
                    .is_some_and(|pid| self.patch_fully_visible_for_policy(pid, pol));
                if !ok {
                    filtered = true;
                }
                ok
            })
            .cloned()
            .collect();
        let visible_patch_map: BTreeMap<&str, &Value> = visible_patches
            .iter()
            .filter_map(|item| item["patchId"].as_str().map(|pid| (pid, item)))
            .collect();
        let visible_cs: Vec<Value> = src
            .get("changeSetSummaries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| {
                let members = item["memberIds"].as_array()?;
                let kept_ids: Vec<&str> = members
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|pid| self.patch_fully_visible_for_policy(pid, pol))
                    .collect();
                let item_filtered = kept_ids.len() < members.len();
                if item_filtered {
                    filtered = true;
                }
                if kept_ids.is_empty() {
                    return None;
                }
                let mut cs_settled = 0usize;
                let mut cs_tentative = 0usize;
                let mut cs_excised = 0usize;
                let mut cs_rolled_back = 0usize;
                let mut cs_parents = BTreeSet::new();
                let mut cs_conflict_count = 0usize;
                for pid in &kept_ids {
                    if let Some(pview) = visible_patch_map.get(pid) {
                        match pview["finality"]["localState"].as_str() {
                            Some("settled") => cs_settled += 1,
                            Some("tentative") => cs_tentative += 1,
                            Some("excised") => cs_excised += 1,
                            Some("rolled_back") => cs_rolled_back += 1,
                            _ => {}
                        }
                        if pview["conflicts"]["hasConflict"] == true {
                            cs_conflict_count += 1;
                        }
                        if let Some(pars) = pview["dependencies"]["parents"].as_array() {
                            for par in pars.iter().filter_map(Value::as_str) {
                                if self.patch_fully_visible_for_policy(par, pol) {
                                    cs_parents.insert(par.to_owned());
                                }
                            }
                        }
                    } else if let Some(rec) = self.finality.records.get(*pid) {
                        match rec.state {
                            ket_core::FinalityState::Settled => cs_settled += 1,
                            ket_core::FinalityState::Tentative => cs_tentative += 1,
                            ket_core::FinalityState::Excised => cs_excised += 1,
                            ket_core::FinalityState::RolledBack => cs_rolled_back += 1,
                        }
                    }
                }
                let mut cloned = item.clone();
                if let Some(obj) = cloned.as_object_mut() {
                    obj.insert(
                        "memberIds".to_owned(),
                        Value::Array(kept_ids.iter().map(|id| json!(id)).collect()),
                    );
                    obj.insert(
                        "dependencies".to_owned(),
                        json!({"parents": cs_parents.into_iter().collect::<Vec<_>>()}),
                    );
                    obj.insert("conflicts".to_owned(), json!({"count": cs_conflict_count}));
                    obj.insert(
                        "finality".to_owned(),
                        json!({
                            "local": {
                                "settledCount": cs_settled,
                                "tentativeCount": cs_tentative,
                                "excisedCount": cs_excised,
                                "rolledBackCount": cs_rolled_back,
                            },
                            "excised": cs_excised > 0,
                        }),
                    );
                    obj.remove("totalMemberCount");
                    if item_filtered {
                        obj.insert("filtered".to_owned(), json!(true));
                    }
                }
                Some(cloned)
            })
            .collect();
        let visible_proposals: Vec<Value> = src
            .get("proposalSummaries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| {
                let ok = item["memberIds"].as_array().is_some_and(|arr| {
                    !arr.is_empty()
                        && arr.iter().all(|v| {
                            v.as_str()
                                .is_some_and(|pid| self.patch_fully_visible_for_policy(pid, pol))
                        })
                });
                if !ok {
                    filtered = true;
                }
                ok
            })
            .cloned()
            .collect();
        let mut settled = 0usize;
        let mut tentative = 0usize;
        let mut excised = 0usize;
        let mut rolled_back = 0usize;
        let mut visible_excised_ids = Vec::new();
        if let Some(map) = dst.get_mut("finality").and_then(Value::as_object_mut) {
            let before = map.len();
            map.retain(|pid, _| self.patch_fully_visible_for_policy(pid, pol));
            if map.len() < before {
                filtered = true;
            }
            let mut total_visible = 0usize;
            for (pid, rec) in &self.finality.records {
                if !self.patch_fully_visible_for_policy(pid, pol) {
                    filtered = true;
                    continue;
                }
                total_visible += 1;
                match rec.state {
                    ket_core::FinalityState::Settled => settled += 1,
                    ket_core::FinalityState::Tentative => tentative += 1,
                    ket_core::FinalityState::Excised => {
                        excised += 1;
                        visible_excised_ids.push(pid.clone());
                    }
                    ket_core::FinalityState::RolledBack => rolled_back += 1,
                }
            }
            dst.insert("finalityCount".to_owned(), json!(total_visible));
            dst.insert(
                "finalityByState".to_owned(),
                json!({
                    "tentative": tentative,
                    "settled": settled,
                    "excised": excised,
                    "rolled_back": rolled_back,
                }),
            );
        }
        let mut pending_review_count = 0usize;
        let mut checks_failed_count = 0usize;
        let mut ready_count = 0usize;
        let mut blocked_count = 0usize;
        for pview in &visible_proposals {
            if pview["finality"]["hostedGates"]["reviewStatus"].as_str() == Some("pending_review")
            {
                pending_review_count += 1;
            }
            match pview["finality"]["hostedGates"]["verificationStatus"].as_str() {
                Some("checks_failed") => checks_failed_count += 1,
                Some("passed")
                    if pview["conflicts"]["clean"] == true
                        && (pview["finality"]["hostedGates"]["approvalRequired"] == false
                            || pview["finality"]["hostedGates"]["approved"] == true) =>
                {
                    ready_count += 1;
                }
                _ => {}
            }
            if pview["conflicts"]["clean"] == false {
                blocked_count += 1;
            }
        }
        dst.insert("changeSetSummaries".to_owned(), Value::Array(visible_cs));
        dst.insert("patchSummaries".to_owned(), Value::Array(visible_patches));
        dst.insert(
            "proposalSummaries".to_owned(),
            Value::Array(visible_proposals.clone()),
        );
        dst.insert(
            "finalitySeparation".to_owned(),
            json!({
                "local": {
                    "settledCount": settled,
                    "tentativeCount": tentative,
                    "excisedCount": excised,
                    "rolledBackCount": rolled_back,
                    "legacyTentativePresent": tentative > 0,
                },
                "excisions": {
                    "count": visible_excised_ids.len(),
                    "excisedPatchIds": visible_excised_ids,
                },
                "hostedGates": {
                    "openProposals": visible_proposals.len(),
                    "pendingReview": pending_review_count,
                    "checksFailed": checks_failed_count,
                    "ready": ready_count,
                    "blocked": blocked_count,
                },
            }),
        );
        if filtered {
            dst.insert("filtered".to_owned(), json!(true));
        }
    }

    fn append_blocked_counterexamples(&self, status: &mut Value) {
        let Some(counterexamples) = status["counterexamples"].as_object_mut() else {
            return;
        };
        if let Ok(raw) = std::fs::read(self.store_root.join(".ket/recovery/blocked-landings.json")) {
            if let Ok(blocked) =
                serde_json::from_slice::<Vec<crate::workspace::BlockedLandingRecord>>(&raw)
            {
                for rec in blocked {
                    if self.finality.records.contains_key(&rec.patch_id) {
                        continue;
                    }
                    if let Some(ce) = rec.counterexamples.into_iter().next() {
                        counterexamples.entry(rec.patch_id).or_insert_with(|| json!(ce));
                    }
                }
            }
        }
    }

    fn explore_unfiltered(
        &self,
        policy: Option<&ket_crypto::CapabilityPolicy>,
        args: &Value,
    ) -> Result<Value, String> {
        self.with_status_input(|input| build_explore_unfiltered(input, policy, args))
    }

    pub(super) fn status_json_for_args(
        &self,
        policy: Option<&ket_crypto::CapabilityPolicy>,
        args: &Value,
    ) -> Result<Value, String> {
        if policy.is_none() && !has_status_options(args) {
            return Ok((*self.status_json()).clone());
        }
        self.build_status_for_args_uncached(policy, args)
    }

    pub(super) fn status_json(&self) -> Arc<Value> {
        if let Some(hit) = self.view_cache.get(&SnapshotViewKind::Status) {
            return hit;
        }
        let t0 = Instant::now();
        let built = self
            .build_status_for_args_uncached(None, &Value::Null)
            .unwrap_or_else(|err| json!({ "ok": false, "error": err }));
        let approx_bytes = approx_json_bytes(&built);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(built);
        self.view_cache.record_miss_and_insert(
            SnapshotViewKind::Status,
            Arc::clone(&arc),
            approx_bytes,
            approx_bytes as u64,
            elapsed_us,
            None,
        );
        arc
    }

    pub(super) fn status_json_with_opaque(&self) -> Value {
        if !self.graph.has_restricted_nodes()
            || self.graph.nodes.len() > DEFAULT_STATUS_INLINE_NODE_THRESHOLD
        {
            return (*self.status_json()).clone();
        }
        let mut out = (*self.status_json()).clone();
        let mut nodes: Vec<Value> = Vec::new();
        self.graph.visit_all_node_metas(|n| {
            let file_path = n
                .effective_file_path()
                .unwrap_or_else(|| format!("{}.{}", n.module, n.language));
            let mut item = json!({
                "id": n.id,
                "symbol": format!("{}::{}", n.module, n.name),
                "module": n.module,
                "name": n.name,
                "kind": n.kind,
                "language": n.language,
                "filePath": file_path,
                "signature": n.contract.signature,
            });
            if n.is_confidential() {
                item["redacted"] = json!(true);
                item["confidentialityMode"] = json!(n.confidentiality_mode().as_str());
            }
            nodes.push(item);
        });
        out["nodeCount"] = json!(nodes.len());
        out["nodes"] = Value::Array(nodes);
        out
    }

    fn base_scope(&self, previous: &Self) -> EventScopeMetadata {
        EventScopeMetadata {
            frontier: self.frontier.clone(),
            previous_frontier: (self.frontier != previous.frontier)
                .then(|| previous.frontier.clone()),
            ..Default::default()
        }
    }

    fn index_node_ids(
        &self,
        previous: &Self,
        node_ids: impl IntoIterator<Item = NodeId>,
        scope: &mut EventScopeMetadata,
    ) {
        for nid in node_ids {
            let curr = self.graph.get_node_arc(&nid);
            let prev = previous.graph.get_node_arc(&nid);
            if let Some(node) = curr.as_deref() {
                scope.changed_node_ids.insert(nid);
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
            } else if prev.is_some() {
                scope.removed_node_ids.insert(nid);
            }
            if let Some(old) = prev {
                scope.touched_modules.insert(old.module.to_string());
                scope
                    .touched_symbols
                    .insert(format!("{}::{}", old.module, old.name));
                scope.touched_symbols.insert(old.name.clone());
            }
        }
    }

    fn index_patch_id(&self, previous: &Self, patch_id: &str, scope: &mut EventScopeMetadata) {
        scope.touched_patch_ids.insert(patch_id.to_owned());
        if let Some((_, tags)) = self
            .patch_meta
            .get(patch_id)
            .or_else(|| previous.patch_meta.get(patch_id))
        {
            if let Some(ref goal_id) = tags.goal_id {
                scope.touched_goal_ids.insert(goal_id.clone());
            }
        }
        let targets: Vec<NodeId> = self
            .patch_targets
            .get(patch_id)
            .or_else(|| previous.patch_targets.get(patch_id))
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        self.index_node_ids(previous, targets, scope);
        for snap in [self, previous] {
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

    fn index_proposal_slug(&self, previous: &Self, slug: &str, scope: &mut EventScopeMetadata) {
        scope.touched_proposals.insert(slug.to_owned());
        for snap in [self, previous] {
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
                            self.index_patch_id(previous, pid, scope);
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
                            scope.touched_goal_ids.insert(gid.to_owned());
                        }
                    }
                }
            }
        }
    }

    fn diff_track_names(&self, previous: &Self) -> BTreeSet<String> {
        let mut prev_map: BTreeMap<&str, &Value> = BTreeMap::new();
        if let Some(arr) = previous.tracks["tracks"].as_array() {
            for t in arr {
                if let Some(name) = t["name"].as_str() {
                    prev_map.insert(name, t);
                }
            }
        }
        let mut curr_map: BTreeMap<&str, &Value> = BTreeMap::new();
        if let Some(arr) = self.tracks["tracks"].as_array() {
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

    fn diff_goal_ids(&self, previous: &Self) -> BTreeSet<String> {
        let mut prev_map: BTreeMap<&str, &Value> = BTreeMap::new();
        if let Some(arr) = previous.goals.as_array() {
            for g in arr {
                if let Some(id) = g["goalId"].as_str() {
                    prev_map.insert(id, g);
                }
            }
        }
        let mut curr_map: BTreeMap<&str, &Value> = BTreeMap::new();
        if let Some(arr) = self.goals.as_array() {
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

    pub(crate) fn changes(&self, previous: &Self, events: &EventHub) {
        let (latest_actor, latest_correlation) = if self.latest_patch_id == previous.latest_patch_id
        {
            (None, None)
        } else {
            self.latest_patch_id
                .as_deref()
                .and_then(|pid| self.patch_meta.get(pid))
                .map_or((None, None), |(actor, tags)| {
                    (Some(actor.clone()), Some(tags.clone()))
                })
        };
        let pending_id = self
            .pending_patch_ids
            .iter()
            .rev()
            .find(|id| !previous.patch_meta.contains_key(*id))
            .cloned();
        let pending = pending_id.as_deref().and_then(|id| self.patch_meta.get(id));
        let changed_tracks = self.diff_track_names(previous);
        let changed_goals = self.diff_goal_ids(previous);
        let curr_merkle = self.graph.nodes.merkle_root_hex();
        let prev_merkle = previous.graph.nodes.merkle_root_hex();
        let diff_node_ids = if curr_merkle == prev_merkle {
            BTreeSet::new()
        } else {
            previous.graph.diff_node_ids(&self.graph)
        };

        for bundle in &self.escalations {
            if !previous.escalations.iter().any(|old| {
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
                let mut scope = self.base_scope(previous);
                if let Some(nid) = bundle["nodeId"].as_str() {
                    self.index_node_ids(previous, [nid.to_owned()], &mut scope);
                }
                if let Some(variants) = bundle["variants"].as_array() {
                    for variant in variants {
                        if let Some(pid) = variant["patchId"].as_str() {
                            self.index_patch_id(previous, pid, &mut scope);
                        }
                        if let Some(gid) = variant["goalId"].as_str() {
                            scope.touched_goal_ids.insert(gid.to_owned());
                        }
                    }
                }
                events.publish_scoped(
                    event_types::SUPERPOSITION_ESCALATED,
                    bundle["ownerActorId"].as_str().map(String::from),
                    None,
                    bundle.clone(),
                    scope,
                );
            }
        }
        if self.frontier != previous.frontier {
            let mut scope = self.base_scope(previous);
            self.index_node_ids(previous, diff_node_ids.iter().cloned(), &mut scope);
            scope.touched_tracks.extend(changed_tracks.iter().cloned());
            scope.touched_goal_ids.extend(changed_goals.iter().cloned());
            for (pid, (_, tags)) in &self.patch_meta {
                if !previous.patch_meta.contains_key(pid) {
                    scope.touched_patch_ids.insert(pid.clone());
                    if let Some(ref gid) = tags.goal_id {
                        scope.touched_goal_ids.insert(gid.clone());
                    }
                }
            }
            if let Some(ref pid) = self.latest_patch_id {
                self.index_patch_id(previous, pid, &mut scope);
            }
            events.publish_scoped(
                event_types::FRONTIER_ADVANCED,
                latest_actor.clone(),
                latest_correlation.clone(),
                json!({
                    "frontier": self.frontier,
                    "previousFrontier": previous.frontier,
                    "merkleRoot": curr_merkle,
                    "previousMerkleRoot": prev_merkle,
                    "tips": self.tips,
                }),
                scope,
            );
        }
        if self.active_superpositions != previous.active_superpositions
            || self.active_causal_conflicts != previous.active_causal_conflicts
        {
            let prev_sup = previous.active_superpositions.len();
            let curr_sup = self.active_superpositions.len();
            let prev_causal = previous.active_causal_conflicts.len();
            let curr_causal = self.active_causal_conflicts.len();
            let prev_total = prev_sup + prev_causal;
            let curr_total = curr_sup + curr_causal;
            let event_type = if curr_total > prev_total {
                event_types::SUPERPOSITION_OPENED
            } else if curr_total == 0 && prev_total > 0 {
                event_types::SUPERPOSITION_RESOLVED
            } else {
                event_types::SUPERPOSITION_UPDATED
            };
            let mut scope = self.base_scope(previous);
            let mut sup_node_ids = BTreeSet::new();
            for sup in &self.active_superpositions {
                if !previous.active_superpositions.contains(sup) {
                    sup_node_ids.insert(sup.node_id.clone());
                    for variant in &sup.variants {
                        self.index_patch_id(previous, &variant.patch_id, &mut scope);
                        if let Some(ref gid) = variant.goal_id {
                            scope.touched_goal_ids.insert(gid.clone());
                        }
                    }
                }
            }
            for sup in &previous.active_superpositions {
                if !self.active_superpositions.contains(sup) {
                    sup_node_ids.insert(sup.node_id.clone());
                    for variant in &sup.variants {
                        self.index_patch_id(previous, &variant.patch_id, &mut scope);
                        if let Some(ref gid) = variant.goal_id {
                            scope.touched_goal_ids.insert(gid.clone());
                        }
                    }
                }
            }
            self.index_node_ids(previous, sup_node_ids, &mut scope);
            scope.touched_tracks.extend(changed_tracks.iter().cloned());
            events.publish_scoped(
                event_type,
                pending.map(|(actor, _)| actor.clone()).or(latest_actor),
                pending.map(|(_, tags)| tags.clone()).or(latest_correlation),
                json!({
                    "frontier": self.frontier,
                    "count": curr_sup,
                    "causalConflictCount": curr_causal,
                }),
                scope,
            );
        }
        if self.frontier == previous.frontier
            && self.pending_patch_ids != previous.pending_patch_ids
        {
            let count = self.pending_patch_ids.len();
            let mut scope = self.base_scope(previous);
            if let Some(ref pid) = pending_id {
                self.index_patch_id(previous, pid, &mut scope);
            }
            scope.touched_tracks.extend(changed_tracks.iter().cloned());
            events.publish_scoped(
                event_types::FRONTIER_PENDING,
                pending.map(|(actor, _)| actor.clone()),
                pending.map(|(_, tags)| tags.clone()),
                json!({ "frontier": self.frontier, "count": count }),
                scope,
            );
        }
        for (kind, label, proof) in crate::releases::additions(&previous.releases, &self.releases) {
            events.publish_scoped(
                kind,
                Some(proof.issuer.clone()),
                None,
                json!({"label":label}),
                self.base_scope(previous),
            );
        }
        let mut emitted_proposal_event = false;
        if let Some(curr_events) = self.tracks["emittedEvents"].as_array() {
            let prev_len = previous.tracks["emittedEvents"]
                .as_array()
                .map_or(0, Vec::len);
            if curr_events.len() > prev_len {
                for ev in &curr_events[prev_len..] {
                    let name = match ev["kind"].as_str() {
                        Some("created") => event_types::PROPOSAL_CREATED,
                        Some("revised") => "proposal.revised",
                        Some("refreshed") => event_types::PROPOSAL_REFRESHED,
                        Some("approved") => event_types::PROPOSAL_APPROVED,
                        Some("integrated") => event_types::PROPOSAL_INTEGRATED,
                        Some("deleted") => event_types::PROPOSAL_DELETED,
                        _ => event_types::PROPOSAL_UPDATED,
                    };
                    let mut scope = self.base_scope(previous);
                    if let Some(slug) = ev["slug"].as_str() {
                        self.index_proposal_slug(previous, slug, &mut scope);
                    }
                    if let Some(track) = ev["baseTrack"]
                        .as_str()
                        .or_else(|| ev["track"].as_str())
                        .or_else(|| ev["toTrack"].as_str())
                    {
                        scope.touched_tracks.insert(track.to_owned());
                    }
                    if let Some(goal_id) = ev["goalId"].as_str() {
                        scope.touched_goal_ids.insert(goal_id.to_owned());
                    }
                    scope.touched_tracks.extend(changed_tracks.iter().cloned());
                    events.publish_scoped(name, None, None, ev.clone(), scope);
                    emitted_proposal_event = true;
                }
            }
        }
        for (slug, curr_journal) in &self.proposal_journal_events {
            let prev_len = previous
                .proposal_journal_events
                .get(slug)
                .map_or(0, Vec::len);
            if curr_journal.len() > prev_len {
                for ev in &curr_journal[prev_len..] {
                    let mut scope = self.base_scope(previous);
                    self.index_proposal_slug(previous, slug, &mut scope);
                    if let Some(ref goal_id) = ev.goal_id {
                        scope.touched_goal_ids.insert(goal_id.clone());
                    }
                    if let Some(syms) = ev.payload["affectedSymbols"].as_array() {
                        let node_ids: Vec<NodeId> = syms
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect();
                        self.index_node_ids(previous, node_ids, &mut scope);
                    }
                    let mut payload = ev.payload.clone();
                    if let Some(obj) = payload.as_object_mut() {
                        obj.entry("slug".to_owned()).or_insert_with(|| json!(slug));
                        obj.entry("frontier".to_owned())
                            .or_insert_with(|| json!(self.frontier));
                    }
                    events.publish_scoped(
                        ev.event_type.clone(),
                        ev.actor_id.clone(),
                        None,
                        payload,
                        scope,
                    );
                    emitted_proposal_event = true;
                }
            }
        }
        if !emitted_proposal_event
            && self.frontier == previous.frontier
            && (self.tracks != previous.tracks
                || self.proposal_feedback_count != previous.proposal_feedback_count)
        {
            let mut scope = self.base_scope(previous);
            scope.touched_tracks.extend(changed_tracks.iter().cloned());
            scope.touched_goal_ids.extend(changed_goals.iter().cloned());
            events.publish_scoped(
                event_types::PROPOSAL_UPDATED,
                None,
                None,
                json!({
                    "frontier": self.frontier,
                    "tracks": changed_tracks.iter().cloned().collect::<Vec<_>>(),
                }),
                scope,
            );
        }
        if self.frontier == previous.frontier && self.goals != previous.goals {
            let mut scope = self.base_scope(previous);
            scope.touched_goal_ids.extend(changed_goals.iter().cloned());
            events.publish_scoped(
                "goal.updated",
                None,
                None,
                json!({
                    "frontier": self.frontier,
                    "goalIds": changed_goals.iter().cloned().collect::<Vec<_>>(),
                }),
                scope,
            );
        }
        if self.excised != previous.excised {
            let mut scope = self.base_scope(previous);
            scope.history_rewritten = true;
            let newly_excised: Vec<String> = self
                .excised
                .difference(&previous.excised)
                .cloned()
                .collect();
            for pid in &newly_excised {
                self.index_patch_id(previous, pid, &mut scope);
            }
            self.index_node_ids(previous, diff_node_ids.iter().cloned(), &mut scope);
            scope.touched_tracks.extend(changed_tracks.iter().cloned());
            scope.touched_goal_ids.extend(changed_goals.iter().cloned());
            events.publish_scoped(
                event_types::SECURITY_EXCISION,
                None,
                None,
                json!({
                    "frontier": self.frontier,
                    "count": self.excised.len(),
                    "excisedPatchIds": newly_excised,
                }),
                scope,
            );
        }
        let confidentiality_changed = diff_node_ids.iter().any(|nid| {
            let prev_conf = previous.graph.get_node_arc(nid).map(|n| {
                (
                    n.confidentiality_mode(),
                    n.confidentiality_scope().map(str::to_owned),
                )
            });
            let curr_conf = self.graph.get_node_arc(nid).map(|n| {
                (
                    n.confidentiality_mode(),
                    n.confidentiality_scope().map(str::to_owned),
                )
            });
            prev_conf != curr_conf
        });
        if self.authority_fingerprint != previous.authority_fingerprint
            || confidentiality_changed
            || (self.frontier == previous.frontier && curr_merkle != prev_merkle)
        {
            let mut scope = self.base_scope(previous);
            scope.access_changed = true;
            self.index_node_ids(previous, diff_node_ids, &mut scope);
            events.publish_scoped(
                event_types::SECURITY_ACCESS_CHANGED,
                None,
                None,
                json!({ "frontier": self.frontier }),
                scope,
            );
        }
        for (event_type, payload_json) in
            crate::workspace::finality_events(&previous.finality, &self.finality)
        {
            let payload = serde_json::from_str::<Value>(&payload_json).unwrap_or(Value::Null);
            let mut scope = self.base_scope(previous);
            if event_type == event_types::FINALITY_EXCISED {
                scope.history_rewritten = true;
            }
            let (actor_id, correlation) = payload["patchId"].as_str().map_or((None, None), |pid| {
                self.index_patch_id(previous, pid, &mut scope);
                self.patch_meta
                    .get(pid)
                    .map_or((None, None), |(actor, tags)| {
                        (Some(actor.clone()), Some(tags.clone()))
                    })
            });
            events.publish_scoped(event_type, actor_id, correlation, payload, scope);
        }
    }
    pub(super) fn resolve_actor_policy(
        &self,
        actor_id: &str,
        cert_val: &Value,
    ) -> Result<
        (ket_crypto::ActorKeyPair, ket_crypto::CapabilityPolicy),
        (String, Option<ket_crypto::CertDecision>),
    > {
        self.authority.resolve_actor_policy(actor_id, cert_val)
    }

    pub(super) fn capture_notice_certificate(&self, args: &mut Value) {
        self.authority.capture_notice_certificate(args);
    }

    pub(super) fn resolve_actor_policy_from_args(
        &self,
        actor_id: &str,
        args: &Value,
    ) -> Result<
        (ket_crypto::ActorKeyPair, ket_crypto::CapabilityPolicy, bool),
        (String, Option<ket_crypto::CertDecision>),
    > {
        self.authority.resolve_actor_policy_from_args(actor_id, args)
    }

    pub(super) fn watermark(&self) -> SessionWatermark {
        SessionWatermark {
            frontier: self.frontier.clone(),
            frontier_index: self.frontier_index,
            log_entry_count: self.log_entry_count,
            superposition_ids: self
                .active_superpositions
                .iter()
                .map(|s| s.node_id.clone())
                .collect(),
            excised_patch_ids: self.excised.clone(),
        }
    }

    pub(super) fn disk_changed(&self) -> bool {
        WorkspaceDirFingerprint::capture(&self.store_root) != self.fingerprint
    }

    fn read(&self, name: &str, args: &Value, timings: &mut PhaseTimings) -> Result<Value, String> {
        match name {
            "ket_status" => {
                let policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred_start = Instant::now();
                    let res = self.authority.resolve_actor_policy_from_args(actor_id, args);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    match res {
                        Ok((_, pol, hit)) => {
                            if !args["cert"].is_null() || !args["certRef"].is_null() {
                                if hit {
                                    timings.cache_hits = timings.cache_hits.saturating_add(1);
                                } else {
                                    timings.cache_misses = timings.cache_misses.saturating_add(1);
                                }
                            }
                            Some(pol)
                        }
                        Err((reason, cert_decision)) => {
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                self.status_json_for_args(policy.as_ref(), args)
            }
            "ket_explore" => {
                let policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred_start = Instant::now();
                    let res = self.authority.resolve_actor_policy_from_args(actor_id, args);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    match res {
                        Ok((_, pol, hit)) => {
                            if !args["cert"].is_null() || !args["certRef"].is_null() {
                                if hit {
                                    timings.cache_hits = timings.cache_hits.saturating_add(1);
                                } else {
                                    timings.cache_misses = timings.cache_misses.saturating_add(1);
                                }
                            }
                            Some(pol)
                        }
                        Err((reason, cert_decision)) => {
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                if has_explore_options(args) {
                    let summary_only = args["summaryOnly"].as_bool().unwrap_or(false);
                    let discovered = if summary_only {
                        Some(self.discovered_witnesses()?)
                    } else {
                        None
                    };
                    let secret_audit_filtered = policy.as_ref().is_some_and(|pol| {
                        self.secret_audit.as_object().is_some_and(|audit| {
                            ["scopes", "secrets", "needsRotation", "lifecycle"].iter().any(|key| {
                                audit
                                    .get(*key)
                                    .and_then(Value::as_array)
                                    .is_some_and(|arr| {
                                        arr.iter().any(|item| {
                                            !item["scopeId"]
                                                .as_str()
                                                .is_some_and(|s| pol.allows_secret_scope(s))
                                        })
                                    })
                            })
                        })
                    });
                    let quarantined_patch_count =
                        self.quarantined_patches.as_array().map_or(0, Vec::len);
                    let input = DirectExploreInput {
                        frontier: &self.frontier,
                        graph: &self.graph,
                        pending_patch_ids: &self.pending_patch_ids,
                        quarantined_patch_count,
                        active_superpositions: &self.active_superpositions,
                        active_causal_conflicts: &self.active_causal_conflicts,
                        finality: &self.finality,
                        registered_witnesses: RegisteredWitnesses::Summaries(
                            &self.read_context.registered_witnesses,
                        ),
                        discovered_witnesses: discovered.as_deref(),
                        secret_audit_filtered,
                    };
                    let mut result = build_explore_direct(&input, policy.as_ref(), args)?;
                    add_goals_bounded(&mut result, &self.goals, policy.as_ref(), args)?;
                    return Ok(result);
                }
                let mut result = self.explore_unfiltered(policy.as_ref(), args)?;
                add_goals_bounded(&mut result, &self.goals, policy.as_ref(), args)?;
                Ok(result)
            }
            "ket_list_nodes" => {
                let policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred_start = Instant::now();
                    let res = self.authority.resolve_actor_policy_from_args(actor_id, args);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    match res {
                        Ok((_, pol, hit)) => {
                            if !args["cert"].is_null() || !args["certRef"].is_null() {
                                if hit {
                                    timings.cache_hits = timings.cache_hits.saturating_add(1);
                                } else {
                                    timings.cache_misses = timings.cache_misses.saturating_add(1);
                                }
                            }
                            Some(pol)
                        }
                        Err((reason, cert_decision)) => {
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                build_list_nodes_response(&self.graph, &self.frontier, policy.as_ref(), args)
            }
            "ket_search" => {
                let policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred_start = Instant::now();
                    let res = self.authority.resolve_actor_policy_from_args(actor_id, args);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    match res {
                        Ok((_, pol, hit)) => {
                            if !args["cert"].is_null() || !args["certRef"].is_null() {
                                if hit {
                                    timings.cache_hits = timings.cache_hits.saturating_add(1);
                                } else {
                                    timings.cache_misses = timings.cache_misses.saturating_add(1);
                                }
                            }
                            Some(pol)
                        }
                        Err((reason, cert_decision)) => {
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                execute_search_with_index(
                    &self.graph,
                    &self.frontier,
                    policy.as_ref(),
                    args,
                    Some(&self.search_index),
                    |fid| self.frontier_snapshots.get(fid),
                    |merkle| {
                        self.frontier_snapshots
                            .values()
                            .find(|g| g.merkle_root_hex() == merkle)
                    },
                )
            }
            "ket_releases" => crate::releases::discovery(&self.releases, &self.release_roots, args),
            "ket_tracks" => {
                let policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred_start = Instant::now();
                    let res = self.authority.resolve_actor_policy_from_args(actor_id, args);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    match res {
                        Ok((_, pol, hit)) => {
                            if !args["cert"].is_null() || !args["certRef"].is_null() {
                                if hit {
                                    timings.cache_hits = timings.cache_hits.saturating_add(1);
                                } else {
                                    timings.cache_misses = timings.cache_misses.saturating_add(1);
                                }
                            }
                            Some(pol)
                        }
                        Err((reason, cert_decision)) => {
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                bound_tracks_response(&self.tracks_for_policy(policy.as_ref()), args)
            }
            "ket_read" => {
                let mut cred_us = 0.0;
                let mut cert_hit = None;
                let res = self.tracking.read_authenticated(
                    &self.graph,
                    &self.frontier,
                    args,
                    unix_now_secs(),
                    self.read_context.as_ref(),
                    |target_graph| {
                        let live_witnesses = self.discovered_witnesses()?;
                        derive_snapshot_index(
                            &self.historical_witnesses,
                            &self.graph,
                            &live_witnesses,
                            target_graph,
                            &self.registry,
                        )
                    },
                    |actor, req_args| {
                        let cred_start = Instant::now();
                        let r = self.authority.resolve_actor_policy_from_args(actor, req_args);
                        cred_us += PhaseTimings::elapsed_us(cred_start);
                        r.map(|(kp, pol, hit)| {
                            if !req_args["cert"].is_null() || !req_args["certRef"].is_null() {
                                cert_hit = Some(hit);
                            }
                            (kp, pol)
                        })
                    },
                    |fid| self.frontier_snapshots.get(fid),
                );
                timings.credential_us += cred_us;
                if let Some(hit) = cert_hit {
                    if hit {
                        timings.cache_hits = timings.cache_hits.saturating_add(1);
                    } else {
                        timings.cache_misses = timings.cache_misses.saturating_add(1);
                    }
                }
                res
            }
            _ => Err(format!("Not a snapshot tool: {name}")),
        }
    }
}

struct ActiveWorkspace {
    workspace: Arc<Mutex<KetWorkspaceServer>>,
    snapshot: RwLock<Arc<Snapshot>>,
}

impl ActiveWorkspace {
    fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| {
                self.snapshot.clear_poison();
                poisoned.into_inner()
            })
            .clone()
    }

    fn lock_workspace_recovered(
        &self,
    ) -> Result<(MutexGuard<'_, KetWorkspaceServer>, bool), String> {
        match self.workspace.lock() {
            Ok(guard) => Ok((guard, false)),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.invalidate_disk_revision();
                self.workspace.clear_poison();
                let _lock = guard.lock_current()?;
                Ok((guard, true))
            }
        }
    }

    fn publish_snapshot_if_needed(
        &self,
        events: &EventHub,
        ws: &KetWorkspaceServer,
        force: bool,
    ) -> Result<(), String> {
        let previous = self.snapshot();
        if force || previous.revision != ws.revision_id()? {
            let current = Arc::new(Snapshot::capture(ws)?);
            *self.snapshot.write().unwrap_or_else(|poisoned| {
                self.snapshot.clear_poison();
                poisoned.into_inner()
            }) = current.clone();
            current.changes(&previous, events);
        }
        Ok(())
    }

    fn build_memory_report(&self, ws: &KetWorkspaceServer) -> WorkspaceMemoryReport {
        let view = self.snapshot();
        let budgets = ws.cache_budgets();
        view.apply_cache_budgets(&budgets);
        let snap_view_metrics = view.view_cache_metrics(Arc::strong_count(&view));
        let report = ws.memory_attribution();
        let mut caches = report.caches;
        caches.retain(|c| c.name != "snapshot_views");
        caches.push(snap_view_metrics);
        let pool = ws.cache_pool();
        pool.enrich_snapshots(&mut caches);
        WorkspaceMemoryReport::build_with_pool(report.budgets, pool.summary(), report.baseline, caches)
    }
}

#[derive(Debug, Clone)]
struct DormantSummary {
    revision: String,
    frontier: String,
    authority_fingerprint: String,
    excised_count: usize,
}

type WakeOutcome = Result<Arc<ActiveWorkspace>, String>;

enum WorkspaceSlot {
    Active(Arc<ActiveWorkspace>),
    Dormant {
        summary: DormantSummary,
        unloaded_at: Duration,
    },
    Waking {
        rx: watch::Receiver<Option<WakeOutcome>>,
    },
    ShuttingDown,
}

impl WorkspaceSlot {
    const fn state(&self) -> WorkspaceResidencyState {
        match self {
            Self::Active(_) => WorkspaceResidencyState::Active,
            Self::Dormant { .. } => WorkspaceResidencyState::Dormant,
            Self::Waking { .. } => WorkspaceResidencyState::Waking,
            Self::ShuttingDown => WorkspaceResidencyState::ShuttingDown,
        }
    }
}

struct LifecycleMeta {
    last_wake: Duration,
    last_unload: Option<Duration>,
    evictions_at_last_wake: u64,
    unload_count: u64,
    wake_count: u64,
    failed_wake_count: u64,
    retired_workers_total: u64,
    backoff_level: u32,
    last_unload_duration_us: Option<u64>,
    last_wake_duration_us: Option<u64>,
    last_unload_reason: Option<String>,
    last_wake_error: Option<String>,
    last_pressure: MemoryPressureSignal,
    last_blocked_reasons: Vec<String>,
}

struct WriteActivityGuard(Arc<AtomicUsize>);

impl Drop for WriteActivityGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn count_active_upload_leases(store_root: &std::path::Path, now_unix: u64) -> usize {
    crate::gc::list_upload_leases(store_root)
        .unwrap_or_default()
        .into_iter()
        .filter(|lease| lease.expires_at_unix > now_unix)
        .count()
}

pub(super) struct Dispatcher {
    slot: Mutex<WorkspaceSlot>,
    open_spec: Mutex<WorkspaceOpenSpec>,
    store_root: PathBuf,
    writer: Arc<AsyncMutex<()>>,
    /// Orders MCP publications across a detached revalidation without holding
    /// the general writer permit, the workspace mutex, or the store lock.
    mcp_publication: AsyncMutex<()>,
    read_permits: Arc<Semaphore>,
    registry: Arc<LanguageRegistry>,
    profile: McpProfile,
    tools: Vec<Value>,
    pub(super) events: Arc<EventHub>,
    activity: Arc<Mutex<Activity>>,
    sessions: Arc<Sessions>,
    policy: WorkspaceLifecyclePolicy,
    clock: Arc<dyn LifecycleClock>,
    wake_hook: Option<WorkspaceWakeHook>,
    in_flight_writes: Arc<AtomicUsize>,
    lifecycle: Mutex<LifecycleMeta>,
}

fn configured_max_concurrent_reads() -> usize {
    std::env::var("KET_MCP_MAX_CONCURRENT_READS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(8, |n| (n.get() * 2).clamp(8, 64))
        })
        .clamp(1, 256)
}

fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

fn cancelled_rpc_response(req: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "error": { "code": -32800, "message": "Request cancelled" }
    })
}

impl Dispatcher {
    pub(super) fn new_foreground(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        event_replay_capacity: usize,
    ) -> Result<Self, String> {
        let clock: Arc<dyn LifecycleClock> = Arc::new(super::lifecycle::SystemClock::new());
        let activity = Arc::new(Mutex::new(Activity::new(clock.now_monotonic())));
        let sessions = Arc::new(Sessions::new(Arc::clone(&clock)));
        Self::new_with_lifecycle(
            workspace,
            event_replay_capacity,
            activity,
            sessions,
            WorkspaceLifecyclePolicy::foreground_default(),
            clock,
            None,
        )
    }

    #[cfg(test)]
    pub(super) fn new(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        event_replay_capacity: usize,
    ) -> Result<Self, String> {
        Self::new_foreground(workspace, event_replay_capacity)
    }

    pub(super) fn new_with_lifecycle(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        event_replay_capacity: usize,
        activity: Arc<Mutex<Activity>>,
        sessions: Arc<Sessions>,
        policy: WorkspaceLifecyclePolicy,
        clock: Arc<dyn LifecycleClock>,
        wake_hook: Option<WorkspaceWakeHook>,
    ) -> Result<Self, String> {
        let events = Arc::new(EventHub::new("local", event_replay_capacity));
        let (snapshot, tools, profile, open_spec, initial_evictions) = {
            let mut ws = match workspace.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    let guard = poisoned.into_inner();
                    guard.invalidate_disk_revision();
                    workspace.clear_poison();
                    guard
                }
            };
            ws.enter_hosted_mode();
            if ws.has_caller_signing_keys() {
                return Err("Hosted workspace dispatcher must not hold caller signing keys".into());
            }
            let _lock = ws.lock_current()?;
            ws.security = crate::security::Forwarder(Some(events.clone()));
            let snap = Snapshot::capture(&ws)?;
            let tools = ws.get_tool_definitions();
            let profile = ws.profile;
            let spec = ws.capture_open_spec();
            let evictions = ws.memory_attribution().total_evictions;
            (snap, tools, profile, spec, evictions)
        };
        let store_root = open_spec.store_root.clone();
        let now = clock.now_monotonic();
        let active = Arc::new(ActiveWorkspace {
            workspace,
            snapshot: RwLock::new(Arc::new(snapshot)),
        });
        Ok(Self {
            slot: Mutex::new(WorkspaceSlot::Active(active)),
            open_spec: Mutex::new(open_spec),
            store_root,
            writer: Arc::default(),
            mcp_publication: AsyncMutex::default(),
            read_permits: Arc::new(Semaphore::new(configured_max_concurrent_reads())),
            registry: Arc::new(create_default_language_registry()),
            profile,
            tools,
            events,
            activity,
            sessions,
            policy,
            clock,
            wake_hook,
            in_flight_writes: Arc::new(AtomicUsize::new(0)),
            lifecycle: Mutex::new(LifecycleMeta {
                last_wake: now,
                last_unload: None,
                evictions_at_last_wake: initial_evictions,
                unload_count: 0,
                wake_count: 0,
                failed_wake_count: 0,
                retired_workers_total: 0,
                backoff_level: 0,
                last_unload_duration_us: None,
                last_wake_duration_us: None,
                last_unload_reason: None,
                last_wake_error: None,
                last_pressure: MemoryPressureSignal::default(),
                last_blocked_reasons: Vec::new(),
            }),
        })
    }

    fn enter_write(&self) -> WriteActivityGuard {
        self.in_flight_writes.fetch_add(1, Ordering::SeqCst);
        WriteActivityGuard(Arc::clone(&self.in_flight_writes))
    }

    pub(super) fn is_active(&self) -> bool {
        matches!(
            *self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            WorkspaceSlot::Active(_)
        )
    }

    pub(super) fn is_shutting_down(&self) -> bool {
        matches!(
            *self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            WorkspaceSlot::ShuttingDown
        )
    }

    pub(super) fn residency_state(&self) -> WorkspaceResidencyState {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state()
    }

    pub(super) fn mark_shutting_down(&self) {
        let old = {
            let mut slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *slot, WorkspaceSlot::ShuttingDown)
        };
        if let WorkspaceSlot::Active(active) = old {
            if let Ok(ws) = active.workspace.try_lock() {
                let retired = ws.release_idle_resources() + self.registry.retire_idle_workers();
                self.lifecycle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retired_workers_total += retired as u64;
            }
            drop(active);
        } else {
            let retired = self.registry.retire_idle_workers();
            if retired > 0 {
                self.lifecycle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .retired_workers_total += retired as u64;
            }
        }
    }

    async fn ensure_active(self: &Arc<Self>) -> Result<Arc<ActiveWorkspace>, String> {
        let mut waiter = {
            let mut slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*slot {
                WorkspaceSlot::Active(active) => return Ok(Arc::clone(active)),
                WorkspaceSlot::ShuttingDown => return Err("Daemon shutting down".into()),
                WorkspaceSlot::Waking { rx } => rx.clone(),
                WorkspaceSlot::Dormant {
                    summary,
                    unloaded_at,
                } => {
                    let summary = summary.clone();
                    let unloaded_at = *unloaded_at;
                    let (tx, rx) = watch::channel(None);
                    *slot = WorkspaceSlot::Waking { rx: rx.clone() };
                    let state = Arc::clone(self);
                    tokio::spawn(async move {
                        state.run_single_flight_wake(summary, unloaded_at, tx).await;
                    });
                    rx
                }
            }
        };
        let _ = waiter.wait_for(Option::is_some).await;
        let result = waiter.borrow().clone();
        result.unwrap_or_else(|| Err("Workspace wake channel closed".into()))
    }

    async fn run_single_flight_wake(
        self: Arc<Self>,
        summary: DormantSummary,
        unloaded_at: Duration,
        tx: watch::Sender<Option<WakeOutcome>>,
    ) {
        let wake_start = Instant::now();
        let spec = self
            .open_spec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let hook = self.wake_hook.clone();
        let events = Arc::clone(&self.events);
        let reopened = tokio::task::spawn_blocking(move || {
            let mut ws = match hook {
                Some(ref f) => f(&spec.source_dir, &spec.store_root, spec.profile)?,
                None => KetWorkspaceServer::open_hosted_with_key_home(
                    &spec.source_dir,
                    Some(spec.store_root.clone()),
                    spec.profile,
                    spec.key_home_override.clone(),
                )?,
            };
            ws.apply_open_spec(&spec);
            ws.enter_hosted_mode();
            if ws.has_caller_signing_keys() {
                return Err("Hosted workspace wake must not hold caller signing keys".into());
            }
            let _lock = ws.lock_current()?;
            ws.security = crate::security::Forwarder(Some(events));
            let snap = Arc::new(Snapshot::capture(&ws)?);
            let initial_evictions = ws.memory_attribution().total_evictions;
            Ok::<_, String>((ws, snap, initial_evictions))
        })
        .await
        .map_err(|e| format!("Workspace wake task failed: {e}"))
        .and_then(|r| r);

        let wake_us = wake_start.elapsed().as_micros() as u64;
        if ket_core::startup_profile_enabled() {
            ket_core::startup_profile_span(
                "daemon.wake",
                wake_start,
                &format!("ok={}", reopened.is_ok()),
            );
        }
        let now = self.clock.now_monotonic();

        match reopened {
            Ok((ws, snap, initial_evictions)) => {
                let active = Arc::new(ActiveWorkspace {
                    workspace: Arc::new(Mutex::new(ws)),
                    snapshot: RwLock::new(Arc::clone(&snap)),
                });
                let shutting_down = {
                    let mut slot = self
                        .slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if matches!(*slot, WorkspaceSlot::ShuttingDown) {
                        true
                    } else {
                        *slot = WorkspaceSlot::Active(Arc::clone(&active));
                        false
                    }
                };
                if shutting_down {
                    if let Ok(ws_guard) = active.workspace.try_lock() {
                        let _ = ws_guard.release_idle_resources();
                    }
                    let _ = tx.send(Some(Err("Daemon shutting down".into())));
                    return;
                }
                {
                    let mut meta = self
                        .lifecycle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    meta.wake_count = meta.wake_count.saturating_add(1);
                    meta.last_wake = now;
                    meta.evictions_at_last_wake = initial_evictions;
                    meta.last_wake_duration_us = Some(wake_us);
                    meta.last_wake_error = None;
                    meta.last_pressure = MemoryPressureSignal::default();
                    if !self.policy.thrash_window.is_zero() {
                        let dormant_for = now.saturating_sub(unloaded_at);
                        if dormant_for < self.policy.thrash_window {
                            meta.backoff_level = meta.backoff_level.saturating_add(1).min(8);
                        } else {
                            meta.backoff_level = 0;
                        }
                    }
                }
                if snap.revision != summary.revision {
                    if snap.frontier != summary.frontier {
                        self.events.publish(
                            event_types::FRONTIER_ADVANCED,
                            None,
                            None,
                            json!({
                                "frontier": snap.frontier,
                                "previousFrontier": summary.frontier,
                                "merkleRoot": snap.graph.nodes.merkle_root_hex(),
                                "tips": snap.tips,
                            }),
                        );
                    }
                    if snap.authority_fingerprint != summary.authority_fingerprint {
                        self.events.publish(
                            event_types::SECURITY_ACCESS_CHANGED,
                            None,
                            None,
                            json!({ "frontier": snap.frontier }),
                        );
                    }
                    if snap.excised.len() != summary.excised_count {
                        self.events.publish(
                            event_types::SECURITY_EXCISION,
                            None,
                            None,
                            json!({
                                "frontier": snap.frontier,
                                "count": snap.excised.len(),
                            }),
                        );
                    }
                }
                let _ = tx.send(Some(Ok(active)));
            }
            Err(err) => {
                {
                    let mut slot = self
                        .slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !matches!(*slot, WorkspaceSlot::ShuttingDown) {
                        *slot = WorkspaceSlot::Dormant {
                            summary,
                            unloaded_at,
                        };
                    }
                }
                {
                    let mut meta = self
                        .lifecycle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    meta.failed_wake_count = meta.failed_wake_count.saturating_add(1);
                    meta.last_wake_duration_us = Some(wake_us);
                    meta.last_wake_error = Some(err.clone());
                }
                let _ = tx.send(Some(Err(err)));
            }
        }
    }

    pub(super) async fn ensure_snapshot(self: &Arc<Self>) -> Result<Arc<Snapshot>, String> {
        Ok(self.ensure_active().await?.snapshot())
    }

    fn collect_external_protection(
        &self,
        now: Duration,
        now_unix: u64,
    ) -> (usize, usize, usize, usize, usize, usize, Duration, bool) {
        let (active_requests, last_activity, shutdown) = {
            let act = self
                .activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (act.active, act.last, act.shutdown)
        };
        let active_writes = self.in_flight_writes.load(Ordering::SeqCst);
        let active_event_subscribers = self.events.live_subscriber_count();
        let protected_mcp_sessions = self
            .sessions
            .protected_session_count(now, self.policy.mcp_session_grace);
        let active_advisory_leases = crate::advisory::cached_at(&self.store_root, now_unix).len();
        let active_upload_leases = count_active_upload_leases(&self.store_root, now_unix);
        (
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
            last_activity,
            shutdown,
        )
    }

    fn push_common_blocked_reasons(
        blocked: &mut Vec<String>,
        active_requests: usize,
        active_writes: usize,
        active_event_subscribers: usize,
        protected_mcp_sessions: usize,
        active_advisory_leases: usize,
        active_upload_leases: usize,
    ) {
        if active_requests > 0 {
            blocked.push("active_requests".to_owned());
        }
        if active_writes > 0 {
            blocked.push("active_writes".to_owned());
        }
        if active_event_subscribers > 0 {
            blocked.push("active_event_subscribers".to_owned());
        }
        if protected_mcp_sessions > 0 {
            blocked.push("protected_mcp_sessions".to_owned());
        }
        if active_advisory_leases > 0 {
            blocked.push("active_advisory_leases".to_owned());
        }
        if active_upload_leases > 0 {
            blocked.push("active_upload_leases".to_owned());
        }
    }

    /// Deterministically evaluate idle, `#349` memory pressure, protection guards, and
    /// anti-thrashing backoff against the injected [`LifecycleClock`].
    pub(super) fn evaluate_lifecycle(&self) -> LifecycleEvaluation {
        let now = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let (
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
            last_activity,
            shutdown,
        ) = self.collect_external_protection(now, now_unix);

        let mut blocked_reasons = Vec::new();
        Self::push_common_blocked_reasons(
            &mut blocked_reasons,
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
        );

        let active_opt = {
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*slot {
                WorkspaceSlot::Active(active) => Some(Arc::clone(active)),
                WorkspaceSlot::Dormant { .. } => {
                    let idle_elapsed = now.saturating_sub(last_activity);
                    let should_exit = shutdown
                        || (self.policy.exit_enabled()
                            && blocked_reasons.is_empty()
                            && idle_elapsed >= self.policy.idle_exit_after);
                    self.lifecycle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .last_blocked_reasons
                        .clone_from(&blocked_reasons);
                    return LifecycleEvaluation {
                        state: WorkspaceResidencyState::Dormant,
                        unloaded: false,
                        should_exit,
                        blocked_reasons,
                    };
                }
                WorkspaceSlot::Waking { .. } => {
                    blocked_reasons.push("waking".to_owned());
                    self.lifecycle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .last_blocked_reasons
                        .clone_from(&blocked_reasons);
                    return LifecycleEvaluation {
                        state: WorkspaceResidencyState::Waking,
                        unloaded: false,
                        should_exit: shutdown,
                        blocked_reasons,
                    };
                }
                WorkspaceSlot::ShuttingDown => {
                    return LifecycleEvaluation {
                        state: WorkspaceResidencyState::ShuttingDown,
                        unloaded: false,
                        should_exit: true,
                        blocked_reasons: Vec::new(),
                    };
                }
            }
        };

        let Some(active) = active_opt else {
            unreachable!();
        };

        if self.policy.foreground {
            self.lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last_blocked_reasons
                .clone_from(&blocked_reasons);
            return LifecycleEvaluation {
                state: WorkspaceResidencyState::Active,
                unloaded: false,
                should_exit: shutdown,
                blocked_reasons,
            };
        }

        let writer_guard = self.writer.try_lock();
        if writer_guard.is_err() {
            blocked_reasons.push("active_write_lock".to_owned());
        }

        let mut pressure = MemoryPressureSignal::default();
        let mut unload_candidate: Option<(WorkspaceOpenSpec, DormantSummary, &'static str)> = None;

        if let Ok(ws) = active.workspace.try_lock() {
            for reason in ws.pending_persistence_reasons() {
                blocked_reasons.push(reason.to_owned());
            }
            let report = active.build_memory_report(&ws);
            let (evictions_at_wake, mut backoff_level, last_wake, wake_count) = {
                let mut meta = self
                    .lifecycle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if meta.backoff_level > 0
                    && !self.policy.max_unload_backoff.is_zero()
                    && now.saturating_sub(meta.last_wake)
                        >= self.policy.max_unload_backoff.saturating_mul(2)
                {
                    meta.backoff_level = 0;
                }
                (
                    meta.evictions_at_last_wake,
                    meta.backoff_level,
                    meta.last_wake,
                    meta.wake_count,
                )
            };
            let evictions_since_wake = report.total_evictions.saturating_sub(evictions_at_wake);
            pressure = self.policy.evaluate_pressure(&report, evictions_since_wake);
            if wake_count > 0
                && !self.policy.min_residency_after_wake.is_zero()
                && now.saturating_sub(last_wake) < self.policy.min_residency_after_wake
            {
                blocked_reasons.push("min_residency".to_owned());
            }
            let idle_elapsed = now.saturating_sub(last_activity);
            let threshold = self
                .policy
                .effective_unload_threshold(pressure.under_pressure, backoff_level);
            if blocked_reasons.is_empty()
                && writer_guard.is_ok()
                && threshold.is_some_and(|t| idle_elapsed >= t)
            {
                let view = active.snapshot();
                let spec = ws.capture_open_spec();
                let summary = DormantSummary {
                    revision: view.revision.clone(),
                    frontier: view.frontier.clone(),
                    authority_fingerprint: view.authority_fingerprint.clone(),
                    excised_count: view.excised.len(),
                };
                let reason = if pressure.under_pressure {
                    "memory_pressure"
                } else {
                    "idle"
                };
                unload_candidate = Some((spec, summary, reason));
            }
            backoff_level = backoff_level.min(8);
            let _ = backoff_level;
        } else {
            blocked_reasons.push("workspace_locked".to_owned());
        }

        if let Some((spec, summary, reason)) = unload_candidate {
            let unload_start = Instant::now();
            let transitioned = {
                let act = self
                    .activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut slot = self
                    .slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let recheck_now = self.clock.now_monotonic();
                let recheck_unix = self.clock.now_unix_secs();
                let still_clear = act.active == 0
                    && !act.shutdown
                    && self.in_flight_writes.load(Ordering::SeqCst) == 0
                    && self.events.live_subscriber_count() == 0
                    && self
                        .sessions
                        .protected_session_count(recheck_now, self.policy.mcp_session_grace)
                        == 0
                    && crate::advisory::cached_at(&self.store_root, recheck_unix).is_empty()
                    && count_active_upload_leases(&self.store_root, recheck_unix) == 0;
                if still_clear && matches!(*slot, WorkspaceSlot::Active(_)) {
                    *slot = WorkspaceSlot::Dormant {
                        summary,
                        unloaded_at: recheck_now,
                    };
                    true
                } else {
                    false
                }
            };

            if transitioned {
                *self
                    .open_spec
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = spec;
                let retired = if let Ok(ws) = active.workspace.try_lock() {
                    ws.release_idle_resources() + self.registry.retire_idle_workers()
                } else {
                    self.registry.retire_idle_workers()
                };
                drop(active);
                drop(writer_guard);
                let unload_us = unload_start.elapsed().as_micros() as u64;
                {
                    let mut meta = self
                        .lifecycle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    meta.unload_count = meta.unload_count.saturating_add(1);
                    meta.retired_workers_total =
                        meta.retired_workers_total.saturating_add(retired as u64);
                    meta.last_unload = Some(now);
                    meta.last_unload_duration_us = Some(unload_us);
                    meta.last_unload_reason = Some(reason.to_owned());
                    meta.last_pressure = pressure;
                    meta.last_blocked_reasons.clear();
                }
                let idle_elapsed = now.saturating_sub(last_activity);
                let should_exit = shutdown
                    || (self.policy.exit_enabled() && idle_elapsed >= self.policy.idle_exit_after);
                return LifecycleEvaluation {
                    state: WorkspaceResidencyState::Dormant,
                    unloaded: true,
                    should_exit,
                    blocked_reasons: Vec::new(),
                };
            }
        }

        drop(writer_guard);
        let idle_elapsed = now.saturating_sub(last_activity);
        let exit_blocked = blocked_reasons.iter().any(|r| r != "min_residency");
        let should_exit = shutdown
            || (self.policy.exit_enabled()
                && !exit_blocked
                && idle_elapsed >= self.policy.idle_exit_after);
        {
            let mut meta = self
                .lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            meta.last_pressure = pressure;
            meta.last_blocked_reasons.clone_from(&blocked_reasons);
        }
        LifecycleEvaluation {
            state: WorkspaceResidencyState::Active,
            unloaded: false,
            should_exit,
            blocked_reasons,
        }
    }

    pub(super) fn should_exit(&self, timeout: Duration) -> bool {
        let now = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let (
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
            last_activity,
            shutdown,
        ) = self.collect_external_protection(now, now_unix);
        if shutdown {
            return true;
        }
        if self.policy.foreground || timeout.is_zero() {
            return false;
        }
        if active_requests > 0
            || active_writes > 0
            || active_event_subscribers > 0
            || protected_mcp_sessions > 0
            || active_advisory_leases > 0
            || active_upload_leases > 0
        {
            return false;
        }
        if now.saturating_sub(last_activity) < timeout {
            return false;
        }
        let active_opt = {
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*slot {
                WorkspaceSlot::Active(active) => Some(Arc::clone(active)),
                WorkspaceSlot::Dormant { .. } => None,
                WorkspaceSlot::Waking { .. } => return false,
                WorkspaceSlot::ShuttingDown => return true,
            }
        };
        if let Some(active) = active_opt {
            if self.writer.try_lock().is_err() {
                return false;
            }
            let Ok(ws) = active.workspace.try_lock() else {
                return false;
            };
            if !ws.pending_persistence_reasons().is_empty() {
                return false;
            }
        }
        true
    }

    pub(super) fn lifecycle_report(&self) -> WorkspaceLifecycleReport {
        let now = self.clock.now_monotonic();
        let now_unix = self.clock.now_unix_secs();
        let (
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
            last_activity,
            _,
        ) = self.collect_external_protection(now, now_unix);
        let state = self.residency_state();
        let meta = self
            .lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut blocked_reasons = Vec::new();
        Self::push_common_blocked_reasons(
            &mut blocked_reasons,
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
        );
        for reason in &meta.last_blocked_reasons {
            if !blocked_reasons.contains(reason) {
                blocked_reasons.push(reason.clone());
            }
        }
        let pressure = if state == WorkspaceResidencyState::Active {
            meta.last_pressure.clone()
        } else {
            MemoryPressureSignal::default()
        };
        let effective_unload_after_ms = self
            .policy
            .effective_unload_threshold(pressure.under_pressure, meta.backoff_level)
            .map(|d| d.as_millis() as u64);
        let idle_exit_after_ms = self
            .policy
            .exit_enabled()
            .then_some(self.policy.idle_exit_after.as_millis() as u64);
        let backoff_multiplier = 1u32.checked_shl(meta.backoff_level.min(8)).unwrap_or(256);
        WorkspaceLifecycleReport {
            state,
            foreground: self.policy.foreground,
            idle_elapsed_ms: now.saturating_sub(last_activity).as_millis() as u64,
            effective_unload_after_ms,
            idle_exit_after_ms,
            active_requests,
            active_writes,
            active_event_subscribers,
            protected_mcp_sessions,
            active_advisory_leases,
            active_upload_leases,
            blocked_reasons,
            pressure,
            unload_count: meta.unload_count,
            wake_count: meta.wake_count,
            failed_wake_count: meta.failed_wake_count,
            retired_workers_total: meta.retired_workers_total,
            backoff_level: meta.backoff_level,
            backoff_multiplier,
            last_unload_duration_us: meta.last_unload_duration_us,
            last_wake_duration_us: meta.last_wake_duration_us,
            last_unload_reason: meta.last_unload_reason.clone(),
            last_wake_error: meta.last_wake_error.clone(),
        }
    }

    /// Return current `#349` memory attribution (when resident) and workspace lifecycle report
    /// without waking a dormant workspace.
    pub(super) async fn metrics_report(
        self: &Arc<Self>,
    ) -> Result<(Option<WorkspaceMemoryReport>, WorkspaceLifecycleReport), String> {
        let active_opt = {
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*slot {
                WorkspaceSlot::Active(active) => Some(Arc::clone(active)),
                _ => None,
            }
        };
        let memory = if let Some(active) = active_opt {
            let state = Arc::clone(self);
            let report = tokio::task::spawn_blocking(move || {
                let (mut ws, recovered) = active.lock_workspace_recovered()?;
                let _lock = ws.lock_current()?;
                if recovered {
                    active.publish_snapshot_if_needed(&state.events, &ws, true)?;
                }
                Ok::<_, String>(active.build_memory_report(&ws))
            })
            .await
            .map_err(|e| format!("Workspace metrics task failed: {e}"))??;
            let mut meta = self
                .lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let evictions_since_wake = report
                .total_evictions
                .saturating_sub(meta.evictions_at_last_wake);
            meta.last_pressure = self.policy.evaluate_pressure(&report, evictions_since_wake);
            Some(report)
        } else {
            None
        };
        Ok((memory, self.lifecycle_report()))
    }

    /// Evaluate a single-file lens edit strictly read-only against the in-memory `Snapshot`,
    /// never acquiring `Mutex<KetWorkspaceServer>`, `self.writer`, or `.ket/lock`.
    pub(super) async fn check_edit(
        self: &Arc<Self>,
        req: LensCheckEditRequest,
    ) -> Result<LensCheckEditReport, String> {
        let _write_guard = self.enter_write();
        let view = self.ensure_snapshot().await?;
        let registry = self.registry.clone();
        tokio::task::spawn_blocking(move || {
            if WorkspaceDirFingerprint::capture(&view.store_root) != view.fingerprint {
                let mut report = check_lens_edit_offline(&view.store_root, &req)?;
                report.via_daemon = true;
                return Ok(report);
            }
            let cached_ro: std::cell::RefCell<Option<ReadOnlyWorkspaceSnapshot>> =
                std::cell::RefCell::new(None);
            evaluate_lens_check_edit(
                &registry,
                &view.frontier,
                &view.graph,
                &view.active_superpositions,
                &view.node_provenance,
                true,
                &req,
                |fid| {
                    if let Some(graph) = view.frontier_snapshots.get(fid) {
                        return Ok(Some(graph.clone()));
                    }
                    let Some(genesis) = view.frontier_snapshots.get("F0") else {
                        return Ok(None);
                    };
                    let mut ro_slot = cached_ro.borrow_mut();
                    if ro_slot.is_none() {
                        let ro = ReadOnlyWorkspaceSnapshot::load(&view.store_root)?;
                        let _ = ro.authenticated_audit_entries()?;
                        *ro_slot = Some(ro);
                    }
                    let audit_entries = &ro_slot
                        .as_ref()
                        .expect("readonly snapshot initialized")
                        .audit_entries;
                    replay_frontier_graph_from_audit_readonly(
                        &registry,
                        genesis,
                        &view.store_root,
                        audit_entries,
                        &view.excised,
                        &view.frontier_tips,
                        view.frontier_index,
                        fid,
                    )
                },
            )
        })
        .await
        .map_err(|e| format!("Check-edit task failed: {e}"))?
    }

    pub(super) async fn ui_state_for(
        self: &Arc<Self>,
        view: &Arc<Snapshot>,
    ) -> Result<Value, String> {
        if let Some(cached) = view.view_cache.get(&SnapshotViewKind::UiState) {
            return Ok((*cached).clone());
        }
        let t0 = Instant::now();
        let view_clone = Arc::clone(view);
        let built = self
            .query(move |ws| {
                let status = view_clone.status_json_with_opaque();
                build_ui_state(
                    ws,
                    &status,
                    &view_clone.tracks,
                    &view_clone.frontier,
                    &view_clone.tips,
                )
            })
            .await?;
        let approx_bytes = approx_json_bytes(&built);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        let arc = Arc::new(built);
        view.view_cache.record_miss_and_insert(
            SnapshotViewKind::UiState,
            Arc::clone(&arc),
            approx_bytes,
            approx_bytes as u64,
            elapsed_us,
            None,
        );
        Ok((*arc).clone())
    }

    async fn query_timed<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<(T, PhaseTimings), String> {
        let active = self.ensure_active().await?;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let lock_start = Instant::now();
            let (mut ws, recovered) = active.lock_workspace_recovered()?;
            let _lock = ws.lock_current()?;
            let sync_queue_us = PhaseTimings::elapsed_us(lock_start);
            if recovered {
                active.publish_snapshot_if_needed(&state.events, &ws, true)?;
            }
            let result = operation(&mut ws);
            let mut timings = ws.last_phase_timings;
            timings.queue_us += sync_queue_us;
            result.map(|v| (v, timings))
        })
        .await
        .map_err(|e| format!("Workspace query task failed: {e}"))?
    }

    /// Run a non-mutating workspace query against the latest committed disk revision.
    pub(super) async fn query<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let active = self.ensure_active().await?;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let (mut ws, recovered) = active.lock_workspace_recovered()?;
            let _lock = ws.lock_current()?;
            if recovered {
                active.publish_snapshot_if_needed(&state.events, &ws, true)?;
            }
            operation(&mut ws)
        })
        .await
        .map_err(|e| format!("Workspace query task failed: {e}"))?
    }

    /// Execute dry-run `ket_check` with compiler/witness verification completely outside
    /// `Mutex<KetWorkspaceServer>`, `self.writer`, and `.ket/lock`.
    pub(super) async fn check(self: &Arc<Self>, args: Value) -> Result<Value, String> {
        self.check_timed(args, true, None).await.map(|(val, _)| val)
    }

    async fn check_timed(
        self: &Arc<Self>,
        args: Value,
        ui_preview: bool,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(Value, PhaseTimings), String> {
        let _write_guard = self.enter_write();
        if is_cancelled(cancel.as_ref()) {
            return Err("Request cancelled".into());
        }
        let active = self.ensure_active().await?;
        let mut timings = PhaseTimings::default();
        let state = self.clone();
        let cancel_prep = cancel.clone();
        let (prepared, prep_timings) = tokio::task::spawn_blocking(move || {
            if is_cancelled(cancel_prep.as_ref()) {
                return Err("Request cancelled".into());
            }
            let mut t = PhaseTimings::default();
            let q_start = Instant::now();
            let (mut ws, recovered) = active.lock_workspace_recovered()?;
            let _lock = ws.lock_current()?;
            t.queue_us += PhaseTimings::elapsed_us(q_start);
            if recovered {
                let pub_start = Instant::now();
                active.publish_snapshot_if_needed(&state.events, &ws, true)?;
                let pub_us = pub_start.elapsed().as_secs_f64() * 1e6;
                t.snapshot_publish_us += pub_us;
                t.storage_us += pub_us;
            }
            if is_cancelled(cancel_prep.as_ref()) {
                return Err("Request cancelled".into());
            }
            let p_start = Instant::now();
            let prep = if ui_preview {
                ws.prepare_ui_check_locked(&args)?
            } else {
                ws.prepare_check_locked(&args)?
            };
            t.preparation_us += PhaseTimings::elapsed_us(p_start);
            Ok::<_, String>((prep, t))
        })
        .await
        .map_err(|e| format!("Workspace check preparation failed: {e}"))??;
        timings.add_assign(&prep_timings);
        if is_cancelled(cancel.as_ref()) {
            return Err("Request cancelled".into());
        }
        match prepared {
            PreparedCheck::Immediate(val) => Ok((val, timings)),
            PreparedCheck::NeedsVerification(job) => {
                let job = match cancel.as_ref() {
                    Some(flag) => {
                        job.with_cancel(ket_lang::CancelFlag::from_atomic(Arc::clone(flag)))
                    }
                    None => *job,
                };
                let ver_start = Instant::now();
                let res = tokio::task::spawn_blocking(move || job.execute())
                    .await
                    .map_err(|e| format!("Workspace check verification failed: {e}"))?;
                timings.verification_us += PhaseTimings::elapsed_us(ver_start);
                if is_cancelled(cancel.as_ref()) {
                    return Err("Request cancelled".into());
                }
                Ok((res, timings))
            }
        }
    }

    /// Serialize writers before dispatch to the blocking pool. A cancelled HTTP
    /// request still runs publication to completion after its operation commits.
    pub(super) async fn write<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        self.write_timed(operation).await.map(|(v, _)| v)
    }

    async fn write_timed<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<(T, PhaseTimings), String> {
        let write_guard = self.enter_write();
        let active = self.ensure_active().await?;
        let q_start = Instant::now();
        let permit = self.writer.clone().lock_owned().await;
        let async_queue_us = q_start.elapsed().as_secs_f64() * 1e6;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let _write_guard = write_guard;
            let _permit = permit;
            let lock_start = Instant::now();
            let (mut ws, recovered) = active.lock_workspace_recovered()?;
            let sync_queue_us = lock_start.elapsed().as_secs_f64() * 1e6;
            let result = operation(&mut ws);
            let mut timings = ws.last_phase_timings;
            timings.queue_us += async_queue_us + sync_queue_us;
            let _lock = ws.lock_current()?;
            let pub_start = Instant::now();
            active.publish_snapshot_if_needed(&state.events, &ws, recovered)?;
            let pub_us = pub_start.elapsed().as_secs_f64() * 1e6;
            timings.snapshot_publish_us += pub_us;
            timings.storage_us += pub_us;
            result.map(|v| (v, timings))
        })
        .await
        .map_err(|e| format!("Workspace write task failed: {e}"))?
    }

    fn observed_upstream_frontier(&self) -> Option<ObservedUpstreamFrontier> {
        let value = self.events.upstream()?;
        let obj = value.as_object()?;
        let remote = obj.get("remote")?.as_str()?.to_owned();
        let frontier = obj.get("frontier")?.as_str()?.to_owned();
        let seq = obj.get("seq").and_then(Value::as_u64);
        Some(ObservedUpstreamFrontier {
            remote,
            frontier,
            seq,
            diverged: false,
        })
    }

    /// Return lightweight workspace context for CLI coordination without opening a second workspace.
    pub(super) async fn workspace_context(
        self: &Arc<Self>,
    ) -> Result<DaemonWorkspaceContext, String> {
        let observed = self.observed_upstream_frontier();
        self.query(move |ws| {
            let remotes = ws
                .remotes
                .iter()
                .map(|(name, cfg)| (name.clone(), cfg.url.clone()))
                .collect();
            let revoked_actors = ws.access.revoked_actors.keys().cloned().collect();
            let public_keys = ws
                .keys
                .keys
                .iter()
                .map(|(id, kp)| (id.clone(), kp.public_key_b64.clone()))
                .collect();
            let enrolled_actors = ws.policies.keys().cloned().collect();
            let active_certs = ws.access.active_certs.clone();
            let remote_freshness = compute_remote_freshness(ws, observed.as_ref()).ok();
            Ok(DaemonWorkspaceContext {
                source_dir: ws.source_dir.clone(),
                store_root: ws.store_root.clone(),
                workspace_id: ws.workspace_id(),
                frontier: ws.repo.frontier_id(),
                revision: ws.revision_id()?,
                default_landing_track: ws.default_landing_track(),
                key_id: ws.key_id.clone(),
                unsafe_unsandboxed_witnesses: ws.unsafe_unsandboxed_witnesses,
                remotes,
                revoked_actors,
                public_keys,
                enrolled_actors,
                active_certs,
                remote_freshness,
                change_set_protocol_active: ws.change_set_publication_active(),
            })
        })
        .await
    }

    /// Plan local lens edits into unsigned batches using the active workspace without duplicating opens.
    pub(super) async fn prepare_lens_land(
        self: &Arc<Self>,
        req: DaemonLandPrepareRequest,
    ) -> Result<DaemonLandPrepareResponse, String> {
        self.query(move |ws| prepare_lens_land(ws, &req)).await
    }

    /// Stamp the next unsigned lens patch for multi-batch landing using current daemon patch counter and tips.
    pub(super) async fn build_next_lens_patch(
        self: &Arc<Self>,
        req: DaemonLandPatchRequest,
    ) -> Result<CausalPatch, String> {
        self.query(move |ws| build_next_lens_patch(ws, &req)).await
    }

    /// Submit a client-signed `ket-change-set-v1` lens change set on the active daemon.
    pub(super) async fn land_lens_change_set(
        self: &Arc<Self>,
        req: crate::user_service::LandChangeSetSubmitRequest,
    ) -> Result<crate::user_service::LandChangeSetOutcomeResponse, String> {
        self.write(move |ws| {
            crate::user_service::handler::execute_land_change_set_on_workspace(ws, &req, true)
                .map_err(crate::WorkspaceError::into_message)
        })
        .await
    }

    /// Prepare a clean auto-resolution candidate for client-side verification and signing.
    pub(super) async fn prepare_clean_resolution(
        self: &Arc<Self>,
        req: DaemonCleanResolutionRequest,
    ) -> Result<DaemonCleanResolutionResponse, String> {
        self.query(move |ws| prepare_clean_resolution(ws, &req))
            .await
    }

    /// Reconcile a local lens directory against the daemon's current Frontier after landing.
    pub(super) async fn reconcile_lens_land(
        self: &Arc<Self>,
        req: DaemonLandReconcileRequest,
    ) -> Result<DaemonLandReconcileResponse, String> {
        let (registry, graph, frontier, revision, source_dir, store_root) = self
            .query(|ws| {
                Ok((
                    Arc::clone(&ws.registry),
                    ws.repo.graph.clone(),
                    ws.repo.frontier_id(),
                    ws.revision_id()?,
                    ws.source_dir.clone(),
                    ws.store_root.clone(),
                ))
            })
            .await?;
        tokio::task::spawn_blocking(move || {
            reconcile_lens_land_snapshot(
                &registry,
                &graph,
                &frontier,
                revision,
                &source_dir,
                &store_root,
                &req,
            )
        })
        .await
        .map_err(|e| format!("Workspace reconcile task failed: {e}"))?
    }

    /// Sync a local lens working directory directly from the daemon's resident workspace,
    /// releasing `.ket/lock`, `Mutex<KetWorkspaceServer>`, and `self.writer` before file
    /// projection, formatting, or conflict-sidecar scans run.
    pub(super) async fn sync_worktree(
        self: &Arc<Self>,
        req: DaemonSyncWorktreeRequest,
    ) -> Result<DaemonSyncWorktreeResponse, String> {
        let observed = self.observed_upstream_frontier();
        let expected_revision = req.expected_revision.clone();
        let refresh_conflicts = req.refresh_conflicts;
        let (snapshot, remote_freshness, conflicts_snap) = self
            .query(move |ws| {
                let snapshot = LensProjectionSnapshot::capture_locked(ws)?;
                if let Some(ref expected) = expected_revision {
                    if expected != &snapshot.revision {
                        return Err(if refresh_conflicts {
                            "Workspace advanced during sync. Retry ket watch --sync.".into()
                        } else {
                            "Workspace advanced during sync. Retry ket sync.".into()
                        });
                    }
                }
                let remote_freshness = compute_remote_freshness(ws, observed.as_ref()).ok();
                let conflicts_snap = if refresh_conflicts {
                    Some(capture_conflicts_sidecar_snapshot_locked(ws)?)
                } else {
                    None
                };
                Ok((snapshot, remote_freshness, conflicts_snap))
            })
            .await?;

        tokio::task::spawn_blocking(move || {
            if req.ensure_in_place {
                snapshot.ensure_in_place_lens(&req.work_dir)?;
            }
            let should_sync = if req.only_if_behind {
                human_lens_status(&req.work_dir)?.0 != snapshot.frontier
            } else {
                true
            };
            let (updated, preserved, materialization) = if should_sync {
                let opts = ket_workspace::LensMaterializeOptions::from_env()
                    .with_policy(req.filesystem_policy);
                let (u, p, s) = snapshot.sync_human_lens_with_options(&req.work_dir, &opts)?;
                (u, p, Some(s))
            } else {
                (Vec::new(), Vec::new(), None)
            };
            if let Some(ref cs) = conflicts_snap {
                let _ = refresh_lens_conflicts_sidecar_from_snapshot(cs, &req.work_dir);
            }
            Ok(DaemonSyncWorktreeResponse {
                frontier: snapshot.frontier,
                revision: snapshot.revision,
                synced: should_sync,
                updated,
                preserved,
                remote_freshness,
                materialization,
            })
        })
        .await
        .map_err(|e| format!("Workspace sync worktree task failed: {e}"))?
    }

    /// Run remote pull/reconcile/push (and optional lens projection) inside the active daemon.
    ///
    /// Rejects any raw private key material in the IPC request and delegates all `X-Ket-Cert`
    /// proof-of-possession, `SyncHead`, and reconciled patch signatures to the client's
    /// loopback signing callback. Lens projection runs outside `.ket/lock` and daemon locks.
    pub(super) async fn remote_sync(
        self: &Arc<Self>,
        req: DaemonRemoteSyncRequest,
    ) -> Result<DaemonRemoteSyncResponse, String> {
        for kp in req
            .trusted_keys
            .iter()
            .chain(&req.trusted_cas)
            .chain(req.signer_public_key.iter())
        {
            if kp.private_key_b64.is_some() {
                return Err("Private key material must never be sent to the daemon".into());
            }
            kp.validate_public()?;
        }
        let external_signer: Option<Arc<dyn crate::remote::RemoteSyncSigner>> =
            match (req.signer_public_key, req.signer_callback) {
                (Some(public_key), Some(callback)) => Some(Arc::new(
                    CallbackRemoteSyncSigner::new(&public_key, callback)?,
                )),
                (None, None) => None,
                _ => {
                    return Err(
                        "Remote sync signerPublicKey and signerCallback must be provided together"
                            .into(),
                    );
                }
            };
        let signing_mode = crate::remote::SyncSigningMode::ExternalOnly(external_signer);
        let work_dir = req.work_dir.clone();
        let needs_lens_snapshot = work_dir.is_some();

        let (frontier, revision, stats, lens_snapshot) = self
            .write(move |ws| {
                let lock = ws.lock_current()?;
                let prev_keys = ws.keys.clone();
                let prev_cas = ws.trusted_cas.clone();
                for kp in &req.trusted_keys {
                    if ws
                        .keys
                        .get(&kp.actor_id)
                        .is_some_and(|old| old.public_key_b64 != kp.public_key_b64)
                    {
                        ws.keys = prev_keys;
                        ws.trusted_cas = prev_cas;
                        return Err(format!("Trusted key mismatch for actor '{}'", kp.actor_id));
                    }
                    ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
                }
                for ca in &req.trusted_cas {
                    ws.add_trusted_ca(&ca.public_only());
                }
                let remote_target = ws
                    .remotes
                    .get(&req.remote)
                    .map_or_else(|| req.remote.clone(), |configured| configured.url.clone());
                let auth: Option<crate::remote::RemoteAuth> = req.auth.map(Into::into);
                drop(lock);
                let reconcile_mode = if req.reconcile_mixed {
                    crate::remote::MixedReconcileMode::Explicit
                } else {
                    crate::remote::MixedReconcileMode::FailClosed
                };
                let stats = match crate::remote::sync_target_with_signing_mode_and_reconcile(
                    ws,
                    &remote_target,
                    auth.as_ref(),
                    &signing_mode,
                    req.max_retries,
                    reconcile_mode,
                ) {
                    Ok(stats) => stats,
                    Err(err) => {
                        ws.keys = prev_keys;
                        ws.trusted_cas = prev_cas;
                        return Err(err);
                    }
                };
                let lens_snapshot = if needs_lens_snapshot {
                    Some(ws.with_snapshot(LensProjectionSnapshot::capture_locked)?)
                } else {
                    None
                };
                let frontier = lens_snapshot
                    .as_ref()
                    .map_or_else(|| ws.repo.frontier_id(), |s| s.frontier.clone());
                let revision = match lens_snapshot.as_ref() {
                    Some(s) => s.revision.clone(),
                    None => ws.revision_id()?,
                };
                Ok((frontier, revision, stats, lens_snapshot))
            })
            .await?;

        let (updated_files, preserved_files) = match (work_dir, lens_snapshot) {
            (Some(lens_dir), Some(snapshot)) => tokio::task::spawn_blocking(move || {
                snapshot.ensure_in_place_lens(&lens_dir)?;
                let (updated, preserved) = snapshot.sync_human_lens(&lens_dir)?;
                Ok::<_, String>((Some(updated), Some(preserved)))
            })
            .await
            .map_err(|e| format!("Workspace remote sync projection task failed: {e}"))??,
            _ => (None, None),
        };

        Ok(DaemonRemoteSyncResponse {
            stats,
            frontier,
            revision,
            updated_files,
            preserved_files,
        })
    }

    /// Validate and register a client-signed agent cert, capture an immutable actor-scoped
    /// snapshot, and project its lens outside `.ket/lock`, `Mutex<KetWorkspaceServer>`, and
    /// `self.writer`.
    pub(super) async fn spawn_lens(
        self: &Arc<Self>,
        req: DaemonLensSpawnRequest,
    ) -> Result<DaemonLensSpawnResponse, String> {
        let work_dir = req.work_dir.clone();
        let binding = req.binding.clone();
        let mode = req.materialization_mode.clone();
        let fs_policy = req.filesystem_policy;
        let snapshot = self
            .write(move |ws| {
                let cert = ws.register_signed_cert(
                    &req.issuer_public_key,
                    req.issuer_cert.as_ref(),
                    &req.subject_public_key,
                    &req.cert,
                    req.ttl,
                )?;
                ws.with_snapshot(|ws| {
                    LensProjectionSnapshot::capture_for_actor_id_locked(ws, &cert.actor_id, None)
                })
            })
            .await?;

        tokio::task::spawn_blocking(move || {
            let opts = ket_workspace::LensMaterializeOptions::from_env().with_policy(fs_policy);
            let (manifest, summary) =
                snapshot.materialize_lens_with_options(&work_dir, Some(binding), &mode, &opts)?;
            Ok(DaemonLensSpawnResponse {
                base_frontier: manifest.base_frontier,
                files: manifest.file_hashes.len(),
                revision: snapshot.revision,
                materialization: Some(summary),
            })
        })
        .await
        .map_err(|e| format!("Workspace lens spawn projection task failed: {e}"))?
    }

    /// Refresh snapshot if another process committed externally and retry due webhook outbox items.
    ///
    /// When `.ket/` is unchanged on disk, no recovery journal exists, and no active
    /// superpositions require SLA checks, this returns immediately without acquiring
    /// `.ket/lock`, `Mutex<KetWorkspaceServer>`, or `self.writer`.
    pub(super) async fn poll_external_refresh(self: &Arc<Self>) -> Result<(), String> {
        self.poll_external_refresh_inner(false).await
    }

    /// Unconditionally lock and refresh from disk (used after security rejections or explicit
    /// verification steps where same-tick filesystem timestamp granularity could hide an update).
    pub(super) async fn poll_external_refresh_force(self: &Arc<Self>) -> Result<(), String> {
        self.poll_external_refresh_inner(true).await
    }

    async fn poll_external_refresh_inner(self: &Arc<Self>, force: bool) -> Result<(), String> {
        let active_opt = {
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*slot {
                WorkspaceSlot::Active(active) => Some(Arc::clone(active)),
                _ => None,
            }
        };
        let Some(active) = active_opt else {
            return Ok(());
        };
        if !force {
            let view = active.snapshot();
            let disk_changed = view.disk_changed();
            let has_pending_tx = view.store_root.join(".ket/transaction.json").exists();
            let has_active_superpositions = !view.active_superpositions.is_empty();
            if !disk_changed && !has_pending_tx && !has_active_superpositions {
                if view.store_root.join(".ket/webhook_outbox.json").exists() {
                    if let Ok(ws) = active.workspace.try_lock() {
                        ws.spawn_due_webhook_flush();
                    }
                }
                return Ok(());
            }
        }
        let write_guard = self.enter_write();
        let permit = self.writer.clone().lock_owned().await;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let _write_guard = write_guard;
            let _permit = permit;
            let (mut ws, recovered) = active.lock_workspace_recovered()?;
            {
                let _lock = ws.lock_current()?;
                let _ = ws.refresh_superpositions_locked()?;
                active.publish_snapshot_if_needed(&state.events, &ws, recovered)?;
            }
            ws.spawn_due_webhook_flush();
            Ok(())
        })
        .await
        .map_err(|e| format!("Workspace refresh task failed: {e}"))?
    }

    /// Land a signed lens patch running slow verification outside `Mutex<KetWorkspaceServer>`
    /// and `.ket/lock` with optimistic re-validation and zero TOCTOU gap before commit.
    pub(super) async fn land_lens(
        self: &Arc<Self>,
        patch: CausalPatch,
        cert: Option<ket_crypto::ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        let _write_guard = self.enter_write();
        let mut initial_frontier: Option<String> = None;
        let mut latest_frontier;
        let mut attempts = 0usize;
        let mut retry_policy;

        loop {
            attempts = attempts.saturating_add(1);
            let active = self.ensure_active().await?;
            let state = self.clone();
            let patch_for_prep = patch.clone();
            let cert_for_prep = cert.clone();
            let active_for_prep = Arc::clone(&active);
            let (maybe_job, prep_frontier, ws_policy) =
                tokio::task::spawn_blocking(move || -> Result<_, String> {
                    let (mut ws, recovered) = active_for_prep.lock_workspace_recovered()?;
                    let _lock = ws.lock_current()?;
                    if recovered {
                        active_for_prep.publish_snapshot_if_needed(&state.events, &ws, true)?;
                    }
                    let policy = ws.commit_retry_policy();
                    let frontier = ws.repo.frontier_id();
                    let job = ws.prepare_speculative_lens_locked_with_options(
                        &patch_for_prep,
                        cert_for_prep.as_ref(),
                        fresh,
                    );
                    Ok((job, frontier, policy))
                })
                .await
                .map_err(|e| format!("Lens verification preparation failed: {e}"))??;
            retry_policy = ws_policy;
            initial_frontier.get_or_insert(prep_frontier);

            let Some(job) = maybe_job else {
                return self
                    .write(move |ws| ws.land_signed_lens_with_evidence(patch, cert.as_ref(), fresh))
                    .await;
            };

            let preverified = tokio::task::spawn_blocking(move || job.execute())
                .await
                .map_err(|e| format!("Lens verification task failed: {e}"))?;

            let permit = self.writer.clone().lock_owned().await;
            let state = self.clone();
            let patch_for_commit = patch.clone();
            let cert_for_commit = cert.clone();
            let (committed, seen_frontier) = tokio::task::spawn_blocking(
                move || -> Result<(Option<LensPatchSubmission>, String), String> {
                    let _permit = permit;
                    let (mut ws, recovered) = active.lock_workspace_recovered()?;
                    let lock = ws.lock_current()?;
                    if recovered {
                        active.publish_snapshot_if_needed(&state.events, &ws, true)?;
                    }
                    if !ws.matches_preverified(&preverified) {
                        return Ok((None, ws.repo.frontier_id()));
                    }
                    let res = ws.with_preverified_results(preverified.results, |ws| {
                        ws.land_signed_lens_with_lock_and_evidence(
                            lock,
                            patch_for_commit,
                            cert_for_commit.as_ref(),
                            fresh,
                        )
                    });
                    let _lock = ws.lock_current()?;
                    let frontier = ws.repo.frontier_id();
                    active.publish_snapshot_if_needed(&state.events, &ws, recovered)?;
                    res.map(|submission| (Some(submission), frontier))
                },
            )
            .await
            .map_err(|e| format!("Lens commit task failed: {e}"))??;

            if let Some(submission) = committed {
                return Ok(submission);
            }
            latest_frontier = seen_frontier;
            if attempts >= retry_policy.max_attempts() {
                break;
            }
            let sleep_policy = retry_policy;
            let retry_idx = attempts.saturating_sub(1);
            tokio::task::spawn_blocking(move || sleep_policy.sleep_backoff(retry_idx))
                .await
                .map_err(|e| format!("Lens contention backoff failed: {e}"))?;
        }

        let contention = crate::workspace::CommitContention {
            attempts,
            retries_exhausted: retry_policy.max_retries,
            initial_frontier: initial_frontier.unwrap_or_else(|| latest_frontier.clone()),
            latest_frontier,
            reason: "Concurrent workspace updates invalidated pre-verified lens snapshot before commit".to_owned(),
        };
        Err(contention.to_string())
    }

    /// Verify initial candidates in parallel. On snapshot drift, keep the edit's
    /// publication turn for one fresh solve. Rebuilding the job rechecks authority,
    /// parents and conflicts. Its shared verification cache reuses checks by
    /// dependency cone, witness and policy only on an eligible clean base.
    /// External publications still invalidate the result at the final locked check.
    async fn rpc_with_detached_verification(
        self: &Arc<Self>,
        req: Value,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(Value, PhaseTimings), String> {
        let _write_guard = self.enter_write();
        let mut timings = PhaseTimings::default();
        if is_cancelled(cancel.as_ref()) {
            return Ok((cancelled_rpc_response(&req), timings));
        }
        let name = req["params"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let args = req["params"]["arguments"].clone();
        if let Err(err) = check_tool_profile(self.profile, &name) {
            return Ok((
                handle_json_rpc(&req, &self.tools, |_, _| Err(err.clone())),
                timings,
            ));
        }

        let mut initial_frontier: Option<String> = None;
        let mut latest_frontier;
        let mut attempt = 0usize;
        let mut retry_policy;
        let mut publication_turn = None;
        let is_edit = matches!(name.as_str(), "ket_land" | "ket_edit");

        loop {
            if is_cancelled(cancel.as_ref()) {
                return Ok((cancelled_rpc_response(&req), timings));
            }
            let attempt_start = Instant::now();
            if attempt > 0 {
                timings.retries = timings.retries.saturating_add(1);
            }
            let active = self.ensure_active().await?;
            let state = self.clone();
            let name_for_prep = name.clone();
            let args_for_prep = args.clone();
            let active_for_prep = Arc::clone(&active);
            let (maybe_job, prep_frontier, ws_policy, prep_t) =
                tokio::task::spawn_blocking(move || -> Result<_, String> {
                    let mut t = PhaseTimings::default();
                    let q_start = Instant::now();
                    let (mut ws, recovered) = active_for_prep.lock_workspace_recovered()?;
                    let _lock = ws.lock_current()?;
                    t.queue_us += PhaseTimings::elapsed_us(q_start);
                    if recovered {
                        let pub_start = Instant::now();
                        active_for_prep.publish_snapshot_if_needed(&state.events, &ws, true)?;
                        let pub_us = pub_start.elapsed().as_secs_f64() * 1e6;
                        t.snapshot_publish_us += pub_us;
                        t.storage_us += pub_us;
                    }
                    let policy = ws.commit_retry_policy();
                    let frontier = ws.repo.frontier_id();
                    let p_start = Instant::now();
                    let job = ws.prepare_speculative_tool_locked(&name_for_prep, &args_for_prep);
                    t.preparation_us += PhaseTimings::elapsed_us(p_start);
                    Ok((job, frontier, policy, t))
                })
                .await
                .map_err(|e| format!("Verification preparation failed: {e}"))??;
            timings.add_assign(&prep_t);
            retry_policy = ws_policy;
            initial_frontier.get_or_insert(prep_frontier);
            if is_cancelled(cancel.as_ref()) {
                return Ok((cancelled_rpc_response(&req), timings));
            }

            let Some(job) = maybe_job else {
                let state = self.clone();
                let cancel_write = cancel.clone();
                let req_for_write = req.clone();
                let (resp, wt) = self
                    .write_timed(move |ws| {
                        if is_cancelled(cancel_write.as_ref()) {
                            return Ok(cancelled_rpc_response(&req_for_write));
                        }
                        Ok(handle_json_rpc(&req_for_write, &state.tools, |tool, tool_args| {
                            ws.call_tool(tool, tool_args)
                        }))
                    })
                    .await?;
                timings.add_assign(&wt);
                if attempt > 0 {
                    timings.retry_us += PhaseTimings::elapsed_us(attempt_start);
                }
                return Ok((resp, timings));
            };

            let job = match cancel.as_ref() {
                Some(flag) => job.with_cancel(ket_lang::CancelFlag::from_atomic(Arc::clone(flag))),
                None => job,
            };
            let ver_start = Instant::now();
            let preverified = tokio::task::spawn_blocking(move || job.execute())
                .await
                .map_err(|e| format!("Detached verification task failed: {e}"))?;
            timings.verification_us += PhaseTimings::elapsed_us(ver_start);
            for result in preverified.results.values() {
                timings.cache_hits += u64::from(result.timings.cache_hits);
                timings.cache_misses += u64::from(result.timings.cache_misses);
            }
            if is_cancelled(cancel.as_ref()) {
                return Ok((cancelled_rpc_response(&req), timings));
            }

            let q_start = Instant::now();
            if is_edit && publication_turn.is_none() {
                publication_turn = Some(self.mcp_publication.lock().await);
                if is_cancelled(cancel.as_ref()) {
                    return Ok((cancelled_rpc_response(&req), timings));
                }
            }
            let permit = self.writer.clone().lock_owned().await;
            let async_q_us = q_start.elapsed().as_secs_f64() * 1e6;
            if is_cancelled(cancel.as_ref()) {
                return Ok((cancelled_rpc_response(&req), timings));
            }
            let state = self.clone();
            let req_for_commit = req.clone();
            let cancel_commit = cancel.clone();
            let (committed, seen_frontier, commit_t) = tokio::task::spawn_blocking(
                move || -> Result<(Option<Value>, String, PhaseTimings), String> {
                    let _permit = permit;
                    let mut t = PhaseTimings::default();
                    if is_cancelled(cancel_commit.as_ref()) {
                        return Ok((Some(cancelled_rpc_response(&req_for_commit)), preverified.snapshot.frontier_id, t));
                    }
                    let l_start = Instant::now();
                    let (mut ws, recovered) = active.lock_workspace_recovered()?;
                    let lock = ws.lock_current()?;
                    t.queue_us += async_q_us + PhaseTimings::elapsed_us(l_start);
                    if recovered {
                        let pub_start = Instant::now();
                        active.publish_snapshot_if_needed(&state.events, &ws, true)?;
                        let pub_us = pub_start.elapsed().as_secs_f64() * 1e6;
                        t.snapshot_publish_us += pub_us;
                        t.storage_us += pub_us;
                    }
                    if is_cancelled(cancel_commit.as_ref()) {
                        return Ok((Some(cancelled_rpc_response(&req_for_commit)), ws.repo.frontier_id(), t));
                    }
                    if !ws.matches_preverified(&preverified) {
                        return Ok((None, ws.repo.frontier_id(), t));
                    }
                    let mut lock_opt = Some(lock);
                    let rpc_resp = ws.with_preverified_results(preverified.results, |ws| {
                        Ok(handle_json_rpc(
                            &req_for_commit,
                            &state.tools,
                            |tool, tool_args| {
                                if let Some(held) = lock_opt.take() {
                                    ws.call_tool_commit_with_lock(held, tool, tool_args)
                                } else {
                                    ws.call_tool(tool, tool_args)
                                }
                            },
                        ))
                    })?;
                    drop(lock_opt);
                    t.access_check_us += ws.last_phase_timings.access_check_us;
                    t.credential_us += ws.last_phase_timings.credential_us;
                    t.preparation_us += ws.last_phase_timings.preparation_us;
                    t.storage_us += ws.last_phase_timings.storage_us;
                    t.cache_hits = t
                        .cache_hits
                        .saturating_add(ws.last_phase_timings.cache_hits);
                    t.cache_misses = t
                        .cache_misses
                        .saturating_add(ws.last_phase_timings.cache_misses);
                    let _lock = ws.lock_current()?;
                    let frontier = ws.repo.frontier_id();
                    let pub_start = Instant::now();
                    active.publish_snapshot_if_needed(&state.events, &ws, recovered)?;
                    let pub_us = pub_start.elapsed().as_secs_f64() * 1e6;
                    t.snapshot_publish_us += pub_us;
                    t.storage_us += pub_us;
                    Ok((Some(rpc_resp), frontier, t))
                },
            )
            .await
            .map_err(|e| format!("Optimistic commit task failed: {e}"))??;
            timings.add_assign(&commit_t);
            if attempt > 0 {
                timings.retry_us += PhaseTimings::elapsed_us(attempt_start);
            }

            if let Some(resp) = committed {
                return Ok((resp, timings));
            }
            latest_frontier = seen_frontier;
            attempt = attempt.saturating_add(1);
            if attempt >= retry_policy.max_attempts() {
                break;
            }
            if is_edit && attempt == 1 {
                continue;
            }
            drop(publication_turn.take());
            let sleep_policy = retry_policy;
            let retry_idx = attempt.saturating_sub(1);
            tokio::task::spawn_blocking(move || sleep_policy.sleep_backoff(retry_idx))
                .await
                .map_err(|e| format!("RPC contention backoff failed: {e}"))?;
        }

        if is_cancelled(cancel.as_ref()) {
            return Ok((cancelled_rpc_response(&req), timings));
        }
        let contention = crate::workspace::CommitContention {
            attempts: attempt,
            retries_exhausted: retry_policy.max_retries,
            initial_frontier: initial_frontier.unwrap_or_else(|| latest_frontier.clone()),
            latest_frontier: latest_frontier.clone(),
            reason: "Concurrent workspace updates invalidated pre-verified snapshot before commit".to_owned(),
        };
        let contention_payload = json!({
            "ok": false,
            "status": "contention",
            "reason": "commit_contention",
            "retryable": true,
            "frontier": latest_frontier,
            "contention": contention,
            "summary": contention.to_string(),
        });
        let resp = handle_json_rpc(&req, &self.tools, |_, _| Ok(contention_payload.clone()));
        Ok((resp, timings))
    }

    pub(super) async fn rpc(self: &Arc<Self>, req: Value) -> Result<Value, String> {
        self.rpc_timed_cancellable(req, None)
            .await
            .map(|(resp, _)| resp)
    }

    pub(super) async fn rpc_timed(
        self: &Arc<Self>,
        req: Value,
    ) -> Result<(Value, PhaseTimings), String> {
        self.rpc_timed_cancellable(req, None).await
    }

    pub(super) async fn rpc_timed_cancellable(
        self: &Arc<Self>,
        req: Value,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(Value, PhaseTimings), String> {
        if is_cancelled(cancel.as_ref()) {
            return Ok((cancelled_rpc_response(&req), PhaseTimings::default()));
        }
        if matches!(
            req["method"].as_str(),
            Some("resources/list" | "resources/templates/list" | "resources/read")
        ) {
            let snap = self.ensure_snapshot().await?;
            let before_io = snap.graph.read_telemetry();
            let ser_start = Instant::now();
            let resp = super::resources::rpc(
                &snap,
                Some(&self.events),
                &req,
                &mut BTreeSet::new(),
            );
            let mut t = PhaseTimings::default();
            t.serialization_us += PhaseTimings::elapsed_us(ser_start);
            t.node_io
                .add_assign(&snap.graph.read_telemetry().delta_since(&before_io));
            return Ok((resp, t));
        }
        let name = req["params"]["name"].as_str().unwrap_or_default();
        if req["method"] != "tools/call" {
            let mut t = PhaseTimings::default();
            let call_start = Instant::now();
            let resp = handle_json_rpc(&req, &self.tools, |tool, _| {
                Err(format!("Unexpected tool dispatch: {tool}"))
            });
            t.serialization_us += PhaseTimings::elapsed_us(call_start);
            return Ok((resp, t));
        }
        if matches!(
            name,
            "ket_read"
                | "ket_changes"
                | "ket_status"
                | "ket_explore"
                | "ket_list_nodes"
                | "ket_search"
                | "ket_tracks"
                | "ket_releases"
        ) {
            let mut t = PhaseTimings::default();
            let q_start = Instant::now();
            let permit = self
                .read_permits
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| format!("Read semaphore closed: {e}"))?;
            t.queue_us += PhaseTimings::elapsed_us(q_start);

            let profile = self.profile;
            let view = self.ensure_snapshot().await?;
            let view_frontier = view.frontier.clone();
            let tools = self.tools.clone();
            let events = self.events.clone();
            let req_for_read = req.clone();
            let has_actor = req["params"]["arguments"]["actorId"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty());

            let (first, security_rejected, tool_us, total_us, read_t) =
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let mut security_rejected = false;
                    let mut tool_us = 0.0;
                    let mut read_t = PhaseTimings::default();
                    let before_io = view.graph.read_telemetry();
                    let call_start = Instant::now();
                    let first = handle_json_rpc(&req_for_read, &tools, |tool, args| {
                        check_tool_profile(profile, tool)?;
                        let op_start = Instant::now();
                        let value = if tool == "ket_changes" {
                            super::changes::execute_changes(&view, &events, args)?
                        } else {
                            view.read(tool, args, &mut read_t)?
                        };
                        tool_us = op_start.elapsed().as_secs_f64() * 1e6;
                        let read_is_sensitive = tool == "ket_read"
                            && (value["nodeId"]
                                .as_str()
                                .and_then(|id| view.graph.get_node_meta(id))
                                .is_some_and(|n| crate::security::sensitive_read_meta(&n))
                                || value["items"].as_array().is_some_and(|items| {
                                    items.iter().any(|item| {
                                        item["nodeId"]
                                            .as_str()
                                            .and_then(|id| view.graph.get_node_meta(id))
                                            .is_some_and(|n| crate::security::sensitive_read_meta(&n))
                                    })
                                })
                                || value["symbols"].as_array().is_some_and(|symbols| {
                                    symbols.iter().any(|sym| {
                                        sym["nodeId"]
                                            .as_str()
                                            .and_then(|id| view.graph.get_node_meta(id))
                                            .is_some_and(|n| crate::security::sensitive_read_meta(&n))
                                    })
                                }));
                        if read_is_sensitive {
                            let ctx = crate::security::Context {
                                frontier_id: Some(view.frontier.clone()),
                                ..Default::default()
                            };
                            let actor = args["actorId"]
                                .as_str()
                                .filter(|_| value["readTracked"] == true)
                                .map(str::to_owned);
                            let (event, payload) = crate::security::signal(
                                crate::security::Kind::ReadProbe,
                                &ctx,
                                "sensitive_read",
                            );
                            crate::security::export(&events.publish(event, actor, None, payload));
                        }
                        if value.get("status").and_then(Value::as_str) == Some("security_rejected")
                        {
                            security_rejected = true;
                        }
                        Ok(value)
                    });
                    let total_us = call_start.elapsed().as_secs_f64() * 1e6;
                    read_t
                        .node_io
                        .add_assign(&view.graph.read_telemetry().delta_since(&before_io));
                    (first, security_rejected, tool_us, total_us, read_t)
                })
                .await
                .map_err(|e| format!("Snapshot read task failed: {e}"))?;

            t.credential_us += read_t.credential_us;
            t.cache_hits = t.cache_hits.saturating_add(read_t.cache_hits);
            t.cache_misses = t.cache_misses.saturating_add(read_t.cache_misses);
            t.node_io.add_assign(&read_t.node_io);
            if has_actor {
                t.access_check_us += tool_us;
            }
            t.serialization_us += (total_us - tool_us).max(0.0);
            if security_rejected {
                let ctx = crate::security::Context {
                    frontier_id: Some(view_frontier),
                    ..Default::default()
                };
                let (event, payload) =
                    crate::security::signal(crate::security::Kind::ReadProbe, &ctx, "read_denied");
                crate::security::export(&self.events.publish(event, None, None, payload));
            }
            if security_rejected && self.poll_external_refresh_force().await.is_ok() {
                let refreshed = self.ensure_snapshot().await?;
                let tools = self.tools.clone();
                let events = self.events.clone();
                let resp = tokio::task::spawn_blocking(move || {
                    let mut refresh_t = PhaseTimings::default();
                    handle_json_rpc(&req, &tools, |tool, args| {
                        check_tool_profile(profile, tool)?;
                        if tool == "ket_changes" {
                            super::changes::execute_changes(&refreshed, &events, args)
                        } else {
                            refreshed.read(tool, args, &mut refresh_t)
                        }
                    })
                })
                .await
                .map_err(|e| format!("Refreshed read task failed: {e}"))?;
                return Ok((resp, t));
            }
            return Ok((first, t));
        }
        if matches!(
            name,
            "ket_proposal_create" | "ket_proposal_revise" | "ket_proposal_combine"
        ) && req["params"]["arguments"]["prepareOnly"] != true
        {
            let _write_guard = self.enter_write();
            let args = req["params"]["arguments"].clone();
            let tool = name.to_owned();
            let state = self.clone();
            let response = tokio::spawn(async move {
                let (response, job) = state
                    .write(move |ws| ws.submission_worker(&tool, &args))
                    .await?;
                let events = tokio::task::spawn_blocking(job)
                    .await
                    .map_err(|e| format!("Proposal worker failed: {e}"))??;
                state
                    .write(move |ws| {
                        let _lock = ws.lock_current()?;
                        ws.tracks.emitted_events.extend(events);
                        Ok(())
                    })
                    .await?;
                Ok::<_, String>(response)
            })
            .await
            .map_err(|e| format!("Proposal task failed: {e}"))?;
            return Ok((
                handle_json_rpc(&req, &self.tools, |_, _| response.clone()),
                PhaseTimings::default(),
            ));
        }
        if name == "ket_proposal_verify" && req["params"]["arguments"]["prepareOnly"] != true {
            let _write_guard = self.enter_write();
            let args = req["params"]["arguments"].clone();
            let job = self.query(move |ws| Ok(ws.proposal_worker(args))).await?;
            let result = tokio::task::spawn_blocking(job)
                .await
                .map_err(|e| format!("Proposal verification worker failed: {e}"))?;
            self.poll_external_refresh_force().await?;
            return Ok((
                handle_json_rpc(&req, &self.tools, |_, _| result.clone()),
                PhaseTimings::default(),
            ));
        }
        if name == "ket_diff" {
            if let Err(err) = check_tool_profile(self.profile, name) {
                return Ok((
                    handle_json_rpc(&req, &self.tools, |_, _| Err(err.clone())),
                    PhaseTimings::default(),
                ));
            }
            let state = self.clone();
            let resp = self
                .query(move |ws| {
                    Ok(handle_json_rpc(&req, &state.tools, |tool, args| {
                        ws.call_tool_locked(tool, args)
                    }))
                })
                .await?;
            return Ok((resp, PhaseTimings::default()));
        }
        if name == "ket_check" {
            if let Err(err) = check_tool_profile(self.profile, name) {
                return Ok((
                    handle_json_rpc(&req, &self.tools, |_, _| Err(err.clone())),
                    PhaseTimings::default(),
                ));
            }
            let args = req["params"]["arguments"].clone();
            let (check_result, mut timings) = match self.check_timed(args, false, cancel.clone()).await {
                Ok((val, t)) => (Ok(val), t),
                Err(err) if err == "Request cancelled" && is_cancelled(cancel.as_ref()) => {
                    return Ok((cancelled_rpc_response(&req), PhaseTimings::default()));
                }
                Err(err) => (Err(err), PhaseTimings::default()),
            };
            let ser_start = Instant::now();
            let resp = handle_json_rpc(&req, &self.tools, |_, _| check_result.clone());
            timings.serialization_us += PhaseTimings::elapsed_us(ser_start);
            return Ok((resp, timings));
        }
        if matches!(
            name,
            "ket_land" | "ket_edit" | "ket_resolve" | "ket_resolve_superposition"
        ) && (req["params"]["arguments"]["prepareOnly"].as_bool() == Some(true)
            || req["params"]["arguments"]["reconcileOnly"].as_bool() == Some(true))
        {
            if let Err(err) = check_tool_profile(self.profile, name) {
                return Ok((
                    handle_json_rpc(&req, &self.tools, |_, _| Err(err.clone())),
                    PhaseTimings::default(),
                ));
            }
            let state = self.clone();
            return self
                .query_timed(move |ws| {
                    ws.last_phase_timings = PhaseTimings::default();
                    Ok(handle_json_rpc(&req, &state.tools, |tool, tool_args| {
                        ws.call_tool_locked(tool, tool_args)
                    }))
                })
                .await;
        }
        if matches!(
            name,
            "ket_land" | "ket_edit" | "ket_solve" | "ket_resolve" | "ket_resolve_superposition"
        ) && req["params"]["arguments"]["prepareOnly"].as_bool() != Some(true)
            && req["params"]["arguments"]["reconcileOnly"].as_bool() != Some(true)
        {
            return self.rpc_with_detached_verification(req, cancel).await;
        }
        let state = self.clone();
        let req_for_write = req.clone();
        self.write_timed(move |ws| {
            if is_cancelled(cancel.as_ref()) {
                return Ok(cancelled_rpc_response(&req_for_write));
            }
            Ok(handle_json_rpc(&req_for_write, &state.tools, |tool, tool_args| {
                ws.call_tool(tool, tool_args)
            }))
        })
        .await
    }
}

pub(crate) struct CallbackRemoteSyncSigner {
    public_key: ket_crypto::ActorKeyPair,
    addr: String,
    token: String,
    agent: ureq::Agent,
}

impl CallbackRemoteSyncSigner {
    pub(crate) fn new(
        public_key: &ket_crypto::ActorKeyPair,
        callback: DaemonSignerCallback,
    ) -> Result<Self, String> {
        if public_key.private_key_b64.is_some() {
            return Err("Private key material must never be sent to the daemon".into());
        }
        public_key.validate_public()?;
        if callback
            .addr
            .strip_prefix("http://127.0.0.1:")
            .and_then(|p| p.parse::<u16>().ok())
            .is_none_or(|port| port == 0)
            || callback.token.is_empty()
            || !callback.token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("Invalid loopback signer callback address or token".into());
        }
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Ok(Self {
            public_key: public_key.public_only(),
            addr: callback.addr,
            token: callback.token,
            agent,
        })
    }

    fn request_signature(&self, req: &RemoteSignRequest) -> Result<String, String> {
        let resp: Result<RemoteSignResponse, String> = self
            .agent
            .post(format!("{}/sign", self.addr))
            .header("Authorization", format!("Bearer {}", self.token))
            .send_json(req)
            .and_then(|mut r| r.body_mut().read_json::<Result<RemoteSignResponse, String>>())
            .map_err(|e| format!("Client-side signing callback failed: {e}"))?;
        resp.map(|r| r.signature)
    }
}

impl crate::remote::RemoteSyncSigner for CallbackRemoteSyncSigner {
    fn public_key(&self) -> &ket_crypto::ActorKeyPair {
        &self.public_key
    }

    fn sign_http_pop(
        &self,
        cert: &ket_crypto::ShortLivedCert,
        method: &str,
        path_and_query: &str,
        body_sha384: &str,
        timestamp: u64,
        nonce: &str,
    ) -> Result<String, String> {
        self.request_signature(&RemoteSignRequest::HttpPop {
            method: method.to_owned(),
            path_and_query: path_and_query.to_owned(),
            body_sha384: body_sha384.to_owned(),
            cert_id: cert.cert_id.clone(),
            timestamp,
            nonce: nonce.to_owned(),
        })
    }

    fn sign_sync_head(&self, ctx: &crate::remote::SyncHeadSignContext) -> Result<String, String> {
        self.request_signature(&RemoteSignRequest::SyncHead {
            context: Box::new(ctx.clone()),
        })
    }

    fn sign_reconciled_patch(
        &self,
        ctx: &crate::remote::ReconciledPatchSignContext,
    ) -> Result<String, String> {
        self.request_signature(&RemoteSignRequest::ReconciledPatch {
            context: Box::new(ctx.clone()),
        })
    }
}

impl crate::security::SecuritySink for EventHub {
    fn emit(
        &self,
        kind: crate::security::Kind,
        actor: Option<String>,
        context: &crate::security::Context,
        detail: &'static str,
    ) {
        let (name, payload) = crate::security::signal(kind, context, detail);
        crate::security::export(&self.publish(name, actor, None, payload));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn slow_consumer_lags_and_recovers_with_bounded_ring_or_stream_reset() {
        let hub = EventHub::new("local", 4);
        let mut rx = hub.subscribe_live();
        for i in 1..=MIN_BROADCAST_CAPACITY + 2 {
            hub.publish(
                event_types::FRONTIER_ADVANCED,
                None,
                None,
                json!({ "frontier": format!("F{i}") }),
            );
        }
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ));
        let (recovered, latest) = hub.recover_after_lag(1);
        assert_eq!(latest, (MIN_BROADCAST_CAPACITY + 2) as u64);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].event.event_type, event_types::STREAM_RESET);
        assert_eq!(
            recovered[0].event.payload["earliestAvailableSeq"],
            (MIN_BROADCAST_CAPACITY - 1) as u64
        );
        assert_eq!(
            recovered[0].event.payload["latestSeq"],
            (MIN_BROADCAST_CAPACITY + 2) as u64
        );
    }

    #[tokio::test]
    async fn dispatcher_recovers_cleanly_from_poisoned_workspace_mutex() {
        let src = tempfile::tempdir().unwrap();
        let store = tempfile::tempdir().unwrap();
        fs::write(src.path().join("m.py"), "def f():\n    return 1\n").unwrap();

        let ws = KetWorkspaceServer::new(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        ws.persist_all().unwrap();
        let shared = Arc::new(Mutex::new(ws));
        let dispatcher = Arc::new(
            Dispatcher::new(shared.clone(), ket_core::DEFAULT_EVENT_REPLAY_CAPACITY).unwrap(),
        );

        let panic_res: Result<(), String> = dispatcher
            .write(|ws| {
                ws.metrics.record("corrupt_in_memory_only", None, "panic");
                panic!("simulated panic while holding workspace mutex");
            })
            .await;
        assert!(panic_res.is_err());
        assert!(shared.is_poisoned());

        let recovered_frontier = dispatcher
            .query(|ws| {
                assert!(
                    !ws.metrics
                        .events
                        .iter()
                        .any(|e| e.kind == "corrupt_in_memory_only"),
                    "poison recovery must reload clean persisted state from disk"
                );
                Ok(ws.repo.frontier_id())
            })
            .await
            .unwrap();
        assert_eq!(recovered_frontier, "F0");
        assert!(!shared.is_poisoned());

        let rpc_status = dispatcher
            .rpc(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "ket_status", "arguments": {} }
            }))
            .await
            .unwrap();
        let status_text = rpc_status["result"]["content"][0]["text"]
            .as_str()
            .expect("expected JSON-RPC text payload");
        let status_body: Value = serde_json::from_str(status_text).unwrap();
        assert_eq!(status_body["ok"], true);
    }
}
