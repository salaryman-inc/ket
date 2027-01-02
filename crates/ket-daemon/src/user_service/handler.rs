//! Multi-repository [`ServiceIpcHandler`] backed by `#407` [`LocalWorkspaceHost`].
//!
//! Uses `#410` hardened authenticated IPC primitives (`classify_operation`, `verify_caller`, full
//! [`StoreRequestBinding`] resolution, `begin_or_reconcile_with_workspace`, and bound cursors).

use super::background_sync::{
    BackgroundSyncEventNotification, BackgroundSyncManager, BackgroundSyncPauseReason,
};
use super::speculative_warmup::{
    compute_lens_files_digest, ForegroundActivityGuard, ScopedWarmupDiagnostics,
    SpeculativeWarmupManager, WarmupTargetKind,
};
use super::events::{
    capture_committed_workspace, enforce_subscription_filter_scope, issue_subscription_response,
    resume_bounded_events, StoreEventStream,
};
use super::legacy::transition_legacy_daemon;
use super::mcp_scope::{
    bind_and_validate_dry_check, bind_and_validate_mcp_caller,
    bind_and_validate_mcp_resource_caller, enforce_check_edit_scope,
    enforce_mcp_resource_scope_on_workspace, enforce_mcp_tool_scope_on_workspace,
    refine_mcp_operation_policy_with_workspace, refine_mcp_resource_policy_with_workspace,
};
use super::operations::{
    classify_service_operation, classify_work_request, operation_records_receipt,
    BackgroundSyncDisableRequest, BackgroundSyncEnrollRequest,
    BackgroundSyncQueueSubmissionRequest, BackgroundSyncStatusRequest,
    BackgroundSyncStatusResponse, BackgroundSyncTriggerRequest, DryCheckRequest,
    LandChangeSetOutcomeResponse, LandChangeSetSubmitRequest, LandSubmitRequest,
    McpToolCallRequest, RegisterStoreResponse, ServiceWorkspaceDiagnostics, SubscribeRequest,
    OP_BACKGROUND_SYNC_DISABLE, OP_BACKGROUND_SYNC_ENROLL, OP_BACKGROUND_SYNC_QUEUE_SUBMISSION,
    OP_BACKGROUND_SYNC_STATUS, OP_BACKGROUND_SYNC_TRIGGER, OP_GOAL_POLICY, OP_LENS_CLOSE,
    OP_LENS_INSPECT, OP_LENS_LAND_CLEAN_RESOLUTION, OP_LENS_LAND_PATCH, OP_LENS_LAND_PREPARE,
    OP_LENS_LAND_RECONCILE, OP_LENS_LAND_SUBMIT, OP_LENS_LAND_SUBMIT_CHANGE_SET, OP_LENS_LIST,
    OP_LENS_OPEN, OP_LENS_REFRESH_AFTER_RESOLVE, OP_LENS_SPAWN, OP_LENS_SWITCH_GOAL,
    OP_LENS_SYNC_WORKTREE, OP_MCP_RPC, OP_MCP_TOOL_CALL, OP_PROPOSAL_BUNDLE, OP_RANGE_DIFF,
    OP_REMOTE_SYNC, OP_REVERT_PREPARE, OP_SUBSCRIPTION_SUBSCRIBE, OP_SUPERPOSITION_INSPECT,
    OP_REVERT_PREVIEW, OP_REVERT_SUBMIT,
    classify_verification_priority,
    OP_WORKSPACE_CHECKOUT, OP_WORKSPACE_CHECK_EDIT, OP_WORKSPACE_CONTEXT, OP_WORKSPACE_DEPS,
    OP_WORKSPACE_DIAGNOSTICS, OP_WORKSPACE_DRY_CHECK, OP_WORKSPACE_FILESYSTEM_MATERIALIZE,
    OP_WORKSPACE_FILESYSTEM_PROBE, OP_WORKSPACE_GOALS, OP_WORKSPACE_INVENTORY,
    OP_WORKSPACE_LOG, OP_WORKSPACE_METRICS, OP_WORKSPACE_PLAN_STATE, OP_WORKSPACE_READINESS,
    OP_WORKSPACE_REMOTES, OP_WORKSPACE_STATUS, OP_WARMUP_DISABLE, OP_WARMUP_ENABLE, OP_WARMUP_NOTIFY_CHANGE,
    OP_WARMUP_STATUS, OP_WARMUP_TRIGGER, WarmupDisableRequest, WarmupEnableRequest,
    WarmupNotifyChangeRequest, WarmupNotifyChangeResponse, WarmupTriggerRequest,
};
use super::parity::{
    execute_checkout, execute_deps, execute_goal_policy, execute_goals_query, execute_inventory,
    execute_lens_close, execute_lens_inspect, execute_lens_list, execute_lens_open,
    execute_lens_refresh_after_resolve, execute_lens_switch_goal, execute_log, execute_metrics,
    execute_plan_state, execute_proposal_bundle, execute_range_diff, execute_remotes,
    execute_revert_prepare, execute_revert_preview, execute_revert_submit,
    execute_superposition_inspect, GoalPolicyRequest, GoalsQueryRequest,
    InventoryRequest, LensCloseRequest, LensInspectRequest, LensOpenRequest,
    LensRefreshAfterResolveRequest, LensSwitchGoalRequest, ProposalBundleRequest,
    RangeDiffRequest, RevertPrepareRequest, RevertPreviewIpcRequest, RevertSubmitRequest,
    SuperpositionInspectRequest, WorkspaceCheckoutRequest,
    WorkspaceDepsRequest, WorkspaceLogRequest, WorkspacePlanStateRequest, WorkspaceRemotesRequest,
};
use crate::server::{
    changes, handle_json_rpc, resources, CallbackRemoteSyncSigner, DaemonLensSpawnRequest,
    DaemonLensSpawnResponse, DaemonRemoteSyncRequest, DaemonRemoteSyncResponse,
    DaemonSyncWorktreeRequest, DaemonSyncWorktreeResponse, DaemonWorkspaceContext,
    LifecycleClock,
};
use crate::service_ipc::{
    compute_payload_digest_sha512, compute_subscription_scope_digest_for_filter,
    AgentAccessRequest, AgentAuthorizer, AuthenticatedRequestContext, BeginMutationDecision,
    BoundServiceRequest, CallerCredential, CanonicalStoreIdentity, DecodedCursorToken,
    DurableReceiptStore, MutationReceipt, MutationReceiptStatus, NonceReplayWindow,
    ReceiptLookupKey, ReconcileReceiptRequest, ReconciliationOutcome, ResumeSubscriptionRequest,
    ResumeSubscriptionResponse, ServerOperationPolicy, ServiceIpcHandler, StoreRequestBinding,
    SubscriptionFilter, VerifiedCallerAuthority, MAX_RESUME_WAIT_TIMEOUT_MS,
};
use crate::workspace::{
    build_next_lens_patch, capture_conflicts_sidecar_snapshot_locked,
    capture_lens_projection_snapshot, compute_node_provenance_from_audit,
    compute_remote_freshness_multi, evaluate_lens_check_edit, human_lens_status,
    prepare_clean_resolution, prepare_dry_check_human_lens, prepare_lens_land,
    reconcile_lens_land_snapshot, refresh_lens_conflicts_sidecar_from_snapshot, register_lens,
    replay_frontier_graph_from_audit_readonly,
    DaemonCleanResolutionRequest, DaemonLandPatchRequest, DaemonLandPrepareRequest,
    DaemonLandReconcileRequest, KetWorkspaceServer, LensCheckEditRequest,
    LensPatchOutcome, LensProjectionSnapshot, LensRegistryEntry, ObservedUpstreamFrontier,
    PreparedCheck, PreparedLensDryCheck, OPERATION_ID_METADATA_KEY,
    enter_verification_subscriber_context, materialize_workspace_file_paths,
    probe_workspace_filesystem_paths, PreparedChangeSetLanding, SharedVerificationConfig,
    SharedVerificationCoordinator, SharedVerificationError, VerificationSubscriberContext,
    WorkspaceFilesystemMaterializeRequest, WorkspaceFilesystemProbeRequest,
    CallerReadinessContext, ReadinessEnvironment, WorkspaceReadinessRequest,
};
use crate::{WorkspaceError, WorkspaceErrorCode, WorkspaceResult};
use ket_core::DEFAULT_EVENT_REPLAY_CAPACITY;
use ket_lang::{MaterializationError, MaterializationErrorKind,
    enter_service_worker_thread, enter_worker_scope, scoped_worker_diagnostics,
    WorkerIsolationScope,
};
use ket_workspace_host::{
    discover_local_store, probe_local_store_fingerprint, CancellationToken, CanonicalStoreId,
    DiscoveryResolution, DiscoveryTrigger, HostError, LeaseKind, LeasedStore, LocalOpenOptions,
    LocalWorkspaceHost, LocalWorkspaceRuntime, RevocationCleanupReport, StoreHealthStatus,
    SweepReport, WorkClass, WorkPermit, WorkRequest,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Event-driven per-store wakeup primitive shared between mutators/revocations and blocked
/// `POST /v1/subscriptions/resume` waiters (`#521`).
#[derive(Debug, Default)]
struct StoreWakeSignal {
    generation: Mutex<u64>,
    cv: Condvar,
}

impl StoreWakeSignal {
    fn current_generation(&self) -> u64 {
        *self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn notify_change(&self) {
        let mut guard = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.wrapping_add(1);
        self.cv.notify_all();
    }

    fn wake_cancelled(&self) {
        let _guard = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.cv.notify_all();
    }

    fn wait_until(
        &self,
        observed_gen: u64,
        deadline: Instant,
        cancel: &crate::workspace::SubscriberCancelSignal,
    ) -> bool {
        let mut guard = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *guard == observed_gen && !cancel.is_cancelled() {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, wait_res) = self
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() {
                return cancel.is_cancelled();
            }
        }
        cancel.is_cancelled()
    }
}

/// Optional test/fault-injection hook invoked after `BeginMutationDecision::Admitted` and
/// before executing a workspace mutation (for crash/drain/reconciliation testing).
pub type PreMutationHook = Arc<dyn Fn(&str, &str) -> WorkspaceResult<()> + Send + Sync>;

/// Multi-repository `#408` handler integrating `#407` [`LocalWorkspaceHost`] with `#410`
/// [`ServiceIpcHandler`].
pub struct UserServiceHandler {
    host: Arc<LocalWorkspaceHost>,
    open_options: LocalOpenOptions,
    clock: Arc<dyn LifecycleClock>,
    event_replay_capacity: usize,
    auto_stop_legacy_daemons: bool,
    store_streams: Mutex<HashMap<String, StoreEventStream>>,
    store_waiters: Mutex<HashMap<String, Arc<StoreWakeSignal>>>,
    cursor_mac_key: Mutex<Option<[u8; 32]>>,
    pre_mutation_hook: Mutex<Option<PreMutationHook>>,
    background_sync: Mutex<Option<Arc<BackgroundSyncManager>>>,
    speculative_warmup: Mutex<Option<Arc<SpeculativeWarmupManager>>>,
    verification_coordinator: Mutex<Arc<SharedVerificationCoordinator>>,
}

impl std::fmt::Debug for UserServiceHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserServiceHandler")
            .field("registered_stores", &self.host.registered_count())
            .field("resident_stores", &self.host.resident_count())
            .finish_non_exhaustive()
    }
}

impl UserServiceHandler {
    /// Create a new multi-repository service handler backed by `host`.
    pub fn new(
        host: Arc<LocalWorkspaceHost>,
        open_options: LocalOpenOptions,
        clock: Arc<dyn LifecycleClock>,
        event_replay_capacity: usize,
        auto_stop_legacy_daemons: bool,
    ) -> Self {
        Self {
            host,
            open_options,
            clock,
            event_replay_capacity: event_replay_capacity.max(1),
            auto_stop_legacy_daemons,
            store_streams: Mutex::new(HashMap::new()),
            store_waiters: Mutex::new(HashMap::new()),
            cursor_mac_key: Mutex::new(None),
            pre_mutation_hook: Mutex::new(None),
            background_sync: Mutex::new(None),
            speculative_warmup: Mutex::new(None),
            verification_coordinator: Mutex::new(SharedVerificationCoordinator::start(
                SharedVerificationConfig::default(),
                "uninitialized",
                0,
            )),
        }
    }

    /// Bind the per-user service's [`BackgroundSyncManager`] once initialized.
    pub fn set_background_sync(&self, manager: Arc<BackgroundSyncManager>) {
        *self
            .background_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(manager);
    }

    /// Bind the per-user service's [`SpeculativeWarmupManager`] once initialized (`#414`).
    pub fn set_speculative_warmup(&self, manager: Arc<SpeculativeWarmupManager>) {
        *self
            .speculative_warmup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(manager);
    }

    fn speculative_warmup_manager(&self) -> WorkspaceResult<Arc<SpeculativeWarmupManager>> {
        self.speculative_warmup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                WorkspaceError::service_unavailable(
                    "Speculative warmup manager is not initialized",
                )
            })
    }

    fn optional_speculative_warmup(&self) -> Option<Arc<SpeculativeWarmupManager>> {
        self.speculative_warmup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn enter_foreground_activity(&self) -> Option<ForegroundActivityGuard> {
        self.optional_speculative_warmup()
            .map(|mgr| mgr.enter_foreground_activity())
    }

    fn background_sync_manager(&self) -> WorkspaceResult<Arc<BackgroundSyncManager>> {
        self.background_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                WorkspaceError::service_unavailable(
                    "Background synchronization manager is not initialized",
                )
            })
    }

    fn observed_upstreams_for_store(
        &self,
        store: &CanonicalStoreIdentity,
    ) -> Vec<ObservedUpstreamFrontier> {
        self.background_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or_else(Vec::new, |mgr| mgr.observed_upstreams_for_store(store))
    }

    fn background_sync_offline(&self) -> Option<bool> {
        self.background_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|mgr| mgr.is_offline())
    }

    /// Publish a background synchronization semantic event (`sync.*`) into the store's durable
    /// `#415` event journal and live MCP [`crate::server::EventHub`].
    pub(crate) fn publish_background_sync_event(
        &self,
        notification: BackgroundSyncEventNotification,
    ) {
        let store_key =
            CanonicalStoreId::local(notification.store.canonical_store_root.clone()).as_key();
        let mut streams = self
            .store_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !streams.contains_key(&store_key) {
            let Ok(loaded) = StoreEventStream::open_or_load(
                &notification.store.canonical_store_root,
                &notification.store.workspace_id,
                self.event_replay_capacity,
            ) else {
                return;
            };
            streams.insert(store_key.clone(), loaded);
        }
        if let Some(stream) = streams.get_mut(&store_key) {
            let appended = stream
                .append_external_sync_event(
                    notification.event_type,
                    notification.category,
                    notification.frontier,
                    notification.merkle_root,
                    notification.payload,
                    self.clock.as_ref(),
                )
                .is_ok();
            drop(streams);
            if appended {
                self.notify_store_event(&store_key);
            }
        }
    }

    fn store_wake_signal(&self, store_key: &str) -> Arc<StoreWakeSignal> {
        let mut waiters = self
            .store_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            waiters
                .entry(store_key.to_owned())
                .or_insert_with(|| Arc::new(StoreWakeSignal::default())),
        )
    }

    fn notify_store_event(&self, store_key: &str) {
        let signal = self
            .store_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(store_key)
            .cloned();
        if let Some(sig) = signal {
            sig.notify_change();
        }
    }

    fn notify_all_store_events(&self) {
        let signals: Vec<Arc<StoreWakeSignal>> = self
            .store_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for sig in signals {
            sig.notify_change();
        }
    }

    /// Synchronize committed workspace transitions into the store's `#415` event stream after a
    /// verified background remote pull updates the local `.ket` store.
    pub(crate) fn sync_store_events_from_background_pull(
        &self,
        store: &CanonicalStoreIdentity,
        ws: &mut KetWorkspaceServer,
    ) {
        let _ = self.sync_store_events_from_workspace(store, ws);
        if let Some(warmup) = self.optional_speculative_warmup() {
            warmup.notify_semantic_change(store, &[]);
        }
    }

    /// Borrow the underlying `#407` [`LocalWorkspaceHost`].
    pub const fn host(&self) -> &Arc<LocalWorkspaceHost> {
        &self.host
    }

    /// Bind the service-scoped [`SharedVerificationCoordinator`] once the service epoch starts.
    pub fn set_verification_coordinator(&self, coordinator: Arc<SharedVerificationCoordinator>) {
        *self
            .verification_coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = coordinator;
    }

    /// Clone the active [`SharedVerificationCoordinator`] handle.
    pub fn verification_coordinator(&self) -> Arc<SharedVerificationCoordinator> {
        Arc::clone(
            &self
                .verification_coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Bind the service instance's cursor HMAC key once [`crate::service_ipc::ServiceIpcServer`] starts.
    pub fn set_cursor_mac_key(&self, key: [u8; 32]) {
        *self
            .cursor_mac_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
    }

    /// Install an optional fault-injection hook invoked before mutating operations (for testing).
    pub fn set_pre_mutation_hook(&self, hook: Option<PreMutationHook>) {
        *self
            .pre_mutation_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    /// Run an event-driven idle/pressure sweep, retiring expired idle workers and pruning
    /// event replay buffers for any unloaded stores so cold repositories retain zero in-memory
    /// streams, caches, or worker processes.
    pub fn sweep_idle(&self) -> SweepReport {
        let mut report = self.host.sweep_idle();
        let expired_workers = ket_lang::retire_expired_idle_workers();
        report.retired_workers = report.retired_workers.saturating_add(expired_workers);
        if !report.unloaded_stores.is_empty() {
            let mut streams = self
                .store_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for key in &report.unloaded_stores {
                streams.remove(key);
            }
            drop(streams);
            let mut waiters = self
                .store_waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for key in &report.unloaded_stores {
                if let Some(sig) = waiters.get(key) {
                    sig.notify_change();
                }
                if waiters
                    .get(key)
                    .is_some_and(|sig| Arc::strong_count(sig) == 1)
                {
                    waiters.remove(key);
                }
            }
        }
        if let Some(warmup) = self.optional_speculative_warmup() {
            let _ = warmup.check_pressure();
        }
        report
    }

    /// Purge queued reservations, scoped caches, warm verifiers, and external workers for a
    /// revoked actor on `store`.
    pub fn revoke_actor_on_store(
        &self,
        store: &CanonicalStoreIdentity,
        actor_id: &str,
        trust_boundary_id: Option<&str>,
    ) -> RevocationCleanupReport {
        let store_id = CanonicalStoreId::local(store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        if let Some(warmup) = self.optional_speculative_warmup() {
            warmup.revoke_actor(store, actor_id);
        }
        let _ = self
            .verification_coordinator()
            .revoke_actor(&store_key, actor_id, trust_boundary_id);
        let report = self.host.revoke_actor(&store_id, actor_id, trust_boundary_id);
        self.notify_store_event(&store_key);
        report
    }

    /// Clear all per-store replay streams (called during shutdown).
    pub fn clear_streams(&self) {
        self.store_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.notify_all_store_events();
        self.store_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Lazily discover and register a local repository in Cold state without opening graphs,
    /// spawning workers, warming caches, or opting into remote observation.
    pub fn register_local_path(
        &self,
        path: &Path,
        trigger: DiscoveryTrigger,
    ) -> WorkspaceResult<(DiscoveryResolution, RegisterStoreResponse)> {
        let resolution = self
            .host
            .discover_and_register_local(path, trigger)
            .map_err(HostError::into_workspace_error)?;
        let was_resident = self.host.is_resident(&resolution.store_id);
        let workspace_id = if let Some(ws_id) = resolution.workspace_id.clone() {
            ws_id
        } else {
            let ws = KetWorkspaceServer::open_hosted_for_review(
                &resolution.store_root,
                None,
                self.open_options.profile,
            )
            .map_err(WorkspaceError::from_legacy_message)?;
            let ws_id = ws.workspace_id();
            drop(ws);
            let _ = self.host.register_store(
                resolution.store_id.clone(),
                Some(ws_id.clone()),
                trigger,
            );
            ws_id
        };
        let identity = CanonicalStoreIdentity::resolve(&resolution.store_root, &workspace_id)?;
        let response = RegisterStoreResponse {
            identity,
            resolved_from_alias: resolution.resolved_from_alias,
            was_resident,
        };
        Ok((resolution, response))
    }

    /// Resolve a full [`StoreRequestBinding`] lazily without scanning the filesystem.
    ///
    /// When `binding.store_root` is supplied, walks strictly upward from `store_root`, checks
    /// store health, registers the canonical store in Cold state if absent (never opening or
    /// warming it here), and verifies `(workspace_id, canonical_store_root, store_fingerprint)`
    /// match. This disambiguates distinct local clones sharing one genesis `workspace_id`.
    /// When `store_root` is omitted, looks up `workspace_id` in the disposable registry and
    /// verifies the backing store is still available and unreplaced.
    pub fn resolve_store_binding(
        &self,
        binding: &StoreRequestBinding,
    ) -> WorkspaceResult<CanonicalStoreIdentity> {
        if let Some(ref raw_root) = binding.store_root {
            let resolution =
                discover_local_store(raw_root).map_err(HostError::into_workspace_error)?;
            let _ = self
                .host
                .reconcile_store_health(&resolution.store_id)
                .map_err(HostError::into_workspace_error)?;
            let (_, registered) =
                self.register_local_path(&resolution.store_root, DiscoveryTrigger::FirstAccess)?;
            registered.identity.verify_binding(binding)?;
            return Ok(registered.identity);
        }
        self.resolve_store_by_workspace_id(&binding.workspace_id)
    }

    fn resolve_store_by_workspace_id(
        &self,
        workspace_id: &str,
    ) -> WorkspaceResult<CanonicalStoreIdentity> {
        let store_id = self
            .host
            .resolve_workspace_id(workspace_id)
            .map_err(HostError::into_workspace_error)?
            .ok_or_else(|| {
                WorkspaceError::missing_dependency(format!(
                    "Workspace '{workspace_id}' is not registered in the per-user service"
                ))
                .with_next_step(
                    "Include canonical storeRoot on first access or register the repository on clone.",
                )
                .with_details(json!({
                    "kind": "store_not_registered",
                    "workspaceId": workspace_id,
                }))
            })?;
        let health = self
            .host
            .reconcile_store_health(&store_id)
            .map_err(HostError::into_workspace_error)?;
        match health {
            StoreHealthStatus::Unavailable { .. } => {
                return Err(WorkspaceError::missing_dependency(format!(
                    "Backing repository for workspace '{workspace_id}' is unavailable (moved, deleted, or disconnected volume)"
                ))
                .with_details(json!({
                    "kind": "store_unavailable",
                    "workspaceId": workspace_id,
                })));
            }
            StoreHealthStatus::Replaced {
                new_workspace_id, ..
            } => {
                if new_workspace_id.as_deref() != Some(workspace_id) {
                    return Err(WorkspaceError::integrity_error(format!(
                        "Repository at canonical path was replaced (expected '{workspace_id}', observed {new_workspace_id:?})"
                    ))
                    .with_details(json!({
                        "kind": "store_identity_replaced",
                        "expectedWorkspaceId": workspace_id,
                        "observedWorkspaceId": new_workspace_id,
                    })));
                }
            }
            StoreHealthStatus::Healthy | StoreHealthStatus::Hosted => {}
        }
        let root = store_id.local_root().ok_or_else(|| {
            WorkspaceError::invalid_invocation(format!(
                "Expected local store for '{workspace_id}', got {store_id}"
            ))
        })?;
        let fp = probe_local_store_fingerprint(root);
        if !fp.is_available() {
            return Err(WorkspaceError::missing_dependency(format!(
                "Backing .ket store at {} is unavailable",
                root.display()
            )));
        }
        if let Some(ref on_disk_ws) = fp.workspace_id {
            if on_disk_ws != workspace_id {
                return Err(WorkspaceError::integrity_error(format!(
                    "Store at {} has workspaceId '{on_disk_ws}', expected '{workspace_id}'",
                    root.display()
                )));
            }
        }
        CanonicalStoreIdentity::resolve(root, workspace_id)
    }

    fn acquire_store_lease(
        &self,
        store: &CanonicalStoreIdentity,
        lease_kind: LeaseKind,
        owner_tag: &str,
        ensure_no_legacy_writer: bool,
    ) -> WorkspaceResult<LeasedStore<LocalWorkspaceRuntime>> {
        if ensure_no_legacy_writer {
            let _ = transition_legacy_daemon(
                &store.canonical_store_root,
                self.auto_stop_legacy_daemons,
                None,
            )?;
        }
        let store_id = CanonicalStoreId::local(store.canonical_store_root.clone());
        let leased = self
            .host
            .acquire_lease(&store_id, &self.open_options, lease_kind, owner_tag)
            .map_err(HostError::into_workspace_error)?;
        if leased.runtime().workspace_id() != store.workspace_id {
            return Err(WorkspaceError::integrity_error(format!(
                "Activated store workspaceId '{}' does not match bound '{}'",
                leased.runtime().workspace_id(),
                store.workspace_id
            )));
        }
        Ok(leased)
    }

    fn ensure_baseline_snapshot(
        &self,
        store: &CanonicalStoreIdentity,
        ws: &mut KetWorkspaceServer,
    ) -> WorkspaceResult<()> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let needs_baseline = {
            let mut streams = self
                .store_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !streams.contains_key(&store_key) {
                let loaded = StoreEventStream::open_or_load(
                    &store.canonical_store_root,
                    &store.workspace_id,
                    self.event_replay_capacity,
                )?;
                streams.insert(store_key.clone(), loaded);
            }
            streams
                .get(&store_key)
                .is_none_or(|s| !s.has_baseline_snapshot())
        };
        if needs_baseline {
            let _ = self.sync_store_events_from_workspace(store, ws)?;
        }
        Ok(())
    }

    fn sync_store_events_from_workspace(
        &self,
        store: &CanonicalStoreIdentity,
        ws: &mut KetWorkspaceServer,
    ) -> WorkspaceResult<(String, u64, u64, String)> {
        let capture = capture_committed_workspace(ws)?;
        let frontier = capture.snapshot.frontier.clone();
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (emitted, window) = {
            let mut streams = self
                .store_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !streams.contains_key(&store_key) {
                let loaded = StoreEventStream::open_or_load(
                    &store.canonical_store_root,
                    &store.workspace_id,
                    self.event_replay_capacity,
                )?;
                streams.insert(store_key.clone(), loaded);
            }
            let stream = streams.get_mut(&store_key).ok_or_else(|| {
                WorkspaceError::general("Store event stream missing after initialization")
            })?;
            let emitted = stream.sync_committed_state(capture, self.clock.as_ref())?;
            (emitted, stream.cursor_window())
        };
        if emitted > 0 {
            self.notify_store_event(&store_key);
        }
        let (epoch, earliest, latest) = window;
        Ok((epoch, earliest, latest, frontier))
    }

    fn execute_resource_rpc_with_stream(
        &self,
        store: &CanonicalStoreIdentity,
        ws: &mut KetWorkspaceServer,
        rpc_req: &Value,
    ) -> WorkspaceResult<Value> {
        let capture = capture_committed_workspace(ws)?;
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (emitted, out) = {
            let mut streams = self
                .store_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !streams.contains_key(&store_key) {
                let loaded = StoreEventStream::open_or_load(
                    &store.canonical_store_root,
                    &store.workspace_id,
                    self.event_replay_capacity,
                )?;
                streams.insert(store_key.clone(), loaded);
            }
            let stream = streams.get_mut(&store_key).ok_or_else(|| {
                WorkspaceError::general("Store event stream missing after initialization")
            })?;
            let emitted = stream.sync_committed_state(capture, self.clock.as_ref())?;
            let snapshot = stream.last_snapshot().ok_or_else(|| {
                WorkspaceError::general("Store event snapshot missing after sync")
            })?;
            let mut subs = resources::Subscriptions::new();
            let out = resources::rpc(snapshot, Some(stream.event_hub()), rpc_req, &mut subs);
            (emitted, out)
        };
        if emitted > 0 {
            self.notify_store_event(&store_key);
        }
        Ok(out)
    }

    fn execute_changes_with_stream(
        &self,
        store: &CanonicalStoreIdentity,
        ws: &mut KetWorkspaceServer,
        args: &Value,
    ) -> WorkspaceResult<Value> {
        let capture = capture_committed_workspace(ws)?;
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let (emitted, out) = {
            let mut streams = self
                .store_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !streams.contains_key(&store_key) {
                let loaded = StoreEventStream::open_or_load(
                    &store.canonical_store_root,
                    &store.workspace_id,
                    self.event_replay_capacity,
                )?;
                streams.insert(store_key.clone(), loaded);
            }
            let stream = streams.get_mut(&store_key).ok_or_else(|| {
                WorkspaceError::general("Store event stream missing after initialization")
            })?;
            let emitted = stream.sync_committed_state(capture, self.clock.as_ref())?;
            let snapshot = stream.last_snapshot().ok_or_else(|| {
                WorkspaceError::general("Store event snapshot missing after sync")
            })?;
            let out = changes::execute_changes(snapshot, stream.event_hub(), args)
                .map_err(WorkspaceError::from_legacy_message)?;
            (emitted, out)
        };
        if emitted > 0 {
            self.notify_store_event(&store_key);
        }
        Ok(out)
    }

    fn receipt_store(store: &CanonicalStoreIdentity) -> DurableReceiptStore {
        DurableReceiptStore::new(
            store
                .canonical_store_root
                .join(".ket")
                .join("service-receipts"),
        )
    }

    fn revalidate_caller_live(
        &self,
        ctx: &AuthenticatedRequestContext,
        leased: &LeasedStore<LocalWorkspaceRuntime>,
        trust_boundary_digest: &str,
    ) -> WorkspaceResult<()> {
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        let recheck = leased
            .runtime()
            .with_workspace(|ws| {
                let _lock = ws.lock_current()?;
                Ok(AgentAuthorizer::revalidate_verified_caller(
                    ws,
                    &ctx.store,
                    &ctx.verified_caller,
                    &ctx.operation_policy,
                    self.clock.as_ref(),
                ))
            })
            .map_err(WorkspaceError::from_legacy_message)?;
        if let Err(err) = recheck {
            let _ = self.verification_coordinator().revoke_actor(
                &store_key,
                ctx.verified_caller.actor_id(),
                Some(trust_boundary_digest),
            );
            let _ = self.host.revoke_actor(
                &store_id,
                ctx.verified_caller.actor_id(),
                Some(trust_boundary_digest),
            );
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_verification_subscriber_context(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
        leased: &LeasedStore<LocalWorkspaceRuntime>,
        worker_scope: &WorkerIsolationScope,
        pre_acquired_permit: Arc<Mutex<Option<WorkPermit>>>,
        estimated_bytes: u64,
    ) -> VerificationSubscriberContext {
        let coordinator = self.verification_coordinator();
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        let priority = classify_verification_priority(&request.operation, &request.payload);

        let host_for_auth = Arc::clone(&self.host);
        let coord_for_auth = Arc::clone(&coordinator);
        let clock_for_auth = Arc::clone(&self.clock);
        let open_opts_for_auth = self.open_options.clone();
        let store_for_auth = ctx.store.clone();
        let store_id_for_auth = store_id.clone();
        let store_key_for_auth = store_key.clone();
        let verified_for_auth = ctx.verified_caller.clone();
        let op_policy_for_auth = ctx.operation_policy.clone();
        let trust_for_auth = worker_scope.trust_boundary_digest.clone();
        let delivery_authorizer: crate::workspace::DeliveryAuthorizerFn = Arc::new(move || {
            let auth_lease = host_for_auth
                .acquire_lease(
                    &store_id_for_auth,
                    &open_opts_for_auth,
                    LeaseKind::ReadSession,
                    "verify-delivery-auth",
                )
                .map_err(|e| SharedVerificationError::PermissionDenied(e.to_string()))?;
            let recheck = auth_lease
                .runtime()
                .with_workspace(|ws| {
                    let _lock = ws.lock_current()?;
                    Ok(AgentAuthorizer::revalidate_verified_caller(
                        ws,
                        &store_for_auth,
                        &verified_for_auth,
                        &op_policy_for_auth,
                        clock_for_auth.as_ref(),
                    ))
                })
                .map_err(SharedVerificationError::PermissionDenied)?;
            if let Err(err) = recheck {
                let _ = coord_for_auth.revoke_actor(
                    &store_key_for_auth,
                    verified_for_auth.actor_id(),
                    Some(&trust_for_auth),
                );
                let _ = host_for_auth.revoke_actor(
                    &store_id_for_auth,
                    verified_for_auth.actor_id(),
                    Some(&trust_for_auth),
                );
                return Err(SharedVerificationError::PermissionDenied(
                    err.message().to_owned(),
                ));
            }
            Ok(())
        });

        let host_for_res = Arc::clone(&self.host);
        let open_opts_for_res = self.open_options.clone();
        let store_id_for_res = store_id;
        let store_key_for_res = store_key.clone();
        let actor_for_res = ctx.verified_caller.actor_id().to_owned();
        let trust_for_res = worker_scope.trust_boundary_digest.clone();
        let op_label_for_res = request.operation.clone();
        let _ = leased;
        let resource_acquirer: crate::workspace::JobResourceAcquirerFn =
            Arc::new(move |job_cancel| {
                let permit = {
                    let taken = pre_acquired_permit
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some(p) = taken {
                        p
                    } else {
                        let sched_cancel = CancellationToken::new();
                        let sched_cancel_cb = sched_cancel.clone();
                        job_cancel.register_listener(Arc::new(move || {
                            sched_cancel_cb.cancel();
                        }));
                        host_for_res
                            .acquire_work_permit(
                                WorkRequest {
                                    store_key: store_key_for_res.clone(),
                                    actor_id: actor_for_res.clone(),
                                    trust_boundary_id: trust_for_res.clone(),
                                    work_class: WorkClass::ExpensiveVerify,
                                    estimated_bytes,
                                    operation_label: op_label_for_res.clone(),
                                },
                                Some(&sched_cancel),
                                Some(&store_id_for_res),
                            )
                            .map_err(|e| match e {
                                HostError::Cancelled { .. } => {
                                    SharedVerificationError::Cancelled(e.to_string())
                                }
                                HostError::ShuttingDown => SharedVerificationError::Interrupted(
                                    "Service shutting down".to_owned(),
                                ),
                                other => {
                                    let ws_err = other.into_workspace_error();
                                    match ws_err.code {
                                        WorkspaceErrorCode::PermissionDenied => {
                                            SharedVerificationError::PermissionDenied(
                                                ws_err.message().to_owned(),
                                            )
                                        }
                                        WorkspaceErrorCode::ResourceLimit => {
                                            SharedVerificationError::ResourceLimit(
                                                ws_err.message().to_owned(),
                                            )
                                        }
                                        WorkspaceErrorCode::ServiceUnavailable => {
                                            SharedVerificationError::Interrupted(
                                                ws_err.message().to_owned(),
                                            )
                                        }
                                        _ => SharedVerificationError::WorkerFailed(
                                            ws_err.message().to_owned(),
                                        ),
                                    }
                                }
                            })?
                    }
                };
                let job_lease = host_for_res
                    .acquire_lease(
                        &store_id_for_res,
                        &open_opts_for_res,
                        LeaseKind::VerificationJob,
                        "shared-verify-worker",
                    )
                    .map_err(|e| match e {
                        HostError::ShuttingDown => SharedVerificationError::Interrupted(
                            "Service shutting down".to_owned(),
                        ),
                        other => SharedVerificationError::WorkerFailed(other.to_string()),
                    })?;
                Ok(Box::new((permit, job_lease)))
            });

        VerificationSubscriberContext {
            coordinator,
            store_key,
            workspace_id: ctx.store.workspace_id.clone(),
            actor_id: ctx.verified_caller.actor_id().to_owned(),
            worker_scope: worker_scope.clone(),
            priority,
            cancel: ctx.cancel.clone(),
            delivery_authorizer,
            resource_acquirer: Some(resource_acquirer),
            terminal_error: Arc::new(Mutex::new(None)),
        }
    }

    /// Execute an operation while releasing BOTH `.ket/lock` and `LocalWorkspaceRuntime`'s
    /// workspace mutex before slow verification, lens projection, or dependency sync runs.
    #[allow(clippy::too_many_arguments)]
    fn execute_operation_detached(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
        leased: &LeasedStore<LocalWorkspaceRuntime>,
        worker_scope: &WorkerIsolationScope,
        pre_acquired_permit: &Arc<Mutex<Option<WorkPermit>>>,
        estimated_bytes: u64,
    ) -> WorkspaceResult<(Value, Option<MutationReceiptStatus>, Option<Value>)> {
        const MAX_DRY_CHECK_INVALIDATION_RETRIES: usize = 3;
        let verified_actor = ctx.verified_caller.actor_id();
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        match request.operation.as_str() {
            OP_WORKSPACE_DRY_CHECK => {
                let mut req: DryCheckRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid dry_check request: {e}"))
                    })?;
                bind_and_validate_dry_check(&ctx.verified_caller, &mut req)?;
                let against_frontier = req.against_frontier;
                let diag_opts = req.diagnostic_options;
                let (lens_dir, options) = req.into_options();
                for attempt in 0..MAX_DRY_CHECK_INVALIDATION_RETRIES {
                    self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;
                    let (prepared, policy_state_before) = leased
                        .runtime()
                        .with_workspace(|ws| {
                            let prepared = prepare_dry_check_human_lens(&lens_dir, ws, &options)?;
                            let fp = if against_frontier {
                                ws.verification_policy_state_fingerprint()
                            } else {
                                ws.verification_policy_only_fingerprint()
                            };
                            Ok((prepared, fp))
                        })
                        .map_err(WorkspaceError::from_legacy_message)?;
                    let report = match prepared {
                        PreparedLensDryCheck::Immediate(report) => *report,
                        PreparedLensDryCheck::NeedsVerification(job) => {
                            let sub_ctx = self.build_verification_subscriber_context(
                                ctx,
                                request,
                                leased,
                                worker_scope,
                                Arc::clone(pre_acquired_permit),
                                estimated_bytes,
                            );
                            let report_res = {
                                let _sub_guard =
                                    enter_verification_subscriber_context(sub_ctx.clone());
                                job.with_cancel(ctx.cancel.flag()).execute()
                            };
                            if let Some(coord_err) = sub_ctx.take_error() {
                                if matches!(coord_err, SharedVerificationError::Invalidated(_))
                                    && attempt + 1 < MAX_DRY_CHECK_INVALIDATION_RETRIES
                                {
                                    continue;
                                }
                                return Err(map_shared_verification_error(coord_err));
                            }
                            let report = report_res.map_err(WorkspaceError::from_legacy_message)?;
                            self.revalidate_caller_live(
                                ctx,
                                leased,
                                &worker_scope.trust_boundary_digest,
                            )?;
                            let policy_state_after = leased
                                .runtime()
                                .with_workspace(|ws| {
                                    let _lock = ws.lock_current()?;
                                    Ok(if against_frontier {
                                        ws.verification_policy_state_fingerprint()
                                    } else {
                                        ws.verification_policy_only_fingerprint()
                                    })
                                })
                                .map_err(WorkspaceError::from_legacy_message)?;
                            if policy_state_after != policy_state_before {
                                let _ = self
                                    .verification_coordinator()
                                    .invalidate_store(&store_key, "workspace_state_changed");
                                if attempt + 1 < MAX_DRY_CHECK_INVALIDATION_RETRIES {
                                    continue;
                                }
                                return Err(WorkspaceError::stale_state(
                                    "Workspace frontier or verification policy changed during check; retry ket check",
                                ));
                            }
                            report
                        }
                    };
                    if let Some(warmup) = self.optional_speculative_warmup() {
                        let canonical_lens = std::fs::canonicalize(&lens_dir)
                            .unwrap_or_else(|_| lens_dir.clone());
                        let files_digest = compute_lens_files_digest(&canonical_lens);
                        let reused_evidence =
                            report.verification.timings.evidence.checks_reused > 0;
                        let _ = warmup.record_interactive_check(
                            &ctx.store,
                            &WarmupTargetKind::Lens {
                                lens_dir: canonical_lens,
                            },
                            &worker_scope.trust_boundary_digest,
                            &report.frontier,
                            &policy_state_before,
                            files_digest.as_deref(),
                            None,
                            against_frontier,
                            options.fresh,
                            reused_evidence,
                        );
                    }
                    let mut val = serde_json::to_value(report).map_err(|e| {
                        WorkspaceError::general(format!("Encode dry_check report: {e}"))
                    })?;
                    if !diag_opts.is_disabled() {
                        let svc_diag = self.collect_scoped_service_diag_value(
                            &store_id,
                            &store_key,
                            &worker_scope.trust_boundary_digest,
                            diag_opts,
                        );
                        let redaction = leased
                            .runtime()
                            .with_workspace(|ws| Ok(ws.redaction_snapshot()))
                            .unwrap_or_default();
                        crate::workspace::enrich_value_with_service_diagnostics(
                            &mut val,
                            diag_opts,
                            "per_user_service",
                            svc_diag.as_ref(),
                            &redaction,
                        );
                    }
                    return Ok((val, None, None));
                }
                Err(WorkspaceError::stale_state(
                    "Workspace state changed repeatedly during dry_check; retry",
                ))
            }
            OP_LENS_SYNC_WORKTREE => {
                let req: DaemonSyncWorktreeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid sync worktree request: {e}"
                        ))
                    })?;
                let expected_revision = req.expected_revision.clone();
                let refresh_conflicts = req.refresh_conflicts;
                let (snapshot, remote_freshness, conflicts_snap) = leased
                    .runtime()
                    .with_workspace(|ws| {
                        ws.with_snapshot(|ws| {
                            let snapshot = LensProjectionSnapshot::capture_locked(ws)?;
                            if let Some(ref expected) = expected_revision {
                                if expected != &snapshot.revision {
                                    return Err(
                                        "Workspace advanced during sync. Retry ket sync.".into(),
                                    );
                                }
                            }
                            let observed = self.observed_upstreams_for_store(&ctx.store);
                            let remote_freshness = compute_remote_freshness_multi(ws, &observed).ok();
                            let conflicts_snap = if refresh_conflicts {
                                Some(capture_conflicts_sidecar_snapshot_locked(ws)?)
                            } else {
                                None
                            };
                            Ok((snapshot, remote_freshness, conflicts_snap))
                        })
                    })
                    .map_err(WorkspaceError::from_legacy_message)?;
                if req.ensure_in_place {
                    snapshot
                        .ensure_in_place_lens(&req.work_dir)
                        .map_err(WorkspaceError::from_legacy_message)?;
                }
                let should_sync = if req.only_if_behind {
                    human_lens_status(&req.work_dir)
                        .map_err(WorkspaceError::from_legacy_message)?
                        .0
                        != snapshot.frontier
                } else {
                    true
                };
                let (updated, preserved, materialization) = if should_sync {
                    let opts = ket_workspace::LensMaterializeOptions::from_env()
                        .with_policy(req.filesystem_policy);
                    let (u, p, s) = snapshot
                        .sync_human_lens_with_options(&req.work_dir, &opts)
                        .map_err(WorkspaceError::from_legacy_message)?;
                    (u, p, Some(s))
                } else {
                    (Vec::new(), Vec::new(), None)
                };
                if let Some(ref cs) = conflicts_snap {
                    let _ = refresh_lens_conflicts_sidecar_from_snapshot(cs, &req.work_dir);
                }
                let resp = DaemonSyncWorktreeResponse {
                    frontier: snapshot.frontier,
                    revision: snapshot.revision,
                    synced: should_sync,
                    updated,
                    preserved,
                    remote_freshness,
                    materialization,
                };
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode sync worktree: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_SPAWN => {
                let req: DaemonLensSpawnRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid spawn lens request: {e}"
                        ))
                    })?;
                let work_dir = req.work_dir.clone();
                let binding = req.binding.clone();
                let mode = req.materialization_mode.clone();
                let fs_policy = req.filesystem_policy;
                let (cert_actor_id, snapshot) = leased
                    .runtime()
                    .with_workspace(|ws| {
                        let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                        let cert = ws.register_signed_cert(
                            &req.issuer_public_key,
                            req.issuer_cert.as_ref(),
                            &req.subject_public_key,
                            &req.cert,
                            req.ttl,
                        )?;
                        let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                        let snapshot = ws.with_snapshot(|ws| {
                            LensProjectionSnapshot::capture_for_actor_id_locked(
                                ws,
                                &cert.actor_id,
                                None,
                            )
                        })?;
                        Ok((cert.actor_id, snapshot))
                    })
                    .map_err(WorkspaceError::from_legacy_message)?;
                let opts = ket_workspace::LensMaterializeOptions::from_env().with_policy(fs_policy);
                let (manifest, summary) = snapshot
                    .materialize_lens_with_options(&work_dir, Some(binding), &mode, &opts)
                    .map_err(WorkspaceError::from_legacy_message)?;
                let resp = DaemonLensSpawnResponse {
                    base_frontier: manifest.base_frontier,
                    files: manifest.file_hashes.len(),
                    revision: snapshot.revision,
                    materialization: Some(summary),
                };
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode spawn lens: {e}")))?;
                let status = MutationReceiptStatus::Committed {
                    patch_id: None,
                    frontier: snapshot.frontier.clone(),
                    log_index: None,
                    patch_digest_sha512: None,
                };
                let event = json!({
                    "operation": OP_LENS_SPAWN,
                    "frontier": snapshot.frontier,
                    "actorId": cert_actor_id,
                });
                Ok((val, Some(status), Some(event)))
            }
            OP_LENS_OPEN => {
                let req: LensOpenRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid lens.open request: {e}"
                        ))
                    })?;
                let snapshot = leased
                    .runtime()
                    .with_workspace(|ws| capture_lens_projection_snapshot(ws, None, ""))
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
                Ok((
                    json!({
                        "ok": true,
                        "path": req.work_dir,
                        "files": manifest.file_hashes.len(),
                        "baseFrontier": manifest.base_frontier,
                        "materialization": summary,
                    }),
                    None,
                    None,
                ))
            }
            OP_WORKSPACE_FILESYSTEM_PROBE => {
                let req: WorkspaceFilesystemProbeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.filesystem.probe request: {e}"
                        ))
                    })?;
                let (source_dir, store_root) = leased
                    .runtime()
                    .with_workspace(|ws| Ok((ws.source_dir.clone(), ws.store_root.clone())))
                    .map_err(WorkspaceError::from_legacy_message)?;
                let report = probe_workspace_filesystem_paths(&source_dir, &store_root, &req)
                    .map_err(|e| map_materialization_err(&e))?;
                let val = serde_json::to_value(report).map_err(|e| {
                    WorkspaceError::general(format!("Encode filesystem capability report: {e}"))
                })?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_READINESS => {
                let req: WorkspaceReadinessRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.readiness request: {e}"
                        ))
                    })?;
                if let Some(ref requested_actor) = req.actor_id {
                    if requested_actor != ctx.verified_caller.actor_id() {
                        return Err(WorkspaceError::permission_denied(format!(
                            "Caller relabeling blocked: authenticated as '{}' but requested readiness for '{requested_actor}'",
                            ctx.verified_caller.actor_id()
                        )));
                    }
                }
                let observed = self.observed_upstreams_for_store(&ctx.store);
                let service_offline = self.background_sync_offline();
                let caller = match &ctx.verified_caller {
                    VerifiedCallerAuthority::Human(human) => CallerReadinessContext {
                        actor_id: &human.actor_id,
                        policy: &human.policy,
                        cert: None,
                        principal_kind: "human",
                    },
                    VerifiedCallerAuthority::Agent(agent) => CallerReadinessContext {
                        actor_id: &agent.actor_id,
                        policy: &agent.effective_policy.policy,
                        cert: agent.effective_policy.cert.as_ref(),
                        principal_kind: "agent",
                    },
                };
                let report = leased
                    .runtime()
                    .with_workspace(|ws| {
                        Ok(ws.workspace_readiness_with_context(
                            &req,
                            &ReadinessEnvironment::default(),
                            Some(caller.clone()),
                            &observed,
                            service_offline,
                            "per_user_service",
                        ))
                    })
                    .map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(report).map_err(|e| {
                    WorkspaceError::general(format!("Encode workspace readiness report: {e}"))
                })?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_FILESYSTEM_MATERIALIZE => {
                let req: WorkspaceFilesystemMaterializeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.filesystem.materialize request: {e}"
                        ))
                    })?;
                let (source_dir, store_root) = leased
                    .runtime()
                    .with_workspace(|ws| Ok((ws.source_dir.clone(), ws.store_root.clone())))
                    .map_err(WorkspaceError::from_legacy_message)?;
                let outcome = materialize_workspace_file_paths(&source_dir, &store_root, &req)
                    .map_err(|e| map_materialization_err(&e))?;
                let val = serde_json::to_value(outcome).map_err(|e| {
                    WorkspaceError::general(format!("Encode materialization outcome: {e}"))
                })?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_DEPS => {
                let req: WorkspaceDepsRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.deps request: {e}"
                        ))
                    })?;
                let caller_allows_network = match &ctx.verified_caller {
                    VerifiedCallerAuthority::Human(human) => human.policy.allow_new_network_effect,
                    VerifiedCallerAuthority::Agent(agent) => {
                        agent.effective_policy.policy.allow_new_network_effect
                    }
                };
                let service_offline = req.offline || self.background_sync_offline().unwrap_or(false);
                let deps_snap = leased
                    .runtime()
                    .with_workspace(|ws| {
                        ws.prepare_dependencies_snapshot_with_authority(
                            caller_allows_network,
                            None,
                            service_offline,
                        )
                    })
                    .map_err(WorkspaceError::from_legacy_message)?;
                let status = deps_snap
                    .execute(&req.dir, req.sync, req.frontier)
                    .map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(status)
                    .map_err(|e| WorkspaceError::general(format!("Encode deps status: {e}")))?;
                Ok((val, None, None))
            }
            OP_REMOTE_SYNC => {
                let req: DaemonRemoteSyncRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid remote sync request: {e}"
                        ))
                    })?;
                for kp in req
                    .trusted_keys
                    .iter()
                    .chain(&req.trusted_cas)
                    .chain(req.signer_public_key.iter())
                {
                    if kp.private_key_b64.is_some() {
                        return Err(WorkspaceError::invalid_invocation(
                            "Private key material must never be sent to the per-user service",
                        ));
                    }
                    kp.validate_public()
                        .map_err(WorkspaceError::invalid_invocation)?;
                }
                let external_signer: Option<Arc<dyn crate::remote::RemoteSyncSigner>> =
                    match (req.signer_public_key, req.signer_callback) {
                        (Some(public_key), Some(callback)) => Some(Arc::new(
                            CallbackRemoteSyncSigner::new(&public_key, callback)
                                .map_err(WorkspaceError::invalid_invocation)?,
                        )),
                        (None, None) => None,
                        _ => {
                            return Err(WorkspaceError::invalid_invocation(
                                "Remote sync signerPublicKey and signerCallback must be provided together",
                            ));
                        }
                    };
                let signing_mode = crate::remote::SyncSigningMode::ExternalOnly(external_signer);
                let work_dir = req.work_dir.clone();
                let needs_lens = work_dir.is_some();
                let (frontier, revision, stats, lens_snapshot) = leased
                    .runtime()
                    .with_workspace(|ws| {
                        let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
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
                                return Err(format!(
                                    "Trusted key mismatch for actor '{}'",
                                    kp.actor_id
                                ));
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
                        let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                        let lens_snapshot = if needs_lens {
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
                    .map_err(WorkspaceError::from_legacy_message)?;
                let (updated_files, preserved_files) = match (work_dir, lens_snapshot) {
                    (Some(lens_dir), Some(snapshot)) => {
                        snapshot
                            .ensure_in_place_lens(&lens_dir)
                            .map_err(WorkspaceError::from_legacy_message)?;
                        let (updated, preserved) = snapshot
                            .sync_human_lens(&lens_dir)
                            .map_err(WorkspaceError::from_legacy_message)?;
                        (Some(updated), Some(preserved))
                    }
                    _ => (None, None),
                };
                let resp = DaemonRemoteSyncResponse {
                    stats,
                    frontier: frontier.clone(),
                    revision,
                    updated_files,
                    preserved_files,
                };
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode remote sync: {e}")))?;
                let receipt_status = MutationReceiptStatus::Committed {
                    patch_id: None,
                    frontier: frontier.clone(),
                    log_index: None,
                    patch_digest_sha512: None,
                };
                let event = json!({
                    "operation": OP_REMOTE_SYNC,
                    "frontier": frontier,
                    "actorId": verified_actor,
                });
                Ok((val, Some(receipt_status), Some(event)))
            }
            OP_LENS_LAND_SUBMIT => {
                let req: LandSubmitRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid land submit request: {e}"
                        ))
                    })?;
                if req.patch.author != verified_actor {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Patch author '{}' does not match authenticated caller '{verified_actor}'",
                        req.patch.author
                    )));
                }
                if let Some(op_id) = req.patch.metadata.get(OPERATION_ID_METADATA_KEY) {
                    if op_id != &request.request_id {
                        return Err(WorkspaceError::invalid_invocation(format!(
                            "Patch {OPERATION_ID_METADATA_KEY} '{op_id}' does not match IPC requestId '{}'",
                            request.request_id
                        )));
                    }
                }
                let max_attempts = leased
                    .runtime()
                    .with_workspace(|ws| Ok(ws.commit_retry_policy().max_attempts()))
                    .map_err(WorkspaceError::from_legacy_message)?
                    .max(1);
                for attempt in 0..max_attempts {
                    self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;
                    let spec_opt = leased
                        .runtime()
                        .with_workspace(|ws| {
                            let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                            let _lock = ws.lock_current()?;
                            Ok(ws.prepare_speculative_lens_locked_with_options(
                                &req.patch,
                                req.cert.as_ref(),
                                req.fresh,
                            ))
                        })
                        .map_err(WorkspaceError::from_legacy_message)?;
                    let Some(spec_job) = spec_opt else {
                        return leased
                            .runtime()
                            .with_workspace(|ws| {
                                let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                                let outcome = self.execute_operation_inner(ctx, request, ws);
                                if outcome.is_ok() {
                                    let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                                    let _ = self
                                        .verification_coordinator()
                                        .invalidate_store(&store_key, "frontier_advanced");
                                }
                                Ok(outcome)
                            })
                            .map_err(WorkspaceError::from_legacy_message)?;
                    };

                    let sub_ctx = self.build_verification_subscriber_context(
                        ctx,
                        request,
                        leased,
                        worker_scope,
                        Arc::clone(pre_acquired_permit),
                        estimated_bytes,
                    );
                    let preverified = {
                        let _sub_guard = enter_verification_subscriber_context(sub_ctx.clone());
                        spec_job.with_cancel(ctx.cancel.flag()).execute()
                    };
                    if let Some(coord_err) = sub_ctx.take_error() {
                        if matches!(coord_err, SharedVerificationError::Invalidated(_))
                            && attempt + 1 < max_attempts
                        {
                            continue;
                        }
                        return Err(map_shared_verification_error(coord_err));
                    }
                    self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;

                    let committed = leased
                        .runtime()
                        .with_workspace(|ws| {
                            let (affected_modules, affected_nodes) =
                                extract_patch_scope_metadata(ws, &req.patch);
                            let goal_id = req.patch.goal_id.clone();
                            let track = req
                                .patch
                                .authorization
                                .as_ref()
                                .map(|a| a.target_track.clone());
                            let Some(submission) = ws.commit_preverified_lens_with_evidence(
                                preverified,
                                req.patch.clone(),
                                req.cert.as_ref(),
                                req.fresh,
                            )?
                            else {
                                return Ok(None);
                            };
                            let advanced = matches!(
                                submission.outcome,
                                LensPatchOutcome::Landed { .. }
                                    | LensPatchOutcome::Superposition { .. }
                            );
                            if advanced {
                                let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                            }
                            let receipt_status =
                                receipt_status_from_lens_outcome(&submission.outcome, ws);
                            let val = serde_json::to_value(&submission)
                                .map_err(|e| format!("Encode land outcome: {e}"))?;
                            let event_kind = if matches!(
                                submission.outcome,
                                LensPatchOutcome::Superposition { .. }
                            ) {
                                "superposition.opened"
                            } else {
                                "frontier.advanced"
                            };
                            let event = json!({
                                "operation": OP_LENS_LAND_SUBMIT,
                                "eventKind": event_kind,
                                "frontier": ws.repo.frontier_id(),
                                "requestId": request.request_id,
                                "actorId": verified_actor,
                                "goalId": goal_id,
                                "affectedModules": affected_modules,
                                "affectedNodes": affected_nodes,
                                "affectedTracks": track.into_iter().collect::<Vec<_>>(),
                            });
                            Ok(Some((val, receipt_status, event, advanced)))
                        })
                        .map_err(WorkspaceError::from_legacy_message)?;
                    if let Some((val, receipt_status, event, advanced)) = committed {
                        if advanced {
                            let _ = self
                                .verification_coordinator()
                                .invalidate_store(&store_key, "frontier_advanced");
                        }
                        return Ok((val, Some(receipt_status), Some(event)));
                    }
                }
                Err(WorkspaceError::conflict(
                    "Concurrent workspace updates invalidated speculative lens landing; retry ket land",
                ))
            }
            OP_LENS_LAND_SUBMIT_CHANGE_SET => {
                let req: LandChangeSetSubmitRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid change-set land submit request: {e}"
                        ))
                    })?;
                if req.signed_change_set.envelope.header.author != verified_actor {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Change set author '{}' does not match authenticated caller '{verified_actor}'",
                        req.signed_change_set.envelope.header.author
                    )));
                }
                if let Some(op_id) = req
                    .signed_change_set
                    .envelope
                    .header
                    .metadata
                    .get(OPERATION_ID_METADATA_KEY)
                {
                    if op_id != &request.request_id {
                        return Err(WorkspaceError::invalid_invocation(format!(
                            "Change set {OPERATION_ID_METADATA_KEY} '{op_id}' does not match IPC requestId '{}'",
                            request.request_id
                        )));
                    }
                }
                let max_attempts = leased
                    .runtime()
                    .with_workspace(|ws| Ok(ws.commit_retry_policy().max_attempts()))
                    .map_err(WorkspaceError::from_legacy_message)?
                    .max(1);
                for attempt in 0..max_attempts {
                    self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;
                    let prep = leased
                        .runtime()
                        .with_workspace(|ws| {
                            let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                            let mut pub_opts = crate::workspace::ChangeSetPublicationOptions::new(
                                &req.cosigner_certs,
                            );
                            pub_opts.verify.author_cert = req.cert.as_ref();
                            pub_opts.verify.expected_candidate_binding =
                                req.candidate_binding.as_ref();
                            pub_opts.verify.expected_target_track = Some(
                                &req.signed_change_set
                                    .envelope
                                    .header
                                    .authorization_context
                                    .target_track,
                            );
                            pub_opts.bypass_verification_cache = req.fresh;
                            pub_opts.require_can_land_lens = true;
                            pub_opts.remote = true;
                            Ok(ws
                                .prepare_speculative_change_set_for_publication(
                                    &req.signed_change_set,
                                    &pub_opts,
                                )
                                .map_err(|e| map_change_set_error(&e)))
                        })
                        .map_err(WorkspaceError::from_legacy_message)??;

                    let outcome = match prep {
                        PreparedChangeSetLanding::Immediate(outcome) => *outcome,
                        PreparedChangeSetLanding::NeedsVerification(job) => {
                            let sub_ctx = self.build_verification_subscriber_context(
                                ctx,
                                request,
                                leased,
                                worker_scope,
                                Arc::clone(pre_acquired_permit),
                                estimated_bytes,
                            );
                            let preverified = {
                                let _sub_guard =
                                    enter_verification_subscriber_context(sub_ctx.clone());
                                job.with_cancel(ctx.cancel.flag()).execute()
                            };
                            if let Some(coord_err) = sub_ctx.take_error() {
                                if matches!(coord_err, SharedVerificationError::Invalidated(_))
                                    && attempt + 1 < max_attempts
                                {
                                    continue;
                                }
                                return Err(map_shared_verification_error(coord_err));
                            }
                            self.revalidate_caller_live(
                                ctx,
                                leased,
                                &worker_scope.trust_boundary_digest,
                            )?;
                            let committed = leased
                                .runtime()
                                .with_workspace(|ws| {
                                    let mut pub_opts =
                                        crate::workspace::ChangeSetPublicationOptions::new(
                                            &req.cosigner_certs,
                                        );
                                    pub_opts.verify.author_cert = req.cert.as_ref();
                                    pub_opts.verify.expected_candidate_binding =
                                        req.candidate_binding.as_ref();
                                    pub_opts.verify.expected_target_track = Some(
                                        &req.signed_change_set
                                            .envelope
                                            .header
                                            .authorization_context
                                            .target_track,
                                    );
                                    pub_opts.bypass_verification_cache = req.fresh;
                                    pub_opts.require_can_land_lens = true;
                                    pub_opts.remote = true;
                                    Ok(ws
                                        .commit_preverified_change_set_for_publication(
                                            &req.signed_change_set,
                                            &pub_opts,
                                            preverified,
                                        )
                                        .map_err(|e| map_change_set_error(&e)))
                                })
                                .map_err(WorkspaceError::from_legacy_message)??;
                            match committed {
                                Some(o) => o,
                                None => continue,
                            }
                        }
                    };

                    let (val, receipt_status, event, advanced) = leased
                        .runtime()
                        .with_workspace(|ws| {
                            let mut affected_modules = std::collections::BTreeSet::new();
                            let mut affected_nodes = std::collections::BTreeSet::new();
                            for member in &req.signed_change_set.members {
                                let (mods, nodes) =
                                    extract_patch_scope_metadata(ws, &member.to_causal_patch());
                                affected_modules.extend(mods);
                                affected_nodes.extend(nodes);
                            }
                            let goal_id = req.signed_change_set.envelope.header.goal_id.clone();
                            let track = req
                                .signed_change_set
                                .envelope
                                .header
                                .authorization_context
                                .target_track
                                .clone();
                            let resp =
                                change_set_outcome_to_response(ws, outcome).map_err(|e| e.to_string())?;
                            let advanced = resp.ok
                                || resp.status == crate::workspace::LensLandStatus::Superposition;
                            if advanced {
                                let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                            }
                            let receipt_status =
                                receipt_status_from_change_set_response(&resp, ws);
                            let val = serde_json::to_value(&resp)
                                .map_err(|e| format!("Encode change-set land outcome: {e}"))?;
                            let event_kind = if resp.status
                                == crate::workspace::LensLandStatus::Superposition
                            {
                                "superposition.opened"
                            } else {
                                "frontier.advanced"
                            };
                            let event = json!({
                                "operation": OP_LENS_LAND_SUBMIT_CHANGE_SET,
                                "eventKind": event_kind,
                                "frontier": resp.frontier,
                                "changeSetId": resp.change_set_id,
                                "memberPatchIds": resp.member_patch_ids,
                                "requestId": request.request_id,
                                "actorId": verified_actor,
                                "goalId": goal_id,
                                "affectedModules": affected_modules.into_iter().collect::<Vec<_>>(),
                                "affectedNodes": affected_nodes.into_iter().collect::<Vec<_>>(),
                                "affectedTracks": vec![track],
                            });
                            Ok((val, receipt_status, event, advanced))
                        })
                        .map_err(WorkspaceError::from_legacy_message)?;
                    if advanced {
                        let _ = self
                            .verification_coordinator()
                            .invalidate_store(&store_key, "frontier_advanced");
                    }
                    return Ok((val, Some(receipt_status), Some(event)));
                }
                Err(WorkspaceError::conflict(
                    "Concurrent workspace updates invalidated speculative change-set landing; retry ket land",
                ))
            }
            OP_MCP_TOOL_CALL
                if request.payload.get("name").and_then(Value::as_str) == Some("ket_check") =>
            {
                let mut req: McpToolCallRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid mcp.tool_call: {e}"))
                    })?;
                bind_and_validate_mcp_caller(&req.name, &mut req.arguments, &ctx.verified_caller)?;
                let out = self.execute_detached_mcp_check(
                    ctx,
                    request,
                    leased,
                    worker_scope,
                    pre_acquired_permit,
                    estimated_bytes,
                    &req.name,
                    &req.arguments,
                )?;
                Ok((out, None, None))
            }
            OP_MCP_RPC
                if request.payload.get("method").and_then(Value::as_str) == Some("tools/call")
                    && request.payload.pointer("/params/name").and_then(Value::as_str)
                        == Some("ket_check") =>
            {
                let mut rpc_req = request.payload.clone();
                let rpc_id = rpc_req.get("id").cloned().unwrap_or(Value::Null);
                let args_val = rpc_req
                    .pointer_mut("/params")
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| {
                        WorkspaceError::invalid_invocation(
                            "mcp.rpc tools/call requires params object",
                        )
                    })?
                    .entry("arguments".to_owned())
                    .or_insert_with(|| json!({}));
                bind_and_validate_mcp_caller("ket_check", args_val, &ctx.verified_caller)?;
                let check_args = args_val.clone();
                let out = self.execute_detached_mcp_check(
                    ctx,
                    request,
                    leased,
                    worker_scope,
                    pre_acquired_permit,
                    estimated_bytes,
                    "ket_check",
                    &check_args,
                )?;
                let rpc_resp = json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_owned()),
                        }],
                    }
                });
                Ok((rpc_resp, None, None))
            }
            OP_MCP_TOOL_CALL
                if is_speculative_mcp_mutation_tool(
                    request.payload.get("name").and_then(Value::as_str),
                ) =>
            {
                let mut req: McpToolCallRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid mcp.tool_call: {e}"))
                    })?;
                bind_and_validate_mcp_caller(&req.name, &mut req.arguments, &ctx.verified_caller)?;
                if ctx.operation_policy.mutates_state {
                    inject_operation_id(&req.name, &mut req.arguments, &request.request_id);
                }
                self.execute_detached_mcp_mutation(
                    ctx,
                    request,
                    leased,
                    worker_scope,
                    pre_acquired_permit,
                    estimated_bytes,
                    &req.name,
                    &req.arguments,
                    None,
                )
            }
            OP_MCP_RPC
                if request.payload.get("method").and_then(Value::as_str) == Some("tools/call")
                    && is_speculative_mcp_mutation_tool(
                        request.payload.pointer("/params/name").and_then(Value::as_str),
                    ) =>
            {
                let mut rpc_req = request.payload.clone();
                let rpc_id = rpc_req.get("id").cloned().unwrap_or(Value::Null);
                let params = rpc_req
                    .get_mut("params")
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| {
                        WorkspaceError::invalid_invocation(
                            "mcp.rpc tools/call requires params object",
                        )
                    })?;
                let tool_name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let args_val = params
                    .entry("arguments".to_owned())
                    .or_insert_with(|| json!({}));
                bind_and_validate_mcp_caller(&tool_name, args_val, &ctx.verified_caller)?;
                if ctx.operation_policy.mutates_state {
                    inject_operation_id(&tool_name, args_val, &request.request_id);
                }
                let tool_args = args_val.clone();
                self.execute_detached_mcp_mutation(
                    ctx,
                    request,
                    leased,
                    worker_scope,
                    pre_acquired_permit,
                    estimated_bytes,
                    &tool_name,
                    &tool_args,
                    Some(&rpc_id),
                )
            }
            _ => leased
                .runtime()
                .with_workspace(|ws| {
                    if ctx.operation_policy.mutates_state {
                        let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                    }
                    let outcome = self.execute_operation_inner(ctx, request, ws);
                    if outcome.is_ok() && ctx.operation_policy.mutates_state {
                        let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                    }
                    Ok(outcome)
                })
                .map_err(WorkspaceError::from_legacy_message)?,
        }
    }

    fn collect_scoped_service_diag_value(
        &self,
        store_id: &CanonicalStoreId,
        store_key: &str,
        trust_boundary_digest: &str,
        diag_opts: ket_core::DiagnosticOptions,
    ) -> Option<Value> {
        if !(diag_opts.wants_deep_diagnostics() || diag_opts.wants_explain()) {
            return None;
        }
        let workspace_diag = self
            .host
            .scoped_diagnostics(store_id, trust_boundary_digest)?;
        let worker_diag = scoped_worker_diagnostics(store_key, trust_boundary_digest);
        let verify_diag = self
            .verification_coordinator()
            .scoped_diagnostics(store_key, trust_boundary_digest);
        serde_json::to_value(ServiceWorkspaceDiagnostics {
            workspace: workspace_diag,
            workers: worker_diag,
            verification_jobs: verify_diag,
            speculative_warmup: self.optional_speculative_warmup().map_or_else(
                ScopedWarmupDiagnostics::default,
                |w| w.scoped_diagnostics(store_key, trust_boundary_digest),
            ),
        })
        .ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_detached_mcp_check(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
        leased: &LeasedStore<LocalWorkspaceRuntime>,
        worker_scope: &WorkerIsolationScope,
        pre_acquired_permit: &Arc<Mutex<Option<WorkPermit>>>,
        estimated_bytes: u64,
        tool_name: &str,
        arguments: &Value,
    ) -> WorkspaceResult<Value> {
        const MAX_CHECK_INVALIDATION_RETRIES: usize = 3;
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        let diag_opts = ket_core::DiagnosticOptions::from_mcp_args(arguments)
            .map_err(WorkspaceError::invalid_invocation)?;
        for attempt in 0..MAX_CHECK_INVALIDATION_RETRIES {
            self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;
            let (prepared, policy_state_before, frontier_before, merkle_before) = leased
                .runtime()
                .with_workspace(|ws| {
                    if let Err(err) = enforce_mcp_tool_scope_on_workspace(
                        ws,
                        &ctx.verified_caller,
                        tool_name,
                        arguments,
                    ) {
                        return Ok(Err(err));
                    }
                    let _lock = ws.lock_current()?;
                    let fp = ws.verification_policy_state_fingerprint();
                    let frontier = ws.repo.frontier_id();
                    let merkle = ws.repo.graph.merkle_root_hex();
                    Ok(ws
                        .prepare_check_locked(arguments)
                        .map(|p| (p, fp, frontier, merkle))
                        .map_err(WorkspaceError::from_legacy_message))
                })
                .map_err(WorkspaceError::from_legacy_message)??;

            let mut out = match prepared {
                PreparedCheck::Immediate(val) => val,
                PreparedCheck::NeedsVerification(job) => {
                    let sub_ctx = self.build_verification_subscriber_context(
                        ctx,
                        request,
                        leased,
                        worker_scope,
                        Arc::clone(pre_acquired_permit),
                        estimated_bytes,
                    );
                    let out = {
                        let _sub_guard = enter_verification_subscriber_context(sub_ctx.clone());
                        job.with_cancel(ctx.cancel.flag()).execute()
                    };
                    if let Some(coord_err) = sub_ctx.take_error() {
                        if matches!(coord_err, SharedVerificationError::Invalidated(_))
                            && attempt + 1 < MAX_CHECK_INVALIDATION_RETRIES
                        {
                            continue;
                        }
                        return Err(map_shared_verification_error(coord_err));
                    }
                    self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;
                    let policy_state_after = leased
                        .runtime()
                        .with_workspace(|ws| {
                            if let Err(err) = enforce_mcp_tool_scope_on_workspace(
                                ws,
                                &ctx.verified_caller,
                                tool_name,
                                arguments,
                            ) {
                                return Ok(Err(err));
                            }
                            let _lock = ws.lock_current()?;
                            Ok(Ok(ws.verification_policy_state_fingerprint()))
                        })
                        .map_err(WorkspaceError::from_legacy_message)??;
                    if policy_state_after != policy_state_before {
                        let _ = self
                            .verification_coordinator()
                            .invalidate_store(&store_key, "workspace_state_changed");
                        if attempt + 1 < MAX_CHECK_INVALIDATION_RETRIES {
                            continue;
                        }
                        return Err(WorkspaceError::stale_state(
                            "Workspace frontier or verification policy changed during ket_check; retry",
                        ));
                    }
                    out
                }
            };
            let has_edit_args = ["code", "edits", "patch", "changes"]
                .iter()
                .any(|k| arguments.get(*k).is_some_and(|v| !v.is_null()));
            if !has_edit_args {
                if let Some(warmup) = self.optional_speculative_warmup() {
                    let fresh = arguments
                        .get("fresh")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let reused_evidence = out
                        .pointer("/verification/timings/evidence/checksReused")
                        .and_then(Value::as_u64)
                        .or_else(|| out.pointer("/evidence/checksReused").and_then(Value::as_u64))
                        .unwrap_or(0)
                        > 0;
                    let _ = warmup.record_interactive_check(
                        &ctx.store,
                        &WarmupTargetKind::Frontier,
                        &worker_scope.trust_boundary_digest,
                        &frontier_before,
                        &policy_state_before,
                        None,
                        Some(&merkle_before),
                        true,
                        fresh,
                        reused_evidence,
                    );
                }
            }
            if !diag_opts.is_disabled() {
                let svc_diag = self.collect_scoped_service_diag_value(
                    &store_id,
                    &store_key,
                    &worker_scope.trust_boundary_digest,
                    diag_opts,
                );
                let redaction = leased
                    .runtime()
                    .with_workspace(|ws| Ok(ws.redaction_snapshot()))
                    .unwrap_or_default();
                crate::workspace::enrich_value_with_service_diagnostics(
                    &mut out,
                    diag_opts,
                    "service_mcp",
                    svc_diag.as_ref(),
                    &redaction,
                );
            }
            return Ok(out);
        }
        Err(WorkspaceError::stale_state(
            "Workspace state changed repeatedly during ket_check; retry",
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_detached_mcp_mutation(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
        leased: &LeasedStore<LocalWorkspaceRuntime>,
        worker_scope: &WorkerIsolationScope,
        pre_acquired_permit: &Arc<Mutex<Option<WorkPermit>>>,
        estimated_bytes: u64,
        tool_name: &str,
        arguments: &Value,
        rpc_id: Option<&Value>,
    ) -> WorkspaceResult<(Value, Option<MutationReceiptStatus>, Option<Value>)> {
        let verified_actor = ctx.verified_caller.actor_id();
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        let diag_opts = ket_core::DiagnosticOptions::from_mcp_args(arguments)
            .map_err(WorkspaceError::invalid_invocation)?;
        let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
        let max_attempts = leased
            .runtime()
            .with_workspace(|ws| Ok(ws.commit_retry_policy().max_attempts()))
            .map_err(WorkspaceError::from_legacy_message)?
            .max(1);

        let fallback_inline = || -> WorkspaceResult<(Value, Option<MutationReceiptStatus>, Option<Value>)> {
            let (mut out, receipt_status, event, redaction) = leased
                .runtime()
                .with_workspace(|ws| {
                    if ctx.operation_policy.mutates_state {
                        let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                    }
                    if let Err(err) = enforce_mcp_tool_scope_on_workspace(
                        ws,
                        &ctx.verified_caller,
                        tool_name,
                        arguments,
                    ) {
                        return Ok(Err(err));
                    }
                    let out = match ws.call_tool(tool_name, arguments) {
                        Ok(v) => v,
                        Err(e) => return Ok(Err(WorkspaceError::from_legacy_message(e))),
                    };
                    if ctx.operation_policy.mutates_state {
                        let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                    }
                    let (receipt_status, event) = if ctx.operation_policy.mutates_state {
                        let status = receipt_status_from_tool_payload(&out, ws);
                        let ev = build_mcp_tool_event(
                            ws,
                            if rpc_id.is_some() {
                                OP_MCP_RPC
                            } else {
                                OP_MCP_TOOL_CALL
                            },
                            tool_name,
                            arguments,
                            &out,
                            &request.request_id,
                            verified_actor,
                        );
                        (Some(status), Some(ev))
                    } else {
                        (None, None)
                    };
                    let redaction = (!diag_opts.is_disabled()).then(|| ws.redaction_snapshot());
                    Ok(Ok((out, receipt_status, event, redaction)))
                })
                .map_err(WorkspaceError::from_legacy_message)??;
            if ctx.operation_policy.mutates_state
                && out.get("ok").and_then(Value::as_bool) == Some(true)
            {
                let _ = self
                    .verification_coordinator()
                    .invalidate_store(&store_key, "frontier_advanced");
            }
            if !diag_opts.is_disabled() {
                let svc_diag = self.collect_scoped_service_diag_value(
                    &store_id,
                    &store_key,
                    &worker_scope.trust_boundary_digest,
                    diag_opts,
                );
                let red = redaction.unwrap_or_default();
                crate::workspace::enrich_value_with_service_diagnostics(
                    &mut out,
                    diag_opts,
                    "service_mcp",
                    svc_diag.as_ref(),
                    &red,
                );
            }
            let response = wrap_optional_mcp_rpc(out, rpc_id);
            Ok((response, receipt_status, event))
        };

        if !ctx.operation_policy.mutates_state
            || arguments.get("signedChangeSet").is_some_and(|v| !v.is_null())
        {
            return fallback_inline();
        }

        for attempt in 0..max_attempts {
            self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;
            let spec_opt = leased
                .runtime()
                .with_workspace(|ws| {
                    let _ = self.ensure_baseline_snapshot(&ctx.store, ws);
                    if let Err(err) = enforce_mcp_tool_scope_on_workspace(
                        ws,
                        &ctx.verified_caller,
                        tool_name,
                        arguments,
                    ) {
                        return Ok(Err(err));
                    }
                    let _lock = ws.lock_current()?;
                    Ok(Ok(ws.prepare_speculative_tool_locked(tool_name, arguments)))
                })
                .map_err(WorkspaceError::from_legacy_message)??;

            let Some(spec_job) = spec_opt else {
                return fallback_inline();
            };

            let sub_ctx = self.build_verification_subscriber_context(
                ctx,
                request,
                leased,
                worker_scope,
                Arc::clone(pre_acquired_permit),
                estimated_bytes,
            );
            let preverified = {
                let _sub_guard = enter_verification_subscriber_context(sub_ctx.clone());
                spec_job.with_cancel(ctx.cancel.flag()).execute()
            };
            if let Some(coord_err) = sub_ctx.take_error() {
                if matches!(coord_err, SharedVerificationError::Invalidated(_))
                    && attempt + 1 < max_attempts
                {
                    continue;
                }
                return Err(map_shared_verification_error(coord_err));
            }

            self.revalidate_caller_live(ctx, leased, &worker_scope.trust_boundary_digest)?;

            let committed = leased
                .runtime()
                .with_workspace(|ws| {
                    if let Err(err) = enforce_mcp_tool_scope_on_workspace(
                        ws,
                        &ctx.verified_caller,
                        tool_name,
                        arguments,
                    ) {
                        return Ok(Err(err));
                    }
                    let base_frontier_before = diag_opts
                        .wants_explain()
                        .then(|| ws.repo.frontier_id());
                    let landed_len_before = if diag_opts.wants_explain() {
                        ws.repo.landed_patches.len()
                    } else {
                        0
                    };
                    let committed = match ws.commit_if_preverified(false, preverified, |ws| {
                        ws.call_tool_locked(tool_name, arguments)
                    }) {
                        Ok(opt) => opt,
                        Err(e) => return Ok(Err(WorkspaceError::from_legacy_message(e))),
                    };
                    let Some(mut out) = committed else {
                        return Ok(Ok(None));
                    };
                    if let Some(start) = diag_start {
                        ws.attach_mcp_diagnostics_if_requested(
                            tool_name,
                            arguments,
                            &mut out,
                            diag_opts,
                            "service_mcp",
                            start.elapsed().as_secs_f64() * 1000.0,
                            base_frontier_before.as_deref(),
                            landed_len_before,
                        );
                    }
                    let _ = self.sync_store_events_from_workspace(&ctx.store, ws);
                    let status = receipt_status_from_tool_payload(&out, ws);
                    let ev = build_mcp_tool_event(
                        ws,
                        if rpc_id.is_some() {
                            OP_MCP_RPC
                        } else {
                            OP_MCP_TOOL_CALL
                        },
                        tool_name,
                        arguments,
                        &out,
                        &request.request_id,
                        verified_actor,
                    );
                    let redaction = (!diag_opts.is_disabled()).then(|| ws.redaction_snapshot());
                    Ok(Ok(Some((out, status, ev, redaction))))
                })
                .map_err(WorkspaceError::from_legacy_message)??;

            if let Some((mut out, receipt_status, event, redaction)) = committed {
                if out.get("ok").and_then(Value::as_bool) == Some(true) {
                    let _ = self
                        .verification_coordinator()
                        .invalidate_store(&store_key, "frontier_advanced");
                }
                if !diag_opts.is_disabled() {
                    let svc_diag = self.collect_scoped_service_diag_value(
                        &store_id,
                        &store_key,
                        &worker_scope.trust_boundary_digest,
                        diag_opts,
                    );
                    let red = redaction.unwrap_or_default();
                    crate::workspace::enrich_value_with_service_diagnostics(
                        &mut out,
                        diag_opts,
                        "service_mcp",
                        svc_diag.as_ref(),
                        &red,
                    );
                }
                let response = wrap_optional_mcp_rpc(out, rpc_id);
                return Ok((response, Some(receipt_status), Some(event)));
            }
        }
        Err(WorkspaceError::conflict(format!(
            "Concurrent workspace updates invalidated speculative '{tool_name}'; retry"
        )))
    }

    fn execute_operation_inner(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
        ws: &mut KetWorkspaceServer,
    ) -> WorkspaceResult<(Value, Option<MutationReceiptStatus>, Option<Value>)> {
        let verified_actor = ctx.verified_caller.actor_id();
        match request.operation.as_str() {
            OP_WORKSPACE_CONTEXT => {
                let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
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
                let observed = self.observed_upstreams_for_store(&ctx.store);
                let remote_freshness = compute_remote_freshness_multi(ws, &observed).ok();
                let revision = ws.revision_id().map_err(WorkspaceError::from_legacy_message)?;
                let payload = DaemonWorkspaceContext {
                    source_dir: ws.source_dir.clone(),
                    store_root: ws.store_root.clone(),
                    workspace_id: ws.workspace_id(),
                    frontier: ws.repo.frontier_id(),
                    revision,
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
                };
                let val = serde_json::to_value(payload)
                    .map_err(|e| WorkspaceError::general(format!("Encode workspace context: {e}")))?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_STATUS => {
                let mut status_args = request.payload.clone();
                bind_and_validate_mcp_caller("ket_status", &mut status_args, &ctx.verified_caller)?;
                enforce_mcp_tool_scope_on_workspace(
                    ws,
                    &ctx.verified_caller,
                    "ket_status",
                    &status_args,
                )?;
                let out = ws
                    .call_tool("ket_status", &status_args)
                    .map_err(WorkspaceError::from_legacy_message)?;
                Ok((out, None, None))
            }
            OP_WORKSPACE_CHECK_EDIT => {
                let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
                let req: LensCheckEditRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid check_edit request: {e}"))
                    })?;
                enforce_check_edit_scope(ws, &ctx.verified_caller, &req)?;
                let frontier = ws.repo.frontier_id();
                let audit_entries = ws
                    .authenticated_audit_entries()
                    .map_err(WorkspaceError::from_legacy_message)?;
                let provenance = compute_node_provenance_from_audit(
                    &audit_entries,
                    &ws.excised_patch_ids,
                    &ws.repo.frontier_tips,
                );
                let report = evaluate_lens_check_edit(
                    &ws.registry,
                    &frontier,
                    &ws.repo.graph,
                    &ws.repo.active_superpositions,
                    &provenance,
                    true,
                    &req,
                    |fid| {
                        if let Some(graph) = ws.repo.frontier_snapshots.get(fid) {
                            return Ok(Some(graph.clone()));
                        }
                        replay_frontier_graph_from_audit_readonly(
                            &ws.registry,
                            &ws.genesis_graph,
                            &ws.store_root,
                            &audit_entries,
                            &ws.excised_patch_ids,
                            &ws.repo.frontier_tips,
                            ws.repo.frontier_index,
                            fid,
                        )
                    },
                )
                .map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(report)
                    .map_err(|e| WorkspaceError::general(format!("Encode check_edit report: {e}")))?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_DRY_CHECK => {
                let mut req: DryCheckRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid dry_check request: {e}"))
                    })?;
                bind_and_validate_dry_check(&ctx.verified_caller, &mut req)?;
                let (lens_dir, options) = req.into_options();
                let prepared = prepare_dry_check_human_lens(&lens_dir, ws, &options)
                    .map_err(WorkspaceError::from_legacy_message)?;
                let report = match prepared {
                    PreparedLensDryCheck::Immediate(report) => *report,
                    PreparedLensDryCheck::NeedsVerification(job) => job
                        .execute()
                        .map_err(WorkspaceError::from_legacy_message)?,
                };
                let val = serde_json::to_value(report)
                    .map_err(|e| WorkspaceError::general(format!("Encode dry_check report: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_LAND_PREPARE => {
                let req: DaemonLandPrepareRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid land prepare request: {e}"
                        ))
                    })?;
                let resp =
                    prepare_lens_land(ws, &req).map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode land prepare: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_LAND_PATCH => {
                let req: DaemonLandPatchRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid land patch request: {e}"
                        ))
                    })?;
                let patch =
                    build_next_lens_patch(ws, &req).map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(patch)
                    .map_err(|e| WorkspaceError::general(format!("Encode land patch: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_LAND_CLEAN_RESOLUTION => {
                let req: DaemonCleanResolutionRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid clean resolution request: {e}"
                        ))
                    })?;
                let resp = prepare_clean_resolution(ws, &req)
                    .map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode clean resolution: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_LAND_SUBMIT => {
                let req: LandSubmitRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid land submit request: {e}"
                        ))
                    })?;
                if req.patch.author != verified_actor {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Patch author '{}' does not match authenticated caller '{verified_actor}'",
                        req.patch.author
                    )));
                }
                if let Some(op_id) = req.patch.metadata.get(OPERATION_ID_METADATA_KEY) {
                    if op_id != &request.request_id {
                        return Err(WorkspaceError::invalid_invocation(format!(
                            "Patch {OPERATION_ID_METADATA_KEY} '{op_id}' does not match IPC requestId '{}'",
                            request.request_id
                        )));
                    }
                }
        let (affected_modules, affected_nodes) =
            extract_patch_scope_metadata(ws, &req.patch);
        let goal_id = req.patch.goal_id.clone();
        let track = req
            .patch
            .authorization
            .as_ref()
            .map(|a| a.target_track.clone());
        let submission = ws
            .land_signed_lens_with_evidence(req.patch, req.cert.as_ref(), req.fresh)
            .map_err(WorkspaceError::from_legacy_message)?;
        let receipt_status = receipt_status_from_lens_outcome(&submission.outcome, ws);
        let val = serde_json::to_value(&submission)
            .map_err(|e| WorkspaceError::general(format!("Encode land outcome: {e}")))?;
        let event_kind = if matches!(submission.outcome, LensPatchOutcome::Superposition { .. }) {
            "superposition.opened"
        } else {
            "frontier.advanced"
        };
        let event = json!({
            "operation": OP_LENS_LAND_SUBMIT,
            "eventKind": event_kind,
            "frontier": ws.repo.frontier_id(),
            "requestId": request.request_id,
            "actorId": verified_actor,
            "goalId": goal_id,
            "affectedModules": affected_modules,
            "affectedNodes": affected_nodes,
            "affectedTracks": track.into_iter().collect::<Vec<_>>(),
        });
        Ok((val, Some(receipt_status), Some(event)))
            }
            OP_LENS_LAND_SUBMIT_CHANGE_SET => {
                let req: LandChangeSetSubmitRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid change-set land submit request: {e}"
                        ))
                    })?;
                if req.signed_change_set.envelope.header.author != verified_actor {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Change set author '{}' does not match authenticated caller '{verified_actor}'",
                        req.signed_change_set.envelope.header.author
                    )));
                }
                if let Some(op_id) = req
                    .signed_change_set
                    .envelope
                    .header
                    .metadata
                    .get(OPERATION_ID_METADATA_KEY)
                {
                    if op_id != &request.request_id {
                        return Err(WorkspaceError::invalid_invocation(format!(
                            "Change set {OPERATION_ID_METADATA_KEY} '{op_id}' does not match IPC requestId '{}'",
                            request.request_id
                        )));
                    }
                }
                let mut affected_modules = std::collections::BTreeSet::new();
                let mut affected_nodes = std::collections::BTreeSet::new();
                for member in &req.signed_change_set.members {
                    let (mods, nodes) =
                        extract_patch_scope_metadata(ws, &member.to_causal_patch());
                    affected_modules.extend(mods);
                    affected_nodes.extend(nodes);
                }
                let goal_id = req.signed_change_set.envelope.header.goal_id.clone();
                let track = req
                    .signed_change_set
                    .envelope
                    .header
                    .authorization_context
                    .target_track
                    .clone();
                let resp = execute_land_change_set_on_workspace(ws, &req, true)?;
                let receipt_status = receipt_status_from_change_set_response(&resp, ws);
                let val = serde_json::to_value(&resp).map_err(|e| {
                    WorkspaceError::general(format!("Encode change-set land outcome: {e}"))
                })?;
                let event_kind = if resp.status == crate::workspace::LensLandStatus::Superposition {
                    "superposition.opened"
                } else {
                    "frontier.advanced"
                };
                let event = json!({
                    "operation": OP_LENS_LAND_SUBMIT_CHANGE_SET,
                    "eventKind": event_kind,
                    "frontier": resp.frontier,
                    "changeSetId": resp.change_set_id,
                    "memberPatchIds": resp.member_patch_ids,
                    "requestId": request.request_id,
                    "actorId": verified_actor,
                    "goalId": goal_id,
                    "affectedModules": affected_modules.into_iter().collect::<Vec<_>>(),
                    "affectedNodes": affected_nodes.into_iter().collect::<Vec<_>>(),
                    "affectedTracks": vec![track],
                });
                Ok((val, Some(receipt_status), Some(event)))
            }
            OP_LENS_LAND_RECONCILE => {
                let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
                let req: DaemonLandReconcileRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid land reconcile request: {e}"
                        ))
                    })?;
                let revision = ws.revision_id().map_err(WorkspaceError::from_legacy_message)?;
                let resp = reconcile_lens_land_snapshot(
                    &ws.registry,
                    &ws.repo.graph,
                    &ws.repo.frontier_id(),
                    revision,
                    &ws.source_dir,
                    &ws.store_root,
                    &req,
                )
                .map_err(WorkspaceError::from_legacy_message)?;
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode land reconcile: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_SYNC_WORKTREE => {
                let req: DaemonSyncWorktreeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid sync worktree request: {e}"
                        ))
                    })?;
                let (snapshot, remote_freshness, conflicts_snap) = ws
                    .with_snapshot(|ws| {
                        let snapshot = LensProjectionSnapshot::capture_locked(ws)?;
                        if let Some(ref expected) = req.expected_revision {
                            if expected != &snapshot.revision {
                                return Err(
                                    "Workspace advanced during sync. Retry ket sync.".into(),
                                );
                            }
                        }
                        let observed = self.observed_upstreams_for_store(&ctx.store);
                        let remote_freshness = compute_remote_freshness_multi(ws, &observed).ok();
                        let conflicts_snap = if req.refresh_conflicts {
                            Some(capture_conflicts_sidecar_snapshot_locked(ws)?)
                        } else {
                            None
                        };
                        Ok((snapshot, remote_freshness, conflicts_snap))
                    })
                    .map_err(WorkspaceError::from_legacy_message)?;
                if req.ensure_in_place {
                    snapshot
                        .ensure_in_place_lens(&req.work_dir)
                        .map_err(WorkspaceError::from_legacy_message)?;
                }
                let should_sync = if req.only_if_behind {
                    human_lens_status(&req.work_dir)
                        .map_err(WorkspaceError::from_legacy_message)?
                        .0
                        != snapshot.frontier
                } else {
                    true
                };
                let (updated, preserved, materialization) = if should_sync {
                    let opts = ket_workspace::LensMaterializeOptions::from_env()
                        .with_policy(req.filesystem_policy);
                    let (u, p, s) = snapshot
                        .sync_human_lens_with_options(&req.work_dir, &opts)
                        .map_err(WorkspaceError::from_legacy_message)?;
                    (u, p, Some(s))
                } else {
                    (Vec::new(), Vec::new(), None)
                };
                if let Some(ref cs) = conflicts_snap {
                    let _ = refresh_lens_conflicts_sidecar_from_snapshot(cs, &req.work_dir);
                }
                let resp = DaemonSyncWorktreeResponse {
                    frontier: snapshot.frontier,
                    revision: snapshot.revision,
                    synced: should_sync,
                    updated,
                    preserved,
                    remote_freshness,
                    materialization,
                };
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode sync worktree: {e}")))?;
                Ok((val, None, None))
            }
            OP_LENS_SPAWN => {
                let req: DaemonLensSpawnRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid spawn lens request: {e}"
                        ))
                    })?;
                let cert = ws
                    .register_signed_cert(
                        &req.issuer_public_key,
                        req.issuer_cert.as_ref(),
                        &req.subject_public_key,
                        &req.cert,
                        req.ttl,
                    )
                    .map_err(WorkspaceError::from_legacy_message)?;
                let snapshot = ws
                    .with_snapshot(|ws| {
                        LensProjectionSnapshot::capture_for_actor_id_locked(
                            ws,
                            &cert.actor_id,
                            None,
                        )
                    })
                    .map_err(WorkspaceError::from_legacy_message)?;
                let opts = ket_workspace::LensMaterializeOptions::from_env()
                    .with_policy(req.filesystem_policy);
                let (manifest, summary) = snapshot
                    .materialize_lens_with_options(
                        &req.work_dir,
                        Some(req.binding),
                        &req.materialization_mode,
                        &opts,
                    )
                    .map_err(WorkspaceError::from_legacy_message)?;
                let resp = DaemonLensSpawnResponse {
                    base_frontier: manifest.base_frontier,
                    files: manifest.file_hashes.len(),
                    revision: snapshot.revision,
                    materialization: Some(summary),
                };
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode spawn lens: {e}")))?;
                let status = MutationReceiptStatus::Committed {
                    patch_id: None,
                    frontier: snapshot.frontier.clone(),
                    log_index: None,
                    patch_digest_sha512: None,
                };
                let event = json!({
                    "operation": OP_LENS_SPAWN,
                    "frontier": snapshot.frontier,
                    "actorId": cert.actor_id,
                });
                Ok((val, Some(status), Some(event)))
            }
            OP_REMOTE_SYNC => {
                let req: DaemonRemoteSyncRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid remote sync request: {e}"
                        ))
                    })?;
                for kp in req
                    .trusted_keys
                    .iter()
                    .chain(&req.trusted_cas)
                    .chain(req.signer_public_key.iter())
                {
                    if kp.private_key_b64.is_some() {
                        return Err(WorkspaceError::invalid_invocation(
                            "Private key material must never be sent to the per-user service",
                        ));
                    }
                    kp.validate_public()
                        .map_err(WorkspaceError::invalid_invocation)?;
                }
                let external_signer: Option<Arc<dyn crate::remote::RemoteSyncSigner>> =
                    match (req.signer_public_key, req.signer_callback) {
                        (Some(public_key), Some(callback)) => Some(Arc::new(
                            CallbackRemoteSyncSigner::new(&public_key, callback)
                                .map_err(WorkspaceError::invalid_invocation)?,
                        )),
                        (None, None) => None,
                        _ => {
                            return Err(WorkspaceError::invalid_invocation(
                                "Remote sync signerPublicKey and signerCallback must be provided together",
                            ));
                        }
                    };
                let signing_mode = crate::remote::SyncSigningMode::ExternalOnly(external_signer);
                let lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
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
                        return Err(WorkspaceError::permission_denied(format!(
                            "Trusted key mismatch for actor '{}'",
                            kp.actor_id
                        )));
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
                        return Err(WorkspaceError::from_legacy_message(err));
                    }
                };
                let (updated_files, preserved_files, frontier, revision) =
                    if let Some(ref lens_dir) = req.work_dir {
                        let snapshot = ws
                            .with_snapshot(LensProjectionSnapshot::capture_locked)
                            .map_err(WorkspaceError::from_legacy_message)?;
                        snapshot
                            .ensure_in_place_lens(lens_dir)
                            .map_err(WorkspaceError::from_legacy_message)?;
                        let (updated, preserved) = snapshot
                            .sync_human_lens(lens_dir)
                            .map_err(WorkspaceError::from_legacy_message)?;
                        (
                            Some(updated),
                            Some(preserved),
                            snapshot.frontier,
                            snapshot.revision,
                        )
                    } else {
                        let frontier = ws.repo.frontier_id();
                        let revision = ws
                            .revision_id()
                            .map_err(WorkspaceError::from_legacy_message)?;
                        (None, None, frontier, revision)
                    };
                let resp = DaemonRemoteSyncResponse {
                    stats,
                    frontier: frontier.clone(),
                    revision,
                    updated_files,
                    preserved_files,
                };
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode remote sync: {e}")))?;
                let receipt_status = MutationReceiptStatus::Committed {
                    patch_id: None,
                    frontier: frontier.clone(),
                    log_index: None,
                    patch_digest_sha512: None,
                };
                let event = json!({
                    "operation": OP_REMOTE_SYNC,
                    "frontier": frontier,
                    "actorId": verified_actor,
                });
                Ok((val, Some(receipt_status), Some(event)))
            }
            OP_MCP_TOOL_CALL => {
                let mut req: McpToolCallRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid mcp.tool_call: {e}"))
                    })?;
                bind_and_validate_mcp_caller(&req.name, &mut req.arguments, &ctx.verified_caller)?;
                enforce_mcp_tool_scope_on_workspace(
                    ws,
                    &ctx.verified_caller,
                    &req.name,
                    &req.arguments,
                )?;
                if ctx.operation_policy.mutates_state {
                    inject_operation_id(&req.name, &mut req.arguments, &request.request_id);
                }
                let diag_opts = ket_core::DiagnosticOptions::from_mcp_args(&req.arguments)
                    .map_err(WorkspaceError::invalid_invocation)?;
                let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
                let mut out = if req.name == "ket_changes" {
                    self.execute_changes_with_stream(&ctx.store, ws, &req.arguments)?
                } else if req.name == "ket_readiness" {
                    let observed = self.observed_upstreams_for_store(&ctx.store);
                    let service_offline = self.background_sync_offline();
                    let caller = match &ctx.verified_caller {
                        VerifiedCallerAuthority::Human(human) => CallerReadinessContext {
                            actor_id: &human.actor_id,
                            policy: &human.policy,
                            cert: None,
                            principal_kind: "human",
                        },
                        VerifiedCallerAuthority::Agent(agent) => CallerReadinessContext {
                            actor_id: &agent.actor_id,
                            policy: &agent.effective_policy.policy,
                            cert: agent.effective_policy.cert.as_ref(),
                            principal_kind: "agent",
                        },
                    };
                    let readiness_req = ket_workspace::workspace::readiness_request_from_mcp_args(
                        &req.arguments,
                    )
                    .map_err(WorkspaceError::invalid_invocation)?;
                    let report = ws.workspace_readiness_with_context(
                        &readiness_req,
                        &ReadinessEnvironment::default(),
                        Some(caller),
                        &observed,
                        service_offline,
                        "per_user_service",
                    );
                    let mut val = serde_json::to_value(&report).map_err(|e| {
                        WorkspaceError::general(format!("Encode workspace readiness report: {e}"))
                    })?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("ok".to_owned(), json!(true));
                    }
                    val
                } else {
                    ws.call_tool(&req.name, &req.arguments)
                        .map_err(WorkspaceError::from_legacy_message)?
                };
                if let Some(start) = diag_start {
                    ws.attach_mcp_diagnostics_if_requested(
                        &req.name,
                        &req.arguments,
                        &mut out,
                        diag_opts,
                        "service_mcp",
                        start.elapsed().as_secs_f64() * 1000.0,
                        None,
                        ws.repo.landed_patches.len(),
                    );
                    let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
                    let store_key = store_id.as_key();
                    let worker_scope = worker_scope_for_caller(&ctx.store, &ctx.verified_caller);
                    let svc_diag = self.collect_scoped_service_diag_value(
                        &store_id,
                        &store_key,
                        &worker_scope.trust_boundary_digest,
                        diag_opts,
                    );
                    let redaction = ws.redaction_snapshot();
                    crate::workspace::enrich_value_with_service_diagnostics(
                        &mut out,
                        diag_opts,
                        "service_mcp",
                        svc_diag.as_ref(),
                        &redaction,
                    );
                }
                let (receipt_status, event) = if ctx.operation_policy.mutates_state {
                    let status = receipt_status_from_tool_payload(&out, ws);
                    let ev = build_mcp_tool_event(
                        ws,
                        OP_MCP_TOOL_CALL,
                        &req.name,
                        &req.arguments,
                        &out,
                        &request.request_id,
                        verified_actor,
                    );
                    (Some(status), Some(ev))
                } else {
                    (None, None)
                };
                Ok((out, receipt_status, event))
            }
            OP_MCP_RPC => {
                let mut rpc_req = request.payload.clone();
                let method = rpc_req
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if method.starts_with("resources/") {
                    if matches!(method.as_str(), "resources/read" | "resources/subscribe") {
                        let params = rpc_req
                            .as_object_mut()
                            .ok_or_else(|| {
                                WorkspaceError::invalid_invocation(
                                    "mcp.rpc payload must be a JSON object",
                                )
                            })?
                            .entry("params".to_owned())
                            .or_insert_with(|| json!({}));
                        bind_and_validate_mcp_resource_caller(
                            &method,
                            params,
                            &ctx.verified_caller,
                        )?;
                        enforce_mcp_resource_scope_on_workspace(
                            ws,
                            &ctx.verified_caller,
                            &method,
                            params,
                        )?;
                    }
                    let rpc_resp =
                        self.execute_resource_rpc_with_stream(&ctx.store, ws, &rpc_req)?;
                    return Ok((rpc_resp, None, None));
                }
                let mut called_tool_name: Option<String> = None;
                let mut called_tool_args: Value = Value::Null;
                if method == "tools/call" {
                    let params = rpc_req
                        .get_mut("params")
                        .and_then(Value::as_object_mut)
                        .ok_or_else(|| {
                            WorkspaceError::invalid_invocation(
                                "mcp.rpc tools/call requires params object",
                            )
                        })?;
                    let tool_name = params
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            WorkspaceError::invalid_invocation(
                                "mcp.rpc tools/call requires params.name",
                            )
                        })?
                        .to_owned();
                    let args_val = params
                        .entry("arguments".to_owned())
                        .or_insert_with(|| json!({}));
                    bind_and_validate_mcp_caller(&tool_name, args_val, &ctx.verified_caller)?;
                    enforce_mcp_tool_scope_on_workspace(
                        ws,
                        &ctx.verified_caller,
                        &tool_name,
                        args_val,
                    )?;
                    if ctx.operation_policy.mutates_state {
                        inject_operation_id(&tool_name, args_val, &request.request_id);
                    }
                    called_tool_args = args_val.clone();
                    called_tool_name = Some(tool_name);
                }
                let tools = ws.get_tool_definitions();
                let rpc_diag_opts = if method == "tools/call" {
                    ket_core::DiagnosticOptions::from_mcp_args(&called_tool_args)
                        .map_err(WorkspaceError::invalid_invocation)?
                } else {
                    ket_core::DiagnosticOptions::default()
                };
                let rpc_diag_start = (!rpc_diag_opts.is_disabled()).then(std::time::Instant::now);
                let mut rpc_resp = if called_tool_name.as_deref() == Some("ket_changes") {
                    let store = &ctx.store;
                    handle_json_rpc(&rpc_req, &tools, |_, args| {
                        self.execute_changes_with_stream(store, ws, args)
                            .map_err(|e| e.to_string())
                    })
                } else {
                    handle_json_rpc(&rpc_req, &tools, |name, args| ws.call_tool(name, args))
                };
                if let Some(start) = rpc_diag_start {
                    if let Some(text) = rpc_resp
                        .pointer("/result/content/0/text")
                        .and_then(Value::as_str)
                    {
                        if let Ok(mut inner) = serde_json::from_str::<Value>(text) {
                            if let Some(ref tname) = called_tool_name {
                                ws.attach_mcp_diagnostics_if_requested(
                                    tname,
                                    &called_tool_args,
                                    &mut inner,
                                    rpc_diag_opts,
                                    "service_mcp",
                                    start.elapsed().as_secs_f64() * 1000.0,
                                    None,
                                    ws.repo.landed_patches.len(),
                                );
                            }
                            let store_id =
                                CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
                            let store_key = store_id.as_key();
                            let worker_scope = worker_scope_for_caller(&ctx.store, &ctx.verified_caller);
                            let svc_diag = self.collect_scoped_service_diag_value(
                                &store_id,
                                &store_key,
                                &worker_scope.trust_boundary_digest,
                                rpc_diag_opts,
                            );
                            let redaction = ws.redaction_snapshot();
                            crate::workspace::enrich_value_with_service_diagnostics(
                                &mut inner,
                                rpc_diag_opts,
                                "service_mcp",
                                svc_diag.as_ref(),
                                &redaction,
                            );
                            if let Ok(encoded) = serde_json::to_string(&inner) {
                                if let Some(slot) = rpc_resp.pointer_mut("/result/content/0/text") {
                                    *slot = Value::String(encoded);
                                }
                            }
                        }
                    }
                }
                let (receipt_status, event) = if ctx.operation_policy.mutates_state {
                    let inner_payload = rpc_resp
                        .pointer("/result/content/0/text")
                        .and_then(Value::as_str)
                        .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        .unwrap_or_else(|| rpc_resp.clone());
                    let status = if rpc_resp.get("error").is_some() {
                        MutationReceiptStatus::Failed {
                            error_code: WorkspaceErrorCode::General,
                            message: rpc_resp
                                .pointer("/error/message")
                                .and_then(Value::as_str)
                                .unwrap_or("MCP RPC error")
                                .to_owned(),
                            retryable: false,
                        }
                    } else {
                        receipt_status_from_tool_payload(&inner_payload, ws)
                    };
                    let ev = build_mcp_tool_event(
                        ws,
                        OP_MCP_RPC,
                        called_tool_name.as_deref().unwrap_or(&method),
                        &called_tool_args,
                        &inner_payload,
                        &request.request_id,
                        verified_actor,
                    );
                    (Some(status), Some(ev))
                } else {
                    (None, None)
                };
                Ok((rpc_resp, receipt_status, event))
            }
            OP_LENS_INSPECT => {
                let req: LensInspectRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid lens.inspect request: {e}"
                        ))
                    })?;
                let observed = self.observed_upstreams_for_store(&ctx.store);
                let val = execute_lens_inspect(ws, &ctx.verified_caller, &req, &observed)?;
                Ok((val, None, None))
            }
            OP_RANGE_DIFF => {
                let req: RangeDiffRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.range_diff request: {e}"
                        ))
                    })?;
                let val = execute_range_diff(ws, &ctx.verified_caller, &req)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_INVENTORY => {
                let req: InventoryRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.inventory request: {e}"
                        ))
                    })?;
                let val = execute_inventory(ws, &ctx.verified_caller, &req)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_LOG => {
                let req: WorkspaceLogRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.log request: {e}"
                        ))
                    })?;
                let val = execute_log(ws, &req)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_CHECKOUT => {
                let req: WorkspaceCheckoutRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.checkout request: {e}"
                        ))
                    })?;
                let val = execute_checkout(ws, &req)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_METRICS => {
                let val = execute_metrics(ws)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_GOALS => {
                let req: GoalsQueryRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.goals request: {e}"
                        ))
                    })?;
                let val = execute_goals_query(ws, &req)?;
                Ok((val, None, None))
            }
            OP_GOAL_POLICY => {
                let req: GoalPolicyRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid goal.policy request: {e}"
                        ))
                    })?;
                let val = execute_goal_policy(ws, &req)?;
                let frontier = ws.repo.frontier_id();
                let status = MutationReceiptStatus::Committed {
                    patch_id: None,
                    frontier: frontier.clone(),
                    log_index: None,
                    patch_digest_sha512: None,
                };
                let ev = json!({
                    "operation": OP_GOAL_POLICY,
                    "eventKind": "goal.updated",
                    "frontier": frontier,
                });
                Ok((val, Some(status), Some(ev)))
            }
            OP_LENS_SWITCH_GOAL => {
                let req: LensSwitchGoalRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid lens.switch_goal request: {e}"
                        ))
                    })?;
                let val = execute_lens_switch_goal(ws, &req)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_FILESYSTEM_PROBE => {
                let req: WorkspaceFilesystemProbeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.filesystem.probe request: {e}"
                        ))
                    })?;
                let report = ws
                    .probe_workspace_filesystem(&req)
                    .map_err(|e| map_materialization_err(&e))?;
                let val = serde_json::to_value(report).map_err(|e| {
                    WorkspaceError::general(format!("Encode filesystem capability report: {e}"))
                })?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_READINESS => {
                let req: WorkspaceReadinessRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.readiness request: {e}"
                        ))
                    })?;
                if let Some(ref requested_actor) = req.actor_id {
                    if requested_actor != ctx.verified_caller.actor_id() {
                        return Err(WorkspaceError::permission_denied(format!(
                            "Caller relabeling blocked: authenticated as '{}' but requested readiness for '{requested_actor}'",
                            ctx.verified_caller.actor_id()
                        )));
                    }
                }
                let observed = self.observed_upstreams_for_store(&ctx.store);
                let service_offline = self.background_sync_offline();
                let caller = match &ctx.verified_caller {
                    VerifiedCallerAuthority::Human(human) => CallerReadinessContext {
                        actor_id: &human.actor_id,
                        policy: &human.policy,
                        cert: None,
                        principal_kind: "human",
                    },
                    VerifiedCallerAuthority::Agent(agent) => CallerReadinessContext {
                        actor_id: &agent.actor_id,
                        policy: &agent.effective_policy.policy,
                        cert: agent.effective_policy.cert.as_ref(),
                        principal_kind: "agent",
                    },
                };
                let report = ws.workspace_readiness_with_context(
                    &req,
                    &ReadinessEnvironment::default(),
                    Some(caller),
                    &observed,
                    service_offline,
                    "per_user_service",
                );
                let val = serde_json::to_value(report).map_err(|e| {
                    WorkspaceError::general(format!("Encode workspace readiness report: {e}"))
                })?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_FILESYSTEM_MATERIALIZE => {
                let req: WorkspaceFilesystemMaterializeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.filesystem.materialize request: {e}"
                        ))
                    })?;
                let outcome = ws
                    .materialize_workspace_file(&req)
                    .map_err(|e| map_materialization_err(&e))?;
                let val = serde_json::to_value(outcome).map_err(|e| {
                    WorkspaceError::general(format!("Encode materialization outcome: {e}"))
                })?;
                Ok((val, None, None))
            }
            OP_LENS_OPEN => {
                let req: LensOpenRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid lens.open request: {e}"
                        ))
                    })?;
                let val = execute_lens_open(ws, &req)?;
                Ok((val, None, None))
            }
            OP_LENS_LIST => {
                let val = execute_lens_list(ws)?;
                Ok((val, None, None))
            }
            OP_LENS_CLOSE => {
                let req: LensCloseRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid lens.close request: {e}"
                        ))
                    })?;
                let val = execute_lens_close(ws, &req)?;
                if req.dry_run {
                    Ok((val, None, None))
                } else {
                    let frontier = ws.repo.frontier_id();
                    let status = MutationReceiptStatus::Committed {
                        patch_id: None,
                        frontier: frontier.clone(),
                        log_index: None,
                        patch_digest_sha512: None,
                    };
                    let ev = json!({
                        "operation": OP_LENS_CLOSE,
                        "eventKind": if req.revoke { "security.access_changed" } else { "lens.closed" },
                        "isGlobalReset": req.revoke,
                        "frontier": frontier,
                    });
                    Ok((val, Some(status), Some(ev)))
                }
            }
            OP_SUPERPOSITION_INSPECT => {
                let req: SuperpositionInspectRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid superposition.inspect request: {e}"
                        ))
                    })?;
                let val = execute_superposition_inspect(ws, &ctx.verified_caller, &req)?;
                Ok((val, None, None))
            }
            OP_LENS_REFRESH_AFTER_RESOLVE => {
                let req: LensRefreshAfterResolveRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid lens.refresh_after_resolve request: {e}"
                        ))
                    })?;
                let val = execute_lens_refresh_after_resolve(ws, &req)?;
                Ok((val, None, None))
            }
            OP_REVERT_PREVIEW => {
                let req: RevertPreviewIpcRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.revert.preview request: {e}"
                        ))
                    })?;
                let val = execute_revert_preview(ws, &ctx.verified_caller, &req)?;
                Ok((val, None, None))
            }
            OP_REVERT_PREPARE => {
                let req: RevertPrepareRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.revert.prepare request: {e}"
                        ))
                    })?;
                let val = execute_revert_prepare(ws, &ctx.verified_caller, &req)?;
                Ok((val, None, None))
            }
            OP_REVERT_SUBMIT => {
                let req: RevertSubmitRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.revert.submit request: {e}"
                        ))
                    })?;
                let outcome = execute_revert_submit(ws, &ctx.verified_caller, &req)?;
                let receipt_status = MutationReceiptStatus::Committed {
                    patch_id: outcome.inverse_patch_ids.first().cloned(),
                    frontier: outcome.frontier.clone(),
                    log_index: None,
                    patch_digest_sha512: outcome.inverse_change_set_id.clone(),
                };
                let val = serde_json::to_value(&outcome).map_err(|e| {
                    WorkspaceError::general(format!("Encode revert submit outcome: {e}"))
                })?;
                let event = json!({
                    "operation": OP_REVERT_SUBMIT,
                    "eventKind": "frontier.advanced",
                    "frontier": outcome.frontier,
                    "changeSetId": outcome.inverse_change_set_id,
                    "memberPatchIds": outcome.inverse_patch_ids,
                    "revertedPatchIds": outcome.reverted_patch_ids,
                    "requestId": request.request_id,
                    "actorId": verified_actor,
                    "affectedTracks": vec![req.target_track],
                });
                Ok((val, Some(receipt_status), Some(event)))
            }
            OP_PROPOSAL_BUNDLE => {
                let req: ProposalBundleRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid proposal.bundle request: {e}"
                        ))
                    })?;
                let val = execute_proposal_bundle(ws, &req)?;
                if ctx.operation_policy.mutates_state {
                    let frontier = ws.repo.frontier_id();
                    let status = MutationReceiptStatus::Committed {
                        patch_id: None,
                        frontier: frontier.clone(),
                        log_index: None,
                        patch_digest_sha512: None,
                    };
                    let ev = json!({
                        "operation": OP_PROPOSAL_BUNDLE,
                        "eventKind": "proposal.updated",
                        "frontier": frontier,
                    });
                    Ok((val, Some(status), Some(ev)))
                } else {
                    Ok((val, None, None))
                }
            }
            OP_WORKSPACE_DEPS => {
                let req: WorkspaceDepsRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.deps request: {e}"
                        ))
                    })?;
                let val = execute_deps(ws, &req)?;
                Ok((val, None, None))
            }
            OP_WORKSPACE_REMOTES => {
                let req: WorkspaceRemotesRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.remotes request: {e}"
                        ))
                    })?;
                let val = execute_remotes(ws, &req)?;
                if ctx.operation_policy.mutates_state {
                    let frontier = ws.repo.frontier_id();
                    let status = MutationReceiptStatus::Committed {
                        patch_id: None,
                        frontier,
                        log_index: None,
                        patch_digest_sha512: None,
                    };
                    Ok((val, Some(status), None))
                } else {
                    Ok((val, None, None))
                }
            }
            OP_WORKSPACE_PLAN_STATE => {
                let req: WorkspacePlanStateRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid workspace.plan_state request: {e}"
                        ))
                    })?;
                let val = execute_plan_state(ws, &req)?;
                Ok((val, None, None))
            }
            OP_SUBSCRIPTION_SUBSCRIBE => {
                let req: SubscribeRequest = serde_json::from_value(request.payload.clone())
                    .map_err(|e| {
                        WorkspaceError::invalid_invocation(format!("Invalid subscribe request: {e}"))
                    })?;
                let effective_filter = SubscriptionFilter::effective_with_legacy_module(
                    req.filter.as_ref(),
                    req.module_filter.as_deref(),
                );
                {
                    let _lock = ws.lock_current().map_err(WorkspaceError::from_legacy_message)?;
                    enforce_subscription_filter_scope(ws, &ctx.verified_caller, &effective_filter)?;
                }
                let mac_key = (*self
                    .cursor_mac_key
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner))
                .ok_or_else(|| {
                    WorkspaceError::service_unavailable("Service cursor MAC key is not initialized")
                })?;
                let scope_digest = compute_subscription_scope_digest_for_filter(
                    &ctx.store.workspace_id,
                    verified_actor,
                    ctx.verified_caller.effective_policy_fingerprint(),
                    &effective_filter,
                )?;
                let capture = capture_committed_workspace(ws)?;
                let frontier = capture.snapshot.frontier.clone();
                let store_key =
                    CanonicalStoreId::local(ctx.store.canonical_store_root.clone()).as_key();
                let (emitted, resp) = {
                    let mut streams = self
                        .store_streams
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !streams.contains_key(&store_key) {
                        let loaded = StoreEventStream::open_or_load(
                            &ctx.store.canonical_store_root,
                            &ctx.store.workspace_id,
                            self.event_replay_capacity,
                        )?;
                        streams.insert(store_key.clone(), loaded);
                    }
                    let stream = streams.get_mut(&store_key).ok_or_else(|| {
                        WorkspaceError::general("Store event stream missing after initialization")
                    })?;
                    let emitted = stream.sync_committed_state(capture, self.clock.as_ref())?;
                    let (stream_epoch, earliest, latest) = stream.cursor_window();
                    let resp = issue_subscription_response(
                        &mac_key,
                        &ctx.store.workspace_id,
                        ctx.service_epoch,
                        &stream_epoch,
                        &ctx.verified_caller,
                        &scope_digest,
                        earliest,
                        latest,
                        frontier,
                        stream.last_snapshot(),
                    )?;
                    (emitted, resp)
                };
                if emitted > 0 {
                    self.notify_store_event(&store_key);
                }
                let val = serde_json::to_value(resp)
                    .map_err(|e| WorkspaceError::general(format!("Encode subscribe response: {e}")))?;
                Ok((val, None, None))
            }
            other => Err(WorkspaceError::invalid_invocation(format!(
                "Unsupported operation '{other}'"
            ))),
        }
    }
}

impl ServiceIpcHandler for UserServiceHandler {
    fn resolve_store(
        &self,
        binding: &StoreRequestBinding,
    ) -> WorkspaceResult<CanonicalStoreIdentity> {
        self.resolve_store_binding(binding)
    }

    fn classify_operation(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
    ) -> WorkspaceResult<ServerOperationPolicy> {
        let mut policy = classify_service_operation(store, &request.operation, &request.payload)?;
        let mcp_tool_and_args = match request.operation.as_str() {
            OP_MCP_TOOL_CALL => request
                .payload
                .get("name")
                .and_then(Value::as_str)
                .map(|name| (name, request.payload.get("arguments").unwrap_or(&Value::Null))),
            OP_MCP_RPC
                if request.payload.get("method").and_then(Value::as_str) == Some("tools/call") =>
            {
                request
                    .payload
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .map(|name| {
                        (
                            name,
                            request
                                .payload
                                .pointer("/params/arguments")
                                .unwrap_or(&Value::Null),
                        )
                    })
            }
            _ => None,
        };
        let mcp_resource_req = if request.operation == OP_MCP_RPC {
            request
                .payload
                .get("method")
                .and_then(Value::as_str)
                .filter(|m| matches!(*m, "resources/read" | "resources/subscribe"))
                .map(|m| (m, request.payload.get("params").unwrap_or(&Value::Null)))
        } else {
            None
        };
        if let Some((tool, args)) = mcp_tool_and_args {
            let leased =
                self.acquire_store_lease(store, LeaseKind::ReadSession, "classify-op", false)?;
            leased
                .runtime()
                .with_workspace(|ws| {
                    let _lock = ws.lock_current()?;
                    refine_mcp_operation_policy_with_workspace(ws, tool, args, &mut policy);
                    Ok(())
                })
                .map_err(WorkspaceError::from_legacy_message)?;
            leased.runtime().refresh_scope(leased.scope());
        } else if let Some((method, params)) = mcp_resource_req {
            let leased =
                self.acquire_store_lease(store, LeaseKind::ReadSession, "classify-op", false)?;
            leased
                .runtime()
                .with_workspace(|ws| {
                    let _lock = ws.lock_current()?;
                    refine_mcp_resource_policy_with_workspace(ws, method, params, &mut policy);
                    Ok(())
                })
                .map_err(WorkspaceError::from_legacy_message)?;
            leased.runtime().refresh_scope(leased.scope());
        }
        Ok(policy)
    }

    fn verify_caller(
        &self,
        store: &CanonicalStoreIdentity,
        credential: &CallerCredential,
        access: &AgentAccessRequest,
        method: &str,
        body: &[u8],
        clock: &dyn LifecycleClock,
        replay_window: &NonceReplayWindow,
    ) -> WorkspaceResult<VerifiedCallerAuthority> {
        let leased = self.acquire_store_lease(store, LeaseKind::ReadSession, "caller-auth", false)?;
        let result = leased
            .runtime()
            .with_workspace(|ws| {
                let _lock = ws.lock_current()?;
                let verified = AgentAuthorizer::verify_caller(
                    ws,
                    store,
                    credential,
                    access,
                    method,
                    body,
                    clock,
                    replay_window,
                );
                Ok(verified)
            })
            .map_err(WorkspaceError::from_legacy_message)?;
        leased.runtime().refresh_scope(leased.scope());
        if let Err(ref err) = result {
            if err.code == WorkspaceErrorCode::PermissionDenied {
                let store_id = CanonicalStoreId::local(store.canonical_store_root.clone());
                let store_key = store_id.as_key();
                let _ = self
                    .verification_coordinator()
                    .revoke_actor(&store_key, credential.actor_id(), None);
                if let Some(warmup) = self.optional_speculative_warmup() {
                    warmup.revoke_actor(store, credential.actor_id());
                }
                let _ = self
                    .host
                    .revoke_actor(&store_id, credential.actor_id(), None);
            }
        }
        result
    }

    fn handle_request(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &BoundServiceRequest<Value>,
    ) -> WorkspaceResult<Value> {
        let _service_thread_guard = enter_service_worker_thread();
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        let worker_scope = worker_scope_for_caller(&ctx.store, &ctx.verified_caller);

        match request.operation.as_str() {
            OP_BACKGROUND_SYNC_ENROLL => {
                let req: BackgroundSyncEnrollRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid background_sync.enroll request: {e}"
                        ))
                    })?;
                let remote_url = {
                    let leased = self.acquire_store_lease(
                        &ctx.store,
                        LeaseKind::ReadSession,
                        OP_BACKGROUND_SYNC_ENROLL,
                        false,
                    )?;
                    let url_res = leased
                        .runtime()
                        .with_workspace(|ws| {
                            let _lock = ws.lock_current()?;
                            Ok(ws.remotes.get(&req.remote).map(|r| r.url.clone()))
                        })
                        .map_err(WorkspaceError::from_legacy_message)?;
                    drop(leased);
                    url_res.ok_or_else(|| {
                        WorkspaceError::missing_dependency(format!(
                            "Unknown remote '{}'; configure it with `ket remote add` first",
                            req.remote
                        ))
                    })?
                };
                let bg = self.background_sync_manager()?;
                let entry = bg.enroll(
                    &ctx.store,
                    &req.remote,
                    &remote_url,
                    ctx.verified_caller.actor_id(),
                    req.policy,
                    req.credential_source,
                )?;
                return serde_json::to_value(entry).map_err(|e| {
                    WorkspaceError::general(format!("Encode background sync enroll: {e}"))
                });
            }
            OP_BACKGROUND_SYNC_DISABLE => {
                let req: BackgroundSyncDisableRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid background_sync.disable request: {e}"
                        ))
                    })?;
                let bg = self.background_sync_manager()?;
                let entry = bg.disable(&ctx.store, &req.remote, req.clear_cursor, None)?;
                return serde_json::to_value(entry).map_err(|e| {
                    WorkspaceError::general(format!("Encode background sync disable: {e}"))
                });
            }
            OP_BACKGROUND_SYNC_STATUS => {
                let req: BackgroundSyncStatusRequest =
                    serde_json::from_value(request.payload.clone()).unwrap_or_default();
                let bg = self.background_sync_manager()?;
                let resp = BackgroundSyncStatusResponse {
                    offline: bg.is_offline(),
                    enrollments: bg.status_for_store(&ctx.store, req.remote.as_deref()),
                };
                return serde_json::to_value(resp).map_err(|e| {
                    WorkspaceError::general(format!("Encode background sync status: {e}"))
                });
            }
            OP_BACKGROUND_SYNC_TRIGGER => {
                let req: BackgroundSyncTriggerRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid background_sync.trigger request: {e}"
                        ))
                    })?;
                let bg = self.background_sync_manager()?;
                let entry = bg.trigger_sync_once(&ctx.store, &req.remote, req.reset_retry_budget)?;
                return serde_json::to_value(entry).map_err(|e| {
                    WorkspaceError::general(format!("Encode background sync trigger: {e}"))
                });
            }
            OP_BACKGROUND_SYNC_QUEUE_SUBMISSION => {
                let req: BackgroundSyncQueueSubmissionRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid background_sync.queue_submission request: {e}"
                        ))
                    })?;
                let bg = self.background_sync_manager()?;
                let outcome = bg.queue_submission(
                    &ctx.store,
                    &req.remote,
                    ctx.verified_caller.actor_id(),
                    &req.target_track,
                    &req.bundle,
                    req.publish_now,
                )?;
                return serde_json::to_value(outcome).map_err(|e| {
                    WorkspaceError::general(format!("Encode background sync submission: {e}"))
                });
            }
            OP_WARMUP_ENABLE => {
                let req: WarmupEnableRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid warmup.enable request: {e}"
                        ))
                    })?;
                let warmup = self.speculative_warmup_manager()?;
                let entry = warmup.enable(
                    &ctx.store,
                    ctx.verified_caller.actor_id(),
                    &worker_scope.trust_boundary_digest,
                    req.policy,
                )?;
                return serde_json::to_value(entry)
                    .map_err(|e| WorkspaceError::general(format!("Encode warmup.enable: {e}")));
            }
            OP_WARMUP_DISABLE => {
                let req: WarmupDisableRequest =
                    serde_json::from_value(request.payload.clone()).unwrap_or_default();
                let warmup = self.speculative_warmup_manager()?;
                let entry = warmup.disable(&ctx.store, req.clear_telemetry)?;
                return serde_json::to_value(entry)
                    .map_err(|e| WorkspaceError::general(format!("Encode warmup.disable: {e}")));
            }
            OP_WARMUP_STATUS => {
                let warmup = self.speculative_warmup_manager()?;
                let entry = warmup.status_for_store(&ctx.store);
                return serde_json::to_value(entry)
                    .map_err(|e| WorkspaceError::general(format!("Encode warmup.status: {e}")));
            }
            OP_WARMUP_TRIGGER => {
                let req: WarmupTriggerRequest =
                    serde_json::from_value(request.payload.clone()).unwrap_or_default();
                let warmup = self.speculative_warmup_manager()?;
                let entry = warmup.trigger(&ctx.store, req.lens_dir.as_deref(), req.immediate)?;
                return serde_json::to_value(entry)
                    .map_err(|e| WorkspaceError::general(format!("Encode warmup.trigger: {e}")));
            }
            OP_WARMUP_NOTIFY_CHANGE => {
                let req: WarmupNotifyChangeRequest =
                    serde_json::from_value(request.payload.clone()).map_err(|e| {
                        WorkspaceError::invalid_invocation(format!(
                            "Invalid warmup.notify_change request: {e}"
                        ))
                    })?;
                let warmup = self.speculative_warmup_manager()?;
                let scheduled = warmup.notify_filesystem_change(
                    &ctx.store,
                    &req.lens_dir,
                    &req.changed_paths,
                )?;
                return serde_json::to_value(WarmupNotifyChangeResponse { scheduled }).map_err(
                    |e| WorkspaceError::general(format!("Encode warmup.notify_change: {e}")),
                );
            }
            OP_WORKSPACE_DIAGNOSTICS => {
                let workspace_diag = self
                    .host
                    .scoped_diagnostics(&store_id, &worker_scope.trust_boundary_digest)
                    .ok_or_else(|| {
                        WorkspaceError::missing_dependency(format!(
                            "Workspace '{}' is not registered",
                            ctx.store.workspace_id
                        ))
                    })?;
                let worker_diag =
                    scoped_worker_diagnostics(&store_key, &worker_scope.trust_boundary_digest);
                let verify_diag = self
                    .verification_coordinator()
                    .scoped_diagnostics(&store_key, &worker_scope.trust_boundary_digest);
                let warmup_diag = self
                    .optional_speculative_warmup()
                    .map_or_else(ScopedWarmupDiagnostics::default, |w| {
                        w.scoped_diagnostics(&store_key, &worker_scope.trust_boundary_digest)
                    });
                let payload = ServiceWorkspaceDiagnostics {
                    workspace: workspace_diag,
                    workers: worker_diag,
                    verification_jobs: verify_diag,
                    speculative_warmup: warmup_diag,
                };
                return serde_json::to_value(payload).map_err(|e| {
                    WorkspaceError::general(format!("Encode scoped workspace diagnostics: {e}"))
                });
            }
            _ => {}
        }

        let _foreground_guard = self.enter_foreground_activity();

        let mutates = ctx.operation_policy.mutates_state;
        let records_receipt = mutates && operation_records_receipt(&request.operation, &request.payload);
        let (mut work_class, mut estimated_bytes) =
            classify_work_request(&request.operation, &request.payload, mutates);
        if !ket_workspace::workspace::genesis_already_published(&ctx.store.canonical_store_root) {
            work_class = WorkClass::ExpensiveImport;
            let fresh_reserve = (ket_core::IngestBudgetConfig::from_env().max_inflight_bytes as u64)
                .clamp(64 * 1024 * 1024, 256 * 1024 * 1024);
            estimated_bytes = estimated_bytes.max(fresh_reserve);
        }
        let coordinator = self.verification_coordinator();
        let skip_initial_verify_permit = work_class == WorkClass::ExpensiveVerify
            && coordinator.has_active_job_for_scope(&store_key, &worker_scope.trust_boundary_digest);
        let pre_acquired_permit: Arc<Mutex<Option<WorkPermit>>> = if skip_initial_verify_permit {
            Arc::new(Mutex::new(None))
        } else {
            let sched_cancel = CancellationToken::new();
            let sched_cancel_cb = sched_cancel.clone();
            ctx.cancel.register_listener(Arc::new(move || {
                sched_cancel_cb.cancel();
            }));
            let permit = self
                .host
                .acquire_work_permit(
                    WorkRequest {
                        store_key: store_key.clone(),
                        actor_id: ctx.verified_caller.actor_id().to_owned(),
                        trust_boundary_id: worker_scope.trust_boundary_digest.clone(),
                        work_class,
                        estimated_bytes,
                        operation_label: request.operation.clone(),
                    },
                    Some(&sched_cancel),
                    Some(&store_id),
                )
                .map_err(HostError::into_workspace_error)?;
            Arc::new(Mutex::new(Some(permit)))
        };

        let lease_kind = if work_class == WorkClass::ExpensiveVerify {
            LeaseKind::VerificationJob
        } else if mutates {
            LeaseKind::WriteOperation
        } else if request.operation == OP_SUBSCRIPTION_SUBSCRIBE {
            LeaseKind::Subscription
        } else {
            LeaseKind::ReadSession
        };
        let leased = self.acquire_store_lease(
            &ctx.store,
            lease_kind,
            &request.operation,
            mutates || request.operation != OP_WORKSPACE_CONTEXT,
        )?;

        self.revalidate_caller_live(ctx, &leased, &worker_scope.trust_boundary_digest)?;

        let _worker_scope_guard = enter_worker_scope(worker_scope.clone());

        if !records_receipt {
            let (value, _, _) = self.execute_operation_detached(
                ctx,
                request,
                &leased,
                &worker_scope,
                &pre_acquired_permit,
                estimated_bytes,
            )?;
            leased.runtime().refresh_scope(leased.scope());
            return Ok(value);
        }

        let payload_digest_sha512 =
            compute_payload_digest_sha512(&request.operation, &request.payload)?;
        let expected_patch_digest_sha512 =
            extract_expected_patch_digest(&request.operation, &request.payload);
        let receipt_key = ReceiptLookupKey {
            request_id: request.request_id.clone(),
            workspace_id: ctx.store.workspace_id.clone(),
            actor_id: ctx.verified_caller.actor_id().to_owned(),
            operation: request.operation.clone(),
            payload_digest_sha512,
            expected_patch_digest_sha512,
        };
        let receipt_store = Self::receipt_store(&ctx.store);

        let admission = leased
            .runtime()
            .with_workspace(|ws| {
                let preflight = preflight_mutating_request_scope(ws, ctx, request);
                if let Err(err) = preflight {
                    return Ok(Err(err));
                }
                Ok(receipt_store.begin_or_reconcile_with_workspace(
                    ws,
                    &receipt_key,
                    &ctx.service_id,
                    ctx.service_epoch,
                    self.clock.as_ref(),
                ))
            })
            .map_err(WorkspaceError::from_legacy_message)??;

        match admission {
            BeginMutationDecision::AlreadyCompleted {
                receipt,
                from_commit_journal,
            } => {
                return reconciled_replay_response(
                    &request.operation,
                    &receipt,
                    from_commit_journal,
                );
            }
            BeginMutationDecision::AlreadyInFlight { .. } => {
                return Err(WorkspaceError::conflict(format!(
                    "Mutating request '{}' is already in flight in the active service epoch",
                    request.request_id
                ))
                .with_next_step("Wait briefly and reconcile via /v1/receipts/reconcile before retrying.")
                .with_details(json!({
                    "kind": "duplicate_in_flight",
                    "requestId": request.request_id,
                })));
            }
            BeginMutationDecision::Admitted { .. } => {}
        }

        let hook = self
            .pre_mutation_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = hook {
            if let Err(err) = cb(&request.operation, &request.request_id) {
                let _ = receipt_store.record_terminal(
                    &receipt_key,
                    &ctx.service_id,
                    ctx.service_epoch,
                    MutationReceiptStatus::Failed {
                        error_code: err.code,
                        message: err.message().to_owned(),
                        retryable: err.code == WorkspaceErrorCode::ServiceUnavailable,
                    },
                    None,
                    self.clock.as_ref(),
                );
                return Err(err);
            }
        }

        let exec_res = self.execute_operation_detached(
            ctx,
            request,
            &leased,
            &worker_scope,
            &pre_acquired_permit,
            estimated_bytes,
        );

        match exec_res {
            Ok((value, receipt_status_opt, _event_opt)) => {
                if let Some(status) = receipt_status_opt {
                    let _ = receipt_store.record_terminal(
                        &receipt_key,
                        &ctx.service_id,
                        ctx.service_epoch,
                        status,
                        Some(value.clone()),
                        self.clock.as_ref(),
                    );
                }
                if let Some(revoked_actor) =
                    extract_revoked_actor_target(&request.operation, &request.payload)
                {
                    if let Some(warmup) = self.optional_speculative_warmup() {
                        warmup.revoke_actor(&ctx.store, &revoked_actor);
                    }
                    let _ = self
                        .verification_coordinator()
                        .revoke_actor(&store_key, &revoked_actor, None);
                    let _ = self.host.revoke_actor(&store_id, &revoked_actor, None);
                    self.notify_store_event(&store_key);
                } else {
                    let _ = self
                        .verification_coordinator()
                        .invalidate_store(&store_key, "workspace_mutated");
                    if let Some(warmup) = self.optional_speculative_warmup() {
                        warmup.notify_semantic_change(&ctx.store, &[]);
                    }
                }
                leased.runtime().refresh_scope(leased.scope());
                drop(leased);
                if request.operation == OP_WORKSPACE_REMOTES {
                    if let Ok(req) =
                        serde_json::from_value::<WorkspaceRemotesRequest>(request.payload.clone())
                    {
                        let bg = self
                            .background_sync
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if let Some(bg) = bg {
                            match req {
                                WorkspaceRemotesRequest::Remove { name }
                                | WorkspaceRemotesRequest::SetUrl { name, .. } => {
                                    bg.disable_if_enrolled(
                                        &ctx.store,
                                        &name,
                                        BackgroundSyncPauseReason::RemoteRemoved,
                                    );
                                }
                                WorkspaceRemotesRequest::List
                                | WorkspaceRemotesRequest::Add { .. } => {}
                            }
                        }
                    }
                }
                Ok(value)
            }
            Err(err) => {
                let retryable = matches!(
                    err.code,
                    WorkspaceErrorCode::ServiceUnavailable | WorkspaceErrorCode::ResourceLimit
                );
                let _ = receipt_store.record_terminal(
                    &receipt_key,
                    &ctx.service_id,
                    ctx.service_epoch,
                    MutationReceiptStatus::Failed {
                        error_code: err.code,
                        message: err.message().to_owned(),
                        retryable,
                    },
                    None,
                    self.clock.as_ref(),
                );
                Err(err)
            }
        }
    }

    fn reconcile_receipt(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &ReconcileReceiptRequest,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        let _service_thread_guard = enter_service_worker_thread();
        let _worker_scope_guard =
            enter_worker_scope(worker_scope_for_caller(&ctx.store, &ctx.verified_caller));
        let leased = self.acquire_store_lease(
            &ctx.store,
            LeaseKind::ReadSession,
            "reconcile-receipt",
            false,
        )?;
        let key = ReceiptLookupKey {
            request_id: request.request.request_id.clone(),
            workspace_id: ctx.store.workspace_id.clone(),
            actor_id: ctx.verified_caller.actor_id().to_owned(),
            operation: request.request.operation.clone(),
            payload_digest_sha512: request.payload_digest_sha512.clone(),
            expected_patch_digest_sha512: request.expected_patch_digest_sha512.clone(),
        };
        let store = Self::receipt_store(&ctx.store);
        leased
            .runtime()
            .with_workspace(|ws| {
                Ok(store.reconcile_with_workspace(
                    ws,
                    &key,
                    &ctx.service_id,
                    ctx.service_epoch,
                    self.clock.as_ref(),
                ))
            })
            .map_err(WorkspaceError::from_legacy_message)?
    }

    fn resume_subscription(
        &self,
        ctx: &AuthenticatedRequestContext,
        request: &ResumeSubscriptionRequest,
        cursor_mac_key: &[u8; 32],
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        let _service_thread_guard = enter_service_worker_thread();
        let _worker_scope_guard =
            enter_worker_scope(worker_scope_for_caller(&ctx.store, &ctx.verified_caller));
        let wait_timeout_ms = request.wait_timeout_ms.unwrap_or(0);
        if wait_timeout_ms > MAX_RESUME_WAIT_TIMEOUT_MS {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Subscription waitTimeoutMs ({wait_timeout_ms}) exceeds hard maximum {MAX_RESUME_WAIT_TIMEOUT_MS}"
            ))
            .with_details(json!({
                "kind": "invalid_wait_timeout",
                "waitTimeoutMs": wait_timeout_ms,
                "maxWaitTimeoutMs": MAX_RESUME_WAIT_TIMEOUT_MS,
            })));
        }
        let mut active_cursor = DecodedCursorToken::parse(&request.cursor_token)?;
        let effective_filter = SubscriptionFilter::effective_with_legacy_module(
            request.filter.as_ref(),
            request.module_filter.as_deref(),
        );
        let leased = self.acquire_store_lease(
            &ctx.store,
            LeaseKind::Subscription,
            "resume-subscription",
            false,
        )?;
        let store_id = CanonicalStoreId::local(ctx.store.canonical_store_root.clone());
        let store_key = store_id.as_key();
        let wake_signal = self.store_wake_signal(&store_key);

        let deadline = if wait_timeout_ms > 0 {
            let mut effective_wait = Duration::from_millis(wait_timeout_ms);
            if let VerifiedCallerAuthority::Agent(ref agent) = ctx.verified_caller {
                let now = self.clock.now_unix_secs();
                if now >= agent.verified_cert.not_after {
                    effective_wait = Duration::ZERO;
                } else {
                    let remaining_secs = agent.verified_cert.not_after.saturating_sub(now);
                    let cert_bound = Duration::from_secs(remaining_secs.saturating_add(1));
                    effective_wait = effective_wait.min(cert_bound);
                }
            }
            let sig_for_cancel = Arc::clone(&wake_signal);
            ctx.cancel.register_listener(Arc::new(move || {
                sig_for_cancel.wake_cancelled();
            }));
            Some(Instant::now() + effective_wait)
        } else {
            None
        };

        let mut active_verified = ctx.verified_caller.clone();
        let mut first_attempt = true;

        loop {
            if !first_attempt && ctx.cancel.is_cancelled() {
                return Err(
                    WorkspaceError::service_unavailable("Subscription wait cancelled")
                        .with_details(json!({ "kind": "subscription_cancelled" })),
                );
            }

            let observed_gen = wake_signal.current_generation();
            let refreshed_verified = leased
                .runtime()
                .with_workspace(|ws| {
                    let verified_now = {
                        let _lock = ws.lock_current()?;
                        let verified_now = if first_attempt {
                            active_verified.clone()
                        } else {
                            match AgentAuthorizer::revalidate_and_refresh_verified_caller(
                                ws,
                                &ctx.store,
                                &ctx.verified_caller,
                                &ctx.operation_policy,
                                self.clock.as_ref(),
                            ) {
                                Ok(v) => v,
                                Err(err) => return Ok(Err(err)),
                            }
                        };
                        if let Err(err) =
                            enforce_subscription_filter_scope(ws, &verified_now, &effective_filter)
                        {
                            return Ok(Err(err));
                        }
                        verified_now
                    };
                    match capture_committed_workspace(ws) {
                        Ok(cap) => Ok(Ok((verified_now, cap))),
                        Err(err) => Ok(Err(err)),
                    }
                })
                .map_err(WorkspaceError::from_legacy_message)?;

            let (verified_now, capture) = match refreshed_verified {
                Ok(pair) => pair,
                Err(err) => {
                    if !first_attempt && err.code == WorkspaceErrorCode::PermissionDenied {
                        let _ = self.verification_coordinator().revoke_actor(
                            &store_key,
                            ctx.verified_caller.actor_id(),
                            None,
                        );
                        let _ = self
                            .host
                            .revoke_actor(&store_id, ctx.verified_caller.actor_id(), None);
                    }
                    return Err(err);
                }
            };
            active_verified = verified_now;
            let current_frontier = capture.snapshot.frontier.clone();

            let (emitted, response) = {
                let mut streams = self
                    .store_streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !streams.contains_key(&store_key) {
                    let loaded = StoreEventStream::open_or_load(
                        &ctx.store.canonical_store_root,
                        &ctx.store.workspace_id,
                        self.event_replay_capacity,
                    )?;
                    streams.insert(store_key.clone(), loaded);
                }
                let stream = streams.get_mut(&store_key).ok_or_else(|| {
                    WorkspaceError::general("Store event stream missing after initialization")
                })?;
                let emitted = stream.sync_committed_state(capture, self.clock.as_ref())?;
                let response = resume_bounded_events(
                    stream,
                    &active_cursor,
                    cursor_mac_key,
                    &ctx.store.workspace_id,
                    ctx.service_epoch,
                    &active_verified,
                    &effective_filter,
                    current_frontier,
                    request.max_events,
                    request.max_bytes,
                )?;
                (emitted, response)
            };
            if emitted > 0 {
                self.notify_store_event(&store_key);
            }

            let should_wait = match &response {
                ResumeSubscriptionResponse::Replay {
                    events, has_more, ..
                } => events.is_empty() && !*has_more,
                ResumeSubscriptionResponse::ResetRequired { .. } => false,
            };

            if !should_wait {
                leased.runtime().refresh_scope(leased.scope());
                return Ok(response);
            }

            let Some(deadline) = deadline else {
                leased.runtime().refresh_scope(leased.scope());
                return Ok(response);
            };

            if ctx.cancel.is_cancelled() {
                return Err(
                    WorkspaceError::service_unavailable("Subscription wait cancelled")
                        .with_details(json!({ "kind": "subscription_cancelled" })),
                );
            }

            if Instant::now() >= deadline {
                leased.runtime().refresh_scope(leased.scope());
                return Ok(response);
            }

            if let ResumeSubscriptionResponse::Replay {
                ref next_cursor_token,
                ..
            } = response
            {
                active_cursor = DecodedCursorToken::parse(next_cursor_token)?;
            }

            if wake_signal.wait_until(observed_gen, deadline, &ctx.cancel) {
                return Err(
                    WorkspaceError::service_unavailable("Subscription wait cancelled")
                        .with_details(json!({ "kind": "subscription_cancelled" })),
                );
            }
            first_attempt = false;
        }
    }
}

fn preflight_mutating_request_scope(
    ws: &KetWorkspaceServer,
    ctx: &AuthenticatedRequestContext,
    request: &BoundServiceRequest<Value>,
) -> WorkspaceResult<()> {
    match request.operation.as_str() {
        OP_MCP_TOOL_CALL => {
            let mut req: McpToolCallRequest =
                serde_json::from_value(request.payload.clone()).map_err(|e| {
                    WorkspaceError::invalid_invocation(format!("Invalid mcp.tool_call: {e}"))
                })?;
            bind_and_validate_mcp_caller(&req.name, &mut req.arguments, &ctx.verified_caller)?;
            enforce_mcp_tool_scope_on_workspace(
                ws,
                &ctx.verified_caller,
                &req.name,
                &req.arguments,
            )
        }
        OP_MCP_RPC => {
            let mut rpc_req = request.payload.clone();
            if rpc_req.get("method").and_then(Value::as_str) == Some("tools/call") {
                let params = rpc_req
                    .get_mut("params")
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| {
                        WorkspaceError::invalid_invocation(
                            "mcp.rpc tools/call requires params object",
                        )
                    })?;
                let tool_name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        WorkspaceError::invalid_invocation(
                            "mcp.rpc tools/call requires params.name",
                        )
                    })?
                    .to_owned();
                let args_val = params
                    .entry("arguments".to_owned())
                    .or_insert_with(|| json!({}));
                bind_and_validate_mcp_caller(&tool_name, args_val, &ctx.verified_caller)?;
                enforce_mcp_tool_scope_on_workspace(ws, &ctx.verified_caller, &tool_name, args_val)?;
            }
            Ok(())
        }
        OP_LENS_LAND_SUBMIT => {
            let req: LandSubmitRequest =
                serde_json::from_value(request.payload.clone()).map_err(|e| {
                    WorkspaceError::invalid_invocation(format!("Invalid land submit request: {e}"))
                })?;
            if req.patch.author != ctx.verified_caller.actor_id() {
                return Err(WorkspaceError::permission_denied(format!(
                    "Patch author '{}' does not match authenticated caller '{}'",
                    req.patch.author,
                    ctx.verified_caller.actor_id()
                )));
            }
            Ok(())
        }
        OP_LENS_LAND_SUBMIT_CHANGE_SET => {
            let req: LandChangeSetSubmitRequest =
                serde_json::from_value(request.payload.clone()).map_err(|e| {
                    WorkspaceError::invalid_invocation(format!(
                        "Invalid change-set land submit request: {e}"
                    ))
                })?;
            if req.signed_change_set.envelope.header.author != ctx.verified_caller.actor_id() {
                return Err(WorkspaceError::permission_denied(format!(
                    "Change set author '{}' does not match authenticated caller '{}'",
                    req.signed_change_set.envelope.header.author,
                    ctx.verified_caller.actor_id()
                )));
            }
            Ok(())
        }
        OP_REVERT_SUBMIT => {
            let req: RevertSubmitRequest =
                serde_json::from_value(request.payload.clone()).map_err(|e| {
                    WorkspaceError::invalid_invocation(format!(
                        "Invalid workspace.revert.submit request: {e}"
                    ))
                })?;
            if let Some(ref signed) = req.signed_change_set {
                if signed.envelope.header.author != ctx.verified_caller.actor_id() {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Inverse change set author '{}' does not match authenticated caller '{}'",
                        signed.envelope.header.author,
                        ctx.verified_caller.actor_id()
                    )));
                }
            }
            for patch in &req.signed_v1_patches {
                if patch.author != ctx.verified_caller.actor_id() {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Inverse patch author '{}' does not match authenticated caller '{}'",
                        patch.author,
                        ctx.verified_caller.actor_id()
                    )));
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn inject_operation_id(tool: &str, args: &mut Value, request_id: &str) {
    if !matches!(
        tool,
        "ket_edit" | "ket_land" | "ket_resolve" | "ket_resolve_superposition"
    ) {
        return;
    }
    let Some(obj) = args.as_object_mut() else {
        return;
    };
    if obj
        .get("clientSignature")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
        || obj
            .get("signedChangeSet")
            .is_some_and(|v| !v.is_null())
    {
        return;
    }
    if obj
        .get("operationId")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        obj.insert("operationId".to_owned(), json!(request_id));
    }
}

fn extract_expected_patch_digest(operation: &str, payload: &Value) -> Option<String> {
    if operation == OP_LENS_LAND_SUBMIT_CHANGE_SET {
        return payload
            .pointer("/signedChangeSet/envelope/changeSetId")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    if operation != OP_LENS_LAND_SUBMIT {
        return None;
    }
    let patch_val = payload.get("patch")?;
    let patch: ket_core::CausalPatch = serde_json::from_value(patch_val.clone()).ok()?;
    ket_crypto::patch_digest_sha512(&patch).ok()
}

fn map_shared_verification_error(err: SharedVerificationError) -> WorkspaceError {
    match err {
        SharedVerificationError::PermissionDenied(msg) => WorkspaceError::permission_denied(msg),
        SharedVerificationError::Cancelled(msg) => {
            WorkspaceError::service_unavailable(msg).with_details(json!({
                "kind": "verification_cancelled",
                "retryable": true,
            }))
        }
        SharedVerificationError::Interrupted(msg) => {
            WorkspaceError::service_unavailable(msg).with_details(json!({
                "kind": "verification_job_interrupted",
                "retryable": true,
            }))
        }
        SharedVerificationError::Invalidated(msg) => {
            WorkspaceError::stale_state(msg).with_details(json!({
                "kind": "verification_invalidated",
                "retryable": true,
            }))
        }
        SharedVerificationError::ResourceLimit(msg) => {
            WorkspaceError::resource_limit(msg).with_details(json!({
                "kind": "verification_queue_full",
                "retryable": true,
            }))
        }
        SharedVerificationError::WorkerFailed(msg) => {
            WorkspaceError::verification_failed(msg).with_details(json!({
                "kind": "verification_worker_failed",
                "retryable": true,
            }))
        }
    }
}

fn is_speculative_mcp_mutation_tool(name: Option<&str>) -> bool {
    matches!(
        name,
        Some(
            "ket_land"
                | "ket_edit"
                | "ket_resolve"
                | "ket_resolve_superposition"
                | "ket_solve"
        )
    )
}

fn wrap_optional_mcp_rpc(out: Value, rpc_id: Option<&Value>) -> Value {
    match rpc_id {
        Some(id) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_owned()),
                }],
            }
        }),
        None => out,
    }
}

fn map_change_set_error(err: &ket_crypto::change_set::ChangeSetError) -> WorkspaceError {
    let msg = err.to_string();
    match err.code {
        ket_crypto::change_set::ChangeSetErrorCode::PolicyViolation
        | ket_crypto::change_set::ChangeSetErrorCode::CredentialRejected
        | ket_crypto::change_set::ChangeSetErrorCode::CrossAuthorMember
        | ket_crypto::change_set::ChangeSetErrorCode::SelfCosignForbidden
        | ket_crypto::change_set::ChangeSetErrorCode::CosignerKeyAliasForbidden
        | ket_crypto::change_set::ChangeSetErrorCode::WriteGated
        | ket_crypto::change_set::ChangeSetErrorCode::ProtocolDowngradeForbidden => {
            WorkspaceError::permission_denied(msg)
        }
        ket_crypto::change_set::ChangeSetErrorCode::ReplayRejected => WorkspaceError::conflict(msg),
        _ => WorkspaceError::from_legacy_message(msg),
    }
}

fn change_set_outcome_to_response(
    ws: &KetWorkspaceServer,
    outcome: crate::workspace::ChangeSetPublicationOutcome,
) -> WorkspaceResult<LandChangeSetOutcomeResponse> {
    match outcome {
        crate::workspace::ChangeSetPublicationOutcome::Landed {
            report,
            goal_id,
            finality,
            evidence,
            ..
        } => {
            let outcomes: Vec<LensPatchOutcome> = report
                .member_patch_ids
                .iter()
                .map(|pid| LensPatchOutcome::Landed {
                    patch_id: pid.clone(),
                    frontier: report.frontier.clone(),
                })
                .collect();
            Ok(LandChangeSetOutcomeResponse {
                ok: true,
                status: crate::workspace::LensLandStatus::Landed,
                change_set_id: report.change_set_id,
                member_patch_ids: report.member_patch_ids,
                goal_id,
                frontier: report.frontier,
                finality,
                outcomes,
                superpositions: Vec::new(),
                causal_conflicts: Vec::new(),
                structural_conflicts: Vec::new(),
                verification_failures: Vec::new(),
                contention: None,
                evidence,
                reconciled: report.deduplicated,
                attempts: report.attempts,
                explanation: None,
                diagnostics: None,
            })
        }
        crate::workspace::ChangeSetPublicationOutcome::Superposition {
            change_set_id,
            member_patch_ids,
            goal_id,
            frontier,
            superpositions,
            deduplicated,
            ..
        } => {
            let sup_details: Vec<crate::workspace::SuperpositionDetail> = superpositions
                .iter()
                .map(crate::workspace::SuperpositionDetail::from_node)
                .collect();
            let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
            Ok(LandChangeSetOutcomeResponse {
                ok: false,
                status: crate::workspace::LensLandStatus::Superposition,
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier: frontier.clone(),
                finality: std::collections::BTreeMap::new(),
                outcomes: vec![LensPatchOutcome::Superposition {
                    patch_id: primary_pid,
                    frontier,
                    superpositions: sup_details.clone(),
                }],
                superpositions: sup_details,
                causal_conflicts: Vec::new(),
                structural_conflicts: Vec::new(),
                verification_failures: Vec::new(),
                contention: None,
                evidence: None,
                reconciled: deduplicated,
                attempts: 1,
                explanation: None,
                diagnostics: None,
            })
        }
        crate::workspace::ChangeSetPublicationOutcome::CausalConflict {
            change_set_id,
            member_patch_ids,
            goal_id,
            frontier,
            causal_conflicts,
        } => {
            let details: Vec<crate::workspace::CausalConflictDetail> = causal_conflicts
                .iter()
                .map(|c| crate::workspace::CausalConflictDetail::from_conflict(c, &ws.repo.graph))
                .collect();
            let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
            Ok(LandChangeSetOutcomeResponse {
                ok: false,
                status: crate::workspace::LensLandStatus::CausalConflict,
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier: frontier.clone(),
                finality: std::collections::BTreeMap::new(),
                outcomes: vec![LensPatchOutcome::CausalConflict {
                    patch_id: primary_pid,
                    frontier,
                    causal_conflicts: details.clone(),
                }],
                superpositions: Vec::new(),
                causal_conflicts: details,
                structural_conflicts: Vec::new(),
                verification_failures: Vec::new(),
                contention: None,
                evidence: None,
                reconciled: false,
                attempts: 1,
                explanation: None,
                diagnostics: None,
            })
        }
        crate::workspace::ChangeSetPublicationOutcome::StructuralConflict {
            change_set_id,
            member_patch_ids,
            goal_id,
            frontier,
            structural_conflicts,
        } => {
            let details: Vec<crate::workspace::StructuralConflictDetail> = structural_conflicts
                .iter()
                .map(|c| {
                    crate::workspace::StructuralConflictDetail::from_conflict(c, &ws.repo.graph)
                })
                .collect();
            let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
            Ok(LandChangeSetOutcomeResponse {
                ok: false,
                status: crate::workspace::LensLandStatus::StructuralConflict,
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier: frontier.clone(),
                finality: std::collections::BTreeMap::new(),
                outcomes: vec![LensPatchOutcome::StructuralConflict {
                    patch_id: primary_pid,
                    frontier,
                    structural_conflicts: details.clone(),
                }],
                superpositions: Vec::new(),
                causal_conflicts: Vec::new(),
                structural_conflicts: details,
                verification_failures: Vec::new(),
                contention: None,
                evidence: None,
                reconciled: false,
                attempts: 1,
                explanation: None,
                diagnostics: None,
            })
        }
        crate::workspace::ChangeSetPublicationOutcome::VerificationFailed {
            change_set_id,
            member_patch_ids,
            goal_id,
            frontier,
            verification,
            is_deps_changed,
        } => {
            let vf = crate::workspace::VerificationFailureDetail::from_result(&verification);
            let primary_pid = member_patch_ids.first().cloned().unwrap_or_default();
            Ok(LandChangeSetOutcomeResponse {
                ok: false,
                status: if is_deps_changed {
                    crate::workspace::LensLandStatus::DepsChanged
                } else {
                    crate::workspace::LensLandStatus::VerificationFailed
                },
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier: frontier.clone(),
                finality: std::collections::BTreeMap::new(),
                outcomes: vec![LensPatchOutcome::VerificationFailed {
                    patch_id: primary_pid,
                    frontier,
                    type_errors: vf.type_errors.clone(),
                    witness_results: vf.witness_results.clone(),
                    detail: vf.detail.clone(),
                }],
                superpositions: Vec::new(),
                causal_conflicts: Vec::new(),
                structural_conflicts: Vec::new(),
                verification_failures: vec![vf],
                contention: None,
                evidence: None,
                reconciled: false,
                attempts: 1,
                explanation: None,
                diagnostics: None,
            })
        }
        crate::workspace::ChangeSetPublicationOutcome::Cancelled { reason, .. } => {
            Err(WorkspaceError::from_legacy_message(reason))
        }
        crate::workspace::ChangeSetPublicationOutcome::Contention {
            change_set_id,
            member_patch_ids,
            goal_id,
            contention,
        } => Ok(LandChangeSetOutcomeResponse {
            ok: false,
            status: crate::workspace::LensLandStatus::Contention,
            change_set_id,
            member_patch_ids,
            goal_id,
            frontier: contention.latest_frontier.clone(),
            finality: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
            superpositions: Vec::new(),
            causal_conflicts: Vec::new(),
            structural_conflicts: Vec::new(),
            verification_failures: Vec::new(),
            attempts: contention.attempts,
            contention: Some(contention),
            evidence: None,
            reconciled: false,
            explanation: None,
            diagnostics: None,
        }),
        crate::workspace::ChangeSetPublicationOutcome::Queued { .. } => {
            Err(WorkspaceError::general(
                "Unexpected queued outcome for immediate lens change-set landing",
            ))
        }
    }
}

pub(crate) fn execute_land_change_set_on_workspace(
    ws: &mut KetWorkspaceServer,
    req: &LandChangeSetSubmitRequest,
    remote: bool,
) -> WorkspaceResult<LandChangeSetOutcomeResponse> {
    let mut pub_opts = crate::workspace::ChangeSetPublicationOptions::new(&req.cosigner_certs);
    pub_opts.verify.author_cert = req.cert.as_ref();
    pub_opts.verify.expected_candidate_binding = req.candidate_binding.as_ref();
    pub_opts.verify.expected_target_track = Some(
        &req.signed_change_set
            .envelope
            .header
            .authorization_context
            .target_track,
    );
    pub_opts.bypass_verification_cache = req.fresh;
    pub_opts.require_can_land_lens = true;
    pub_opts.remote = remote;

    let outcome = ws
        .land_signed_change_set_for_publication(&req.signed_change_set, &pub_opts)
        .map_err(|e| map_change_set_error(&e))?;

    change_set_outcome_to_response(ws, outcome)
}

fn receipt_status_from_change_set_response(
    resp: &LandChangeSetOutcomeResponse,
    ws: &KetWorkspaceServer,
) -> MutationReceiptStatus {
    let first_patch = resp.member_patch_ids.first().cloned();
    if resp.ok {
        let log_index = ws
            .lookup_change_set(&resp.change_set_id)
            .ok()
            .flatten()
            .map(|e| e.index());
        return MutationReceiptStatus::Committed {
            patch_id: first_patch,
            frontier: resp.frontier.clone(),
            log_index,
            patch_digest_sha512: Some(resp.change_set_id.clone()),
        };
    }
    if resp.status == crate::workspace::LensLandStatus::Superposition {
        return MutationReceiptStatus::Superposition {
            patch_id: first_patch.unwrap_or_default(),
            node_id: resp
                .superpositions
                .first()
                .map_or_else(String::new, |s| s.node_id.clone()),
            frontier: resp.frontier.clone(),
        };
    }
    MutationReceiptStatus::Failed {
        error_code: WorkspaceErrorCode::Conflict,
        message: "Lens change-set landing did not commit cleanly".to_owned(),
        retryable: resp.status == crate::workspace::LensLandStatus::Contention,
    }
}

fn receipt_status_from_lens_outcome(
    outcome: &LensPatchOutcome,
    ws: &KetWorkspaceServer,
) -> MutationReceiptStatus {
    match outcome {
        LensPatchOutcome::Landed { patch_id, frontier } => {
            let log_index = ws
                .log
                .entries
                .try_as_slice()
                .ok()
                .and_then(|entries| entries.iter().position(|e| e.patch.id == *patch_id));
            MutationReceiptStatus::Committed {
                patch_id: Some(patch_id.clone()),
                frontier: frontier.clone(),
                log_index,
                patch_digest_sha512: None,
            }
        }
        LensPatchOutcome::NoOp { frontier } => MutationReceiptStatus::Committed {
            patch_id: None,
            frontier: frontier.clone(),
            log_index: None,
            patch_digest_sha512: None,
        },
        LensPatchOutcome::Superposition {
            patch_id,
            frontier,
            superpositions,
        } => {
            let node_id = superpositions
                .first()
                .map_or_else(String::new, |s| s.node_id.clone());
            MutationReceiptStatus::Superposition {
                patch_id: patch_id.clone(),
                node_id,
                frontier: frontier.clone(),
            }
        }
        LensPatchOutcome::CausalConflict { .. }
        | LensPatchOutcome::StructuralConflict { .. }
        | LensPatchOutcome::VerificationFailed { .. } => MutationReceiptStatus::Failed {
            error_code: WorkspaceErrorCode::Conflict,
            message: "Lens landing did not commit cleanly".to_owned(),
            retryable: false,
        },
    }
}

fn receipt_status_from_tool_payload(
    payload: &Value,
    ws: &KetWorkspaceServer,
) -> MutationReceiptStatus {
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(true);
    let frontier = payload
        .get("frontier")
        .and_then(Value::as_str)
        .map_or_else(|| ws.repo.frontier_id(), str::to_owned);
    let patch_id = payload
        .get("patchId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let status = payload
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if !ok {
        let message = payload
            .get("error")
            .or_else(|| payload.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("Tool execution failed")
            .to_owned();
        return MutationReceiptStatus::Failed {
            error_code: WorkspaceErrorCode::General,
            message,
            retryable: false,
        };
    }

    match status {
        "superposition" => MutationReceiptStatus::Superposition {
            patch_id: patch_id.unwrap_or_default(),
            node_id: payload
                .get("nodeId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            frontier,
        },
        "queued" => MutationReceiptStatus::Queued {
            patch_id: patch_id.unwrap_or_default(),
            frontier,
        },
        "quarantined" => MutationReceiptStatus::Quarantined {
            patch_id: patch_id.unwrap_or_default(),
            reason: payload
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("quarantined")
                .to_owned(),
            frontier,
        },
        _ => MutationReceiptStatus::Committed {
            patch_id,
            frontier,
            log_index: None,
            patch_digest_sha512: None,
        },
    }
}

fn reconciled_replay_response(
    operation: &str,
    receipt: &MutationReceipt,
    from_commit_journal: bool,
) -> WorkspaceResult<Value> {
    if let Some(ref outcome) = receipt.outcome_json {
        return Ok(outcome.clone());
    }
    if operation == OP_LENS_LAND_SUBMIT {
        match &receipt.status {
            MutationReceiptStatus::Committed {
                patch_id: Some(pid),
                frontier,
                ..
            } => {
                return serde_json::to_value(LensPatchOutcome::Landed {
                    patch_id: pid.clone(),
                    frontier: frontier.clone(),
                })
                .map_err(|e| WorkspaceError::general(format!("Encode reconciled land: {e}")));
            }
            MutationReceiptStatus::Superposition {
                patch_id, frontier, ..
            } => {
                return serde_json::to_value(LensPatchOutcome::Superposition {
                    patch_id: patch_id.clone(),
                    frontier: frontier.clone(),
                    superpositions: Vec::new(),
                })
                .map_err(|e| {
                    WorkspaceError::general(format!("Encode reconciled superposition: {e}"))
                });
            }
            MutationReceiptStatus::Quarantined {
                patch_id,
                reason,
                frontier,
            } => {
                return serde_json::to_value(LensPatchOutcome::VerificationFailed {
                    patch_id: patch_id.clone(),
                    frontier: frontier.clone(),
                    type_errors: Vec::new(),
                    witness_results: Vec::new(),
                    detail: Some(reason.clone()),
                })
                .map_err(|e| {
                    WorkspaceError::general(format!("Encode reconciled quarantine: {e}"))
                });
            }
            MutationReceiptStatus::Queued { patch_id, frontier } => {
                return Err(WorkspaceError::stale_state(format!(
                    "Reconciled lens.land.submit (operationId={}) was queued as patch '{}' at {} without landing",
                    receipt.request_id, patch_id, frontier
                ))
                .with_details(json!({
                    "operationId": receipt.request_id,
                    "patchId": patch_id,
                    "frontier": frontier,
                    "status": "queued",
                })));
            }
            MutationReceiptStatus::Failed {
                error_code,
                message,
                retryable,
            } => {
                return Err(WorkspaceError::new(*error_code, message.clone()).with_details(json!({
                    "operationId": receipt.request_id,
                    "reconciled": true,
                    "retryable": retryable,
                })));
            }
            MutationReceiptStatus::Committed { patch_id: None, .. }
            | MutationReceiptStatus::InFlight => {
                return Err(WorkspaceError::stale_state(format!(
                    "Uncertain outcome for operation '{}': receipt lacks committed patch outcome",
                    receipt.request_id
                ))
                .with_details(json!({
                    "operationId": receipt.request_id,
                    "status": receipt.status,
                })));
            }
        }
    }
    match &receipt.status {
        MutationReceiptStatus::Committed {
            patch_id,
            frontier,
            log_index,
            patch_digest_sha512,
        } => Ok(json!({
            "ok": true,
            "reconciled": true,
            "fromCommitJournal": from_commit_journal,
            "operationId": receipt.request_id,
            "requestId": receipt.request_id,
            "patchId": patch_id,
            "frontier": frontier,
            "logIndex": log_index,
            "patchDigestSha512": patch_digest_sha512,
            "status": receipt.status,
        })),
        MutationReceiptStatus::Superposition {
            patch_id,
            node_id,
            frontier,
        } => Ok(json!({
            "ok": false,
            "reconciled": true,
            "fromCommitJournal": from_commit_journal,
            "operationId": receipt.request_id,
            "requestId": receipt.request_id,
            "status": "superposition",
            "patchId": patch_id,
            "nodeId": node_id,
            "frontier": frontier,
            "reason": format!(
                "Operation '{}' landed in a superposition on node '{}' at {}",
                receipt.request_id, node_id, frontier
            ),
        })),
        MutationReceiptStatus::Queued { patch_id, frontier } => Ok(json!({
            "ok": false,
            "queued": true,
            "reconciled": true,
            "fromCommitJournal": from_commit_journal,
            "operationId": receipt.request_id,
            "requestId": receipt.request_id,
            "status": "queued",
            "patchId": patch_id,
            "frontier": frontier,
            "reason": format!(
                "Operation '{}' was queued as patch '{}' at {} without proven commit",
                receipt.request_id, patch_id, frontier
            ),
        })),
        MutationReceiptStatus::Quarantined {
            patch_id,
            reason,
            frontier,
        } => Ok(json!({
            "ok": false,
            "reconciled": true,
            "fromCommitJournal": from_commit_journal,
            "operationId": receipt.request_id,
            "requestId": receipt.request_id,
            "status": "quarantined",
            "patchId": patch_id,
            "frontier": frontier,
            "reason": reason,
        })),
        MutationReceiptStatus::Failed {
            error_code,
            message,
            retryable,
        } => Err(WorkspaceError::new(*error_code, message.clone()).with_details(json!({
            "operationId": receipt.request_id,
            "reconciled": true,
            "retryable": retryable,
        }))),
        MutationReceiptStatus::InFlight => Err(WorkspaceError::stale_state(format!(
            "Uncertain outcome for operation '{}': mutation is still in flight",
            receipt.request_id
        ))
        .with_details(json!({
            "operationId": receipt.request_id,
            "status": receipt.status,
        }))),
    }
}

fn extract_patch_scope_metadata(
    ws: &KetWorkspaceServer,
    patch: &ket_core::CausalPatch,
) -> (Vec<String>, Vec<String>) {
    let mut modules = std::collections::BTreeSet::new();
    let mut nodes = std::collections::BTreeSet::new();
    for op in &patch.mutates {
        match op {
            ket_core::GraphOp::AddNode { node } => {
                modules.insert(node.module.to_string());
                nodes.insert(node.id.clone());
            }
            ket_core::GraphOp::MoveNode {
                node_id,
                target_module,
                ..
            } => {
                modules.insert(target_module.clone());
                if let Some(existing) = ws.repo.graph.get_node(node_id) {
                    modules.insert(existing.module.to_string());
                }
                nodes.insert(node_id.clone());
            }
            other => {
                let nid = other.target_node_id();
                if let Some(existing) = ws.repo.graph.get_node(nid) {
                    modules.insert(existing.module.to_string());
                }
                nodes.insert(nid.to_owned());
            }
        }
    }
    (modules.into_iter().collect(), nodes.into_iter().collect())
}

fn build_mcp_tool_event(
    ws: &KetWorkspaceServer,
    operation: &str,
    tool: &str,
    args: &Value,
    result: &Value,
    request_id: &str,
    verified_actor: &str,
) -> Value {
    let mut modules = std::collections::BTreeSet::new();
    let mut nodes = std::collections::BTreeSet::new();
    let mut tracks = std::collections::BTreeSet::new();

    let mut collect_target = |obj: &Value| {
        if let Some(m) = obj.get("module").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            modules.insert(m.to_owned());
        }
        if let Some(f) = obj.get("file").and_then(Value::as_str) {
            if let Some(m) = super::operations::infer_module_from_file_path(f) {
                modules.insert(m);
            }
        }
        for key in ["nodeId", "symbol"] {
            if let Some(raw) = obj.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                if let Some(resolved) = ws.resolve_symbol_alias(raw) {
                    if let Some(node) = ws.repo.graph.get_node(&resolved) {
                        modules.insert(node.module.to_string());
                        nodes.insert(node.id.clone());
                        continue;
                    }
                }
                if let Some((m, _)) = raw.split_once("::") {
                    modules.insert(m.to_owned());
                }
                nodes.insert(raw.to_owned());
            }
        }
        for key in ["targetTrack", "track", "baseTrack", "toTrack"] {
            if let Some(t) = obj.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                tracks.insert(t.to_owned());
            }
        }
    };

    collect_target(args);
    if let Some(changes) = args.get("changes").and_then(Value::as_array) {
        for item in changes {
            collect_target(item);
        }
    }

    let is_global_reset = matches!(tool, "ket_excise_actor" | "ket_security_response");
    let event_kind = if is_global_reset {
        if tool == "ket_excise_actor" {
            "security.excision"
        } else {
            "security.access_changed"
        }
    } else if result.get("status").and_then(Value::as_str) == Some("superposition") {
        "superposition.opened"
    } else if tool.starts_with("ket_proposal_") {
        "proposal.updated"
    } else if tool.starts_with("ket_track_") || tool == "ket_integrate" {
        "tracks"
    } else if tool.starts_with("ket_goal_") {
        "goal.updated"
    } else {
        "frontier.advanced"
    };

    json!({
        "operation": operation,
        "tool": tool,
        "eventKind": event_kind,
        "isGlobalReset": is_global_reset,
        "frontier": ws.repo.frontier_id(),
        "requestId": request_id,
        "actorId": verified_actor,
        "goalId": args.get("goalId").cloned().unwrap_or(Value::Null),
        "affectedModules": modules.into_iter().collect::<Vec<_>>(),
        "affectedNodes": nodes.into_iter().collect::<Vec<_>>(),
        "affectedTracks": tracks.into_iter().collect::<Vec<_>>(),
    })
}

fn worker_scope_for_caller(
    store: &CanonicalStoreIdentity,
    caller: &VerifiedCallerAuthority,
) -> WorkerIsolationScope {
    let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
    let authority_kind = match caller {
        VerifiedCallerAuthority::Human(_) => "human",
        VerifiedCallerAuthority::Agent(_) => "agent",
    };
    WorkerIsolationScope::new(
        store_key,
        store.workspace_id.clone(),
        caller.actor_id().to_owned(),
        authority_kind,
        caller.effective_policy_fingerprint(),
        caller.credential_digest(),
    )
}

fn extract_revoked_actor_target(operation: &str, payload: &Value) -> Option<String> {
    match operation {
        OP_LENS_CLOSE if payload.get("revoke").and_then(Value::as_bool).unwrap_or(false) => {
            payload
                .get("actorId")
                .or_else(|| payload.get("targetActor"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        }
        OP_MCP_TOOL_CALL => {
            let tool = payload.get("name").and_then(Value::as_str)?;
            if matches!(tool, "ket_excise_actor" | "ket_security_response") {
                let args = payload.get("arguments")?;
                args.get("targetActor")
                    .or_else(|| args.get("actorId"))
                    .or_else(|| args.get("actor"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            }
        }
        OP_MCP_RPC if payload.get("method").and_then(Value::as_str) == Some("tools/call") => {
            let tool = payload.pointer("/params/name").and_then(Value::as_str)?;
            if matches!(tool, "ket_excise_actor" | "ket_security_response") {
                let args = payload.pointer("/params/arguments")?;
                args.get("targetActor")
                    .or_else(|| args.get("actorId"))
                    .or_else(|| args.get("actor"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn map_materialization_err(err: &MaterializationError) -> WorkspaceError {
    match err.kind {
        MaterializationErrorKind::PermissionDenied => {
            WorkspaceError::permission_denied(err.to_string())
        }
        MaterializationErrorKind::InvalidPath
        | MaterializationErrorKind::ContainmentViolation
        | MaterializationErrorKind::AlreadyExists
        | MaterializationErrorKind::NotFound => {
            WorkspaceError::invalid_invocation(err.to_string())
        }
        MaterializationErrorKind::Integrity => WorkspaceError::integrity_error(err.to_string()),
        MaterializationErrorKind::StorageFailure => WorkspaceError::resource_limit(err.to_string()),
        MaterializationErrorKind::Unsupported
        | MaterializationErrorKind::Interrupted
        | MaterializationErrorKind::Io => WorkspaceError::general(err.to_string()),
    }
}

/// Default replay buffer capacity per store inside the per-user service.
pub const DEFAULT_SERVICE_EVENT_REPLAY_CAPACITY: usize = DEFAULT_EVENT_REPLAY_CAPACITY;
