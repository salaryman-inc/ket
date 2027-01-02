//! High-level authenticated client and backend selector for the optional per-user service (`#408`).
//!
//! Uses `#410` session caller pinning, full [`StoreRequestBinding`], separate human/agent
//! cryptographic [`CallerCredential`] proofs, durable reconciliation, and bound cursors.

use super::background_sync::{
    BackgroundSyncStatusEntry, BackgroundSyncSummary, QueueSubmissionOutcome,
};
use super::speculative_warmup::{
    SpeculativeWarmupLimits, SpeculativeWarmupSummary, WarmupWorkspaceStatusEntry,
};
use super::operations::{
    BackgroundSyncDisableRequest, BackgroundSyncEnrollRequest, BackgroundSyncOfflineControlRequest,
    BackgroundSyncQueueSubmissionRequest, BackgroundSyncStatusRequest,
    BackgroundSyncStatusResponse, BackgroundSyncTriggerRequest, CallerSigner, DrainControlRequest,
    DrainControlResponse, DryCheckRequest, LandChangeSetOutcomeResponse,
    LandChangeSetSubmitRequest, LandSubmitRequest, McpToolCallRequest, RegisterStoreRequest,
    RegisterStoreResponse, ServiceStatusReport, ServiceWorkspaceDiagnostics, SubscribeRequest,
    SubscribeResponse, OP_BACKGROUND_SYNC_DISABLE, OP_BACKGROUND_SYNC_ENROLL,
    OP_BACKGROUND_SYNC_QUEUE_SUBMISSION, OP_BACKGROUND_SYNC_STATUS, OP_BACKGROUND_SYNC_TRIGGER,
    OP_GOAL_POLICY, OP_LENS_CLOSE, OP_LENS_INSPECT, OP_LENS_LAND_CLEAN_RESOLUTION,
    OP_LENS_LAND_PATCH, OP_LENS_LAND_PREPARE, OP_LENS_LAND_RECONCILE, OP_LENS_LAND_SUBMIT,
    OP_LENS_LAND_SUBMIT_CHANGE_SET, OP_LENS_LIST, OP_LENS_OPEN, OP_LENS_REFRESH_AFTER_RESOLVE,
    OP_LENS_SPAWN, OP_LENS_SWITCH_GOAL, OP_LENS_SYNC_WORKTREE, OP_MCP_RPC, OP_MCP_TOOL_CALL,
    OP_PROPOSAL_BUNDLE, OP_RANGE_DIFF, OP_REMOTE_SYNC, OP_REVERT_PREPARE,
    OP_SUBSCRIPTION_SUBSCRIBE, OP_SUPERPOSITION_INSPECT,
    OP_REVERT_PREVIEW, OP_REVERT_SUBMIT,
    OP_WORKSPACE_CHECKOUT, OP_WORKSPACE_CHECK_EDIT, OP_WORKSPACE_CONTEXT, OP_WORKSPACE_DEPS,
    OP_WORKSPACE_DIAGNOSTICS, OP_WORKSPACE_DRY_CHECK, OP_WORKSPACE_FILESYSTEM_MATERIALIZE,
    OP_WORKSPACE_FILESYSTEM_PROBE, OP_WORKSPACE_GOALS, OP_WORKSPACE_INVENTORY,
    OP_WORKSPACE_LOG, OP_WORKSPACE_METRICS, OP_WORKSPACE_PLAN_STATE, OP_WORKSPACE_READINESS,
    OP_WORKSPACE_REMOTES, OP_WORKSPACE_STATUS, OP_WARMUP_DISABLE, OP_WARMUP_ENABLE, OP_WARMUP_NOTIFY_CHANGE,
    OP_WARMUP_STATUS, OP_WARMUP_TRIGGER, WarmupControlPolicyRequest, WarmupDisableRequest,
    WarmupEnableRequest, WarmupNotifyChangeRequest, WarmupNotifyChangeResponse,
    WarmupStatusResponse, WarmupTriggerRequest,
};
use super::parity::{
    GoalPolicyRequest, GoalsQueryRequest, InventoryRequest, LensCloseRequest, LensInspectRequest,
    LensOpenRequest, LensRefreshAfterResolveRequest, LensSwitchGoalRequest, ProposalBundleRequest,
    RangeDiffRequest, RevertPrepareRequest, RevertPrepareResponse, RevertPreviewIpcRequest,
    RevertSubmitRequest, SuperpositionInspectRequest,
    WorkspaceCheckoutRequest, WorkspaceDepsRequest, WorkspaceLogRequest, WorkspacePlanStateRequest,
    WorkspaceRemotesRequest,
};
use super::runtime::{compute_control_mac, verify_control_mac, ServiceControlDescriptor};
use crate::server::{
    DaemonLensSpawnRequest, DaemonLensSpawnResponse, DaemonRemoteSyncRequest,
    DaemonRemoteSyncResponse, DaemonSyncWorktreeRequest, DaemonSyncWorktreeResponse,
    DaemonWorkspaceContext, LifecycleClock,
};
use crate::service_ipc::{
    compute_payload_digest_sha512, connect_or_select_backend, random_hex,
    AuthenticatedDispatchEnvelope, BoundServiceRequest, BoundedWaitPolicy, CallerBinding,
    CanonicalStoreIdentity, CursorResetReason, DrainReason, NegotiationOffer,
    OwnershipCoordinator, ReconcileReceiptRequest, ReconciliationOutcome,
    ResumeSubscriptionRequest, ResumeSubscriptionResponse, SelectedBackendClient,
    ServiceHealthResponse, ServiceIpcClient, ServiceModePolicy, StoreRequestBinding,
    SubscriptionFilter,
};
use crate::workspace::{
    DaemonCleanResolutionRequest, DaemonCleanResolutionResponse, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandPrepareResponse, DaemonLandReconcileRequest,
    DaemonLandReconcileResponse, LensCheckEditReport, LensCheckEditRequest, LensCheckReport,
    LensPatchOutcome, LensPatchSubmission, WorkspaceFilesystemMaterializeRequest,
    WorkspaceFilesystemProbeRequest,
    WorkspaceReadinessReport, WorkspaceReadinessRequest,
};
use crate::{
    generate_operation_id, WorkspaceError, WorkspaceErrorCode, WorkspaceResult,
    IPC_ERROR_PAYLOAD_HEADER,
};
use ket_core::CausalPatch;
use ket_crypto::ShortLivedCert;
use ket_lang::{FilesystemCapabilityReport, MaterializationOutcome};
use ket_workspace_host::{discover_local_store, DiscoveryTrigger, HostError, SweepReport};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;

const HEADER_CONTROL_MAC: &str = "x-ket-control-mac";
const HEADER_CONTROL_NONCE: &str = "x-ket-control-nonce";
const DEFAULT_CONTROL_TIMEOUT_SECS: u64 = 15;

/// Result of backend selection for a local CLI or MCP invocation.
#[derive(Debug)]
pub enum UserServiceBackend {
    /// Standalone embedded execution (`ServiceModePolicy::Disabled`).
    Embedded,
    /// Authenticated per-user service client (`ServiceModePolicy::Enabled`, fail-closed).
    Service(Box<UserServiceClient>),
}

/// Authenticated per-user service client combining `#410` [`ServiceIpcClient`] with the
/// service's HMAC-authenticated control plane.
pub struct UserServiceClient {
    state_dir: PathBuf,
    ipc: ServiceIpcClient,
    client_id: String,
    caller_id: String,
}

impl std::fmt::Debug for UserServiceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserServiceClient")
            .field("state_dir", &self.state_dir)
            .field("client_id", &self.client_id)
            .field("caller_id", &self.caller_id)
            .field("service_id", &self.ipc.session().service_id)
            .field("service_epoch", &self.ipc.session().service_epoch)
            .finish()
    }
}

/// Resolve a local repository path strictly upward into a [`CanonicalStoreIdentity`].
///
/// Accepts a repository root, alias, symlink, subdirectory, or detached lens (never scanning)
/// and produces an identity suitable for direct cold first-access IPC requests carrying full
/// [`StoreRequestBinding`].
pub fn resolve_local_store_identity(path: &Path) -> WorkspaceResult<CanonicalStoreIdentity> {
    let resolution = discover_local_store(path).map_err(HostError::into_workspace_error)?;
    let workspace_id = if let Some(id) = resolution.workspace_id {
        id
    } else {
        let ws = crate::KetWorkspaceServer::open_hosted_for_review(
            &resolution.store_root,
            None,
            crate::McpProfile::Full,
        )
        .map_err(WorkspaceError::from_legacy_message)?;
        ws.workspace_id()
    };
    CanonicalStoreIdentity::resolve(&resolution.store_root, &workspace_id)
}

/// Select the sole execution backend for `mode` with fail-closed semantics when enabled.
///
/// When `mode == ServiceModePolicy::Disabled`, returns [`UserServiceBackend::Embedded`] without
/// touching `state_dir` unless an active ownership fence or lock file already exists there
/// (in which case competing-owner checks still apply).
///
/// When `mode == ServiceModePolicy::Enabled`, NEVER silently falls back to embedded execution.
#[allow(clippy::too_many_arguments)]
pub fn connect_or_select_user_service(
    state_dir: &Path,
    mode: ServiceModePolicy,
    client_id: &str,
    caller_id: &str,
    offer: &NegotiationOffer,
    clock: &dyn LifecycleClock,
    wait_policy: BoundedWaitPolicy,
    sleep_between_probes: bool,
) -> WorkspaceResult<UserServiceBackend> {
    if mode == ServiceModePolicy::Disabled {
        let ownership_exists = state_dir.join("ownership.json").exists();
        let owner_lock_exists = state_dir.join("owner.lock").exists();
        if !ownership_exists && !owner_lock_exists {
            return Ok(UserServiceBackend::Embedded);
        }
    }
    let coordinator = OwnershipCoordinator::new(state_dir);
    match connect_or_select_backend(
        &coordinator,
        mode,
        client_id,
        caller_id,
        offer,
        clock,
        wait_policy,
        sleep_between_probes,
    )? {
        SelectedBackendClient::Embedded => Ok(UserServiceBackend::Embedded),
        SelectedBackendClient::Service(ipc) => Ok(UserServiceBackend::Service(Box::new(
            UserServiceClient {
                state_dir: state_dir.to_path_buf(),
                ipc: *ipc,
                client_id: client_id.to_owned(),
                caller_id: caller_id.to_owned(),
            },
        ))),
    }
}

impl UserServiceClient {
    /// Borrow the underlying `#410` [`ServiceIpcClient`].
    pub const fn ipc(&self) -> &ServiceIpcClient {
        &self.ipc
    }

    /// Return the authenticated client ID bound to this session.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Return the pinned caller ID bound to this session.
    pub fn caller_id(&self) -> &str {
        &self.caller_id
    }

    /// Return the active service fencing epoch.
    pub const fn service_epoch(&self) -> u64 {
        self.ipc.session().service_epoch
    }

    /// Return the negotiated protocol version.
    pub const fn protocol_version(&self) -> u32 {
        self.ipc.session().contract.protocol_version
    }

    /// Query authenticated `#410` service health (`GET /v1/health`).
    pub fn health(&self, clock: &dyn LifecycleClock) -> WorkspaceResult<ServiceHealthResponse> {
        self.ipc.health(clock)
    }

    /// Query live service status and multi-repository host telemetry without waking cold stores.
    pub fn status(&self) -> WorkspaceResult<ServiceStatusReport> {
        self.control_call("GET", "/control/status", Option::<&Value>::None)
    }

    /// Lazily discover and register a local path/alias/lens in Cold state without opening it.
    pub fn register_local_store(
        &self,
        path: &Path,
        trigger: DiscoveryTrigger,
    ) -> WorkspaceResult<RegisterStoreResponse> {
        let req = RegisterStoreRequest {
            path: path.to_path_buf(),
            trigger,
        };
        self.control_call("POST", "/control/register", Some(&req))
    }

    /// Trigger an immediate idle/pressure sweep on the running service.
    pub fn sweep_idle(&self) -> WorkspaceResult<SweepReport> {
        self.control_call("POST", "/control/sweep", Some(&json!({})))
    }

    /// Enter bounded drain fencing and wait for in-flight mutations to finish.
    pub fn drain(
        &self,
        reason: DrainReason,
        timeout_ms: u64,
    ) -> WorkspaceResult<DrainControlResponse> {
        let req = DrainControlRequest { reason, timeout_ms };
        self.control_call("POST", "/control/drain", Some(&req))
    }

    /// Request an intentional stop (`ket service stop`) while keeping enabled mode active.
    pub fn stop(&self) -> WorkspaceResult<Value> {
        self.control_call("POST", "/control/stop", Some(&json!({})))
    }

    /// Request bounded drain + disable release back to standalone mode (`ket service disable`).
    pub fn disable(&self) -> WorkspaceResult<Value> {
        self.control_call("POST", "/control/disable", Some(&json!({})))
    }

    /// Query all enrolled background sync pairs across the per-user service without waking cold stores.
    pub fn control_background_sync_status(&self) -> WorkspaceResult<BackgroundSyncStatusResponse> {
        self.control_call("GET", "/control/sync/status", Option::<&Value>::None)
    }

    /// Toggle global offline mode for background `KetKeep` synchronization across the per-user service.
    pub fn control_set_background_sync_offline(
        &self,
        offline: bool,
    ) -> WorkspaceResult<BackgroundSyncSummary> {
        let req = BackgroundSyncOfflineControlRequest { offline };
        self.control_call("POST", "/control/sync/offline", Some(&req))
    }

    /// Query global speculative warmup summary and opted-in workspaces without waking cold stores.
    pub fn control_warmup_status(&self) -> WorkspaceResult<WarmupStatusResponse> {
        self.control_call("GET", "/control/warmup/status", Option::<&Value>::None)
    }

    /// Update global speculative warmup resource limits or pause/resume toggle live.
    pub fn control_set_warmup_policy(
        &self,
        limits: SpeculativeWarmupLimits,
    ) -> WorkspaceResult<SpeculativeWarmupSummary> {
        let req = WarmupControlPolicyRequest { limits };
        self.control_call("POST", "/control/warmup/policy", Some(&req))
    }

    /// Explicitly opt `store` into speculative verification and/or workspace cache warming (`#414`).
    pub fn warmup_enable(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WarmupEnableRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::invalid_invocation(format!("Encode warmup.enable: {e}")))?;
        let val = self.dispatch_operation(store, signer, None, OP_WARMUP_ENABLE, payload, clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode warmup.enable: {e}")))
    }

    /// Disable speculative verification and cache warming for `store` (`#414`).
    pub fn warmup_disable(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WarmupDisableRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode warmup.disable: {e}"))
        })?;
        let val =
            self.dispatch_operation(store, signer, None, OP_WARMUP_DISABLE, payload, clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode warmup.disable: {e}")))
    }

    /// Inspect speculative warmup status and hit/waste/cost counters for `store` (`#414`).
    pub fn warmup_status(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let val =
            self.dispatch_operation(store, signer, None, OP_WARMUP_STATUS, json!({}), clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode warmup.status: {e}")))
    }

    /// Explicitly trigger speculative warmup for an opted-in `store` (`#414`).
    pub fn warmup_trigger(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WarmupTriggerRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<WarmupWorkspaceStatusEntry> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode warmup.trigger: {e}"))
        })?;
        let val =
            self.dispatch_operation(store, signer, None, OP_WARMUP_TRIGGER, payload, clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode warmup.trigger: {e}")))
    }

    /// Notify speculative warmup of relevant local filesystem changes in `lens_dir` (`#414`).
    pub fn warmup_notify_change(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WarmupNotifyChangeRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<WarmupNotifyChangeResponse> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode warmup.notify_change: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WARMUP_NOTIFY_CHANGE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode warmup.notify_change: {e}"))
        })
    }

    /// Explicitly enroll one `(repository, remote)` pair for background `KetKeep` synchronization.
    pub fn background_sync_enroll(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &BackgroundSyncEnrollRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BackgroundSyncStatusEntry> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode background sync enroll: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_BACKGROUND_SYNC_ENROLL,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode background sync enroll: {e}"))
        })
    }

    /// Disable background `KetKeep` synchronization for one `(repository, remote)` pair.
    pub fn background_sync_disable(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &BackgroundSyncDisableRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BackgroundSyncStatusEntry> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode background sync disable: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_BACKGROUND_SYNC_DISABLE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode background sync disable: {e}"))
        })
    }

    /// Query visible background synchronization status and freshness for one repository.
    pub fn background_sync_status(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &BackgroundSyncStatusRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BackgroundSyncStatusResponse> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode background sync status: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_BACKGROUND_SYNC_STATUS,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode background sync status: {e}"))
        })
    }

    /// Trigger one bounded background synchronization reconciliation pass for an enrolled pair.
    pub fn background_sync_trigger(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &BackgroundSyncTriggerRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BackgroundSyncStatusEntry> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Encode background sync trigger: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_BACKGROUND_SYNC_TRIGGER,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode background sync trigger: {e}"))
        })
    }

    /// Queue/submit an explicit signed proposal bundle with durable deduplication.
    pub fn background_sync_queue_submission(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &BackgroundSyncQueueSubmissionRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<QueueSubmissionOutcome> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::invalid_invocation(format!(
                "Encode background sync queue submission: {e}"
            ))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_BACKGROUND_SYNC_QUEUE_SUBMISSION,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Decode background sync queue submission: {e}"
            ))
        })
    }

    /// Build a [`BoundServiceRequest`] pinned to `(store, caller_id, client_id, service_epoch)`.
    pub fn build_bound_request(
        &self,
        store: &CanonicalStoreIdentity,
        request_id: String,
        operation: impl Into<String>,
        payload: Value,
    ) -> BoundServiceRequest<Value> {
        BoundServiceRequest {
            protocol_version: self.protocol_version(),
            service_epoch: self.service_epoch(),
            request_id,
            operation: operation.into(),
            store: StoreRequestBinding::from(store),
            caller: CallerBinding {
                caller_id: self.caller_id.clone(),
                client_id: self.client_id.clone(),
            },
            expected_frontier: None,
            payload,
        }
    }

    /// Dispatch a mutually authenticated, caller-pinned, full-store-bound operation signed
    /// client-side with `signer` (human key `PoP` or independent agent cert `PoP`).
    pub fn dispatch_operation(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        operation: &str,
        payload: Value,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        self.dispatch_operation_with_timeout(store, signer, request_id, operation, payload, clock, None)
    }

    /// Dispatch a mutually authenticated operation with an optional per-request timeout override.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_operation_with_timeout(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        operation: &str,
        payload: Value,
        clock: &dyn LifecycleClock,
        timeout: Option<Duration>,
    ) -> WorkspaceResult<Value> {
        let request_id = match request_id {
            Some(id) => id,
            None => generate_operation_id("svc").map_err(WorkspaceError::general)?,
        };
        let request = self.build_bound_request(store, request_id, operation, payload);
        let credential = signer.sign_dispatch(store, &request, clock)?;
        let envelope = AuthenticatedDispatchEnvelope {
            request,
            credential,
        };
        self.ipc.dispatch_with_timeout(&envelope, clock, timeout)
    }

    /// Reconcile an uncertain mutation via `POST /v1/receipts/reconcile` before any retry.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_mutation(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: &str,
        operation: &str,
        payload: &Value,
        expected_patch_digest_sha512: Option<String>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        let payload_digest_sha512 = compute_payload_digest_sha512(operation, payload)?;
        let request =
            self.build_bound_request(store, request_id.to_owned(), operation, json!({}));
        let credential = signer.sign_reconcile(
            store,
            &request,
            &payload_digest_sha512,
            expected_patch_digest_sha512.as_deref(),
            clock,
        )?;
        let req = ReconcileReceiptRequest {
            request,
            payload_digest_sha512,
            expected_patch_digest_sha512,
            credential,
        };
        self.ipc.reconcile_receipt(&req, clock)
    }

    /// Open a new bound subscription cursor for `store`.
    pub fn subscribe(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        module_filter: Option<String>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<SubscribeResponse> {
        let req = SubscribeRequest {
            module_filter,
            filter: None,
        };
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode subscribe request: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_SUBSCRIPTION_SUBSCRIBE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode subscribe response: {e}"))
        })
    }

    /// Open a new bound subscription cursor with a structured [`SubscriptionFilter`].
    pub fn subscribe_filtered(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        filter: SubscriptionFilter,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<SubscribeResponse> {
        filter.validate()?;
        let module_filter = filter.is_legacy_module_only().then(|| filter.module.clone()).flatten();
        let req = SubscribeRequest {
            module_filter,
            filter: Some(filter),
        };
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode subscribe request: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_SUBSCRIPTION_SUBSCRIBE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode subscribe response: {e}"))
        })
    }

    /// Return `true` when the connected per-user service negotiated authenticated bounded
    /// blocking subscription delivery (`ServiceCapability::BlockingSubscriptionDelivery`).
    pub fn supports_blocking_subscription_delivery(&self) -> bool {
        self.ipc
            .session()
            .contract
            .supports(&crate::service_ipc::ServiceCapability::BlockingSubscriptionDelivery)
    }

    /// Resume an existing bound subscription cursor (`POST /v1/subscriptions/resume`).
    pub fn resume_subscription(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        cursor_token: String,
        module_filter: Option<String>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        let request_id = generate_operation_id("sub").map_err(WorkspaceError::general)?;
        let request =
            self.build_bound_request(store, request_id, "subscription.resume", json!({}));
        let credential = signer.sign_resume(
            store,
            &request,
            &cursor_token,
            module_filter.as_deref(),
            clock,
        )?;
        let req = ResumeSubscriptionRequest {
            request,
            cursor_token,
            module_filter,
            filter: None,
            max_events: None,
            max_bytes: None,
            wait_timeout_ms: None,
            credential,
        };
        self.ipc.resume_subscription(&req, clock)
    }

    /// Resume an existing bound subscription cursor with a structured [`SubscriptionFilter`]
    /// and bounded `max_events`/`max_bytes` backpressure controls.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_subscription_with_options(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        cursor_token: String,
        filter: Option<SubscriptionFilter>,
        max_events: Option<usize>,
        max_bytes: Option<usize>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        self.resume_subscription_blocking(
            store,
            signer,
            cursor_token,
            filter,
            max_events,
            max_bytes,
            None,
            clock,
            None,
        )
    }

    /// Resume an existing bound subscription cursor with optional bounded blocking wait
    /// (`wait_timeout_ms`) and event-driven client cancellation (`cancel`).
    #[allow(clippy::too_many_arguments)]
    pub fn resume_subscription_blocking(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        cursor_token: String,
        filter: Option<SubscriptionFilter>,
        max_events: Option<usize>,
        max_bytes: Option<usize>,
        wait_timeout_ms: Option<u64>,
        clock: &dyn LifecycleClock,
        cancel: Option<&crate::workspace::SubscriberCancelSignal>,
    ) -> WorkspaceResult<ResumeSubscriptionResponse> {
        if let Some(ref f) = filter {
            f.validate()?;
        }
        let module_filter = filter
            .as_ref()
            .filter(|f| f.is_legacy_module_only())
            .and_then(|f| f.module.clone());
        let request_id = generate_operation_id("sub").map_err(WorkspaceError::general)?;
        let request =
            self.build_bound_request(store, request_id, "subscription.resume", json!({}));
        let credential = signer.sign_resume_with_wait(
            store,
            &request,
            &cursor_token,
            module_filter.as_deref(),
            filter.as_ref(),
            max_events,
            max_bytes,
            wait_timeout_ms,
            clock,
        )?;
        let req = ResumeSubscriptionRequest {
            request,
            cursor_token,
            module_filter,
            filter,
            max_events,
            max_bytes,
            wait_timeout_ms,
            credential,
        };
        self.ipc.resume_subscription_cancellable(&req, clock, cancel)
    }

    /// Fetch [`DaemonWorkspaceContext`] for `store`.
    pub fn workspace_context(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonWorkspaceContext> {
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_CONTEXT,
            json!({}),
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode workspace context: {e}"))
        })
    }

    /// Fetch workspace status (`ket_status`) for `store`.
    pub fn workspace_status(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        args: Value,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_STATUS, args, clock)
    }

    /// Fetch strictly caller-scoped pressure, queueing, and worker diagnostics for `store`.
    pub fn workspace_diagnostics(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ServiceWorkspaceDiagnostics> {
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_DIAGNOSTICS,
            json!({}),
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Decode scoped workspace diagnostics: {e}"
            ))
        })
    }

    /// Evaluate fast single-file `check_edit` for `store`.
    pub fn check_edit(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &LensCheckEditRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<LensCheckEditReport> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode check_edit: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_CHECK_EDIT,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode check_edit: {e}")))
    }

    /// Execute dry-run `ket check` verification through the per-user service.
    pub fn dry_check(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &DryCheckRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<LensCheckReport> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode dry_check: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_DRY_CHECK,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode dry_check: {e}")))
    }

    /// Prepare unsigned lens landing batches on the per-user service.
    pub fn prepare_lens_land(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &DaemonLandPrepareRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonLandPrepareResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode land prepare: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_LENS_LAND_PREPARE,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode land prepare: {e}")))
    }

    /// Build the next unsigned lens patch on the per-user service.
    pub fn build_next_lens_patch(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &DaemonLandPatchRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<CausalPatch> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode land patch: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_LENS_LAND_PATCH,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode land patch: {e}")))
    }

    /// Submit a client-signed lens patch with a durable `request_id` (`ket.operationId`).
    #[allow(clippy::too_many_arguments)]
    pub fn land_with_options(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: String,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<LensPatchOutcome> {
        self.land_with_evidence(store, signer, request_id, patch, cert, fresh, clock)
            .map(|submission| submission.outcome)
    }

    /// Submit a client-signed lens patch with a durable `request_id` (`ket.operationId`),
    /// returning the solver outcome together with any actual verification evidence summary.
    #[allow(clippy::too_many_arguments)]
    pub fn land_with_evidence(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: String,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<LensPatchSubmission> {
        let req = LandSubmitRequest {
            patch: patch.clone(),
            cert: cert.cloned(),
            fresh,
            diagnostic_options: ket_core::DiagnosticOptions::default(),
        };
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode land submit: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            Some(request_id),
            OP_LENS_LAND_SUBMIT,
            payload,
            clock,
        )?;
        let submission: LensPatchSubmission = serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode land submit: {e}")))?;
        Ok(LensPatchSubmission::new(
            submission.outcome,
            submission.evidence,
        ))
    }

    /// Submit a client-signed `ket-change-set-v1` lens change set with a durable `request_id`
    /// (`ket.operationId`).
    pub fn land_change_set_with_options(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: String,
        req: &LandChangeSetSubmitRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<LandChangeSetOutcomeResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode change-set land submit: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            Some(request_id),
            OP_LENS_LAND_SUBMIT_CHANGE_SET,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode change-set land submit: {e}"))
        })
    }

    /// Prepare a clean auto-resolution candidate for client-side verification and signing.
    pub fn prepare_clean_resolution(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &DaemonCleanResolutionRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonCleanResolutionResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode clean resolution: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_LENS_LAND_CLEAN_RESOLUTION,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode clean resolution: {e}"))
        })
    }

    /// Reconcile a local lens directory against the service's committed Frontier.
    pub fn reconcile_lens_land(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &DaemonLandReconcileRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonLandReconcileResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode land reconcile: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_LENS_LAND_RECONCILE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode land reconcile: {e}"))
        })
    }

    /// Sync a local lens working directory through the per-user service.
    pub fn sync_worktree(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &DaemonSyncWorktreeRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonSyncWorktreeResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode sync worktree: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_LENS_SYNC_WORKTREE,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode sync worktree: {e}")))
    }

    /// Execute remote sync through the per-user service while keeping private keys client-side.
    pub fn remote_sync(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        req: &DaemonRemoteSyncRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonRemoteSyncResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode remote sync: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            request_id,
            OP_REMOTE_SYNC,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode remote sync: {e}")))
    }

    /// Register a client-signed agent cert and materialize its scoped lens via the service.
    pub fn spawn_lens(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        req: &DaemonLensSpawnRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<DaemonLensSpawnResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode spawn lens: {e}")))?;
        let val = self.dispatch_operation(
            store,
            signer,
            request_id,
            OP_LENS_SPAWN,
            payload,
            clock,
        )?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode spawn lens: {e}")))
    }

    /// Invoke a single workspace MCP tool through the per-user service.
    pub fn call_tool(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        name: &str,
        arguments: Value,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(McpToolCallRequest {
            name: name.to_owned(),
            arguments,
        })
        .map_err(|e| WorkspaceError::general(format!("Encode mcp.tool_call: {e}")))?;
        self.dispatch_operation(store, signer, request_id, OP_MCP_TOOL_CALL, payload, clock)
    }

    /// Dispatch a JSON-RPC 2.0 MCP request through the per-user service.
    pub fn call_mcp_rpc(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        rpc_request: Value,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        self.call_mcp_rpc_with_timeout(store, signer, request_id, rpc_request, clock, None)
    }

    /// Dispatch a JSON-RPC 2.0 MCP request with an optional per-request timeout override.
    pub fn call_mcp_rpc_with_timeout(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        rpc_request: Value,
        clock: &dyn LifecycleClock,
        timeout: Option<Duration>,
    ) -> WorkspaceResult<Value> {
        self.dispatch_operation_with_timeout(
            store,
            signer,
            request_id,
            OP_MCP_RPC,
            rpc_request,
            clock,
            timeout,
        )
    }

    /// Inspect local lens status or local diff (`ket status` / local `ket diff`).
    pub fn lens_inspect(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &LensInspectRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode lens.inspect: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_LENS_INSPECT, payload, clock)
    }

    /// Compute range diff between two refs (`ket diff FROM..TO`).
    pub fn range_diff(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &RangeDiffRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode range_diff: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_RANGE_DIFF, payload, clock)
    }

    /// Export one page of dependency inventory (`ket inventory`).
    pub fn inventory(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &InventoryRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode inventory: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_INVENTORY, payload, clock)
    }

    /// Inspect verified signed audit log or one revision (`ket log` / `ket show`).
    pub fn workspace_log(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceLogRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode log: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_LOG, payload, clock)
    }

    /// Inspect or export a frontier, track, or release (`ket checkout`).
    pub fn workspace_checkout(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceCheckoutRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode checkout: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_CHECKOUT, payload, clock)
    }

    /// Fetch workspace telemetry summary (`ket metrics`).
    pub fn workspace_metrics(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_METRICS, json!({}), clock)
    }

    /// Query workspace Goals (`ket goal list` / `ket goal show`).
    pub fn workspace_goals(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &GoalsQueryRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode goals: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_GOALS, payload, clock)
    }

    /// Update workspace Goal policy (`ket goal policy`).
    pub fn set_goal_policy(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        explicit: bool,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(GoalPolicyRequest { explicit })
            .map_err(|e| WorkspaceError::general(format!("Encode goal.policy: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_GOAL_POLICY, payload, clock)
    }

    /// Bind an existing Goal to a local lens manifest (`ket goal switch`).
    pub fn switch_lens_goal(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &LensSwitchGoalRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode lens.switch_goal: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_LENS_SWITCH_GOAL, payload, clock)
    }

    /// Open a local human lens (`ket open`).
    pub fn open_lens(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &LensOpenRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode lens.open: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_LENS_OPEN, payload, clock)
    }

    /// Probe native copy-on-write and fallback capabilities between the workspace source tree
    /// and `req.destination_dir` through the per-user service.
    pub fn probe_workspace_filesystem(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceFilesystemProbeRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<FilesystemCapabilityReport> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::general(format!("Encode workspace.filesystem.probe: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_FILESYSTEM_PROBE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Decode filesystem capability report: {e}"
            ))
        })
    }

    /// Safely materialize an authorized workspace source file into `req.destination_root`
    /// through the per-user service using verified native cloning with private-copy fallback.
    pub fn materialize_workspace_file(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceFilesystemMaterializeRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<MaterializationOutcome> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::general(format!("Encode workspace.filesystem.materialize: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_FILESYSTEM_MATERIALIZE,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode materialization outcome: {e}"))
        })
    }

    /// Run bounded, non-mutating workspace readiness and environment preflight checks (`#417`)
    /// through the authenticated per-user service.
    pub fn workspace_readiness(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceReadinessRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<WorkspaceReadinessReport> {
        let payload = serde_json::to_value(req).map_err(|e| {
            WorkspaceError::general(format!("Encode workspace.readiness: {e}"))
        })?;
        let val = self.dispatch_operation(
            store,
            signer,
            None,
            OP_WORKSPACE_READINESS,
            payload,
            clock,
        )?;
        serde_json::from_value(val).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Decode workspace readiness report: {e}"
            ))
        })
    }

    /// List registered lenses (`ket lens list`).
    pub fn list_lenses(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        self.dispatch_operation(store, signer, None, OP_LENS_LIST, json!({}), clock)
    }

    /// Preview or close a local lens (`ket lens close`).
    pub fn close_lens(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &LensCloseRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode lens.close: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_LENS_CLOSE, payload, clock)
    }

    /// Inspect an active superposition target for client-signed `ket resolve`.
    pub fn inspect_superposition(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &SuperpositionInspectRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode superposition.inspect: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_SUPERPOSITION_INSPECT, payload, clock)
    }

    /// Refresh a local lens manifest after `ket resolve` lands.
    pub fn refresh_lens_after_resolve(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &LensRefreshAfterResolveRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode lens.refresh_after_resolve: {e}")))?;
        self.dispatch_operation(
            store,
            signer,
            None,
            OP_LENS_REFRESH_AFTER_RESOLVE,
            payload,
            clock,
        )
    }

    /// Preview a frontier-pinned selective patch or whole-change-set revert (`ket revert --dry-run`).
    pub fn preview_revert(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &RevertPreviewIpcRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<crate::RevertPreview> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode revert.preview: {e}")))?;
        let val = self.dispatch_operation(store, signer, None, OP_REVERT_PREVIEW, payload, clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode revert.preview: {e}")))
    }

    /// Prepare a verified unsigned inverse patch or change set for client-signed `ket revert`.
    pub fn prepare_revert(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &RevertPrepareRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<RevertPrepareResponse> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode revert.prepare: {e}")))?;
        let val = self.dispatch_operation(store, signer, None, OP_REVERT_PREPARE, payload, clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode revert.prepare: {e}")))
    }

    /// Submit a client-signed inverse change set or v1 inverse patch(es) (`ket revert` execution).
    pub fn submit_revert(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        req: &RevertSubmitRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<crate::RevertExecutionOutcome> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode revert.submit: {e}")))?;
        let val =
            self.dispatch_operation(store, signer, request_id, OP_REVERT_SUBMIT, payload, clock)?;
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode revert.submit: {e}")))
    }

    /// Execute a proposal bundle operation (`ket proposal export|import|review-bundle|...`).
    pub fn proposal_bundle(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        request_id: Option<String>,
        req: &ProposalBundleRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode proposal.bundle: {e}")))?;
        self.dispatch_operation(store, signer, request_id, OP_PROPOSAL_BUNDLE, payload, clock)
    }

    /// Inspect or synchronize local dependency environments (`ket deps`).
    pub fn workspace_deps(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceDepsRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode workspace.deps: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_DEPS, payload, clock)
    }

    /// List or update named remotes (`ket remote`).
    pub fn workspace_remotes(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspaceRemotesRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode workspace.remotes: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_REMOTES, payload, clock)
    }

    /// Fetch lightweight plan preflight state (`ket track delete` / `ket excise`).
    pub fn workspace_plan_state(
        &self,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        req: &WorkspacePlanStateRequest,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<Value> {
        let payload = serde_json::to_value(req)
            .map_err(|e| WorkspaceError::general(format!("Encode workspace.plan_state: {e}")))?;
        self.dispatch_operation(store, signer, None, OP_WORKSPACE_PLAN_STATE, payload, clock)
    }

    fn control_call<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> WorkspaceResult<R> {
        let desc = ServiceControlDescriptor::load(&self.state_dir)?;
        if desc.service_id != self.ipc.session().service_id
            || desc.service_epoch != self.ipc.session().service_epoch
        {
            return Err(WorkspaceError::stale_state(format!(
                "Control descriptor '{}' (epoch {}) does not match active session '{}' (epoch {})",
                desc.service_id,
                desc.service_epoch,
                self.ipc.session().service_id,
                self.ipc.session().service_epoch
            )));
        }
        let secret = desc.secret_bytes()?;
        let body_bytes = match body {
            Some(b) => serde_json::to_vec(b)
                .map_err(|e| WorkspaceError::general(format!("Encode control body: {e}")))?,
            None => Vec::new(),
        };
        let nonce = random_hex(16)?;
        let mac = compute_control_mac(
            &secret,
            &desc.service_id,
            desc.service_epoch,
            method,
            path,
            &nonce,
            &body_bytes,
        );
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(DEFAULT_CONTROL_TIMEOUT_SECS)))
            .build()
            .into();
        let url = format!("{}{path}", desc.addr);
        let mut resp = if method == "GET" {
            agent
                .get(&url)
                .header(HEADER_CONTROL_NONCE, &nonce)
                .header(HEADER_CONTROL_MAC, &mac)
                .call()
                .map_err(|e| {
                    WorkspaceError::service_unavailable(format!("Service control {path}: {e}"))
                })?
        } else {
            agent
                .post(&url)
                .header("Content-Type", "application/json")
                .header(HEADER_CONTROL_NONCE, &nonce)
                .header(HEADER_CONTROL_MAC, &mac)
                .send(body_bytes.as_slice())
                .map_err(|e| {
                    WorkspaceError::service_unavailable(format!("Service control {path}: {e}"))
                })?
        };
        let status = resp.status().as_u16();
        let resp_bytes = resp.body_mut().read_to_vec().map_err(|e| {
            WorkspaceError::service_unavailable(format!("Read control response ({path}): {e}"))
        })?;
        if let Some(resp_mac) = resp
            .headers()
            .get(HEADER_CONTROL_MAC)
            .and_then(|v| v.to_str().ok())
        {
            verify_control_mac(
                &secret,
                &desc.service_id,
                desc.service_epoch,
                "RESP",
                path,
                &nonce,
                &resp_bytes,
                resp_mac,
            )?;
        } else if (200..300).contains(&status) {
            return Err(WorkspaceError::permission_denied(
                "Missing X-Ket-Control-Mac header on service control response",
            ));
        }
        if !(200..300).contains(&status) {
            if let Some(encoded) = resp
                .headers()
                .get(IPC_ERROR_PAYLOAD_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                if let Some(err) = WorkspaceError::decode_header_payload(encoded) {
                    return Err(err);
                }
            }
            if let Ok(val) = serde_json::from_slice::<Value>(&resp_bytes) {
                if let Some(ket_err) = val.get("ketError") {
                    if let Ok(parsed) = serde_json::from_value::<WorkspaceError>(ket_err.clone()) {
                        return Err(parsed);
                    }
                }
                if let Some(msg) = val.get("error").and_then(Value::as_str) {
                    return Err(WorkspaceError::from_http_status(status, msg));
                }
            }
            return Err(WorkspaceError::from_http_status(
                status,
                format!("Service control request {path} failed with HTTP {status}"),
            ));
        }
        serde_json::from_slice(&resp_bytes).map_err(|e| {
            WorkspaceError::service_unavailable(format!("Decode control response ({path}): {e}"))
        })
    }
}

const MAX_CONSUMER_SEEN_EVENT_IDS: usize = 4096;

/// Observable freshness and authorization state of a [`ServiceEventConsumer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceConsumerState {
    Uninitialized,
    Synchronized,
    Stale { reason: CursorResetReason },
    Revoked { reason: String },
}

/// Outcome of one [`ServiceEventConsumer::poll_batch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEventBatch {
    /// Delivered deduplicated authorized events in strictly increasing `seq` order.
    Events {
        events: Vec<Value>,
        has_more: bool,
        truncated: bool,
        duplicates_ignored: usize,
        earliest_available_seq: u64,
        latest_seq: u64,
    },
    /// Gap, restart/upgrade rollover, excision, or policy/scope change requires client reconciliation.
    ResetRequired {
        reason: CursorResetReason,
        current_frontier: String,
        earliest_available_seq: u64,
        latest_seq: u64,
    },
    /// Caller's credentials or permissions were revoked or denied live by the service.
    Revoked { reason: String },
}

/// Idempotent client-side consumer for scoped, resumable per-user service semantic events.
///
/// Deduplicates duplicate deliveries across retries or reconnects by `(streamEpoch, seq)` and
/// `eventId`, tracks explicit `Stale` and `Revoked` transitions, and supports bounded
/// `max_events`/`max_bytes` backpressure pagination.
#[derive(Debug, Clone)]
pub struct ServiceEventConsumer {
    filter: SubscriptionFilter,
    state: ServiceConsumerState,
    cursor_token: Option<String>,
    stream_epoch: Option<String>,
    last_seq: u64,
    max_events: Option<usize>,
    max_bytes: Option<usize>,
    seen_event_ids: BTreeSet<String>,
    seen_event_order: VecDeque<String>,
    duplicates_ignored: usize,
}

impl ServiceEventConsumer {
    /// Construct a new consumer for `filter`.
    pub const fn new(filter: SubscriptionFilter) -> Self {
        Self {
            filter,
            state: ServiceConsumerState::Uninitialized,
            cursor_token: None,
            stream_epoch: None,
            last_seq: 0,
            max_events: None,
            max_bytes: None,
            seen_event_ids: BTreeSet::new(),
            seen_event_order: VecDeque::new(),
            duplicates_ignored: 0,
        }
    }

    /// Configure bounded `max_events` and `max_bytes` backpressure limits per batch.
    #[must_use]
    pub const fn with_bounds(
        mut self,
        max_events: Option<usize>,
        max_bytes: Option<usize>,
    ) -> Self {
        self.max_events = max_events;
        self.max_bytes = max_bytes;
        self
    }

    /// Return the consumer's current freshness/authorization state.
    pub const fn state(&self) -> &ServiceConsumerState {
        &self.state
    }

    /// Return the current bound cursor token, if subscribed.
    pub fn cursor_token(&self) -> Option<&str> {
        self.cursor_token.as_deref()
    }

    /// Return the total number of duplicate event deliveries safely ignored.
    pub const fn duplicates_ignored(&self) -> usize {
        self.duplicates_ignored
    }

    /// Replace the stored cursor token (for testing retry/duplicate replay or gap recovery).
    pub fn set_cursor_token(&mut self, token: String) {
        self.cursor_token = Some(token);
    }

    /// Mark the consumer synchronized after completing client-side snapshot reconciliation.
    pub fn mark_reconciled(&mut self) {
        if matches!(self.state, ServiceConsumerState::Stale { .. }) {
            self.state = ServiceConsumerState::Synchronized;
        }
    }

    /// Open a fresh bound subscription cursor anchored at the store's latest committed state.
    pub fn subscribe(
        &mut self,
        client: &UserServiceClient,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<SubscribeResponse> {
        match client.subscribe_filtered(store, signer, self.filter.clone(), clock) {
            Ok(resp) => {
                self.cursor_token = Some(resp.cursor_token.clone());
                self.stream_epoch = Some(resp.cursor.stream_epoch.clone());
                self.last_seq = resp.cursor.seq;
                self.state = ServiceConsumerState::Synchronized;
                Ok(resp)
            }
            Err(err) => {
                if err.code == WorkspaceErrorCode::PermissionDenied {
                    self.state = ServiceConsumerState::Revoked {
                        reason: err.message().to_owned(),
                    };
                }
                Err(err)
            }
        }
    }

    fn record_unique_event(&mut self, ev: &Value) -> bool {
        let Some(event_id) = ev.get("eventId").and_then(Value::as_str) else {
            return true;
        };
        if !self.seen_event_ids.insert(event_id.to_owned()) {
            self.duplicates_ignored = self.duplicates_ignored.saturating_add(1);
            return false;
        }
        self.seen_event_order.push_back(event_id.to_owned());
        while self.seen_event_order.len() > MAX_CONSUMER_SEEN_EVENT_IDS {
            if let Some(old) = self.seen_event_order.pop_front() {
                self.seen_event_ids.remove(&old);
            }
        }
        true
    }

    /// Resume the bound subscription for one bounded batch, deduplicating replayed events.
    pub fn poll_batch(
        &mut self,
        client: &UserServiceClient,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ServiceEventBatch> {
        self.resume_batch_internal(client, store, signer, None, clock, None)
    }

    /// Block up to `wait_timeout_ms` on the per-user service for one bounded batch of newly
    /// committed authorized events, deduplicating replayed events and supporting event-driven
    /// client cancellation via `cancel`.
    pub fn wait_batch(
        &mut self,
        client: &UserServiceClient,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        wait_timeout_ms: u64,
        clock: &dyn LifecycleClock,
        cancel: Option<&crate::workspace::SubscriberCancelSignal>,
    ) -> WorkspaceResult<ServiceEventBatch> {
        self.resume_batch_internal(client, store, signer, Some(wait_timeout_ms), clock, cancel)
    }

    fn resume_batch_internal(
        &mut self,
        client: &UserServiceClient,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        wait_timeout_ms: Option<u64>,
        clock: &dyn LifecycleClock,
        cancel: Option<&crate::workspace::SubscriberCancelSignal>,
    ) -> WorkspaceResult<ServiceEventBatch> {
        let Some(token) = self.cursor_token.clone() else {
            return Err(WorkspaceError::invalid_invocation(
                "ServiceEventConsumer has no cursor token; call subscribe() first",
            ));
        };
        let filter_arg = (!self.filter.is_empty()).then(|| self.filter.clone());
        match client.resume_subscription_blocking(
            store,
            signer,
            token,
            filter_arg,
            self.max_events,
            self.max_bytes,
            wait_timeout_ms,
            clock,
            cancel,
        ) {
            Ok(ResumeSubscriptionResponse::Replay {
                events,
                next_cursor_token,
                next_cursor,
                has_more,
                truncated,
                earliest_available_seq,
                latest_seq,
            }) => {
                self.cursor_token = Some(next_cursor_token);
                self.stream_epoch = Some(next_cursor.stream_epoch);
                self.last_seq = next_cursor.seq;
                self.state = ServiceConsumerState::Synchronized;

                let before_dups = self.duplicates_ignored;
                let mut unique = Vec::with_capacity(events.len());
                for ev in events {
                    if self.record_unique_event(&ev) {
                        unique.push(ev);
                    }
                }
                let batch_dups = self.duplicates_ignored.saturating_sub(before_dups);
                Ok(ServiceEventBatch::Events {
                    events: unique,
                    has_more,
                    truncated,
                    duplicates_ignored: batch_dups,
                    earliest_available_seq,
                    latest_seq,
                })
            }
            Ok(ResumeSubscriptionResponse::ResetRequired {
                reason,
                current_frontier,
                earliest_available_seq,
                latest_seq,
                fresh_cursor_token,
                fresh_cursor,
            }) => {
                self.cursor_token = Some(fresh_cursor_token);
                self.stream_epoch = Some(fresh_cursor.stream_epoch);
                self.last_seq = fresh_cursor.seq;
                self.state = ServiceConsumerState::Stale {
                    reason: reason.clone(),
                };
                Ok(ServiceEventBatch::ResetRequired {
                    reason,
                    current_frontier,
                    earliest_available_seq,
                    latest_seq,
                })
            }
            Err(err) if err.code == WorkspaceErrorCode::PermissionDenied => {
                let reason = err.message().to_owned();
                self.state = ServiceConsumerState::Revoked {
                    reason: reason.clone(),
                };
                Ok(ServiceEventBatch::Revoked { reason })
            }
            Err(err) => Err(err),
        }
    }
}
