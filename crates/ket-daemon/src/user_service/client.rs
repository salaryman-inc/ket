//! High-level authenticated client and backend selector for the optional per-user service (`#408`).
//!
//! Uses `#410` session caller pinning, full [`StoreRequestBinding`], separate human/agent
//! cryptographic [`CallerCredential`] proofs, durable reconciliation, and bound cursors.

use super::operations::{
    CallerSigner, DrainControlRequest, DrainControlResponse, DryCheckRequest, LandSubmitRequest,
    McpToolCallRequest, RegisterStoreRequest, RegisterStoreResponse, ServiceStatusReport,
    SubscribeRequest, SubscribeResponse, OP_LENS_LAND_CLEAN_RESOLUTION, OP_LENS_LAND_PATCH,
    OP_LENS_LAND_PREPARE, OP_LENS_LAND_RECONCILE, OP_LENS_LAND_SUBMIT, OP_LENS_SPAWN,
    OP_LENS_SYNC_WORKTREE, OP_MCP_RPC, OP_MCP_TOOL_CALL, OP_REMOTE_SYNC,
    OP_SUBSCRIPTION_SUBSCRIBE, OP_WORKSPACE_CHECK_EDIT, OP_WORKSPACE_CONTEXT,
    OP_WORKSPACE_DRY_CHECK, OP_WORKSPACE_STATUS,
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
    CanonicalStoreIdentity, DrainReason, NegotiationOffer, OwnershipCoordinator,
    ReconcileReceiptRequest, ReconciliationOutcome, ResumeSubscriptionRequest,
    ResumeSubscriptionResponse, SelectedBackendClient, ServiceHealthResponse, ServiceIpcClient,
    ServiceModePolicy, StoreRequestBinding,
};
use crate::workspace::{
    DaemonCleanResolutionRequest, DaemonCleanResolutionResponse, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandPrepareResponse, DaemonLandReconcileRequest,
    DaemonLandReconcileResponse, LensCheckEditReport, LensCheckEditRequest, LensCheckReport,
    LensPatchOutcome,
};
use crate::{generate_operation_id, WorkspaceError, WorkspaceResult, IPC_ERROR_PAYLOAD_HEADER};
use ket_core::CausalPatch;
use ket_crypto::ShortLivedCert;
use ket_workspace_host::{discover_local_store, DiscoveryTrigger, HostError, SweepReport};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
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
        self.ipc.dispatch(&envelope, clock)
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
        let req = SubscribeRequest { module_filter };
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
            credential,
        };
        self.ipc.resume_subscription(&req, clock)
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
        let req = LandSubmitRequest {
            patch: patch.clone(),
            cert: cert.cloned(),
            fresh,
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
        serde_json::from_value(val)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Decode land submit: {e}")))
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
        self.dispatch_operation(store, signer, request_id, OP_MCP_RPC, rpc_request, clock)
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
