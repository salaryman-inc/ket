//! Typed operation catalog, server-defined operation policy classification, client-side
//! caller signing helpers, and wire payloads for the optional per-user local service (`#408`).

use super::background_sync::{
    BackgroundSyncCredentialSource, BackgroundSyncPolicy, BackgroundSyncStatusEntry,
    BackgroundSyncSummary,
};
use super::speculative_warmup::{
    ScopedWarmupDiagnostics, SpeculativeWarmupLimits, SpeculativeWarmupPolicy,
    SpeculativeWarmupSummary, WarmupWorkspaceStatusEntry,
};
use crate::service_ipc::{
    sign_dispatch_agent_credential, sign_dispatch_human_credential,
    sign_reconcile_agent_credential, sign_reconcile_human_credential,
    sign_resume_agent_credential, sign_resume_agent_credential_with_wait,
    sign_resume_human_credential, sign_resume_human_credential_with_wait, AgentOperation,
    BoundServiceRequest, BoundSubscriptionCursor, CallerCredential, CanonicalStoreIdentity,
    DrainOutcome, DrainReason, ServerOperationPolicy, SubscriptionFilter,
};
use crate::server::LifecycleClock;
use crate::workspace::{
    CandidateScopeMode, LensCheckOptions, ScopedVerificationDiagnostics,
    SharedVerificationTelemetry, VerificationPriority,
};
use crate::{WorkspaceError, WorkspaceResult};
use ket_core::{CausalPatch, FrontierId};
use ket_crypto::{ActorKeyPair, ShortLivedCert};
use ket_lang::{ScopedWorkerDiagnostics, WorkerPoolTelemetry};
use ket_workspace_host::{
    DiscoveryTrigger, HostTelemetryReport, ScopedWorkspaceDiagnostics, WorkClass,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Fetch lightweight workspace context (`DaemonWorkspaceContext`).
pub const OP_WORKSPACE_CONTEXT: &str = "workspace.context";
/// Fetch workspace status (`ket_status` JSON payload).
pub const OP_WORKSPACE_STATUS: &str = "workspace.status";
/// Evaluate fast single-file check-edit query (`LensCheckEditRequest`).
pub const OP_WORKSPACE_CHECK_EDIT: &str = "workspace.check_edit";
/// Run dry-run candidate verification (`ket check`).
pub const OP_WORKSPACE_DRY_CHECK: &str = "workspace.dry_check";
/// Prepare unsigned lens landing batches (`DaemonLandPrepareRequest`).
pub const OP_LENS_LAND_PREPARE: &str = "lens.land.prepare";
/// Build next unsigned lens patch (`DaemonLandPatchRequest`).
pub const OP_LENS_LAND_PATCH: &str = "lens.land.patch";
/// Submit client-signed lens patch (`LandSubmitRequest`, mutating + durable receipt).
pub const OP_LENS_LAND_SUBMIT: &str = "lens.land.submit";
/// Submit client-signed `ket-change-set-v1` lens change set (`LandChangeSetSubmitRequest`, mutating + durable receipt).
pub const OP_LENS_LAND_SUBMIT_CHANGE_SET: &str = "lens.land.submit_change_set";
/// Prepare clean auto-resolution candidate (`DaemonCleanResolutionRequest`).
pub const OP_LENS_LAND_CLEAN_RESOLUTION: &str = "lens.land.clean_resolution";
/// Reconcile local lens directory against committed Frontier (`DaemonLandReconcileRequest`).
pub const OP_LENS_LAND_RECONCILE: &str = "lens.land.reconcile";
/// Sync local lens working directory (`DaemonSyncWorktreeRequest`).
pub const OP_LENS_SYNC_WORKTREE: &str = "lens.sync_worktree";
/// Register client-signed agent cert and project scoped lens (`DaemonLensSpawnRequest`).
pub const OP_LENS_SPAWN: &str = "lens.spawn";
/// Execute remote sync using client-side signing callback (`DaemonRemoteSyncRequest`).
pub const OP_REMOTE_SYNC: &str = "remote.sync";
/// Execute a JSON-RPC 2.0 MCP request (`Value`).
pub const OP_MCP_RPC: &str = "mcp.rpc";
/// Invoke a single workspace MCP tool (`McpToolCallRequest`).
pub const OP_MCP_TOOL_CALL: &str = "mcp.tool_call";
/// Open a bound subscription cursor for incremental event replay (`SubscribeRequest`).
pub const OP_SUBSCRIPTION_SUBSCRIBE: &str = "subscription.subscribe";
/// Inspect local lens status or local diff (`LensInspectRequest`).
pub const OP_LENS_INSPECT: &str = "lens.inspect";
/// Compute range diff between two semantic refs (`RangeDiffRequest`).
pub const OP_RANGE_DIFF: &str = "workspace.range_diff";
/// Export one page of dependency inventory (`InventoryRequest`).
pub const OP_WORKSPACE_INVENTORY: &str = "workspace.inventory";
/// Inspect verified signed audit log or single revision (`WorkspaceLogRequest`).
pub const OP_WORKSPACE_LOG: &str = "workspace.log";
/// Inspect or export a frontier, track, or release (`WorkspaceCheckoutRequest`).
pub const OP_WORKSPACE_CHECKOUT: &str = "workspace.checkout";
/// Summarize workspace telemetry metrics.
pub const OP_WORKSPACE_METRICS: &str = "workspace.metrics";
/// Query Goal views (`ket goal list` / `ket goal show`).
pub const OP_WORKSPACE_GOALS: &str = "workspace.goals";
/// Update workspace Goal enforcement policy (`ket goal policy`).
pub const OP_GOAL_POLICY: &str = "goal.policy";
/// Switch the Goal bound to a local lens manifest (`ket goal switch`).
pub const OP_LENS_SWITCH_GOAL: &str = "lens.switch_goal";
/// Open and project a new local human lens (`ket open`).
pub const OP_LENS_OPEN: &str = "lens.open";
/// List active registered lenses (`ket lens list`).
pub const OP_LENS_LIST: &str = "lens.list";
/// Preview or close a local lens directory (`ket lens close`).
pub const OP_LENS_CLOSE: &str = "lens.close";
/// Inspect an active superposition and optional source extraction (`ket resolve` preflight).
pub const OP_SUPERPOSITION_INSPECT: &str = "superposition.inspect";
/// Refresh a local lens manifest after a superposition resolves.
pub const OP_LENS_REFRESH_AFTER_RESOLVE: &str = "lens.refresh_after_resolve";
/// Preview a frontier-pinned selective patch or whole-change-set revert (`ket revert --dry-run`).
pub const OP_REVERT_PREVIEW: &str = "workspace.revert.preview";
/// Prepare a verified unsigned inverse patch or change set (`ket revert <targets>`).
pub const OP_REVERT_PREPARE: &str = "workspace.revert.prepare";
/// Submit a client-signed inverse change set or v1 inverse patch (`ket revert` execution).
pub const OP_REVERT_SUBMIT: &str = "workspace.revert.submit";
/// Execute proposal bundle export/import/review/reject/admit/submit preflight.
pub const OP_PROPOSAL_BUNDLE: &str = "proposal.bundle";
/// Inspect or synchronize local dependency environments (`ket deps`).
pub const OP_WORKSPACE_DEPS: &str = "workspace.deps";
/// Inspect or configure named repository remotes (`ket remote`).
pub const OP_WORKSPACE_REMOTES: &str = "workspace.remotes";
/// Fetch lightweight plan preflight state for `ket track delete` / `ket excise`.
pub const OP_WORKSPACE_PLAN_STATE: &str = "workspace.plan_state";
/// Explicitly enroll one `(repository, remote)` pair for background `KetKeep` synchronization (`#416`).
pub const OP_BACKGROUND_SYNC_ENROLL: &str = "background_sync.enroll";
/// Disable background `KetKeep` synchronization for one `(repository, remote)` pair (`#416`).
pub const OP_BACKGROUND_SYNC_DISABLE: &str = "background_sync.disable";
/// Query visible background synchronization status and freshness for one repository (`#416`).
pub const OP_BACKGROUND_SYNC_STATUS: &str = "background_sync.status";
/// Trigger one bounded background synchronization reconciliation cycle for an enrolled pair (`#416`).
pub const OP_BACKGROUND_SYNC_TRIGGER: &str = "background_sync.trigger";
/// Stage/submit an explicit signed proposal bundle with durable deduplication (`#416`).
pub const OP_BACKGROUND_SYNC_QUEUE_SUBMISSION: &str = "background_sync.queue_submission";
/// Explicitly opt a workspace into speculative verification and/or workspace cache warming (`#414`).
pub const OP_WARMUP_ENABLE: &str = "warmup.enable";
/// Disable speculative verification and cache warming for a workspace (`#414`).
pub const OP_WARMUP_DISABLE: &str = "warmup.disable";
/// Inspect speculative warmup status and counters for one workspace (`#414`).
pub const OP_WARMUP_STATUS: &str = "warmup.status";
/// Trigger speculative warmup for an opted-in workspace (`#414`).
pub const OP_WARMUP_TRIGGER: &str = "warmup.trigger";
/// Notify speculative warmup of relevant local filesystem edits in a lens (`#414`).
pub const OP_WARMUP_NOTIFY_CHANGE: &str = "warmup.notify_change";
/// Fetch strictly caller-scoped pressure, queueing, and worker diagnostics for the bound store.
pub const OP_WORKSPACE_DIAGNOSTICS: &str = "workspace.diagnostics";
/// Probe native copy-on-write and fallback capabilities between the workspace source tree
/// and a caller-owned destination directory (`#353`).
pub const OP_WORKSPACE_FILESYSTEM_PROBE: &str = "workspace.filesystem.probe";
/// Safely materialize a single authorized workspace source file into an isolated destination
/// directory using verified native cloning with private-copy fallback (`#353`).
pub const OP_WORKSPACE_FILESYSTEM_MATERIALIZE: &str = "workspace.filesystem.materialize";
/// Run bounded, non-mutating workspace readiness and environment preflight checks (`#417`).
pub const OP_WORKSPACE_READINESS: &str = "workspace.readiness";

/// Client-side cryptographic identity used strictly inside the caller process to sign
/// per-request ML-DSA-87 proof-of-possession credentials. Private keys NEVER cross IPC.
#[derive(Clone)]
pub enum CallerSigner {
    /// Enrolled human principal authenticating with its registered ML-DSA-87 actor key.
    Human(ActorKeyPair),
    /// Independent scoped agent authenticating with its short-lived ML-DSA-87 certificate and key.
    Agent {
        key: ActorKeyPair,
        cert: Box<ShortLivedCert>,
    },
}

impl std::fmt::Debug for CallerSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Human(key) => f
                .debug_struct("CallerSigner::Human")
                .field("actor_id", &key.actor_id)
                .finish(),
            Self::Agent { key, cert } => f
                .debug_struct("CallerSigner::Agent")
                .field("actor_id", &key.actor_id)
                .field("cert_id", &cert.cert_id)
                .finish(),
        }
    }
}

impl CallerSigner {
    /// Construct a human caller signer (fails closed if `key` lacks private key material).
    pub fn human(key: ActorKeyPair) -> WorkspaceResult<Self> {
        if key.private_key_b64.is_none() {
            return Err(WorkspaceError::permission_denied(format!(
                "Human caller key '{}' lacks ML-DSA-87 private key material",
                key.actor_id
            )));
        }
        Ok(Self::Human(key))
    }

    /// Construct an independent agent caller signer (fails closed on actor mismatch or missing private key).
    pub fn agent(key: ActorKeyPair, cert: ShortLivedCert) -> WorkspaceResult<Self> {
        if key.private_key_b64.is_none() {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent caller key '{}' lacks ML-DSA-87 private key material",
                key.actor_id
            )));
        }
        if key.actor_id != cert.actor_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Agent key actor '{}' does not match certificate actor '{}'",
                key.actor_id, cert.actor_id
            )));
        }
        Ok(Self::Agent {
            key,
            cert: Box::new(cert),
        })
    }

    /// Return the authenticated actor identifier pinned to the IPC session.
    pub fn actor_id(&self) -> &str {
        match self {
            Self::Human(key) => &key.actor_id,
            Self::Agent { cert, .. } => &cert.actor_id,
        }
    }

    /// Sign a route-bound [`CallerCredential`] for `POST /v1/request` (`CallerProofRoute::Dispatch`).
    pub fn sign_dispatch(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<CallerCredential> {
        match self {
            Self::Human(key) => sign_dispatch_human_credential(key, store, request, clock),
            Self::Agent { key, cert } => {
                sign_dispatch_agent_credential(key, (**cert).clone(), store, request, clock)
            }
        }
    }

    /// Sign a route-bound [`CallerCredential`] for `POST /v1/receipts/reconcile`.
    pub fn sign_reconcile(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
        payload_digest_sha512: &str,
        expected_patch_digest_sha512: Option<&str>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<CallerCredential> {
        match self {
            Self::Human(key) => sign_reconcile_human_credential(
                key,
                store,
                request,
                payload_digest_sha512,
                expected_patch_digest_sha512,
                clock,
            ),
            Self::Agent { key, cert } => sign_reconcile_agent_credential(
                key,
                (**cert).clone(),
                store,
                request,
                payload_digest_sha512,
                expected_patch_digest_sha512,
                clock,
            ),
        }
    }

    /// Sign a route-bound [`CallerCredential`] for `POST /v1/subscriptions/resume`.
    pub fn sign_resume(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
        cursor_token: &str,
        module_filter: Option<&str>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<CallerCredential> {
        match self {
            Self::Human(key) => sign_resume_human_credential(
                key,
                store,
                request,
                cursor_token,
                module_filter,
                clock,
            ),
            Self::Agent { key, cert } => sign_resume_agent_credential(
                key,
                (**cert).clone(),
                store,
                request,
                cursor_token,
                module_filter,
                clock,
            ),
        }
    }

    /// Sign a route-bound [`CallerCredential`] for `POST /v1/subscriptions/resume` with scoped
    /// filter and bounded backpressure options.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_resume_with_options(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
        cursor_token: &str,
        module_filter: Option<&str>,
        filter: Option<&SubscriptionFilter>,
        max_events: Option<usize>,
        max_bytes: Option<usize>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<CallerCredential> {
        self.sign_resume_with_wait(
            store,
            request,
            cursor_token,
            module_filter,
            filter,
            max_events,
            max_bytes,
            None,
            clock,
        )
    }

    /// Sign a route-bound [`CallerCredential`] for `POST /v1/subscriptions/resume` with scoped
    /// filter, bounded backpressure options, and optional bounded blocking wait timeout.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_resume_with_wait(
        &self,
        store: &CanonicalStoreIdentity,
        request: &BoundServiceRequest<Value>,
        cursor_token: &str,
        module_filter: Option<&str>,
        filter: Option<&SubscriptionFilter>,
        max_events: Option<usize>,
        max_bytes: Option<usize>,
        wait_timeout_ms: Option<u64>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<CallerCredential> {
        match self {
            Self::Human(key) => sign_resume_human_credential_with_wait(
                key,
                store,
                request,
                cursor_token,
                module_filter,
                filter,
                max_events,
                max_bytes,
                wait_timeout_ms,
                clock,
            ),
            Self::Agent { key, cert } => sign_resume_agent_credential_with_wait(
                key,
                (**cert).clone(),
                store,
                request,
                cursor_token,
                module_filter,
                filter,
                max_events,
                max_bytes,
                wait_timeout_ms,
                clock,
            ),
        }
    }
}

/// Derive the canonical logical repository name for `store` (used for `CertScope::allowed_repos`).
pub fn canonical_repo_name_for_store(store: &CanonicalStoreIdentity) -> Option<String> {
    store
        .canonical_store_root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
}

/// Classify `(store, operation, payload)` strictly server-side into `#410`'s
/// [`ServerOperationPolicy`], denying any unknown or unsupported operation fail-closed.
pub fn classify_service_operation(
    store: &CanonicalStoreIdentity,
    operation: &str,
    payload: &Value,
) -> WorkspaceResult<ServerOperationPolicy> {
    let canonical_repo_name = canonical_repo_name_for_store(store);
    match operation {
        OP_WORKSPACE_CONTEXT
        | OP_WORKSPACE_STATUS
        | OP_WORKSPACE_DIAGNOSTICS
        | OP_WORKSPACE_FILESYSTEM_PROBE
        | OP_WORKSPACE_READINESS
        | OP_WORKSPACE_DRY_CHECK
        | OP_LENS_INSPECT
        | OP_RANGE_DIFF
        | OP_WORKSPACE_INVENTORY
        | OP_WORKSPACE_LOG
        | OP_WORKSPACE_CHECKOUT
        | OP_WORKSPACE_METRICS
        | OP_WORKSPACE_GOALS
        | OP_LENS_LIST
        | OP_SUPERPOSITION_INSPECT
        | OP_REVERT_PREVIEW
        | OP_WORKSPACE_PLAN_STATE
        | OP_BACKGROUND_SYNC_STATUS
        | OP_WARMUP_STATUS => Ok(ServerOperationPolicy {
            mutates_state: false,
            required_operation: AgentOperation::ReadStatus,
            canonical_repo_name,
        }),
        OP_LENS_OPEN
        | OP_WORKSPACE_FILESYSTEM_MATERIALIZE
        | OP_LENS_SWITCH_GOAL
        | OP_LENS_REFRESH_AFTER_RESOLVE
        | OP_LENS_LAND_SUBMIT
        | OP_LENS_LAND_SUBMIT_CHANGE_SET
        | OP_REVERT_SUBMIT
        | OP_LENS_LAND_RECONCILE
        | OP_LENS_SYNC_WORKTREE => Ok(ServerOperationPolicy {
            mutates_state: true,
            required_operation: AgentOperation::LandLens,
            canonical_repo_name,
        }),
        OP_REVERT_PREPARE
        | OP_LENS_LAND_PREPARE
        | OP_LENS_LAND_PATCH
        | OP_LENS_LAND_CLEAN_RESOLUTION => Ok(ServerOperationPolicy {
            mutates_state: false,
            required_operation: AgentOperation::LandLens,
            canonical_repo_name,
        }),
        OP_LENS_CLOSE => {
            let dry_run = payload
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let revoke = payload
                .get("revoke")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(ServerOperationPolicy {
                mutates_state: !dry_run,
                required_operation: if revoke {
                    AgentOperation::ManagePolicy
                } else {
                    AgentOperation::LandLens
                },
                canonical_repo_name,
            })
        }
        OP_GOAL_POLICY | OP_LENS_SPAWN => Ok(ServerOperationPolicy {
            mutates_state: true,
            required_operation: AgentOperation::ManagePolicy,
            canonical_repo_name,
        }),
        OP_WARMUP_ENABLE | OP_WARMUP_DISABLE | OP_WARMUP_TRIGGER | OP_WARMUP_NOTIFY_CHANGE => Ok(ServerOperationPolicy {
            mutates_state: false,
            required_operation: AgentOperation::ManagePolicy,
            canonical_repo_name,
        }),
        OP_PROPOSAL_BUNDLE => {
            let action = payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match action {
                "signed_data" | "export" | "review_bundle" => Ok(ServerOperationPolicy {
                    mutates_state: false,
                    required_operation: AgentOperation::ReadStatus,
                    canonical_repo_name,
                }),
                "import" | "reject_bundle" | "admit" => Ok(ServerOperationPolicy {
                    mutates_state: true,
                    required_operation: AgentOperation::LandLens,
                    canonical_repo_name,
                }),
                other => Err(WorkspaceError::invalid_invocation(format!(
                    "Unsupported proposal.bundle action '{other}'"
                ))),
            }
        }
        OP_WORKSPACE_DEPS => {
            let sync = payload
                .get("sync")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(ServerOperationPolicy {
                mutates_state: sync,
                required_operation: if sync {
                    AgentOperation::LandLens
                } else {
                    AgentOperation::ReadStatus
                },
                canonical_repo_name,
            })
        }
        OP_WORKSPACE_REMOTES => {
            let action = payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match action {
                "list" => Ok(ServerOperationPolicy {
                    mutates_state: false,
                    required_operation: AgentOperation::ReadStatus,
                    canonical_repo_name,
                }),
                "add" | "set_url" | "remove" => Ok(ServerOperationPolicy {
                    mutates_state: true,
                    required_operation: AgentOperation::ManagePolicy,
                    canonical_repo_name,
                }),
                other => Err(WorkspaceError::invalid_invocation(format!(
                    "Unsupported workspace.remotes action '{other}'"
                ))),
            }
        }
        OP_WORKSPACE_CHECK_EDIT => {
            let required_operation = payload
                .get("filePath")
                .or_else(|| payload.get("file"))
                .and_then(Value::as_str)
                .and_then(infer_module_from_file_path)
                .map_or(AgentOperation::ReadStatus, |module| {
                    AgentOperation::ReadModule { module }
                });
            Ok(ServerOperationPolicy {
                mutates_state: false,
                required_operation,
                canonical_repo_name,
            })
        }
        OP_REMOTE_SYNC
        | OP_BACKGROUND_SYNC_ENROLL
        | OP_BACKGROUND_SYNC_DISABLE
        | OP_BACKGROUND_SYNC_TRIGGER
        | OP_BACKGROUND_SYNC_QUEUE_SUBMISSION => Ok(ServerOperationPolicy {
            mutates_state: true,
            required_operation: AgentOperation::SyncRemote,
            canonical_repo_name,
        }),
        OP_SUBSCRIPTION_SUBSCRIBE => {
            let module = payload
                .get("moduleFilter")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    payload
                        .pointer("/filter/module")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    payload
                        .pointer("/filter/modules/0")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
            Ok(ServerOperationPolicy {
                mutates_state: false,
                required_operation: AgentOperation::SubscribeEvents { module },
                canonical_repo_name,
            })
        }
        OP_MCP_TOOL_CALL => {
            let tool = payload
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WorkspaceError::invalid_invocation("mcp.tool_call requires a non-empty 'name'")
                })?;
            let args = payload.get("arguments").unwrap_or(&Value::Null);
            classify_mcp_tool(tool, args, canonical_repo_name)
        }
        OP_MCP_RPC => {
            let method = payload
                .get("method")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WorkspaceError::invalid_invocation("mcp.rpc requires a non-empty 'method'")
                })?;
            match method {
                "tools/call" => {
                    let params = payload.get("params").ok_or_else(|| {
                        WorkspaceError::invalid_invocation("mcp.rpc tools/call requires params")
                    })?;
                    if !params.is_object() {
                        return Err(WorkspaceError::invalid_invocation(
                            "mcp.rpc tools/call params must be a JSON object",
                        ));
                    }
                    let tool = params
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            WorkspaceError::invalid_invocation(
                                "mcp.rpc tools/call requires params.name",
                            )
                        })?;
                    let args = params.get("arguments").unwrap_or(&Value::Null);
                    classify_mcp_tool(tool, args, canonical_repo_name)
                }
                "initialize"
                | "ping"
                | "tools/list"
                | "prompts/list"
                | "prompts/get"
                | "resources/list"
                | "resources/templates/list"
                | "resources/unsubscribe" => Ok(ServerOperationPolicy {
                    mutates_state: false,
                    required_operation: AgentOperation::ReadStatus,
                    canonical_repo_name,
                }),
                "resources/read" | "resources/subscribe" => {
                    let params = payload.get("params").ok_or_else(|| {
                        WorkspaceError::invalid_invocation(format!(
                            "mcp.rpc {method} requires params"
                        ))
                    })?;
                    let uri = params
                        .get("uri")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            WorkspaceError::invalid_invocation(format!(
                                "mcp.rpc {method} requires params.uri"
                            ))
                        })?;
                    let required_operation = if method == "resources/subscribe" {
                        let module_hint = uri
                            .strip_prefix("ket://symbol/")
                            .and_then(|rest| rest.split_once("::").map(|(m, _)| m.to_owned()));
                        AgentOperation::SubscribeEvents {
                            module: module_hint,
                        }
                    } else if let Some(rest) = uri.strip_prefix("ket://symbol/") {
                        rest.split_once("::").map_or(AgentOperation::ReadStatus, |(m, _)| {
                            AgentOperation::ReadModule {
                                module: m.to_owned(),
                            }
                        })
                    } else {
                        AgentOperation::ReadStatus
                    };
                    Ok(ServerOperationPolicy {
                        mutates_state: false,
                        required_operation,
                        canonical_repo_name,
                    })
                }
                other => Err(WorkspaceError::invalid_invocation(format!(
                    "Unsupported MCP JSON-RPC method '{other}'"
                ))
                .with_details(json!({
                    "kind": "unknown_operation",
                    "method": other,
                }))),
            }
        }
        other => Err(WorkspaceError::invalid_invocation(format!(
            "Unknown or unsupported per-user service operation '{other}'"
        ))
        .with_details(json!({
            "kind": "unknown_operation",
            "operation": other,
        }))),
    }
}

/// Return `true` when `(operation, payload)` is a workspace mutation that MUST be admitted
/// through [`crate::service_ipc::DurableReceiptStore::begin_or_reconcile_with_workspace`].
pub fn operation_records_receipt(operation: &str, payload: &Value) -> bool {
    match operation {
        OP_LENS_LAND_SUBMIT
        | OP_LENS_LAND_SUBMIT_CHANGE_SET
        | OP_REVERT_SUBMIT
        | OP_LENS_SPAWN
        | OP_REMOTE_SYNC
        | OP_GOAL_POLICY => true,
        OP_LENS_CLOSE => !payload
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        OP_PROPOSAL_BUNDLE => matches!(
            payload.get("action").and_then(Value::as_str),
            Some("import" | "reject_bundle" | "admit")
        ),
        OP_WORKSPACE_REMOTES => matches!(
            payload.get("action").and_then(Value::as_str),
            Some("add" | "set_url" | "remove")
        ),
        OP_MCP_TOOL_CALL => {
            let Some(tool) = payload.get("name").and_then(Value::as_str) else {
                return false;
            };
            let args = payload.get("arguments").unwrap_or(&Value::Null);
            classify_mcp_tool(tool, args, None).is_ok_and(|p| p.mutates_state)
        }
        OP_MCP_RPC => {
            if payload.get("method").and_then(Value::as_str) != Some("tools/call") {
                return false;
            }
            let Some(tool) = payload.pointer("/params/name").and_then(Value::as_str) else {
                return false;
            };
            let args = payload
                .pointer("/params/arguments")
                .unwrap_or(&Value::Null);
            classify_mcp_tool(tool, args, None).is_ok_and(|p| p.mutates_state)
        }
        _ => false,
    }
}

/// Explicit allowlist classification of Ket MCP tools supported over the per-user service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpToolKind {
    /// Strictly read-only inspection tool; never accepts `prepareOnly` or `reconcileOnly`.
    ReadOnly,
    /// Read-only signed-RPC inspection tool (`ket_proposal_inspect`); accepts `prepareOnly`.
    ReadPrepareCapable,
    /// Patch-editing tool supporting both `prepareOnly` and `reconcileOnly`.
    MutatePatch,
    /// Track approval tool supporting `prepareOnly` only.
    ApproveTrack,
    /// Policy, track, security-response, or excision tool supporting `prepareOnly` only.
    ManagePolicy,
    /// Workspace-mutating workflow tool supporting `prepareOnly` only.
    MutateWorkspace,
}

impl McpToolKind {
    pub(crate) const fn supports_prepare_only(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    pub(crate) const fn supports_reconcile_only(self) -> bool {
        matches!(self, Self::MutatePatch)
    }
}

pub(crate) fn lookup_mcp_tool_kind(tool: &str) -> Option<McpToolKind> {
    match tool {
        "ket_status"
        | "ket_explore"
        | "ket_list_nodes"
        | "ket_search"
        | "ket_read"
        | "ket_changes"
        | "ket_diff"
        | "ket_story"
        | "ket_releases"
        | "ket_tracks"
        | "ket_track_show"
        | "ket_metrics"
        | "ket_config"
        | "ket_readiness"
        | "ket_check"
        | "ket_migration_status" => Some(McpToolKind::ReadOnly),
        "ket_proposal_inspect" => Some(McpToolKind::ReadPrepareCapable),
        "ket_edit" | "ket_land" | "ket_resolve" | "ket_resolve_superposition" => {
            Some(McpToolKind::MutatePatch)
        }
        "ket_proposal_approve" => Some(McpToolKind::ApproveTrack),
        "ket_track_create"
        | "ket_track_update"
        | "ket_track_set_default"
        | "ket_track_delete"
        | "ket_security_response"
        | "ket_excise_actor" => Some(McpToolKind::ManagePolicy),
        "ket_solve"
        | "ket_withdraw"
        | "ket_goal_create"
        | "ket_goal_complete"
        | "ket_goal_revert"
        | "ket_proposal_create"
        | "ket_proposal_combine"
        | "ket_proposal_revise"
        | "ket_proposal_review"
        | "ket_proposal_withdraw"
        | "ket_proposal_verify"
        | "ket_integrate"
        | "ket_migration_register"
        | "ket_migration_verify"
        | "ket_migration_cutover"
        | "ket_pin_counterexample" => Some(McpToolKind::MutateWorkspace),
        _ => None,
    }
}

fn parse_optional_bool_flag(args: &Value, key: &str, tool: &str) -> WorkspaceResult<bool> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' field '{key}' must be a boolean"
        ))
        .with_details(json!({
            "kind": "invalid_argument_type",
            "tool": tool,
            "field": key,
        }))),
    }
}

pub(crate) fn mcp_check_has_edit_payload(args: &Value) -> bool {
    ["code", "edits", "patch", "changes"]
        .iter()
        .any(|key| args.get(*key).is_some_and(|v| !v.is_null()))
}

pub(crate) fn infer_module_from_file_path(file: &str) -> Option<String> {
    let trimmed = file.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = ket_lang::surgical::normalize_rel_path(trimmed);
    let inferred = ket_lang::surgical::infer_file_language(&normalized).map_or_else(
        || "__assets__".to_owned(),
        |lang| {
            if lang == "asset" || lang.starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX) {
                "__assets__".to_owned()
            } else {
                ket_lang::surgical::infer_module_name(&normalized, lang)
            }
        },
    );
    Some(inferred)
}

fn extract_stateless_target_hint(args: &Value) -> (Option<String>, Option<String>) {
    let primary = args
        .get("changes")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .unwrap_or(args);
    let node_id = primary
        .get("nodeId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let symbol = primary
        .get("symbol")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let module = primary
        .get("module")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            symbol
                .as_deref()
                .and_then(|sym| sym.split_once("::").map(|(m, _)| m.to_owned()))
        })
        .or_else(|| {
            primary
                .get("file")
                .and_then(Value::as_str)
                .and_then(infer_module_from_file_path)
        });
    (node_id.or(symbol), module)
}

fn classify_mcp_tool(
    tool: &str,
    args: &Value,
    canonical_repo_name: Option<String>,
) -> WorkspaceResult<ServerOperationPolicy> {
    if !args.is_null() && !args.is_object() {
        return Err(WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' arguments must be a JSON object"
        ))
        .with_details(json!({
            "kind": "invalid_argument_type",
            "tool": tool,
        })));
    }
    let Some(kind) = lookup_mcp_tool_kind(tool) else {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Unsupported MCP tool '{tool}'"
        ))
        .with_details(json!({
            "kind": "unknown_operation",
            "tool": tool,
        })));
    };

    let prepare_only = parse_optional_bool_flag(args, "prepareOnly", tool)?;
    let reconcile_only = parse_optional_bool_flag(args, "reconcileOnly", tool)?;
    let dry_run = tool == "ket_excise_actor" && parse_optional_bool_flag(args, "dryRun", tool)?;

    if prepare_only && !kind.supports_prepare_only() {
        return Err(WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' does not support prepareOnly"
        ))
        .with_details(json!({
            "kind": "unsupported_prepare_only",
            "tool": tool,
        })));
    }
    if reconcile_only && !kind.supports_reconcile_only() {
        return Err(WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' does not support reconcileOnly"
        ))
        .with_details(json!({
            "kind": "unsupported_reconcile_only",
            "tool": tool,
        })));
    }

    let (target_node_opt, target_module_opt) = extract_stateless_target_hint(args);

    match kind {
        McpToolKind::ReadOnly | McpToolKind::ReadPrepareCapable => {
            if tool == "ket_check" && mcp_check_has_edit_payload(args) {
                return Ok(ServerOperationPolicy {
                    mutates_state: false,
                    required_operation: AgentOperation::MutateNode {
                        node_id: target_node_opt.unwrap_or_else(|| "*".to_owned()),
                        module: target_module_opt.unwrap_or_else(|| "*".to_owned()),
                    },
                    canonical_repo_name,
                });
            }
            let read_module = target_module_opt
                .or_else(|| {
                    args.get("symbols")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .and_then(|sym| sym.split_once("::").map(|(m, _)| m.to_owned()))
                })
                .or_else(|| {
                    args.get("callersOf")
                        .or_else(|| args.get("calleesOf"))
                        .and_then(Value::as_str)
                        .and_then(|sym| sym.split_once("::").map(|(m, _)| m.to_owned()))
                });
            let required_operation = if let Some(module) = read_module {
                AgentOperation::ReadModule { module }
            } else if tool == "ket_read" {
                AgentOperation::ReadModule {
                    module: "*".to_owned(),
                }
            } else {
                AgentOperation::ReadStatus
            };
            Ok(ServerOperationPolicy {
                mutates_state: false,
                required_operation,
                canonical_repo_name,
            })
        }
        McpToolKind::ManagePolicy => Ok(ServerOperationPolicy {
            mutates_state: !(prepare_only || (tool == "ket_excise_actor" && dry_run)),
            required_operation: AgentOperation::ManagePolicy,
            canonical_repo_name,
        }),
        McpToolKind::ApproveTrack => {
            let track = args
                .get("targetTrack")
                .or_else(|| args.get("track"))
                .or_else(|| args.get("baseTrack"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("main")
                .to_owned();
            Ok(ServerOperationPolicy {
                mutates_state: !prepare_only,
                required_operation: AgentOperation::ApproveTrack { track },
                canonical_repo_name,
            })
        }
        McpToolKind::MutatePatch => Ok(ServerOperationPolicy {
            mutates_state: !(prepare_only || reconcile_only),
            required_operation: AgentOperation::MutateNode {
                node_id: target_node_opt.unwrap_or_else(|| "*".to_owned()),
                module: target_module_opt.unwrap_or_else(|| "*".to_owned()),
            },
            canonical_repo_name,
        }),
        McpToolKind::MutateWorkspace => Ok(ServerOperationPolicy {
            mutates_state: !prepare_only,
            required_operation: AgentOperation::MutateNode {
                node_id: target_node_opt.unwrap_or_else(|| "*".to_owned()),
                module: target_module_opt.unwrap_or_else(|| "*".to_owned()),
            },
            canonical_repo_name,
        }),
    }
}

/// Request payload for [`OP_LENS_LAND_SUBMIT`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LandSubmitRequest {
    /// Client-signed causal patch (private signing key never leaves the caller).
    pub patch: CausalPatch,
    /// Optional short-lived agent certificate authorizing the patch author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
    /// Bypass cached verification results when `true`.
    #[serde(default)]
    pub fresh: bool,
    /// Optional opt-in diagnostics and decision explanation options (`#428`).
    #[serde(default)]
    pub diagnostic_options: ket_core::DiagnosticOptions,
}

/// Request payload for [`OP_LENS_LAND_SUBMIT_CHANGE_SET`] and `POST /api/lens/land-change-set`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LandChangeSetSubmitRequest {
    /// Client-signed `ket-change-set-v1` envelope and ordered member patches.
    pub signed_change_set: ket_crypto::change_set::SignedChangeSet,
    /// Optional verified candidate content binding tying candidate verification to submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_binding: Option<ket_crypto::change_set::CandidateContentBinding>,
    /// Optional short-lived agent certificate authorizing the change-set author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
    /// Optional independent co-signer short-lived certificates.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cosigner_certs: BTreeMap<ket_core::ActorId, ShortLivedCert>,
    /// Bypass cached verification results when `true`.
    #[serde(default)]
    pub fresh: bool,
    /// Optional opt-in diagnostics and decision explanation options (`#428`).
    #[serde(default)]
    pub diagnostic_options: ket_core::DiagnosticOptions,
}

/// Wire response payload for [`OP_LENS_LAND_SUBMIT_CHANGE_SET`] and `POST /api/lens/land-change-set`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LandChangeSetOutcomeResponse {
    pub ok: bool,
    pub status: crate::workspace::LensLandStatus,
    pub change_set_id: String,
    pub member_patch_ids: Vec<ket_core::PatchId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    pub frontier: FrontierId,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub finality: BTreeMap<ket_core::PatchId, ket_core::FinalityRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcomes: Vec<crate::workspace::LensPatchOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superpositions: Vec<crate::workspace::SuperpositionDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causal_conflicts: Vec<crate::workspace::CausalConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structural_conflicts: Vec<crate::workspace::StructuralConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_failures: Vec<crate::workspace::VerificationFailureDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contention: Option<crate::workspace::CommitContention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ket_core::VerificationEvidenceSummary>,
    #[serde(default)]
    pub reconciled: bool,
    #[serde(default)]
    pub attempts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<ket_core::DecisionExplanation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<ket_core::VerboseDiagnostics>,
}

/// Request payload for [`OP_WORKSPACE_DRY_CHECK`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DryCheckRequest {
    /// Target lens directory to verify.
    pub lens_dir: PathBuf,
    /// Candidate scope mode (`true` = live frontier, `false` = local only).
    pub against_frontier: bool,
    /// Bypass cached verification results when `true`.
    #[serde(default)]
    pub fresh: bool,
    /// Optional actor ID for authority/policy preflight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    /// Optional short-lived certificate for authority/policy preflight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
    /// Optional goal correlation ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    /// Optional session correlation ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Additional public signed metadata.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Optional target track name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    /// Optional scheduling priority (`interactive` by default, or `background`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<VerificationPriority>,
    /// Optional opt-in diagnostics and decision explanation options (`#428`).
    #[serde(default)]
    pub diagnostic_options: ket_core::DiagnosticOptions,
}

impl DryCheckRequest {
    /// Convert into `(lens_dir, LensCheckOptions)`.
    pub fn into_options(self) -> (PathBuf, LensCheckOptions) {
        let lens_dir = self.lens_dir;
        let options = LensCheckOptions {
            scope: if self.against_frontier {
                CandidateScopeMode::Frontier
            } else {
                CandidateScopeMode::LocalOnly
            },
            fresh: self.fresh,
            actor_id: self.actor_id,
            cert: self.cert,
            goal_id: self.goal_id,
            session_id: self.session_id,
            metadata: self.metadata,
            target_track: self.target_track,
            diagnostic_options: self.diagnostic_options,
        };
        (lens_dir, options)
    }
}

/// Request payload for [`OP_MCP_TOOL_CALL`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolCallRequest {
    /// Workspace tool name (for example `"ket_status"`, `"ket_read"`, `"ket_land"`).
    pub name: String,
    /// Tool JSON arguments (must never contain private key material).
    #[serde(default)]
    pub arguments: Value,
}

/// Request payload for [`OP_SUBSCRIPTION_SUBSCRIBE`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeRequest {
    /// Optional legacy module scope filter enforced against live read authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_filter: Option<String>,
    /// Optional structured scoped filter for symbol, dependency, verification, proposal, and lens drift events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<SubscriptionFilter>,
}

/// Response payload for [`OP_SUBSCRIPTION_SUBSCRIBE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeResponse {
    /// Encoded `ket-cur-v1.<base64url>` cursor token bound to this store, epoch, actor, and scope.
    pub cursor_token: String,
    /// Decoded bound cursor metadata.
    pub cursor: BoundSubscriptionCursor,
    /// Current workspace frontier at subscription open.
    pub current_frontier: FrontierId,
    /// Earliest event sequence retained in the store's replay window.
    pub earliest_available_seq: u64,
    /// Latest event sequence published in the store's replay window.
    pub latest_seq: u64,
}

/// Authenticated control request registering a local store in Cold state without opening it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterStoreRequest {
    /// Local path, alias, symlink, subdirectory, or detached lens directory.
    pub path: PathBuf,
    /// Discovery trigger (`clone`, `first_access`, or `explicit_register`).
    pub trigger: DiscoveryTrigger,
}

/// Response returned after cold local store registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterStoreResponse {
    /// Canonical store identity for subsequent multiplexed IPC requests.
    pub identity: CanonicalStoreIdentity,
    /// Whether the store was resolved through an alias, symlink, subdirectory, or detached lens.
    pub resolved_from_alias: bool,
    /// Whether the store was already resident (always `false` for newly registered cold stores).
    pub was_resident: bool,
}

/// Authenticated control request entering bounded drain fencing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrainControlRequest {
    /// Reason for draining (`restart`, `upgrade`, `disable`, `uninstall`).
    pub reason: DrainReason,
    /// Maximum milliseconds to wait for active mutations to finish draining.
    #[serde(default = "default_drain_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_drain_timeout_ms() -> u64 {
    crate::service_ipc::DEFAULT_HANDOFF_DRAIN_TIMEOUT_MS
}

/// Response returned after bounded drain completes cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrainControlResponse {
    /// Drain outcome produced by `#410` [`crate::service_ipc::ServiceIpcServer::begin_drain`].
    pub drain: DrainOutcome,
}

/// Strictly caller-scoped workspace diagnostics returned by [`OP_WORKSPACE_DIAGNOSTICS`].
///
/// Bound to a single authorized repository and caller trust boundary; never discloses sibling
/// repositories, other actors, or cross-tenant queue contents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceWorkspaceDiagnostics {
    /// Per-workspace residency, memory, pressure, and caller-scoped queue diagnostics.
    pub workspace: ScopedWorkspaceDiagnostics,
    /// Caller-scoped language/evidence worker pool diagnostics for this repository.
    pub workers: ScopedWorkerDiagnostics,
    /// Strictly caller-scoped shared verification job diagnostics for this trust boundary.
    #[serde(default)]
    pub verification_jobs: ScopedVerificationDiagnostics,
    /// Strictly caller-scoped speculative warmup diagnostics for this trust boundary (`#414`).
    #[serde(default)]
    pub speculative_warmup: ScopedWarmupDiagnostics,
}

/// Classify scheduling priority for a verification request (interactive requests are
/// prioritized ahead of background/batch verification requests).
pub fn classify_verification_priority(operation: &str, payload: &Value) -> VerificationPriority {
    let explicit = payload
        .get("priority")
        .or_else(|| payload.pointer("/arguments/priority"))
        .or_else(|| payload.pointer("/params/arguments/priority"))
        .and_then(Value::as_str);
    if matches!(explicit, Some("background")) {
        return VerificationPriority::Background;
    }
    if matches!(explicit, Some("interactive")) {
        return VerificationPriority::Interactive;
    }
    match operation {
        OP_MCP_TOOL_CALL => {
            let tool = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(tool, "ket_proposal_verify" | "ket_migration_verify") {
                VerificationPriority::Background
            } else {
                VerificationPriority::Interactive
            }
        }
        OP_MCP_RPC if payload.get("method").and_then(Value::as_str) == Some("tools/call") => {
            let tool = payload
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(tool, "ket_proposal_verify" | "ket_migration_verify") {
                VerificationPriority::Background
            } else {
                VerificationPriority::Interactive
            }
        }
        _ => VerificationPriority::Interactive,
    }
}

/// Classify a service operation into its `#412` aggregate [`WorkClass`] and estimated peak
/// in-flight memory reservation in bytes.
pub fn classify_work_request(
    operation: &str,
    payload: &Value,
    mutates_state: bool,
) -> (WorkClass, u64) {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    match operation {
        OP_WORKSPACE_DRY_CHECK | OP_LENS_LAND_SUBMIT | OP_LENS_LAND_SUBMIT_CHANGE_SET => {
            (WorkClass::ExpensiveVerify, 4 * MIB)
        }
        OP_WORKSPACE_CHECKOUT
        | OP_REMOTE_SYNC
        | OP_RANGE_DIFF
        | OP_WORKSPACE_INVENTORY
        | OP_LENS_OPEN
        | OP_LENS_SPAWN => (WorkClass::ExpensiveImport, 4 * MIB),
        OP_PROPOSAL_BUNDLE => {
            let action = payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(action, "import" | "export") {
                (WorkClass::ExpensiveImport, 4 * MIB)
            } else if mutates_state {
                (WorkClass::InteractiveWrite, 512 * KIB)
            } else {
                (WorkClass::InteractiveRead, 64 * KIB)
            }
        }
        OP_MCP_TOOL_CALL => {
            let tool = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = payload.get("arguments").unwrap_or(&Value::Null);
            classify_mcp_work_class(tool, args, mutates_state)
        }
        OP_MCP_RPC => {
            if payload.get("method").and_then(Value::as_str) == Some("tools/call") {
                let tool = payload
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = payload
                    .pointer("/params/arguments")
                    .unwrap_or(&Value::Null);
                classify_mcp_work_class(tool, args, mutates_state)
            } else {
                (WorkClass::InteractiveRead, 64 * KIB)
            }
        }
        _ if mutates_state => (WorkClass::InteractiveWrite, 512 * KIB),
        _ => (WorkClass::InteractiveRead, 64 * KIB),
    }
}

fn classify_mcp_work_class(tool: &str, args: &Value, mutates_state: bool) -> (WorkClass, u64) {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    match tool {
        "ket_check" if mcp_check_has_edit_payload(args) => (WorkClass::ExpensiveVerify, 4 * MIB),
        "ket_proposal_verify" | "ket_migration_verify" | "ket_solve" => {
            (WorkClass::ExpensiveVerify, 4 * MIB)
        }
        "ket_integrate" | "ket_migration_cutover" => (WorkClass::ExpensiveImport, 4 * MIB),
        _ if mutates_state => (WorkClass::InteractiveWrite, 512 * KIB),
        _ => (WorkClass::InteractiveRead, 64 * KIB),
    }
}

/// Live status report returned by `GET /control/status` without waking any cold repository.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatusReport {
    /// Active service instance ID.
    pub service_id: String,
    /// Active monotonic fencing epoch.
    pub service_epoch: u64,
    /// Active service OS PID.
    pub pid: u32,
    /// Loopback IPC endpoint origin (`http://127.0.0.1:<port>`).
    pub addr: String,
    /// Software version string.
    pub software_version: String,
    /// Supported workspace storage schema version.
    #[serde(default = "default_storage_schema_version")]
    pub storage_schema_version: u32,
    /// Whether the service is currently draining mutations.
    pub draining: bool,
    /// Current count of in-flight mutating operations.
    pub in_flight_mutations: usize,
    /// Current count of authenticated IPC sessions.
    #[serde(default)]
    pub active_sessions: usize,
    /// Current count of distinct connected non-control callers/agents.
    #[serde(default)]
    pub connected_agents: usize,
    /// Resident set size (RSS) of the service process in bytes when available from the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    /// Multi-repository host telemetry (never wakes cold stores).
    pub host: HostTelemetryReport,
    /// Opt-in background `KetKeep` synchronization summary (never wakes cold stores).
    #[serde(default)]
    pub background_sync: BackgroundSyncSummary,
    /// Opt-in speculative verification and workspace cache warming summary (`#414`).
    #[serde(default)]
    pub speculative_warmup: SpeculativeWarmupSummary,
    /// Process-wide isolation-scoped worker pool telemetry.
    #[serde(default)]
    pub worker_pool: WorkerPoolTelemetry,
    /// Process-wide shared verification job coordinator telemetry (`#413`).
    #[serde(default)]
    pub verification_jobs: SharedVerificationTelemetry,
    /// Whether the service runtime uses event-driven blocking waits (no periodic idle polling).
    #[serde(default = "default_event_driven_wait_mode")]
    pub event_driven_wait_mode: bool,
    /// Total event-driven idle loop wakeups observed since service startup.
    #[serde(default)]
    pub idle_sweep_wakeups_total: u64,
    /// Milliseconds until the next scheduled idle unload or worker retirement (`None` in quiet idle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_idle_deadline_ms: Option<u64>,
}

const fn default_event_driven_wait_mode() -> bool {
    true
}

/// Request payload for `background_sync.enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncEnrollRequest {
    pub remote: String,
    #[serde(default)]
    pub policy: BackgroundSyncPolicy,
    #[serde(default)]
    pub credential_source: BackgroundSyncCredentialSource,
}

/// Request payload for `background_sync.disable`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncDisableRequest {
    pub remote: String,
    #[serde(default)]
    pub clear_cursor: bool,
}

/// Request payload for `background_sync.status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncStatusRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
}

/// Response payload for `background_sync.status` and `GET /control/sync/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncStatusResponse {
    pub offline: bool,
    pub enrollments: Vec<BackgroundSyncStatusEntry>,
}

/// Request payload for `background_sync.trigger`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncTriggerRequest {
    pub remote: String,
    #[serde(default)]
    pub reset_retry_budget: bool,
}

/// Request payload for `background_sync.queue_submission`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncQueueSubmissionRequest {
    pub remote: String,
    pub target_track: String,
    pub bundle: String,
    #[serde(default)]
    pub publish_now: bool,
}

/// Authenticated control request toggling global service offline mode (`POST /control/sync/offline`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncOfflineControlRequest {
    pub offline: bool,
}

/// Request payload for [`OP_WARMUP_ENABLE`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupEnableRequest {
    #[serde(default)]
    pub policy: SpeculativeWarmupPolicy,
}

/// Request payload for [`OP_WARMUP_DISABLE`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupDisableRequest {
    #[serde(default)]
    pub clear_telemetry: bool,
}

/// Request payload for [`OP_WARMUP_TRIGGER`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupTriggerRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_dir: Option<PathBuf>,
    #[serde(default)]
    pub immediate: bool,
}

/// Request payload for [`OP_WARMUP_NOTIFY_CHANGE`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupNotifyChangeRequest {
    pub lens_dir: PathBuf,
    #[serde(default)]
    pub changed_paths: Vec<PathBuf>,
}

/// Response payload for [`OP_WARMUP_NOTIFY_CHANGE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupNotifyChangeResponse {
    pub scheduled: bool,
}

/// Response payload for `GET /control/warmup/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupStatusResponse {
    pub summary: SpeculativeWarmupSummary,
    pub workspaces: Vec<WarmupWorkspaceStatusEntry>,
}

/// Authenticated control request updating global speculative warmup resource limits (`POST /control/warmup/policy`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmupControlPolicyRequest {
    pub limits: SpeculativeWarmupLimits,
}

const fn default_storage_schema_version() -> u32 {
    super::paths::WORKSPACE_STORAGE_SCHEMA_VERSION
}
