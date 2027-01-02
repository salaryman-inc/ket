//! Optional per-user persistent local service (`#408`) built on `#407`
//! [`ket_workspace_host::LocalWorkspaceHost`] and `#410` [`crate::service_ipc`].
//!
//! Replaces legacy per-repository managed daemons when explicitly enabled while keeping
//! disabled installations 100% standalone with zero background processes.

pub mod background_sync;
pub mod client;
pub mod events;
pub mod handler;
pub mod legacy;
mod mcp_scope;
pub mod native;
pub mod operations;
pub mod parity;
pub mod paths;
pub mod runtime;
pub mod speculative_warmup;

pub use background_sync::{
    compute_submission_id, enrollment_key, load_background_sync_state, BackgroundSyncAuthProvider,
    BackgroundSyncAuthResolution, BackgroundSyncCredentialSource, BackgroundSyncCursor,
    BackgroundSyncEnrollmentRecord, BackgroundSyncEventNotification, BackgroundSyncEventSink,
    BackgroundSyncManager, BackgroundSyncPauseReason, BackgroundSyncPolicy, BackgroundSyncState,
    BackgroundSyncStatusEntry, BackgroundSyncSummary, BackgroundSyncWorkspaceHook,
    DurableSubmissionRecord, PersistedBackgroundSyncState, QueueSubmissionOutcome,
    SubmissionDeliveryStatus, BACKGROUND_SYNC_SCHEMA_VERSION,
    DEFAULT_BACKGROUND_SYNC_CONNECT_TIMEOUT_MS, DEFAULT_BACKGROUND_SYNC_INITIAL_BACKOFF_MS,
    DEFAULT_BACKGROUND_SYNC_MAX_BACKOFF_MS, DEFAULT_BACKGROUND_SYNC_MAX_RETRIES,
    DEFAULT_BACKGROUND_SYNC_POLL_INTERVAL_MS, DEFAULT_BACKGROUND_SYNC_REQUEST_TIMEOUT_MS,
    DEFAULT_BACKGROUND_SYNC_SSE_READ_TIMEOUT_MS,
};
pub use client::{
    connect_or_select_user_service, resolve_local_store_identity, ServiceConsumerState,
    ServiceEventBatch, ServiceEventConsumer, UserServiceBackend, UserServiceClient,
};
pub use crate::service_ipc::{DEFAULT_RESUME_WAIT_TIMEOUT_MS, MAX_RESUME_WAIT_TIMEOUT_MS};
pub use events::{
    opaque_lens_id, DurableEventLogState, LensDriftSnapshot, StoredDependencyChange,
    StoredEventScope, StoredNodeAccess, StoredSemanticEvent, StoredSymbolChange,
    DEFAULT_RESUME_MAX_BYTES, DEFAULT_RESUME_MAX_EVENTS, MAX_RESUME_MAX_BYTES,
    MAX_RESUME_MAX_EVENTS, MIN_RESUME_MAX_BYTES, SERVICE_EVENTS_SCHEMA_VERSION,
};
pub use handler::{PreMutationHook, UserServiceHandler, DEFAULT_SERVICE_EVENT_REPLAY_CAPACITY};
pub use ket_workspace_host::{
    AggregateBudgetConfig, AggregateMemoryReport, AggregatePressureLevel, CancellationToken,
    DiscoveryTrigger, DisposableRegistry, HostEvictionPolicy, LocalOpenOptions,
    RevocationCleanupReport, SchedulerTelemetryReport, ScopedQueueDiagnostics,
    ScopedWorkspaceDiagnostics, ServiceBudgetTier, WorkClass, WorkRequest, WorkspaceQueueReport,
};
pub use legacy::{
    cleanup_stale_legacy_descriptor, inspect_legacy_daemon, transition_legacy_daemon,
    LegacyDaemonStatus, LegacyTransitionOutcome,
};
pub use native::{
    evaluate_registration_health, probe_daemon_binary, resolve_bundled_daemon_binary,
    verify_daemon_compatibility, DaemonBinaryMetadata, NativeManagerState, NativePlatform,
    NativeServiceAdapter, PreviousVersionSnapshot, RegistrationHealth, ServiceLaunchSpec,
    ServiceRegistrationRecord, SERVICE_REGISTRATION_SCHEMA_VERSION,
};
pub use crate::workspace::{
    ScopedVerificationDiagnostics, SharedVerificationConfig, SharedVerificationCoordinator,
    SharedVerificationError, SharedVerificationTelemetry, SubscriberCancelSignal,
    VerificationLeaseRecord, VerificationPriority,
};
pub use operations::{
    canonical_repo_name_for_store, classify_service_operation, classify_work_request,
    operation_records_receipt, BackgroundSyncDisableRequest, BackgroundSyncEnrollRequest,
    BackgroundSyncOfflineControlRequest, BackgroundSyncQueueSubmissionRequest,
    BackgroundSyncStatusRequest, BackgroundSyncStatusResponse, BackgroundSyncTriggerRequest,
    CallerSigner, DrainControlRequest, DrainControlResponse, DryCheckRequest,
    LandChangeSetOutcomeResponse, LandChangeSetSubmitRequest, LandSubmitRequest,
    McpToolCallRequest, RegisterStoreRequest, RegisterStoreResponse, ServiceStatusReport,
    ServiceWorkspaceDiagnostics, SubscribeRequest, SubscribeResponse, OP_BACKGROUND_SYNC_DISABLE,
    OP_BACKGROUND_SYNC_ENROLL, OP_BACKGROUND_SYNC_QUEUE_SUBMISSION, OP_BACKGROUND_SYNC_STATUS,
    OP_BACKGROUND_SYNC_TRIGGER, OP_GOAL_POLICY, OP_LENS_CLOSE, OP_LENS_INSPECT,
    classify_verification_priority,
    OP_LENS_LAND_CLEAN_RESOLUTION, OP_LENS_LAND_PATCH, OP_LENS_LAND_PREPARE,
    OP_LENS_LAND_RECONCILE, OP_LENS_LAND_SUBMIT, OP_LENS_LAND_SUBMIT_CHANGE_SET, OP_LENS_LIST,
    OP_LENS_OPEN, OP_LENS_REFRESH_AFTER_RESOLVE, OP_LENS_SPAWN, OP_LENS_SWITCH_GOAL,
    OP_LENS_SYNC_WORKTREE, OP_MCP_RPC, OP_MCP_TOOL_CALL, OP_PROPOSAL_BUNDLE, OP_RANGE_DIFF,
    OP_REMOTE_SYNC, OP_REVERT_PREPARE, OP_SUBSCRIPTION_SUBSCRIBE, OP_SUPERPOSITION_INSPECT,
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
pub use parity::{
    GoalPolicyRequest, GoalsQueryRequest, InventoryRequest, LensCloseRequest, LensInspectRequest,
    LensOpenRequest, LensRefreshAfterResolveRequest, LensSwitchGoalRequest, ProposalBundleRequest,
    RangeDiffRequest, RevertPrepareRequest, RevertPrepareResponse, RevertPreviewIpcRequest,
    RevertSubmitRequest, SuperpositionInspectRequest,
    WorkspaceCheckoutRequest, WorkspaceDepsRequest, WorkspaceLogRequest, WorkspacePlanStateRequest,
    WorkspaceRemotesRequest, MAX_REVERT_EVIDENCE_ENTRIES,
};
pub use paths::{
    redact_diagnostic_text,
    current_process_rss_bytes, default_user_service_state_dir, ensure_private_state_dir,
    process_rss_bytes, redact_service_log_text, refuse_symlink, resolve_user_service_state_dir,
    verify_private_file, SERVICE_BACKGROUND_SYNC_FILE, SERVICE_CONTROL_FILE,
    SERVICE_LIFECYCLE_LOCK_FILE, SERVICE_LOG_FILE, SERVICE_REGISTRATION_FILE,
    SERVICE_REGISTRY_FILE, SERVICE_SPECULATIVE_WARMUP_FILE, SERVICE_START_LOCK_FILE,
    WORKSPACE_STORAGE_SCHEMA_VERSION, SERVICE_VERIFICATION_LEASES_FILE,
};
pub use runtime::{
    notify_all_services_cancelled, ServiceControlDescriptor, ServiceShutdownHandle,
    ServiceShutdownReason, UserServiceConfig, UserServiceServer,
};
pub use speculative_warmup::{
    compute_exact_warmup_input_digest, compute_lens_files_digest, is_relevant_warmup_path,
    load_speculative_warmup_state, ForegroundActivityGuard, PersistedSpeculativeWarmupState,
    ScopedWarmupDiagnostics, SpeculativeWarmupLimits, SpeculativeWarmupManager,
    SpeculativeWarmupPolicy, SpeculativeWarmupSummary, WarmupEnrollmentRecord, WarmupPauseReason,
    WarmupState, WarmupTargetKind, WarmupTelemetryCounters, WarmupTriggerSource,
    WarmupWorkspaceStatusEntry, DEFAULT_WARMUP_DEBOUNCE_MS,
    DEFAULT_WARMUP_FOREGROUND_COOLDOWN_MS, DEFAULT_WARMUP_MAX_COMPLETED_ENTRIES,
    DEFAULT_WARMUP_MAX_CONCURRENT_JOBS, DEFAULT_WARMUP_MAX_CPU_MS_PER_MINUTE,
    DEFAULT_WARMUP_MAX_QUEUED_JOBS, DEFAULT_WARMUP_MAX_WALL_MS_PER_JOB,
    SPECULATIVE_WARMUP_SCHEMA_VERSION,
};
