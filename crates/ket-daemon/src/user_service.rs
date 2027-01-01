//! Optional per-user persistent local service (`#408`) built on `#407`
//! [`ket_workspace_host::LocalWorkspaceHost`] and `#410` [`crate::service_ipc`].
//!
//! Replaces legacy per-repository managed daemons when explicitly enabled while keeping
//! disabled installations 100% standalone with zero background processes.

pub mod client;
pub mod handler;
pub mod legacy;
mod mcp_scope;
pub mod native;
pub mod operations;
pub mod paths;
pub mod runtime;

pub use client::{
    connect_or_select_user_service, resolve_local_store_identity, UserServiceBackend,
    UserServiceClient,
};
pub use handler::{PreMutationHook, UserServiceHandler, DEFAULT_SERVICE_EVENT_REPLAY_CAPACITY};
pub use ket_workspace_host::{
    DiscoveryTrigger, DisposableRegistry, HostEvictionPolicy, LocalOpenOptions,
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
pub use operations::{
    canonical_repo_name_for_store, classify_service_operation, operation_records_receipt,
    CallerSigner, DrainControlRequest, DrainControlResponse, DryCheckRequest, LandSubmitRequest,
    McpToolCallRequest, RegisterStoreRequest, RegisterStoreResponse, ServiceStatusReport,
    SubscribeRequest, SubscribeResponse, OP_LENS_LAND_CLEAN_RESOLUTION, OP_LENS_LAND_PATCH,
    OP_LENS_LAND_PREPARE, OP_LENS_LAND_RECONCILE, OP_LENS_LAND_SUBMIT, OP_LENS_SPAWN,
    OP_LENS_SYNC_WORKTREE, OP_MCP_RPC, OP_MCP_TOOL_CALL, OP_REMOTE_SYNC,
    OP_SUBSCRIPTION_SUBSCRIBE, OP_WORKSPACE_CHECK_EDIT, OP_WORKSPACE_CONTEXT,
    OP_WORKSPACE_DRY_CHECK, OP_WORKSPACE_STATUS,
};
pub use paths::{
    current_process_rss_bytes, default_user_service_state_dir, ensure_private_state_dir,
    process_rss_bytes, redact_service_log_text, refuse_symlink, resolve_user_service_state_dir,
    verify_private_file, SERVICE_CONTROL_FILE, SERVICE_LIFECYCLE_LOCK_FILE, SERVICE_LOG_FILE,
    SERVICE_REGISTRATION_FILE, SERVICE_REGISTRY_FILE, SERVICE_START_LOCK_FILE,
    WORKSPACE_STORAGE_SCHEMA_VERSION,
};
pub use runtime::{
    ServiceControlDescriptor, ServiceShutdownReason, UserServiceConfig, UserServiceServer,
};
