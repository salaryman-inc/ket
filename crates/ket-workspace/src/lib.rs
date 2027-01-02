pub mod advisory;
pub mod change_set_index;
pub(crate) mod checkpoint_codec;
pub mod engine;
pub mod error;
pub mod gc;
pub mod git;
pub(crate) mod graph_store;
pub mod log_pack;
pub mod log_pack_v2;
pub(crate) mod object_pack;
pub mod object_store;
pub mod plugins;
pub mod range;
pub mod releases;
pub mod remote;
pub mod security;
pub(crate) mod transaction;
pub mod verifier;
pub mod workspace;

pub use change_set_index::{
    change_set_index_path, compute_change_set_storage_accounting, ChangeSetIndex,
    ChangeSetLocation, ChangeSetStorageAccounting, PatchMembershipLocation,
    CHANGE_SET_INDEX_REL_PATH, CHANGE_SET_INDEX_VERSION,
};
pub use log_pack_v2::{
    write_log_pack_v2, ChangeSetArchiveAccounting, LogPackV2Index, WrittenLogPackV2,
};
pub use engine::{
    has_pending_transaction, read_genesis_workspace_id, recover_workspace_transaction,
    recover_workspace_transaction_typed, workspace_id_for_genesis, workspace_revision,
    workspace_revision_id, HostedWorkspaceEngine, ProposalReviewContext,
    WorkspaceAuthorizationApi, WorkspaceHistoryApi, WorkspaceReconciliationApi,
    WorkspaceSubmissionTransport, WorkspaceTransactionApi, WorkspaceVerificationApi,
};
pub use error::{
    classify_legacy_message, IpcErrorPayload, IpcResultEnvelope, WorkspaceError,
    WorkspaceErrorCategory, WorkspaceErrorCode, WorkspaceResult, IPC_ERROR_CATEGORY_HEADER,
    IPC_ERROR_CODE_HEADER, IPC_ERROR_PAYLOAD_HEADER,
};
pub use gc::{
    acquire_upload_lease, list_upload_leases, pin_provenance_bundle_for_gc,
    pin_release_attestation_for_gc, record_retired_proposal, record_scope_ciphertext_refs,
    release_upload_lease, run_local_gc, write_upload_lease, GcCategory, GcCategoryBreakdown,
    GcCategorySummary, GcOptions, GcReport, RetiredProposalRecord, ScopeCiphertextIndex,
    ScopeCiphertextRefs, UploadLease, UploadLeaseGuard, DEFAULT_GC_GRACE_SECS,
    DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS, DEFAULT_UPLOAD_LEASE_TTL_SECS,
};
pub use git::{export_with_options_typed, GitExportOptions, GIT_BLOB_MANIFEST_FILE};
pub use ket_crypto::persistence::write_atomic;
pub use ket_lang::worker_pool;
pub use object_store::{
    CheckpointDeltaPack, CheckpointPrefixCache, CheckpointWriteStats, ContentObjectStore,
    FrontierCheckpoint, NodeHeader, DEFAULT_MAX_DELTA_CHAIN_LEN,
};
#[allow(deprecated)]
pub use workspace::{canonical_client_edit_payload, canonical_human_cosign_payload};
pub use workspace::{
    apply_sandbox_config, batch_operation_id, build_next_lens_patch,
    canonical_proposal_approval_payload, canonical_read_payload, canonical_rpc_action_payload,
    capture_conflicts_sidecar_snapshot_locked, capture_lens_projection_snapshot,
    capture_lens_projection_snapshot_for_actor_id, check_lens_edit_offline, clear_lens_reads,
    clear_pending_lens_submission, compute_lens_drift, compute_lens_submission_fingerprint,
    compute_node_provenance, compute_node_provenance_from_audit, compute_remote_freshness,
    compute_remote_freshness_multi,
    compute_webhook_signature, deliver_webhook_json, dry_check_human_lens,
    dry_check_human_lens_with_options, enrich_causal_conflicts_from_symbols, ensure_in_place_lens,
    evaluate_lens_check_edit, export_frontier_to_git, export_frontier_to_git_with_options,
    flush_webhook_outbox, flush_webhook_outbox_redacted, generate_action_nonce,
    generate_operation_id, human_lens_status, hydrate_lens_asset, hydrate_lens_asset_with_options,
    hydrate_lens_cone, hydrate_lens_cone_with_options,
    init_ket_workspace, init_ket_workspace_in, init_ket_workspace_with_mode,
    init_ket_workspace_with_options, land_human_lens, land_human_lens_detailed,
    land_human_lens_with_transport, load_lens_conflicts_sidecar, load_lens_reads,
    load_lens_registry, load_pending_lens_submission, load_pinned_release_trust_roots,
    open_agent_lens, open_agent_lens_with_mode, open_agent_lens_with_options, open_human_lens,
    open_human_lens_with_mode, open_human_lens_with_options, open_lens_for_actor,
    open_lens_for_actor_with_options, open_raw_lens, prepare_clean_resolution,
    prepare_dry_check_human_lens, prepare_lens_land,
    reconcile_lens_land, reconcile_lens_land_snapshot, reconcile_lens_submission,
    record_lens_file_read, refresh_lens_after_resolve, refresh_lens_conflicts_sidecar,
    refresh_lens_conflicts_sidecar_from_snapshot, register_lens, resolve_local_signer,
    save_lens_reads, save_pending_lens_submission, semantic_patch_payload_digest, sign_read_args,
    sign_rpc_action, sync_human_lens, sync_human_lens_with_mode, sync_human_lens_with_options,
    unregister_lens,
    update_lens_conflicts_sidecar, validate_external_key_path, validate_operation_id,
    verify_and_sign_clean_resolution, verify_webhook_signature, workspace_open_counts,
    BlockedLandingRecord, CandidateFingerprint, CandidateScopeMode, CausalConflictDetail,
    CommitContention, CommitRetryPolicy, ConcurrentChangeKind, ConcurrentModificationWarning,
    ConflictsSidecarSnapshot, ContractDriftWarning, DaemonCleanResolutionCandidate,
    verify_and_sign_clean_resolution_with_trust, verify_and_sign_prepared_lens_change_set,
    verify_pre_reconciled_lens_change_set, LocalLensLandTrust,
    DaemonCleanResolutionRequest, DaemonCleanResolutionResponse, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandPrepareResponse, DaemonLandReconcileRequest,
    DaemonLandReconcileResponse, DecryptedGraphView, DependenciesSnapshot,
    active_dependency_environment_lease_count, dependency_coalescing_stats, host_abi,
    normalize_manifest_path, sanitize_for_persistence, ComputedEnvironmentFingerprint,
    CrashRecoveryReport, DependencyCoalescingStats, DependencyConfig, DependencyInstallPolicy,
    EnvironmentOrigin, EnvironmentRecord, FingerprintInputsSummary, FingerprintPlatformContext,
    GenerationLeaseGuard, GenerationLeaseRecord, LensDepsState, LensEcosystemBinding,
    ProvisioningFailure, PruneGenerationsReport,
    DetachedLensDryCheckJob, EffectiveSandboxCaps, FileMetadataStamp, FileStatFingerprint,
    GrantScopeReport, HistoricalChangeSetEvidence, HttpProposalWebhookHook, InitKeyMode,
    KetWorkspaceServer, LensBinding, LensCheckEditReport, LensCheckEditRequest, LensCheckOptions,
    LensCheckReport, LensConflictsSidecar, LensDriftReport, LensDriftState, LensFileConflicts,
    LensLandOptions, LensLandReport, LensLandStatus, LensLock, LensMaterializationMode,
    LensMaterializationSummary, LensMaterializeOptions, LensProjectionMode,
    LensPatchOutcome, LensPatchSubmission, LensProjectionSnapshot, LensReadEntry, LensReadsLog,
    LensRecordReadReport,
    LensRegistry, LensRegistryEntry, LocalLensManifest, McpProfile, NodeChangeProvenance,
    ObservedUpstreamFrontier, PendingLensBatch, PendingLensSubmission, PersistedKetConfig,
    PreparedLandBatch, PreparedLensDryCheck, PreservedBase, PublishedChangeSetReport,
    QuarantinedPatch, ReadOnlyWorkspaceSnapshot, RemoteEndpointFreshness, RemoteFreshnessReport,
    RemoteFreshnessState, RevokeScopeReport, ScopeAuditEntry, SecretAuditReport,
    SecretKeyAuditEntry, SecretNeedsRotationEntry, SetConfidentialityReport, SetSecretReport,
    SetSecretRequest, ShredScopeReport, SnapshotToken, StartupTimings, StructuralConflictDetail,
    SubmissionState, SuperpositionDetail, SuperpositionVariantSummary, TracksConfig,
    VerificationFailureDetail, VerifiedFrontierCheckout, WebhookConfig, WebhookFlushReport,
    WebhookOutbox, WebhookOutboxEntry, WebhookOutboxStatus, WorkspaceChangeSetPublishOptions,
    WorkspaceChangeSetVerifyOptions, WorkspaceDirFingerprint, WorkspaceOpenCounts,
    ChangeSetPublicationOptions, ChangeSetPublicationOutcome, DetachedChangeSetVerifyJob,
    PreparedChangeSetLanding, PreverifiedChangeSet,
    current_verification_subscriber_context, enter_verification_subscriber_context,
    graph_has_sensitive_nodes, DeliveryAuthorizerFn, JobResourceAcquirerFn,
    ScopedVerificationDiagnostics, SharedVerificationConfig, SharedVerificationCoordinator,
    SharedVerificationError, SharedVerificationKey, SharedVerificationKeyInput,
    SharedVerificationTelemetry, SubscriberCancelSignal, VerificationLeaseRecord,
    VerificationPriority, VerificationSubscriberContext, VerificationSubscriberGuard,
    AffectedRevertNode, DownstreamDependentInfo, OriginChangeSetSummary, PersistentInvariantCheck,
    PreparedRevertExecution, PreparedRevertPayload, RevertAuthorizationPreview, RevertBlocker,
    RevertExecutionOutcome, RevertOverlapInfo, RevertPrepareOptions, RevertPreview,
    RevertPreviewRequest, RevertSelection, RevertSiblingInfo, RevertVerificationScope,
    SelectedRevertPatch, REVERT_DIGEST_METADATA_KEY, REVERT_OF_METADATA_KEY,
    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY, REVERT_ORIGIN_ROOT_METADATA_KEY,
    REVERT_PREVIEW_ID_METADATA_KEY, REVERT_SCOPE_METADATA_KEY,
    DEFAULT_COMMIT_INITIAL_BACKOFF_MS, DEFAULT_COMMIT_LOCK_TIMEOUT_MS,
    DEFAULT_COMMIT_MAX_BACKOFF_MS, DEFAULT_COMMIT_MAX_RETRIES, DEFAULT_MAX_LENS_READ_ENTRIES,
    LENS_BACKING_CACHE_REL, LENS_CONFLICTS_SCHEMA_VERSION, LENS_READS_SCHEMA_VERSION,
    MAX_PER_FILE_READ_ENTRIES,
    OPERATION_ID_METADATA_KEY,
    materialize_workspace_file_paths, materialize_workspace_file_paths_with_backend,
    probe_workspace_filesystem_paths, probe_workspace_filesystem_paths_with_backend,
    validate_workspace_destination_ownership, WorkspaceFilesystemMaterializeRequest,
    WorkspaceFilesystemProbeRequest,
    inspect_filesystem_diagnostics, inspect_filesystem_diagnostics_with_provider,
    inspect_workspace_readiness_readonly, inspect_workspace_readiness_with_env,
    CallerReadinessContext, CertificateReadinessSummary, DefaultFilesystemReadinessProvider,
    DependenciesReadinessSection, DependencyEcosystemReadiness, DiskReadinessSummary,
    ExternalPluginReadiness, FilesystemReadinessInput, FilesystemReadinessProvider,
    FilesystemReadinessSection, HostResourceProbe, MemoryReadinessSummary, MemoryTelemetry,
    OsHostResourceProbe, PrerequisiteStatus, ReadinessDiagnostic, ReadinessEnvironment,
    ResourceProbeOutcome, ResourceThresholds, ResourcesReadinessSection, RunnerCommandReadiness,
    RunnersReadinessSection, ScopedRightsReadinessSection, SynchronizationReadinessSection,
    ToolchainEntry, ToolchainsReadinessSection, TrustReadinessSection,
    WorkspaceProvisioningSection, WorkspaceReadinessReport, WorkspaceReadinessRequest,
    READINESS_REPORT_SCHEMA_VERSION,
};
