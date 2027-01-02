//! Hosted multi-tenant Ket server foundation (`ket-server`).
//!
//! Combines pluggable object & metadata storage, zero-trust per-repo remote sync,
//! OIDC/SSO short-lived ML-DSA-87 Certificate Authority with signed CRL distribution,
//! org-wide `CapabilityPolicy` inheritance, multi-tenant MCP Streamable HTTP & SSE,
//! OpenTelemetry observability, and SLSA v1.0 / audit provenance export.

pub mod coordination;
pub mod gc;
pub mod host;
pub mod http;
pub mod oidc;
pub mod otlp;
pub mod outbox;
pub mod plan;
pub mod sql_backends;
pub mod storage;
pub mod tenant;

pub use gc::{
    AcquireUploadLeaseRequest, AcquireUploadLeaseResponse, RepoRetentionStatus, ServerGcReport,
    ServerGcRequest, ServerShredScopeReport, ServerShredScopeRequest,
};
pub use plan::{
    compute_server_plan_digest, redact_server_error_text, sha256_canonical_json,
    verify_server_plan, ConfirmationRequiredError, ServerActorRevokePreview,
    ServerCaRevokePreview, ServerOrgPolicyUpdatePreview, ServerOrgRetentionUpdatePreview,
    ServerReleaseRootRevokePreview, ServerRepoPolicyUpdatePreview,
    ServerRepoRetentionUpdatePreview, ServerTokenRevokePreview, ServerTokenRevokeResult,
    StalePlanError, SERVER_PLAN_DOMAIN,
};
pub use host::{
    HostedTenantOpenContext, HostedTenantRuntime, HostedWorkspaceMetricsSnapshot,
    HostedWorkspaceRegistry, DEFAULT_HOSTED_SWEEP_INTERVAL_SECS,
};
pub use http::{
    is_loopback_bind_addr, resolve_admin_token, KetServerConfig, KetServerHandle, McpSessionStore,
    ResolvedAdminToken, TlsConfig, DEFAULT_MAX_MCP_SESSIONS, DEFAULT_MCP_SESSION_TTL_SECS,
};
pub use oidc::{
    load_oidc_providers_from_path, parse_oidc_providers_json, validate_jwks_uri,
    verify_jwt_with_jwks, CaError, CaService, Ed25519OidcSigner, Es256OidcSigner, HttpJwksProvider,
    Jwk, JwksDocument, JwksProvider, OidcClaimPolicyRule, OidcIssueRequest, OidcIssueResponse,
    OidcProviderBootstrapConfig, OidcProviderConfig, OidcProviderKind, RevokeCertRequest,
    StaticJwksProvider, SubDelegateRequest, VerifiedOidcClaims,
};
pub use otlp::{
    build_redacted_otlp_payload, export_otlp_traces_http, export_otlp_traces_http_with_redaction,
};
pub use outbox::{
    DurableReplayPlan, EventOutboxMetricsSnapshot, IntakeStreamMetricsSnapshot, IntakeWakeBatch,
    OutboxRetention, OutboxStoreStats, PendingRepoEvent, RepoEventScope, RepoEventWindow,
    RepoSseEvent, DEFAULT_OUTBOX_REPLAY_BATCH_SIZE, MAX_INTAKE_WAKE_ENTRIES_PER_REPO,
};
pub use storage::{
    build_s3_delete_objects_xml, content_md5_b64, escape_sql_like_literal, hash_bearer_token,
    matches_sql_like, md5_digest, sql_like_prefix_clause, sql_like_prefix_pattern,
    validate_identifier, validate_namespace, AuditIndexEntry, BatchDeleteError, BatchDeleteResult,
    InMemoryObjectStore, InMemorySqlBackend, LocalFsObjectStore, LocalJsonMetadataStore,
    MetadataStore, ObjectStore, OrgRecord, RepoGcState, RepoRecord, RepoRetentionQuotaOverride,
    RepoTipVerificationState, RetentionQuotaPolicy, S3Config, S3ObjectStore, ServerGcMarkEntry,
    ServerRetiredProposal, ServerUploadLease, SqlTableBackend, SqlWriteOp, StorageError,
    StructuredSqlMetadataStore, SyncCommit, TenantTokenRecord, SQL_LIKE_ESCAPE_CHAR,
};
pub use tenant::{
    hosted_workspace_id, ApproveProposalRequest, AttachReleaseRequest, CertPopAuth,
    CreateProposalRequest, IssuedTenantToken, SyncVerificationMode, TenantCaller, TenantError,
    TenantManager, DEFAULT_TENANT_TOKEN_TTL_SECS, MAX_TENANT_TOKEN_TTL_SECS,
};

pub use sql_backends::{
    migrate_json_dir_to_metadata_store, migrate_metadata_store, open_metadata_store_from_url,
    redact_database_url, MetadataMigrationReport, PostgresSqlBackend, SqliteSqlBackend,
};
