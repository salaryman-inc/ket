//! Hosted multi-tenant Ket server foundation (`ket-server`).
//!
//! Combines pluggable object & metadata storage, zero-trust per-repo remote sync,
//! OIDC/SSO short-lived ML-DSA-87 Certificate Authority with signed CRL distribution,
//! org-wide `CapabilityPolicy` inheritance, multi-tenant MCP Streamable HTTP & SSE,
//! OpenTelemetry observability, and SLSA v1.0 / audit provenance export.

pub mod http;
pub mod oidc;
pub mod otlp;
pub mod sql_backends;
pub mod storage;
pub mod tenant;

pub use http::{
    is_loopback_bind_addr, resolve_admin_token, KetServerConfig, KetServerHandle, McpSessionStore,
    ResolvedAdminToken, TlsConfig, DEFAULT_MAX_MCP_SESSIONS, DEFAULT_MCP_SESSION_TTL_SECS,
};
pub use oidc::{
    load_oidc_providers_from_path, parse_oidc_providers_json, validate_jwks_uri,
    verify_jwt_with_jwks, CaError, CaService, Ed25519OidcSigner, Es256OidcSigner,
    HttpJwksProvider, Jwk, JwksDocument, JwksProvider, OidcClaimPolicyRule, OidcIssueRequest,
    OidcIssueResponse, OidcProviderBootstrapConfig, OidcProviderConfig, OidcProviderKind,
    RevokeCertRequest, StaticJwksProvider, SubDelegateRequest, VerifiedOidcClaims,
};
pub use otlp::export_otlp_traces_http;
pub use storage::{
    escape_sql_like_literal, hash_bearer_token, matches_sql_like, sql_like_prefix_clause,
    sql_like_prefix_pattern, validate_identifier, validate_namespace, AuditIndexEntry,
    InMemoryObjectStore, InMemorySqlBackend, LocalFsObjectStore, LocalJsonMetadataStore,
    MetadataStore, ObjectStore, OrgRecord, RepoRecord, RepoTipVerificationState, S3Config,
    S3ObjectStore, SqlTableBackend, SqlWriteOp, StorageError, StructuredSqlMetadataStore,
    SyncCommit, TenantTokenRecord, SQL_LIKE_ESCAPE_CHAR,
};
pub use tenant::{
    hosted_workspace_id, ApprovePreviewRequest, AttachReleaseRequest, CertPopAuth,
    CreatePreviewRequest, IssuedTenantToken, RepoSseEvent, SyncVerificationMode, TenantCaller,
    TenantError, TenantManager, UpdatePreviewDeploymentRequest, DEFAULT_TENANT_TOKEN_TTL_SECS,
    MAX_TENANT_TOKEN_TTL_SECS,
};

pub use sql_backends::{
    migrate_json_dir_to_metadata_store, migrate_metadata_store, open_metadata_store_from_url,
    redact_database_url, MetadataMigrationReport, PostgresSqlBackend, SqliteSqlBackend,
};
