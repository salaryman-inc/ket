//! Hosted multi-tenant Ket server foundation (`ket-server`).
//!
//! Combines pluggable object & metadata storage, zero-trust per-repo remote sync,
//! OIDC/SSO short-lived ML-DSA-87 Certificate Authority with signed CRL distribution,
//! org-wide `CapabilityPolicy` inheritance, multi-tenant MCP Streamable HTTP & SSE,
//! OpenTelemetry observability, and SLSA v1.0 / audit provenance export.

pub mod http;
pub mod oidc;
pub mod otlp;
pub mod storage;
pub mod tenant;

pub use http::{KetServerConfig, KetServerHandle};
pub use oidc::{
    validate_jwks_uri, verify_jwt_with_jwks, CaError, CaService, Ed25519OidcSigner,
    Es256OidcSigner, HttpJwksProvider, Jwk, JwksDocument, JwksProvider, OidcClaimPolicyRule,
    OidcIssueRequest, OidcIssueResponse, OidcProviderConfig, OidcProviderKind, RevokeCertRequest,
    StaticJwksProvider, SubDelegateRequest, VerifiedOidcClaims,
};
pub use otlp::export_otlp_traces_http;
pub use storage::{
    escape_sql_like_literal, hash_bearer_token, matches_sql_like, sql_like_prefix_clause,
    sql_like_prefix_pattern, validate_identifier, validate_namespace, AuditIndexEntry,
    InMemorySqlBackend, LocalFsObjectStore, LocalJsonMetadataStore, MetadataStore, ObjectStore,
    OrgRecord, RepoRecord, S3Config, S3ObjectStore, SqlTableBackend, StorageError,
    StructuredSqlMetadataStore, TenantTokenRecord, SQL_LIKE_ESCAPE_CHAR,
};
pub use tenant::{
    ApprovePreviewRequest, AttachReleaseRequest, CertPopAuth, CreatePreviewRequest,
    IssuedTenantToken, TenantCaller, TenantError, TenantManager, UpdatePreviewDeploymentRequest,
    DEFAULT_TENANT_TOKEN_TTL_SECS, MAX_TENANT_TOKEN_TTL_SECS,
};
