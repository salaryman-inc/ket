//! Multi-tenant Axum HTTP server (`ket-server`).
//!
//! Exposes OIDC/SSO CA endpoints, org/repo policy management, authenticated
//! `ket push`/`ket pull` sync, multi-tenant MCP Streamable HTTP, isolated per-repo
//! live SSE, shared proposals, SLSA v1.0 provenance export, and
//! Prometheus/JSON metrics.

use crate::gc::{AcquireUploadLeaseRequest, ServerGcRequest, ServerShredScopeRequest};
use crate::host::{HostedTenantRuntime, HostedWorkspaceRegistry};
use crate::oidc::{
    CaError, CaService, OidcIssueRequest, OidcProviderConfig, RevokeCertRequest, SubDelegateRequest,
};
use crate::plan::redact_server_error_text;
use crate::storage::{
    LocalFsObjectStore, LocalJsonMetadataStore, MetadataStore, ObjectStore,
    RepoRetentionQuotaOverride, RetentionQuotaPolicy, StorageError,
};
use crate::tenant::{
    ApproveProposalRequest, AttachReleaseRequest, CertPopAuth, CreateProposalRequest,
    IssuedTenantToken, TenantCaller, TenantError, TenantManager, DEFAULT_TENANT_TOKEN_TTL_SECS,
};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive};
use axum::response::{IntoResponse, Response, Sse};
use axum::routing::{delete, get, head, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::stream;
use ket_core::{extract_since_query_param, parse_sse_cursor, TelemetryCollector};
use ket_crypto::persistence::{ensure_directory, write_private};
use ket_crypto::{
    ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, ReleaseTrustRoot, RepoCapabilityOverride,
    ShortLivedCert,
};
use ket_workspace::remote::change_set::{
    PartialChangeSetSyncRequest, PartialSyncDisclosurePolicy,
};
use ket_workspace::remote::{MissingChunksRequest, SyncPushRequest};
use ket_workspace_host::{
    HostError, HostEvictionPolicy, LeaseKind, LeasedStore, LifecycleClock, SystemClock,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, oneshot, Semaphore};

/// Default idle TTL in seconds for multi-tenant MCP Streamable HTTP sessions (1 hour).
pub const DEFAULT_MCP_SESSION_TTL_SECS: u64 = 3600;
/// Default maximum number of concurrent tracked MCP sessions across the server.
pub const DEFAULT_MAX_MCP_SESSIONS: usize = 4096;

/// TLS certificate and private key paths for `ket-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl TlsConfig {
    /// Validate that both PEM files exist, contain certificate/private-key blocks,
    /// and that the private key file is not group- or world-accessible on Unix.
    pub fn validate(&self) -> Result<(), String> {
        let cert_meta = fs::metadata(&self.cert_path).map_err(|e| {
            format!(
                "Invalid TLS certificate path {}: {e}",
                self.cert_path.display()
            )
        })?;
        if !cert_meta.is_file() {
            return Err(format!(
                "TLS certificate path {} is not a regular file",
                self.cert_path.display()
            ));
        }
        let key_meta = fs::metadata(&self.key_path).map_err(|e| {
            format!(
                "Invalid TLS private key path {}: {e}",
                self.key_path.display()
            )
        })?;
        if !key_meta.is_file() {
            return Err(format!(
                "TLS private key path {} is not a regular file",
                self.key_path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = key_meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "TLS private key {} has insecure permissions {:04o}; restrict to 0600",
                    self.key_path.display(),
                    mode
                ));
            }
        }
        let cert_pem = fs::read_to_string(&self.cert_path).map_err(|e| {
            format!(
                "Failed to read TLS certificate {}: {e}",
                self.cert_path.display()
            )
        })?;
        if !cert_pem.contains("-----BEGIN CERTIFICATE-----")
            || !cert_pem.contains("-----END CERTIFICATE-----")
        {
            return Err(format!(
                "TLS certificate {} does not contain a valid PEM CERTIFICATE block",
                self.cert_path.display()
            ));
        }
        let key_pem = fs::read_to_string(&self.key_path).map_err(|e| {
            format!(
                "Failed to read TLS private key {}: {e}",
                self.key_path.display()
            )
        })?;
        let has_key_begin = key_pem.contains("-----BEGIN PRIVATE KEY-----")
            || key_pem.contains("-----BEGIN RSA PRIVATE KEY-----")
            || key_pem.contains("-----BEGIN EC PRIVATE KEY-----");
        let has_key_end = key_pem.contains("-----END PRIVATE KEY-----")
            || key_pem.contains("-----END RSA PRIVATE KEY-----")
            || key_pem.contains("-----END EC PRIVATE KEY-----");
        if !has_key_begin || !has_key_end {
            return Err(format!(
                "TLS private key {} does not contain a valid PEM PRIVATE KEY block",
                self.key_path.display()
            ));
        }
        Ok(())
    }
}

/// Return `true` when `bind_addr` targets a loopback interface (`127.0.0.0/8`, `::1`, `localhost`).
pub fn is_loopback_bind_addr(bind_addr: &str) -> bool {
    if let Ok(sock) = bind_addr.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = if let Some(rest) = bind_addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        bind_addr.rsplit_once(':').map_or(bind_addr, |(h, _)| h)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Outcome of resolving or provisioning the `ket-server` admin bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAdminToken {
    pub token: String,
    pub generated: bool,
    pub persisted_path: Option<PathBuf>,
}

/// Resolve an explicit admin token, load an existing token file, or generate and persist
/// a new `0o600`-protected admin token file on first boot.
pub fn resolve_admin_token(
    cli_token: Option<String>,
    env_token: Option<String>,
    token_file: Option<PathBuf>,
    data_dir: &std::path::Path,
) -> Result<ResolvedAdminToken, String> {
    if let Some(tok) = cli_token {
        if token_file.is_some() {
            return Err("Cannot specify both --admin-token and --admin-token-file".into());
        }
        if tok.trim().is_empty() {
            return Err("Admin token must not be empty".into());
        }
        return Ok(ResolvedAdminToken {
            token: tok,
            generated: false,
            persisted_path: None,
        });
    }
    if let Some(tok) = env_token {
        if token_file.is_some() {
            return Err("Cannot specify both KET_SERVER_ADMIN_TOKEN and --admin-token-file".into());
        }
        if tok.trim().is_empty() {
            return Err("KET_SERVER_ADMIN_TOKEN must not be empty".into());
        }
        return Ok(ResolvedAdminToken {
            token: tok,
            generated: false,
            persisted_path: None,
        });
    }
    let path = token_file.unwrap_or_else(|| data_dir.join("admin-token"));
    if path.try_exists().map_err(|e| e.to_string())? {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read admin token file {}: {e}", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("Admin token file {} is empty", path.display()));
        }
        return Ok(ResolvedAdminToken {
            token: trimmed,
            generated: false,
            persisted_path: Some(path),
        });
    }
    let mut bytes = [0u8; 24];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut bytes)
        .map_err(|e| e.to_string())?;
    let token = format!("ket_admin_{}", hex::encode(bytes));
    let file_contents = format!("{token}\n");
    write_private(&path, file_contents.as_bytes(), false)?;
    Ok(ResolvedAdminToken {
        token,
        generated: true,
        persisted_path: Some(path),
    })
}

#[derive(Debug, Clone)]
struct McpSessionEntry {
    tenant: String,
    last_seen: u64,
    last_seq: u64,
}

#[derive(Debug, Default)]
struct McpSessionTable {
    next_seq: u64,
    entries: HashMap<String, McpSessionEntry>,
}

/// Bounded multi-tenant MCP session registry with TTL expiry and LRU-style cap eviction.
#[derive(Debug)]
pub struct McpSessionStore {
    ttl_secs: u64,
    max_sessions: usize,
    table: Mutex<McpSessionTable>,
}

impl McpSessionStore {
    /// Create a bounded session registry with `ttl_secs` idle lifetime and `max_sessions` cap.
    pub fn new(ttl_secs: u64, max_sessions: usize) -> Self {
        Self {
            ttl_secs: ttl_secs.max(1),
            max_sessions: max_sessions.max(1),
            table: Mutex::new(McpSessionTable::default()),
        }
    }

    /// Create and bind a new session ID to `tenant` at timestamp `now`, evicting expired or oldest entries.
    pub fn create_session(&self, tenant: String, now: u64) -> Option<String> {
        let mut raw = [0u8; 16];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut raw).ok()?;
        let sid = hex::encode(raw);
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.evict_expired_locked(&mut guard.entries, now);
        while guard.entries.len() >= self.max_sessions {
            let Some(oldest_sid) = guard
                .entries
                .iter()
                .min_by_key(|(_, entry)| (entry.last_seen, entry.last_seq))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.entries.remove(&oldest_sid);
        }
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.entries.insert(
            sid.clone(),
            McpSessionEntry {
                tenant,
                last_seen: now,
                last_seq: seq,
            },
        );
        Some(sid)
    }

    /// Validate that `sid` exists, has not expired at `now`, and belongs to `tenant`, refreshing its TTL.
    pub fn validate_and_touch(&self, sid: &str, tenant: &str, now: u64) -> bool {
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.evict_expired_locked(&mut guard.entries, now);
        let seq = guard.next_seq;
        let Some(entry) = guard.entries.get_mut(sid) else {
            return false;
        };
        if entry.tenant != tenant {
            return false;
        }
        entry.last_seen = now;
        entry.last_seq = seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        true
    }

    /// Remove a session explicitly (e.g. on `DELETE /mcp`).
    pub fn remove(&self, sid: &str) -> bool {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .remove(sid)
            .is_some()
    }

    /// Current number of tracked sessions (including any not yet lazily evicted).
    pub fn len(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` if no sessions are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn evict_expired_locked(&self, entries: &mut HashMap<String, McpSessionEntry>, now: u64) {
        let ttl = self.ttl_secs;
        entries.retain(|_, entry| now.saturating_sub(entry.last_seen) < ttl);
    }
}

/// Configuration for launching a [`KetServerHandle`].
pub struct KetServerConfig {
    pub bind_addr: String,
    pub ca_id: String,
    pub admin_token: String,
    pub object_store: Arc<dyn ObjectStore>,
    pub metadata_store: Arc<dyn MetadataStore>,
    pub ca_keys: ActorKeyPair,
    pub oidc_providers: Vec<OidcProviderConfig>,
    pub telemetry: Arc<TelemetryCollector>,
    pub tls: Option<TlsConfig>,
    pub worker_threads: Option<usize>,
    pub max_blocking_tasks: Option<usize>,
    pub mcp_session_ttl_secs: u64,
    pub max_mcp_sessions: usize,
}

impl fmt::Debug for KetServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KetServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("ca_id", &self.ca_id)
            .field("oidc_providers", &self.oidc_providers)
            .field("tls", &self.tls)
            .field("worker_threads", &self.worker_threads)
            .field("max_blocking_tasks", &self.max_blocking_tasks)
            .field("mcp_session_ttl_secs", &self.mcp_session_ttl_secs)
            .field("max_mcp_sessions", &self.max_mcp_sessions)
            .finish_non_exhaustive()
    }
}

impl KetServerConfig {
    /// Create a durable local filesystem + JSON metadata server configuration under `data_dir`.
    pub fn local(
        data_dir: impl Into<PathBuf>,
        bind_addr: impl Into<String>,
        admin_token: impl Into<String>,
    ) -> Result<Self, String> {
        Self::with_ca(data_dir, bind_addr, admin_token, None)
    }

    /// A supplied cell identity stays in memory and bypasses local key generation.
    pub fn with_ca(
        data_dir: impl Into<PathBuf>,
        bind_addr: impl Into<String>,
        admin_token: impl Into<String>,
        shared: Option<ActorKeyPair>,
    ) -> Result<Self, String> {
        let data_dir = data_dir.into();
        ensure_directory(&data_dir)?;
        let ca_key_path = data_dir.join("ca-key.json");
        let ca_keys = if let Some(keys) = shared {
            keys.validate_public()?;
            let challenge = b"ket-server CA bootstrap";
            let signature = keys
                .sign_bytes(challenge)
                .map_err(|_| "Invalid CA signing key")?;
            if !keys.verify_bytes(challenge, &signature) {
                return Err("CA key pair mismatch".into());
            }
            keys
        } else if ca_key_path.try_exists().map_err(|e| e.to_string())? {
            let raw = fs::read(&ca_key_path).map_err(|e| e.to_string())?;
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?
        } else {
            let generated = ActorKeyPair::generate("ket-server-ca")?;
            let encoded = serde_json::to_vec_pretty(&generated).map_err(|e| e.to_string())?;
            write_private(&ca_key_path, &encoded, false)?;
            generated
        };
        let object_store = Arc::new(
            LocalFsObjectStore::open(data_dir.join("objects")).map_err(|e| e.to_string())?,
        );
        let metadata_store = Arc::new(
            LocalJsonMetadataStore::open(data_dir.join("meta")).map_err(|e| e.to_string())?,
        );
        Ok(Self {
            bind_addr: bind_addr.into(),
            ca_id: ca_keys.actor_id.clone(),
            admin_token: admin_token.into(),
            object_store,
            metadata_store,
            ca_keys,
            oidc_providers: Vec::new(),
            telemetry: TelemetryCollector::new("ket-server"),
            tls: None,
            worker_threads: None,
            max_blocking_tasks: None,
            mcp_session_ttl_secs: DEFAULT_MCP_SESSION_TTL_SECS,
            max_mcp_sessions: DEFAULT_MAX_MCP_SESSIONS,
        })
    }
}

#[derive(Clone)]
struct AppState {
    manager: Arc<TenantManager>,
    workspace_host: Arc<HostedWorkspaceRegistry>,
    mcp_sessions: Arc<McpSessionStore>,
    blocking_limiter: Arc<Semaphore>,
}

fn acquire_repo_lease(
    state: &AppState,
    org: &str,
    repo: &str,
    kind: LeaseKind,
    owner_tag: &str,
) -> Result<LeasedStore<HostedTenantRuntime>, TenantError> {
    state
        .workspace_host
        .acquire_repo_lease(org, repo, kind, owner_tag)
        .map_err(|err| match err {
            HostError::StoreUnavailable { reason, .. } => TenantError::NotFound(reason),
            HostError::InvalidStoreIdentity(msg) => TenantError::BadRequest(msg),
            HostError::EvictionBlocked { store_key, reasons } => {
                TenantError::QuotaExceeded(format!(
                    "hosted workspace '{store_key}' resident capacity blocked: {}",
                    reasons.join(", ")
                ))
            }
            HostError::ShuttingDown => TenantError::Conflict("ket-server is shutting down".into()),
            other => TenantError::Internal(other.to_string()),
        })
}

async fn run_blocking<F, T>(state: &AppState, f: F) -> Result<T, TenantError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let _permit = state
        .blocking_limiter
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| TenantError::Internal("blocking execution pool closed".into()))?;
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| TenantError::Internal(format!("blocking task failed: {e}")))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOrgBody {
    org_id: String,
    #[serde(default)]
    display_name: String,
    policy: OrgCapabilityPolicy,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRepoBody {
    repo: String,
    #[serde(default)]
    repo_override: RepoCapabilityOverride,
    #[serde(default)]
    tracks: Option<ket_core::TracksConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueTokenBody {
    actor_id: String,
    #[serde(default = "default_true")]
    can_write: bool,
    #[serde(default)]
    can_manage_policy: bool,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlanActionQuery {
    #[serde(default, alias = "dry_run")]
    dry_run: bool,
    #[serde(default, alias = "plan_id")]
    plan_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlanActionBody {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    plan_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevokeTokenBody {
    #[serde(default)]
    token_id: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    plan_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaRevokeBody {
    #[serde(flatten)]
    request: RevokeCertRequest,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    plan_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ObjectQuery {
    #[serde(default = "default_ext_json")]
    ext: String,
}

fn default_ext_json() -> String {
    "json".to_string()
}

#[derive(Debug, Deserialize)]
struct MetricsQuery {
    #[serde(default)]
    format: Option<String>,
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

struct ExtractedCertPop {
    cert: ShortLivedCert,
    cert_chain: Vec<ShortLivedCert>,
    timestamp: u64,
    nonce: String,
    signature_b64: String,
}

fn extract_cert_pop(headers: &HeaderMap) -> Result<Option<ExtractedCertPop>, TenantError> {
    let Some(raw_hdr) = headers.get("x-ket-cert").and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let decoded = B64
        .decode(raw_hdr)
        .map_err(|e| TenantError::Unauthorized(format!("invalid X-Ket-Cert base64: {e}")))?;
    let cert: ShortLivedCert = serde_json::from_slice(&decoded)
        .map_err(|e| TenantError::Unauthorized(format!("invalid X-Ket-Cert JSON: {e}")))?;

    let cert_chain = if let Some(raw_chain) = headers
        .get("x-ket-cert-chain")
        .and_then(|v| v.to_str().ok())
    {
        let chain_bytes = B64.decode(raw_chain).map_err(|e| {
            TenantError::Unauthorized(format!("invalid X-Ket-Cert-Chain base64: {e}"))
        })?;
        serde_json::from_slice::<Vec<ShortLivedCert>>(&chain_bytes)
            .map_err(|e| TenantError::Unauthorized(format!("invalid X-Ket-Cert-Chain JSON: {e}")))?
    } else {
        Vec::new()
    };

    let ts_raw = headers
        .get("x-ket-cert-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            TenantError::Unauthorized(
                "X-Ket-Cert requires X-Ket-Cert-Timestamp proof-of-possession header".into(),
            )
        })?;
    let timestamp = ts_raw
        .trim()
        .parse::<u64>()
        .map_err(|_| TenantError::Unauthorized("invalid X-Ket-Cert-Timestamp integer".into()))?;

    let nonce = headers
        .get("x-ket-cert-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TenantError::Unauthorized(
                "X-Ket-Cert requires X-Ket-Cert-Nonce proof-of-possession header".into(),
            )
        })?
        .to_string();

    let signature_b64 = headers
        .get("x-ket-cert-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TenantError::Unauthorized(
                "X-Ket-Cert requires X-Ket-Cert-Signature proof-of-possession header".into(),
            )
        })?
        .to_string();

    Ok(Some(ExtractedCertPop {
        cert,
        cert_chain,
        timestamp,
        nonce,
        signature_b64,
    }))
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), TenantError> {
    let Some(token) = extract_bearer(headers) else {
        return Err(TenantError::Unauthorized(
            "missing admin bearer token".into(),
        ));
    };
    if !state.manager.is_admin_token(token) {
        return Err(TenantError::Forbidden("invalid admin bearer token".into()));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn authenticate_repo(
    state: &AppState,
    org: &str,
    repo: &str,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    require_write: bool,
) -> Result<TenantCaller, TenantError> {
    let bearer = extract_bearer(headers);
    let extracted = extract_cert_pop(headers)?;
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let cert_pop = extracted.as_ref().map(|e| CertPopAuth {
        cert: e.cert.clone(),
        cert_chain: e.cert_chain.clone(),
        method: method.as_str(),
        path_and_query,
        body,
        timestamp: e.timestamp,
        nonce: &e.nonce,
        signature_b64: &e.signature_b64,
    });
    state
        .manager
        .authenticate_tenant(org, repo, bearer, cert_pop, require_write)
}

fn parse_json_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, TenantError> {
    serde_json::from_slice(body)
        .map_err(|e| TenantError::BadRequest(format!("invalid JSON body: {e}")))
}

fn error_response(err: &TenantError) -> Response {
    let status = match err {
        TenantError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        TenantError::Forbidden(_) => StatusCode::FORBIDDEN,
        TenantError::NotFound(_) | TenantError::Storage(StorageError::NotFound(_)) => {
            StatusCode::NOT_FOUND
        }
        TenantError::BadRequest(_) | TenantError::Storage(StorageError::InvalidIdentifier(_)) => {
            StatusCode::BAD_REQUEST
        }
        TenantError::Conflict(_)
        | TenantError::StalePlan(_)
        | TenantError::Storage(StorageError::Conflict(_)) => StatusCode::CONFLICT,
        TenantError::ConfirmationRequired(_) => StatusCode::PRECONDITION_REQUIRED,
        TenantError::QuotaExceeded(_) => StatusCode::INSUFFICIENT_STORAGE,
        TenantError::Ca(ca_err) => match ca_err {
            CaError::InvalidToken(_) | CaError::InvalidCert(_) => StatusCode::UNAUTHORIZED,
            CaError::UntrustedIssuer(_) | CaError::Forbidden(_) => StatusCode::FORBIDDEN,
            CaError::BadRequest(_) => StatusCode::BAD_REQUEST,
            CaError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        },
        TenantError::Storage(_) | TenantError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let redacted_msg = redact_server_error_text(&err.to_string());
    let mut payload = json!({ "ok": false, "error": redacted_msg });
    match err {
        TenantError::QuotaExceeded(_) => {
            payload["code"] = json!("QuotaExceeded");
        }
        TenantError::StalePlan(sp) => {
            payload["code"] = json!("E_STALE_PLAN");
            payload["details"] = json!({
                "operation": sp.operation,
                "suppliedPlanId": redact_server_error_text(&sp.supplied_plan_id),
                "currentPlanId": sp.current_plan_id,
            });
        }
        TenantError::ConfirmationRequired(cr) => {
            payload["code"] = json!("E_CONFIRMATION_REQUIRED");
            payload["details"] = cr.details.clone();
        }
        _ => {}
    }
    (status, Json(payload)).into_response()
}

fn ca_error_response(err: &CaError) -> Response {
    let status = match err {
        CaError::InvalidToken(_) | CaError::InvalidCert(_) => StatusCode::UNAUTHORIZED,
        CaError::UntrustedIssuer(_) | CaError::Forbidden(_) => StatusCode::FORBIDDEN,
        CaError::BadRequest(_) => StatusCode::BAD_REQUEST,
        CaError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(json!({ "ok": false, "error": err.to_string() })),
    )
        .into_response()
}

async fn healthz() -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "ket-server",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn metrics_handler(
    State(state): State<AppState>,
    Query(query): Query<MetricsQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let manager = state.manager.clone();
    let outbox = match run_blocking(&state, move || manager.event_outbox_metrics()).await {
        Ok(metrics) => metrics,
        Err(err) => return error_response(&err),
    };
    let wants_prom = query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("prometheus"))
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/plain"));
    if wants_prom {
        let mut body = state.manager.telemetry.render_prometheus();
        let outbox_prom = state
            .manager
            .telemetry
            .redaction_snapshot()
            .redact_text(&outbox.render_prometheus());
        body.push_str(&outbox_prom);
        let intake_prom = state
            .manager
            .telemetry
            .redaction_snapshot()
            .redact_text(&state.manager.intake_stream_metrics().render_prometheus());
        body.push_str(&intake_prom);
        let tip_cache = state.manager.tip_cache_metrics();
        let cache_report = ket_core::WorkspaceMemoryReport::build(
            ket_core::WorkspaceCacheBudgets::default(),
            ket_core::BaselineMemoryBreakdown::default(),
            vec![tip_cache],
        );
        body.push_str(&cache_report.render_prometheus());
        let workspace_host_prom = state
            .manager
            .telemetry
            .redaction_snapshot()
            .redact_text(&state.workspace_host.aggregate_metrics().render_prometheus());
        body.push_str(&workspace_host_prom);
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response()
    } else {
        let snap = state.manager.telemetry.snapshot();
        let otlp = state.manager.telemetry.to_otlp_trace_json();
        let intake_streams = state.manager.intake_stream_metrics();
        let caches = vec![state.manager.tip_cache_metrics()];
        let workspace_host = state.workspace_host.aggregate_metrics();
        (
            StatusCode::OK,
            Json(json!({
                "metrics": snap,
                "otlpTraces": otlp,
                "eventOutbox": outbox,
                "intakeStreams": intake_streams,
                "caches": caches,
                "workspaceHost": workspace_host,
            })),
        )
            .into_response()
    }
}

async fn ca_public_key(State(state): State<AppState>) -> Json<ActorKeyPair> {
    Json(state.manager.ca.ca_public_key())
}

async fn ca_crl(State(state): State<AppState>) -> Response {
    let manager = state.manager.clone();
    match run_blocking(&state, move || manager.ca.checked_crl()).await {
        Ok(Ok(crl)) => Json(crl).into_response(),
        Ok(Err(e)) => error_response(&e.into()),
        Err(e) => error_response(&e),
    }
}

async fn ca_issue(State(state): State<AppState>, Json(req): Json<OidcIssueRequest>) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let org = match state_clone.manager.metadata.get_org(&req.org) {
            Ok(Some(o)) => o,
            Ok(None) => {
                return error_response(&TenantError::NotFound(format!(
                    "org '{}' not found",
                    req.org
                )));
            }
            Err(e) => return error_response(&TenantError::Storage(e)),
        };
        let repo = match state_clone.manager.metadata.get_repo(&req.org, &req.repo) {
            Ok(Some(r)) => r,
            Ok(None) => {
                return error_response(&TenantError::NotFound(format!(
                    "repo '{}/{}' not found",
                    req.org, req.repo
                )));
            }
            Err(e) => return error_response(&TenantError::Storage(e)),
        };
        let now = unix_now();
        match state_clone
            .manager
            .issue_cert_from_oidc(&req, &org, &repo, now)
        {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => {
                let cat = match &err {
                    CaError::InvalidToken(_) | CaError::UntrustedIssuer(_) => "oidc_invalid_token",
                    CaError::Forbidden(_) => "capability_escalation",
                    _ => "invalid_signature",
                };
                state_clone.manager.telemetry.record_security_denial(
                    cat,
                    req.actor_id_hint.as_deref().unwrap_or("oidc-subject"),
                    err.to_string(),
                    Some(format!("{}/{}", req.org, req.repo)),
                );
                ca_error_response(&err)
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn ca_delegate(
    State(state): State<AppState>,
    Json(req): Json<SubDelegateRequest>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let first_repo = req
            .child_cert
            .scope
            .as_ref()
            .and_then(|s| s.allowed_repos.first())
            .cloned();
        match state_clone.manager.delegate_cert(&req, unix_now()) {
            Ok(()) => (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "certId": req.child_cert.cert_id,
                    "actorId": req.child_cert.actor_id,
                    "issuerId": req.child_cert.issuer_id,
                    "crl": state_clone.manager.ca.current_crl(),
                })),
            )
                .into_response(),
            Err(err) => {
                state_clone.manager.telemetry.record_security_denial(
                    "capability_escalation",
                    &req.parent_cert.actor_id,
                    err.to_string(),
                    first_repo,
                );
                ca_error_response(&err)
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn ca_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PlanActionQuery>,
    Json(body): Json<CaRevokeBody>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if let (Some(body_plan), Some(query_plan)) = (&body.plan_id, &query.plan_id) {
        if body_plan.trim() != query_plan.trim() {
            return error_response(&TenantError::BadRequest(
                "conflicting planId values in body and query".into(),
            ));
        }
    }
    let dry_run = body.dry_run || query.dry_run;
    let plan_id = body.plan_id.or(query.plan_id);
    if dry_run && plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if dry_run {
            match state_clone.manager.preview_revoke_cert(&body.request) {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone
                .manager
                .revoke_cert_with_plan(body.request, plan_id.as_deref())
            {
                Ok((crl, applied_plan_id)) => {
                    let mut val = serde_json::to_value(crl).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(applied_plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn create_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateOrgBody>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let display = if body.display_name.is_empty() {
            body.org_id.clone()
        } else {
            body.display_name
        };
        match state_clone
            .manager
            .create_or_update_org(&body.org_id, &display, body.policy)
        {
            Ok(org) => (StatusCode::CREATED, Json(org)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn get_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.metadata.get_org(&org) {
            Ok(Some(record)) => (StatusCode::OK, Json(record)).into_response(),
            Ok(None) => error_response(&TenantError::NotFound(format!("org '{org}' not found"))),
            Err(err) => error_response(&TenantError::Storage(err)),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn update_org_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(query): Query<PlanActionQuery>,
    Json(policy): Json<OrgCapabilityPolicy>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if query.dry_run && query.plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if query.dry_run {
            match state_clone
                .manager
                .preview_update_org_policy(&org, &policy)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.update_org_policy_with_plan(
                &org,
                &policy,
                query.plan_id.as_deref(),
            ) {
                Ok((record, applied_plan_id)) => {
                    let _ = state_clone.workspace_host.refresh_org_scopes(&org);
                    let mut val = serde_json::to_value(record).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(applied_plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

fn public_record(mut repo: crate::storage::RepoRecord) -> crate::storage::RepoRecord {
    repo.intake = crate::tenant::intake::Intake::default();
    repo.private_lenses.clear();
    repo.retired_lenses.clear();
    repo
}

async fn list_repos(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || match state_clone.manager.list_repos(&org) {
        Ok(repos) => (StatusCode::OK, Json(json!({ "org": org, "repos": repos.into_iter().map(public_record).collect::<Vec<_>>() }))).into_response(),
        Err(err) => error_response(&err),
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn create_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Json(body): Json<CreateRepoBody>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.create_repo_with_tracks(
            &org,
            &body.repo,
            body.repo_override,
            body.tracks.as_ref(),
        ) {
            Ok(record) => {
                let _ = state_clone.workspace_host.register_repo(&org, &body.repo);
                (StatusCode::CREATED, Json(public_record(record))).into_response()
            }
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnrollRepoActorBody {
    actor_id: String,
    public_key_b64: String,
    #[serde(default)]
    policy: Option<CapabilityPolicy>,
}

async fn enroll_repo_actor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(body): Json<EnrollRepoActorBody>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.enroll_repo_actor(
            &org,
            &repo,
            &body.actor_id,
            &body.public_key_b64,
            body.policy,
        ) {
            Ok(record) => {
                let _ = state_clone.workspace_host.refresh_repo_scope(&org, &repo);
                (StatusCode::OK, Json(public_record(record))).into_response()
            }
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn revoke_repo_actor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, actor_id)): Path<(String, String, String)>,
    Query(query): Query<PlanActionQuery>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if query.dry_run && query.plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if query.dry_run {
            match state_clone
                .manager
                .preview_revoke_repo_actor(&org, &repo, &actor_id)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.revoke_repo_actor_with_plan(
                &org,
                &repo,
                &actor_id,
                query.plan_id.as_deref(),
            ) {
                Ok((record, plan_id)) => {
                    let _ = state_clone
                        .workspace_host
                        .revoke_repo_actor(&org, &repo, &actor_id);
                    let mut val = serde_json::to_value(public_record(record)).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn update_repo_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<PlanActionQuery>,
    Json(repo_override): Json<RepoCapabilityOverride>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if query.dry_run && query.plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if query.dry_run {
            match state_clone
                .manager
                .preview_update_repo_policy(&org, &repo, &repo_override)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.update_repo_policy_with_plan(
                &org,
                &repo,
                &repo_override,
                query.plan_id.as_deref(),
            ) {
                Ok((record, applied_plan_id)) => {
                    let _ = state_clone.workspace_host.refresh_repo_scope(&org, &repo);
                    let mut val = serde_json::to_value(public_record(record)).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(applied_plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn get_repo_tracks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.get_repo_tracks(&org, &repo) {
            Ok((config, track_state)) => (
                StatusCode::OK,
                Json(json!({
                    "config": config,
                    "tracks": track_state.tracks,
                })),
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn update_repo_tracks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(tracks): Json<ket_core::TracksConfig>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.update_repo_tracks(&org, &repo, &tracks) {
            Ok(record) => (StatusCode::OK, Json(public_record(record))).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn issue_repo_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(body): Json<IssueTokenBody>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let ttl_secs = body.ttl_secs.unwrap_or(DEFAULT_TENANT_TOKEN_TTL_SECS);
        match state_clone.manager.issue_tenant_token_with_options(
            &org,
            &repo,
            &body.actor_id,
            body.can_write,
            body.can_manage_policy,
            ttl_secs,
        ) {
            Ok(issued) => (StatusCode::CREATED, Json::<IssuedTenantToken>(issued)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn revoke_repo_token_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<PlanActionQuery>,
    Json(body): Json<RevokeTokenBody>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let dry_run = body.dry_run || query.dry_run;
    let plan_id = body.plan_id.or(query.plan_id);
    if dry_run && plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let Some(target) = body.token_id.or(body.token) else {
        return error_response(&TenantError::BadRequest(
            "tokenId or token is required".into(),
        ));
    };
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if dry_run {
            match state_clone
                .manager
                .preview_revoke_tenant_token(&org, &repo, &target)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.revoke_tenant_token_with_plan(
                &org,
                &repo,
                &target,
                plan_id.as_deref(),
            ) {
                Ok(result) => (StatusCode::OK, Json(result)).into_response(),
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn revoke_repo_token_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, token_id)): Path<(String, String, String)>,
    Query(query): Query<PlanActionQuery>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if query.dry_run && query.plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if query.dry_run {
            match state_clone
                .manager
                .preview_revoke_tenant_token(&org, &repo, &token_id)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.revoke_tenant_token_with_plan(
                &org,
                &repo,
                &token_id,
                query.plan_id.as_deref(),
            ) {
                Ok(result) => (StatusCode::OK, Json(result)).into_response(),
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn pin_release_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(root): Json<ReleaseTrustRoot>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone
            .manager
            .pin_release_trust_root(&org, &repo, root)
        {
            Ok(pinned) => (StatusCode::CREATED, Json(pinned)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn revoke_release_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, key_id)): Path<(String, String, String)>,
    Query(query): Query<PlanActionQuery>,
    body: Bytes,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let parsed_body: PlanActionBody = if body.iter().all(u8::is_ascii_whitespace) {
        PlanActionBody::default()
    } else {
        match parse_json_body(&body) {
            Ok(b) => b,
            Err(err) => return error_response(&err),
        }
    };
    let dry_run = parsed_body.dry_run || query.dry_run;
    let plan_id = parsed_body.plan_id.or(query.plan_id);
    if dry_run && plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if dry_run {
            match state_clone
                .manager
                .preview_revoke_release_trust_root(&org, &repo, &key_id)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.revoke_release_trust_root_with_plan(
                &org,
                &repo,
                &key_id,
                plan_id.as_deref(),
            ) {
                Ok((revoked, applied_plan_id)) => {
                    let mut val = serde_json::to_value(revoked).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(applied_plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn list_goals(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(filters): Query<std::collections::BTreeMap<String, String>>,
) -> Response {
    let manager = state.clone();
    match run_blocking(&state, move || {
        let caller =
            match authenticate_repo(&manager, &org, &repo, &method, &uri, &headers, &[], false) {
                Ok(c) => c,
                Err(e) => return error_response(&e),
            };
        let _lease =
            match acquire_repo_lease(&manager, &org, &repo, LeaseKind::ReadSession, "goals") {
                Ok(l) => l,
                Err(e) => return error_response(&e),
            };
        match manager.manager.list_goals(
            &caller,
            filters.get("status").map(String::as_str),
            filters.get("query").map(String::as_str),
        ) {
            Ok(goals) => Json(serde_json::json!({"goals":goals})).into_response(),
            Err(e) => error_response(&e),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_refs(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-refs",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.get_sync_refs(&caller) {
            Ok(refs) => {
                let seq_hdr = refs.event_seq;
                let mut resp = (StatusCode::OK, Json(refs)).into_response();
                if let Some(seq) = seq_hdr {
                    if let Ok(val) = HeaderValue::from_str(&seq.to_string()) {
                        resp.headers_mut()
                            .insert(header::HeaderName::from_static("x-ket-event-seq"), val);
                    }
                }
                resp
            }
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_pull(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-pull",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.get_sync_refs(&caller) {
            Ok(refs) => {
                let seq_hdr = refs.event_seq;
                let mut resp = (StatusCode::OK, Json(refs)).into_response();
                if let Some(seq) = seq_hdr {
                    if let Ok(val) = HeaderValue::from_str(&seq.to_string()) {
                        resp.headers_mut()
                            .insert(header::HeaderName::from_static("x-ket-event-seq"), val);
                    }
                }
                resp
            }
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn plugin_artifact(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, hash)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let server = state.clone();
    match run_blocking(&state, move || {
        let upload = method == Method::PUT;
        let caller =
            authenticate_repo(&server, &org, &repo, &method, &uri, &headers, &body, upload)?;
        let _lease = acquire_repo_lease(
            &server,
            &org,
            &repo,
            if upload {
                LeaseKind::WriteOperation
            } else {
                LeaseKind::ReadSession
            },
            if upload { "plugin-put" } else { "plugin-get" },
        )?;
        if upload
            && headers
                .get("ket-redistribution")
                .and_then(|v| v.to_str().ok())
                != Some("permitted")
        {
            return Err(TenantError::Forbidden(
                "Confirm redistribution rights".into(),
            ));
        }
        server
            .manager
            .plugin_artifact(&caller, &hash, upload.then_some(body.as_ref()))
    })
    .await
    {
        Ok(Ok(bytes)) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "private, no-store"),
            ],
            bytes,
        )
            .into_response(),
        Ok(Err(err)) | Err(err) => error_response(&err),
    }
}

async fn sync_get_object(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, hash)): Path<(String, String, String)>,
    Query(query): Query<ObjectQuery>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-get-object",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone
            .manager
            .get_sync_object(&caller, &hash, &query.ext)
        {
            Ok(bytes) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/octet-stream")],
                bytes,
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_put_object(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, hash)): Path<(String, String, String)>,
    Query(query): Query<ObjectQuery>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "sync-put-object",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone
            .manager
            .put_sync_object(&caller, &hash, &query.ext, &body)
        {
            Ok(created) => (
                StatusCode::OK,
                Json(json!({ "ok": true, "created": created })),
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_missing_chunks(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-missing-chunks",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: MissingChunksRequest = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone
            .manager
            .find_missing_sync_chunks_and_manifests(&caller, req)
        {
            Ok(resp) => {
                let mut response = Json(resp).into_response();
                if state_clone.manager.objects.s3().is_some() {
                    response
                        .headers_mut()
                        .insert("x-ket-chunk-pack", HeaderValue::from_static("1"));
                }
                response
            }
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
enum DirectRequest {
    Get,
    Put { checksum: String, len: u64 },
    Finish { checksum: String, len: u64 },
}

async fn sync_direct(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, hash)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let app = state.clone();
    match run_blocking(&state, move || -> Result<Value, TenantError> {
        let action: DirectRequest = parse_json_body(&body)?;
        let caller = authenticate_repo(
            &app,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            !matches!(action, DirectRequest::Get),
        )?;
        let _lease = acquire_repo_lease(
            &app,
            &org,
            &repo,
            if matches!(action, DirectRequest::Get) {
                LeaseKind::ReadSession
            } else {
                LeaseKind::UploadLease
            },
            if matches!(action, DirectRequest::Get) {
                "sync-direct-get"
            } else {
                "sync-direct-put"
            },
        )?;
        ket_lang::validate_sha512_hex(&hash).map_err(TenantError::BadRequest)?;
        let manager = &app.manager;
        let s3 = manager
            .objects
            .s3()
            .filter(|s| s.presigning())
            .ok_or_else(|| TenantError::NotFound("direct transfer disabled".into()))?;
        let ns = format!("{org}/{repo}");
        let key = format!("chunk-{hash}.bin");
        let finish = matches!(action, DirectRequest::Finish { .. });
        match action {
            DirectRequest::Get => {
                if !crate::tenant::policy_is_unrestricted_for_reads(
                    &manager.effective_read_policy(&caller)?,
                ) {
                    return Err(TenantError::Forbidden(
                        "Direct downloads require repository-wide read access".into(),
                    ));
                }
                Ok(json!({"url":s3.download_url(&ns,&key)?}))
            }
            DirectRequest::Put { checksum, len } | DirectRequest::Finish { checksum, len } => {
                if !(262_144..=33_554_432).contains(&len)
                    || !B64
                        .decode(&checksum)
                        .is_ok_and(|bytes| bytes.len() == 32 && B64.encode(bytes) == checksum)
                {
                    return Err(TenantError::BadRequest(
                        "invalid upload length or SHA-256 checksum".into(),
                    ));
                }
                if finish {
                    let created = manager.store_upload(&caller, &[(key, len)], |ns, missing| {
                        Ok(s3.finish_upload(ns, &hash, &checksum, len, !missing.is_empty())?)
                    })?;
                    Ok(json!({"created":created}))
                } else {
                    Ok(json!({"url":s3.upload_url(&ns,&key,&checksum,len)?}))
                }
            }
        }
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(e)) | Err(e) => error_response(&e),
    }
}

async fn sync_pack(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let app = state.clone();
    match run_blocking(&state, move || {
        use ket_workspace::remote::pack;
        let caller = authenticate_repo(&app, &org, &repo, &method, &uri, &headers, &body, true)?;
        let _lease = acquire_repo_lease(&app, &org, &repo, LeaseKind::WriteOperation, "sync-pack")?;
        let manager = &app.manager;
        let s3 = manager
            .objects
            .s3()
            .ok_or_else(|| TenantError::NotFound("pack storage disabled".into()))?;
        let index = pack::verify(&body).map_err(TenantError::BadRequest)?;
        let entries: Vec<_> = index
            .iter()
            .map(|(key, range)| (key.clone(), range.len() as u64))
            .collect();
        manager.store_upload(&caller, &entries, |ns, missing| {
            if missing.is_empty() {
                return Ok(false);
            }
            if missing.len() == index.len() {
                return Ok(s3.put_pack(ns, &body)?);
            }
            let chunks: Vec<_> = missing
                .iter()
                .map(|key| (key[6..134].to_string(), body[index[key].clone()].to_vec()))
                .collect();
            Ok(s3.put_pack(ns, &pack::encode(&chunks).map_err(TenantError::BadRequest)?)?)
        })
    })
    .await
    {
        Ok(Ok(created)) => Json(json!({"created":created})).into_response(),
        Ok(Err(e)) | Err(e) => error_response(&e),
    }
}

async fn sync_head_chunk(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, sha512)): Path<(String, String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-head-chunk",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.has_sync_chunk(&caller, &sha512) {
            Ok(true) => StatusCode::OK.into_response(),
            Ok(false) => StatusCode::NOT_FOUND.into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

fn parse_byte_range(header_val: &str, total_len: usize) -> Option<(usize, usize)> {
    let spec = header_val.trim().strip_prefix("bytes=")?;
    let (start_str, end_str) = spec.split_once('-')?;
    if total_len == 0 {
        return None;
    }
    let start: usize = start_str.parse().ok()?;
    let end: usize = if end_str.is_empty() {
        total_len - 1
    } else {
        end_str.parse::<usize>().ok()?.min(total_len - 1)
    };
    (start <= end && start < total_len).then_some((start, end))
}

async fn sync_get_chunk(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, sha512)): Path<(String, String, String)>,
) -> Response {
    let range_header = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-get-chunk",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.get_sync_chunk(&caller, &sha512) {
            Ok(bytes) => {
                let total = bytes.len();
                let mut resp = if let Some(ref rh) = range_header {
                    if let Some((start, end)) = parse_byte_range(rh, total) {
                        let slice = bytes[start..=end].to_vec();
                        let mut r = (StatusCode::PARTIAL_CONTENT, slice).into_response();
                        if let Ok(val) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            r.headers_mut().insert(header::CONTENT_RANGE, val);
                        }
                        r
                    } else {
                        return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                    }
                } else {
                    (StatusCode::OK, bytes).into_response()
                };
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                resp.headers_mut()
                    .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                resp
            }
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_put_chunk(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, sha512)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "sync-put-chunk",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let byte_len = body.len();
        match state_clone.manager.put_sync_chunk(&caller, &sha512, &body) {
            Ok(created) => (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "created": created,
                    "sha512": sha512,
                    "byteLen": byte_len
                })),
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_get_manifest(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, sha512)): Path<(String, String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-get-manifest",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.get_sync_manifest(&caller, &sha512) {
            Ok(bytes) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                bytes,
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_put_manifest(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, sha512)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "sync-put-manifest",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone
            .manager
            .put_sync_manifest(&caller, &sha512, &body)
        {
            Ok(created) => (
                StatusCode::OK,
                Json(json!({ "ok": true, "created": created, "sha512": sha512 })),
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_stream_blob(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, manifest_sha512)): Path<(String, String, String)>,
) -> Response {
    let state_clone = state.clone();
    let manifest_sha_clone = manifest_sha512.clone();
    let prep = run_blocking(&state, move || {
        let caller = authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        )?;
        let lease = acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-stream-blob",
        )?;
        let raw = state_clone
            .manager
            .get_sync_manifest(&caller, &manifest_sha_clone)?;
        let manifest: ket_lang::ChunkManifest = serde_json::from_slice(&raw).map_err(|e| {
            TenantError::Internal(format!("corrupt manifest {manifest_sha_clone}: {e}"))
        })?;
        Ok((caller, manifest, lease))
    })
    .await;

    let (caller, manifest, lease) = match prep {
        Ok(Ok(v)) => v,
        Ok(Err(err)) | Err(err) => return error_response(&err),
    };

    let media_type = manifest.media_type.clone();
    let total_len = manifest.byte_len;
    match manifest.recipe {
        ket_lang::StorageRecipe::FastCdc { chunks, .. } => {
            let manager = state.manager.clone();
            let body_stream = stream::unfold(
                (chunks.into_iter().map(|c| c.sha512), manager, caller, lease),
                |(mut iter, mgr, clr, lease)| async move {
                    let next_hash = iter.next()?;
                    let mgr_c = mgr.clone();
                    let clr_c = clr.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        mgr_c.get_sync_chunk(&clr_c, &next_hash)
                    })
                    .await;
                    let item: Result<Bytes, std::io::Error> = match res {
                        Ok(Ok(bytes)) => Ok(Bytes::from(bytes)),
                        Ok(Err(err)) => Err(std::io::Error::other(err.to_string())),
                        Err(err) => Err(std::io::Error::other(err.to_string())),
                    };
                    Some((item, (iter, mgr, clr, lease)))
                },
            );
            let mut resp = Response::new(Body::from_stream(body_stream));
            if let Ok(ct) = HeaderValue::from_str(&media_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            }
            if let Ok(cl) = HeaderValue::from_str(&total_len.to_string()) {
                resp.headers_mut().insert(header::CONTENT_LENGTH, cl);
            }
            resp
        }
        ket_lang::StorageRecipe::Raw { chunk_sha512, .. } => {
            let state_c = state.clone();
            match run_blocking(&state, move || {
                let _lease = lease;
                match state_c.manager.get_sync_chunk(&caller, &chunk_sha512) {
                    Ok(bytes) => {
                        let mut resp = (StatusCode::OK, bytes).into_response();
                        if let Ok(ct) = HeaderValue::from_str(&media_type) {
                            resp.headers_mut().insert(header::CONTENT_TYPE, ct);
                        }
                        resp
                    }
                    Err(err) => error_response(&err),
                }
            })
            .await
            {
                Ok(resp) => resp,
                Err(err) => error_response(&err),
            }
        }
        ket_lang::StorageRecipe::ZstdCausalDelta { .. }
        | ket_lang::StorageRecipe::Custom { .. } => {
            let state_c = state.clone();
            match run_blocking(&state, move || {
                let _lease = lease;
                match state_c
                    .manager
                    .reconstruct_sync_blob(&caller, &manifest_sha512)
                {
                    Ok((_, bytes)) => {
                        let mut resp = (StatusCode::OK, bytes).into_response();
                        if let Ok(ct) = HeaderValue::from_str(&media_type) {
                            resp.headers_mut().insert(header::CONTENT_TYPE, ct);
                        }
                        resp
                    }
                    Err(err) => error_response(&err),
                }
            })
            .await
            {
                Ok(resp) => resp,
                Err(err) => error_response(&err),
            }
        }
    }
}

async fn security_response(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "security-response",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: Value = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.security_response(&caller, &req) {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_push(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "sync-push",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: SyncPushRequest = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.commit_sync_push(&caller, req) {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_partial(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "sync-partial",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: PartialChangeSetSyncRequest = if body.is_empty() {
            PartialChangeSetSyncRequest::default()
        } else {
            match parse_json_body(&body) {
                Ok(r) => r,
                Err(err) => return error_response(&err),
            }
        };
        match state_clone.manager.get_partial_change_set_sync(&caller, &req) {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn update_partial_sync_policy(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "partial-sync-policy",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let policy: PartialSyncDisclosurePolicy = match parse_json_body(&body) {
            Ok(p) => p,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.set_partial_sync_policy(&caller, policy) {
            Ok(saved) => (StatusCode::OK, Json(json!({ "ok": true, "policy": saved }))).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

/// Live authorization reuses the verified connection identity without replaying its proof.
struct StreamIdentity {
    state: AppState,
    caller: TenantCaller,
    token_digest: Option<String>,
}

impl StreamIdentity {
    fn policy(&self) -> Option<CapabilityPolicy> {
        let manager = &self.state.manager;
        let caller = &self.caller;
        if caller.is_admin {
            return manager.effective_read_policy(caller).ok();
        }
        let mut can_manage = caller.can_manage_policy;
        if let Some(cert) = &caller.cert {
            let ns = format!("{}/{}", caller.org, caller.repo);
            manager
                .ca
                .verify_cert_with_chain(cert, &caller.cert_chain, unix_now(), Some(&ns))
                .ok()?;
        } else {
            let token = manager
                .metadata
                .find_tenant_token(self.token_digest.as_deref()?)
                .ok()??;
            if token.revoked
                || token.expires_at.is_some_and(|exp| exp <= unix_now())
                || token.org != caller.org
                || token.repo != caller.repo
                || token.actor_id != caller.actor_id
            {
                return None;
            }
            can_manage &= token.can_manage_policy;
        }
        let mut policy = manager.effective_read_policy(caller).ok()?;
        policy.can_manage_policy &= can_manage;
        Some(policy)
    }
}

async fn repo_events(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let since_query = extract_since_query_param(uri.query()).map(str::to_owned);
    let cursor = parse_sse_cursor(last_event_id.as_deref(), since_query.as_deref());
    let state_clone = state.clone();
    let (sub, caller_policy, identity, lease) = match run_blocking(&state, move || {
        let caller = authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        )?;
        let lease = acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::Subscription,
            "repo-events-sse",
        )?;
        let mut caller_policy = state_clone.manager.effective_read_policy(&caller)?;
        caller_policy.can_manage_policy &= caller.can_manage_policy || caller.is_admin;
        let frontier = state_clone
            .manager
            .metadata
            .get_repo(&caller.org, &caller.repo)
            .ok()
            .flatten()
            .and_then(|r| r.latest_frontier)
            .unwrap_or_else(|| "F0".to_string());
        let sub = state_clone.manager.subscribe_repo_events_with_cursor(
            &caller.org,
            &caller.repo,
            cursor,
            frontier,
            &caller_policy,
        );
        let identity = Arc::new(StreamIdentity {
            state: state_clone.clone(),
            caller,
            token_digest: extract_bearer(&headers).map(crate::storage::hash_bearer_token),
        });
        Ok((sub, caller_policy, identity, lease))
    })
    .await
    {
        Ok(Ok(quad)) => quad,
        Ok(Err(err)) | Err(err) => return error_response(&err),
    };
    let updates = stream::unfold(
        (
            sub.initial,
            sub.rx,
            sub.last_seq,
            sub.replay_pending,
            sub.hub,
            caller_policy,
            identity,
            lease,
        ),
        |(mut pending, mut rx, mut last_seq, mut replay_pending, hub, mut policy, identity, lease)| async move {
            loop {
                if let Some(ev) = pending.pop_front() {
                    let is_control = matches!(
                        ev.event.event_type.as_str(),
                        ket_core::event_types::STREAM_CONNECTED
                            | ket_core::event_types::STREAM_RESET
                    );
                    if !is_control {
                        let current = identity.clone();
                        policy = run_blocking(&identity.state, move || current.policy())
                            .await
                            .ok()??;
                        if !ev.is_permitted_for(&policy) {
                            continue;
                        }
                    }
                    let data =
                        serde_json::to_string(&ev.event).unwrap_or_else(|_| "{}".to_string());
                    let sse_ev = Event::default()
                        .id(ev.event.seq.to_string())
                        .event(ev.event.event_type)
                        .data(data);
                    return Some((
                        Ok::<_, Infallible>(sse_ev),
                        (
                            pending,
                            rx,
                            last_seq,
                            replay_pending,
                            hub,
                            policy,
                            identity,
                            lease,
                        ),
                    ));
                }
                if replay_pending {
                    let current = identity.clone();
                    policy = run_blocking(&identity.state, move || current.policy())
                        .await
                        .ok()??;
                    let hub_c = hub.clone();
                    let pol_c = policy.clone();
                    let (page, next_last, more) = run_blocking(&identity.state, move || {
                        hub_c.next_replay_page(
                            last_seq,
                            &pol_c,
                            crate::outbox::DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
                            None,
                        )
                    })
                    .await
                    .ok()?;
                    pending.extend(page);
                    last_seq = next_last;
                    replay_pending = more;
                    continue;
                }
                let received = rx.recv().await;
                let current = identity.clone();
                policy = run_blocking(&identity.state, move || current.policy())
                    .await
                    .ok()??;
                match received {
                    Ok(ev) => {
                        if ev.event.event_type == ket_core::event_types::STREAM_RESET {
                            last_seq = last_seq.max(ev.event.seq);
                            pending.push_back(ev);
                            continue;
                        }
                        if ev.event.seq <= last_seq {
                            continue;
                        }
                        if ev.event.seq > last_seq.saturating_add(1) {
                            let hub_c = hub.clone();
                            let pol_c = policy.clone();
                            let (page, next_last, more) =
                                run_blocking(&identity.state, move || {
                                    hub_c.next_replay_page(
                                        last_seq,
                                        &pol_c,
                                        crate::outbox::DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
                                        None,
                                    )
                                })
                                .await
                                .ok()?;
                            pending.extend(page);
                            last_seq = next_last;
                            replay_pending = more;
                            continue;
                        }
                        last_seq = ev.event.seq;
                        if ev.is_permitted_for(&policy) {
                            pending.push_back(ev);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let hub_c = hub.clone();
                        let pol_c = policy.clone();
                        let (recovered, next_last, more) =
                            run_blocking(&identity.state, move || {
                                hub_c.recover_after_lag(last_seq, &pol_c)
                            })
                            .await
                            .ok()?;
                        pending.extend(recovered);
                        last_seq = next_last;
                        replay_pending = more;
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Sse::new(updates)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn repo_verifier(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, action)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::VerificationJob,
            "verifier-rpc",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: Value = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.verifier_rpc(&caller, &action, &req) {
            Ok(v) => Json(v).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn repo_mcp_post(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let req: Value = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        let tool_name = req["params"]["name"].as_str().unwrap_or_default();
        let lease_kind = if matches!(
            tool_name,
            "ket_land" | "ket_resolve" | "ket_proposal_submit"
        ) {
            LeaseKind::WriteOperation
        } else {
            LeaseKind::ReadSession
        };
        let _lease = match acquire_repo_lease(&state_clone, &org, &repo, lease_kind, "mcp-rpc") {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let ns = format!("{org}/{repo}");
        let method_name = req["method"].as_str().unwrap_or_default();
        let now = unix_now();
        let mut out_headers = HeaderMap::new();
        if method_name == "initialize" {
            if let Some(sid) = state_clone.mcp_sessions.create_session(ns, now) {
                if let Ok(val) = sid.parse() {
                    out_headers.insert("mcp-session-id", val);
                }
            }
        } else if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            if !state_clone.mcp_sessions.validate_and_touch(sid, &ns, now) {
                return error_response(&TenantError::Forbidden(
                    "MCP session is expired or does not belong to this repository tenant".into(),
                ));
            }
        }
        match state_clone.manager.handle_mcp_rpc(&caller, &req) {
            Ok(resp) => (StatusCode::OK, out_headers, Json(resp)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn repo_mcp_delete(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if let Err(err) = authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            return error_response(&err);
        }
        if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            state_clone.mcp_sessions.remove(sid);
        }
        StatusCode::NO_CONTENT.into_response()
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn list_releases(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<std::collections::BTreeMap<String, String>>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "list-releases",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone
            .manager
            .list_releases(&caller, query.get("label").map(String::as_str))
        {
            Ok(records) => (StatusCode::OK, Json(records)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn dependency_inventory(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<ket_workspace::range::inventory::Query>,
) -> Response {
    let state_clone = state.clone();
    let mut response = match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "dependency-inventory",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.dependency_inventory(&caller, &query) {
            Ok(page) => (StatusCode::OK, Json(page)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    };
    response
        .headers_mut()
        .insert("cache-control", "private, no-store".parse().unwrap());
    response
}

async fn range_diff(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<ket_core::diff::DiffQuery>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "range-diff",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.range_diff(&caller, &query) {
            Ok(diff) => (StatusCode::OK, Json(diff)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn private_lenses(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let shared = state.clone();
    run_blocking(&state, move || {
        let write = method == Method::POST;
        let caller =
            match authenticate_repo(&shared, &org, &repo, &method, &uri, &headers, &body, false) {
                Ok(c) => c,
                Err(e) => return error_response(&e),
            };
        let _lease = match acquire_repo_lease(
            &shared,
            &org,
            &repo,
            if write {
                LeaseKind::WriteOperation
            } else {
                LeaseKind::ReadSession
            },
            "private-lenses",
        ) {
            Ok(l) => l,
            Err(e) => return error_response(&e),
        };
        let update = if write {
            match parse_json_body(&body) {
                Ok(lens) => Some(lens),
                Err(e) => return error_response(&e),
            }
        } else {
            None
        };
        match shared.manager.private_lenses(&caller, update) {
            Ok(lenses) => Json(lenses).into_response(),
            Err(e) => error_response(&e),
        }
    })
    .await
    .unwrap_or_else(|e| error_response(&e))
}

async fn list_proposals(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "list-proposals",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.list_proposals(&caller) {
            Ok(proposals) => (StatusCode::OK, Json(proposals)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

struct IntakeStreamState {
    identity: Arc<StreamIdentity>,
    wake: crate::tenant::IntakeWakeSubscription,
    slug: String,
    batch: crate::tenant::intake::IntakeEventsBatch,
    index: usize,
    last_seq: u64,
    needs_auth_recheck: bool,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _lease: LeasedStore<HostedTenantRuntime>,
}

/// A submission has a separate replay cursor and a redacted event log. Subscribe to
/// scoped commit wakes before reading the initial snapshot to avoid lost wakes,
/// revalidate transport identity and repository authorization before delivery and
/// after reconnect, and fall back to a bounded reconciliation interval for
/// cross-replica or missed notifications.
async fn intake_events(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, slug)): Path<(String, String, String)>,
) -> Response {
    let after = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .or_else(|| extract_since_query_param(uri.query()))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let current = state.clone();
    let slug_for_init = slug.clone();
    let (identity, wake, first, permit, lease) = match run_blocking(&state, move || {
        let caller = authenticate_repo(&current, &org, &repo, &method, &uri, &headers, &[], false)?;
        let lease = acquire_repo_lease(
            &current,
            &org,
            &repo,
            LeaseKind::Subscription,
            "intake-events-sse",
        )?;
        let ns = format!("{org}/{repo}");
        let wake = current.manager.subscribe_intake_wake(&ns, &slug_for_init);
        let first =
            current
                .manager
                .intake_events_snapshot(&caller, &slug_for_init, after)?;
        let permit = current.manager.intake_stream(&ns)?;
        let identity = StreamIdentity {
            state: current,
            caller,
            token_digest: extract_bearer(&headers).map(crate::storage::hash_bearer_token),
        };
        Ok((Arc::new(identity), wake, first, permit, lease))
    })
    .await
    {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) | Err(err) => return error_response(&err),
    };
    let initial = IntakeStreamState {
        identity,
        wake,
        slug,
        batch: first,
        index: 0,
        last_seq: after,
        needs_auth_recheck: false,
        _permit: permit,
        _lease: lease,
    };
    let updates = stream::unfold(initial, |mut state| async move {
        loop {
            if let Some(event) = state.batch.events.get(state.index).cloned() {
                if state.needs_auth_recheck {
                    let auth = state.identity.clone();
                    let slug = state.slug.clone();
                    let still_allowed = run_blocking(&state.identity.state, move || {
                        let policy = auth.policy()?;
                        auth.state
                            .manager
                            .authorize_intake_read(&auth.caller, &policy, &slug)
                            .ok()
                    })
                    .await
                    .ok()
                    .flatten()
                    .is_some();
                    if !still_allowed {
                        return None;
                    }
                }
                state.index += 1;
                state.last_seq = event.seq;
                state.needs_auth_recheck = true;
                let data = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string());
                let sse = Event::default()
                    .id(event.seq.to_string())
                    .event(event.event_type)
                    .data(data);
                return Some((Ok::<_, Infallible>(sse), state));
            }
            if matches!(state.batch.status.as_str(), "integrated" | "rejected") {
                return None;
            }
            let fallback = state.identity.state.manager.intake_fallback_interval();
            tokio::select! {
                changed = state.wake.wait() => {
                    if !changed {
                        return None;
                    }
                }
                () = tokio::time::sleep(fallback) => {}
            }
            state.wake.mark_seen();
            let next_after = state.batch.cursor.unwrap_or(state.last_seq);
            let auth = state.identity.clone();
            let slug = state.slug.clone();
            state.batch = run_blocking(&state.identity.state, move || {
                let policy = auth.policy()?;
                auth.state
                    .manager
                    .intake_events_snapshot_with_policy(&auth.caller, &policy, &slug, next_after)
                    .ok()
            })
            .await
            .ok()??;
            state.index = 0;
            state.needs_auth_recheck = false;
        }
    });
    Sse::new(updates)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn intake(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, action)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let lease_kind = if matches!(action.as_str(), "list" | "status" | "events" | "inspect") {
            LeaseKind::ReadSession
        } else {
            LeaseKind::WriteOperation
        };
        let _lease = match acquire_repo_lease(&state_clone, &org, &repo, lease_kind, "intake-rpc") {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: Value = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.intake_rpc(&caller, &action, &req) {
            Ok(prop) => (StatusCode::OK, Json(prop)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn create_proposal(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "create-proposal",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: CreateProposalRequest = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.create_proposal(&caller, req) {
            Ok(prop) => (StatusCode::CREATED, Json(prop)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn approve_proposal(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, slug)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "approve-proposal",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: ApproveProposalRequest = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.approve_proposal(&caller, &slug, &req) {
            Ok(prop) => (StatusCode::OK, Json(prop)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn attach_release(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "attach-release",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: AttachReleaseRequest = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.attach_release_attestation(&caller, req) {
            Ok(count) => (
                StatusCode::CREATED,
                Json(json!({ "ok": true, "releaseAttestationCount": count })),
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn export_provenance(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            false,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::ReadSession,
            "export-provenance",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.export_provenance(&caller) {
            Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn get_org_retention(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.get_org_retention_policy(&org) {
            Ok(policy) => (StatusCode::OK, Json(policy)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn update_org_retention(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(query): Query<PlanActionQuery>,
    Json(policy): Json<RetentionQuotaPolicy>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if query.dry_run && query.plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if query.dry_run {
            match state_clone
                .manager
                .preview_update_org_retention_policy(&org, &policy)
            {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone.manager.update_org_retention_policy_with_plan(
                &org,
                &policy,
                query.plan_id.as_deref(),
            ) {
                Ok((record, applied_plan_id)) => {
                    let mut val = serde_json::to_value(record).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(applied_plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn get_repo_retention(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let is_admin = require_admin(&state, &headers).is_ok();
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if !is_admin {
            if let Err(err) = authenticate_repo(
                &state_clone,
                &org,
                &repo,
                &method,
                &uri,
                &headers,
                &[],
                false,
            ) {
                return error_response(&err);
            }
        }
        match state_clone.manager.get_repo_retention_status(&org, &repo) {
            Ok(status) => (StatusCode::OK, Json(status)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn update_repo_retention(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(query): Query<PlanActionQuery>,
    Json(retention_override): Json<RepoRetentionQuotaOverride>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    if query.dry_run && query.plan_id.is_some() {
        return error_response(&TenantError::BadRequest(
            "cannot specify both dryRun and planId".into(),
        ));
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        if query.dry_run {
            match state_clone.manager.preview_update_repo_retention_override(
                &org,
                &repo,
                &retention_override,
            ) {
                Ok(preview) => (StatusCode::OK, Json(preview)).into_response(),
                Err(err) => error_response(&err),
            }
        } else {
            match state_clone
                .manager
                .update_repo_retention_override_with_plan(
                    &org,
                    &repo,
                    retention_override,
                    query.plan_id.as_deref(),
                ) {
                Ok((status, applied_plan_id)) => {
                    let mut val = serde_json::to_value(status).unwrap_or_default();
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(applied_plan_id));
                    }
                    (StatusCode::OK, Json(val)).into_response()
                }
                Err(err) => error_response(&err),
            }
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn run_repo_gc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(req): Json<ServerGcRequest>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.run_repo_gc(&org, &repo, &req) {
            Ok(report) => (StatusCode::OK, Json(report)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn shred_repo_scope(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(req): Json<ServerShredScopeRequest>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        match state_clone.manager.shred_repo_scope(&org, &repo, req) {
            Ok(report) => (StatusCode::OK, Json(report)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_acquire_lease(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::UploadLease,
            "sync-acquire-lease",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        let req: AcquireUploadLeaseRequest = match parse_json_body(&body) {
            Ok(r) => r,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.acquire_upload_lease(&caller, req) {
            Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn sync_release_lease(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, lease_id)): Path<(String, String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::UploadLease,
            "sync-release-lease",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.release_upload_lease(&caller, &lease_id) {
            Ok(released) => (
                StatusCode::OK,
                Json(json!({ "ok": true, "released": released })),
            )
                .into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn retire_proposal(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo, slug)): Path<(String, String, String)>,
) -> Response {
    let state_clone = state.clone();
    match run_blocking(&state, move || {
        let caller = match authenticate_repo(
            &state_clone,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &[],
            true,
        ) {
            Ok(c) => c,
            Err(err) => return error_response(&err),
        };
        let _lease = match acquire_repo_lease(
            &state_clone,
            &org,
            &repo,
            LeaseKind::WriteOperation,
            "retire-proposal",
        ) {
            Ok(l) => l,
            Err(err) => return error_response(&err),
        };
        match state_clone.manager.retire_proposal(&caller, &slug, None) {
            Ok(retired) => (StatusCode::OK, Json(retired)).into_response(),
            Err(err) => error_response(&err),
        }
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => error_response(&err),
    }
}

async fn advisory_leases(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let app = state.clone();
    match run_blocking(&state, move || {
        let request: ket_workspace::advisory::Request = parse_json_body(&body)?;
        let caller = authenticate_repo(
            &app,
            &org,
            &repo,
            &method,
            &uri,
            &headers,
            &body,
            request.path.is_some(),
        )?;
        let _lease = acquire_repo_lease(
            &app,
            &org,
            &repo,
            if request.path.is_some() {
                LeaseKind::WriteOperation
            } else {
                LeaseKind::ReadSession
            },
            "advisory-leases",
        )?;
        app.manager.advisory_leases(&caller, request)
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(e)) | Err(e) => error_response(&e),
    }
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/metrics", get(metrics_handler))
        .route("/v1/ca/public-key", get(ca_public_key))
        .route("/v1/ca/crl", get(ca_crl))
        .route("/v1/ca/issue", post(ca_issue))
        .route("/v1/ca/delegate", post(ca_delegate))
        .route("/v1/ca/revoke", post(ca_revoke))
        .route("/v1/orgs", post(create_org))
        .route("/v1/orgs/{org}", get(get_org))
        .route("/v1/orgs/{org}/policy", put(update_org_policy))
        .route(
            "/v1/orgs/{org}/retention",
            get(get_org_retention).put(update_org_retention),
        )
        .route("/v1/orgs/{org}/repos", get(list_repos).post(create_repo))
        .route("/v1/repos/{org}/{repo}/actors", post(enroll_repo_actor))
        .route(
            "/v1/repos/{org}/{repo}/actors/{actor_id}",
            delete(revoke_repo_actor),
        )
        .route("/v1/repos/{org}/{repo}/policy", put(update_repo_policy))
        .route(
            "/v1/repos/{org}/{repo}/advisory-leases",
            post(advisory_leases),
        )
        .route(
            "/v1/repos/{org}/{repo}/inventory",
            get(dependency_inventory),
        )
        .route("/v1/repos/{org}/{repo}/diff", get(range_diff))
        .route(
            "/v1/repos/{org}/{repo}/tracks",
            get(get_repo_tracks).put(update_repo_tracks),
        )
        .route(
            "/v1/repos/{org}/{repo}/retention",
            get(get_repo_retention).put(update_repo_retention),
        )
        .route("/v1/repos/{org}/{repo}/gc", post(run_repo_gc))
        .route(
            "/v1/repos/{org}/{repo}/gc/shred-scope",
            post(shred_repo_scope),
        )
        .route("/v1/repos/{org}/{repo}/tokens", post(issue_repo_token))
        .route(
            "/v1/repos/{org}/{repo}/tokens/revoke",
            post(revoke_repo_token_post),
        )
        .route(
            "/v1/repos/{org}/{repo}/tokens/{token_id}",
            delete(revoke_repo_token_delete),
        )
        .route(
            "/v1/repos/{org}/{repo}/release-roots",
            post(pin_release_root),
        )
        .route(
            "/v1/repos/{org}/{repo}/release-roots/{key_id}/revoke",
            post(revoke_release_root),
        )
        .route("/v1/repos/{org}/{repo}/goals", get(list_goals))
        .route(
            "/v1/repos/{org}/{repo}/plugins/{hash}",
            get(plugin_artifact)
                .put(plugin_artifact)
                .layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route("/v1/repos/{org}/{repo}/sync/refs", get(sync_refs))
        .route(
            "/v1/repos/{org}/{repo}/sync/objects/{hash}",
            get(sync_get_object).post(sync_put_object),
        )
        .route(
            "/v1/repos/{org}/{repo}/sync/chunks/{sha512}/direct",
            post(sync_direct),
        )
        .route("/v1/repos/{org}/{repo}/sync/packs", post(sync_pack))
        .route(
            "/v1/repos/{org}/{repo}/sync/chunks/missing",
            post(sync_missing_chunks),
        )
        .route(
            "/v1/repos/{org}/{repo}/sync/chunks/{sha512}",
            head(sync_head_chunk)
                .get(sync_get_chunk)
                .put(sync_put_chunk)
                .post(sync_put_chunk),
        )
        .route(
            "/v1/repos/{org}/{repo}/sync/manifests/{sha512}",
            get(sync_get_manifest)
                .put(sync_put_manifest)
                .post(sync_put_manifest),
        )
        .route(
            "/v1/repos/{org}/{repo}/sync/blobs/{manifest_sha512}",
            get(sync_stream_blob),
        )
        .route(
            "/v1/repos/{org}/{repo}/sync/leases",
            post(sync_acquire_lease),
        )
        .route(
            "/v1/repos/{org}/{repo}/sync/leases/{lease_id}",
            delete(sync_release_lease),
        )
        .route("/v1/repos/{org}/{repo}/sync/push", post(sync_push))
        .route(
            "/v1/repos/{org}/{repo}/private-lenses",
            get(private_lenses).post(private_lenses),
        )
        .route("/v1/repos/{org}/{repo}/sync/pull", post(sync_pull))
        .route(
            "/v1/repos/{org}/{repo}/sync/partial",
            post(sync_partial).get(sync_partial),
        )
        .route(
            "/v1/repos/{org}/{repo}/partial-sync-policy",
            put(update_partial_sync_policy),
        )
        .route(
            "/v1/repos/{org}/{repo}/mcp",
            post(repo_mcp_post).get(repo_events).delete(repo_mcp_delete),
        )
        .route(
            "/v1/repos/{org}/{repo}/verifier/v1/{action}",
            post(repo_verifier),
        )
        .route("/v1/repos/{org}/{repo}/security", post(security_response))
        .route("/v1/repos/{org}/{repo}/events", get(repo_events))
        .route(
            "/v1/repos/{org}/{repo}/intake/{slug}/events",
            get(intake_events),
        )
        .route(
            "/v1/repos/{org}/{repo}/intake/{action}",
            post(intake).layer(DefaultBodyLimit::max(12 * 1024 * 1024)),
        )
        .route(
            "/v1/repos/{org}/{repo}/proposals",
            get(list_proposals).post(create_proposal),
        )
        .route(
            "/v1/repos/{org}/{repo}/proposals/{slug}",
            delete(retire_proposal),
        )
        .route(
            "/v1/repos/{org}/{repo}/proposals/{slug}/approve",
            post(approve_proposal),
        )
        .route(
            "/v1/repos/{org}/{repo}/releases",
            get(list_releases).post(attach_release),
        )
        .route("/v1/repos/{org}/{repo}/provenance", get(export_provenance))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(state)
}

/// Running multi-tenant `ket-server` handle for production hosting and in-process integration tests.
pub struct KetServerHandle {
    pub addr: String,
    pub manager: Arc<TenantManager>,
    pub workspace_host: Arc<HostedWorkspaceRegistry>,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for KetServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KetServerHandle")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl KetServerHandle {
    /// Start a live multi-tenant `ket-server` bound to `config.bind_addr` (e.g. `"127.0.0.1:0"`).
    pub fn start(config: KetServerConfig) -> Result<Self, String> {
        let policy = HostedWorkspaceRegistry::policy_from_env()?;
        let sweep_interval = HostedWorkspaceRegistry::sweep_interval_from_env();
        Self::start_with_host_options(config, policy, Arc::new(SystemClock::new()), sweep_interval)
    }

    /// Start a live multi-tenant `ket-server` with an explicit hosted workspace eviction
    /// policy, deterministic [`LifecycleClock`], and periodic idle-sweep interval.
    pub fn start_with_host_options(
        config: KetServerConfig,
        host_policy: HostEvictionPolicy,
        clock: Arc<dyn LifecycleClock>,
        sweep_interval: Duration,
    ) -> Result<Self, String> {
        if let Some(ref tls) = config.tls {
            tls.validate()?;
            return Err(
                "TLS certificate and key validated, but native in-process TLS termination is not compiled into this ket-server build; terminate TLS at a reverse proxy/ingress and pass --allow-insecure-http for non-loopback listeners"
                    .into(),
            );
        }

        let worker_threads = config.worker_threads.unwrap_or_else(|| {
            thread::available_parallelism()
                .map_or(4, std::num::NonZeroUsize::get)
                .clamp(2, 16)
        });
        let max_blocking_tasks = config
            .max_blocking_tasks
            .unwrap_or_else(|| (worker_threads * 4).max(16))
            .max(1);

        let ca = Arc::new(
            CaService::new(
                config.ca_keys,
                config.oidc_providers,
                config.metadata_store.clone(),
            )
            .map_err(|e| e.to_string())?,
        );
        let manager = Arc::new(TenantManager::new(
            config.object_store,
            config.metadata_store,
            ca,
            config.telemetry,
            &config.admin_token,
        ));
        let workspace_host = Arc::new(HostedWorkspaceRegistry::with_clock(
            manager.clone(),
            host_policy,
            clock,
        ));
        let app_state = AppState {
            manager: manager.clone(),
            workspace_host: workspace_host.clone(),
            mcp_sessions: Arc::new(McpSessionStore::new(
                config.mcp_session_ttl_secs,
                config.max_mcp_sessions,
            )),
            blocking_limiter: Arc::new(Semaphore::new(max_blocking_tasks)),
        };
        let app = build_router(app_state);

        let std_listener = TcpListener::bind(&config.bind_addr)
            .map_err(|e| format!("Failed to bind {}: {e}", config.bind_addr))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;
        let local_addr = std_listener.local_addr().map_err(|e| e.to_string())?;
        let addr = format!("http://{local_addr}");

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .max_blocking_threads(max_blocking_tasks.max(32))
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let tokio_listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(std_listener).map_err(|e| e.to_string())?
        };

        let (stop_tx, stop_rx) = oneshot::channel();
        let workspace_host_for_task = workspace_host.clone();
        let handle = thread::Builder::new()
            .name("ket-server".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let sweep_host = workspace_host_for_task.clone();
                    let (sweep_stop_tx, mut sweep_stop_rx) = oneshot::channel::<()>();
                    let sweep_task = tokio::spawn(async move {
                        let mut ticker =
                            tokio::time::interval(sweep_interval.max(Duration::from_millis(50)));
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        ticker.tick().await;
                        loop {
                            tokio::select! {
                                _ = &mut sweep_stop_rx => break,
                                _ = ticker.tick() => {
                                    let host = sweep_host.clone();
                                    let _ = tokio::task::spawn_blocking(move || host.sweep_idle())
                                        .await;
                                }
                            }
                        }
                    });
                    tokio::select! {
                        _ = stop_rx => {}
                        res = axum::serve(tokio_listener, app) => {
                            if let Err(err) = res {
                                eprintln!("ket-server error: {err}");
                            }
                        }
                    }
                    let _ = sweep_stop_tx.send(());
                    let _ = sweep_task.await;
                    let _ = workspace_host_for_task.shutdown();
                });
                drop(runtime);
            })
            .map_err(|e| e.to_string())?;

        Ok(Self {
            addr,
            manager,
            workspace_host,
            stop: Some(stop_tx),
            handle: Some(handle),
        })
    }

    /// Gracefully shut down the HTTP server thread.
    pub fn stop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for KetServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
