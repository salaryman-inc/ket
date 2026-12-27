//! Multi-tenant Axum HTTP server (`ket-server`).
//!
//! Exposes OIDC/SSO CA endpoints, org/repo policy management, authenticated
//! `ket push`/`ket pull` sync, multi-tenant MCP Streamable HTTP, isolated per-repo
//! live SSE, shared preview environments, SLSA v1.0 provenance export, and
//! Prometheus/JSON metrics.

use crate::oidc::{
    CaError, CaService, OidcIssueRequest, OidcProviderConfig, RevokeCertRequest,
    SubDelegateRequest,
};
use crate::storage::{
    LocalFsObjectStore, LocalJsonMetadataStore, MetadataStore, ObjectStore,
};
use crate::tenant::{
    ApprovePreviewRequest, AttachReleaseRequest, CreatePreviewRequest, TenantCaller, TenantError,
    TenantManager, UpdatePreviewDeploymentRequest,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive};
use axum::response::{IntoResponse, Response, Sse};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::stream;
use ket_core::TelemetryCollector;
use ket_crypto::persistence::{ensure_directory, write_private};
use ket_crypto::{ActorKeyPair, OrgCapabilityPolicy, RepoCapabilityOverride, ShortLivedCert};
use ket_daemon::remote::SyncPushRequest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, oneshot};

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
}

impl fmt::Debug for KetServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KetServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("ca_id", &self.ca_id)
            .field("oidc_providers", &self.oidc_providers)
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
        let data_dir = data_dir.into();
        ensure_directory(&data_dir)?;
        let ca_key_path = data_dir.join("ca-key.json");
        let ca_keys = if ca_key_path.try_exists().map_err(|e| e.to_string())? {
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
        })
    }
}

#[derive(Clone)]
struct AppState {
    manager: Arc<TenantManager>,
    mcp_sessions: Arc<Mutex<HashMap<String, String>>>,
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
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueTokenBody {
    actor_id: String,
    #[serde(default = "default_true")]
    can_write: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueTokenResponse {
    token: String,
    org: String,
    repo: String,
    actor_id: String,
    can_write: bool,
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

fn extract_cert(headers: &HeaderMap) -> Result<Option<ShortLivedCert>, TenantError> {
    let Some(raw_hdr) = headers.get("x-ket-cert").and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let decoded = B64
        .decode(raw_hdr)
        .map_err(|e| TenantError::Unauthorized(format!("invalid X-Ket-Cert base64: {e}")))?;
    let cert: ShortLivedCert = serde_json::from_slice(&decoded)
        .map_err(|e| TenantError::Unauthorized(format!("invalid X-Ket-Cert JSON: {e}")))?;
    Ok(Some(cert))
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), TenantError> {
    let Some(token) = extract_bearer(headers) else {
        return Err(TenantError::Unauthorized("missing admin bearer token".into()));
    };
    if !state.manager.is_admin_token(token) {
        return Err(TenantError::Forbidden("invalid admin bearer token".into()));
    }
    Ok(())
}

fn authenticate_repo(
    state: &AppState,
    org: &str,
    repo: &str,
    headers: &HeaderMap,
    require_write: bool,
) -> Result<TenantCaller, TenantError> {
    let bearer = extract_bearer(headers);
    let cert = extract_cert(headers)?;
    state
        .manager
        .authenticate_tenant(org, repo, bearer, cert, require_write)
}

fn error_response(err: &TenantError) -> Response {
    let status = match err {
        TenantError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        TenantError::Forbidden(_) => StatusCode::FORBIDDEN,
        TenantError::NotFound(_) => StatusCode::NOT_FOUND,
        TenantError::BadRequest(_) => StatusCode::BAD_REQUEST,
        TenantError::Conflict(_) => StatusCode::CONFLICT,
        TenantError::Ca(ca_err) => match ca_err {
            CaError::InvalidToken(_) | CaError::InvalidCert(_) => StatusCode::UNAUTHORIZED,
            CaError::UntrustedIssuer(_) | CaError::Forbidden(_) => StatusCode::FORBIDDEN,
            CaError::BadRequest(_) => StatusCode::BAD_REQUEST,
            CaError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        },
        TenantError::Storage(_) | TenantError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "ok": false, "error": err.to_string() }))).into_response()
}

fn ca_error_response(err: &CaError) -> Response {
    let status = match err {
        CaError::InvalidToken(_) | CaError::InvalidCert(_) => StatusCode::UNAUTHORIZED,
        CaError::UntrustedIssuer(_) | CaError::Forbidden(_) => StatusCode::FORBIDDEN,
        CaError::BadRequest(_) => StatusCode::BAD_REQUEST,
        CaError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "ok": false, "error": err.to_string() }))).into_response()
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
    let wants_prom = query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("prometheus"))
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/plain"));
    if wants_prom {
        let body = state.manager.telemetry.render_prometheus();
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
        (
            StatusCode::OK,
            Json(json!({
                "metrics": snap,
                "otlpTraces": otlp,
            })),
        )
            .into_response()
    }
}

async fn ca_public_key(State(state): State<AppState>) -> Json<ActorKeyPair> {
    Json(state.manager.ca.ca_public_key())
}

async fn ca_crl(State(state): State<AppState>) -> Json<ket_crypto::SignedCrl> {
    Json(state.manager.ca.current_crl())
}

async fn ca_issue(
    State(state): State<AppState>,
    Json(req): Json<OidcIssueRequest>,
) -> Response {
    let org = match state.manager.metadata.get_org(&req.org) {
        Ok(Some(o)) => o,
        Ok(None) => return error_response(&TenantError::NotFound(format!("org '{}' not found", req.org))),
        Err(e) => return error_response(&TenantError::Storage(e)),
    };
    let repo = match state.manager.metadata.get_repo(&req.org, &req.repo) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error_response(&TenantError::NotFound(format!(
                "repo '{}/{}' not found",
                req.org, req.repo
            )))
        }
        Err(e) => return error_response(&TenantError::Storage(e)),
    };
    let now = unix_now();
    match state.manager.ca.issue_from_oidc(&req, &org, &repo, now) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => {
            let cat = match &err {
                CaError::InvalidToken(_) | CaError::UntrustedIssuer(_) => "oidc_invalid_token",
                CaError::Forbidden(_) => "capability_escalation",
                _ => "invalid_signature",
            };
            state.manager.telemetry.record_security_denial(
                cat,
                req.actor_id_hint.as_deref().unwrap_or("oidc-subject"),
                err.to_string(),
                Some(format!("{}/{}", req.org, req.repo)),
            );
            ca_error_response(&err)
        }
    }
}

async fn ca_delegate(
    State(state): State<AppState>,
    Json(req): Json<SubDelegateRequest>,
) -> Response {
    let target_repo = req
        .child_cert
        .scope
        .as_ref()
        .and_then(|s| s.allowed_repos.first())
        .map(String::as_str);
    match state
        .manager
        .ca
        .verify_sub_delegation(&req, unix_now(), target_repo)
    {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "certId": req.child_cert.cert_id,
                "actorId": req.child_cert.actor_id,
                "issuerId": req.child_cert.issuer_id,
            })),
        )
            .into_response(),
        Err(err) => {
            state.manager.telemetry.record_security_denial(
                "capability_escalation",
                &req.parent_cert.actor_id,
                err.to_string(),
                target_repo.map(String::from),
            );
            ca_error_response(&err)
        }
    }
}

async fn ca_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RevokeCertRequest>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let actor_for_broadcast = req.actor_id.clone();
    match state
        .manager
        .ca
        .revoke_cert(req.cert_id, req.actor_id, req.reason)
    {
        Ok(crl) => {
            state
                .manager
                .broadcast_crl_excision(&crl, actor_for_broadcast.as_deref());
            (StatusCode::OK, Json(crl)).into_response()
        }
        Err(err) => ca_error_response(&err),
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
    let display = if body.display_name.is_empty() {
        body.org_id.clone()
    } else {
        body.display_name
    };
    match state
        .manager
        .create_or_update_org(&body.org_id, &display, body.policy)
    {
        Ok(org) => (StatusCode::CREATED, Json(org)).into_response(),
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
    match state.manager.metadata.get_org(&org) {
        Ok(Some(record)) => (StatusCode::OK, Json(record)).into_response(),
        Ok(None) => error_response(&TenantError::NotFound(format!("org '{org}' not found"))),
        Err(err) => error_response(&TenantError::Storage(err)),
    }
}

async fn update_org_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Json(policy): Json<OrgCapabilityPolicy>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    let display = state
        .manager
        .metadata
        .get_org(&org)
        .ok()
        .flatten()
        .map_or_else(|| org.clone(), |o| o.display_name);
    match state.manager.create_or_update_org(&org, &display, policy) {
        Ok(record) => (StatusCode::OK, Json(record)).into_response(),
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
    match state
        .manager
        .create_repo(&org, &body.repo, body.repo_override)
    {
        Ok(record) => (StatusCode::CREATED, Json(record)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn update_repo_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(repo_override): Json<RepoCapabilityOverride>,
) -> Response {
    if let Err(err) = require_admin(&state, &headers) {
        return error_response(&err);
    }
    match state.manager.update_repo_policy(&org, &repo, repo_override) {
        Ok(record) => (StatusCode::OK, Json(record)).into_response(),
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
    match state
        .manager
        .issue_tenant_token(&org, &repo, &body.actor_id, body.can_write)
    {
        Ok(token) => (
            StatusCode::CREATED,
            Json(IssueTokenResponse {
                token,
                org,
                repo,
                actor_id: body.actor_id,
                can_write: body.can_write,
            }),
        )
            .into_response(),
        Err(err) => error_response(&err),
    }
}

async fn sync_refs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.get_sync_refs(&caller) {
        Ok(refs) => (StatusCode::OK, Json(refs)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn sync_pull(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.get_sync_refs(&caller) {
        Ok(refs) => (StatusCode::OK, Json(refs)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn sync_get_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, hash)): Path<(String, String, String)>,
    Query(query): Query<ObjectQuery>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.get_sync_object(&caller, &hash, &query.ext) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Err(err) => error_response(&err),
    }
}

async fn sync_put_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, hash)): Path<(String, String, String)>,
    Query(query): Query<ObjectQuery>,
    body: Bytes,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, true) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state
        .manager
        .put_sync_object(&caller, &hash, &query.ext, &body)
    {
        Ok(created) => (StatusCode::OK, Json(json!({ "ok": true, "created": created }))).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn sync_push(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(req): Json<SyncPushRequest>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, true) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.commit_sync_push(&caller, req) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn repo_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    let rx = state.manager.subscribe_repo_events(&caller.org, &caller.repo);
    let frontier = state
        .manager
        .metadata
        .get_repo(&caller.org, &caller.repo)
        .ok()
        .flatten()
        .and_then(|r| r.latest_frontier)
        .unwrap_or_else(|| "F0".to_string());
    let initial = json!({
        "tenant": format!("{}/{}", caller.org, caller.repo),
        "frontier": frontier,
    })
    .to_string();
    let updates = stream::unfold((rx, Some(initial)), |(mut rx, first)| async move {
        let (name, data) = if let Some(init) = first {
            ("connected".to_string(), init)
        } else {
            match rx.recv().await {
                Ok(pair) => pair,
                Err(broadcast::error::RecvError::Lagged(skipped)) => (
                    "reset".to_string(),
                    json!({ "skipped": skipped }).to_string(),
                ),
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        };
        Some((
            Ok::<_, Infallible>(Event::default().event(name).data(data)),
            (rx, None),
        ))
    });
    Sse::new(updates)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn repo_mcp_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(req): Json<Value>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    let ns = format!("{org}/{repo}");
    let method = req["method"].as_str().unwrap_or_default();
    let mut out_headers = HeaderMap::new();
    if method == "initialize" {
        let mut raw = [0u8; 16];
        if rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut raw).is_ok() {
            let sid = hex::encode(raw);
            state
                .mcp_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(sid.clone(), ns);
            if let Ok(val) = sid.parse() {
                out_headers.insert("mcp-session-id", val);
            }
        }
    } else if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        let valid = state
            .mcp_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(sid)
            .is_some_and(|bound| bound == &ns);
        if !valid {
            return error_response(&TenantError::Forbidden(
                "MCP session does not belong to this repository tenant".into(),
            ));
        }
    }
    match state.manager.handle_mcp_rpc(&caller, &req) {
        Ok(resp) => (StatusCode::OK, out_headers, Json(resp)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn repo_mcp_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    if let Err(err) = authenticate_repo(&state, &org, &repo, &headers, false) {
        return error_response(&err);
    }
    if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        state
            .mcp_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(sid);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn list_previews(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.list_previews(&caller) {
        Ok(previews) => (StatusCode::OK, Json(previews)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn create_preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(req): Json<CreatePreviewRequest>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, true) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.create_preview(&caller, req) {
        Ok(pv) => (StatusCode::CREATED, Json(pv)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn approve_preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, slug)): Path<(String, String, String)>,
    Json(req): Json<ApprovePreviewRequest>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, true) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.approve_preview(&caller, &slug, &req) {
        Ok(pv) => (StatusCode::OK, Json(pv)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn update_preview_deployment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo, slug)): Path<(String, String, String)>,
    Json(req): Json<UpdatePreviewDeploymentRequest>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, true) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.set_preview_deployment(&caller, &slug, req) {
        Ok(pv) => (StatusCode::OK, Json(pv)).into_response(),
        Err(err) => error_response(&err),
    }
}

async fn attach_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Json(req): Json<AttachReleaseRequest>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, true) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.attach_release_attestation(&caller, req) {
        Ok(count) => (
            StatusCode::CREATED,
            Json(json!({ "ok": true, "releaseAttestationCount": count })),
        )
            .into_response(),
        Err(err) => error_response(&err),
    }
}

async fn export_provenance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> Response {
    let caller = match authenticate_repo(&state, &org, &repo, &headers, false) {
        Ok(c) => c,
        Err(err) => return error_response(&err),
    };
    match state.manager.export_provenance(&caller) {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => error_response(&err),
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
        .route("/v1/orgs/{org}/repos", post(create_repo))
        .route("/v1/repos/{org}/{repo}/policy", put(update_repo_policy))
        .route("/v1/repos/{org}/{repo}/tokens", post(issue_repo_token))
        .route("/v1/repos/{org}/{repo}/sync/refs", get(sync_refs))
        .route(
            "/v1/repos/{org}/{repo}/sync/objects/{hash}",
            get(sync_get_object).post(sync_put_object),
        )
        .route("/v1/repos/{org}/{repo}/sync/push", post(sync_push))
        .route("/v1/repos/{org}/{repo}/sync/pull", post(sync_pull))
        .route(
            "/v1/repos/{org}/{repo}/mcp",
            post(repo_mcp_post).get(repo_events).delete(repo_mcp_delete),
        )
        .route("/v1/repos/{org}/{repo}/events", get(repo_events))
        .route(
            "/v1/repos/{org}/{repo}/previews",
            get(list_previews).post(create_preview),
        )
        .route(
            "/v1/repos/{org}/{repo}/previews/{slug}/approve",
            post(approve_preview),
        )
        .route(
            "/v1/repos/{org}/{repo}/previews/{slug}/deployment",
            post(update_preview_deployment),
        )
        .route("/v1/repos/{org}/{repo}/releases", post(attach_release))
        .route("/v1/repos/{org}/{repo}/provenance", get(export_provenance))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(state)
}

/// Running multi-tenant `ket-server` handle for production hosting and in-process integration tests.
pub struct KetServerHandle {
    pub addr: String,
    pub manager: Arc<TenantManager>,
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
        let app_state = AppState {
            manager: manager.clone(),
            mcp_sessions: Arc::new(Mutex::new(HashMap::new())),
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
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let tokio_listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(std_listener).map_err(|e| e.to_string())?
        };

        let (stop_tx, stop_rx) = oneshot::channel();
        let handle = thread::Builder::new()
            .name("ket-server".into())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::select! {
                        _ = stop_rx => {}
                        res = axum::serve(tokio_listener, app) => {
                            if let Err(err) = res {
                                eprintln!("ket-server error: {err}");
                            }
                        }
                    }
                });
                drop(runtime);
            })
            .map_err(|e| e.to_string())?;

        Ok(Self {
            addr,
            manager,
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
