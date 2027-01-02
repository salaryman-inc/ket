use super::descriptor::{
    random_token, DaemonLensSpawnRequest, DaemonRemoteSyncRequest,
    DaemonSyncWorktreeRequest, Registration,
};
use super::lifecycle::{
    LifecycleClock, LifecycleEvaluation, SystemClock, WorkspaceLifecyclePolicy,
    WorkspaceLifecycleReport, WorkspaceResidencyState, WorkspaceWakeHook,
};
use super::mcp::Sessions;
use super::state::Dispatcher;
use crate::workspace::{
    DaemonCleanResolutionRequest, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandReconcileRequest,
    LensCheckEditReport, LensCheckEditRequest, LensPatchSubmission,
};
use crate::{
    HostedWorkspaceEngine, KetWorkspaceServer, WorkspaceError, IPC_ERROR_CATEGORY_HEADER,
    IPC_ERROR_CODE_HEADER, IPC_ERROR_PAYLOAD_HEADER,
};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{
    sse::{Event, KeepAlive},
    IntoResponse, Response, Sse,
};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream;
use ket_core::{
    extract_since_query_param, parse_sse_cursor, CausalPatch, DEFAULT_EVENT_REPLAY_CAPACITY,
};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, oneshot};

pub(super) struct Activity {
    pub(super) active: usize,
    pub(super) last: Duration,
    pub(super) shutdown: bool,
}

impl Activity {
    pub(super) const fn new(now: Duration) -> Self {
        Self {
            active: 0,
            last: now,
            shutdown: false,
        }
    }
}

struct RequestGuard {
    activity: Arc<Mutex<Activity>>,
    clock: Arc<dyn LifecycleClock>,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let mut activity = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        activity.active = activity.active.saturating_sub(1);
        activity.last = self.clock.now_monotonic();
    }
}

/// Retain activity until the response is dropped, preserving HTTP framing and trailers.
struct ActiveBody {
    inner: axum::body::Body,
    _guard: Option<RequestGuard>,
}

impl http_body::Body for ActiveBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

struct Access {
    activity: Arc<Mutex<Activity>>,
    clock: Arc<dyn LifecycleClock>,
    host: String,
    port: u16,
    bearer: String,
}

impl Access {
    fn is_allowed_host(&self, raw: &str) -> bool {
        if raw.eq_ignore_ascii_case(&self.host) {
            return true;
        }
        let localhost = format!("localhost:{}", self.port);
        if raw.eq_ignore_ascii_case(&localhost) {
            return true;
        }
        self.port == 80
            && (raw.eq_ignore_ascii_case("127.0.0.1") || raw.eq_ignore_ascii_case("localhost"))
    }

    fn is_allowed_origin(&self, raw: &str, host: &str) -> bool {
        raw.strip_prefix("http://").is_some_and(|authority| {
            self.is_allowed_host(authority) && authority.eq_ignore_ascii_case(host)
        })
    }
}

fn is_public_ui_asset(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
        && matches!(path, "/" | "/ui/app.js" | "/ui/style.css")
}

fn attach_ipc_error_headers(resp: &mut Response, err: &WorkspaceError) {
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static(IPC_ERROR_CODE_HEADER),
        HeaderValue::from_static(err.code.as_str()),
    );
    headers.insert(
        HeaderName::from_static(IPC_ERROR_CATEGORY_HEADER),
        HeaderValue::from_static(err.category().as_str()),
    );
    if let Some(encoded) = err.encode_header_payload() {
        if let Ok(value) = HeaderValue::from_str(&encoded) {
            headers.insert(HeaderName::from_static(IPC_ERROR_PAYLOAD_HEADER), value);
        }
    }
}

fn ipc_result_response<T: serde::Serialize>(result: Result<T, String>) -> Response {
    let typed_err = result
        .as_ref()
        .err()
        .map(WorkspaceError::from_legacy_message);
    let mut resp = Json(result).into_response();
    if let Some(ref err) = typed_err {
        attach_ipc_error_headers(&mut resp, err);
    }
    resp
}

fn ipc_json_error_response(
    status: StatusCode,
    err: &WorkspaceError,
    include_ok: bool,
) -> Response {
    let mut body = json!({
        "error": err.message(),
        "errorCode": err.code,
        "exitCategory": err.category(),
        "exitCode": err.exit_code(),
        "ketError": err,
    });
    if include_ok {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("ok".into(), json!(false));
        }
    }
    let mut resp = (status, Json(body)).into_response();
    attach_ipc_error_headers(&mut resp, err);
    resp
}

fn status_with_ipc_error(status: StatusCode, err: &WorkspaceError) -> Response {
    let mut resp = status.into_response();
    attach_ipc_error_headers(&mut resp, err);
    resp
}

type Shared = Arc<Dispatcher>;

async fn authorize(State(access): State<Arc<Access>>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host_val) = hosts.next().and_then(|v| v.to_str().ok()) else {
        return status_with_ipc_error(
            StatusCode::FORBIDDEN,
            &WorkspaceError::permission_denied("Missing Host header for local daemon request"),
        );
    };
    if hosts.next().is_some() || !access.is_allowed_host(host_val) {
        return status_with_ipc_error(
            StatusCode::FORBIDDEN,
            &WorkspaceError::permission_denied("Forbidden Host header for local daemon request"),
        );
    }
    if headers.get_all(header::ORIGIN).iter().any(|v| {
        v.to_str().is_err_and(|_| true)
            || v.to_str()
                .is_ok_and(|o| !access.is_allowed_origin(o, host_val))
    }) {
        return status_with_ipc_error(
            StatusCode::FORBIDDEN,
            &WorkspaceError::permission_denied("Forbidden Origin header for local daemon request"),
        );
    }
    let path = req.uri().path();
    let is_ui_asset = is_public_ui_asset(req.method(), path);
    if !is_ui_asset {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        if !values
            .next()
            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(access.bearer.as_bytes())))
            || values.next().is_some()
        {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
            )
                .into_response();
            attach_ipc_error_headers(
                &mut resp,
                &WorkspaceError::permission_denied("Unauthorized local daemon request"),
            );
            return resp;
        }
    }
    let is_control_probe = matches!(
        path,
        "/api/daemon/ping" | "/api/daemon/stop" | "/api/metrics"
    );
    let guard = if is_control_probe {
        None
    } else {
        access
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active += 1;
        Some(RequestGuard {
            activity: access.activity.clone(),
            clock: access.clock.clone(),
        })
    };
    let response = next.run(req).await;
    let mut response = response.map(|inner| {
        axum::body::Body::new(ActiveBody {
            inner,
            _guard: guard,
        })
    });
    let res_headers = response.headers_mut();
    res_headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    res_headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    response
}

async fn rpc(State(state): State<Shared>, Json(req): Json<Value>) -> Response {
    match state.rpc(req).await {
        Ok(val) => Json(val).into_response(),
        Err(err) => {
            let typed = if state.is_shutting_down() {
                WorkspaceError::service_unavailable(err)
            } else {
                WorkspaceError::from_legacy_message(err)
            };
            let status = if state.is_shutting_down() {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            ipc_json_error_response(status, &typed, true)
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum LensLandPayload {
    WithCert {
        patch: Box<CausalPatch>,
        #[serde(default)]
        cert: Option<Box<ket_crypto::ShortLivedCert>>,
        #[serde(default)]
        fresh: bool,
    },
    Patch(Box<CausalPatch>),
}

async fn workspace_context(
    State(state): State<Shared>,
) -> Response {
    ipc_result_response(state.workspace_context().await)
}

async fn land_prepare(
    State(state): State<Shared>,
    Json(req): Json<DaemonLandPrepareRequest>,
) -> Response {
    ipc_result_response(state.prepare_lens_land(req).await)
}

async fn land_patch(
    State(state): State<Shared>,
    Json(req): Json<DaemonLandPatchRequest>,
) -> Response {
    ipc_result_response(state.build_next_lens_patch(req).await)
}

async fn land_clean_resolution(
    State(state): State<Shared>,
    Json(req): Json<DaemonCleanResolutionRequest>,
) -> Response {
    ipc_result_response(state.prepare_clean_resolution(req).await)
}

async fn land_reconcile(
    State(state): State<Shared>,
    Json(req): Json<DaemonLandReconcileRequest>,
) -> Response {
    ipc_result_response(state.reconcile_lens_land(req).await)
}

async fn sync_worktree(
    State(state): State<Shared>,
    Json(req): Json<DaemonSyncWorktreeRequest>,
) -> Response {
    ipc_result_response(state.sync_worktree(req).await)
}

async fn remote_sync(
    State(state): State<Shared>,
    Json(req): Json<DaemonRemoteSyncRequest>,
) -> Response {
    ipc_result_response(state.remote_sync(req).await)
}

async fn spawn_lens(
    State(state): State<Shared>,
    Json(req): Json<DaemonLensSpawnRequest>,
) -> Response {
    ipc_result_response(state.spawn_lens(req).await)
}

async fn land(State(state): State<Shared>, Json(payload): Json<LensLandPayload>) -> Response {
    let (patch, cert, fresh) = match payload {
        LensLandPayload::WithCert { patch, cert, fresh } => (*patch, cert.map(|c| *c), fresh),
        LensLandPayload::Patch(patch) => (*patch, None, false),
    };
    let result: Result<LensPatchSubmission, String> = state.land_lens(patch, cert, fresh).await;
    ipc_result_response(result)
}

async fn land_change_set(
    State(state): State<Shared>,
    Json(req): Json<crate::user_service::LandChangeSetSubmitRequest>,
) -> Response {
    let result = state.land_lens_change_set(req).await;
    ipc_result_response(result)
}

async fn check_edit(
    State(state): State<Shared>,
    Json(req): Json<LensCheckEditRequest>,
) -> Response {
    let result: Result<LensCheckEditReport, String> = state.check_edit(req).await;
    ipc_result_response(result)
}

async fn sync(State(state): State<Shared>) -> Response {
    let result: Result<Option<String>, String> =
        state.query(|ws| ws.revision_id().map(Some)).await;
    ipc_result_response(result)
}

async fn range_diff(
    State(state): State<Shared>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<ket_core::diff::DiffQuery>,
) -> Response {
    let view = match state.ensure_snapshot().await {
        Ok(view) => view,
        Err(err) => {
            let typed = WorkspaceError::service_unavailable(err);
            return ipc_json_error_response(StatusCode::SERVICE_UNAVAILABLE, &typed, false);
        }
    };
    let policy = match super::ui::resolve_ui_read_policy(&view, &uri, &headers) {
        Ok(Some(policy)) => policy,
        Ok(None) => ket_crypto::CapabilityPolicy::default(),
        Err(resp) => return *resp,
    };
    match state
        .query(move |ws| ws.range_diff_for_policy(&query, &policy))
        .await
    {
        Ok(diff) => Json(diff).into_response(),
        Err(err) => {
            let typed = WorkspaceError::from_legacy_message(err);
            ipc_json_error_response(StatusCode::BAD_REQUEST, &typed, false)
        }
    }
}

async fn snapshot(State(state): State<Shared>) -> Response {
    let view = match state.ensure_snapshot().await {
        Ok(view) => view,
        Err(err) => {
            let typed = WorkspaceError::service_unavailable(err);
            return ipc_json_error_response(StatusCode::SERVICE_UNAVAILABLE, &typed, true);
        }
    };
    let status = view.status_json();
    Json(json!({"status": &*status, "tracks": view.tracks, "upstream": state.events.upstream()}))
        .into_response()
}

#[derive(serde::Deserialize)]
struct ConfigQuery {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    explain: Option<bool>,
}

async fn effective_config(
    State(state): State<Shared>,
    Query(query): Query<ConfigQuery>,
) -> Response {
    let action = query.action.unwrap_or_else(|| {
        if query.explain == Some(true) {
            "explain".to_string()
        } else if query.key.is_some() {
            "get".to_string()
        } else {
            "list".to_string()
        }
    });
    match state
        .write(move |ws| {
            ws.inspect_config(&action, query.key.as_deref(), query.scope.as_deref(), None)
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(err) => {
            let typed = WorkspaceError::from_legacy_message(err);
            ipc_json_error_response(StatusCode::BAD_REQUEST, &typed, true)
        }
    }
}

#[derive(serde::Deserialize)]
struct MetricsQuery {
    #[serde(default)]
    format: Option<String>,
}

async fn metrics(
    State(state): State<Shared>,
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
    match state.metrics_report().await {
        Ok((memory, lifecycle)) => {
            if wants_prom {
                let mut body = memory
                    .as_ref()
                    .map_or_else(String::new, ket_core::WorkspaceMemoryReport::render_prometheus);
                body.push_str(&lifecycle.render_prometheus());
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
                Json(json!({
                    "ok": true,
                    "memoryAttribution": memory,
                    "workspaceLifecycle": lifecycle,
                    "workspaceOpenCounts": crate::workspace_open_counts(),
                }))
                .into_response()
            }
        }
        Err(err) => {
            let typed = WorkspaceError::from_legacy_message(err);
            ipc_json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &typed, true)
        }
    }
}

async fn events(State(state): State<Shared>, headers: HeaderMap, uri: Uri) -> Response {
    let last_event_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
    let since_query = extract_since_query_param(uri.query());
    let cursor = parse_sse_cursor(last_event_id, since_query);
    let frontier = match state.ensure_snapshot().await {
        Ok(view) => view.frontier.clone(),
        Err(err) => {
            let typed = WorkspaceError::service_unavailable(err);
            return ipc_json_error_response(StatusCode::SERVICE_UNAVAILABLE, &typed, true);
        }
    };
    let sub = state.events.subscribe_with_cursor(cursor, frontier);
    let hub = state.events.clone();

    let updates = stream::unfold(
        (sub.initial, sub.rx, sub.last_seq, hub),
        |(mut pending, mut rx, mut last_seq, hub)| async move {
            loop {
                if let Some(record) = pending.pop_front() {
                    let ev = record.event;
                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                    let sse_ev = Event::default()
                        .id(ev.seq.to_string())
                        .event(ev.event_type)
                        .data(data);
                    return Some((Ok::<_, Infallible>(sse_ev), (pending, rx, last_seq, hub)));
                }
                match rx.recv().await {
                    Ok(record) => {
                        let ev = record.event;
                        if ev.seq <= last_seq {
                            continue;
                        }
                        last_seq = ev.seq;
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                        let sse_ev = Event::default()
                            .id(ev.seq.to_string())
                            .event(ev.event_type)
                            .data(data);
                        return Some((Ok::<_, Infallible>(sse_ev), (pending, rx, last_seq, hub)));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let (recovered, next_last) = hub.recover_after_lag(last_seq);
                        pending.extend(recovered);
                        last_seq = next_last;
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

fn router(state: Shared, access: Arc<Access>, sessions: Arc<Sessions>) -> Router {
    let activity = access.activity.clone();
    let ping_state = Arc::clone(&state);
    let stop_state = Arc::clone(&state);
    Router::new()
        .route(
            "/api/daemon/ping",
            get(move || {
                let ping_state = Arc::clone(&ping_state);
                async move {
                    if ping_state.is_shutting_down() {
                        status_with_ipc_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            &WorkspaceError::service_unavailable("Daemon is shutting down"),
                        )
                    } else {
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/daemon/stop",
            post(move || async move {
                activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .shutdown = true;
                stop_state.mark_shutting_down();
                StatusCode::NO_CONTENT
            }),
        )
        .merge(super::mcp::routes(sessions))
        .merge(super::ui::routes())
        .route("/rpc", post(rpc))
        .route("/api/workspace/context", get(workspace_context))
        .route("/api/lens/land", post(land))
        .route("/api/lens/land-change-set", post(land_change_set))
        .route("/api/lens/land/prepare", post(land_prepare))
        .route("/api/lens/land/patch", post(land_patch))
        .route("/api/lens/land/clean-resolution", post(land_clean_resolution))
        .route("/api/lens/land/reconcile", post(land_reconcile))
        .route("/api/lens/check-edit", post(check_edit))
        .route("/api/lens/sync", post(sync))
        .route("/api/lens/sync-worktree", post(sync_worktree))
        .route("/api/lens/spawn", post(spawn_lens))
        .route("/api/remote/sync", post(remote_sync))
        .route("/api/diff", get(range_diff))
        .route("/api/snapshot", get(snapshot))
        .route("/api/config", get(effective_config))
        .route("/api/metrics", get(metrics))
        .route("/events", get(events))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(access, authorize))
        .with_state(state)
}

async fn refresh_external_commits(state: Shared) {
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if state.is_active() {
            if let Err(err) = state.poll_external_refresh().await {
                eprintln!("Daemon refresh failed: {err}");
            }
        }
        let eval_state = Arc::clone(&state);
        let _ = tokio::task::spawn_blocking(move || eval_state.evaluate_lifecycle()).await;
    }
}

/// Loopback HTTP daemon with per-workspace discovery and authenticated live updates.
pub struct KetHttpDaemon {
    pub addr: String,
    token: String,
    state: Arc<Dispatcher>,
    events: Arc<super::state::EventHub>,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for KetHttpDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KetHttpDaemon")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl KetHttpDaemon {
    /// Start the loopback HTTP daemon in hosted mode, stripping any caller signing keys
    /// from `workspace` and disabling local signer access.
    pub fn start(workspace: Arc<Mutex<KetWorkspaceServer>>, port: u16) -> Result<Self, String> {
        Self::start_with_auth(workspace, port, None)
    }

    /// Start the loopback HTTP daemon from an already-isolated [`HostedWorkspaceEngine`].
    pub fn start_hosted(engine: HostedWorkspaceEngine, port: u16) -> Result<Self, String> {
        Self::start(Arc::new(Mutex::new(engine.into_workspace())), port)
    }

    pub fn start_with_auth(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        port: u16,
        token: Option<String>,
    ) -> Result<Self, String> {
        let capacity = std::env::var("KET_EVENT_REPLAY_CAPACITY")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&c| c > 0)
            .unwrap_or(DEFAULT_EVENT_REPLAY_CAPACITY);
        Self::start_with_event_capacity(workspace, port, token, capacity)
    }

    pub fn start_with_event_capacity(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        port: u16,
        token: Option<String>,
        event_replay_capacity: usize,
    ) -> Result<Self, String> {
        Self::start_with_lifecycle(
            workspace,
            port,
            token,
            event_replay_capacity,
            WorkspaceLifecyclePolicy::foreground_default(),
            Arc::new(SystemClock::new()),
        )
    }

    /// Start the loopback HTTP daemon with explicit idle/pressure lifecycle policy and clock.
    pub fn start_with_lifecycle(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        port: u16,
        token: Option<String>,
        event_replay_capacity: usize,
        policy: WorkspaceLifecyclePolicy,
        clock: Arc<dyn LifecycleClock>,
    ) -> Result<Self, String> {
        Self::start_with_lifecycle_and_wake_hook(
            workspace,
            port,
            token,
            event_replay_capacity,
            policy,
            clock,
            None,
        )
    }

    /// Start the loopback HTTP daemon with lifecycle policy, controllable clock, and optional
    /// wake hook for deterministic failure/retry testing.
    pub fn start_with_lifecycle_and_wake_hook(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        port: u16,
        token: Option<String>,
        event_replay_capacity: usize,
        policy: WorkspaceLifecyclePolicy,
        clock: Arc<dyn LifecycleClock>,
        wake_hook: Option<WorkspaceWakeHook>,
    ) -> Result<Self, String> {
        let token = token.map_or_else(random_token, Ok)?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("Expected a nonempty ASCII bearer token without spaces".into());
        }
        let listener =
            TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("HTTP bind failed: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
        let host = local_addr.to_string();
        let addr = format!("http://{host}");
        let root = {
            let mut ws = workspace.lock().unwrap_or_else(|poisoned| {
                let guard = poisoned.into_inner();
                guard.invalidate_disk_revision();
                workspace.clear_poison();
                guard
            });
            ws.enter_hosted_mode();
            if ws.has_caller_signing_keys() {
                return Err("Hosted HTTP daemon must not hold caller signing keys".into());
            }
            ws.store_root.clone()
        };
        let activity = Arc::new(Mutex::new(Activity::new(clock.now_monotonic())));
        let sessions = Arc::new(Sessions::new(Arc::clone(&clock)));
        let state = Arc::new(Dispatcher::new_with_lifecycle(
            workspace,
            event_replay_capacity,
            Arc::clone(&activity),
            Arc::clone(&sessions),
            policy,
            Arc::clone(&clock),
            wake_hook,
        )?);
        let events = state.events.clone();
        let app = router(
            Arc::clone(&state),
            Arc::new(Access {
                activity,
                clock,
                host,
                port: local_addr.port(),
                bearer: format!("Bearer {token}"),
            }),
            sessions,
        );
        let worker_threads =
            std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?
        };
        let registration = Registration::publish(&root, &addr, &token)?;
        let (stop, stopped) = oneshot::channel();
        let bg_state = Arc::clone(&state);
        let handle = thread::Builder::new()
            .name("ket-http".into())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::spawn(refresh_external_commits(bg_state));
                    tokio::select! {
                        _ = stopped => {},
                        result = axum::serve(listener, app) => {
                            if let Err(err) = result {
                                eprintln!("HTTP server: {err}");
                            }
                        }
                    }
                });
                drop(runtime);
                drop(registration);
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            addr,
            token,
            state,
            events,
            stop: Some(stop),
            handle: Some(handle),
        })
    }

    /// Deterministically evaluate workspace unload, `#349` pressure, and exit guards against
    /// the configured clock.
    pub fn poll_lifecycle(&self) -> LifecycleEvaluation {
        self.state.evaluate_lifecycle()
    }

    /// Return the current workspace residency state without waking a dormant workspace.
    pub fn residency_state(&self) -> WorkspaceResidencyState {
        self.state.residency_state()
    }

    /// Return a structural lifecycle telemetry snapshot without waking a dormant workspace.
    pub fn lifecycle_report(&self) -> WorkspaceLifecycleReport {
        self.state.lifecycle_report()
    }

    pub fn should_stop(&self, timeout: Duration) -> bool {
        self.state.should_exit(timeout)
            || self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn subscribe_origin(
        &self,
        url: String,
        auth: Option<crate::remote::RemoteAuth>,
    ) -> Result<(), String> {
        self.subscribe_origin_with(url, move |_| Ok(auth.clone()))
    }

    pub fn subscribe_origin_with(
        &self,
        url: String,
        auth: impl Fn(&str) -> Result<Option<crate::remote::RemoteAuth>, String> + Send + 'static,
    ) -> Result<(), String> {
        super::upstream::subscribe(Arc::downgrade(&self.events), url, auth)
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn stop(&mut self) {
        self.state.mark_shutting_down();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for KetHttpDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}
