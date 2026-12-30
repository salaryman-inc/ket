use super::descriptor::{random_token, Registration};
use super::state::Dispatcher;
use crate::workspace::{LensCheckEditReport, LensCheckEditRequest, LensPatchOutcome};
use crate::KetWorkspaceServer;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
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
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, oneshot};

struct Activity {
    active: usize,
    last: Instant,
    shutdown: bool,
}

struct RequestGuard(Arc<Mutex<Activity>>);

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let mut activity = self.0.lock().unwrap();
        activity.active -= 1;
        activity.last = Instant::now();
    }
}

/// Retain activity until the response is dropped, preserving HTTP framing and trailers.
struct ActiveBody {
    inner: axum::body::Body,
    _guard: RequestGuard,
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

type Shared = Arc<Dispatcher>;

async fn authorize(State(access): State<Arc<Access>>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host_val) = hosts.next().and_then(|v| v.to_str().ok()) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if hosts.next().is_some() || !access.is_allowed_host(host_val) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if headers.get_all(header::ORIGIN).iter().any(|v| {
        v.to_str().is_err_and(|_| true)
            || v.to_str()
                .is_ok_and(|o| !access.is_allowed_origin(o, host_val))
    }) {
        return StatusCode::FORBIDDEN.into_response();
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
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
            )
                .into_response();
        }
    }
    access.activity.lock().unwrap().active += 1;
    let guard = RequestGuard(access.activity.clone());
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

async fn rpc(
    State(state): State<Shared>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    state
        .rpc(req)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum LensLandPayload {
    WithCert {
        patch: Box<CausalPatch>,
        #[serde(default)]
        cert: Option<Box<ket_crypto::ShortLivedCert>>,
    },
    Patch(Box<CausalPatch>),
}

async fn land(
    State(state): State<Shared>,
    Json(payload): Json<LensLandPayload>,
) -> Json<Result<LensPatchOutcome, String>> {
    let (patch, cert) = match payload {
        LensLandPayload::WithCert { patch, cert } => (*patch, cert.map(|c| *c)),
        LensLandPayload::Patch(patch) => (*patch, None),
    };
    Json(state.land_lens(patch, cert).await)
}

async fn check_edit(
    State(state): State<Shared>,
    Json(req): Json<LensCheckEditRequest>,
) -> Json<Result<LensCheckEditReport, String>> {
    Json(state.check_edit(req).await)
}

async fn sync(State(state): State<Shared>) -> Json<Result<Option<String>, String>> {
    Json(
        state
            .write(|ws| ws.with_snapshot(|ws| ws.revision_id().map(Some)))
            .await,
    )
}

async fn range_diff(
    State(state): State<Shared>,
    Query(query): Query<ket_core::diff::DiffQuery>,
) -> Response {
    match state
        .write(move |ws| ws.with_snapshot(|ws| ws.range_diff(&query)))
        .await
    {
        Ok(diff) => Json(diff).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({"error":err}))).into_response(),
    }
}

async fn snapshot(State(state): State<Shared>) -> Json<Value> {
    let view = state.snapshot();
    let status = view.status_json();
    Json(json!({"status": &*status, "tracks": view.tracks, "upstream": state.events.upstream()}))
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
    match state.memory_attribution().await {
        Ok(report) => {
            if wants_prom {
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    report.render_prometheus(),
                )
                    .into_response()
            } else {
                Json(json!({
                    "ok": true,
                    "memoryAttribution": report,
                }))
                .into_response()
            }
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

async fn events(State(state): State<Shared>, headers: HeaderMap, uri: Uri) -> impl IntoResponse {
    let last_event_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
    let since_query = extract_since_query_param(uri.query());
    let cursor = parse_sse_cursor(last_event_id, since_query);
    let frontier = state.snapshot().frontier.clone();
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
    Sse::new(updates).keep_alive(KeepAlive::default())
}

fn router(state: Shared, access: Arc<Access>) -> Router {
    let activity = access.activity.clone();
    Router::new()
        .route("/api/daemon/ping", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/api/daemon/stop",
            post(move || async move {
                activity.lock().unwrap().shutdown = true;
                StatusCode::NO_CONTENT
            }),
        )
        .merge(super::mcp::routes())
        .merge(super::ui::routes())
        .route("/rpc", post(rpc))
        .route("/api/lens/land", post(land))
        .route("/api/lens/check-edit", post(check_edit))
        .route("/api/lens/sync", post(sync))
        .route("/api/diff", get(range_diff))
        .route("/api/snapshot", get(snapshot))
        .route("/api/metrics", get(metrics))
        .route("/events", get(events))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(access, authorize))
        .with_state(state)
}

async fn refresh_external_commits(state: Shared) {
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if let Err(err) = state.poll_external_refresh().await {
            eprintln!("Daemon refresh failed: {err}");
        }
    }
}

/// Loopback HTTP daemon with per-workspace discovery and authenticated live updates.
pub struct KetHttpDaemon {
    pub addr: String,
    token: String,
    activity: Arc<Mutex<Activity>>,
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
    pub fn start(workspace: Arc<Mutex<KetWorkspaceServer>>, port: u16) -> Result<Self, String> {
        Self::start_with_auth(workspace, port, None)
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
        let root = workspace
            .lock()
            .unwrap_or_else(|poisoned| {
                let guard = poisoned.into_inner();
                guard.invalidate_disk_revision();
                workspace.clear_poison();
                guard
            })
            .store_root
            .clone();
        let state = Arc::new(Dispatcher::new(workspace, event_replay_capacity)?);
        let activity = Arc::new(Mutex::new(Activity {
            active: 0,
            last: Instant::now(),
            shutdown: false,
        }));
        let events = state.events.clone();
        let app = router(
            state.clone(),
            Arc::new(Access {
                activity: activity.clone(),
                host,
                port: local_addr.port(),
                bearer: format!("Bearer {token}"),
            }),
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
        let handle = thread::Builder::new()
            .name("ket-http".into())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::spawn(refresh_external_commits(state));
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
            events,
            activity,
            stop: Some(stop),
            handle: Some(handle),
        })
    }

    pub fn should_stop(&self, timeout: Duration) -> bool {
        let activity = self.activity.lock().unwrap();
        activity.shutdown
            || (!timeout.is_zero() && activity.active == 0 && activity.last.elapsed() >= timeout)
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
