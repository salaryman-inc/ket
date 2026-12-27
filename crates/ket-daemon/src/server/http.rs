use super::descriptor::{random_token, Registration};
use super::state::Dispatcher;
use crate::workspace::InboundCallbackError;
use crate::KetWorkspaceServer;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{
    sse::{Event, KeepAlive},
    IntoResponse, Response, Sse,
};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream;
use hmac::{Hmac, Mac};
use ket_core::CausalPatch;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, oneshot};

struct Access {
    host: String,
    port: u16,
    bearer: String,
    webhook: Option<String>,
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
        raw.strip_prefix("http://")
            .is_some_and(|authority| {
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
    if headers
        .get_all(header::ORIGIN)
        .iter()
        .any(|v| v.to_str().is_err_and(|_| true) || v.to_str().is_ok_and(|o| !access.is_allowed_origin(o, host_val)))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let path = req.uri().path();
    let is_webhook = req.method() == Method::POST && path == "/api/preview/deployment";
    let is_ui_asset = is_public_ui_asset(req.method(), path);
    if !is_webhook && !is_ui_asset {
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
    let mut response = next.run(req).await;
    let res_headers = response.headers_mut();
    res_headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    res_headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    response
}

async fn webhook(
    State(state): State<Shared>,
    axum::Extension(access): axum::Extension<Arc<Access>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = access.webhook.as_ref() else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Some(signature) = headers
        .get("x-hub-signature-256")
        .or_else(|| headers.get("x-ket-signature"))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("sha256="))
        .and_then(|s| hex::decode(s).ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    mac.update(&body);
    if mac.verify_slice(&signature).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let body_sha256 = hex::encode(Sha256::digest(&body));
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match state
        .write(move |ws| {
            Ok(ws.apply_inbound_deployment_callback(&payload, &body_sha256, now_unix))
        })
        .await
    {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(InboundCallbackError::BadRequest(msg))) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "status": "stale_or_invalid", "error": msg})),
        )
            .into_response(),
        Ok(Err(InboundCallbackError::NotFound(msg))) => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "status": "not_found", "error": msg})),
        )
            .into_response(),
        Ok(Err(InboundCallbackError::Conflict { status, message })) => (
            StatusCode::CONFLICT,
            Json(json!({"ok": false, "status": status, "error": message})),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": err})),
        )
            .into_response(),
    }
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

async fn land(
    State(state): State<Shared>,
    Json(patch): Json<CausalPatch>,
) -> Json<Result<Option<String>, String>> {
    Json(state.land_lens(patch).await)
}

async fn sync(State(state): State<Shared>) -> Json<Result<Option<String>, String>> {
    Json(
        state
            .write(|ws| ws.with_snapshot(|ws| ws.revision_id().map(Some)))
            .await,
    )
}

async fn snapshot(State(state): State<Shared>) -> Json<Value> {
    let view = state.snapshot();
    Json(json!({"status":view.status,"envs":view.envs}))
}

async fn events(State(state): State<Shared>) -> impl IntoResponse {
    let rx = state.events.subscribe();
    let initial = json!({"frontier":state.snapshot().frontier}).to_string();
    let updates = stream::unfold((rx, Some(initial)), |(mut rx, first)| async move {
        let (name, data) = if let Some(initial) = first {
            ("connected", initial)
        } else {
            match rx.recv().await {
                Ok(update) => update,
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    ("reset", json!({"skipped":skipped}).to_string())
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        };
        Some((
            Ok::<_, Infallible>(Event::default().event(name).data(data)),
            (rx, None),
        ))
    });
    Sse::new(updates).keep_alive(KeepAlive::default())
}

fn router(state: Shared, access: Arc<Access>) -> Router {
    Router::new()
        .merge(super::mcp::routes())
        .merge(super::ui::routes())
        .route("/rpc", post(rpc))
        .route("/api/preview/deployment", post(webhook))
        .route("/api/lens/land", post(land))
        .route("/api/lens/sync", post(sync))
        .route("/api/snapshot", get(snapshot))
        .route("/events", get(events))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(axum::Extension(access.clone()))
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
        Self::start_with_auth(workspace, port, None, None)
    }
    pub fn start_with_auth(
        workspace: Arc<Mutex<KetWorkspaceServer>>,
        port: u16,
        token: Option<String>,
        webhook: Option<String>,
    ) -> Result<Self, String> {
        let token = token.map_or_else(random_token, Ok)?;
        if token.is_empty()
            || !token.bytes().all(|b| b.is_ascii_graphic())
            || webhook.as_ref().is_some_and(|s| s.trim().is_empty())
        {
            return Err("Expected a nonempty ASCII bearer token without spaces and a nonblank webhook secret if configured".into());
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
        let state = Arc::new(Dispatcher::new(workspace)?);
        let app = router(
            state.clone(),
            Arc::new(Access {
                host,
                port: local_addr.port(),
                bearer: format!("Bearer {token}"),
                webhook,
            }),
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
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
            stop: Some(stop),
            handle: Some(handle),
        })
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
