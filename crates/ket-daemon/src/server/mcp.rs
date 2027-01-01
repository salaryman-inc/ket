//! Stateful MCP Streamable HTTP. A session owns one resumable broadcast cursor
//! and an independent set of resource subscriptions, never an actor key.
use super::descriptor::random_token;
use super::freshness::{
    attach_frontier_notice, format_frontier_notice, had_concurrent_external_drift_during_call,
    is_prepare_only_tool_call, response_allows_notice, SessionWatermark,
};
use super::lifecycle::LifecycleClock;
use super::resources::{self, Subscriptions, UpdateMeta};
use super::state::{Dispatcher, EventRecord, Snapshot};
use super::VERSIONS;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive};
use axum::response::{IntoResponse, Response, Sse};
use axum::routing::post;
use axum::{Extension, Json, Router};
use futures_util::stream;
use ket_core::{event_types, parse_sse_cursor, PhaseTimings, SseCursor, PHASE_TIMINGS_HEADER};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex, Notify, Semaphore};

const SESSION_ID: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";
const MAX_COALESCE_BATCH: usize = 64;
const DEFAULT_MAX_CONCURRENT_PER_SESSION: usize = 16;
const SERVER_NOTIFICATION_CAPACITY: usize = 64;

fn configured_max_concurrent_per_session() -> usize {
    std::env::var("KET_MCP_MAX_CONCURRENT_PER_SESSION")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_CONCURRENT_PER_SESSION)
        .clamp(1, 128)
}

pub(super) struct CancelHandle {
    cancelled: Arc<AtomicBool>,
    notify: Notify,
}

impl Default for CancelHandle {
    fn default() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Notify::new(),
        }
    }
}

impl CancelHandle {
    pub(super) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(super) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub(super) async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.notify.notified().await;
    }
}

struct InFlightGuard {
    session: Arc<Session>,
    request_key: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.session
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.request_key);
    }
}

pub(super) fn canonical_request_id(id: &Value) -> Option<String> {
    if id.is_string() || id.is_number() {
        serde_json::to_string(id).ok()
    } else {
        None
    }
}

pub(super) fn progress_notification(
    token: &Value,
    progress: u64,
    total: u64,
    message: &str,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {
            "progressToken": token,
            "progress": progress,
            "total": total,
            "message": message,
        }
    })
}

struct Session {
    version: String,
    subscriptions: Mutex<Subscriptions>,
    stream_guard: Arc<AsyncMutex<()>>,
    last_sse_disconnect: Mutex<Option<Duration>>,
    last_delivered_seq: Mutex<u64>,
    server_notifications_tx: mpsc::Sender<Value>,
    server_notifications_rx: Arc<AsyncMutex<mpsc::Receiver<Value>>>,
    watermark: Mutex<SessionWatermark>,
    owned_patches: Mutex<BTreeSet<String>>,
    in_flight_permits: Arc<Semaphore>,
    in_flight: Mutex<HashMap<String, Arc<CancelHandle>>>,
    closed_flag: AtomicBool,
    closed: Notify,
}

struct SseDisconnectGuard {
    session: Arc<Session>,
    clock: Arc<dyn LifecycleClock>,
    _stream_guard: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for SseDisconnectGuard {
    fn drop(&mut self) {
        if !self.session.is_closed() {
            *self
                .session
                .last_sse_disconnect
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(self.clock.now_monotonic());
        }
    }
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::SeqCst)
    }

    fn emit_notification(&self, payload: Value) {
        if !self.is_closed() {
            let _ = self.server_notifications_tx.try_send(payload);
        }
    }

    fn is_protected(&self, now: Duration, grace: Duration) -> bool {
        if self.is_closed() {
            return false;
        }
        if !self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
        {
            return true;
        }
        if !self
            .subscriptions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
        {
            return true;
        }
        if !self
            .owned_patches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
        {
            return true;
        }
        if self.stream_guard.try_lock().is_err() {
            return true;
        }
        if !grace.is_zero() {
            let disconnected = *self
                .last_sse_disconnect
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(disconnected_at) = disconnected {
                if now.saturating_sub(disconnected_at) < grace {
                    return true;
                }
            }
        }
        false
    }
}

pub(super) struct Sessions {
    clock: Arc<dyn LifecycleClock>,
    inner: Mutex<HashMap<String, (Duration, Arc<Session>)>>,
}

impl Sessions {
    pub(super) fn new(clock: Arc<dyn LifecycleClock>) -> Self {
        Self {
            clock,
            inner: Mutex::default(),
        }
    }

    pub(super) fn protected_session_count(&self, now: Duration, grace: Duration) -> usize {
        let mut sessions = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, (last, session)| {
            Arc::strong_count(session) > 1
                || now.saturating_sub(*last) < Duration::from_mins(30)
        });
        sessions
            .values()
            .filter(|(_, session)| session.is_protected(now, grace))
            .count()
    }

    fn start(
        &self,
        snapshot: &Snapshot,
        latest_seq: u64,
        version: &str,
    ) -> Result<String, StatusCode> {
        let id = random_token().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = self.clock.now_monotonic();
        let mut sessions = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, (last, session)| {
            Arc::strong_count(session) > 1 || now.saturating_sub(*last) < Duration::from_mins(30)
        });
        if sessions.len() >= 256 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let initial_watermark = snapshot.watermark();
        let (notif_tx, notif_rx) = mpsc::channel(SERVER_NOTIFICATION_CAPACITY);
        let session = Session {
            version: version.into(),
            subscriptions: Mutex::default(),
            stream_guard: Arc::new(AsyncMutex::new(())),
            last_sse_disconnect: Mutex::new(None),
            last_delivered_seq: Mutex::new(latest_seq),
            server_notifications_tx: notif_tx,
            server_notifications_rx: Arc::new(AsyncMutex::new(notif_rx)),
            watermark: Mutex::new(initial_watermark),
            owned_patches: Mutex::default(),
            in_flight_permits: Arc::new(Semaphore::new(configured_max_concurrent_per_session())),
            in_flight: Mutex::default(),
            closed_flag: AtomicBool::new(false),
            closed: Notify::new(),
        };
        sessions.insert(id.clone(), (now, Arc::new(session)));
        Ok(id)
    }

    fn get(&self, headers: &HeaderMap, remove: bool) -> Result<Arc<Session>, StatusCode> {
        let id = headers
            .get(SESSION_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let now = self.clock.now_monotonic();
        let mut sessions = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (last, session) = sessions.get_mut(id).ok_or(StatusCode::NOT_FOUND)?;
        if headers
            .get(VERSION)
            .is_some_and(|v| v != session.version.as_str())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        *last = now;
        let session = session.clone();
        if remove {
            sessions.remove(id);
        }
        Ok(session)
    }
}

pub(super) fn routes(sessions: Arc<Sessions>) -> Router<Arc<Dispatcher>> {
    Router::new()
        .route("/mcp", post(request).get(events).delete(terminate))
        .layer(Extension(sessions))
}

static BENCH_TIMINGS_FLAG: AtomicBool = AtomicBool::new(false);

/// Enable or disable emission of the opt-in `x-ket-phase-timings` HTTP header.
pub(super) fn set_bench_timings_enabled(enabled: bool) {
    BENCH_TIMINGS_FLAG.store(enabled, Ordering::Relaxed);
}

fn bench_timings_enabled() -> bool {
    BENCH_TIMINGS_FLAG.load(Ordering::Relaxed)
        || std::env::var_os("KET_BENCH_TIMINGS").is_some_and(|v| v == "1")
}

async fn execute_session_request(
    state: Arc<Dispatcher>,
    session: Arc<Session>,
    req: Value,
    cancel: Arc<CancelHandle>,
    progress_token: Option<Value>,
) -> Result<(Value, PhaseTimings), StatusCode> {
    let method = req["method"].as_str().unwrap_or_default().to_owned();
    let prepare_only = is_prepare_only_tool_call(&req);
    if let Some(ref token) = progress_token {
        if !prepare_only && !cancel.is_cancelled() {
            session.emit_notification(progress_notification(token, 0, 1, "started"));
        }
    }
    let result = if method.starts_with("resources/") {
        let initial_snap = state
            .ensure_snapshot()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if initial_snap.disk_changed() {
            let _ = state.poll_external_refresh().await;
        }
        if cancel.is_cancelled() || session.is_closed() {
            return Ok((
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "error": { "code": -32800, "message": "Request cancelled" }
                }),
                PhaseTimings::default(),
            ));
        }
        let snap = state
            .ensure_snapshot()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let before_io = snap.graph.read_telemetry();
        let ser_start = Instant::now();
        let resp = resources::rpc(
            &snap,
            Some(&state.events),
            &req,
            &mut session
                .subscriptions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut t = PhaseTimings::default();
        t.serialization_us += PhaseTimings::elapsed_us(ser_start);
        t.node_io
            .add_assign(&snap.graph.read_telemetry().delta_since(&before_io));
        (resp, t)
    } else if method == "tools/call" {
        let initial_snap = state
            .ensure_snapshot()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !prepare_only && initial_snap.disk_changed() {
            let _ = state.poll_external_refresh().await;
        }
        if cancel.is_cancelled() || session.is_closed() {
            return Ok((
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "error": { "code": -32800, "message": "Request cancelled" }
                }),
                PhaseTimings::default(),
            ));
        }
        let pre_snapshot = state
            .ensure_snapshot()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let pre_watermark = pre_snapshot.watermark();
        let tool_name = req["params"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut req_args = req["params"]["arguments"].clone();
        if !prepare_only && !req_args["clientSignature"].is_null() {
            pre_snapshot.capture_notice_certificate(&mut req_args);
        }
        let (mut rpc_resp, t) = state
            .rpc_timed_cancellable(req, Some(cancel.flag()))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if !prepare_only
            && !cancel.is_cancelled()
            && !session.is_closed()
            && response_allows_notice(&rpc_resp)
        {
            let post_snapshot = state
                .ensure_snapshot()
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if matches!(tool_name.as_str(), "ket_land" | "ket_edit") {
                if let Some(result) = rpc_resp
                    .pointer("/result/content/0/text")
                    .and_then(Value::as_str)
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .filter(|r| r["status"] == "superposition" && r["canSelfResolve"] == true)
                {
                    if let Some(id) = result["patchId"].as_str() {
                        let mut owned = session
                            .owned_patches
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        owned.retain(|pid| {
                            post_snapshot
                                .active_superpositions
                                .iter()
                                .any(|s| s.variants.iter().any(|v| &v.patch_id == pid))
                        });
                        owned.insert(id.to_owned());
                    }
                }
            }
            let post_watermark = post_snapshot.watermark();
            let last_observed = {
                let mut guard = session
                    .watermark
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let previous = guard.clone();
                guard.advance_to(&post_watermark);
                previous
            };
            let policy_opt = match resolve_caller_policy(&post_snapshot, &req_args) {
                CallerReadPolicy::Anonymous => Some(None),
                CallerReadPolicy::Policy(policy) => Some(Some(policy)),
                CallerReadPolicy::Denied => None,
            };
            if let Some(policy_opt) = policy_opt {
                let notice = if pre_watermark != last_observed
                    && pre_watermark.is_at_least(&last_observed)
                {
                    format_frontier_notice(
                        &last_observed,
                        &pre_watermark,
                        &pre_snapshot.graph,
                        &pre_snapshot.active_superpositions,
                        policy_opt.as_ref(),
                    )
                } else if had_concurrent_external_drift_during_call(
                    &tool_name,
                    &pre_watermark,
                    &post_watermark,
                ) && post_watermark.is_at_least(&last_observed)
                {
                    format_frontier_notice(
                        &last_observed,
                        &post_watermark,
                        &post_snapshot.graph,
                        &post_snapshot.active_superpositions,
                        policy_opt.as_ref(),
                    )
                } else {
                    None
                };
                if let Some(notice) = notice {
                    attach_frontier_notice(&mut rpc_resp, &notice);
                }
            }
        }
        (rpc_resp, t)
    } else {
        state
            .rpc_timed(req)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    };
    if let Some(ref token) = progress_token {
        if !prepare_only && !cancel.is_cancelled() && !session.is_closed() {
            session.emit_notification(progress_notification(token, 1, 1, "completed"));
        }
    }
    Ok(result)
}

async fn request(
    State(state): State<Arc<Dispatcher>>,
    Extension(sessions): Extension<Arc<Sessions>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Result<Response, StatusCode> {
    if req["jsonrpc"] != "2.0"
        || headers
            .get(VERSION)
            .is_some_and(|v| !VERSIONS.iter().any(|known| v == *known))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let emit_timings = bench_timings_enabled();
    let method = req["method"].as_str().unwrap_or_default();
    let mut session_header = HeaderMap::new();
    let (response, timings) = if method == "initialize" {
        if req.get("id").is_none() || headers.contains_key(SESSION_ID) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let snapshot = state
            .ensure_snapshot()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let (rpc, t) = state
            .rpc_timed(req)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let (_, _, latest_seq) = state.events.cursor_window();
        let id = sessions.start(
            &snapshot,
            latest_seq,
            rpc["result"]["protocolVersion"]
                .as_str()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
        )?;
        session_header.insert(
            SESSION_ID,
            id.parse().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
        (rpc, t)
    } else {
        let session = sessions.get(&headers, false)?;
        if session.is_closed() {
            return Err(StatusCode::NOT_FOUND);
        }
        if req.get("id").is_none() || req.get("result").is_some() || req.get("error").is_some() {
            if method == "notifications/cancelled" {
                if let Some(target_key) = req
                    .pointer("/params/requestId")
                    .and_then(canonical_request_id)
                {
                    let handle = session
                        .in_flight
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&target_key)
                        .cloned();
                    if let Some(handle) = handle {
                        handle.cancel();
                    }
                }
            }
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        let Ok(_permit) = session.in_flight_permits.clone().try_acquire_owned() else {
            let overloaded = json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "error": {
                    "code": -32029,
                    "message": "Session concurrent request limit exceeded",
                    "data": {
                        "code": "overloaded",
                        "status": "backpressure",
                        "retryable": true,
                    }
                }
            });
            return Ok((StatusCode::TOO_MANY_REQUESTS, Json(overloaded)).into_response());
        };
        let req_id = req["id"].clone();
        let cancel = Arc::new(CancelHandle::default());
        let _in_flight_guard = canonical_request_id(&req_id).map(|request_key| {
            session
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(request_key.clone(), Arc::clone(&cancel));
            InFlightGuard {
                session: Arc::clone(&session),
                request_key,
            }
        });
        let progress_token = req
            .pointer("/params/_meta/progressToken")
            .filter(|v| v.is_string() || v.is_number())
            .cloned();
        let cancel_wait = Arc::clone(&cancel);
        let session_wait = Arc::clone(&session);
        tokio::select! {
            biased;
            () = session_wait.closed.notified() => {
                return Err(StatusCode::NOT_FOUND);
            }
            () = cancel_wait.notify.notified() => {
                (
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32800, "message": "Request cancelled" }
                    }),
                    PhaseTimings::default(),
                )
            }
            res = execute_session_request(state, session, req, cancel, progress_token) => {
                res?
            }
        }
    };
    if emit_timings {
        if let Ok(encoded) = serde_json::to_string(&timings) {
            if let Ok(header_val) = HeaderValue::from_str(&encoded) {
                session_header.insert(HeaderName::from_static(PHASE_TIMINGS_HEADER), header_val);
            }
        }
    }
    let accept = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if accept.contains("text/event-stream") && !accept.contains("application/json") {
        let one = stream::once(async move {
            Ok::<_, Infallible>(Event::default().data(response.to_string()))
        });
        return Ok((session_header, Sse::new(one)).into_response());
    }
    Ok((session_header, Json(response)).into_response())
}

pub(super) enum CallerReadPolicy {
    Anonymous,
    Policy(ket_crypto::CapabilityPolicy),
    Denied,
}

pub(super) fn resolve_caller_policy(snapshot: &Snapshot, args: &Value) -> CallerReadPolicy {
    let Some(actor_id) = args["actorId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return CallerReadPolicy::Anonymous;
    };
    snapshot
        .resolve_actor_policy_from_args(actor_id, args)
        .map_or(CallerReadPolicy::Denied, |(_, policy, _)| {
            CallerReadPolicy::Policy(policy)
        })
}

async fn terminate(
    State(state): State<Arc<Dispatcher>>,
    Extension(sessions): Extension<Arc<Sessions>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    let session = sessions.get(&headers, true)?;
    session.closed_flag.store(true, Ordering::SeqCst);
    let active_handles: Vec<Arc<CancelHandle>> = session
        .in_flight
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .values()
        .cloned()
        .collect();
    for handle in active_handles {
        handle.cancel();
    }
    session.closed.notify_waiters();
    let owned = session
        .owned_patches
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if !owned.is_empty() {
        state
            .write(move |ws| ws.escalate_closed_session(&owned))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn coalesce_records(
    records: &[EventRecord],
    subscriptions: &Subscriptions,
    snapshot: &Snapshot,
    stream_epoch: &str,
    pending: &mut VecDeque<(String, UpdateMeta)>,
) {
    let mut merged: BTreeMap<String, UpdateMeta> = BTreeMap::new();
    for record in records {
        let et = record.event.event_type.as_str();
        if et == event_types::STREAM_CONNECTED {
            continue;
        }
        let is_reset = et == event_types::STREAM_RESET;
        let is_stale_signal = is_reset
            || record.scope.history_rewritten
            || record.scope.access_changed
            || et == event_types::SECURITY_EXCISION
            || et == event_types::SECURITY_ACCESS_CHANGED
            || et.starts_with("crl.");
        let reason = if is_reset {
            record.event.payload["reason"]
                .as_str()
                .map(|r| match r {
                    "cursor_evicted" => "cursor_expired".to_owned(),
                    other => other.to_owned(),
                })
                .or_else(|| Some("stream_reset".to_owned()))
        } else if record.scope.history_rewritten || et == event_types::SECURITY_EXCISION {
            Some("history_excised".to_owned())
        } else if record.scope.access_changed || et == event_types::SECURITY_ACCESS_CHANGED {
            Some("access_changed".to_owned())
        } else {
            None
        };
        for uri in subscriptions {
            if !resources::affected_record(uri, record, snapshot) {
                continue;
            }
            let entry = merged.entry(uri.clone()).or_insert_with(|| UpdateMeta {
                seq: Some(record.event.seq),
                stream_epoch: Some(stream_epoch.to_owned()),
                coalesced_count: 0,
                stale: false,
                reset_required: false,
                reason: None,
            });
            entry.coalesced_count = entry.coalesced_count.saturating_add(1);
            entry.seq = Some(
                entry
                    .seq
                    .map_or(record.event.seq, |prev| prev.max(record.event.seq)),
            );
            if is_stale_signal {
                entry.stale = true;
                entry.reset_required = true;
                if let Some(ref r) = reason {
                    entry.reason = Some(r.clone());
                }
            }
        }
    }
    for (uri, meta) in merged {
        pending.push_back((uri, meta));
    }
}

async fn events(
    State(state): State<Arc<Dispatcher>>,
    Extension(sessions): Extension<Arc<Sessions>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let session = sessions.get(&headers, false)?;
    if session.is_closed() {
        return Err(StatusCode::NOT_FOUND);
    }
    let stream_guard = session
        .stream_guard
        .clone()
        .try_lock_owned()
        .map_err(|_| StatusCode::CONFLICT)?;
    *session
        .last_sse_disconnect
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let disconnect_guard = SseDisconnectGuard {
        session: Arc::clone(&session),
        clock: Arc::clone(&sessions.clock),
        _stream_guard: stream_guard,
    };
    let notif_rx = session
        .server_notifications_rx
        .clone()
        .try_lock_owned()
        .map_err(|_| StatusCode::CONFLICT)?;
    let last_event_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
    let resume_cursor = match parse_sse_cursor(last_event_id, None) {
        SseCursor::None => {
            let last_seen = *session
                .last_delivered_seq
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            SseCursor::Seq(last_seen)
        }
        other => other,
    };
    let snapshot = state
        .ensure_snapshot()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let sub = state
        .events
        .subscribe_with_cursor(resume_cursor, snapshot.frontier.clone());
    let stream_epoch = state.events.stream_epoch().to_owned();
    let mut initial_pending: VecDeque<(String, UpdateMeta)> = VecDeque::new();
    let initial_records: Vec<EventRecord> = sub.initial.into_iter().collect();
    if !initial_records.is_empty() {
        let subs = session
            .subscriptions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        coalesce_records(
            &initial_records,
            &subs,
            &snapshot,
            &stream_epoch,
            &mut initial_pending,
        );
    }
    let rx = sub.rx;
    let last_seq = sub.last_seq;

    let updates = stream::unfold(
        (
            disconnect_guard,
            rx,
            notif_rx,
            session,
            state,
            stream_epoch,
            last_seq,
            initial_pending,
        ),
        |(
            disconnect_guard,
            mut rx,
            mut notif_rx,
            session,
            state,
            stream_epoch,
            mut last_seq,
            mut pending,
        )| async move {
            loop {
                if session.is_closed() {
                    return None;
                }
                if let Some((uri, meta)) = pending.pop_front() {
                    let still_sub = session
                        .subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&uri);
                    if still_sub {
                        if let Some(seq) = meta.seq {
                            let mut guard = session
                                .last_delivered_seq
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if seq > *guard {
                                *guard = seq;
                            }
                        }
                        let mut message = Event::default()
                            .data(resources::updated_with_meta(&uri, &meta).to_string());
                        if let Some(seq) = meta.seq {
                            message = message.id(seq.to_string());
                        }
                        return Some((
                            Ok::<_, Infallible>(message),
                            (
                                disconnect_guard,
                                rx,
                                notif_rx,
                                session,
                                state,
                                stream_epoch,
                                last_seq,
                                pending,
                            ),
                        ));
                    }
                    continue;
                }
                let mut batch: Vec<EventRecord> = Vec::new();
                let mut lagged = false;
                tokio::select! {
                    () = session.closed.notified() => return None,
                    maybe_notif = notif_rx.recv() => {
                        if let Some(notif) = maybe_notif {
                            let message = Event::default().data(notif.to_string());
                            return Some((
                                Ok::<_, Infallible>(message),
                                (
                                    disconnect_guard,
                                    rx,
                                    notif_rx,
                                    session,
                                    state,
                                    stream_epoch,
                                    last_seq,
                                    pending,
                                ),
                            ));
                        }
                    }
                    received = rx.recv() => match received {
                        Ok(record) => {
                            if record.event.seq > last_seq {
                                last_seq = record.event.seq;
                                batch.push(record);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            lagged = true;
                        }
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
                if !lagged {
                    while batch.len() < MAX_COALESCE_BATCH {
                        match rx.try_recv() {
                            Ok(record) => {
                                if record.event.seq > last_seq {
                                    last_seq = record.event.seq;
                                    batch.push(record);
                                }
                            }
                            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                                lagged = true;
                                break;
                            }
                            Err(
                                broadcast::error::TryRecvError::Empty
                                | broadcast::error::TryRecvError::Closed,
                            ) => break,
                        }
                    }
                }
                if lagged {
                    let (recovered, next_last) = state.events.recover_after_lag(last_seq);
                    last_seq = next_last;
                    batch.extend(recovered);
                }
                if !batch.is_empty() {
                    let Ok(snapshot) = state.ensure_snapshot().await else {
                        return None;
                    };
                    let subs = session
                        .subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    coalesce_records(&batch, &subs, &snapshot, &stream_epoch, &mut pending);
                }
            }
        },
    );
    Ok(Sse::new(updates)
        .keep_alive(KeepAlive::default())
        .into_response())
}
