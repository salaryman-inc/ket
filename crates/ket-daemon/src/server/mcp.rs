//! Stateful MCP Streamable HTTP. A session owns one resumable broadcast cursor
//! and an independent set of resource subscriptions, never an actor key.
use super::descriptor::random_token;
use super::freshness::{
    attach_frontier_notice, format_frontier_notice, had_concurrent_external_drift_during_call,
    is_prepare_only_tool_call, response_allows_notice, SessionWatermark,
};
use super::resources::{self, Subscriptions};
use super::state::{Dispatcher, Snapshot, Update};
use super::VERSIONS;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive};
use axum::response::{IntoResponse, Response, Sse};
use axum::routing::post;
use axum::{Extension, Json, Router};
use futures_util::stream;
use ket_core::{PhaseTimings, PHASE_TIMINGS_HEADER};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};

const SESSION_ID: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";

struct Session {
    version: String,
    subscriptions: Mutex<Subscriptions>,
    receiver: Arc<AsyncMutex<broadcast::Receiver<Update>>>,
    watermark: Mutex<SessionWatermark>,
    owned_patches: Mutex<BTreeSet<String>>,
    closed: Notify,
}

#[derive(Default)]
struct Sessions(Mutex<HashMap<String, (Instant, Arc<Session>)>>);

impl Sessions {
    fn start(&self, dispatcher: &Dispatcher, version: &str) -> Result<String, StatusCode> {
        let id = random_token().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut sessions = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, (last, session)| {
            Arc::strong_count(session) > 1 || last.elapsed() < Duration::from_mins(30)
        });
        if sessions.len() >= 256 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let initial_watermark = dispatcher.snapshot().watermark();
        let session = Session {
            version: version.into(),
            subscriptions: Mutex::default(),
            receiver: Arc::new(AsyncMutex::new(dispatcher.events.subscribe_live())),
            watermark: Mutex::new(initial_watermark),
            owned_patches: Mutex::default(),
            closed: Notify::new(),
        };
        sessions.insert(id.clone(), (Instant::now(), Arc::new(session)));
        Ok(id)
    }

    fn get(&self, headers: &HeaderMap, remove: bool) -> Result<Arc<Session>, StatusCode> {
        let id = headers
            .get(SESSION_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let mut sessions = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (last, session) = sessions.get_mut(id).ok_or(StatusCode::NOT_FOUND)?;
        if headers
            .get(VERSION)
            .is_some_and(|v| v != session.version.as_str())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        *last = Instant::now();
        let session = session.clone();
        if remove {
            sessions.remove(id);
        }
        Ok(session)
    }
}

pub(super) fn routes() -> Router<Arc<Dispatcher>> {
    Router::new()
        .route("/mcp", post(request).get(events).delete(terminate))
        .layer(Extension(Arc::new(Sessions::default())))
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
        let (rpc, t) = state
            .rpc_timed(req)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let id = sessions.start(
            &state,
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
        if req.get("id").is_none() || req.get("result").is_some() || req.get("error").is_some() {
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        if method.starts_with("resources/") {
            let ser_start = Instant::now();
            let resp = resources::rpc(
                &state.snapshot(),
                &req,
                &mut session
                    .subscriptions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            let mut t = PhaseTimings::default();
            t.serialization_us += PhaseTimings::elapsed_us(ser_start);
            (resp, t)
        } else if method == "tools/call" {
            let prepare_only = is_prepare_only_tool_call(&req);
            if !prepare_only && state.snapshot().disk_changed() {
                let _ = state.poll_external_refresh().await;
            }
            let pre_snapshot = state.snapshot();
            let pre_watermark = pre_snapshot.watermark();
            let tool_name = req["params"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let req_args = req["params"]["arguments"].clone();
            let (mut rpc_resp, t) = state
                .rpc_timed(req)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if !prepare_only && response_allows_notice(&rpc_resp) {
                let post_snapshot = state.snapshot();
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
                    *guard = post_watermark.clone();
                    previous
                };
                let policy_opt = match resolve_caller_policy(&post_snapshot, &req_args) {
                    CallerReadPolicy::Anonymous => Some(None),
                    CallerReadPolicy::Policy(policy) => Some(Some(policy)),
                    CallerReadPolicy::Denied => None,
                };
                if let Some(policy_opt) = policy_opt {
                    let notice = if pre_watermark != last_observed {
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
                    ) {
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

enum CallerReadPolicy {
    Anonymous,
    Policy(ket_crypto::CapabilityPolicy),
    Denied,
}

fn resolve_caller_policy(snapshot: &Snapshot, args: &Value) -> CallerReadPolicy {
    let Some(actor_id) = args["actorId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return CallerReadPolicy::Anonymous;
    };
    snapshot
        .resolve_actor_policy(actor_id, &args["cert"])
        .map_or(CallerReadPolicy::Denied, |(_, policy)| {
            CallerReadPolicy::Policy(policy)
        })
}

async fn terminate(
    State(state): State<Arc<Dispatcher>>,
    Extension(sessions): Extension<Arc<Sessions>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    let session = sessions.get(&headers, true)?;
    session.closed.notify_one();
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

async fn events(
    Extension(sessions): Extension<Arc<Sessions>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let session = sessions.get(&headers, false)?;
    let rx = session
        .receiver
        .clone()
        .try_lock_owned()
        .map_err(|_| StatusCode::CONFLICT)?;
    let updates = stream::unfold(
        (rx, session, Vec::<(Option<u64>, String)>::new()),
        |(mut rx, session, mut pending)| async move {
            loop {
                if let Some((seq, uri)) = pending.pop() {
                    if session
                        .subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&uri)
                    {
                        let mut message =
                            Event::default().data(resources::updated(&uri).to_string());
                        if let Some(seq) = seq {
                            message = message.id(seq.to_string());
                        }
                        return Some((Ok::<_, Infallible>(message), (rx, session, pending)));
                    }
                    continue;
                }
                let (seq, event) = tokio::select! {
                    () = session.closed.notified() => return None,
                    received = rx.recv() => match received {
                        Ok(ket_event) => (Some(ket_event.seq), ket_event.event_type),
                        Err(broadcast::error::RecvError::Lagged(_)) => (None, ket_core::event_types::STREAM_RESET.to_string()),
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                };
                pending.extend(
                    session
                        .subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .iter()
                        .filter(|uri| resources::affected(uri, &event))
                        .map(|uri| (seq, uri.clone())),
                );
            }
        },
    );
    Ok(Sse::new(updates)
        .keep_alive(KeepAlive::default())
        .into_response())
}
