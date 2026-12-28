//! Stateful MCP Streamable HTTP. A session owns one resumable broadcast cursor
//! and an independent set of resource subscriptions, never an actor key.
use super::descriptor::random_token;
use super::resources::{self, Subscriptions};
use super::state::{Dispatcher, Update};
use super::VERSIONS;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive};
use axum::response::{IntoResponse, Response, Sse};
use axum::routing::post;
use axum::{Extension, Json, Router};
use futures_util::stream;
use serde_json::Value;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};

const SESSION_ID: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";

struct Session {
    version: String,
    subscriptions: Mutex<Subscriptions>,
    receiver: Arc<AsyncMutex<broadcast::Receiver<Update>>>,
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
        let session = Session {
            version: version.into(),
            subscriptions: Mutex::default(),
            receiver: Arc::new(AsyncMutex::new(dispatcher.events.subscribe_live())),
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
    let method = req["method"].as_str().unwrap_or_default();
    let mut session_header = HeaderMap::new();
    let response = if method == "initialize" {
        if req.get("id").is_none() || headers.contains_key(SESSION_ID) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let rpc = state
            .rpc(req)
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
        rpc
    } else {
        let session = sessions.get(&headers, false)?;
        if req.get("id").is_none() || req.get("result").is_some() || req.get("error").is_some() {
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        if method.starts_with("resources/") {
            resources::rpc(
                &state.snapshot(),
                &req,
                &mut session
                    .subscriptions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        } else {
            state
                .rpc(req)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        }
    };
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

async fn terminate(
    Extension(sessions): Extension<Arc<Sessions>>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    sessions.get(&headers, true)?.closed.notify_one();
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
                        let mut message = Event::default().data(resources::updated(&uri).to_string());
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
