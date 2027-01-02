//! Zero-HTTP foreground stdio MCP session engine backed by the shared workspace [`Dispatcher`].

use super::descriptor::random_token;
use super::drafts::{self, McpDraftStatus};
use super::freshness::{
    attach_frontier_notice, format_frontier_notice, had_concurrent_external_drift_during_call,
    is_prepare_only_tool_call, response_allows_notice, SessionWatermark,
};
use super::mcp::{
    canonical_request_id, coalesce_records, progress_notification, resolve_caller_policy,
    CallerReadPolicy, CancelHandle,
};
use super::resources::{self, Subscriptions, UpdateMeta};
use super::state::{Dispatcher, EventRecord};
use crate::workspace::KetWorkspaceServer;
use crate::HostedWorkspaceEngine;
use ket_core::PhaseTimings;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

const WATCHER_POLL_INTERVAL: Duration = Duration::from_millis(150);
const EXTERNAL_CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(20);
const MAX_WATCHER_BATCH: usize = 64;

type NotificationSink = Arc<dyn Fn(Value) + Send + Sync>;

struct ActiveGuard {
    in_flight: Arc<Mutex<HashMap<String, Arc<CancelHandle>>>>,
    key: String,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

fn cancelled_error_response(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32800, "message": "Request cancelled" }
    })
}

fn parse_tool_payload(resp: &Value) -> Option<Value> {
    resp.pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
}

fn response_is_cancelled(resp: &Value) -> bool {
    resp.pointer("/error/code").and_then(Value::as_i64) == Some(-32800)
}

fn extract_failure_reason(resp: &Value) -> String {
    if let Some(msg) = resp.pointer("/error/message").and_then(Value::as_str) {
        return msg.to_owned();
    }
    if let Some(payload) = parse_tool_payload(resp) {
        for field in ["reason", "summary", "error", "message", "status"] {
            if let Some(text) = payload
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return text.to_owned();
            }
        }
    }
    "Request did not land".to_owned()
}

fn extract_target_key(args: &Value) -> Option<String> {
    let mut parts = BTreeSet::new();
    for field in ["nodeId", "symbol", "file", "module"] {
        if let Some(v) = args
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.insert(format!("{field}:{v}"));
        }
    }
    if let Some(changes) = args.get("changes").and_then(Value::as_array) {
        for item in changes {
            for field in ["nodeId", "symbol", "file", "module"] {
                if let Some(v) = item
                    .get(field)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parts.insert(format!("{field}:{v}"));
                }
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.into_iter().collect::<Vec<_>>().join(","))
    }
}

/// Stateful, zero-HTTP foreground MCP session with warm session-local caches,
/// concurrent snapshot reads, cancellation, scoped subscriptions, and recoverable drafts.
pub struct ForegroundMcpSession {
    session_id: String,
    store_root: PathBuf,
    runtime: Arc<tokio::runtime::Runtime>,
    dispatcher: Arc<Dispatcher>,
    subscriptions: Arc<Mutex<Subscriptions>>,
    watermark: Arc<Mutex<SessionWatermark>>,
    saw_tool_call: AtomicBool,
    owned_patches: Arc<Mutex<BTreeSet<String>>>,
    in_flight: Arc<Mutex<HashMap<String, Arc<CancelHandle>>>>,
    closed: Arc<AtomicBool>,
    notification_sink: Arc<Mutex<Option<NotificationSink>>>,
    watcher_state: Arc<(Mutex<bool>, Condvar)>,
    watcher_thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for ForegroundMcpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForegroundMcpSession")
            .field("session_id", &self.session_id)
            .field("store_root", &self.store_root)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Drop for ForegroundMcpSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl ForegroundMcpSession {
    /// Open an in-process foreground MCP session in hosted mode without binding any HTTP or TCP
    /// listener.
    pub fn new(mut workspace: KetWorkspaceServer) -> Result<Self, String> {
        workspace.enter_hosted_mode();
        if workspace.has_caller_signing_keys() {
            return Err("Hosted foreground MCP session must not hold caller signing keys".into());
        }
        let store_root = workspace.store_root.clone();
        let initial_watermark = SessionWatermark::from_workspace(&workspace);
        let session_id = random_token().map_or_else(
            |_| format!("stdio-{}", std::process::id()),
            |tok| format!("stdio-{}", &tok[..16.min(tok.len())]),
        );
        let event_replay_capacity = std::env::var("KET_EVENT_REPLAY_CAPACITY")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&c| c > 0)
            .unwrap_or(ket_core::DEFAULT_EVENT_REPLAY_CAPACITY);
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_time()
                .thread_name("ket-stdio-rt")
                .build()
                .map_err(|e| format!("Failed to create foreground MCP runtime: {e}"))?,
        );
        let dispatcher = Arc::new(Dispatcher::new_foreground(
            Arc::new(Mutex::new(workspace)),
            event_replay_capacity,
        )?);
        let subscriptions = Arc::new(Mutex::new(Subscriptions::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let notification_sink: Arc<Mutex<Option<NotificationSink>>> = Arc::new(Mutex::new(None));
        let watcher_state = Arc::new((Mutex::new(false), Condvar::new()));

        let watcher_thread = Self::spawn_subscription_watcher(
            Arc::clone(&runtime),
            Arc::clone(&dispatcher),
            Arc::clone(&subscriptions),
            Arc::clone(&closed),
            Arc::clone(&notification_sink),
            Arc::clone(&watcher_state),
        )?;

        Ok(Self {
            session_id,
            store_root,
            runtime,
            dispatcher,
            subscriptions,
            watermark: Arc::new(Mutex::new(initial_watermark)),
            saw_tool_call: AtomicBool::new(false),
            owned_patches: Arc::new(Mutex::new(BTreeSet::new())),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            closed,
            notification_sink,
            watcher_state,
            watcher_thread: Mutex::new(Some(watcher_thread)),
        })
    }

    /// Open an in-process foreground MCP session from a [`HostedWorkspaceEngine`].
    pub fn new_hosted(engine: HostedWorkspaceEngine) -> Result<Self, String> {
        Self::new(engine.into_workspace())
    }

    /// Install a callback receiving server-initiated JSON-RPC notifications
    /// (`notifications/progress` and `notifications/resources/updated`).
    pub fn set_notification_sink(&self, sink: impl Fn(Value) + Send + Sync + 'static) {
        *self
            .notification_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(sink));
    }

    /// Return this foreground session's identifier.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Return the workspace store root associated with this session.
    pub fn store_root(&self) -> &Path {
        &self.store_root
    }

    /// Return whether this session has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn emit_notification(&self, payload: Value) {
        if self.is_closed() {
            return;
        }
        let sink = self
            .notification_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = sink {
            cb(payload);
        }
    }

    fn spawn_subscription_watcher(
        runtime: Arc<tokio::runtime::Runtime>,
        dispatcher: Arc<Dispatcher>,
        subscriptions: Arc<Mutex<Subscriptions>>,
        closed: Arc<AtomicBool>,
        notification_sink: Arc<Mutex<Option<NotificationSink>>>,
        watcher_state: Arc<(Mutex<bool>, Condvar)>,
    ) -> Result<JoinHandle<()>, String> {
        thread::Builder::new()
            .name("ket-stdio-watch".into())
            .spawn(move || {
                let mut rx = dispatcher.events.subscribe_live();
                let (stream_epoch, _, mut last_seq) = dispatcher.events.cursor_window();
                let mut pending: VecDeque<(String, UpdateMeta)> = VecDeque::new();
                loop {
                    if closed.load(Ordering::SeqCst) {
                        return;
                    }
                    let has_subs = !subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_empty();
                    if !has_subs {
                        let (lock, cvar) = &*watcher_state;
                        let mut guard = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        while !*guard
                            && !closed.load(Ordering::SeqCst)
                            && subscriptions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_empty()
                        {
                            guard = cvar
                                .wait(guard)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        if *guard || closed.load(Ordering::SeqCst) {
                            return;
                        }
                        let (_, _, latest) = dispatcher.events.cursor_window();
                        last_seq = latest;
                        while rx.try_recv().is_ok() {}
                        continue;
                    }

                    let refresh_ok = runtime.block_on(async {
                        if let Ok(snap) = dispatcher.ensure_snapshot().await {
                            if snap.disk_changed() {
                                let _ = dispatcher.poll_external_refresh().await;
                            }
                            return dispatcher.ensure_snapshot().await.ok();
                        }
                        None
                    });

                    let mut batch: Vec<EventRecord> = Vec::new();
                    let mut lagged = false;
                    while batch.len() < MAX_WATCHER_BATCH {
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
                    if lagged {
                        let (recovered, next_last) = dispatcher.events.recover_after_lag(last_seq);
                        last_seq = next_last;
                        batch.extend(recovered);
                    }
                    if !batch.is_empty() {
                        if let Some(snapshot) = refresh_ok {
                            let subs = subscriptions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone();
                            coalesce_records(
                                &batch,
                                &subs,
                                &snapshot,
                                &stream_epoch,
                                &mut pending,
                            );
                        }
                    }
                    while let Some((uri, meta)) = pending.pop_front() {
                        if closed.load(Ordering::SeqCst) {
                            return;
                        }
                        let still_sub = subscriptions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .contains(&uri);
                        if still_sub {
                            let sink = notification_sink
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone();
                            if let Some(cb) = sink {
                                cb(resources::updated_with_meta(&uri, &meta));
                            }
                        }
                    }

                    let (lock, cvar) = &*watcher_state;
                    let guard = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *guard || closed.load(Ordering::SeqCst) {
                        return;
                    }
                    let _ = cvar
                        .wait_timeout(guard, WATCHER_POLL_INTERVAL)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            })
            .map_err(|e| format!("Failed to spawn foreground subscription watcher: {e}"))
    }

    /// Cancel an in-flight request by its JSON-RPC `requestId`.
    pub fn cancel_request(&self, request_id: &Value) {
        let Some(key) = canonical_request_id(request_id) else {
            return;
        };
        let handle = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(handle) = handle {
            handle.cancel();
        }
    }

    /// Handle a client JSON-RPC notification (such as `notifications/cancelled`).
    pub fn handle_notification(&self, notification: &Value) {
        if notification["method"].as_str() == Some("notifications/cancelled") {
            if let Some(req_id) = notification.pointer("/params/requestId") {
                self.cancel_request(req_id);
            }
        }
    }

    /// Execute one JSON-RPC request in-process with optional timeout and cancellation signal.
    pub fn request_with_control(
        &self,
        req: Value,
        timeout: Option<Duration>,
        external_cancel: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String> {
        if req.get("id").is_none() || req.get("result").is_some() || req.get("error").is_some() {
            self.handle_notification(&req);
            return Ok((Value::Null, PhaseTimings::default()));
        }
        if self.is_closed() {
            return Err("Foreground MCP session closed".into());
        }
        let req_id = req["id"].clone();
        if external_cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            if req["method"].as_str() == Some("tools/call") {
                let tool = req["params"]["name"].as_str().unwrap_or_default();
                let args = &req["params"]["arguments"];
                if drafts::is_draft_worthy_tool_call(tool, args) {
                    let frontier = self
                        .watermark
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .frontier
                        .clone();
                    let _ = drafts::save_draft(
                        &self.store_root,
                        &self.session_id,
                        tool,
                        args,
                        McpDraftStatus::Cancelled,
                        Some(frontier),
                        Some("Request cancelled".into()),
                    );
                }
            }
            return Ok((cancelled_error_response(&req_id), PhaseTimings::default()));
        }

        let cancel = Arc::new(CancelHandle::default());
        let _active_guard = canonical_request_id(&req_id).map(|key| {
            self.in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.clone(), Arc::clone(&cancel));
            ActiveGuard {
                in_flight: Arc::clone(&self.in_flight),
                key,
            }
        });

        let progress_token = req
            .pointer("/params/_meta/progressToken")
            .filter(|v| v.is_string() || v.is_number())
            .cloned();
        let method = req["method"].as_str().unwrap_or_default().to_owned();
        let prepare_only = is_prepare_only_tool_call(&req);
        let tool_name = if method == "tools/call" {
            req["params"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        } else {
            String::new()
        };
        let mut req_args = if method == "tools/call" {
            req["params"]["arguments"].clone()
        } else {
            Value::Null
        };

        let is_draft_worthy =
            method == "tools/call" && drafts::is_draft_worthy_tool_call(&tool_name, &req_args);
        let draft_id = is_draft_worthy
            .then(|| drafts::draft_id_for_call(&self.session_id, &tool_name, &req_args));
        let draft_target_key = is_draft_worthy.then(|| extract_target_key(&req_args)).flatten();

        if let Some(ref token) = progress_token {
            if !prepare_only && !cancel.is_cancelled() {
                self.emit_notification(progress_notification(token, 0, 1, "started"));
            }
        }

        let dispatcher = Arc::clone(&self.dispatcher);
        let subscriptions = Arc::clone(&self.subscriptions);
        let watermark = Arc::clone(&self.watermark);
        let owned_patches = Arc::clone(&self.owned_patches);
        let closed = Arc::clone(&self.closed);
        let watcher_state = Arc::clone(&self.watcher_state);
        let store_root = self.store_root.clone();
        let session_id = self.session_id.clone();
        let saw_tool_call = &self.saw_tool_call;

        let exec_res = self.runtime.block_on(async {
            let cancel_for_exec = Arc::clone(&cancel);
            let cancel_for_watch = Arc::clone(&cancel);
            let exec_fut = async {
                if method == "initialize" {
                    let snap = dispatcher.ensure_snapshot().await?;
                    if !saw_tool_call.load(Ordering::SeqCst) {
                        *watermark
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = snap.watermark();
                    }
                    return dispatcher
                        .rpc_timed_cancellable(req, Some(cancel_for_exec.flag()))
                        .await;
                }
                if method.starts_with("resources/") {
                    let initial_snap = dispatcher.ensure_snapshot().await?;
                    if initial_snap.disk_changed() {
                        let _ = dispatcher.poll_external_refresh().await;
                    }
                    if cancel_for_exec.is_cancelled() || closed.load(Ordering::SeqCst) {
                        return Ok((cancelled_error_response(&req_id), PhaseTimings::default()));
                    }
                    let snap = dispatcher.ensure_snapshot().await?;
                    let before_io = snap.graph.read_telemetry();
                    let ser_start = Instant::now();
                    let resp = resources::rpc(
                        &snap,
                        Some(&dispatcher.events),
                        &req,
                        &mut subscriptions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    );
                    if method == "resources/subscribe" {
                        let (_, cvar) = &*watcher_state;
                        cvar.notify_all();
                    }
                    let mut t = PhaseTimings::default();
                    t.serialization_us += PhaseTimings::elapsed_us(ser_start);
                    t.node_io
                        .add_assign(&snap.graph.read_telemetry().delta_since(&before_io));
                    return Ok((resp, t));
                }
                if method == "tools/call" {
                    let initial_snap = dispatcher.ensure_snapshot().await?;
                    if !prepare_only && initial_snap.disk_changed() {
                        let _ = dispatcher.poll_external_refresh().await;
                    }
                    if cancel_for_exec.is_cancelled() || closed.load(Ordering::SeqCst) {
                        return Ok((cancelled_error_response(&req_id), PhaseTimings::default()));
                    }
                    let pre_snapshot = dispatcher.ensure_snapshot().await?;
                    let pre_watermark = pre_snapshot.watermark();
                    if !prepare_only {
                        saw_tool_call.store(true, Ordering::SeqCst);
                        if !req_args["clientSignature"].is_null() {
                            pre_snapshot.capture_notice_certificate(&mut req_args);
                        }
                    }
                    if is_draft_worthy {
                        let initial_status = if prepare_only {
                            Some(McpDraftStatus::Prepared)
                        } else if matches!(
                            tool_name.as_str(),
                            "ket_land" | "ket_edit" | "ket_resolve" | "ket_resolve_superposition"
                        ) {
                            Some(McpDraftStatus::InFlight)
                        } else {
                            None
                        };
                        if let Some(st) = initial_status {
                            let _ = drafts::save_draft(
                                &store_root,
                                &session_id,
                                &tool_name,
                                &req_args,
                                st,
                                Some(pre_snapshot.frontier.clone()),
                                None,
                            );
                        }
                    }
                    let (mut rpc_resp, t) = dispatcher
                        .rpc_timed_cancellable(req, Some(cancel_for_exec.flag()))
                        .await?;
                    if !prepare_only
                        && !cancel_for_exec.is_cancelled()
                        && !closed.load(Ordering::SeqCst)
                        && response_allows_notice(&rpc_resp)
                    {
                        let post_snapshot = dispatcher.ensure_snapshot().await?;
                        if matches!(tool_name.as_str(), "ket_land" | "ket_edit") {
                            if let Some(result) = parse_tool_payload(&rpc_resp).filter(|r| {
                                r["status"] == "superposition" && r["canSelfResolve"] == true
                            }) {
                                if let Some(id) = result["patchId"].as_str() {
                                    let mut owned = owned_patches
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
                            let mut guard = watermark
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
                    return Ok((rpc_resp, t));
                }
                dispatcher
                    .rpc_timed_cancellable(req, Some(cancel_for_exec.flag()))
                    .await
            };

            let ext_cancel_fut = async {
                if let Some(flag) = external_cancel {
                    loop {
                        if flag.load(Ordering::SeqCst) {
                            cancel_for_watch.cancel();
                            return;
                        }
                        tokio::time::sleep(EXTERNAL_CANCEL_POLL_INTERVAL).await;
                    }
                }
                std::future::pending::<()>().await;
            };

            let timeout_fut = async {
                if let Some(dur) = timeout {
                    tokio::time::sleep(dur).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    Ok((cancelled_error_response(&req_id), PhaseTimings::default()))
                }
                () = ext_cancel_fut => {
                    Ok((cancelled_error_response(&req_id), PhaseTimings::default()))
                }
                () = timeout_fut => {
                    cancel.cancel();
                    Err(format!(
                        "Request timed out after {} ms",
                        timeout.unwrap_or_default().as_millis()
                    ))
                }
                res = exec_fut => res
            }
        });

        if is_draft_worthy {
            self.reconcile_draft_after_call(
                &tool_name,
                prepare_only,
                &req_args,
                draft_id.as_deref(),
                draft_target_key.as_deref(),
                &exec_res,
                cancel.is_cancelled(),
            );
        }

        if let Some(ref token) = progress_token {
            if !prepare_only && !cancel.is_cancelled() && !self.is_closed() && exec_res.is_ok() {
                self.emit_notification(progress_notification(token, 1, 1, "completed"));
            }
        }

        exec_res
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_draft_after_call(
        &self,
        tool_name: &str,
        prepare_only: bool,
        req_args: &Value,
        draft_id: Option<&str>,
        target_key: Option<&str>,
        exec_res: &Result<(Value, PhaseTimings), String>,
        cancelled: bool,
    ) {
        let current_frontier = self
            .watermark
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .frontier
            .clone();
        match exec_res {
            Ok((resp, _)) => {
                if cancelled || response_is_cancelled(resp) {
                    let _ = drafts::save_draft(
                        &self.store_root,
                        &self.session_id,
                        tool_name,
                        req_args,
                        McpDraftStatus::Cancelled,
                        Some(current_frontier),
                        Some("Request cancelled".into()),
                    );
                    return;
                }
                let security_rejected = parse_tool_payload(resp).is_some_and(|p| {
                    p.get("status").and_then(Value::as_str) == Some("security_rejected")
                });
                if security_rejected {
                    if let Some(id) = draft_id {
                        drafts::retire_draft(&self.store_root, &self.session_id, id, None);
                    }
                    return;
                }
                if prepare_only {
                    let ok = resp.get("error").is_none()
                        && parse_tool_payload(resp)
                            .is_some_and(|p| p.get("ok").and_then(Value::as_bool) == Some(true));
                    if !ok {
                        let _ = drafts::save_draft(
                            &self.store_root,
                            &self.session_id,
                            tool_name,
                            req_args,
                            McpDraftStatus::Failed,
                            Some(current_frontier),
                            Some(extract_failure_reason(resp)),
                        );
                    }
                    return;
                }
                if tool_name == "ket_check" {
                    let ok = resp.get("error").is_none()
                        && parse_tool_payload(resp)
                            .is_some_and(|p| p.get("ok").and_then(Value::as_bool) == Some(true));
                    let (status, reason) = if ok {
                        (McpDraftStatus::Checked, None)
                    } else {
                        (McpDraftStatus::Failed, Some(extract_failure_reason(resp)))
                    };
                    let _ = drafts::save_draft(
                        &self.store_root,
                        &self.session_id,
                        tool_name,
                        req_args,
                        status,
                        Some(current_frontier),
                        reason,
                    );
                    return;
                }
                let landed_cleanly = resp.get("error").is_none()
                    && parse_tool_payload(resp).is_some_and(|p| {
                        p.get("ok").and_then(Value::as_bool) == Some(true)
                            && p.get("status").and_then(Value::as_str) != Some("superposition")
                    });
                if landed_cleanly {
                    if let Some(id) = draft_id {
                        drafts::retire_draft(&self.store_root, &self.session_id, id, target_key);
                    }
                } else {
                    let _ = drafts::save_draft(
                        &self.store_root,
                        &self.session_id,
                        tool_name,
                        req_args,
                        McpDraftStatus::Failed,
                        Some(current_frontier),
                        Some(extract_failure_reason(resp)),
                    );
                }
            }
            Err(err) => {
                let status = if cancelled {
                    McpDraftStatus::Cancelled
                } else {
                    McpDraftStatus::Failed
                };
                let _ = drafts::save_draft(
                    &self.store_root,
                    &self.session_id,
                    tool_name,
                    req_args,
                    status,
                    Some(current_frontier),
                    Some(err.clone()),
                );
            }
        }
    }

    /// Release all session resources cleanly: cancel in-flight requests, stop the subscription
    /// watcher, escalate owned superpositions, preserve interrupted drafts, and retire workers.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let handles: Vec<Arc<CancelHandle>> = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for handle in handles {
            handle.cancel();
        }
        {
            let (lock, cvar) = &*self.watcher_state;
            *lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            cvar.notify_all();
        }
        let handle = self
            .watcher_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        let owned = self
            .owned_patches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if !owned.is_empty() {
            let dispatcher = Arc::clone(&self.dispatcher);
            let _ = self
                .runtime
                .block_on(async move { dispatcher.write(move |ws| ws.escalate_closed_session(&owned)).await });
        }
        let _ = drafts::mark_session_drafts_interrupted(
            &self.store_root,
            &self.session_id,
            "Foreground MCP session disconnected before completion",
        );
        self.dispatcher.mark_shutting_down();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::McpProfile;
    use std::fs;
    use std::sync::mpsc;

    #[test]
    fn foreground_session_tracks_drafts_cancels_cleanly_and_releases_on_close() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("m.py"), "def price():\n    return 1\n").unwrap();
        let mut ws = KetWorkspaceServer::new(tmp.path(), None, McpProfile::Agent).unwrap();
        ws.ensure_agent("anonymous").unwrap();
        let session = ForegroundMcpSession::new(ws).unwrap();
        let (tx, rx) = mpsc::channel();
        session.set_notification_sink(move |msg| {
            let _ = tx.send(msg);
        });

        let (init, _) = session
            .request_with_control(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2025-06-18" }
                }),
                Some(Duration::from_secs(10)),
                None,
            )
            .unwrap();
        assert_eq!(init["result"]["capabilities"]["resources"]["subscribe"], true);
        assert_eq!(init["result"]["capabilities"]["experimental"]["ketCertRef"], true);

        let (check_resp, _) = session
            .request_with_control(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_check",
                        "arguments": {
                            "actorId": "anonymous",
                            "symbol": "price",
                            "code": "def price():\n    return 2\n"
                        },
                        "_meta": { "progressToken": "tok-check" }
                    }
                }),
                Some(Duration::from_secs(10)),
                None,
            )
            .unwrap();
        let payload = parse_tool_payload(&check_resp).unwrap();
        assert_eq!(payload["ok"], true, "{payload}");

        let mut progress_seen = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if msg["method"] == "notifications/progress" {
                progress_seen.push(msg);
            }
        }
        assert!(progress_seen.len() >= 2, "{progress_seen:?}");

        let (drafts_resp, _) = session
            .request_with_control(
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "resources/read",
                    "params": { "uri": "ket://drafts" }
                }),
                Some(Duration::from_secs(10)),
                None,
            )
            .unwrap();
        let drafts_body: Value = serde_json::from_str(
            drafts_resp["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(drafts_body["count"], 1, "{drafts_body}");
        assert_eq!(drafts_body["drafts"][0]["status"], "checked");

        let pre_cancelled = AtomicBool::new(true);
        let (cancel_resp, _) = session
            .request_with_control(
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_land",
                        "arguments": {
                            "symbol": "price",
                            "code": "def price():\n    return 99\n"
                        }
                    }
                }),
                Some(Duration::from_secs(10)),
                Some(&pre_cancelled),
            )
            .unwrap();
        assert_eq!(cancel_resp["error"]["code"], -32800, "{cancel_resp}");

        session.close();
        assert!(session.is_closed());
        assert!(!tmp.path().join(".ket/daemon.json").exists());
        assert!(!tmp.path().join(".ket/daemon.lock").exists());
    }

    #[test]
    fn foreground_session_enforces_hosted_mode_and_isolates_signing_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let key_home = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("m.py"), "def price():\n    return 1\n").unwrap();
        let (_, _, owner_key) =
            crate::init_ket_workspace_in(tmp.path(), "owner", Some(key_home.path())).unwrap();
        let mut ws = KetWorkspaceServer::new_with_key_home(
            tmp.path(),
            None,
            McpProfile::Agent,
            Some(key_home.path().to_path_buf()),
        )
        .unwrap();
        ws.keys.keys.insert("owner".into(), owner_key.clone());
        assert!(!ws.is_hosted_mode());
        assert!(ws.has_caller_signing_keys());

        let session = ForegroundMcpSession::new(ws).unwrap();
        let (is_hosted, has_keys, signer_blocked, enc_blocked) = session
            .runtime
            .block_on(session.dispatcher.query(|ws| {
                Ok((
                    ws.is_hosted_mode(),
                    ws.has_caller_signing_keys(),
                    ws.local_signer().is_err(),
                    ws.local_encryption_key().is_err(),
                ))
            }))
            .unwrap();
        assert!(is_hosted);
        assert!(!has_keys);
        assert!(signer_blocked);
        assert!(enc_blocked);

        let (prep_resp, _) = session
            .request_with_control(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_land",
                        "arguments": {
                            "actorId": "owner",
                            "symbol": "price",
                            "code": "def price():\n    return 7\n",
                            "prepareOnly": true
                        }
                    }
                }),
                Some(Duration::from_secs(10)),
                None,
            )
            .unwrap();
        let prep = parse_tool_payload(&prep_resp).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        let sig = ket_crypto::sign_patch(&mut patch, &owner_key).unwrap();

        let (land_resp, _) = session
            .request_with_control(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_land",
                        "arguments": {
                            "actorId": "owner",
                            "symbol": "price",
                            "code": "def price():\n    return 7\n",
                            "prepareOnly": false,
                            "clientSignature": sig
                        }
                    }
                }),
                Some(Duration::from_secs(10)),
                None,
            )
            .unwrap();
        let landed = parse_tool_payload(&land_resp).unwrap();
        assert_eq!(landed["ok"], true, "{landed}");
        session.close();
    }
}
