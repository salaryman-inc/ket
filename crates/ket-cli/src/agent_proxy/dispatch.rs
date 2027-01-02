//! Bounded concurrent MCP stdio dispatcher for `ket agent-proxy`.
//!
//! Independent read-only calls can overlap up to a configured per-client limit
//! while dependent edits, causal read sets, subscription mutations, credential
//! rotation, and session teardown enforce strict ordering barriers.

use ket_agent::AgentClient;
use ket_core::PhaseTimings;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(super) const DEFAULT_MAX_CONCURRENT_READS: usize = 4;
pub(super) const MAX_ALLOWED_CONCURRENT_READS: usize = 64;
pub(super) const DEFAULT_MAX_QUEUED_REQUESTS: usize = 64;
pub(super) const MAX_ALLOWED_QUEUED_REQUESTS: usize = 1024;
pub(super) const DEFAULT_MAX_OUTBOUND_MESSAGES: usize = 128;
pub(super) const MAX_ALLOWED_OUTBOUND_MESSAGES: usize = 4096;
pub(super) const DEFAULT_MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MIN_ALLOWED_REQUEST_BYTES: usize = 4 * 1024;
pub(super) const MAX_ALLOWED_REQUEST_BYTES: usize = 64 * 1024 * 1024;
pub(super) const DEFAULT_MAX_OUTBOUND_BYTES: usize = 32 * 1024 * 1024;
pub(super) const MIN_ALLOWED_OUTBOUND_BYTES: usize = 64 * 1024;
pub(super) const MAX_ALLOWED_OUTBOUND_BYTES: usize = 128 * 1024 * 1024;
pub(super) const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 120_000;
pub(super) const DEFAULT_SLOW_CLIENT_TIMEOUT_MS: u64 = 30_000;
pub(super) const DEFAULT_TEARDOWN_GRACE_MS: u64 = 5_000;

const MAX_COALESCED_RESOURCE_URIS: usize = 256;
const CANCEL_FORWARD_CHANNEL_CAPACITY: usize = 64;

/// Bounded concurrency, queue, framing, and timeout configuration for the proxy dispatcher.
#[derive(Debug, Clone)]
pub(super) struct DispatchConfig {
    pub(super) max_concurrent_reads: usize,
    pub(super) max_queued_requests: usize,
    pub(super) max_outbound_messages: usize,
    pub(super) max_request_bytes: usize,
    pub(super) max_outbound_bytes: usize,
    pub(super) request_timeout: Duration,
    pub(super) slow_client_timeout: Duration,
    pub(super) teardown_grace: Duration,
    pub(super) goal: Option<String>,
    pub(super) timings_log: Option<PathBuf>,
}

impl Default for DispatchConfig {
    fn default() -> Self {
        Self {
            max_concurrent_reads: DEFAULT_MAX_CONCURRENT_READS,
            max_queued_requests: DEFAULT_MAX_QUEUED_REQUESTS,
            max_outbound_messages: DEFAULT_MAX_OUTBOUND_MESSAGES,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_outbound_bytes: DEFAULT_MAX_OUTBOUND_BYTES,
            request_timeout: Duration::from_millis(DEFAULT_REQUEST_TIMEOUT_MS),
            slow_client_timeout: Duration::from_millis(DEFAULT_SLOW_CLIENT_TIMEOUT_MS),
            teardown_grace: Duration::from_millis(DEFAULT_TEARDOWN_GRACE_MS),
            goal: None,
            timings_log: None,
        }
    }
}

impl DispatchConfig {
    pub(super) fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_ALLOWED_CONCURRENT_READS).contains(&self.max_concurrent_reads) {
            return Err(format!(
                "--max-concurrent-reads must be in 1..={MAX_ALLOWED_CONCURRENT_READS}"
            ));
        }
        if !(1..=MAX_ALLOWED_QUEUED_REQUESTS).contains(&self.max_queued_requests) {
            return Err(format!(
                "--max-queued-requests must be in 1..={MAX_ALLOWED_QUEUED_REQUESTS}"
            ));
        }
        if !(4..=MAX_ALLOWED_OUTBOUND_MESSAGES).contains(&self.max_outbound_messages) {
            return Err(format!(
                "--max-outbound-messages must be in 4..={MAX_ALLOWED_OUTBOUND_MESSAGES}"
            ));
        }
        if !(MIN_ALLOWED_REQUEST_BYTES..=MAX_ALLOWED_REQUEST_BYTES)
            .contains(&self.max_request_bytes)
        {
            return Err(format!(
                "--max-request-bytes must be in {MIN_ALLOWED_REQUEST_BYTES}..={MAX_ALLOWED_REQUEST_BYTES}"
            ));
        }
        if !(MIN_ALLOWED_OUTBOUND_BYTES..=MAX_ALLOWED_OUTBOUND_BYTES)
            .contains(&self.max_outbound_bytes)
        {
            return Err(format!(
                "--max-outbound-bytes must be in {MIN_ALLOWED_OUTBOUND_BYTES}..={MAX_ALLOWED_OUTBOUND_BYTES}"
            ));
        }
        if self.request_timeout.is_zero() {
            return Err("--request-timeout-ms must be at least 1".into());
        }
        if self.slow_client_timeout.is_zero() {
            return Err("--slow-client-timeout-ms must be at least 1".into());
        }
        Ok(())
    }

    pub(super) const fn serialized(&self) -> bool {
        self.max_concurrent_reads <= 1
    }

    pub(super) fn max_queued_bytes(&self) -> usize {
        self.max_request_bytes
            .saturating_mul(self.max_queued_requests.min(8))
            .max(self.max_request_bytes)
            .min(128 * 1024 * 1024)
    }
}

/// Concurrency classification of an incoming MCP JSON-RPC request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DispatchClass {
    Initialize,
    ParallelRead,
    Barrier,
    Notification,
}

/// Classify whether a JSON-RPC message can safely overlap with other independent reads
/// or must execute behind an exclusive ordering barrier.
pub(super) fn classify_request(request: &Value, serialized: bool) -> DispatchClass {
    let method = request["method"].as_str().unwrap_or_default();
    if request.get("id").is_none() {
        return DispatchClass::Notification;
    }
    if method == "initialize" {
        return DispatchClass::Initialize;
    }
    if serialized {
        return DispatchClass::Barrier;
    }
    if is_parallel_safe_read(request, method) {
        DispatchClass::ParallelRead
    } else {
        DispatchClass::Barrier
    }
}

fn is_parallel_safe_read(request: &Value, method: &str) -> bool {
    if matches!(
        method,
        "ping"
            | "tools/list"
            | "prompts/list"
            | "prompts/get"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
    ) {
        return true;
    }
    if method != "tools/call" {
        return false;
    }
    let name = request["params"]["name"].as_str().unwrap_or_default();
    if matches!(
        name,
        "ket_read"
            | "ket_changes"
            | "ket_explore"
            | "ket_search"
            | "ket_status"
            | "ket_list_nodes"
            | "ket_diff"
            | "ket_story"
            | "ket_tracks"
            | "ket_track_show"
            | "ket_releases"
            | "ket_metrics"
            | "ket_config"
            | "ket_readiness"
    ) {
        return true;
    }
    if name == "ket_check" {
        return request
            .pointer("/params/arguments/depsSignature")
            .is_none_or(Value::is_null);
    }
    false
}

/// Downstream transport abstraction used by the concurrent proxy dispatcher.
pub(super) trait ProxyTransport: Send + Sync + 'static {
    fn request(
        &self,
        request: Value,
        timeout: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String>;

    fn send_notification(&self, notification: &Value) -> Result<(), String>;

    fn current_cert_id(&self) -> String;

    fn needs_renewal_now(&self) -> bool;

    fn ensure_fresh_cert(&self) -> Result<String, String>;

    fn terminal_renewal_error(&self) -> Option<String>;

    fn clear_cache(&self);

    fn close_session(&self);
}

impl ProxyTransport for AgentClient {
    fn request(
        &self,
        request: Value,
        timeout: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String> {
        self.request_shared_with_timings_controlled(request, timeout, cancelled)
    }

    fn send_notification(&self, notification: &Value) -> Result<(), String> {
        Self::send_notification(self, notification)
    }

    fn current_cert_id(&self) -> String {
        self.current_cert().cert_id
    }

    fn needs_renewal_now(&self) -> bool {
        self.signer().needs_renewal_now()
    }

    fn ensure_fresh_cert(&self) -> Result<String, String> {
        self.signer().ensure_fresh_cert().map(|cert| cert.cert_id)
    }

    fn terminal_renewal_error(&self) -> Option<String> {
        self.terminal_renewal_error()
            .map(|err| err.format_diagnostic())
    }

    fn clear_cache(&self) {
        self.clear_signer_cache();
    }

    fn close_session(&self) {
        Self::close_session(self);
    }
}

pub(super) fn format_rpc_error(id: &Value, message: &str) -> Value {
    let status = if message.starts_with("cert_revoked:") {
        Some((-32000, "cert_revoked", false))
    } else if message.starts_with("cert_renewal_failed:") {
        Some((-32000, "cert_renewal_failed", false))
    } else if message.starts_with("overloaded:") {
        Some((-32029, "overloaded", true))
    } else if is_timeout_message(message) {
        Some((-32001, "request_timeout", true))
    } else {
        None
    };
    if let Some((code, status_code, retryable)) = status {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
                "data": {
                    "code": status_code,
                    "status": status_code,
                    "retryable": retryable,
                }
            }
        })
    } else {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": message
            }
        })
    }
}

fn format_backpressure_error(id: &Value, config: &DispatchConfig) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32029,
            "message": "Proxy request queue full; backpressure limit exceeded",
            "data": {
                "code": "overloaded",
                "status": "backpressure",
                "retryable": true,
                "maxConcurrentReads": config.max_concurrent_reads,
                "maxQueuedRequests": config.max_queued_requests,
            }
        }
    })
}

fn format_timeout_error(id: &Value, timeout: Duration) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32001,
            "message": format!("Request timed out after {} ms", timeout.as_millis()),
            "data": {
                "code": "request_timeout",
                "status": "timeout",
                "retryable": true,
                "timeoutMs": u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            }
        }
    })
}

fn is_timeout_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("timeout") || lower.contains("timed out")
}

fn canonical_key(value: &Value) -> Option<String> {
    if value.is_string() || value.is_number() {
        serde_json::to_string(value).ok()
    } else {
        None
    }
}

enum LineRead {
    Eof,
    Line(String),
    TooLarge,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if oversized {
                return Ok(LineRead::TooLarge);
            }
            if buf.is_empty() {
                return Ok(LineRead::Eof);
            }
            let text = String::from_utf8(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(LineRead::Line(text));
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(available.len(), |pos| pos + 1);
        if !oversized {
            let payload_len = newline_pos.unwrap_or(available.len());
            if buf.len().saturating_add(payload_len) > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&available[..payload_len]);
            }
        }
        reader.consume(take);
        if newline_pos.is_some() {
            if oversized {
                return Ok(LineRead::TooLarge);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let text = String::from_utf8(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(LineRead::Line(text));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundSendError {
    Disconnected,
    SlowClient,
}

struct SequencedFrame {
    seq: u64,
    line: String,
}

fn merge_resource_update_params(existing: &mut Value, incoming: &Value) {
    let Some(dst) = existing.as_object_mut() else {
        return;
    };
    let Some(src) = incoming.as_object() else {
        return;
    };
    let prev_count = dst
        .get("coalescedCount")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let add_count = src
        .get("coalescedCount")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    dst.insert(
        "coalescedCount".to_owned(),
        json!(prev_count.saturating_add(add_count)),
    );
    if let Some(seq) = src.get("cursorSeq").and_then(Value::as_u64) {
        let next_seq = dst
            .get("cursorSeq")
            .and_then(Value::as_u64)
            .map_or(seq, |prev| prev.max(seq));
        dst.insert("cursorSeq".to_owned(), json!(next_seq));
    }
    if let Some(epoch) = src.get("streamEpoch").and_then(Value::as_str) {
        dst.insert("streamEpoch".to_owned(), json!(epoch));
    }
    if src.get("stale").and_then(Value::as_bool) == Some(true) {
        dst.insert("stale".to_owned(), json!(true));
    }
    if src.get("resetRequired").and_then(Value::as_bool) == Some(true) {
        dst.insert("resetRequired".to_owned(), json!(true));
    }
    if let Some(reason) = src.get("reason").and_then(Value::as_str) {
        dst.insert("reason".to_owned(), json!(reason));
    }
}

struct OutboundState {
    next_seq: u64,
    responses: VecDeque<SequencedFrame>,
    notifications: VecDeque<SequencedFrame>,
    coalesced_resource_updates: BTreeMap<String, Value>,
    queued_bytes: usize,
    eof: bool,
    closed: bool,
    broken_pipe: bool,
    suppressed_progress_tokens: HashSet<String>,
}

/// Thread-safe, bounded, frame-preserving outbound JSON-RPC line writer.
pub(super) struct OutboundHub {
    max_messages: usize,
    max_bytes: usize,
    state: Mutex<OutboundState>,
    cvar: Condvar,
    disconnect_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl OutboundHub {
    pub(super) fn new(max_messages: usize, max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_messages: max_messages.max(4),
            max_bytes: max_bytes.max(1024),
            state: Mutex::new(OutboundState {
                next_seq: 0,
                responses: VecDeque::new(),
                notifications: VecDeque::new(),
                coalesced_resource_updates: BTreeMap::new(),
                queued_bytes: 0,
                eof: false,
                closed: false,
                broken_pipe: false,
                suppressed_progress_tokens: HashSet::new(),
            }),
            cvar: Condvar::new(),
            disconnect_hook: Mutex::new(None),
        })
    }

    fn set_disconnect_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .disconnect_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    fn trigger_disconnect(&self) {
        let hook = self
            .disconnect_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = hook {
            cb();
        }
    }

    pub(super) fn spawn_writer<W: Write + Send + 'static>(
        self: &Arc<Self>,
        mut writer: W,
    ) -> Result<JoinHandle<()>, String> {
        let hub = Arc::clone(self);
        thread::Builder::new()
            .name("ket-proxy-stdout".into())
            .spawn(move || loop {
                let next_line = {
                    let mut guard = hub
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    loop {
                        if guard.closed {
                            return;
                        }
                        let pop_notification =
                            match (guard.responses.front(), guard.notifications.front()) {
                                (Some(resp), Some(notif)) => notif.seq < resp.seq,
                                (None, Some(_)) => true,
                                _ => false,
                            };
                        if pop_notification {
                            if let Some(frame) = guard.notifications.pop_front() {
                                guard.queued_bytes =
                                    guard.queued_bytes.saturating_sub(frame.line.len());
                                hub.cvar.notify_all();
                                break Some(frame.line);
                            }
                        } else if let Some(frame) = guard.responses.pop_front() {
                            guard.queued_bytes =
                                guard.queued_bytes.saturating_sub(frame.line.len());
                            hub.cvar.notify_all();
                            break Some(frame.line);
                        }
                        if let Some((_uri, params)) = guard.coalesced_resource_updates.pop_first() {
                            let line = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/resources/updated",
                                "params": params
                            })
                            .to_string();
                            break Some(line);
                        }
                        if guard.eof {
                            break None;
                        }
                        guard = hub
                            .cvar
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                };
                let Some(line) = next_line else {
                    return;
                };
                let mut framed = Vec::with_capacity(line.len() + 1);
                framed.extend_from_slice(line.as_bytes());
                framed.push(b'\n');
                if writer.write_all(&framed).is_err() || writer.flush().is_err() {
                    {
                        let mut guard = hub
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.closed = true;
                        guard.broken_pipe = true;
                        guard.responses.clear();
                        guard.notifications.clear();
                        guard.coalesced_resource_updates.clear();
                        guard.queued_bytes = 0;
                        hub.cvar.notify_all();
                    }
                    hub.trigger_disconnect();
                    return;
                }
            })
            .map_err(|e| format!("Failed to spawn stdout writer: {e}"))
    }

    pub(super) fn send_notification(&self, message: &Value) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed || guard.eof {
            return;
        }
        if message["method"] == "notifications/progress" {
            if let Some(tok) = message
                .pointer("/params/progressToken")
                .and_then(canonical_key)
            {
                if guard.suppressed_progress_tokens.contains(&tok) {
                    return;
                }
            }
        }
        let line = message.to_string();
        let line_len = line.len();
        let fits = guard.notifications.len() < self.max_messages
            && guard.queued_bytes.saturating_add(line_len) <= self.max_bytes;
        if fits {
            guard.next_seq = guard.next_seq.saturating_add(1);
            let seq = guard.next_seq;
            guard.queued_bytes = guard.queued_bytes.saturating_add(line_len);
            guard.notifications.push_back(SequencedFrame { seq, line });
            self.cvar.notify_all();
            return;
        }
        if message["method"] == "notifications/resources/updated" {
            if let Some(uri) = message.pointer("/params/uri").and_then(Value::as_str) {
                let incoming_params = message
                    .get("params")
                    .filter(|v| v.is_object())
                    .cloned()
                    .unwrap_or_else(|| json!({ "uri": uri }));
                if let Some(existing) = guard.coalesced_resource_updates.get_mut(uri) {
                    merge_resource_update_params(existing, &incoming_params);
                    self.cvar.notify_all();
                } else if guard.coalesced_resource_updates.len() < MAX_COALESCED_RESOURCE_URIS {
                    guard
                        .coalesced_resource_updates
                        .insert(uri.to_owned(), incoming_params);
                    self.cvar.notify_all();
                }
            }
        }
    }

    fn send_response(&self, message: &Value, timeout: Duration) -> Result<(), OutboundSendError> {
        let line = message.to_string();
        let line_len = line.len();
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if guard.closed {
                return Err(OutboundSendError::Disconnected);
            }
            let count_ok = guard.responses.len() < self.max_messages;
            let bytes_ok = guard.responses.is_empty()
                || guard.queued_bytes.saturating_add(line_len) <= self.max_bytes;
            if count_ok && bytes_ok {
                guard.next_seq = guard.next_seq.saturating_add(1);
                let seq = guard.next_seq;
                guard.queued_bytes = guard.queued_bytes.saturating_add(line_len);
                guard.responses.push_back(SequencedFrame { seq, line });
                self.cvar.notify_all();
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                guard.closed = true;
                guard.broken_pipe = true;
                guard.responses.clear();
                guard.notifications.clear();
                guard.coalesced_resource_updates.clear();
                guard.queued_bytes = 0;
                self.cvar.notify_all();
                drop(guard);
                self.trigger_disconnect();
                return Err(OutboundSendError::SlowClient);
            }
            let (next_guard, _) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
    }

    fn suppress_progress_token(&self, token_key: String) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.suppressed_progress_tokens.len() < 1024 {
            guard.suppressed_progress_tokens.insert(token_key);
        }
    }

    fn release_progress_token(&self, token_key: &str) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.suppressed_progress_tokens.remove(token_key);
    }

    fn is_closed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
    }

    pub(super) fn finish(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.eof = true;
        self.cvar.notify_all();
    }

    fn abort_closed(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.responses.clear();
        guard.notifications.clear();
        guard.coalesced_resource_updates.clear();
        guard.queued_bytes = 0;
        self.cvar.notify_all();
    }
}

struct ActiveEntry {
    cancel_flag: Arc<AtomicBool>,
    progress_token: Option<String>,
    is_initialize: bool,
    in_flight: bool,
    raw_id: Value,
}

struct QueuedItem {
    request: Value,
    id: Option<Value>,
    id_key: Option<String>,
    progress_token: Option<String>,
    class: DispatchClass,
    cancel_flag: Arc<AtomicBool>,
    parse_us: f64,
    byte_len: usize,
}

struct SchedulerState {
    queued: VecDeque<QueuedItem>,
    queued_bytes: usize,
    in_flight_reads: usize,
    in_flight_barrier: bool,
    rotation_in_progress: bool,
    stdin_eof: bool,
    teardown_started: bool,
    active_by_id: HashMap<String, ActiveEntry>,
    last_cert_id: String,
}

struct Scheduler {
    config: DispatchConfig,
    max_queued_bytes: usize,
    outbound: Arc<OutboundHub>,
    cancel_tx: Mutex<Option<SyncSender<Value>>>,
    state: Mutex<SchedulerState>,
    cvar: Condvar,
}

impl Scheduler {
    fn new(
        config: DispatchConfig,
        outbound: Arc<OutboundHub>,
        cancel_tx: SyncSender<Value>,
        initial_cert_id: String,
    ) -> Arc<Self> {
        let max_queued_bytes = config.max_queued_bytes();
        Arc::new(Self {
            config,
            max_queued_bytes,
            outbound,
            cancel_tx: Mutex::new(Some(cancel_tx)),
            state: Mutex::new(SchedulerState {
                queued: VecDeque::new(),
                queued_bytes: 0,
                in_flight_reads: 0,
                in_flight_barrier: false,
                rotation_in_progress: false,
                stdin_eof: false,
                teardown_started: false,
                active_by_id: HashMap::new(),
                last_cert_id: initial_cert_id,
            }),
            cvar: Condvar::new(),
        })
    }

    fn forward_cancel(&self, notification: Value) {
        let sender = self
            .cancel_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(tx) = sender {
            let _ = tx.try_send(notification);
        }
    }

    fn close_cancel_channel(&self) {
        self.cancel_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    fn is_teardown_started(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .teardown_started
    }

    fn begin_teardown(&self) {
        let to_cancel: Vec<Value> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.teardown_started {
                return;
            }
            guard.teardown_started = true;
            let queued_drained: Vec<QueuedItem> = guard.queued.drain(..).collect();
            guard.queued_bytes = 0;
            for item in queued_drained {
                item.cancel_flag.store(true, Ordering::SeqCst);
                if let Some(ref key) = item.id_key {
                    guard.active_by_id.remove(key);
                }
                if let Some(ref tok) = item.progress_token {
                    self.outbound.release_progress_token(tok);
                }
            }
            let mut active_ids = Vec::new();
            for entry in guard.active_by_id.values() {
                entry.cancel_flag.store(true, Ordering::SeqCst);
                if let Some(ref tok) = entry.progress_token {
                    self.outbound.suppress_progress_token(tok.clone());
                }
                if entry.in_flight && !entry.is_initialize {
                    active_ids.push(entry.raw_id.clone());
                }
            }
            self.cvar.notify_all();
            active_ids
        };
        for req_id in to_cancel {
            self.forward_cancel(json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {
                    "requestId": req_id,
                    "reason": "Client disconnected"
                }
            }));
        }
    }

    fn handle_cancel_notification(&self, notification: Value) {
        let Some(target_key) = notification
            .pointer("/params/requestId")
            .and_then(canonical_key)
        else {
            return;
        };
        let should_forward = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.active_by_id.get(&target_key) else {
                return;
            };
            if entry.is_initialize {
                return;
            }
            entry.cancel_flag.store(true, Ordering::SeqCst);
            let progress_tok = entry.progress_token.clone();
            let in_flight = entry.in_flight;
            if let Some(tok) = progress_tok.clone() {
                self.outbound.suppress_progress_token(tok);
            }
            if in_flight {
                true
            } else {
                if let Some(pos) = guard
                    .queued
                    .iter()
                    .position(|item| item.id_key.as_deref() == Some(target_key.as_str()))
                {
                    if let Some(removed) = guard.queued.remove(pos) {
                        guard.queued_bytes = guard.queued_bytes.saturating_sub(removed.byte_len);
                    }
                }
                guard.active_by_id.remove(&target_key);
                if let Some(tok) = progress_tok {
                    self.outbound.release_progress_token(&tok);
                }
                self.cvar.notify_all();
                false
            }
        };
        if should_forward {
            self.forward_cancel(notification);
        }
    }

    fn enqueue(&self, request: Value, parse_us: f64, byte_len: usize) -> Result<(), Value> {
        let class = classify_request(&request, self.config.serialized());
        let id = request.get("id").cloned();
        let id_key = id.as_ref().and_then(canonical_key);
        let progress_token = request
            .pointer("/params/_meta/progressToken")
            .and_then(canonical_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.teardown_started {
            if let Some(ref req_id) = id {
                return Err(format_rpc_error(req_id, "Proxy session shutting down"));
            }
            return Ok(());
        }
        if let Some(ref key) = id_key {
            if guard.active_by_id.contains_key(key) {
                return Err(json!({
                    "jsonrpc": "2.0",
                    "id": id.as_ref().unwrap_or(&Value::Null),
                    "error": {
                        "code": -32600,
                        "message": "Duplicate in-flight request ID"
                    }
                }));
            }
        }
        let queue_full = guard.queued.len() >= self.config.max_queued_requests
            || (!guard.queued.is_empty()
                && guard.queued_bytes.saturating_add(byte_len) > self.max_queued_bytes);
        if queue_full {
            if let Some(ref req_id) = id {
                return Err(format_backpressure_error(req_id, &self.config));
            }
            return Ok(());
        }
        if let Some(ref key) = id_key {
            guard.active_by_id.insert(
                key.clone(),
                ActiveEntry {
                    cancel_flag: Arc::clone(&cancel_flag),
                    progress_token: progress_token.clone(),
                    is_initialize: class == DispatchClass::Initialize,
                    in_flight: false,
                    raw_id: id.clone().unwrap_or(Value::Null),
                },
            );
        }
        guard.queued_bytes = guard.queued_bytes.saturating_add(byte_len);
        guard.queued.push_back(QueuedItem {
            request,
            id,
            id_key,
            progress_token,
            class,
            cancel_flag,
            parse_us,
            byte_len,
        });
        self.cvar.notify_all();
        Ok(())
    }

    fn mark_stdin_eof(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stdin_eof = true;
        self.cvar.notify_all();
    }

    fn retire_request(&self, id_key: Option<&str>, progress_token: Option<&str>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(key) = id_key {
            guard.active_by_id.remove(key);
        }
        if let Some(tok) = progress_token {
            self.outbound.release_progress_token(tok);
        }
    }

    fn finish_item(&self, class: DispatchClass) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if class == DispatchClass::ParallelRead {
            guard.in_flight_reads = guard.in_flight_reads.saturating_sub(1);
        } else {
            guard.in_flight_barrier = false;
        }
        self.cvar.notify_all();
    }

    fn wait_for_shutdown_trigger(&self) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !guard.stdin_eof && !guard.teardown_started {
            guard = self
                .cvar
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        guard.teardown_started
    }

    fn wait_until_idle(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.in_flight_reads > 0 || guard.in_flight_barrier || guard.rotation_in_progress {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next_guard, _) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
    }
}

fn apply_goal_binding(request: &mut Value, goal: Option<&str>) -> Result<(), String> {
    let Some(goal) = goal else {
        return Ok(());
    };
    if request["method"] == "tools/call"
        && matches!(
            request["params"]["name"].as_str(),
            Some(
                "ket_land"
                    | "ket_edit"
                    | "ket_resolve"
                    | "ket_resolve_superposition"
                    | "ket_goal_complete"
            )
        )
    {
        let args = &mut request["params"]["arguments"];
        if !args.is_object() || (!args["goalId"].is_null() && args["goalId"] != *goal) {
            return Err("Outside bound Goal".into());
        }
        args["goalId"] = json!(goal);
    }
    Ok(())
}

fn worker_loop<T: ProxyTransport>(
    scheduler: &Arc<Scheduler>,
    transport: &Arc<T>,
    timings_lock: &Arc<Mutex<()>>,
) {
    loop {
        let item = {
            let mut guard = scheduler
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if guard.teardown_started {
                    return;
                }
                if guard.rotation_in_progress {
                    guard = scheduler
                        .cvar
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    continue;
                }
                let Some(front) = guard.queued.front() else {
                    if guard.stdin_eof {
                        return;
                    }
                    guard = scheduler
                        .cvar
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    continue;
                };
                if front.cancel_flag.load(Ordering::SeqCst) {
                    if let Some(removed) = guard.queued.pop_front() {
                        guard.queued_bytes = guard.queued_bytes.saturating_sub(removed.byte_len);
                        if let Some(ref key) = removed.id_key {
                            guard.active_by_id.remove(key);
                        }
                        if let Some(ref tok) = removed.progress_token {
                            scheduler.outbound.release_progress_token(tok);
                        }
                    }
                    continue;
                }

                let needs_rotation_barrier = front.class != DispatchClass::Initialize
                    && front.class != DispatchClass::Notification
                    && transport.terminal_renewal_error().is_none()
                    && (transport.needs_renewal_now()
                        || transport.current_cert_id() != guard.last_cert_id);
                if needs_rotation_barrier {
                    guard.rotation_in_progress = true;
                    while (guard.in_flight_reads > 0 || guard.in_flight_barrier)
                        && !guard.teardown_started
                    {
                        guard = scheduler
                            .cvar
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    if guard.teardown_started {
                        guard.rotation_in_progress = false;
                        scheduler.cvar.notify_all();
                        return;
                    }
                    drop(guard);
                    let fresh = transport.ensure_fresh_cert();
                    guard = scheduler
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match fresh {
                        Ok(cert_id) => {
                            if cert_id != guard.last_cert_id {
                                transport.clear_cache();
                                guard.last_cert_id = cert_id;
                            }
                        }
                        Err(_) => {
                            transport.clear_cache();
                        }
                    }
                    guard.rotation_in_progress = false;
                    scheduler.cvar.notify_all();
                    continue;
                }

                let can_admit = match front.class {
                    DispatchClass::ParallelRead => {
                        !guard.in_flight_barrier
                            && guard.in_flight_reads < scheduler.config.max_concurrent_reads
                    }
                    DispatchClass::Initialize
                    | DispatchClass::Barrier
                    | DispatchClass::Notification => {
                        !guard.in_flight_barrier && guard.in_flight_reads == 0
                    }
                };
                if !can_admit {
                    guard = scheduler
                        .cvar
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    continue;
                }

                let Some(item) = guard.queued.pop_front() else {
                    continue;
                };
                guard.queued_bytes = guard.queued_bytes.saturating_sub(item.byte_len);
                if item.class == DispatchClass::ParallelRead {
                    guard.in_flight_reads += 1;
                } else {
                    guard.in_flight_barrier = true;
                }
                if let Some(ref key) = item.id_key {
                    if let Some(entry) = guard.active_by_id.get_mut(key) {
                        entry.in_flight = true;
                    }
                }
                if item.class == DispatchClass::ParallelRead
                    && guard.in_flight_reads < scheduler.config.max_concurrent_reads
                    && guard
                        .queued
                        .front()
                        .is_some_and(|next| next.class == DispatchClass::ParallelRead)
                {
                    scheduler.cvar.notify_one();
                }
                break item;
            }
        };

        execute_item(scheduler, transport, timings_lock, item);
    }
}

fn execute_item<T: ProxyTransport>(
    scheduler: &Arc<Scheduler>,
    transport: &Arc<T>,
    timings_lock: &Arc<Mutex<()>>,
    mut item: QueuedItem,
) {
    let class = item.class;
    let id_key = item.id_key.clone();
    let progress_token = item.progress_token.clone();
    let mut reply = None;

    if !item.cancel_flag.load(Ordering::SeqCst) && !scheduler.is_teardown_started() {
        let mut local_error: Option<Value> = None;
        if let Some(ref id) = item.id {
            if class != DispatchClass::Initialize {
                if let Some(terminal_err) = transport.terminal_renewal_error() {
                    local_error = Some(format_rpc_error(id, &terminal_err));
                }
            }
            if local_error.is_none() {
                if let Err(err) =
                    apply_goal_binding(&mut item.request, scheduler.config.goal.as_deref())
                {
                    local_error = Some(format_rpc_error(id, &err));
                }
            }
        }
        if let Some(err_resp) = local_error {
            reply = Some(err_resp);
        } else {
            let timeout = if class == DispatchClass::Initialize {
                Some(scheduler.config.request_timeout.max(Duration::from_secs(5)))
            } else {
                Some(scheduler.config.request_timeout)
            };
            let result = transport.request(item.request, timeout, Some(&item.cancel_flag));
            if let Some(ref id) = item.id {
                if !item.cancel_flag.load(Ordering::SeqCst) {
                    let (response, timings) = match result {
                        Ok((resp, mut t)) => {
                            t.serialization_us += item.parse_us;
                            (resp, Some(t))
                        }
                        Err(message) => {
                            if is_timeout_message(&message) {
                                if class != DispatchClass::Initialize {
                                    scheduler.forward_cancel(json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/cancelled",
                                        "params": {
                                            "requestId": id,
                                            "reason": "Request timed out"
                                        }
                                    }));
                                }
                                (
                                    format_timeout_error(id, scheduler.config.request_timeout),
                                    None,
                                )
                            } else {
                                (format_rpc_error(id, &message), None)
                            }
                        }
                    };
                    if let (Some(path), Some(t)) = (&scheduler.config.timings_log, timings) {
                        let _guard = timings_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Ok(mut file) =
                            OpenOptions::new().create(true).append(true).open(path)
                        {
                            let _ = writeln!(file, "{}", json!({"id": id, "timings": t}));
                        }
                    }
                    reply = Some(response);
                }
            }
        }
    }

    scheduler.retire_request(id_key.as_deref(), progress_token.as_deref());
    if let Some(response) = reply {
        if !item.cancel_flag.load(Ordering::SeqCst) {
            let _ = scheduler
                .outbound
                .send_response(&response, scheduler.config.slow_client_timeout);
        }
    }
    scheduler.finish_item(class);
}

/// Run the bounded concurrent stdio JSON-RPC dispatch loop over a reader factory and `writer`.
pub(super) fn run_dispatch_loop<F, R, W, T>(
    open_reader: F,
    writer: W,
    transport: &Arc<T>,
    outbound: &Arc<OutboundHub>,
    config: &DispatchConfig,
) -> Result<(), String>
where
    F: FnOnce() -> R + Send + 'static,
    R: BufRead,
    W: Write + Send + 'static,
    T: ProxyTransport,
{
    config.validate()?;
    let writer_handle = outbound.spawn_writer(writer)?;

    let (cancel_tx, cancel_rx) = mpsc::sync_channel::<Value>(CANCEL_FORWARD_CHANNEL_CAPACITY);
    let cancel_transport = Arc::clone(transport);
    let cancel_handle = thread::Builder::new()
        .name("ket-proxy-cancel".into())
        .spawn(move || {
            for notification in cancel_rx {
                let _ = cancel_transport.send_notification(&notification);
            }
        })
        .map_err(|e| format!("Failed to spawn cancel forwarder: {e}"))?;

    let initial_cert_id = transport.current_cert_id();
    let scheduler = Scheduler::new(
        config.clone(),
        Arc::clone(outbound),
        cancel_tx,
        initial_cert_id,
    );
    {
        let sched_for_disconnect = Arc::clone(&scheduler);
        outbound.set_disconnect_hook(Arc::new(move || {
            sched_for_disconnect.begin_teardown();
        }));
    }

    let timings_lock = Arc::new(Mutex::new(()));
    let worker_count = config.max_concurrent_reads;
    let mut workers = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let sched = Arc::clone(&scheduler);
        let txp = Arc::clone(transport);
        let tlock = Arc::clone(&timings_lock);
        let handle = thread::Builder::new()
            .name(format!("ket-proxy-w{idx}"))
            .spawn(move || worker_loop(&sched, &txp, &tlock))
            .map_err(|e| format!("Failed to spawn proxy worker {idx}: {e}"))?;
        workers.push(handle);
    }

    let read_err = Arc::new(Mutex::new(None::<String>));
    let stdin_sched = Arc::clone(&scheduler);
    let stdin_out = Arc::clone(outbound);
    let stdin_err = Arc::clone(&read_err);
    let max_request_bytes = config.max_request_bytes;
    let fast_error_timeout = config.slow_client_timeout.min(Duration::from_millis(200));
    let stdin_handle = thread::Builder::new()
        .name("ket-proxy-stdin".into())
        .spawn(move || {
            let mut reader = open_reader();
            loop {
                if stdin_sched.is_teardown_started() || stdin_out.is_closed() {
                    break;
                }
                match read_bounded_line(&mut reader, max_request_bytes) {
                    Ok(LineRead::Eof) => break,
                    Ok(LineRead::TooLarge) => {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": {
                                "code": -32600,
                                "message": format!(
                                    "Request exceeds maximum frame size ({max_request_bytes} bytes)"
                                ),
                                "data": {
                                    "code": "frame_too_large",
                                    "maxRequestBytes": max_request_bytes,
                                }
                            }
                        });
                        if stdin_out.send_response(&err, fast_error_timeout).is_err() {
                            break;
                        }
                    }
                    Ok(LineRead::Line(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let byte_len = line.len();
                        let parse_start = Instant::now();
                        let Ok(request) = serde_json::from_str::<Value>(&line) else {
                            let err = json!({
                                "jsonrpc": "2.0",
                                "id": null,
                                "error": { "code": -32700, "message": "Parse error" }
                            });
                            if stdin_out.send_response(&err, fast_error_timeout).is_err() {
                                break;
                            }
                            continue;
                        };
                        let parse_us = parse_start.elapsed().as_secs_f64() * 1e6;
                        if request.get("id").is_none()
                            && request["method"].as_str() == Some("notifications/cancelled")
                        {
                            stdin_sched.handle_cancel_notification(request);
                            continue;
                        }
                        if let Err(immediate_error) =
                            stdin_sched.enqueue(request, parse_us, byte_len)
                        {
                            if stdin_out
                                .send_response(&immediate_error, fast_error_timeout)
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        *stdin_err
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(err.to_string());
                        stdin_sched.begin_teardown();
                        break;
                    }
                }
            }
            stdin_sched.mark_stdin_eof();
        })
        .map_err(|e| format!("Failed to spawn stdin reader: {e}"))?;

    let teardown = scheduler.wait_for_shutdown_trigger();
    if teardown {
        scheduler.wait_until_idle(config.teardown_grace);
        transport.close_session();
        outbound.abort_closed();
        scheduler.close_cancel_channel();
        let _ = cancel_handle.join();
    } else {
        let _ = stdin_handle.join();
        for worker in workers {
            let _ = worker.join();
        }
        transport.close_session();
        outbound.finish();
        scheduler.close_cancel_channel();
        let _ = cancel_handle.join();
        let _ = writer_handle.join();
    }

    let final_err = read_err
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(err) = final_err {
        return Err(err);
    }
    Ok(())
}

/// Remove a temporary benchmark timings file cleanly if unused.
#[allow(dead_code)]
pub(super) fn cleanup_timings_path(path: &PathBuf) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::AtomicUsize;

    type ScriptedHandler =
        Box<dyn Fn(Value, Option<&AtomicBool>) -> Result<Value, String> + Send + Sync>;

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ScriptedTransport {
        cert_id: Mutex<String>,
        needs_renewal: AtomicBool,
        terminal_err: Mutex<Option<String>>,
        cache_clears: AtomicUsize,
        session_closed: AtomicBool,
        in_flight: AtomicUsize,
        max_seen_in_flight: AtomicUsize,
        handler: ScriptedHandler,
    }

    impl ScriptedTransport {
        fn new(
            handler: impl Fn(Value, Option<&AtomicBool>) -> Result<Value, String>
                + Send
                + Sync
                + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                cert_id: Mutex::new("cert-1".into()),
                needs_renewal: AtomicBool::new(false),
                terminal_err: Mutex::new(None),
                cache_clears: AtomicUsize::new(0),
                session_closed: AtomicBool::new(false),
                in_flight: AtomicUsize::new(0),
                max_seen_in_flight: AtomicUsize::new(0),
                handler: Box::new(handler),
            })
        }
    }

    impl ProxyTransport for ScriptedTransport {
        fn request(
            &self,
            request: Value,
            _timeout: Option<Duration>,
            cancelled: Option<&AtomicBool>,
        ) -> Result<(Value, PhaseTimings), String> {
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_seen_in_flight.fetch_max(active, Ordering::SeqCst);
            let res = (self.handler)(request, cancelled);
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            res.map(|v| (v, PhaseTimings::default()))
        }

        fn send_notification(&self, _notification: &Value) -> Result<(), String> {
            Ok(())
        }

        fn current_cert_id(&self) -> String {
            self.cert_id.lock().unwrap().clone()
        }

        fn needs_renewal_now(&self) -> bool {
            self.needs_renewal.load(Ordering::SeqCst)
        }

        fn ensure_fresh_cert(&self) -> Result<String, String> {
            self.needs_renewal.store(false, Ordering::SeqCst);
            let mut cert = self.cert_id.lock().unwrap();
            *cert = "cert-2".into();
            Ok(cert.clone())
        }

        fn terminal_renewal_error(&self) -> Option<String> {
            self.terminal_err.lock().unwrap().clone()
        }

        fn clear_cache(&self) {
            self.cache_clears.fetch_add(1, Ordering::SeqCst);
        }

        fn close_session(&self) {
            self.session_closed.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn classification_marks_independent_reads_parallel_and_mutations_as_barriers() {
        let ping = json!({"jsonrpc":"2.0","id":1,"method":"ping"});
        let read = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"a"}}});
        let grouped = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbols":["a","b"],"depth":1}}});
        let changes = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ket_changes","arguments":{"symbol":"a"}}});
        let check = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ket_check","arguments":{}}});
        let check_deps = json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ket_check","arguments":{"depsSignature":"sig"}}});
        let land = json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ket_land","arguments":{"symbol":"a","code":"x"}}});
        let sub = json!({"jsonrpc":"2.0","id":7,"method":"resources/subscribe","params":{"uri":"ket://frontier"}});
        let unknown = json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ket_future_tool","arguments":{}}});
        let init = json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{}});

        assert_eq!(classify_request(&init, false), DispatchClass::Initialize);
        assert_eq!(classify_request(&ping, false), DispatchClass::ParallelRead);
        assert_eq!(classify_request(&read, false), DispatchClass::ParallelRead);
        assert_eq!(
            classify_request(&grouped, false),
            DispatchClass::ParallelRead
        );
        assert_eq!(
            classify_request(&changes, false),
            DispatchClass::ParallelRead
        );
        assert_eq!(classify_request(&check, false), DispatchClass::ParallelRead);
        assert_eq!(classify_request(&check_deps, false), DispatchClass::Barrier);
        assert_eq!(classify_request(&land, false), DispatchClass::Barrier);
        assert_eq!(classify_request(&sub, false), DispatchClass::Barrier);
        assert_eq!(classify_request(&unknown, false), DispatchClass::Barrier);

        assert_eq!(classify_request(&read, true), DispatchClass::Barrier);
        assert_eq!(classify_request(&changes, true), DispatchClass::Barrier);
        assert_eq!(classify_request(&ping, true), DispatchClass::Barrier);
    }

    #[test]
    fn delayed_first_read_allows_second_independent_read_to_finish_first() {
        let output = Arc::new(Mutex::new(Vec::<u8>::new()));
        let written = Arc::clone(&output);
        let (started, wait) = std::sync::mpsc::channel();
        let wait = Mutex::new(wait);
        let transport = ScriptedTransport::new(move |req, _| {
            let id = req["id"].clone();
            let timeout = Duration::from_secs(5);
            if id == 1 {
                started.send(()).unwrap();
                let deadline = std::time::Instant::now() + timeout;
                while !written.lock().unwrap().contains(&b'\n') {
                    if std::time::Instant::now() >= deadline {
                        return Err("second response did not arrive".into());
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            } else {
                wait.lock()
                    .unwrap()
                    .recv_timeout(timeout)
                    .map_err(|e| e.to_string())?;
            }
            Ok(json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}}))
        });
        let input = format!(
            "{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"slow"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"fast"}}}),
        );
        let cfg = DispatchConfig {
            max_concurrent_reads: 4,
            ..DispatchConfig::default()
        };
        let outbound = OutboundHub::new(cfg.max_outbound_messages, cfg.max_outbound_bytes);
        run_dispatch_loop(
            move || Cursor::new(input),
            SharedBuf(Arc::clone(&output)),
            &transport,
            &outbound,
            &cfg,
        )
        .unwrap();

        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let ids: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["id"].clone())
            .collect();
        assert_eq!(ids, vec![json!(2), json!(1)]);
        assert!(transport.max_seen_in_flight.load(Ordering::SeqCst) >= 2);
        assert!(transport.session_closed.load(Ordering::SeqCst));
    }

    #[test]
    fn serialized_fallback_forces_strict_in_order_execution() {
        let transport = ScriptedTransport::new(|req, _| {
            let id = req["id"].clone();
            if id == 1 {
                thread::sleep(Duration::from_millis(60));
            }
            Ok(json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}}))
        });
        let input = format!(
            "{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"slow"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ket_read","arguments":{"symbol":"fast"}}}),
        );
        let output = Arc::new(Mutex::new(Vec::<u8>::new()));
        let cfg = DispatchConfig {
            max_concurrent_reads: 1,
            ..DispatchConfig::default()
        };
        let outbound = OutboundHub::new(cfg.max_outbound_messages, cfg.max_outbound_bytes);
        run_dispatch_loop(
            move || Cursor::new(input),
            SharedBuf(Arc::clone(&output)),
            &transport,
            &outbound,
            &cfg,
        )
        .unwrap();

        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let ids: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["id"].clone())
            .collect();
        assert_eq!(ids, vec![json!(1), json!(2)]);
        assert_eq!(transport.max_seen_in_flight.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn bounded_line_reader_rejects_oversized_frame_without_growing_memory() {
        let huge = format!(
            "{}\n{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}}\n",
            "x".repeat(8192)
        );
        let mut cursor = Cursor::new(huge);
        assert!(matches!(
            read_bounded_line(&mut cursor, 4096).unwrap(),
            LineRead::TooLarge
        ));
        match read_bounded_line(&mut cursor, 4096).unwrap() {
            LineRead::Line(line) => assert!(line.contains("\"ping\"")),
            _ => panic!("expected next line to remain framed after oversized line"),
        }
    }

    #[test]
    fn slow_client_writer_triggers_bounded_timeout_and_teardown() {
        struct StalledWriter;
        impl Write for StalledWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                thread::sleep(Duration::from_millis(400));
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "slow client"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let transport = ScriptedTransport::new(|req, _| {
            Ok(json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": { "payload": "z".repeat(4096) }
            }))
        });
        let mut input = String::new();
        for id in 1..=20 {
            input.push_str(&json!({"jsonrpc":"2.0","id":id,"method":"ping"}).to_string());
            input.push('\n');
        }
        let cfg = DispatchConfig {
            max_concurrent_reads: 4,
            max_queued_requests: 8,
            max_outbound_messages: 4,
            max_outbound_bytes: MIN_ALLOWED_OUTBOUND_BYTES,
            slow_client_timeout: Duration::from_millis(120),
            teardown_grace: Duration::from_millis(200),
            ..DispatchConfig::default()
        };
        let outbound = OutboundHub::new(cfg.max_outbound_messages, cfg.max_outbound_bytes);
        let started = Instant::now();
        run_dispatch_loop(
            move || Cursor::new(input),
            StalledWriter,
            &transport,
            &outbound,
            &cfg,
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(transport.session_closed.load(Ordering::SeqCst));
    }

    #[test]
    fn outbound_coalescing_preserves_resumable_update_metadata() {
        let hub = OutboundHub::new(4, 16 * 1024);
        for i in 0..4 {
            hub.send_notification(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": { "progressToken": format!("p{i}"), "progress": i, "total": 4 }
            }));
        }
        hub.send_notification(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": {
                "uri": "ket://symbol/m::price",
                "cursorSeq": 10,
                "streamEpoch": "ep1",
                "coalescedCount": 2
            }
        }));
        hub.send_notification(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": {
                "uri": "ket://symbol/m::price",
                "cursorSeq": 14,
                "streamEpoch": "ep1",
                "stale": true,
                "resetRequired": true,
                "reason": "history_excised"
            }
        }));
        let output = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = hub.spawn_writer(SharedBuf(Arc::clone(&output))).unwrap();
        hub.finish();
        writer.join().unwrap();

        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let updates: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|v| v["method"] == "notifications/resources/updated")
            .collect();
        assert_eq!(updates.len(), 1);
        let params = &updates[0]["params"];
        assert_eq!(params["uri"], "ket://symbol/m::price");
        assert_eq!(params["cursorSeq"], 14);
        assert_eq!(params["streamEpoch"], "ep1");
        assert_eq!(params["coalescedCount"], 3);
        assert_eq!(params["stale"], true);
        assert_eq!(params["resetRequired"], true);
        assert_eq!(params["reason"], "history_excised");
    }
}
