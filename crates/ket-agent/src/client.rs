use super::{AgentSigner, CertRenewalError};
use ket_core::{PhaseTimings, PHASE_TIMINGS_HEADER};
use ket_crypto::ShortLivedCert;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::Agent;

const SESSION: &str = "Mcp-Session-Id";
const PROTOCOL: &str = "MCP-Protocol-Version";
const MAX_POST_RESPONSE_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_POOL_IDLE_PER_HOST: usize = 32;
const DEFAULT_POOL_IDLE_TOTAL: usize = 64;

/// JSON-RPC notification method emitted when the MCP SSE stream changes connection state.
pub const CONNECTION_NOTIFICATION_METHOD: &str = "notifications/ket/connection";

/// Lifecycle state of an [`AgentClient`]'s MCP event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connected,
    Reconnecting,
}

impl ConnectionState {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Disconnected => 0,
            Self::Connected => 1,
            Self::Reconnecting => 2,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connected,
            2 => Self::Reconnecting,
            _ => Self::Disconnected,
        }
    }

    /// Lowercase wire name emitted in `notifications/ket/connection`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
        }
    }
}

/// Bounded exponential backoff settings for MCP SSE stream reconnection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_attempts: Option<usize>,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(15),
            max_attempts: None,
        }
    }
}

fn backoff_with_jitter(config: ReconnectConfig, attempt: usize) -> Duration {
    let shift = u32::try_from(attempt.saturating_sub(1))
        .unwrap_or(16)
        .min(16);
    let initial = config.initial_backoff.max(Duration::from_millis(1));
    let max_backoff = config.max_backoff.max(initial);
    let base = initial
        .saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
        .min(max_backoff);
    let base_ms = base.as_millis().max(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u128::from(d.subsec_nanos()));
    let jitter_pct = 75 + (nanos % 51);
    let jittered_ms = (base_ms * jitter_pct) / 100;
    let capped_ms = jittered_ms.max(1).min(max_backoff.as_millis().max(1));
    Duration::from_millis(u64::try_from(capped_ms).unwrap_or(u64::MAX))
}

fn sleep_interruptible(shutdown: &AtomicBool, total: Duration) -> bool {
    let slice = Duration::from_millis(20);
    let mut elapsed = Duration::ZERO;
    while elapsed < total {
        if shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let step = slice.min(total.saturating_sub(elapsed));
        thread::sleep(step);
        elapsed += step;
    }
    !shutdown.load(Ordering::SeqCst)
}

fn is_forwardable_notification(event: &Value) -> bool {
    event["jsonrpc"] == "2.0"
        && event.get("id").is_none()
        && event["method"]
            .as_str()
            .is_some_and(|method| method.starts_with("notifications/"))
}

fn consume_sse_stream(
    response: ureq::http::Response<ureq::Body>,
    notify: &dyn Fn(Value),
    shutdown: &AtomicBool,
    last_event_id: &mut Option<String>,
) -> Result<(), String> {
    let mut reader = BufReader::new(response.into_body().into_reader());
    let mut line = String::new();
    let mut data_lines: Vec<String> = Vec::new();
    let mut frame_id: Option<String> = None;
    let dispatch = |lines: &mut Vec<String>,
                    frame_id: &mut Option<String>,
                    last_event_id: &mut Option<String>| {
        if lines.is_empty() {
            *frame_id = None;
            return;
        }
        if let Some(id) = frame_id.take() {
            *last_event_id = Some(id);
        }
        let payload = lines.join("\n");
        lines.clear();
        if let Ok(event) = serde_json::from_str::<Value>(&payload) {
            if is_forwardable_notification(&event) {
                notify(event);
            }
        }
    };

    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                dispatch(&mut data_lines, &mut frame_id, last_event_id);
                return Err("MCP event stream closed (EOF)".into());
            }
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    dispatch(&mut data_lines, &mut frame_id, last_event_id);
                } else if let Some(rest) = trimmed.strip_prefix("id:") {
                    let trimmed_id = rest.trim();
                    if !trimmed_id.is_empty() {
                        frame_id = Some(trimmed_id.to_string());
                    }
                } else if let Some(rest) = trimmed.strip_prefix("data:") {
                    data_lines.push(rest.trim_start().to_string());
                }
            }
            Err(err) => {
                return Err(format!("MCP event stream read error: {err}"));
            }
        }
    }
}

#[derive(Debug, Clone)]
struct SessionInfo {
    id: String,
    version: String,
}

type SharedListener = Arc<Mutex<Box<dyn Fn(Value) + Send>>>;

fn emit_notification(listener: &SharedListener, event: Value) {
    let guard = listener
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard(event);
}

fn read_post_sse_response(
    response: ureq::http::Response<ureq::Body>,
    expected_id: &Value,
    listener: &SharedListener,
    cancelled: Option<&AtomicBool>,
    response_bytes: &mut u64,
) -> Result<Value, String> {
    let mut reader = BufReader::new(response.into_body().into_reader());
    let mut line = String::new();
    let mut data_lines: Vec<String> = Vec::new();
    let mut final_rpc: Option<Value> = None;
    let process_frame =
        |lines: &mut Vec<String>, final_rpc: &mut Option<Value>| -> Result<(), String> {
            if lines.is_empty() {
                return Ok(());
            }
            let payload = lines.join("\n");
            lines.clear();
            let parsed: Value = serde_json::from_str(&payload).map_err(|e| e.to_string())?;
            if is_forwardable_notification(&parsed) {
                if cancelled.is_none_or(|flag| !flag.load(Ordering::SeqCst)) {
                    emit_notification(listener, parsed);
                }
                return Ok(());
            }
            if parsed["jsonrpc"] == "2.0" && &parsed["id"] == expected_id {
                *final_rpc = Some(parsed);
            }
            Ok(())
        };
    loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err("Request cancelled".into());
        }
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        *response_bytes = response_bytes.saturating_add(n as u64);
        if *response_bytes > MAX_POST_RESPONSE_BYTES {
            return Err("MCP response stream exceeded size limit".into());
        }
        if n == 0 {
            process_frame(&mut data_lines, &mut final_rpc)?;
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            process_frame(&mut data_lines, &mut final_rpc)?;
            if final_rpc.is_some() {
                break;
            }
        } else if let Some(rest) = trimmed.strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_string());
        }
    }
    final_rpc.ok_or_else(|| "Missing JSON-RPC response in MCP event stream".into())
}

/// One authenticated Streamable HTTP session. Drop the client to terminate its event stream.
pub struct AgentClient {
    http: Agent,
    sse_http: Agent,
    url: String,
    auth: String,
    signer: AgentSigner,
    session: RwLock<Option<SessionInfo>>,
    init_lock: Mutex<()>,
    listener: SharedListener,
    connection_state: Arc<AtomicU8>,
    shutdown: Arc<AtomicBool>,
    subscriptions: Arc<Mutex<BTreeSet<String>>>,
    reconnect: ReconnectConfig,
}

impl std::fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentClient")
            .field("url", &self.url)
            .field("signer", &self.signer)
            .field("connection_state", &self.connection_state())
            .finish_non_exhaustive()
    }
}

impl AgentClient {
    /// Use the loopback origin from the daemon descriptor. Credentials must
    /// never follow redirects or pass through an ambient HTTP proxy.
    pub fn new(
        origin: &str,
        token: &str,
        signer: AgentSigner,
        notify: impl Fn(Value) + Send + 'static,
    ) -> Result<Self, String> {
        let origin = origin.trim_end_matches('/').trim_end_matches("/mcp");
        let port = origin
            .strip_prefix("http://127.0.0.1:")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or("Expected http://127.0.0.1:<port>")?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("Expected a daemon bearer token".into());
        }
        let config = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .max_idle_connections(DEFAULT_POOL_IDLE_TOTAL)
            .max_idle_connections_per_host(DEFAULT_POOL_IDLE_PER_HOST)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_recv_response(Some(Duration::from_mins(2)))
            .build();
        let sse_config = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_recv_response(Some(Duration::from_secs(15)))
            .build();
        Ok(Self {
            http: config.into(),
            sse_http: sse_config.into(),
            url: format!("http://127.0.0.1:{port}/mcp"),
            auth: format!("Bearer {token}"),
            signer,
            session: RwLock::new(None),
            init_lock: Mutex::new(()),
            listener: Arc::new(Mutex::new(Box::new(notify))),
            connection_state: Arc::new(AtomicU8::new(ConnectionState::Disconnected.to_u8())),
            shutdown: Arc::new(AtomicBool::new(false)),
            subscriptions: Arc::new(Mutex::new(BTreeSet::new())),
            reconnect: ReconnectConfig::default(),
        })
    }

    /// Override SSE reconnection backoff and retry limits before calling `initialize`.
    #[must_use]
    pub const fn with_reconnect_config(mut self, reconnect: ReconnectConfig) -> Self {
        self.reconnect = reconnect;
        self
    }

    /// Override per-request HTTP timeout before calling `initialize` or issuing requests.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        let config = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .max_idle_connections(DEFAULT_POOL_IDLE_TOTAL)
            .max_idle_connections_per_host(DEFAULT_POOL_IDLE_PER_HOST)
            .timeout_connect(Some(timeout.min(Duration::from_secs(5))))
            .timeout_global(Some(timeout))
            .build();
        self.http = config.into();
        self
    }

    /// Return whether `initialize` has established an active MCP session.
    pub fn is_initialized(&self) -> bool {
        self.session
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Clear cached frontier binding context so the next preparation runs cold.
    pub fn clear_signer_cache(&self) {
        self.signer.clear_cache();
    }

    /// Current connection state of the background MCP SSE event stream.
    pub fn connection_state(&self) -> ConnectionState {
        ConnectionState::from_u8(self.connection_state.load(Ordering::SeqCst))
    }

    /// Borrow the underlying [`AgentSigner`] (for inspecting active certificate or renewal state).
    pub const fn signer(&self) -> &AgentSigner {
        &self.signer
    }

    /// Return the currently active short-lived certificate used by this client.
    pub fn current_cert(&self) -> ShortLivedCert {
        self.signer.current_cert()
    }

    /// Return the count of successful certificate renewals completed during this session.
    pub fn renewal_count(&self) -> u64 {
        self.signer.renewal_count()
    }

    /// Return the terminal certificate renewal error if renewal failed closed.
    pub fn terminal_renewal_error(&self) -> Option<CertRenewalError> {
        self.signer.terminal_renewal_error()
    }

    /// Replay signed proposal feedback after the last processed sequence.
    pub fn inspect_proposal(&mut self, slug: &str, after: u64) -> Result<Value, String> {
        let response = self.request(
            serde_json::json!({"jsonrpc":"2.0","id":"proposal.inspect","method":"tools/call",
            "params":{"name":"ket_proposal_inspect","arguments":{"slug":slug,"after":after}}}),
        )?;
        super::tool_result(&response)
    }

    pub fn revise_proposal(
        &mut self,
        slug: &str,
        expected_revision: u64,
        patch_ids: &[String],
        goal_id: Option<&str>,
        base_track: Option<&str>,
    ) -> Result<Value, String> {
        let response = self.request(serde_json::json!({"jsonrpc":"2.0","id":"proposal.revise","method":"tools/call",
            "params":{"name":"ket_proposal_revise","arguments":{"slug":slug,"expectedRevision":expected_revision,"patchIds":patch_ids,"goalId":goal_id,"baseTrack":base_track}}}))?;
        super::tool_result(&response)
    }

    /// Send JSON-RPC requests starting with initialize. Notifications return JSON null.
    pub fn request(&mut self, request: Value) -> Result<Value, String> {
        self.request_shared(request)
    }

    /// Send one JSON-RPC request and return merged client and optional server phase timings.
    pub fn request_with_timings(
        &mut self,
        request: Value,
    ) -> Result<(Value, PhaseTimings), String> {
        self.request_shared_with_timings(request)
    }

    /// Send a JSON-RPC request concurrently from a shared `&self` reference after `initialize`.
    pub fn request_shared(&self, request: Value) -> Result<Value, String> {
        self.request_shared_with_timings(request)
            .map(|(response, _)| response)
    }

    /// Send one JSON-RPC request from `&self` and return merged phase timings.
    pub fn request_shared_with_timings(
        &self,
        request: Value,
    ) -> Result<(Value, PhaseTimings), String> {
        self.request_shared_with_timings_controlled(request, None, None)
    }

    /// Forward a JSON-RPC notification (such as `notifications/cancelled`) with a short timeout.
    pub fn send_notification(&self, notification: &Value) -> Result<(), String> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err("Agent session closed".into());
        }
        let session = self
            .session
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or("Expected initialized agent session")?;
        let body = serde_json::to_vec(notification).map_err(|e| e.to_string())?;
        let response = self
            .http
            .post(&self.url)
            .header("Authorization", &self.auth)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .header(SESSION, &session.id)
            .header(PROTOCOL, &session.version)
            .config()
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .send(&body)
            .map_err(|e| e.to_string())?;
        if matches!(response.status().as_u16(), 200 | 202 | 204) {
            Ok(())
        } else {
            Err(format!("Unexpected daemon response: {}", response.status()))
        }
    }

    /// Send one JSON-RPC request from `&self` with optional per-request timeout and cancellation flag.
    pub fn request_shared_with_timings_controlled(
        &self,
        request: Value,
        timeout: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err("Agent session closed".into());
        }
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err("Request cancelled".into());
        }
        let method = request["method"].as_str().unwrap_or_default().to_owned();
        let sub_uri = if matches!(
            method.as_str(),
            "resources/subscribe" | "resources/unsubscribe"
        ) {
            request["params"]["uri"].as_str().map(str::to_owned)
        } else {
            None
        };
        let init = method == "initialize";
        let _init_guard = if init {
            Some(
                self.init_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        } else {
            None
        };
        let active_session = self
            .session
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if init == active_session.is_some() {
            return Err("Expected one initialization per agent session".into());
        }
        let mut newly_initialized: Option<SessionInfo> = None;
        let mut wire_timings = PhaseTimings::default();
        let (result, mut timings) = self.signer.forward_with_timings(request, |message| {
            if self.shutdown.load(Ordering::SeqCst) {
                return Err("Agent session closed".into());
            }
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Err("Request cancelled".into());
            }
            let ser_start = Instant::now();
            let body = serde_json::to_vec(message).map_err(|e| e.to_string())?;
            wire_timings.serialization_us += PhaseTimings::elapsed_us(ser_start);
            let req_len = body.len() as u64;
            wire_timings.request_bytes = wire_timings.request_bytes.saturating_add(req_len);
            let is_prepare_msg =
                message["params"]["arguments"]["prepareOnly"].as_bool() == Some(true);
            let is_submit_msg =
                message["params"]["arguments"]["prepareOnly"].as_bool() == Some(false);
            if is_prepare_msg {
                wire_timings.prepare_request_bytes =
                    wire_timings.prepare_request_bytes.saturating_add(req_len);
            } else if is_submit_msg {
                wire_timings.submit_request_bytes =
                    wire_timings.submit_request_bytes.saturating_add(req_len);
            }

            let mut post = self
                .http
                .post(&self.url)
                .header("Authorization", &self.auth)
                .header("Accept", "application/json, text/event-stream")
                .header("Content-Type", "application/json");
            if let Some(ref session) = active_session {
                post = post
                    .header(SESSION, &session.id)
                    .header(PROTOCOL, &session.version);
            }
            let mut response = if let Some(limit) = timeout {
                post.config()
                    .timeout_connect(Some(limit.min(Duration::from_secs(5))))
                    .timeout_global(Some(limit))
                    .build()
                    .send(&body)
                    .map_err(|e| e.to_string())?
            } else {
                post.send(&body).map_err(|e| e.to_string())?
            };
            if let Some(header_val) = response
                .headers()
                .get(PHASE_TIMINGS_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                if let Ok(server_t) = serde_json::from_str::<PhaseTimings>(header_val) {
                    wire_timings.add_assign(&server_t);
                }
            }
            let status_code = response.status().as_u16();
            if status_code == 202 && message.get("id").is_none() {
                return Ok(Value::Null);
            }
            if status_code == 429 {
                let raw_body = response
                    .body_mut()
                    .with_config()
                    .limit(1024 * 1024)
                    .read_to_vec()
                    .unwrap_or_default();
                if let Ok(rpc) = serde_json::from_slice::<Value>(&raw_body) {
                    if rpc["jsonrpc"] == "2.0" && rpc["id"] == message["id"] {
                        return Ok(rpc);
                    }
                }
                return Err("overloaded: daemon session concurrent request limit exceeded".into());
            }
            if status_code != 200 {
                return Err(format!("Unexpected daemon response: {}", response.status()));
            }
            let is_sse = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
            let rpc = if is_sse {
                let expected_id = message.get("id").cloned().unwrap_or(Value::Null);
                let mut stream_bytes = 0u64;
                let rpc = read_post_sse_response(
                    response,
                    &expected_id,
                    &self.listener,
                    cancelled,
                    &mut stream_bytes,
                )?;
                wire_timings.response_bytes =
                    wire_timings.response_bytes.saturating_add(stream_bytes);
                if is_prepare_msg {
                    wire_timings.prepare_response_bytes = wire_timings
                        .prepare_response_bytes
                        .saturating_add(stream_bytes);
                } else if is_submit_msg {
                    wire_timings.submit_response_bytes = wire_timings
                        .submit_response_bytes
                        .saturating_add(stream_bytes);
                }
                rpc
            } else {
                let session_header_id = if init {
                    response
                        .headers()
                        .get(SESSION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                } else {
                    None
                };
                let raw_body = response
                    .body_mut()
                    .with_config()
                    .limit(MAX_POST_RESPONSE_BYTES)
                    .read_to_vec()
                    .map_err(|e| e.to_string())?;
                let resp_len = raw_body.len() as u64;
                wire_timings.response_bytes = wire_timings.response_bytes.saturating_add(resp_len);
                if is_prepare_msg {
                    wire_timings.prepare_response_bytes =
                        wire_timings.prepare_response_bytes.saturating_add(resp_len);
                } else if is_submit_msg {
                    wire_timings.submit_response_bytes =
                        wire_timings.submit_response_bytes.saturating_add(resp_len);
                }
                let deser_start = Instant::now();
                let rpc: Value = serde_json::from_slice(&raw_body).map_err(|e| e.to_string())?;
                wire_timings.serialization_us += PhaseTimings::elapsed_us(deser_start);
                if rpc["id"] != message["id"] || rpc["jsonrpc"] != "2.0" {
                    return Err("Unexpected JSON-RPC response".into());
                }
                if init && rpc["error"].is_null() {
                    let version = rpc["result"]["protocolVersion"]
                        .as_str()
                        .ok_or("Missing protocol version")?
                        .to_owned();
                    let id = session_header_id.ok_or("Missing MCP session ID")?;
                    newly_initialized = Some(SessionInfo { id, version });
                }
                rpc
            };
            if rpc["id"] != message["id"] || rpc["jsonrpc"] != "2.0" {
                return Err("Unexpected JSON-RPC response".into());
            }
            Ok(rpc)
        })?;
        let raw_send_us = timings.transport_us;
        timings.transport_us = (raw_send_us - wire_timings.server_compute_us()).max(0.0);
        timings.queue_us += wire_timings.queue_us;
        timings.serialization_us += wire_timings.serialization_us;
        timings.access_check_us += wire_timings.access_check_us;
        timings.credential_us += wire_timings.credential_us;
        timings.preparation_us += wire_timings.preparation_us;
        timings.local_rebind_us += wire_timings.local_rebind_us;
        timings.prepare_call_us += wire_timings.prepare_call_us;
        timings.submit_call_us += wire_timings.submit_call_us;
        timings.verification_us += wire_timings.verification_us;
        timings.retry_us += wire_timings.retry_us;
        timings.storage_us += wire_timings.storage_us;
        timings.snapshot_publish_us += wire_timings.snapshot_publish_us;
        timings.retries = timings.retries.saturating_add(wire_timings.retries);
        timings.reconciliations = timings
            .reconciliations
            .saturating_add(wire_timings.reconciliations);
        timings.cache_hits = timings.cache_hits.saturating_add(wire_timings.cache_hits);
        timings.cache_misses = timings
            .cache_misses
            .saturating_add(wire_timings.cache_misses);
        timings.request_bytes = timings
            .request_bytes
            .saturating_add(wire_timings.request_bytes);
        timings.response_bytes = timings
            .response_bytes
            .saturating_add(wire_timings.response_bytes);
        timings.prepare_request_bytes = timings
            .prepare_request_bytes
            .saturating_add(wire_timings.prepare_request_bytes);
        timings.prepare_response_bytes = timings
            .prepare_response_bytes
            .saturating_add(wire_timings.prepare_response_bytes);
        timings.submit_request_bytes = timings
            .submit_request_bytes
            .saturating_add(wire_timings.submit_request_bytes);
        timings.submit_response_bytes = timings
            .submit_response_bytes
            .saturating_add(wire_timings.submit_response_bytes);
        if let Some(uri) = sub_uri {
            if result["error"].is_null() {
                let mut subs = self
                    .subscriptions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if method == "resources/subscribe" {
                    subs.insert(uri);
                } else {
                    subs.remove(&uri);
                }
            }
        }
        if init {
            if let Some(session_info) = newly_initialized {
                let initial_stream = self
                    .sse_http
                    .get(&self.url)
                    .header("Authorization", &self.auth)
                    .header("Accept", "text/event-stream")
                    .header(SESSION, &session_info.id)
                    .header(PROTOCOL, &session_info.version)
                    .call()
                    .map_err(|e| e.to_string())?;
                if initial_stream.status() != 200 {
                    return Err("Unable to open MCP event stream".into());
                }
                *self
                    .session
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(session_info.clone());
                self.connection_state
                    .store(ConnectionState::Connected.to_u8(), Ordering::SeqCst);
                let listener = Arc::clone(&self.listener);
                let sse_http = self.sse_http.clone();
                let url = self.url.clone();
                let auth = self.auth.clone();
                let id = session_info.id;
                let version = session_info.version;
                let state = Arc::clone(&self.connection_state);
                let shutdown = Arc::clone(&self.shutdown);
                let subscriptions = Arc::clone(&self.subscriptions);
                let reconnect = self.reconnect;

                let _ = thread::Builder::new()
                    .name("ket-agent-sse".into())
                    .spawn(move || {
                        let notify = |event: Value| emit_notification(&listener, event);
                        let mut current_stream = Some(initial_stream);
                        let mut last_event_id: Option<String> = None;
                        loop {
                            let Some(stream) = current_stream.take() else {
                                break;
                            };
                            let disconnect_reason = match consume_sse_stream(
                                stream,
                                &notify,
                                &shutdown,
                                &mut last_event_id,
                            ) {
                                Ok(()) => {
                                    state.store(
                                        ConnectionState::Disconnected.to_u8(),
                                        Ordering::SeqCst,
                                    );
                                    return;
                                }
                                Err(reason) => reason,
                            };
                            if shutdown.load(Ordering::SeqCst) {
                                state.store(
                                    ConnectionState::Disconnected.to_u8(),
                                    Ordering::SeqCst,
                                );
                                return;
                            }

                            let mut attempt: usize = 0;
                            let mut last_reason = disconnect_reason;
                            loop {
                                if shutdown.load(Ordering::SeqCst) {
                                    state.store(
                                        ConnectionState::Disconnected.to_u8(),
                                        Ordering::SeqCst,
                                    );
                                    return;
                                }
                                attempt += 1;
                                if let Some(max) = reconnect.max_attempts {
                                    if attempt > max {
                                        state.store(
                                            ConnectionState::Disconnected.to_u8(),
                                            Ordering::SeqCst,
                                        );
                                        notify(json!({
                                            "jsonrpc": "2.0",
                                            "method": CONNECTION_NOTIFICATION_METHOD,
                                            "params": {
                                                "state": ConnectionState::Disconnected.as_str(),
                                                "attempt": attempt.saturating_sub(1),
                                                "reason": last_reason,
                                            }
                                        }));
                                        return;
                                    }
                                }
                                let delay = backoff_with_jitter(reconnect, attempt);
                                state.store(
                                    ConnectionState::Reconnecting.to_u8(),
                                    Ordering::SeqCst,
                                );
                                notify(json!({
                                    "jsonrpc": "2.0",
                                    "method": CONNECTION_NOTIFICATION_METHOD,
                                    "params": {
                                        "state": ConnectionState::Reconnecting.as_str(),
                                        "attempt": attempt,
                                        "reason": last_reason,
                                        "retryAfterMs": u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                                    }
                                }));
                                if !sleep_interruptible(&shutdown, delay) {
                                    state.store(
                                        ConnectionState::Disconnected.to_u8(),
                                        Ordering::SeqCst,
                                    );
                                    return;
                                }
                                let mut reconnect_req = sse_http
                                    .get(&url)
                                    .header("Authorization", &auth)
                                    .header("Accept", "text/event-stream")
                                    .header(SESSION, &id)
                                    .header(PROTOCOL, &version);
                                if let Some(ref last_id) = last_event_id {
                                    reconnect_req = reconnect_req.header("Last-Event-ID", last_id);
                                }
                                match reconnect_req.call() {
                                    Ok(resp) if resp.status() == 200 => {
                                        state.store(
                                            ConnectionState::Connected.to_u8(),
                                            Ordering::SeqCst,
                                        );
                                        notify(json!({
                                            "jsonrpc": "2.0",
                                            "method": CONNECTION_NOTIFICATION_METHOD,
                                            "params": {
                                                "state": ConnectionState::Connected.as_str(),
                                                "attempt": 0,
                                                "reconnected": true,
                                                "refreshRequired": true,
                                            }
                                        }));
                                        let uris: Vec<String> = subscriptions
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .iter()
                                            .cloned()
                                            .collect();
                                        for uri in uris {
                                            notify(json!({
                                                "jsonrpc": "2.0",
                                                "method": "notifications/resources/updated",
                                                "params": {
                                                    "uri": uri,
                                                    "reason": "reconnected",
                                                }
                                            }));
                                        }
                                        current_stream = Some(resp);
                                        break;
                                    }
                                    Ok(resp)
                                        if matches!(
                                            resp.status().as_u16(),
                                            401 | 403 | 404
                                        ) =>
                                    {
                                        state.store(
                                            ConnectionState::Disconnected.to_u8(),
                                            Ordering::SeqCst,
                                        );
                                        notify(json!({
                                            "jsonrpc": "2.0",
                                            "method": CONNECTION_NOTIFICATION_METHOD,
                                            "params": {
                                                "state": ConnectionState::Disconnected.as_str(),
                                                "attempt": attempt,
                                                "reason": format!(
                                                    "MCP event stream rejected with HTTP {}",
                                                    resp.status().as_u16()
                                                ),
                                            }
                                        }));
                                        return;
                                    }
                                    Ok(resp) => {
                                        last_reason = format!(
                                            "MCP event stream reconnect HTTP {}",
                                            resp.status().as_u16()
                                        );
                                    }
                                    Err(err) => {
                                        last_reason =
                                            format!("MCP event stream reconnect error: {err}");
                                    }
                                }
                            }
                        }
                    });
            }
        }
        Ok((result, timings))
    }

    /// Idempotently terminate the MCP session, stop the SSE stream, and clear cached state.
    pub fn close_session(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.connection_state
            .store(ConnectionState::Disconnected.to_u8(), Ordering::SeqCst);
        self.signer.clear_cache();
        let session = self
            .session
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(session) = session {
            let _ = self
                .http
                .delete(&self.url)
                .header("Authorization", &self.auth)
                .header(SESSION, &session.id)
                .header(PROTOCOL, &session.version)
                .config()
                .timeout_global(Some(Duration::from_secs(2)))
                .build()
                .call();
        }
    }
}

impl Drop for AgentClient {
    fn drop(&mut self) {
        self.close_session();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_crypto::{issue_signed_cert, ActorKeyPair};
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    fn test_signer() -> AgentSigner {
        let ca = ActorKeyPair::generate("test-ca").unwrap();
        let kp = ActorKeyPair::generate("test-agent").unwrap();
        let cert = issue_signed_cert(
            &ca,
            "cert-sse-1",
            "test-agent",
            &kp.public_key_b64,
            0,
            u64::MAX,
            vec!["*".into()],
        )
        .unwrap();
        AgentSigner::new(kp, cert).unwrap()
    }

    fn read_http_request(stream: &std::net::TcpStream) -> (String, String) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut content_length = 0usize;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header == "\r\n" || header == "\n" || header.is_empty() {
                break;
            }
            if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            std::io::Read::read_exact(&mut reader, &mut body).unwrap();
        }
        (request_line, String::from_utf8_lossy(&body).into_owned())
    }

    #[test]
    fn backoff_with_jitter_is_exponential_and_bounded() {
        let cfg = ReconnectConfig {
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(100),
            max_attempts: None,
        };
        for attempt in 1..=12 {
            let d = backoff_with_jitter(cfg, attempt);
            assert!(d >= Duration::from_millis(1));
            assert!(
                d <= cfg.max_backoff,
                "attempt {attempt} exceeded max_backoff: {d:?}"
            );
        }
    }

    #[test]
    fn reconnects_after_clean_sse_eof_refreshes_subscriptions_and_delivers_live_events() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sse_hits = Arc::new(AtomicUsize::new(0));
        let sse_hits_srv = Arc::clone(&sse_hits);
        let release_first_eof = Arc::new(AtomicBool::new(false));
        let release_first_eof_srv = Arc::clone(&release_first_eof);
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_srv = Arc::clone(&server_stop);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let mut handlers = Vec::new();
            while !server_stop_srv.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let sse_hits_c = Arc::clone(&sse_hits_srv);
                        let release_c = Arc::clone(&release_first_eof_srv);
                        let stop_c = Arc::clone(&server_stop_srv);
                        handlers.push(thread::spawn(move || {
                            let (req_line, body) = read_http_request(&sock);
                            if req_line.starts_with("POST /mcp") {
                                let req: Value = serde_json::from_str(&body).unwrap();
                                let resp_body = if req["method"] == "initialize" {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": req["id"],
                                        "result": {
                                            "protocolVersion": "2025-06-18",
                                            "capabilities": { "resources": { "subscribe": true } },
                                            "serverInfo": { "name": "mock", "version": "1" }
                                        }
                                    })
                                    .to_string()
                                } else {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": req["id"],
                                        "result": {}
                                    })
                                    .to_string()
                                };
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    resp_body.len(),
                                    resp_body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            } else if req_line.starts_with("GET /mcp") {
                                let hit = sse_hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                                if hit == 1 {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                                    );
                                    let ev1 = json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/resources/updated",
                                        "params": { "uri": "ket://frontier" }
                                    });
                                    let _ = sock.write_all(format!("data: {ev1}\n\n").as_bytes());
                                    let _ = sock.flush();
                                    while !release_c.load(Ordering::SeqCst)
                                        && !stop_c.load(Ordering::SeqCst)
                                    {
                                        thread::sleep(Duration::from_millis(10));
                                    }
                                } else if hit == 2 {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                } else {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                                    );
                                    let ev2 = json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/resources/updated",
                                        "params": { "uri": "ket://status" }
                                    });
                                    let _ = sock.write_all(format!("data: {ev2}\n\n").as_bytes());
                                    let _ = sock.flush();
                                    while !stop_c.load(Ordering::SeqCst) {
                                        thread::sleep(Duration::from_millis(20));
                                    }
                                }
                            } else if req_line.starts_with("DELETE /mcp") {
                                let _ = sock.write_all(
                                    b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                                );
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let (tx, rx) = mpsc::channel::<Value>();
        let mut client = AgentClient::new(
            &format!("http://127.0.0.1:{port}"),
            "test-token-123",
            test_signer(),
            move |msg| {
                let _ = tx.send(msg);
            },
        )
        .unwrap()
        .with_reconnect_config(ReconnectConfig {
            initial_backoff: Duration::from_millis(15),
            max_backoff: Duration::from_millis(60),
            max_attempts: None,
        });

        let init = client
            .request(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(client.connection_state(), ConnectionState::Connected);

        client
            .request(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/subscribe",
                "params": { "uri": "ket://frontier" }
            }))
            .unwrap();

        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(first["method"], "notifications/resources/updated");
        assert_eq!(first["params"]["uri"], "ket://frontier");

        release_first_eof.store(true, Ordering::SeqCst);

        let mut saw_reconnecting = false;
        let mut saw_reconnected = false;
        let mut saw_refresh = false;
        let mut saw_post_reconnect_live = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !(saw_reconnecting && saw_reconnected && saw_refresh && saw_post_reconnect_live) {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for SSE reconnect sequence"
            );
            let ev = rx.recv_timeout(remaining).unwrap();
            if ev["method"] == CONNECTION_NOTIFICATION_METHOD {
                match ev["params"]["state"].as_str() {
                    Some("reconnecting") => saw_reconnecting = true,
                    Some("connected") if ev["params"]["reconnected"] == true => {
                        assert_eq!(ev["params"]["refreshRequired"], true);
                        saw_reconnected = true;
                    }
                    _ => {}
                }
            } else if ev["method"] == "notifications/resources/updated" {
                if ev["params"]["uri"] == "ket://frontier"
                    && ev["params"]["reason"] == "reconnected"
                {
                    saw_refresh = true;
                } else if ev["params"]["uri"] == "ket://status" {
                    saw_post_reconnect_live = true;
                }
            }
        }

        assert_eq!(client.connection_state(), ConnectionState::Connected);
        assert!(sse_hits.load(Ordering::SeqCst) >= 3);

        server_stop.store(true, Ordering::SeqCst);
        drop(client);
        let _ = srv.join();
    }

    #[test]
    fn transitions_to_disconnected_on_non_recoverable_404_session_expiry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sse_hits = Arc::new(AtomicUsize::new(0));
        let sse_hits_srv = Arc::clone(&sse_hits);
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_srv = Arc::clone(&server_stop);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let mut handlers = Vec::new();
            while !server_stop_srv.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let sse_hits_c = Arc::clone(&sse_hits_srv);
                        handlers.push(thread::spawn(move || {
                            let (req_line, body) = read_http_request(&sock);
                            if req_line.starts_with("POST /mcp") {
                                let req: Value = serde_json::from_str(&body).unwrap();
                                let resp_body = json!({
                                    "jsonrpc": "2.0",
                                    "id": req["id"],
                                    "result": {
                                        "protocolVersion": "2025-06-18",
                                        "capabilities": {}
                                    }
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-404\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    resp_body.len(),
                                    resp_body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            } else if req_line.starts_with("GET /mcp") {
                                let hit = sse_hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                                if hit == 1 {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                                    );
                                } else {
                                    let _ = sock.write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                }
                            } else if req_line.starts_with("DELETE /mcp") {
                                let _ = sock.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n",
                                );
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let (tx, rx) = mpsc::channel::<Value>();
        let mut client = AgentClient::new(
            &format!("http://127.0.0.1:{port}"),
            "test-token-404",
            test_signer(),
            move |msg| {
                let _ = tx.send(msg);
            },
        )
        .unwrap()
        .with_reconnect_config(ReconnectConfig {
            initial_backoff: Duration::from_millis(15),
            max_backoff: Duration::from_millis(30),
            max_attempts: None,
        });

        client
            .request(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .unwrap();

        let mut saw_reconnecting = false;
        let mut saw_disconnected = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !(saw_reconnecting && saw_disconnected) {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for disconnected state"
            );
            let ev = rx.recv_timeout(remaining).unwrap();
            if ev["method"] == CONNECTION_NOTIFICATION_METHOD {
                match ev["params"]["state"].as_str() {
                    Some("reconnecting") => saw_reconnecting = true,
                    Some("disconnected") => {
                        assert!(ev["params"]["reason"]
                            .as_str()
                            .unwrap_or("")
                            .contains("404"));
                        saw_disconnected = true;
                    }
                    _ => {}
                }
            }
        }

        assert_eq!(client.connection_state(), ConnectionState::Disconnected);
        server_stop.store(true, Ordering::SeqCst);
        drop(client);
        let _ = srv.join();
    }
}
