//! Reproducible authenticated MCP latency benchmark suite (`ket bench --suite mcp`).
//!
//! Compares direct stdio, persistent loopback Streamable HTTP, authenticated
//! `ket agent-proxy`, and the in-process Rust SDK (`ket_agent::AgentClient`)
//! across the 1k–1M node scale ladder (or the small deterministic `--ci-fixture`)
//! with real operations, phase-level timing breakdowns, controlled loopback
//! latency injection, cache-state pinning, and error/timeout accounting.

use super::mcp_relay::LoopbackLatencyRelay;
use super::scale::{rss, tiers};
use super::{micros, CacheState, Report, Result, SeedMode, Suite};
use ket_agent::{AgentClient, AgentSigner};
use ket_core::{
    Contract, Edge, EdgeKind, KetRepo, NodeKind, PhaseTimings, SemanticGraph, SemanticNode,
    PHASE_TIMINGS_HEADER,
};
use ket_crypto::{sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MCP_VERSION: &str = "2025-06-18";
const AUTH_STDIO_CONTROL: &str = "control:stdio-no-read-sig-no-bearer";
const AUTH_STDIO_SIGNED: &str = "full-auth:stdio+ml-dsa-87";
const AUTH_HTTP_CONTROL: &str = "control:http-bearer-no-read-sig";
const AUTH_HTTP_SIGNED: &str = "full-auth:http-bearer+ml-dsa-87";
const AUTH_PROXY_SIGNED: &str = "full-auth:proxy-stdio->http-bearer+ml-dsa-87";
const AUTH_SDK_RUST: &str = "full-auth:rust-sdk-http-bearer+ml-dsa-87";

struct BenchTimingsGuard;

impl BenchTimingsGuard {
    fn activate() -> Self {
        ket_daemon::server::set_bench_timings_enabled(true);
        Self
    }
}

impl Drop for BenchTimingsGuard {
    fn drop(&mut self) {
        ket_daemon::server::set_bench_timings_enabled(false);
    }
}

#[derive(Debug, Clone, Serialize)]
struct RedactedTrial {
    size: usize,
    workload: &'static str,
    system: &'static str,
    auth_label: &'static str,
    cache_state: &'static str,
    injected_rtt_ms: u64,
    trial: usize,
    ok: bool,
    timeout: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<String>,
    elapsed_us: f64,
    phases: PhaseTimings,
}

#[derive(Debug, Clone)]
struct SampleOutcome {
    elapsed_us: f64,
    ok: bool,
    timeout: bool,
    error_kind: Option<String>,
    phases: PhaseTimings,
}

fn sanitize_error(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for token in msg.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if token.starts_with('/') || token.contains(":\\") {
            out.push_str("<redacted-path>");
        } else {
            out.push_str(token);
        }
    }
    out
}

impl SampleOutcome {
    #[allow(clippy::large_types_passed_by_value)]
    const fn success(elapsed_us: f64, phases: PhaseTimings) -> Self {
        Self {
            elapsed_us,
            ok: true,
            timeout: false,
            error_kind: None,
            phases,
        }
    }

    #[allow(clippy::large_types_passed_by_value)]
    fn error(
        elapsed_us: f64,
        kind: impl Into<String>,
        timeout: bool,
        phases: PhaseTimings,
    ) -> Self {
        let raw = kind.into();
        Self {
            elapsed_us,
            ok: false,
            timeout,
            error_kind: Some(sanitize_error(&raw)),
            phases,
        }
    }
}

fn nearest_rank(sorted: &[f64], p: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = (sorted.len() * p).div_ceil(100).saturating_sub(1);
    Some(sorted[idx.min(sorted.len() - 1)])
}

fn mean(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    Some(values.iter().sum::<f64>() / values.len() as f64)
}

#[allow(clippy::too_many_arguments)]
fn record_row(
    report: &mut Report<'_>,
    raw_samples: &mut Vec<RedactedTrial>,
    size: usize,
    workload: &'static str,
    system: &'static str,
    auth_label: &'static str,
    cache_state: &'static str,
    injected_rtt_ms: u64,
    outcomes: &[SampleOutcome],
    extra: BTreeMap<&'static str, Value>,
) {
    for (idx, item) in outcomes.iter().enumerate() {
        raw_samples.push(RedactedTrial {
            size,
            workload,
            system,
            auth_label,
            cache_state,
            injected_rtt_ms,
            trial: idx + 1,
            ok: item.ok,
            timeout: item.timeout,
            error_kind: item.error_kind.clone(),
            elapsed_us: item.elapsed_us,
            phases: item.phases,
        });
    }
    let mut ok_latencies: Vec<f64> = outcomes
        .iter()
        .filter(|o| o.ok)
        .map(|o| o.elapsed_us)
        .collect();
    ok_latencies.sort_by(f64::total_cmp);

    let trials = outcomes.len();
    let ok_count = ok_latencies.len();
    let timeout_count = outcomes.iter().filter(|o| o.timeout).count();
    let error_count = outcomes.iter().filter(|o| !o.ok && !o.timeout).count();
    let total_ok_secs: f64 = ok_latencies.iter().sum::<f64>() / 1e6;
    let throughput_ops_s = if total_ok_secs > 0.0 {
        Some(ok_count as f64 / total_ok_secs)
    } else {
        None
    };

    let denom = outcomes.len().max(1) as f64;
    let mut agg = PhaseTimings::default();
    for o in outcomes {
        agg.add_assign(&o.phases);
    }

    let mut map = serde_json::Map::new();
    map.insert("auth_label".into(), json!(auth_label));
    map.insert("cache_state".into(), json!(cache_state));
    map.insert("injected_rtt_ms".into(), json!(injected_rtt_ms));
    map.insert("trials".into(), json!(trials));
    map.insert("ok_count".into(), json!(ok_count));
    map.insert("error_count".into(), json!(error_count));
    map.insert("timeout_count".into(), json!(timeout_count));
    map.insert("p50_us".into(), json!(nearest_rank(&ok_latencies, 50)));
    map.insert("p95_us".into(), json!(nearest_rank(&ok_latencies, 95)));
    map.insert("p99_us".into(), json!(nearest_rank(&ok_latencies, 99)));
    map.insert("mean_us".into(), json!(mean(&ok_latencies)));
    map.insert("throughput_ops_s".into(), json!(throughput_ops_s));
    map.insert("round_trips".into(), json!(agg.round_trips as f64 / denom));
    map.insert(
        "request_bytes".into(),
        json!(agg.request_bytes as f64 / denom),
    );
    map.insert(
        "response_bytes".into(),
        json!(agg.response_bytes as f64 / denom),
    );
    map.insert(
        "total_bytes".into(),
        json!((agg.request_bytes + agg.response_bytes) as f64 / denom),
    );
    map.insert("rss_bytes".into(), json!(rss()));
    map.insert("queue_us".into(), json!(agg.queue_us / denom));
    map.insert("transport_us".into(), json!(agg.transport_us / denom));
    map.insert(
        "serialization_us".into(),
        json!(agg.serialization_us / denom),
    );
    map.insert("access_check_us".into(), json!(agg.access_check_us / denom));
    map.insert("credential_us".into(), json!(agg.credential_us / denom));
    map.insert("signing_us".into(), json!(agg.signing_us / denom));
    map.insert("preparation_us".into(), json!(agg.preparation_us / denom));
    map.insert("local_rebind_us".into(), json!(agg.local_rebind_us / denom));
    map.insert("prepare_call_us".into(), json!(agg.prepare_call_us / denom));
    map.insert("submit_call_us".into(), json!(agg.submit_call_us / denom));
    map.insert(
        "prepare_request_bytes".into(),
        json!(agg.prepare_request_bytes as f64 / denom),
    );
    map.insert(
        "prepare_response_bytes".into(),
        json!(agg.prepare_response_bytes as f64 / denom),
    );
    map.insert(
        "submit_request_bytes".into(),
        json!(agg.submit_request_bytes as f64 / denom),
    );
    map.insert(
        "submit_response_bytes".into(),
        json!(agg.submit_response_bytes as f64 / denom),
    );
    map.insert("cache_hits".into(), json!(agg.cache_hits as f64 / denom));
    map.insert(
        "cache_misses".into(),
        json!(agg.cache_misses as f64 / denom),
    );
    map.insert(
        "reconciliations".into(),
        json!(agg.reconciliations as f64 / denom),
    );
    map.insert("verification_us".into(), json!(agg.verification_us / denom));
    map.insert("retry_us".into(), json!(agg.retry_us / denom));
    map.insert("retries".into(), json!(agg.retries as f64 / denom));
    map.insert("storage_us".into(), json!(agg.storage_us / denom));
    map.insert(
        "snapshot_publish_us".into(),
        json!(agg.snapshot_publish_us / denom),
    );
    map.insert("model_us".into(), json!(agg.model_us / denom));
    for (k, v) in extra {
        map.insert(k.into(), v);
    }

    report.row(Suite::Mcp, workload, size, system, Value::Object(map));
}

struct ActorCred {
    key: ActorKeyPair,
    cert: ShortLivedCert,
    key_path: PathBuf,
    cert_path: PathBuf,
}

impl ActorCred {
    fn signer(&self) -> Result<AgentSigner> {
        Ok(AgentSigner::new(self.key.clone(), self.cert.clone())?)
    }
}

struct TierFixture {
    _dir: tempfile::TempDir,
    workspace_dir: PathBuf,
    timings_dir: PathBuf,
    ket_bin: PathBuf,
    relay: LoopbackLatencyRelay,
    daemon: KetHttpDaemon,
    primary: ActorCred,
    publisher: ActorCred,
    workers: Vec<ActorCred>,
    disk_seeded: bool,
    daemon_open_us: f64,
    graph_build_us: f64,
    persist_us: f64,
}

fn issue_actor(
    ca: &ActorKeyPair,
    cred_dir: &Path,
    actor_id: &str,
    track: &str,
) -> Result<ActorCred> {
    let key = ActorKeyPair::generate(actor_id)?;
    let cert = sign_cert(
        ca,
        ShortLivedCert {
            cert_id: format!("bench-cert-{actor_id}"),
            actor_id: actor_id.to_owned(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["m0".into()],
                allowed_tracks: vec![track.to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )?;
    let key_path = cred_dir.join(format!("{actor_id}.key"));
    let cert_path = cred_dir.join(format!("{actor_id}.cert"));
    fs::write(&key_path, serde_json::to_vec(&key)?)?;
    fs::write(&cert_path, serde_json::to_vec(&cert)?)?;
    Ok(ActorCred {
        key,
        cert,
        key_path,
        cert_path,
    })
}

fn build_m0_python_source(count: usize) -> String {
    let mut src = String::new();
    for i in 0..count {
        if i == 0 {
            src.push_str("def f0() -> int:\n    return 0\n\n");
        } else {
            use std::fmt::Write as _;
            let _ = writeln!(src, "def f{i}() -> int:\n    return f{}() + 1\n", i - 1);
        }
    }
    src
}

fn append_background_py_nodes(graph: &mut SemanticGraph, start_idx: usize, total_size: usize) {
    const WIDTH: usize = 50;
    for i in start_idx..total_size {
        let module = format!("m{}", i / WIDTH);
        let mut edges = Vec::new();
        let body = if i.is_multiple_of(WIDTH) {
            format!("def @{{self}}() -> int:\n    return {i}")
        } else {
            edges.push(Edge {
                to: ket_core::SharedStr::from(format!("py_f{}", i - 1)),
                kind: EdgeKind::Calls,
            });
            format!(
                "def @{{self}}() -> int:\n    return @{{py_f{}}}() + 1",
                i - 1
            )
        };
        graph.upsert_node(SemanticNode {
            id: format!("py_f{i}"),
            module: ket_core::SharedStr::new(&module),
            kind: NodeKind::Function,
            name: format!("f{i}"),
            language: "py".into(),
            file_path: Some(ket_core::SharedStr::from(format!("{module}.py"))),
            directive: None,
            order_rank: Some(i as i64),
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("def f{i}() -> int"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body,
            edges,
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
    }
}

fn build_tier_fixture(
    size: usize,
    max_concurrency: usize,
    disk_seeded: bool,
) -> Result<TierFixture> {
    let dir = tempfile::tempdir()?;
    let workspace_dir = dir.path().join("workspace");
    let cred_dir = dir.path().join("creds");
    let timings_dir = dir.path().join("timings");
    fs::create_dir_all(&workspace_dir)?;
    fs::create_dir_all(&cred_dir)?;
    fs::create_dir_all(&timings_dir)?;

    let m0_count = size.min(50);
    fs::write(
        workspace_dir.join("m0.py"),
        build_m0_python_source(m0_count),
    )?;

    let graph_start = Instant::now();
    let mut ws = KetWorkspaceServer::new(&workspace_dir, None, McpProfile::Agent)?;
    let mut full_graph = ws.genesis_graph.clone();
    if size > m0_count {
        append_background_py_nodes(&mut full_graph, m0_count, size);
    }
    let graph_build_us = micros(graph_start);

    let ca = ActorKeyPair::generate("bench-ca")?;
    ws.add_trusted_ca(&ca);
    let default_track = ws.default_landing_track();
    let primary = issue_actor(&ca, &cred_dir, "agent0", &default_track)?;
    let publisher = issue_actor(&ca, &cred_dir, "publisher", &default_track)?;
    let mut workers = Vec::with_capacity(max_concurrency);
    for idx in 1..=max_concurrency {
        workers.push(issue_actor(
            &ca,
            &cred_dir,
            &format!("worker{idx}"),
            &default_track,
        )?);
    }
    ws.genesis_graph = full_graph.clone();
    ws.repo = KetRepo::new(full_graph, vec![]);

    let persist_start = Instant::now();
    if disk_seeded {
        let _ = ws
            .object_store
            .write_checkpoint("genesis", 0, 0, &ws.genesis_graph)?;
        ws.persist_all()?;
    }
    let persist_us = micros(persist_start);

    let daemon_start = Instant::now();
    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared, 0)?;
    let daemon_open_us = micros(daemon_start);

    let relay = LoopbackLatencyRelay::start(&daemon.addr, 0)?;
    let ket_bin = std::env::current_exe()?;

    Ok(TierFixture {
        _dir: dir,
        workspace_dir,
        timings_dir,
        ket_bin,
        daemon,
        relay,
        primary,
        publisher,
        workers,
        disk_seeded,
        daemon_open_us,
        graph_build_us,
        persist_us,
    })
}

struct JsonRpcPipeClient {
    child: Child,
    stdin: ChildStdin,
    responses: Receiver<Value>,
    notifications: Receiver<Value>,
    timings_log: PathBuf,
    timings_cursor: usize,
    next_id: u64,
    timeout: Duration,
}

impl JsonRpcPipeClient {
    fn spawn(
        ket_bin: &Path,
        args: &[&str],
        envs: &[(&str, &str)],
        timings_log: PathBuf,
        timeout: Duration,
    ) -> Result<Self> {
        let mut cmd = Command::new(ket_bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or("missing child stdin")?;
        let stdout = child.stdout.take().ok_or("missing child stdout")?;
        let (resp_tx, resp_rx) = mpsc::channel();
        let (notif_tx, notif_rx) = mpsc::channel();
        thread::Builder::new()
            .name("ket-bench-pipe-reader".into())
            .spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(&line) {
                        if val.get("id").is_some() {
                            let _ = resp_tx.send(val);
                        } else {
                            let _ = notif_tx.send(val);
                        }
                    }
                }
            })?;
        Ok(Self {
            child,
            stdin,
            responses: resp_rx,
            notifications: notif_rx,
            timings_log,
            timings_cursor: 0,
            next_id: 0,
            timeout,
        })
    }

    const fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn send_notification(&mut self, msg: &Value) -> std::result::Result<usize, String> {
        let mut bytes = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        self.stdin
            .write_all(&bytes)
            .and_then(|()| self.stdin.flush())
            .map_err(|e| e.to_string())?;
        Ok(bytes.len())
    }

    fn send_raw_rpc(
        &mut self,
        msg: &Value,
    ) -> std::result::Result<(Value, PhaseTimings), (String, bool)> {
        let ser_start = Instant::now();
        let mut bytes = serde_json::to_vec(msg).map_err(|e| (e.to_string(), false))?;
        let ser_us = micros(ser_start);
        bytes.push(b'\n');
        let req_bytes = bytes.len() as u64;
        let send_start = Instant::now();
        self.stdin
            .write_all(&bytes)
            .and_then(|()| self.stdin.flush())
            .map_err(|e| (e.to_string(), false))?;
        let expected_id = msg.get("id").cloned();
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(("pipe timeout".into(), true));
            }
            match self.responses.recv_timeout(remaining) {
                Ok(resp) => {
                    if expected_id.is_none() || resp.get("id") == expected_id.as_ref() {
                        let raw_us = micros(send_start);
                        let resp_bytes = resp.to_string().len() as u64;
                        let mut timings = self.drain_timings_for_id(expected_id.as_ref());
                        timings.serialization_us += ser_us;
                        timings.request_bytes = timings.request_bytes.max(req_bytes);
                        timings.response_bytes = timings.response_bytes.max(resp_bytes);
                        timings.round_trips = timings.round_trips.max(1);
                        if timings.transport_us == 0.0 {
                            timings.transport_us = (raw_us - timings.server_compute_us()).max(0.0);
                        } else {
                            let pipe_overhead = (raw_us
                                - timings.server_compute_us()
                                - timings.signing_us
                                - timings.transport_us)
                                .max(0.0);
                            timings.transport_us += pipe_overhead;
                        }
                        return Ok((resp, timings));
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Err(("pipe timeout".into(), true)),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(("pipe closed unexpectedly".into(), false));
                }
            }
        }
    }

    fn drain_timings_for_id(&mut self, expected_id: Option<&Value>) -> PhaseTimings {
        let Ok(file) = File::open(&self.timings_log) else {
            return PhaseTimings::default();
        };
        let reader = BufReader::new(file);
        let lines: Vec<String> = reader
            .lines()
            .skip(self.timings_cursor)
            .map_while(std::result::Result::ok)
            .collect();
        self.timings_cursor += lines.len();
        let mut combined = PhaseTimings::default();
        for line in lines {
            if let Ok(entry) = serde_json::from_str::<Value>(&line) {
                if expected_id.is_none() || entry.get("id") == expected_id {
                    if let Ok(t) = serde_json::from_value::<PhaseTimings>(entry["timings"].clone())
                    {
                        combined.add_assign(&t);
                    }
                }
            }
        }
        combined
    }

    fn initialize(&mut self) -> std::result::Result<(Value, PhaseTimings), (String, bool)> {
        let id = self.next_id();
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "ket-bench", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let (resp, t) = self.send_raw_rpc(&req)?;
        self.send_notification(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .map_err(|e| (e, false))?;
        Ok((resp, t))
    }

    fn drain_notifications(&self) {
        while self.notifications.try_recv().is_ok() {}
    }

    fn wait_resource_update(&self, uri: &str, timeout: Duration) -> std::result::Result<(), bool> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(true);
            }
            match self.notifications.recv_timeout(remaining) {
                Ok(msg) => {
                    if msg["method"] == "notifications/resources/updated"
                        && msg["params"]["uri"] == uri
                    {
                        return Ok(());
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Err(true),
                Err(RecvTimeoutError::Disconnected) => return Err(false),
            }
        }
    }
}

impl Drop for JsonRpcPipeClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct DirectHttpSession {
    http: ureq::Agent,
    url: String,
    auth: String,
    session_id: Option<String>,
    version: String,
    next_id: u64,
}

impl DirectHttpSession {
    fn new(origin: &str, token: &str, timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(timeout.min(Duration::from_secs(5))))
            .timeout_global(Some(timeout))
            .build();
        Self {
            http: config.into(),
            url: format!("{}/mcp", origin.trim_end_matches('/')),
            auth: format!("Bearer {token}"),
            session_id: None,
            version: MCP_VERSION.into(),
            next_id: 0,
        }
    }

    const fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn send_one(
        &mut self,
        message: &Value,
    ) -> std::result::Result<(Value, PhaseTimings), (String, bool)> {
        let mut timings = PhaseTimings::default();
        let ser_start = Instant::now();
        let body = serde_json::to_vec(message).map_err(|e| (e.to_string(), false))?;
        let ser_us = micros(ser_start);
        timings.request_bytes = body.len() as u64;
        timings.round_trips = 1;

        let mut post = self
            .http
            .post(&self.url)
            .header("Authorization", &self.auth)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json");
        if let Some(id) = &self.session_id {
            post = post
                .header("Mcp-Session-Id", id)
                .header("MCP-Protocol-Version", &self.version);
        }
        let send_start = Instant::now();
        let mut response = post.send(&body).map_err(|e| {
            let msg = e.to_string();
            let is_timeout = msg.to_ascii_lowercase().contains("timeout")
                || msg.to_ascii_lowercase().contains("timed out");
            (msg, is_timeout)
        })?;
        let mut server_t = PhaseTimings::default();
        if let Some(h) = response
            .headers()
            .get(PHASE_TIMINGS_HEADER)
            .and_then(|v| v.to_str().ok())
        {
            if let Ok(parsed) = serde_json::from_str::<PhaseTimings>(h) {
                server_t = parsed;
            }
        }
        if response.status() == 202 && message.get("id").is_none() {
            let raw_us = micros(send_start);
            timings.add_assign(&server_t);
            timings.serialization_us += ser_us;
            timings.transport_us = (raw_us - server_t.server_compute_us()).max(0.0);
            return Ok((Value::Null, timings));
        }
        if response.status() != 200 {
            return Err((format!("HTTP {}", response.status()), false));
        }
        let raw_body = response
            .body_mut()
            .with_config()
            .limit(128 * 1024 * 1024)
            .read_to_vec()
            .map_err(|e| {
                let msg = e.to_string();
                let is_timeout = msg.to_ascii_lowercase().contains("timeout")
                    || msg.to_ascii_lowercase().contains("timed out");
                (msg, is_timeout)
            })?;
        let raw_us = micros(send_start);
        timings.response_bytes = raw_body.len() as u64;
        let deser_start = Instant::now();
        let rpc: Value = serde_json::from_slice(&raw_body).map_err(|e| (e.to_string(), false))?;
        let deser_us = micros(deser_start);

        if message["method"] == "initialize" && rpc["error"].is_null() {
            if let Some(ver) = rpc["result"]["protocolVersion"].as_str() {
                ver.clone_into(&mut self.version);
            }
            if let Some(sid) = response
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
            {
                self.session_id = Some(sid.to_owned());
            }
        }

        timings.add_assign(&server_t);
        timings.serialization_us += ser_us + deser_us;
        timings.transport_us = (raw_us - server_t.server_compute_us()).max(0.0);
        Ok((rpc, timings))
    }

    fn initialize(&mut self) -> std::result::Result<(Value, PhaseTimings), (String, bool)> {
        let id = self.next_id();
        let (resp, mut t) = self.send_one(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "ket-bench-http", "version": env!("CARGO_PKG_VERSION") }
            }
        }))?;
        let (_, t2) =
            self.send_one(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
        t.add_assign(&t2);
        Ok((resp, t))
    }

    fn send_signed(
        &mut self,
        signer: &AgentSigner,
        request: Value,
    ) -> std::result::Result<(Value, PhaseTimings), (String, bool)> {
        let mut wire = PhaseTimings::default();
        let mut last_timeout = false;
        let forwarded = signer.forward_with_timings(request, |msg| match self.send_one(msg) {
            Ok((resp, t)) => {
                wire.add_assign(&t);
                Ok(resp)
            }
            Err((err, is_timeout)) => {
                last_timeout = is_timeout;
                Err(err)
            }
        });
        match forwarded {
            Ok((resp, mut signer_t)) => {
                signer_t.transport_us = wire.transport_us;
                signer_t.queue_us += wire.queue_us;
                signer_t.serialization_us += wire.serialization_us;
                signer_t.access_check_us += wire.access_check_us;
                signer_t.credential_us += wire.credential_us;
                signer_t.preparation_us += wire.preparation_us;
                signer_t.verification_us += wire.verification_us;
                signer_t.retry_us += wire.retry_us;
                signer_t.storage_us += wire.storage_us;
                signer_t.snapshot_publish_us += wire.snapshot_publish_us;
                signer_t.retries = signer_t.retries.saturating_add(wire.retries);
                signer_t.cache_hits = signer_t.cache_hits.saturating_add(wire.cache_hits);
                signer_t.cache_misses = signer_t.cache_misses.saturating_add(wire.cache_misses);
                signer_t.reconciliations = signer_t
                    .reconciliations
                    .saturating_add(wire.reconciliations);
                signer_t.request_bytes = wire.request_bytes;
                signer_t.response_bytes = wire.response_bytes;
                signer_t.round_trips = wire.round_trips.max(signer_t.round_trips);
                Ok((resp, signer_t))
            }
            Err(err) => Err((err, last_timeout)),
        }
    }
}

impl Drop for DirectHttpSession {
    fn drop(&mut self) {
        if let Some(id) = &self.session_id {
            let _ = self
                .http
                .delete(&self.url)
                .header("Authorization", &self.auth)
                .header("Mcp-Session-Id", id)
                .header("MCP-Protocol-Version", &self.version)
                .call();
        }
    }
}

fn send_signed_pipe(
    pipe: &mut JsonRpcPipeClient,
    signer: &AgentSigner,
    request: Value,
) -> std::result::Result<(Value, PhaseTimings), (String, bool)> {
    let mut wire = PhaseTimings::default();
    let mut last_timeout = false;
    let forwarded = signer.forward_with_timings(request, |msg| match pipe.send_raw_rpc(msg) {
        Ok((resp, t)) => {
            wire.add_assign(&t);
            Ok(resp)
        }
        Err((err, is_timeout)) => {
            last_timeout = is_timeout;
            Err(err)
        }
    });
    match forwarded {
        Ok((resp, mut signer_t)) => {
            signer_t.transport_us = wire.transport_us;
            signer_t.queue_us += wire.queue_us;
            signer_t.serialization_us += wire.serialization_us;
            signer_t.access_check_us += wire.access_check_us;
            signer_t.credential_us += wire.credential_us;
            signer_t.preparation_us += wire.preparation_us;
            signer_t.verification_us += wire.verification_us;
            signer_t.retry_us += wire.retry_us;
            signer_t.storage_us += wire.storage_us;
            signer_t.snapshot_publish_us += wire.snapshot_publish_us;
            signer_t.retries = signer_t.retries.saturating_add(wire.retries);
            signer_t.cache_hits = signer_t.cache_hits.saturating_add(wire.cache_hits);
            signer_t.cache_misses = signer_t.cache_misses.saturating_add(wire.cache_misses);
            signer_t.reconciliations = signer_t
                .reconciliations
                .saturating_add(wire.reconciliations);
            signer_t.request_bytes = wire.request_bytes;
            signer_t.response_bytes = wire.response_bytes;
            signer_t.round_trips = wire.round_trips.max(signer_t.round_trips);
            Ok((resp, signer_t))
        }
        Err(err) => Err((err, last_timeout)),
    }
}

fn parse_tool_payload(rpc: &Value) -> std::result::Result<Value, String> {
    if !rpc["error"].is_null() {
        return Err(rpc["error"]["message"]
            .as_str()
            .unwrap_or("JSON-RPC error")
            .to_owned());
    }
    let text = rpc
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .ok_or("Missing MCP tool text content")?;
    serde_json::from_str(text).map_err(|e| format!("Invalid tool JSON payload: {e}"))
}

fn check_tool_ok(rpc: &Value, expected_status: Option<&str>) -> std::result::Result<Value, String> {
    let payload = parse_tool_payload(rpc)?;
    if payload["ok"] != true {
        let status = payload["status"].as_str().unwrap_or("error");
        let reason = payload["reason"]
            .as_str()
            .or_else(|| payload["summary"].as_str())
            .unwrap_or("tool returned ok=false");
        return Err(format!("{status}: {reason}"));
    }
    if let Some(status) = expected_status {
        if payload["status"] != status {
            return Err(format!(
                "expected status '{status}', got '{}'",
                payload["status"].as_str().unwrap_or("unknown")
            ));
        }
    }
    Ok(payload)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn fn0_code(version: usize) -> String {
    format!("def f0() -> int:\n    return {version}")
}

fn fn_chain_code(idx: usize, version: usize) -> String {
    if idx == 0 {
        fn0_code(version)
    } else {
        format!(
            "def f{idx}() -> int:\n    return f{}() + {version}",
            idx - 1
        )
    }
}

fn spawn_stdio_client(
    fixture: &TierFixture,
    tag: &str,
    timeout: Duration,
) -> Result<JsonRpcPipeClient> {
    let log_path = fixture.timings_dir.join(format!("stdio-{tag}.jsonl"));
    let ws_str = fixture.workspace_dir.to_string_lossy().into_owned();
    let log_str = log_path.to_string_lossy().into_owned();
    JsonRpcPipeClient::spawn(
        &fixture.ket_bin,
        &["serve", &ws_str, "--profile", "agent"],
        &[
            ("KET_BENCH_TIMINGS", "1"),
            ("KET_BENCH_STDIO_TIMINGS_LOG", &log_str),
        ],
        log_path,
        timeout,
    )
}

fn spawn_proxy_client(
    fixture: &TierFixture,
    cred: &ActorCred,
    tag: &str,
    timeout: Duration,
) -> Result<JsonRpcPipeClient> {
    let log_path = fixture.timings_dir.join(format!("proxy-{tag}.jsonl"));
    let relay_origin = fixture.relay.origin();
    let cert_str = cred.cert_path.to_string_lossy().into_owned();
    let key_str = cred.key_path.to_string_lossy().into_owned();
    let log_str = log_path.to_string_lossy().into_owned();
    JsonRpcPipeClient::spawn(
        &fixture.ket_bin,
        &[
            "agent-proxy",
            "--daemon",
            &relay_origin,
            "--cert",
            &cert_str,
            "--key",
            &key_str,
        ],
        &[
            ("KET_DAEMON_TOKEN", fixture.daemon.token()),
            ("KET_BENCH_PROXY_TIMINGS_LOG", &log_str),
        ],
        log_path,
        timeout,
    )
}

fn open_sdk_client(
    fixture: &TierFixture,
    cred: &ActorCred,
    timeout: Duration,
) -> Result<(AgentClient, Receiver<Value>, PhaseTimings)> {
    let (tx, rx) = mpsc::channel();
    let mut client = AgentClient::new(
        &fixture.relay.origin(),
        fixture.daemon.token(),
        cred.signer()?,
        move |event| {
            let _ = tx.send(event);
        },
    )?
    .with_request_timeout(timeout);
    let (_, mut t) = client.request_with_timings(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "ket-bench-sdk", "version": env!("CARGO_PKG_VERSION") }
        }
    }))?;
    let (_, t2) = client.request_with_timings(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))?;
    t.add_assign(&t2);
    Ok((client, rx, t))
}

fn measure_startup(
    report: &mut Report<'_>,
    raw_samples: &mut Vec<RedactedTrial>,
    fixture: &TierFixture,
    size: usize,
    samples: usize,
    timeout: Duration,
) {
    fixture.relay.set_rtt_ms(0);
    let startup_trials = if size >= 50_000 {
        1
    } else {
        samples.clamp(1, 5)
    };

    record_row(
        report,
        raw_samples,
        size,
        "Startup",
        "daemon-open",
        "server:in-process-http-daemon",
        "cold",
        0,
        &[SampleOutcome::success(
            fixture.daemon_open_us,
            PhaseTimings {
                storage_us: fixture.persist_us,
                snapshot_publish_us: fixture.daemon_open_us,
                ..PhaseTimings::default()
            },
        )],
        BTreeMap::from([
            ("graph_build_us", json!(fixture.graph_build_us)),
            ("persist_us", json!(fixture.persist_us)),
        ]),
    );

    if fixture.disk_seeded {
        let stdio_timeout = timeout.max(Duration::from_secs(30));
        let mut stdio_ctrl_outcomes = Vec::with_capacity(startup_trials);
        let mut stdio_signed_outcomes = Vec::with_capacity(startup_trials);
        for i in 0..startup_trials {
            let start = Instant::now();
            let res = (|| -> std::result::Result<PhaseTimings, (String, bool)> {
                let mut client =
                    spawn_stdio_client(fixture, &format!("startup-ctrl-{size}-{i}"), stdio_timeout)
                        .map_err(|e| (e.to_string(), false))?;
                let (_, mut t) = client.initialize()?;
                let id = client.next_id();
                let (_, t2) =
                    client.send_raw_rpc(&json!({"jsonrpc":"2.0","id":id,"method":"ping"}))?;
                t.add_assign(&t2);
                Ok(t)
            })();
            let us = micros(start);
            match res {
                Ok(t) => stdio_ctrl_outcomes.push(SampleOutcome::success(us, t)),
                Err((e, to)) => {
                    stdio_ctrl_outcomes.push(SampleOutcome::error(
                        us,
                        e,
                        to,
                        PhaseTimings::default(),
                    ));
                }
            }

            let start = Instant::now();
            let res = (|| -> std::result::Result<PhaseTimings, (String, bool)> {
                let signer = fixture
                    .primary
                    .signer()
                    .map_err(|e| (e.to_string(), false))?;
                let mut client = spawn_stdio_client(
                    fixture,
                    &format!("startup-signed-{size}-{i}"),
                    stdio_timeout,
                )
                .map_err(|e| (e.to_string(), false))?;
                let (_, mut t) = client.initialize()?;
                let id = client.next_id();
                let (_, t2) = send_signed_pipe(
                    &mut client,
                    &signer,
                    json!({"jsonrpc":"2.0","id":id,"method":"ping"}),
                )?;
                t.add_assign(&t2);
                Ok(t)
            })();
            let us = micros(start);
            match res {
                Ok(t) => stdio_signed_outcomes.push(SampleOutcome::success(us, t)),
                Err((e, to)) => {
                    stdio_signed_outcomes.push(SampleOutcome::error(
                        us,
                        e,
                        to,
                        PhaseTimings::default(),
                    ));
                }
            }
        }
        record_row(
            report,
            raw_samples,
            size,
            "Startup",
            "stdio-unauth-control",
            AUTH_STDIO_CONTROL,
            "cold",
            0,
            &stdio_ctrl_outcomes,
            BTreeMap::new(),
        );
        record_row(
            report,
            raw_samples,
            size,
            "Startup",
            "stdio-signed",
            AUTH_STDIO_SIGNED,
            "cold",
            0,
            &stdio_signed_outcomes,
            BTreeMap::new(),
        );
    }

    let mut http_ctrl_outcomes = Vec::with_capacity(startup_trials);
    let mut http_signed_outcomes = Vec::with_capacity(startup_trials);
    let mut proxy_outcomes = Vec::with_capacity(startup_trials);
    let mut sdk_outcomes = Vec::with_capacity(startup_trials);

    for i in 0..startup_trials {
        let start = Instant::now();
        let res = (|| -> std::result::Result<PhaseTimings, (String, bool)> {
            let mut http =
                DirectHttpSession::new(&fixture.relay.origin(), fixture.daemon.token(), timeout);
            let (_, mut t) = http.initialize()?;
            let id = http.next_id();
            let (_, t2) = http.send_one(&json!({"jsonrpc":"2.0","id":id,"method":"ping"}))?;
            t.add_assign(&t2);
            Ok(t)
        })();
        let us = micros(start);
        match res {
            Ok(t) => http_ctrl_outcomes.push(SampleOutcome::success(us, t)),
            Err((e, to)) => {
                http_ctrl_outcomes.push(SampleOutcome::error(us, e, to, PhaseTimings::default()));
            }
        }

        let start = Instant::now();
        let res = (|| -> std::result::Result<PhaseTimings, (String, bool)> {
            let signer = fixture
                .primary
                .signer()
                .map_err(|e| (e.to_string(), false))?;
            let mut http =
                DirectHttpSession::new(&fixture.relay.origin(), fixture.daemon.token(), timeout);
            let (_, mut t) = http.initialize()?;
            let id = http.next_id();
            let (_, t2) =
                http.send_signed(&signer, json!({"jsonrpc":"2.0","id":id,"method":"ping"}))?;
            t.add_assign(&t2);
            Ok(t)
        })();
        let us = micros(start);
        match res {
            Ok(t) => http_signed_outcomes.push(SampleOutcome::success(us, t)),
            Err((e, to)) => {
                http_signed_outcomes.push(SampleOutcome::error(us, e, to, PhaseTimings::default()));
            }
        }

        let start = Instant::now();
        let res = (|| -> std::result::Result<PhaseTimings, (String, bool)> {
            let mut proxy = spawn_proxy_client(
                fixture,
                &fixture.primary,
                &format!("startup-{size}-{i}"),
                timeout,
            )
            .map_err(|e| (e.to_string(), false))?;
            let (_, mut t) = proxy.initialize()?;
            let id = proxy.next_id();
            let (_, t2) = proxy.send_raw_rpc(&json!({"jsonrpc":"2.0","id":id,"method":"ping"}))?;
            t.add_assign(&t2);
            Ok(t)
        })();
        let us = micros(start);
        match res {
            Ok(t) => proxy_outcomes.push(SampleOutcome::success(us, t)),
            Err((e, to)) => {
                proxy_outcomes.push(SampleOutcome::error(us, e, to, PhaseTimings::default()));
            }
        }

        let start = Instant::now();
        let res = (|| -> std::result::Result<PhaseTimings, (String, bool)> {
            let (mut sdk, _rx, mut t) = open_sdk_client(fixture, &fixture.primary, timeout)
                .map_err(|e| (e.to_string(), false))?;
            let (_, t2) = sdk
                .request_with_timings(json!({"jsonrpc":"2.0","id":2,"method":"ping"}))
                .map_err(|e| {
                    let to = e.to_ascii_lowercase().contains("timeout");
                    (e, to)
                })?;
            t.add_assign(&t2);
            Ok(t)
        })();
        let us = micros(start);
        match res {
            Ok(t) => sdk_outcomes.push(SampleOutcome::success(us, t)),
            Err((e, to)) => {
                sdk_outcomes.push(SampleOutcome::error(us, e, to, PhaseTimings::default()));
            }
        }
    }

    record_row(
        report,
        raw_samples,
        size,
        "Startup",
        "http-direct-unauth-control",
        AUTH_HTTP_CONTROL,
        "cold",
        0,
        &http_ctrl_outcomes,
        BTreeMap::new(),
    );
    record_row(
        report,
        raw_samples,
        size,
        "Startup",
        "http-direct-signed",
        AUTH_HTTP_SIGNED,
        "cold",
        0,
        &http_signed_outcomes,
        BTreeMap::new(),
    );
    record_row(
        report,
        raw_samples,
        size,
        "Startup",
        "agent-proxy",
        AUTH_PROXY_SIGNED,
        "cold",
        0,
        &proxy_outcomes,
        BTreeMap::new(),
    );
    record_row(
        report,
        raw_samples,
        size,
        "Startup",
        "sdk-rust",
        AUTH_SDK_RUST,
        "cold",
        0,
        &sdk_outcomes,
        BTreeMap::new(),
    );
}

const fn cache_states_to_run(state: CacheState) -> &'static [&'static str] {
    match state {
        CacheState::Both => &["cold", "warm"],
        CacheState::Cold => &["cold"],
        CacheState::Warm => &["warm"],
    }
}

fn run_single_op_trials<F>(samples: usize, mut op: F) -> Vec<SampleOutcome>
where
    F: FnMut(usize) -> SampleOutcome,
{
    (0..samples).map(&mut op).collect()
}

#[allow(clippy::too_many_arguments)]
fn measure_warm_operations(
    report: &mut Report<'_>,
    raw_samples: &mut Vec<RedactedTrial>,
    fixture: &TierFixture,
    size: usize,
    samples: usize,
    latency_ladder: &[u64],
    cache_state: CacheState,
    timeout: Duration,
    version_counter: &mut usize,
) -> Result<()> {
    let stdio_timeout = timeout.max(Duration::from_secs(30));

    let mut stdio_ctrl = if fixture.disk_seeded {
        let mut c = spawn_stdio_client(fixture, &format!("warm-ctrl-{size}"), stdio_timeout)?;
        let _ = c
            .initialize()
            .map_err(|(e, _)| format!("stdio-ctrl init failed: {e}"))?;
        Some(c)
    } else {
        None
    };
    let stdio_ctrl_signer = fixture.primary.signer()?;
    stdio_ctrl_signer.enable_compact_protocol();

    let mut stdio_signed = if fixture.disk_seeded {
        let mut c = spawn_stdio_client(fixture, &format!("warm-signed-{size}"), stdio_timeout)?;
        let _ = c
            .initialize()
            .map_err(|(e, _)| format!("stdio-signed init failed: {e}"))?;
        Some(c)
    } else {
        None
    };
    let stdio_signing_ctx = fixture.primary.signer()?;
    stdio_signing_ctx.enable_compact_protocol();

    let mut http_ctrl =
        DirectHttpSession::new(&fixture.relay.origin(), fixture.daemon.token(), timeout);
    let _ = http_ctrl
        .initialize()
        .map_err(|(e, _)| format!("http-ctrl init failed: {e}"))?;

    let mut http_signed =
        DirectHttpSession::new(&fixture.relay.origin(), fixture.daemon.token(), timeout);
    let _ = http_signed
        .initialize()
        .map_err(|(e, _)| format!("http-signed init failed: {e}"))?;
    let http_signing_ctx = fixture.primary.signer()?;
    http_signing_ctx.enable_compact_protocol();

    let mut proxy =
        spawn_proxy_client(fixture, &fixture.primary, &format!("warm-{size}"), timeout)?;
    let _ = proxy
        .initialize()
        .map_err(|(e, _)| format!("proxy init failed: {e}"))?;

    let (mut sdk, _sdk_rx, _) = open_sdk_client(fixture, &fixture.primary, timeout)?;
    let mut sdk_id = 10u64;

    let mut next_version = || {
        *version_counter += 1;
        *version_counter
    };

    for &rtt_ms in latency_ladder {
        fixture.relay.set_rtt_ms(rtt_ms);

        if rtt_ms == 0 {
            if let (Some(sc), Some(ss)) = (stdio_ctrl.as_mut(), stdio_signed.as_mut()) {
                let out = run_single_op_trials(samples, |_| {
                    let id = sc.next_id();
                    let start = Instant::now();
                    match sc.send_raw_rpc(&json!({"jsonrpc":"2.0","id":id,"method":"ping"})) {
                        Ok((_, t)) => SampleOutcome::success(micros(start), t),
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Ping",
                    "stdio-unauth-control",
                    AUTH_STDIO_CONTROL,
                    "warm",
                    0,
                    &out,
                    BTreeMap::new(),
                );

                let out = run_single_op_trials(samples, |_| {
                    let id = ss.next_id();
                    let start = Instant::now();
                    match send_signed_pipe(
                        ss,
                        &stdio_signing_ctx,
                        json!({"jsonrpc":"2.0","id":id,"method":"ping"}),
                    ) {
                        Ok((_, t)) => SampleOutcome::success(micros(start), t),
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Ping",
                    "stdio-signed",
                    AUTH_STDIO_SIGNED,
                    "warm",
                    0,
                    &out,
                    BTreeMap::new(),
                );
            }
        }

        let out = run_single_op_trials(samples, |_| {
            let id = http_ctrl.next_id();
            let start = Instant::now();
            match http_ctrl.send_one(&json!({"jsonrpc":"2.0","id":id,"method":"ping"})) {
                Ok((_, t)) => SampleOutcome::success(micros(start), t),
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Ping",
            "http-direct-unauth-control",
            AUTH_HTTP_CONTROL,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            let id = http_signed.next_id();
            let start = Instant::now();
            match http_signed.send_signed(
                &http_signing_ctx,
                json!({"jsonrpc":"2.0","id":id,"method":"ping"}),
            ) {
                Ok((_, t)) => SampleOutcome::success(micros(start), t),
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Ping",
            "http-direct-signed",
            AUTH_HTTP_SIGNED,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            let id = proxy.next_id();
            let start = Instant::now();
            match proxy.send_raw_rpc(&json!({"jsonrpc":"2.0","id":id,"method":"ping"})) {
                Ok((_, t)) => SampleOutcome::success(micros(start), t),
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Ping",
            "agent-proxy",
            AUTH_PROXY_SIGNED,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            sdk_id += 1;
            let start = Instant::now();
            match sdk.request_with_timings(json!({"jsonrpc":"2.0","id":sdk_id,"method":"ping"})) {
                Ok((_, t)) => SampleOutcome::success(micros(start), t),
                Err(e) => {
                    let to = e.to_ascii_lowercase().contains("timeout");
                    SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                }
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Ping",
            "sdk-rust",
            AUTH_SDK_RUST,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let search_req = |id: u64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "ket_search",
                    "arguments": { "query": "f0", "limit": 5 }
                }
            })
        };

        if rtt_ms == 0 {
            if let (Some(sc), Some(ss)) = (stdio_ctrl.as_mut(), stdio_signed.as_mut()) {
                let out = run_single_op_trials(samples, |_| {
                    let id = sc.next_id();
                    let start = Instant::now();
                    match sc.send_raw_rpc(&search_req(id)) {
                        Ok((resp, t)) => match check_tool_ok(&resp, None) {
                            Ok(_) => SampleOutcome::success(micros(start), t),
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Search",
                    "stdio-unauth-control",
                    AUTH_STDIO_CONTROL,
                    "warm",
                    0,
                    &out,
                    BTreeMap::new(),
                );

                let out = run_single_op_trials(samples, |_| {
                    let id = ss.next_id();
                    let start = Instant::now();
                    match send_signed_pipe(ss, &stdio_signing_ctx, search_req(id)) {
                        Ok((resp, t)) => match check_tool_ok(&resp, None) {
                            Ok(_) => SampleOutcome::success(micros(start), t),
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Search",
                    "stdio-signed",
                    AUTH_STDIO_SIGNED,
                    "warm",
                    0,
                    &out,
                    BTreeMap::new(),
                );
            }
        }

        let out = run_single_op_trials(samples, |_| {
            let id = http_ctrl.next_id();
            let start = Instant::now();
            match http_ctrl.send_one(&search_req(id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Search",
            "http-direct-unauth-control",
            AUTH_HTTP_CONTROL,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            let id = http_signed.next_id();
            let start = Instant::now();
            match http_signed.send_signed(&http_signing_ctx, search_req(id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Search",
            "http-direct-signed",
            AUTH_HTTP_SIGNED,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            let id = proxy.next_id();
            let start = Instant::now();
            match proxy.send_raw_rpc(&search_req(id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Search",
            "agent-proxy",
            AUTH_PROXY_SIGNED,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            sdk_id += 1;
            let start = Instant::now();
            match sdk.request_with_timings(search_req(sdk_id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err(e) => {
                    let to = e.to_ascii_lowercase().contains("timeout");
                    SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                }
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Search",
            "sdk-rust",
            AUTH_SDK_RUST,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let read_req = |id: u64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "ket_read",
                    "arguments": { "symbol": "m0::f0" }
                }
            })
        };

        if rtt_ms == 0 {
            if let (Some(sc), Some(ss)) = (stdio_ctrl.as_mut(), stdio_signed.as_mut()) {
                let out = run_single_op_trials(samples, |_| {
                    let id = sc.next_id();
                    let start = Instant::now();
                    match sc.send_raw_rpc(&read_req(id)) {
                        Ok((resp, t)) => match check_tool_ok(&resp, None) {
                            Ok(_) => SampleOutcome::success(micros(start), t),
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Read",
                    "stdio-unauth-control",
                    AUTH_STDIO_CONTROL,
                    "warm",
                    0,
                    &out,
                    BTreeMap::new(),
                );

                let out = run_single_op_trials(samples, |_| {
                    let id = ss.next_id();
                    let start = Instant::now();
                    match send_signed_pipe(ss, &stdio_signing_ctx, read_req(id)) {
                        Ok((resp, t)) => match check_tool_ok(&resp, None) {
                            Ok(_) => SampleOutcome::success(micros(start), t),
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Read",
                    "stdio-signed",
                    AUTH_STDIO_SIGNED,
                    "warm",
                    0,
                    &out,
                    BTreeMap::new(),
                );
            }
        }

        let out = run_single_op_trials(samples, |_| {
            let id = http_ctrl.next_id();
            let start = Instant::now();
            match http_ctrl.send_one(&read_req(id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Read",
            "http-direct-unauth-control",
            AUTH_HTTP_CONTROL,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            let id = http_signed.next_id();
            let start = Instant::now();
            match http_signed.send_signed(&http_signing_ctx, read_req(id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Read",
            "http-direct-signed",
            AUTH_HTTP_SIGNED,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            let id = proxy.next_id();
            let start = Instant::now();
            match proxy.send_raw_rpc(&read_req(id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err((e, to)) => SampleOutcome::error(micros(start), e, to, PhaseTimings::default()),
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Read",
            "agent-proxy",
            AUTH_PROXY_SIGNED,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        let out = run_single_op_trials(samples, |_| {
            sdk_id += 1;
            let start = Instant::now();
            match sdk.request_with_timings(read_req(sdk_id)) {
                Ok((resp, t)) => match check_tool_ok(&resp, None) {
                    Ok(_) => SampleOutcome::success(micros(start), t),
                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                },
                Err(e) => {
                    let to = e.to_ascii_lowercase().contains("timeout");
                    SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                }
            }
        });
        record_row(
            report,
            raw_samples,
            size,
            "Read",
            "sdk-rust",
            AUTH_SDK_RUST,
            "warm",
            rtt_ms,
            &out,
            BTreeMap::new(),
        );

        if !fixture.disk_seeded {
            let prep_samples = samples.min(5);
            let prep_req = |id: u64, ver: usize| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_land",
                        "arguments": {
                            "symbol": "m0::f0",
                            "code": fn0_code(ver),
                            "solve": false,
                            "intent": format!("bench signed queue {ver}")
                        }
                    }
                })
            };
            for &cs in cache_states_to_run(cache_state) {
                let out = run_single_op_trials(prep_samples, |_| {
                    if cs == "cold" {
                        sdk.clear_signer_cache();
                    }
                    sdk_id += 1;
                    let ver = next_version();
                    let start = Instant::now();
                    match sdk.request_with_timings(prep_req(sdk_id, ver)) {
                        Ok((resp, t)) => match check_tool_ok(&resp, Some("queued")) {
                            Ok(_) => SampleOutcome::success(micros(start), t),
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err(e) => {
                            let to = e.to_ascii_lowercase().contains("timeout");
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Signed prepare+queue",
                    "sdk-rust",
                    AUTH_SDK_RUST,
                    cs,
                    rtt_ms,
                    &out,
                    BTreeMap::from([("seed_mode", json!("memory"))]),
                );
            }
            if size >= 3 {
                let batch_prep_req = |id: u64, ver: usize| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "tools/call",
                        "params": {
                            "name": "ket_land",
                            "arguments": {
                                "changes": [
                                    { "symbol": "m0::f0", "code": fn_chain_code(0, ver) },
                                    { "symbol": "m0::f1", "code": fn_chain_code(1, ver) },
                                    { "symbol": "m0::f2", "code": fn_chain_code(2, ver) }
                                ],
                                "solve": false,
                                "intent": format!("bench signed batch queue {ver}")
                            }
                        }
                    })
                };
                for &cs in cache_states_to_run(cache_state) {
                    let out = run_single_op_trials(prep_samples, |_| {
                        if cs == "cold" {
                            sdk.clear_signer_cache();
                        }
                        sdk_id += 1;
                        let ver = next_version();
                        let start = Instant::now();
                        match sdk.request_with_timings(batch_prep_req(sdk_id, ver)) {
                            Ok((resp, t)) => match check_tool_ok(&resp, Some("queued")) {
                                Ok(_) => SampleOutcome::success(micros(start), t),
                                Err(e) => SampleOutcome::error(micros(start), e, false, t),
                            },
                            Err(e) => {
                                let to = e.to_ascii_lowercase().contains("timeout");
                                SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                            }
                        }
                    });
                    record_row(
                        report,
                        raw_samples,
                        size,
                        "Atomic batch prepare+queue",
                        "sdk-rust",
                        AUTH_SDK_RUST,
                        cs,
                        rtt_ms,
                        &out,
                        BTreeMap::from([
                            ("seed_mode", json!("memory")),
                            ("batch_symbols", json!(3)),
                        ]),
                    );
                }
            }
            continue;
        }

        let check_samples = if size >= 50_000 {
            samples.min(3)
        } else {
            samples
        };
        let check_req = |id: u64, ver: usize| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "ket_check",
                    "arguments": {
                        "symbol": "m0::f0",
                        "code": fn0_code(ver)
                    }
                }
            })
        };

        for &cs in cache_states_to_run(cache_state) {
            let ver_base = if cs == "warm" {
                777_000
            } else {
                next_version()
            };
            if cs == "warm" {
                sdk_id += 1;
                let _ = sdk.request_with_timings(check_req(sdk_id, ver_base));
            }
            if rtt_ms == 0 {
                if let Some(ss) = stdio_signed.as_mut() {
                    let out = run_single_op_trials(check_samples, |k| {
                        let id = ss.next_id();
                        let ver = if cs == "warm" {
                            ver_base
                        } else {
                            ver_base + k + 1
                        };
                        let start = Instant::now();
                        match send_signed_pipe(ss, &stdio_signing_ctx, check_req(id, ver)) {
                            Ok((resp, t)) => match check_tool_ok(&resp, None) {
                                Ok(_) => SampleOutcome::success(micros(start), t),
                                Err(e) => SampleOutcome::error(micros(start), e, false, t),
                            },
                            Err((e, to)) => {
                                SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                            }
                        }
                    });
                    record_row(
                        report,
                        raw_samples,
                        size,
                        "Check",
                        "stdio-signed",
                        AUTH_STDIO_SIGNED,
                        cs,
                        0,
                        &out,
                        BTreeMap::new(),
                    );
                }
            }

            let out = run_single_op_trials(check_samples, |k| {
                let id = http_signed.next_id();
                let ver = if cs == "warm" {
                    ver_base
                } else {
                    ver_base + k + 100
                };
                let start = Instant::now();
                match http_signed.send_signed(&http_signing_ctx, check_req(id, ver)) {
                    Ok((resp, t)) => match check_tool_ok(&resp, None) {
                        Ok(_) => SampleOutcome::success(micros(start), t),
                        Err(e) => SampleOutcome::error(micros(start), e, false, t),
                    },
                    Err((e, to)) => {
                        SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                    }
                }
            });
            record_row(
                report,
                raw_samples,
                size,
                "Check",
                "http-direct-signed",
                AUTH_HTTP_SIGNED,
                cs,
                rtt_ms,
                &out,
                BTreeMap::new(),
            );

            let out = run_single_op_trials(check_samples, |k| {
                let id = proxy.next_id();
                let ver = if cs == "warm" {
                    ver_base
                } else {
                    ver_base + k + 200
                };
                let start = Instant::now();
                match proxy.send_raw_rpc(&check_req(id, ver)) {
                    Ok((resp, t)) => match check_tool_ok(&resp, None) {
                        Ok(_) => SampleOutcome::success(micros(start), t),
                        Err(e) => SampleOutcome::error(micros(start), e, false, t),
                    },
                    Err((e, to)) => {
                        SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                    }
                }
            });
            record_row(
                report,
                raw_samples,
                size,
                "Check",
                "agent-proxy",
                AUTH_PROXY_SIGNED,
                cs,
                rtt_ms,
                &out,
                BTreeMap::new(),
            );

            let out = run_single_op_trials(check_samples, |k| {
                sdk_id += 1;
                let ver = if cs == "warm" {
                    ver_base
                } else {
                    ver_base + k + 300
                };
                let start = Instant::now();
                match sdk.request_with_timings(check_req(sdk_id, ver)) {
                    Ok((resp, t)) => match check_tool_ok(&resp, None) {
                        Ok(_) => SampleOutcome::success(micros(start), t),
                        Err(e) => SampleOutcome::error(micros(start), e, false, t),
                    },
                    Err(e) => {
                        let to = e.to_ascii_lowercase().contains("timeout");
                        SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                    }
                }
            });
            record_row(
                report,
                raw_samples,
                size,
                "Check",
                "sdk-rust",
                AUTH_SDK_RUST,
                cs,
                rtt_ms,
                &out,
                BTreeMap::new(),
            );
        }

        let write_samples = if size >= 50_000 {
            samples.min(3)
        } else {
            samples
        };
        let mut current_frontier = {
            sdk_id += 1;
            sdk.request_with_timings(json!({
                "jsonrpc": "2.0",
                "id": sdk_id,
                "method": "resources/read",
                "params": { "uri": "ket://frontier" }
            }))
            .ok()
            .and_then(|(resp, _)| {
                resp.pointer("/result/contents/0/text")
                    .and_then(Value::as_str)
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .and_then(|v| v["frontier"].as_str().map(str::to_owned))
            })
            .unwrap_or_else(|| "F0".into())
        };
        let land_req = |id: u64, ver: usize, base: &str| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "m0::f0",
                        "code": fn0_code(ver),
                        "baseFrontier": base,
                        "intent": format!("bench land {ver}")
                    }
                }
            })
        };

        for &cs in cache_states_to_run(cache_state) {
            if rtt_ms == 0 {
                if let Some(sc) = stdio_ctrl.as_mut() {
                    let out = run_single_op_trials(write_samples, |_| {
                        if cs == "cold" {
                            stdio_ctrl_signer.clear_cache();
                        }
                        let id = sc.next_id();
                        let ver = next_version();
                        let start = Instant::now();
                        match send_signed_pipe(
                            sc,
                            &stdio_ctrl_signer,
                            land_req(id, ver, &current_frontier),
                        ) {
                            Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                                Ok(payload) => {
                                    if let Some(f) = payload["frontier"].as_str() {
                                        f.clone_into(&mut current_frontier);
                                    }
                                    SampleOutcome::success(micros(start), t)
                                }
                                Err(e) => SampleOutcome::error(micros(start), e, false, t),
                            },
                            Err((e, to)) => {
                                SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                            }
                        }
                    });
                    record_row(
                        report,
                        raw_samples,
                        size,
                        "Signed land",
                        "stdio-signed",
                        AUTH_STDIO_SIGNED,
                        cs,
                        0,
                        &out,
                        BTreeMap::new(),
                    );
                }
            }

            let out = run_single_op_trials(write_samples, |_| {
                if cs == "cold" {
                    http_signing_ctx.clear_cache();
                }
                let id = http_signed.next_id();
                let ver = next_version();
                let start = Instant::now();
                match http_signed
                    .send_signed(&http_signing_ctx, land_req(id, ver, &current_frontier))
                {
                    Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                        Ok(payload) => {
                            if let Some(f) = payload["frontier"].as_str() {
                                f.clone_into(&mut current_frontier);
                            }
                            SampleOutcome::success(micros(start), t)
                        }
                        Err(e) => SampleOutcome::error(micros(start), e, false, t),
                    },
                    Err((e, to)) => {
                        SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                    }
                }
            });
            record_row(
                report,
                raw_samples,
                size,
                "Signed land",
                "http-direct-signed",
                AUTH_HTTP_SIGNED,
                cs,
                rtt_ms,
                &out,
                BTreeMap::new(),
            );

            let out = run_single_op_trials(write_samples, |_| {
                let id = proxy.next_id();
                let ver = next_version();
                let start = Instant::now();
                match proxy.send_raw_rpc(&land_req(id, ver, &current_frontier)) {
                    Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                        Ok(payload) => {
                            if let Some(f) = payload["frontier"].as_str() {
                                f.clone_into(&mut current_frontier);
                            }
                            SampleOutcome::success(micros(start), t)
                        }
                        Err(e) => SampleOutcome::error(micros(start), e, false, t),
                    },
                    Err((e, to)) => {
                        SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                    }
                }
            });
            record_row(
                report,
                raw_samples,
                size,
                "Signed land",
                "agent-proxy",
                AUTH_PROXY_SIGNED,
                cs,
                rtt_ms,
                &out,
                BTreeMap::new(),
            );

            let out = run_single_op_trials(write_samples, |_| {
                if cs == "cold" {
                    sdk.clear_signer_cache();
                }
                sdk_id += 1;
                let ver = next_version();
                let start = Instant::now();
                match sdk.request_with_timings(land_req(sdk_id, ver, &current_frontier)) {
                    Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                        Ok(payload) => {
                            if let Some(f) = payload["frontier"].as_str() {
                                f.clone_into(&mut current_frontier);
                            }
                            SampleOutcome::success(micros(start), t)
                        }
                        Err(e) => SampleOutcome::error(micros(start), e, false, t),
                    },
                    Err(e) => {
                        let to = e.to_ascii_lowercase().contains("timeout");
                        SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                    }
                }
            });
            record_row(
                report,
                raw_samples,
                size,
                "Signed land",
                "sdk-rust",
                AUTH_SDK_RUST,
                cs,
                rtt_ms,
                &out,
                BTreeMap::new(),
            );
        }

        if size >= 3 {
            let batch_req = |id: u64, ver: usize, base: &str| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_land",
                        "arguments": {
                            "changes": [
                                { "symbol": "m0::f0", "code": fn_chain_code(0, ver) },
                                { "symbol": "m0::f1", "code": fn_chain_code(1, ver) },
                                { "symbol": "m0::f2", "code": fn_chain_code(2, ver) }
                            ],
                            "baseFrontier": base,
                            "intent": format!("bench atomic batch {ver}")
                        }
                    }
                })
            };

            for &cs in cache_states_to_run(cache_state) {
                if rtt_ms == 0 {
                    if let Some(ss) = stdio_signed.as_mut() {
                        let out = run_single_op_trials(write_samples, |_| {
                            if cs == "cold" {
                                stdio_signing_ctx.clear_cache();
                            }
                            let id = ss.next_id();
                            let ver = next_version();
                            let start = Instant::now();
                            match send_signed_pipe(
                                ss,
                                &stdio_signing_ctx,
                                batch_req(id, ver, &current_frontier),
                            ) {
                                Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                                    Ok(payload) => {
                                        if let Some(f) = payload["frontier"].as_str() {
                                            f.clone_into(&mut current_frontier);
                                        }
                                        SampleOutcome::success(micros(start), t)
                                    }
                                    Err(e) => SampleOutcome::error(micros(start), e, false, t),
                                },
                                Err((e, to)) => SampleOutcome::error(
                                    micros(start),
                                    e,
                                    to,
                                    PhaseTimings::default(),
                                ),
                            }
                        });
                        record_row(
                            report,
                            raw_samples,
                            size,
                            "Atomic batch",
                            "stdio-signed",
                            AUTH_STDIO_SIGNED,
                            cs,
                            0,
                            &out,
                            BTreeMap::from([("batch_symbols", json!(3))]),
                        );
                    }
                }

                let out = run_single_op_trials(write_samples, |_| {
                    if cs == "cold" {
                        http_signing_ctx.clear_cache();
                    }
                    let id = http_signed.next_id();
                    let ver = next_version();
                    let start = Instant::now();
                    match http_signed
                        .send_signed(&http_signing_ctx, batch_req(id, ver, &current_frontier))
                    {
                        Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                            Ok(payload) => {
                                if let Some(f) = payload["frontier"].as_str() {
                                    f.clone_into(&mut current_frontier);
                                }
                                SampleOutcome::success(micros(start), t)
                            }
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err((e, to)) => {
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Atomic batch",
                    "http-direct-signed",
                    AUTH_HTTP_SIGNED,
                    cs,
                    rtt_ms,
                    &out,
                    BTreeMap::from([("batch_symbols", json!(3))]),
                );

                if cs == "warm" {
                    let out = run_single_op_trials(write_samples, |_| {
                        let id = proxy.next_id();
                        let ver = next_version();
                        let start = Instant::now();
                        match proxy.send_raw_rpc(&batch_req(id, ver, &current_frontier)) {
                            Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                                Ok(payload) => {
                                    if let Some(f) = payload["frontier"].as_str() {
                                        f.clone_into(&mut current_frontier);
                                    }
                                    SampleOutcome::success(micros(start), t)
                                }
                                Err(e) => SampleOutcome::error(micros(start), e, false, t),
                            },
                            Err((e, to)) => {
                                SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                            }
                        }
                    });
                    record_row(
                        report,
                        raw_samples,
                        size,
                        "Atomic batch",
                        "agent-proxy",
                        AUTH_PROXY_SIGNED,
                        "warm",
                        rtt_ms,
                        &out,
                        BTreeMap::from([("batch_symbols", json!(3))]),
                    );
                }

                let out = run_single_op_trials(write_samples, |_| {
                    if cs == "cold" {
                        sdk.clear_signer_cache();
                    }
                    sdk_id += 1;
                    let ver = next_version();
                    let start = Instant::now();
                    match sdk.request_with_timings(batch_req(sdk_id, ver, &current_frontier)) {
                        Ok((resp, t)) => match check_tool_ok(&resp, Some("collapsed")) {
                            Ok(payload) => {
                                if let Some(f) = payload["frontier"].as_str() {
                                    f.clone_into(&mut current_frontier);
                                }
                                SampleOutcome::success(micros(start), t)
                            }
                            Err(e) => SampleOutcome::error(micros(start), e, false, t),
                        },
                        Err(e) => {
                            let to = e.to_ascii_lowercase().contains("timeout");
                            SampleOutcome::error(micros(start), e, to, PhaseTimings::default())
                        }
                    }
                });
                record_row(
                    report,
                    raw_samples,
                    size,
                    "Atomic batch",
                    "sdk-rust",
                    AUTH_SDK_RUST,
                    cs,
                    rtt_ms,
                    &out,
                    BTreeMap::from([("batch_symbols", json!(3))]),
                );
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn measure_subscription_catchup(
    report: &mut Report<'_>,
    raw_samples: &mut Vec<RedactedTrial>,
    fixture: &TierFixture,
    size: usize,
    samples: usize,
    latency_ladder: &[u64],
    timeout: Duration,
    version_counter: &mut usize,
) -> Result<()> {
    if size < 4 {
        return Ok(());
    }
    let catchup_samples = samples.clamp(1, 5);
    let stdio_timeout = timeout.max(Duration::from_secs(30));

    fixture.relay.set_rtt_ms(0);
    let (mut publisher, _pub_rx, _) = open_sdk_client(fixture, &fixture.publisher, timeout)?;
    let mut pub_id = 100u64;

    let mut trigger_commit = |ver: usize| -> std::result::Result<String, String> {
        pub_id += 1;
        let (resp, _) = publisher.request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": pub_id,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": "m0::f3",
                    "code": fn_chain_code(3, ver),
                    "intent": format!("subscription catchup trigger {ver}")
                }
            }
        }))?;
        let payload = check_tool_ok(&resp, Some("collapsed"))?;
        payload["frontier"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "missing frontier in commit response".into())
    };

    {
        let mut stdio_sub =
            spawn_stdio_client(fixture, &format!("sub-stdio-{size}"), stdio_timeout)?;
        let _ = stdio_sub
            .initialize()
            .map_err(|(e, _)| format!("stdio-sub init failed: {e}"))?;
        let sid = stdio_sub.next_id();
        let _ = stdio_sub
            .send_raw_rpc(&json!({
                "jsonrpc": "2.0",
                "id": sid,
                "method": "resources/subscribe",
                "params": { "uri": "ket://frontier" }
            }))
            .map_err(|(e, _)| format!("stdio subscribe failed: {e}"))?;

        let mut outcomes = Vec::with_capacity(catchup_samples);
        for _ in 0..catchup_samples {
            stdio_sub.drain_notifications();
            *version_counter += 1;
            let expected = match trigger_commit(*version_counter) {
                Ok(f) => f,
                Err(e) => {
                    outcomes.push(SampleOutcome::error(0.0, e, false, PhaseTimings::default()));
                    continue;
                }
            };
            let start = Instant::now();
            match stdio_sub
                .wait_resource_update("ket://frontier", timeout.min(Duration::from_secs(5)))
            {
                Ok(()) => {
                    let notify_us = micros(start);
                    let rid = stdio_sub.next_id();
                    match stdio_sub.send_raw_rpc(&json!({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "method": "resources/read",
                        "params": { "uri": "ket://frontier" }
                    })) {
                        Ok((resp, mut t)) => {
                            let elapsed = micros(start);
                            t.transport_us += notify_us;
                            let seen = resp
                                .pointer("/result/contents/0/text")
                                .and_then(Value::as_str)
                                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                .and_then(|v| v["frontier"].as_str().map(str::to_owned));
                            if seen.as_deref() == Some(expected.as_str()) {
                                outcomes.push(SampleOutcome::success(elapsed, t));
                            } else {
                                outcomes.push(SampleOutcome::error(
                                    elapsed,
                                    format!("frontier mismatch: expected {expected}, got {seen:?}"),
                                    false,
                                    t,
                                ));
                            }
                        }
                        Err((e, to)) => outcomes.push(SampleOutcome::error(
                            micros(start),
                            e,
                            to,
                            PhaseTimings::default(),
                        )),
                    }
                }
                Err(is_timeout) => outcomes.push(SampleOutcome::error(
                    micros(start),
                    "subscription notification wait failed",
                    is_timeout,
                    PhaseTimings::default(),
                )),
            }
        }
        record_row(
            report,
            raw_samples,
            size,
            "Subscription catch-up",
            "stdio-signed",
            AUTH_STDIO_SIGNED,
            "warm",
            0,
            &outcomes,
            BTreeMap::new(),
        );
    }

    let mut proxy_sub = spawn_proxy_client(
        fixture,
        &fixture.primary,
        &format!("sub-proxy-{size}"),
        timeout,
    )?;
    let _ = proxy_sub
        .initialize()
        .map_err(|(e, _)| format!("proxy-sub init failed: {e}"))?;
    let psid = proxy_sub.next_id();
    let _ = proxy_sub
        .send_raw_rpc(&json!({
            "jsonrpc": "2.0",
            "id": psid,
            "method": "resources/subscribe",
            "params": { "uri": "ket://frontier" }
        }))
        .map_err(|(e, _)| format!("proxy subscribe failed: {e}"))?;

    let (mut sdk_sub, sdk_rx, _) = open_sdk_client(fixture, &fixture.primary, timeout)?;
    let _ = sdk_sub.request_with_timings(json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "resources/subscribe",
        "params": { "uri": "ket://frontier" }
    }))?;
    let mut sdk_sub_id = 30u64;

    for &rtt_ms in latency_ladder {
        fixture.relay.set_rtt_ms(rtt_ms);

        let mut proxy_outcomes = Vec::with_capacity(catchup_samples);
        let mut sdk_outcomes = Vec::with_capacity(catchup_samples);
        for _ in 0..catchup_samples {
            proxy_sub.drain_notifications();
            while sdk_rx.try_recv().is_ok() {}
            *version_counter += 1;
            let expected = match trigger_commit(*version_counter) {
                Ok(f) => f,
                Err(e) => {
                    proxy_outcomes.push(SampleOutcome::error(
                        0.0,
                        e.clone(),
                        false,
                        PhaseTimings::default(),
                    ));
                    sdk_outcomes.push(SampleOutcome::error(0.0, e, false, PhaseTimings::default()));
                    continue;
                }
            };
            let start_sdk = Instant::now();
            let sdk_outcome = match wait_sdk_notification(
                &sdk_rx,
                "ket://frontier",
                timeout.min(Duration::from_secs(5)),
            ) {
                Ok(()) => {
                    let notify_us = micros(start_sdk);
                    sdk_sub_id += 1;
                    match sdk_sub.request_with_timings(json!({
                        "jsonrpc": "2.0",
                        "id": sdk_sub_id,
                        "method": "resources/read",
                        "params": { "uri": "ket://frontier" }
                    })) {
                        Ok((resp, mut t)) => {
                            let elapsed = micros(start_sdk);
                            t.transport_us += notify_us;
                            let seen = resp
                                .pointer("/result/contents/0/text")
                                .and_then(Value::as_str)
                                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                .and_then(|v| v["frontier"].as_str().map(str::to_owned));
                            if seen.as_deref() == Some(expected.as_str()) {
                                SampleOutcome::success(elapsed, t)
                            } else {
                                SampleOutcome::error(
                                    elapsed,
                                    format!("frontier mismatch: expected {expected}, got {seen:?}"),
                                    false,
                                    t,
                                )
                            }
                        }
                        Err(e) => SampleOutcome::error(
                            micros(start_sdk),
                            e.clone(),
                            e.to_ascii_lowercase().contains("timeout"),
                            PhaseTimings::default(),
                        ),
                    }
                }
                Err(is_timeout) => SampleOutcome::error(
                    micros(start_sdk),
                    "sdk sse wait failed",
                    is_timeout,
                    PhaseTimings::default(),
                ),
            };
            sdk_outcomes.push(sdk_outcome);

            let start_proxy = Instant::now();
            let proxy_outcome = match proxy_sub
                .wait_resource_update("ket://frontier", timeout.min(Duration::from_secs(5)))
            {
                Ok(()) => {
                    let notify_us = micros(start_proxy);
                    let rid = proxy_sub.next_id();
                    match proxy_sub.send_raw_rpc(&json!({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "method": "resources/read",
                        "params": { "uri": "ket://frontier" }
                    })) {
                        Ok((resp, mut t)) => {
                            let elapsed = micros(start_proxy);
                            t.transport_us += notify_us;
                            let seen = resp
                                .pointer("/result/contents/0/text")
                                .and_then(Value::as_str)
                                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                .and_then(|v| v["frontier"].as_str().map(str::to_owned));
                            if seen.as_deref() == Some(expected.as_str()) {
                                SampleOutcome::success(elapsed, t)
                            } else {
                                SampleOutcome::error(
                                    elapsed,
                                    format!("frontier mismatch: expected {expected}, got {seen:?}"),
                                    false,
                                    t,
                                )
                            }
                        }
                        Err((e, to)) => SampleOutcome::error(
                            micros(start_proxy),
                            e,
                            to,
                            PhaseTimings::default(),
                        ),
                    }
                }
                Err(is_timeout) => SampleOutcome::error(
                    micros(start_proxy),
                    "proxy sse wait failed",
                    is_timeout,
                    PhaseTimings::default(),
                ),
            };
            proxy_outcomes.push(proxy_outcome);
        }

        record_row(
            report,
            raw_samples,
            size,
            "Subscription catch-up",
            "agent-proxy",
            AUTH_PROXY_SIGNED,
            "warm",
            rtt_ms,
            &proxy_outcomes,
            BTreeMap::new(),
        );
        record_row(
            report,
            raw_samples,
            size,
            "Subscription catch-up",
            "sdk-rust",
            AUTH_SDK_RUST,
            "warm",
            rtt_ms,
            &sdk_outcomes,
            BTreeMap::new(),
        );
    }
    Ok(())
}

fn wait_sdk_notification(
    rx: &Receiver<Value>,
    uri: &str,
    timeout: Duration,
) -> std::result::Result<(), bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(true);
        }
        match rx.recv_timeout(remaining) {
            Ok(msg) => {
                if msg["method"] == "notifications/resources/updated" && msg["params"]["uri"] == uri
                {
                    return Ok(());
                }
            }
            Err(RecvTimeoutError::Timeout) => return Err(true),
            Err(RecvTimeoutError::Disconnected) => return Err(false),
        }
    }
}

fn measure_concurrent_agents(
    report: &mut Report<'_>,
    raw_samples: &mut Vec<RedactedTrial>,
    fixture: &TierFixture,
    size: usize,
    concurrency_levels: &[usize],
    timeout: Duration,
    version_counter: &mut usize,
) {
    fixture.relay.set_rtt_ms(0);
    let max_disjoint = size.saturating_sub(10).min(fixture.workers.len());
    if max_disjoint == 0 {
        return;
    }

    for &requested in concurrency_levels {
        let n = requested.min(max_disjoint);
        if n == 0 {
            continue;
        }
        *version_counter += 1;
        let base_ver = *version_counter * 100;

        let wall_start = Instant::now();
        let sdk_outcomes: Vec<SampleOutcome> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(n);
            for idx in 0..n {
                let cred = &fixture.workers[idx];
                let sym_idx = 10 + idx;
                let ver = base_ver + idx;
                handles.push(scope.spawn(move || {
                    let start = Instant::now();
                    let (mut client, _rx, _) = match open_sdk_client(fixture, cred, timeout) {
                        Ok(c) => c,
                        Err(e) => {
                            return SampleOutcome::error(
                                micros(start),
                                e.to_string(),
                                false,
                                PhaseTimings::default(),
                            );
                        }
                    };
                    let mut total_t = PhaseTimings::default();
                    let op_start = Instant::now();
                    match client.request_with_timings(json!({
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {
                            "name": "ket_read",
                            "arguments": { "symbol": format!("m0::f{sym_idx}") }
                        }
                    })) {
                        Ok((resp, t)) => {
                            total_t.add_assign(&t);
                            if let Err(e) = check_tool_ok(&resp, None) {
                                return SampleOutcome::error(micros(op_start), e, false, total_t);
                            }
                        }
                        Err(e) => {
                            let to = e.to_ascii_lowercase().contains("timeout");
                            return SampleOutcome::error(micros(op_start), e, to, total_t);
                        }
                    }
                    match client.request_with_timings(json!({
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "ket_land",
                            "arguments": {
                                "symbol": format!("m0::f{sym_idx}"),
                                "code": fn_chain_code(sym_idx, ver),
                                "intent": format!("concurrent sdk edit {sym_idx}")
                            }
                        }
                    })) {
                        Ok((resp, t)) => {
                            total_t.add_assign(&t);
                            match check_tool_ok(&resp, Some("collapsed")) {
                                Ok(_) => SampleOutcome::success(micros(op_start), total_t),
                                Err(e) => SampleOutcome::error(micros(op_start), e, false, total_t),
                            }
                        }
                        Err(e) => {
                            let to = e.to_ascii_lowercase().contains("timeout");
                            SampleOutcome::error(micros(op_start), e, to, total_t)
                        }
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        SampleOutcome::error(
                            0.0,
                            "worker thread panicked",
                            false,
                            PhaseTimings::default(),
                        )
                    })
                })
                .collect()
        });
        let sdk_wall_us = micros(wall_start);
        let sdk_ok = sdk_outcomes.iter().filter(|o| o.ok).count();
        record_row(
            report,
            raw_samples,
            size,
            "Concurrent agents",
            "sdk-rust",
            AUTH_SDK_RUST,
            "warm",
            0,
            &sdk_outcomes,
            BTreeMap::from([
                ("agents", json!(n)),
                ("wall_us", json!(sdk_wall_us)),
                (
                    "aggregate_ops_s",
                    json!(sdk_ok as f64 / (sdk_wall_us / 1e6).max(1e-9)),
                ),
            ]),
        );

        *version_counter += 1;
        let proxy_base_ver = *version_counter * 100;
        let wall_start = Instant::now();
        let proxy_outcomes: Vec<SampleOutcome> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(n);
            for idx in 0..n {
                let cred = &fixture.workers[idx];
                let sym_idx = 10 + idx;
                let ver = proxy_base_ver + idx;
                let tag = format!("conc-{size}-{n}-{idx}");
                handles.push(scope.spawn(move || {
                    let start = Instant::now();
                    let mut proxy = match spawn_proxy_client(fixture, cred, &tag, timeout) {
                        Ok(p) => p,
                        Err(e) => {
                            return SampleOutcome::error(
                                micros(start),
                                e.to_string(),
                                false,
                                PhaseTimings::default(),
                            );
                        }
                    };
                    if let Err((e, to)) = proxy.initialize() {
                        return SampleOutcome::error(micros(start), e, to, PhaseTimings::default());
                    }
                    let mut total_t = PhaseTimings::default();
                    let op_start = Instant::now();
                    let rid = proxy.next_id();
                    match proxy.send_raw_rpc(&json!({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "method": "tools/call",
                        "params": {
                            "name": "ket_read",
                            "arguments": { "symbol": format!("m0::f{sym_idx}") }
                        }
                    })) {
                        Ok((resp, t)) => {
                            total_t.add_assign(&t);
                            if let Err(e) = check_tool_ok(&resp, None) {
                                return SampleOutcome::error(micros(op_start), e, false, total_t);
                            }
                        }
                        Err((e, to)) => {
                            return SampleOutcome::error(micros(op_start), e, to, total_t);
                        }
                    }
                    let lid = proxy.next_id();
                    match proxy.send_raw_rpc(&json!({
                        "jsonrpc": "2.0",
                        "id": lid,
                        "method": "tools/call",
                        "params": {
                            "name": "ket_land",
                            "arguments": {
                                "symbol": format!("m0::f{sym_idx}"),
                                "code": fn_chain_code(sym_idx, ver),
                                "intent": format!("concurrent proxy edit {sym_idx}")
                            }
                        }
                    })) {
                        Ok((resp, t)) => {
                            total_t.add_assign(&t);
                            match check_tool_ok(&resp, Some("collapsed")) {
                                Ok(_) => SampleOutcome::success(micros(op_start), total_t),
                                Err(e) => SampleOutcome::error(micros(op_start), e, false, total_t),
                            }
                        }
                        Err((e, to)) => SampleOutcome::error(micros(op_start), e, to, total_t),
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        SampleOutcome::error(
                            0.0,
                            "worker thread panicked",
                            false,
                            PhaseTimings::default(),
                        )
                    })
                })
                .collect()
        });
        let proxy_wall_us = micros(wall_start);
        let proxy_ok = proxy_outcomes.iter().filter(|o| o.ok).count();
        record_row(
            report,
            raw_samples,
            size,
            "Concurrent agents",
            "agent-proxy",
            AUTH_PROXY_SIGNED,
            "warm",
            0,
            &proxy_outcomes,
            BTreeMap::from([
                ("agents", json!(n)),
                ("wall_us", json!(proxy_wall_us)),
                (
                    "aggregate_ops_s",
                    json!(proxy_ok as f64 / (proxy_wall_us / 1e6).max(1e-9)),
                ),
            ]),
        );
    }
}

fn measure_errors_and_timeouts(
    report: &mut Report<'_>,
    raw_samples: &mut Vec<RedactedTrial>,
    fixture: &TierFixture,
    size: usize,
    samples: usize,
    timeout: Duration,
) -> Result<()> {
    let probe_samples = samples.clamp(1, 3);
    fixture.relay.set_rtt_ms(0);
    let (mut sdk, _rx, _) = open_sdk_client(fixture, &fixture.primary, timeout)?;
    let forbidden_symbol = if size > 50 {
        "m1::f50"
    } else {
        "m_forbidden::f0"
    };
    let forbidden_code = if size > 50 {
        "def f50() -> int:\n    return 999"
    } else {
        "def f0() -> int:\n    return 999"
    };

    let mut denied_outcomes = Vec::with_capacity(probe_samples);
    for idx in 0..probe_samples {
        let start = Instant::now();
        match sdk.request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 500 + idx,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": forbidden_symbol,
                    "code": forbidden_code,
                    "intent": "unauthorized module probe"
                }
            }
        })) {
            Ok((resp, t)) => {
                let elapsed = micros(start);
                match parse_tool_payload(&resp) {
                    Ok(payload) if payload["ok"] == false => {
                        let status = payload["status"].as_str().unwrap_or("rejected");
                        denied_outcomes.push(SampleOutcome::error(elapsed, status, false, t));
                    }
                    Ok(_) => denied_outcomes.push(SampleOutcome::error(
                        elapsed,
                        "unexpected_authorized_mutation",
                        false,
                        t,
                    )),
                    Err(e) => denied_outcomes.push(SampleOutcome::error(elapsed, e, false, t)),
                }
            }
            Err(e) => denied_outcomes.push(SampleOutcome::error(
                micros(start),
                e,
                false,
                PhaseTimings::default(),
            )),
        }
    }
    record_row(
        report,
        raw_samples,
        size,
        "Errors and timeouts",
        "sdk-rust-access-denied",
        AUTH_SDK_RUST,
        "warm",
        0,
        &denied_outcomes,
        BTreeMap::from([("expected_fault", json!("access_denied"))]),
    );

    let (mut timeout_sdk, _trx, _) =
        open_sdk_client(fixture, &fixture.primary, Duration::from_millis(80))?;
    fixture.relay.set_rtt_ms(300);
    let mut timeout_outcomes = Vec::with_capacity(probe_samples);
    for idx in 0..probe_samples {
        let start = Instant::now();
        match timeout_sdk.request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 600 + idx,
            "method": "ping"
        })) {
            Ok((_, t)) => timeout_outcomes.push(SampleOutcome::success(micros(start), t)),
            Err(e) => {
                let elapsed = micros(start);
                let is_to = e.to_ascii_lowercase().contains("timeout")
                    || e.to_ascii_lowercase().contains("timed out")
                    || elapsed >= 70_000.0;
                timeout_outcomes.push(SampleOutcome::error(
                    elapsed,
                    if is_to { "timeout" } else { "transport_error" },
                    is_to,
                    PhaseTimings::default(),
                ));
            }
        }
    }
    fixture.relay.set_rtt_ms(0);
    record_row(
        report,
        raw_samples,
        size,
        "Errors and timeouts",
        "sdk-rust-timeout",
        AUTH_SDK_RUST,
        "warm",
        300,
        &timeout_outcomes,
        BTreeMap::from([
            ("expected_fault", json!("timeout")),
            ("client_timeout_ms", json!(80)),
        ]),
    );
    Ok(())
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let _guard = BenchTimingsGuard::activate();
    let ci_fixture = report.options.ci_fixture;
    let node_tiers = if ci_fixture {
        vec![60]
    } else if !report.options.tiers.is_empty() {
        report
            .options
            .tiers
            .iter()
            .copied()
            .filter(|n| *n > 0)
            .collect()
    } else {
        tiers(
            report.options.max_nodes.get(),
            &[1_000, 10_000, 50_000, 100_000, 1_000_000],
        )
    };
    let samples = if ci_fixture {
        report.options.samples.get().min(3)
    } else {
        report.options.samples.get().min(50)
    };
    let latency_ladder: Vec<u64> = if ci_fixture {
        vec![0, 10]
    } else if report.options.latency_ms.is_empty() {
        vec![0]
    } else {
        report.options.latency_ms.clone()
    };
    let concurrency_levels: Vec<usize> = if ci_fixture {
        vec![2]
    } else if report.options.concurrency.is_empty() {
        vec![4]
    } else {
        report.options.concurrency.clone()
    };
    let timeout = Duration::from_millis(if ci_fixture {
        report.options.timeout_ms.min(10_000)
    } else {
        report.options.timeout_ms.max(100)
    });
    let cache_state = report.options.cache_state;
    let max_concurrency = concurrency_levels.iter().copied().max().unwrap_or(1);

    let canonical_land = fn0_code(1);
    let canonical_batch = json!([
        { "symbol": "m0::f0", "code": fn_chain_code(0, 1) },
        { "symbol": "m0::f1", "code": fn_chain_code(1, 1) },
        { "symbol": "m0::f2", "code": fn_chain_code(2, 1) }
    ])
    .to_string();

    let mut raw_samples = Vec::new();
    let mut relay_totals = Vec::new();
    let mut version_counter = 1000usize;

    let seed_mode = report.options.seed_mode;
    for size in &node_tiers {
        let disk_seeded = match seed_mode {
            SeedMode::Disk => true,
            SeedMode::Memory => false,
            SeedMode::Auto => *size <= 10_000,
        };
        eprintln!(
            "bench mcp: starting tier {size} nodes (seed={})",
            if disk_seeded { "disk" } else { "memory" }
        );
        let fixture = build_tier_fixture(*size, max_concurrency, disk_seeded)?;
        eprintln!(
            "bench mcp: tier {size} ready (build={:.1}ms persist={:.1}ms daemon_open={:.1}ms)",
            fixture.graph_build_us / 1000.0,
            fixture.persist_us / 1000.0,
            fixture.daemon_open_us / 1000.0
        );
        measure_startup(report, &mut raw_samples, &fixture, *size, samples, timeout);
        eprintln!("bench mcp: tier {size} startup complete");
        measure_warm_operations(
            report,
            &mut raw_samples,
            &fixture,
            *size,
            samples,
            &latency_ladder,
            cache_state,
            timeout,
            &mut version_counter,
        )?;
        eprintln!("bench mcp: tier {size} warm operations complete");
        if fixture.disk_seeded {
            measure_subscription_catchup(
                report,
                &mut raw_samples,
                &fixture,
                *size,
                samples,
                &latency_ladder,
                timeout,
                &mut version_counter,
            )?;
            eprintln!("bench mcp: tier {size} subscription catch-up complete");
            measure_concurrent_agents(
                report,
                &mut raw_samples,
                &fixture,
                *size,
                &concurrency_levels,
                timeout,
                &mut version_counter,
            );
            eprintln!("bench mcp: tier {size} concurrent agents complete");
        }
        measure_errors_and_timeouts(report, &mut raw_samples, &fixture, *size, samples, timeout)?;
        eprintln!("bench mcp: tier {size} complete");
        let c = fixture.relay.counters();
        relay_totals.push(json!({
            "size": size,
            "connections": c.connections,
            "http_requests": c.http_requests,
            "request_bytes": c.request_bytes,
            "response_bytes": c.response_bytes,
        }));
    }

    report.mcp_details = Some(json!({
        "pinned": {
            "ci_fixture": ci_fixture,
            "tiers": node_tiers,
            "samples": samples,
            "latency_ms": latency_ladder,
            "concurrency": concurrency_levels,
            "timeout_ms": timeout.as_millis(),
            "cache_state": cache_state,
            "seed_mode": seed_mode,
            "payloads": {
                "single_land_bytes": canonical_land.len(),
                "single_land_sha256": sha256_hex(canonical_land.as_bytes()),
                "atomic_batch_bytes": canonical_batch.len(),
                "atomic_batch_sha256": sha256_hex(canonical_batch.as_bytes()),
            },
            "auth_controls": {
                "stdio-unauth-control": AUTH_STDIO_CONTROL,
                "stdio-signed": AUTH_STDIO_SIGNED,
                "http-direct-unauth-control": AUTH_HTTP_CONTROL,
                "http-direct-signed": AUTH_HTTP_SIGNED,
                "agent-proxy": AUTH_PROXY_SIGNED,
                "sdk-rust": AUTH_SDK_RUST,
            },
        },
        "relay_wire_summary": relay_totals,
        "redacted_raw_samples": raw_samples,
    }));
    Ok(())
}
