//! Reproducible release-mode concurrency benchmark for `ket agent-proxy` (Issue #301).
//!
//! Measures single-client throughput and per-request / burst tail latency (p50/p95/p99)
//! across `--serialized` (`c=1`) and bounded concurrent read levels (`c=2, 4, 8`) for
//! single-symbol `ket_read`, #300 grouped context `ket_read`, and head-of-line isolation
//! over the loopback-only `#298` controlled latency relay.

use super::mcp_relay::LoopbackLatencyRelay;
use super::scale::rss;
use super::{micros, Report, Result, Suite};
use ket_core::{Contract, Edge, EdgeKind, NodeKind, SemanticGraph, SemanticNode};
use ket_crypto::{sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MCP_VERSION: &str = "2025-06-18";
const AUTH_PROXY_SIGNED: &str = "full-auth:proxy-stdio->http-bearer+ml-dsa-87";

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

struct ProxySession {
    child: Child,
    stdin: ChildStdin,
    responses: Receiver<(Value, Instant)>,
    next_id: u64,
}

impl ProxySession {
    fn spawn(
        ket_bin: &Path,
        daemon_origin: &str,
        token: &str,
        key_path: &Path,
        cert_path: &Path,
        concurrency: usize,
        timeout: Duration,
    ) -> Result<Self> {
        let mut cmd = Command::new(ket_bin);
        cmd.args([
            "agent-proxy",
            "--daemon",
            daemon_origin,
            "--key",
            key_path.to_str().ok_or("non-utf8 key path")?,
            "--cert",
            cert_path.to_str().ok_or("non-utf8 cert path")?,
            "--request-timeout-ms",
            &timeout.as_millis().to_string(),
        ]);
        if concurrency <= 1 {
            cmd.arg("--serialized");
        } else {
            cmd.args(["--max-concurrent-reads", &concurrency.to_string()]);
        }
        cmd.env("KET_DAEMON_TOKEN", token)
            .env_remove("KET_PROXY_SERIALIZED")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or("missing proxy stdin")?;
        let stdout = child.stdout.take().ok_or("missing proxy stdout")?;
        let (tx, responses) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout)
                .lines()
                .map_while(std::result::Result::ok)
            {
                let arrival = Instant::now();
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                    if val.get("id").is_some()
                        && !val["id"].is_null()
                        && tx.send((val, arrival)).is_err()
                    {
                        break;
                    }
                }
            }
        });
        let mut session = Self {
            child,
            stdin,
            responses,
            next_id: 0,
        };
        session.initialize(timeout)?;
        Ok(session)
    }

    const fn alloc_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn send(&mut self, msg: &Value) -> Result<()> {
        writeln!(self.stdin, "{msg}")?;
        self.stdin.flush()?;
        Ok(())
    }

    fn initialize(&mut self, timeout: Duration) -> Result<()> {
        let id = self.alloc_id();
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "ket-bench-proxy-concurrency", "version": env!("CARGO_PKG_VERSION") }
            }
        }))?;
        let (resp, _) = self.responses.recv_timeout(timeout)?;
        if !resp["error"].is_null() {
            return Err(format!("initialize error: {resp}").into());
        }
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        Ok(())
    }

    fn run_burst(
        &mut self,
        requests: Vec<Value>,
        timeout: Duration,
    ) -> Result<(f64, Vec<f64>, usize, usize)> {
        let count = requests.len();
        let mut sent_at: HashMap<u64, Instant> = HashMap::with_capacity(count);
        let burst_start = Instant::now();
        for mut req in requests {
            let id = self.alloc_id();
            req["id"] = json!(id);
            let now = Instant::now();
            sent_at.insert(id, now);
            writeln!(self.stdin, "{req}")?;
        }
        self.stdin.flush()?;

        let deadline = Instant::now() + timeout;
        let mut latencies_us = Vec::with_capacity(count);
        let mut ok_count = 0usize;
        let mut err_count = 0usize;
        while latencies_us.len() < count {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                err_count += count - latencies_us.len();
                break;
            }
            if let Ok((resp, arrived)) = self.responses.recv_timeout(rem) {
                let Some(id) = resp["id"].as_u64() else {
                    continue;
                };
                if let Some(started) = sent_at.remove(&id) {
                    let lat = arrived.saturating_duration_since(started).as_secs_f64() * 1e6;
                    let is_ok = resp["error"].is_null()
                        && resp["result"]["isError"].as_bool() != Some(true);
                    if is_ok {
                        ok_count += 1;
                        latencies_us.push(lat);
                    } else {
                        err_count += 1;
                    }
                }
            } else {
                err_count += count - latencies_us.len();
                break;
            }
        }
        let burst_wall_us = micros(burst_start);
        Ok((burst_wall_us, latencies_us, ok_count, err_count))
    }
}

impl Drop for ProxySession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

struct BenchFixture {
    _dir: tempfile::TempDir,
    ket_bin: PathBuf,
    daemon: KetHttpDaemon,
    relay: LoopbackLatencyRelay,
    key_path: PathBuf,
    cert_path: PathBuf,
}

fn build_fixture(size: usize) -> Result<BenchFixture> {
    let dir = tempfile::tempdir()?;
    let ws_dir = dir.path().join("workspace");
    let cred_dir = dir.path().join("creds");
    fs::create_dir_all(&ws_dir)?;
    fs::create_dir_all(&cred_dir)?;

    let m0_count = size.min(50);
    fs::write(ws_dir.join("m0.py"), build_m0_python_source(m0_count))?;
    let mut ws = KetWorkspaceServer::new(&ws_dir, None, McpProfile::Agent)?;
    let mut full_graph = ws.genesis_graph.clone();
    if size > m0_count {
        append_background_py_nodes(&mut full_graph, m0_count, size);
    }
    let ca = ActorKeyPair::generate("bench-proxy-ca")?;
    ws.add_trusted_ca(&ca);
    let key = ActorKeyPair::generate("bench-agent")?;
    let cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "bench-proxy-cert-1".into(),
            actor_id: "bench-agent".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["m0".into()],
                allowed_read_modules: vec!["*".into()],
                allowed_tracks: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )?;
    let key_path = cred_dir.join("agent.key");
    let cert_path = cred_dir.join("agent.cert");
    fs::write(&key_path, serde_json::to_vec(&key)?)?;
    fs::write(&cert_path, serde_json::to_vec(&cert)?)?;

    ws.genesis_graph = full_graph.clone();
    ws.repo.graph = full_graph;
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0)?;
    let relay = LoopbackLatencyRelay::start(&daemon.addr, 0)?;
    let ket_bin = std::env::current_exe()?;
    Ok(BenchFixture {
        _dir: dir,
        ket_bin,
        daemon,
        relay,
        key_path,
        cert_path,
    })
}

const fn system_label(concurrency: usize) -> &'static str {
    match concurrency {
        1 => "agent-proxy-c1-serialized",
        2 => "agent-proxy-c2",
        4 => "agent-proxy-c4",
        8 => "agent-proxy-c8",
        16 => "agent-proxy-c16",
        _ => "agent-proxy-custom",
    }
}

#[allow(clippy::too_many_arguments)]
fn record_burst_workload(
    report: &mut Report<'_>,
    fixture: &BenchFixture,
    size: usize,
    workload: &'static str,
    concurrency_levels: &[usize],
    latency_ladder: &[u64],
    samples: usize,
    burst_size: usize,
    timeout: Duration,
    make_request: impl Fn(usize) -> Value,
) -> Result<()> {
    for &rtt_ms in latency_ladder {
        fixture.relay.set_rtt_ms(rtt_ms);
        let mut baseline_throughput: Option<f64> = None;
        for &c in concurrency_levels {
            let mut session = ProxySession::spawn(
                &fixture.ket_bin,
                &fixture.relay.origin(),
                fixture.daemon.token(),
                &fixture.key_path,
                &fixture.cert_path,
                c,
                timeout,
            )?;
            let warmup = (0..c.min(4)).map(&make_request).collect();
            let _ = session.run_burst(warmup, timeout)?;

            let mut all_req_latencies = Vec::with_capacity(samples * burst_size);
            let mut burst_walls = Vec::with_capacity(samples);
            let mut total_ok = 0usize;
            let mut total_err = 0usize;
            for trial in 0..samples {
                let reqs: Vec<Value> = (0..burst_size)
                    .map(|idx| make_request(trial * burst_size + idx))
                    .collect();
                let (wall_us, lats, ok_n, err_n) = session.run_burst(reqs, timeout)?;
                burst_walls.push(wall_us);
                all_req_latencies.extend(lats);
                total_ok += ok_n;
                total_err += err_n;
            }
            all_req_latencies.sort_by(f64::total_cmp);
            burst_walls.sort_by(f64::total_cmp);
            let total_wall_secs: f64 = burst_walls.iter().sum::<f64>() / 1e6;
            let throughput_ops_s = if total_wall_secs > 0.0 {
                total_ok as f64 / total_wall_secs
            } else {
                0.0
            };
            if c == 1 {
                baseline_throughput = Some(throughput_ops_s);
            }
            let speedup = baseline_throughput
                .filter(|&b| b > 0.0)
                .map_or(1.0, |b| throughput_ops_s / b);

            let mut metrics = BTreeMap::new();
            metrics.insert("auth_label", json!(AUTH_PROXY_SIGNED));
            metrics.insert("concurrency", json!(c));
            metrics.insert(
                "mode",
                json!(if c <= 1 { "serialized" } else { "concurrent" }),
            );
            metrics.insert("injected_rtt_ms", json!(rtt_ms));
            metrics.insert("burst_ops", json!(burst_size));
            metrics.insert("trials", json!(samples));
            metrics.insert("ok_count", json!(total_ok));
            metrics.insert("error_count", json!(total_err));
            metrics.insert("p50_us", json!(nearest_rank(&all_req_latencies, 50)));
            metrics.insert("p95_us", json!(nearest_rank(&all_req_latencies, 95)));
            metrics.insert("p99_us", json!(nearest_rank(&all_req_latencies, 99)));
            metrics.insert("mean_us", json!(mean(&all_req_latencies)));
            metrics.insert("burst_p50_us", json!(nearest_rank(&burst_walls, 50)));
            metrics.insert("burst_p95_us", json!(nearest_rank(&burst_walls, 95)));
            metrics.insert("burst_p99_us", json!(nearest_rank(&burst_walls, 99)));
            metrics.insert("throughput_ops_s", json!(throughput_ops_s));
            metrics.insert("speedup_vs_c1", json!(speedup));
            metrics.insert("rss_bytes", json!(rss()));

            report.row(
                Suite::ProxyConcurrency,
                workload,
                size,
                system_label(c),
                serde_json::to_value(metrics)?,
            );
        }
    }
    fixture.relay.set_rtt_ms(0);
    Ok(())
}

fn record_hol_isolation(
    report: &mut Report<'_>,
    fixture: &BenchFixture,
    size: usize,
    concurrency_levels: &[usize],
    samples: usize,
    timeout: Duration,
) -> Result<()> {
    fixture.relay.set_rtt_ms(0);
    let mut baseline_p50: Option<f64> = None;
    for &c in concurrency_levels {
        let mut session = ProxySession::spawn(
            &fixture.ket_bin,
            &fixture.relay.origin(),
            fixture.daemon.token(),
            &fixture.key_path,
            &fixture.cert_path,
            c,
            timeout,
        )?;
        let mut fast_latencies = Vec::with_capacity(samples);
        let mut slow_latencies = Vec::with_capacity(samples);
        let mut out_of_order_wins = 0usize;
        for trial in 0..samples {
            let slow_id = session.alloc_id();
            let fast_id = session.alloc_id();
            let sent = Instant::now();
            session.send(&json!({
                "jsonrpc": "2.0",
                "id": slow_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_search",
                    "arguments": { "query": "return f", "limit": 200 }
                }
            }))?;
            session.send(&json!({
                "jsonrpc": "2.0",
                "id": fast_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_read",
                    "arguments": { "symbol": format!("m0::f{}", trial % 25) }
                }
            }))?;
            let (first, first_t) = session.responses.recv_timeout(timeout)?;
            let (second, second_t) = session.responses.recv_timeout(timeout)?;
            let first_us = first_t.saturating_duration_since(sent).as_secs_f64() * 1e6;
            let second_us = second_t.saturating_duration_since(sent).as_secs_f64() * 1e6;
            if first["id"] == json!(fast_id) {
                out_of_order_wins += 1;
                fast_latencies.push(first_us);
                slow_latencies.push(second_us);
            } else {
                slow_latencies.push(first_us);
                fast_latencies.push(second_us);
            }
            assert!(first["error"].is_null() && second["error"].is_null());
        }
        fast_latencies.sort_by(f64::total_cmp);
        slow_latencies.sort_by(f64::total_cmp);
        let fast_p50 = nearest_rank(&fast_latencies, 50).unwrap_or(0.0);
        if c == 1 {
            baseline_p50 = Some(fast_p50);
        }
        let hol_reduction = baseline_p50
            .filter(|&b| b > 0.0)
            .map_or(1.0, |b| b / fast_p50.max(1.0));
        let mut metrics = BTreeMap::new();
        metrics.insert("auth_label", json!(AUTH_PROXY_SIGNED));
        metrics.insert("concurrency", json!(c));
        metrics.insert(
            "mode",
            json!(if c <= 1 { "serialized" } else { "concurrent" }),
        );
        metrics.insert("trials", json!(samples));
        metrics.insert("fast_read_p50_us", json!(fast_p50));
        metrics.insert("fast_read_p95_us", json!(nearest_rank(&fast_latencies, 95)));
        metrics.insert("fast_read_p99_us", json!(nearest_rank(&fast_latencies, 99)));
        metrics.insert(
            "slow_search_p50_us",
            json!(nearest_rank(&slow_latencies, 50)),
        );
        metrics.insert("fast_finished_first", json!(out_of_order_wins));
        metrics.insert("hol_speedup_vs_c1", json!(hol_reduction));
        report.row(
            Suite::ProxyConcurrency,
            "Proxy HoL isolation (search + fast read)",
            size,
            system_label(c),
            serde_json::to_value(metrics)?,
        );
    }
    Ok(())
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let ci_fixture = report.options.ci_fixture;
    let node_tiers = if ci_fixture {
        vec![200]
    } else if !report.options.tiers.is_empty() {
        report
            .options
            .tiers
            .iter()
            .copied()
            .filter(|&n| n > 0)
            .collect()
    } else {
        vec![10_000]
    };
    let samples = if ci_fixture {
        report.options.samples.get().min(3)
    } else {
        report.options.samples.get().clamp(3, 50)
    };
    let burst_size = if ci_fixture { 8 } else { 16 };
    let latency_ladder: Vec<u64> = if ci_fixture {
        vec![0, 10]
    } else if report.options.latency_ms.is_empty() {
        vec![0, 10, 50]
    } else {
        report.options.latency_ms.clone()
    };
    let mut concurrency_levels: Vec<usize> = if ci_fixture {
        vec![1, 4]
    } else if report.options.concurrency.is_empty() {
        vec![1, 2, 4, 8]
    } else {
        let mut levels = report.options.concurrency.clone();
        if !levels.contains(&1) {
            levels.insert(0, 1);
        }
        levels.sort_unstable();
        levels.dedup();
        levels
    };
    if concurrency_levels.is_empty() {
        concurrency_levels.push(1);
    }
    let timeout = Duration::from_millis(report.options.timeout_ms.max(1_000));

    for size in node_tiers {
        let fixture = build_fixture(size)?;
        record_burst_workload(
            report,
            &fixture,
            size,
            "Proxy concurrent single reads",
            &concurrency_levels,
            &latency_ladder,
            samples,
            burst_size,
            timeout,
            |idx| {
                json!({
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {
                        "name": "ket_read",
                        "arguments": { "symbol": format!("m0::f{}", idx % 40) }
                    }
                })
            },
        )?;
        record_burst_workload(
            report,
            &fixture,
            size,
            "Proxy concurrent grouped reads (#300)",
            &concurrency_levels,
            &latency_ladder,
            samples,
            burst_size,
            timeout,
            |idx| {
                let base = (idx * 3) % 36;
                json!({
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {
                        "name": "ket_read",
                        "arguments": {
                            "symbols": [
                                format!("m0::f{base}"),
                                format!("m0::f{}", base + 1),
                                format!("m0::f{}", base + 2)
                            ],
                            "depth": 1,
                            "limit": 8
                        }
                    }
                })
            },
        )?;
        record_hol_isolation(
            report,
            &fixture,
            size,
            &concurrency_levels,
            samples,
            timeout,
        )?;
    }
    Ok(())
}
