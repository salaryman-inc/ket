//! Loopback-only HTTP/1.1 and SSE controlled-latency relay for MCP benchmarks.
//!
//! Binds strictly to `127.0.0.1:0`, connects strictly to `127.0.0.1:<upstream_port>`,
//! preserves persistent keep-alive connections and SSE streams, counts exact wire
//! requests and bytes, and injects configurable deterministic round-trip delay
//! without exposing loopback services externally.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Snapshot of wire-level counters observed by [`LoopbackLatencyRelay`].
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct RelayCounters {
    pub connections: u64,
    pub http_requests: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
}

#[derive(Debug, Default)]
struct AtomicRelayCounters {
    connections: AtomicU64,
    http_requests: AtomicU64,
    request_bytes: AtomicU64,
    response_bytes: AtomicU64,
}

impl AtomicRelayCounters {
    fn snapshot(&self) -> RelayCounters {
        RelayCounters {
            connections: self.connections.load(Ordering::Relaxed),
            http_requests: self.http_requests.load(Ordering::Relaxed),
            request_bytes: self.request_bytes.load(Ordering::Relaxed),
            response_bytes: self.response_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Strictly local `127.0.0.1` HTTP/SSE relay injecting symmetric one-way latency.
#[derive(Debug)]
pub(super) struct LoopbackLatencyRelay {
    local_addr: SocketAddr,
    rtt_ms: Arc<AtomicU64>,
    counters: Arc<AtomicRelayCounters>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LoopbackLatencyRelay {
    /// Start a loopback-only relay forwarding to `http://127.0.0.1:<upstream_port>`.
    pub(super) fn start(upstream_origin: &str, initial_rtt_ms: u64) -> Result<Self, String> {
        let upstream_port = upstream_origin
            .trim_end_matches('/')
            .strip_prefix("http://127.0.0.1:")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or("Expected loopback upstream origin http://127.0.0.1:<port>")?;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| format!("Failed to bind loopback latency relay: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to query relay address: {e}"))?;
        if !local_addr.ip().is_loopback() {
            return Err("Latency relay must bind strictly to loopback".into());
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Failed to configure relay socket: {e}"))?;
        let rtt_ms = Arc::new(AtomicU64::new(initial_rtt_ms));
        let counters = Arc::new(AtomicRelayCounters::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let rtt_clone = Arc::clone(&rtt_ms);
        let counters_clone = Arc::clone(&counters);
        let shutdown_clone = Arc::clone(&shutdown);
        let relay_port = local_addr.port();

        let accept_thread = thread::Builder::new()
            .name("ket-bench-relay".into())
            .spawn(move || {
                let mut workers = Vec::new();
                while !shutdown_clone.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                continue;
                            }
                            let _ = stream.set_nonblocking(false);
                            counters_clone.connections.fetch_add(1, Ordering::Relaxed);
                            let rtt = Arc::clone(&rtt_clone);
                            let cnt = Arc::clone(&counters_clone);
                            let stop = Arc::clone(&shutdown_clone);
                            if let Ok(handle) = thread::Builder::new()
                                .name("ket-bench-relay-conn".into())
                                .spawn(move || {
                                    let _ = handle_connection(
                                        stream,
                                        relay_port,
                                        upstream_port,
                                        &rtt,
                                        &cnt,
                                        &stop,
                                    );
                                })
                            {
                                workers.push(handle);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
                for worker in workers {
                    let _ = worker.join();
                }
            })
            .map_err(|e| format!("Failed to spawn relay accept thread: {e}"))?;

        Ok(Self {
            local_addr,
            rtt_ms,
            counters,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    /// Loopback HTTP origin exposed to benchmark clients (`http://127.0.0.1:<port>`).
    pub(super) fn origin(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Update injected round-trip latency in milliseconds.
    pub(super) fn set_rtt_ms(&self, rtt_ms: u64) {
        self.rtt_ms.store(rtt_ms, Ordering::SeqCst);
    }

    /// Snapshot current wire-level counters.
    pub(super) fn counters(&self) -> RelayCounters {
        self.counters.snapshot()
    }
}

impl Drop for LoopbackLatencyRelay {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(50));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn sleep_interruptible(shutdown: &AtomicBool, total: Duration) -> bool {
    if total.is_zero() {
        return !shutdown.load(Ordering::SeqCst);
    }
    let slice = Duration::from_millis(10);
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

type HttpHead = (String, Vec<(String, String)>);

fn read_request_head(
    reader: &mut BufReader<TcpStream>,
    shutdown: &AtomicBool,
) -> io::Result<Option<HttpHead>> {
    let mut start_line = String::new();
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(None);
        }
        match reader.read_line(&mut start_line) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(err) => return Err(err),
        }
    }
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(30)));
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            headers.push((name.trim().to_owned(), val.trim().to_owned()));
        }
    }
    Ok(Some((start_line, headers)))
}

fn read_headers_interruptible(
    reader: &mut BufReader<TcpStream>,
    shutdown: &AtomicBool,
    max_wait: Duration,
) -> io::Result<Option<HttpHead>> {
    let deadline = std::time::Instant::now() + max_wait;
    let mut start_line = String::new();
    loop {
        if shutdown.load(Ordering::SeqCst) || std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        match reader.read_line(&mut start_line) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(err) => return Err(err),
        }
    }
    let mut headers = Vec::new();
    loop {
        if shutdown.load(Ordering::SeqCst) || std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((name, val)) = trimmed.split_once(':') {
                    headers.push((name.trim().to_owned(), val.trim().to_owned()));
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(Some((start_line, headers)))
}

fn header_value<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(target))
        .map(|(_, val)| val.as_str())
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            break;
        }
        out.extend_from_slice(size_line.as_bytes());
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if chunk_size == 0 {
            loop {
                let mut trailer = String::new();
                if reader.read_line(&mut trailer)? == 0 {
                    break;
                }
                out.extend_from_slice(trailer.as_bytes());
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0u8; chunk_size + 2];
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn read_http_body<R: BufRead>(
    reader: &mut R,
    headers: &[(String, String)],
    status_no_body: bool,
) -> io::Result<Vec<u8>> {
    if status_no_body {
        return Ok(Vec::new());
    }
    if header_value(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return read_chunked_body(reader);
    }
    if let Some(len) = header_value(headers, "content-length").and_then(|v| v.parse::<usize>().ok())
    {
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body)?;
        }
        return Ok(body);
    }
    Ok(Vec::new())
}

fn serialize_head(start_line: &str, headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(start_line.as_bytes());
    for (name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn connect_upstream(upstream_port: u16) -> io::Result<(TcpStream, BufReader<TcpStream>)> {
    let stream = TcpStream::connect(("127.0.0.1", upstream_port))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let read_half = stream.try_clone()?;
    Ok((stream, BufReader::new(read_half)))
}

fn handle_connection(
    client_stream: TcpStream,
    relay_port: u16,
    upstream_port: u16,
    rtt_ms: &AtomicU64,
    counters: &AtomicRelayCounters,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let _ = client_stream.set_nodelay(true);
    let (mut upstream_write, mut upstream_reader) = connect_upstream(upstream_port)?;
    let mut client_write = client_stream.try_clone()?;
    let mut client_reader = BufReader::new(client_stream);

    let relay_origin = format!("http://127.0.0.1:{relay_port}");
    let upstream_host = format!("127.0.0.1:{upstream_port}");
    let upstream_origin = format!("http://{upstream_host}");

    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _ = client_reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(250)));
        let Some((req_line, mut req_headers)) = read_request_head(&mut client_reader, shutdown)?
        else {
            return Ok(());
        };
        if header_value(&req_headers, "expect")
            .is_some_and(|v| v.to_ascii_lowercase().contains("100-continue"))
        {
            client_write.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            client_write.flush()?;
            req_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("expect"));
        }
        let req_body = read_http_body(&mut client_reader, &req_headers, false)?;

        let client_close = header_value(&req_headers, "connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        for (name, val) in &mut req_headers {
            if name.eq_ignore_ascii_case("host") {
                val.clone_from(&upstream_host);
            } else if name.eq_ignore_ascii_case("origin") && val.eq_ignore_ascii_case(&relay_origin)
            {
                val.clone_from(&upstream_origin);
            }
        }

        let req_head = serialize_head(&req_line, &req_headers);
        counters.http_requests.fetch_add(1, Ordering::Relaxed);
        counters
            .request_bytes
            .fetch_add((req_head.len() + req_body.len()) as u64, Ordering::Relaxed);

        let cur_rtt = rtt_ms.load(Ordering::SeqCst);
        let one_way_in = Duration::from_millis(cur_rtt / 2);
        let one_way_out = Duration::from_millis(cur_rtt.saturating_sub(cur_rtt / 2));

        if !sleep_interruptible(shutdown, one_way_in) {
            return Ok(());
        }
        let mut response_head = None;
        for attempt in 0..2 {
            let write_ok = upstream_write
                .write_all(&req_head)
                .and_then(|()| {
                    if req_body.is_empty() {
                        Ok(())
                    } else {
                        upstream_write.write_all(&req_body)
                    }
                })
                .and_then(|()| upstream_write.flush());
            if write_ok.is_ok() {
                if let Ok(Some(head)) = read_headers_interruptible(
                    &mut upstream_reader,
                    shutdown,
                    Duration::from_secs(60),
                ) {
                    response_head = Some(head);
                    break;
                }
            }
            if attempt == 0 {
                let (new_write, new_reader) = connect_upstream(upstream_port)?;
                upstream_write = new_write;
                upstream_reader = new_reader;
            }
        }
        let Some((resp_line, resp_headers)) = response_head else {
            return Ok(());
        };
        let status_code = resp_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(200);
        let is_sse = header_value(&resp_headers, "content-type")
            .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"));
        let resp_head = serialize_head(&resp_line, &resp_headers);
        counters
            .response_bytes
            .fetch_add(resp_head.len() as u64, Ordering::Relaxed);

        if is_sse {
            if !sleep_interruptible(shutdown, one_way_out) {
                return Ok(());
            }
            client_write.write_all(&resp_head)?;
            client_write.flush()?;
            let _ = upstream_reader
                .get_ref()
                .set_read_timeout(Some(Duration::from_millis(250)));
            let mut frame_buf = Vec::new();
            let mut line = String::new();
            loop {
                if shutdown.load(Ordering::SeqCst) {
                    return Ok(());
                }
                line.clear();
                match upstream_reader.read_line(&mut line) {
                    Ok(0) => return Ok(()),
                    Ok(_) => {
                        frame_buf.extend_from_slice(line.as_bytes());
                        if line == "\n" || line == "\r\n" {
                            let delay = Duration::from_millis(rtt_ms.load(Ordering::SeqCst) / 2);
                            if !sleep_interruptible(shutdown, delay) {
                                return Ok(());
                            }
                            counters
                                .response_bytes
                                .fetch_add(frame_buf.len() as u64, Ordering::Relaxed);
                            if client_write.write_all(&frame_buf).is_err()
                                || client_write.flush().is_err()
                            {
                                return Ok(());
                            }
                            frame_buf.clear();
                        }
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => return Ok(()),
                }
            }
        }

        let no_body = matches!(status_code, 202 | 204 | 304) || req_line.starts_with("HEAD ");
        let _ = upstream_reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(30)));
        let resp_body = read_http_body(&mut upstream_reader, &resp_headers, no_body)?;
        let _ = upstream_reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(250)));
        counters
            .response_bytes
            .fetch_add(resp_body.len() as u64, Ordering::Relaxed);
        if !sleep_interruptible(shutdown, one_way_out) {
            return Ok(());
        }
        client_write.write_all(&resp_head)?;
        if !resp_body.is_empty() {
            client_write.write_all(&resp_body)?;
        }
        client_write.flush()?;

        let server_close = header_value(&resp_headers, "connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        if client_close || server_close {
            return Ok(());
        }
    }
}
