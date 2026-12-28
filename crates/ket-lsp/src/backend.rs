//! Local daemon discovery, `/api/ui/state` fetcher, and zero-polling SSE subscription thread.

use crate::model::{LocalWorkspaceCache, LspWorkspaceState};
use crate::server::ServerEvent;
use ket_daemon::server::DaemonClient;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct DaemonEndpoint {
    pub(crate) addr: String,
    pub(crate) token: String,
}

/// Validate and canonicalize a daemon origin URL strictly to loopback (`127.0.0.1`, `[::1]`, or `localhost`).
pub(crate) fn normalize_loopback_origin(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        _ => return None,
    };
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '\\'])
        || rest.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    let (host, port_str) = if let Some(after_bracket) = rest.strip_prefix('[') {
        let (ipv6, tail) = after_bracket.split_once(']')?;
        if ipv6 != "::1" {
            return None;
        }
        let port = match tail {
            "" => None,
            s => Some(s.strip_prefix(':')?),
        };
        ("[::1]", port)
    } else {
        let (host_raw, port) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        match host_raw.to_ascii_lowercase().as_str() {
            "127.0.0.1" => ("127.0.0.1", port),
            "localhost" => ("localhost", port),
            _ => return None,
        }
    };
    if let Some(p) = port_str {
        if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port_num: u16 = p.parse().ok()?;
        if port_num == 0 {
            return None;
        }
        return Some(format!("{scheme}://{host}:{port_num}"));
    }
    Some(format!("{scheme}://{host}"))
}

/// Discover a running `ket serve-http` daemon via env override or `.ket/daemon.json`.
pub(crate) fn discover_endpoint(workspace_root: &Path) -> Option<DaemonEndpoint> {
    if let (Ok(addr), Ok(token)) = (
        std::env::var("KET_DAEMON_ADDR"),
        std::env::var("KET_DAEMON_TOKEN"),
    ) {
        let token = token.trim().to_string();
        if let Some(addr) = normalize_loopback_origin(&addr) {
            if !token.is_empty() {
                return Some(DaemonEndpoint { addr, token });
            }
        }
    }
    for dir in workspace_root.ancestors() {
        if let Ok(Some(client)) = DaemonClient::discover(dir) {
            let raw_addr = client.addr();
            if let Some(addr) = normalize_loopback_origin(raw_addr) {
                if let Some(token) = client.token_for(raw_addr) {
                    return Some(DaemonEndpoint {
                        addr,
                        token: token.to_string(),
                    });
                }
            }
        }
    }
    None
}

fn short_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into()
}

fn sse_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(5)))
        .build()
        .into()
}

pub(crate) fn fetch_ui_state(endpoint: &DaemonEndpoint) -> Result<Value, String> {
    short_agent()
        .get(format!("{}/api/ui/state", endpoint.addr))
        .header("Authorization", format!("Bearer {}", endpoint.token))
        .call()
        .and_then(|mut r| r.body_mut().read_json::<Value>())
        .map_err(|e| format!("GET /api/ui/state failed: {e}"))
}

/// Best-effort synchronous initial state load during LSP `initialize`.
pub(crate) fn load_initial_state(
    workspace_root: &Path,
) -> (LspWorkspaceState, LocalWorkspaceCache) {
    let mut local_cache = LocalWorkspaceCache::default();
    if let Some(ep) = discover_endpoint(workspace_root) {
        if let Ok(ui) = fetch_ui_state(&ep) {
            return (
                LspWorkspaceState::from_ui_state(&ui, Some(ep.addr), "connected_sse"),
                local_cache,
            );
        }
    }
    for dir in workspace_root.ancestors() {
        if dir.join(".ket").join("config.json").is_file() {
            if let Ok(local) = local_cache.load(dir) {
                return (local, local_cache);
            }
        }
    }
    (
        LspWorkspaceState {
            frontier: "F0".to_string(),
            sync_state: "disconnected".to_string(),
            ..LspWorkspaceState::default()
        },
        local_cache,
    )
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) {
    let chunk = Duration::from_millis(50);
    let mut elapsed = Duration::ZERO;
    while elapsed < total && !stop.load(Ordering::Relaxed) {
        thread::sleep(chunk);
        elapsed += chunk;
    }
}

fn consume_sse_stream(
    endpoint: &DaemonEndpoint,
    tx: &mpsc::Sender<ServerEvent>,
    stop: &AtomicBool,
    last_event_id: &mut Option<u64>,
) -> Result<(), String> {
    if let Ok(ui) = fetch_ui_state(endpoint) {
        let state =
            LspWorkspaceState::from_ui_state(&ui, Some(endpoint.addr.clone()), "connected_sse");
        let _ = tx.send(ServerEvent::StateUpdated(state));
    }

    let mut req = sse_agent()
        .get(format!("{}/events", endpoint.addr))
        .header("Authorization", format!("Bearer {}", endpoint.token))
        .header("Accept", "text/event-stream");
    if let Some(seq) = *last_event_id {
        req = req.header("Last-Event-ID", seq.to_string());
    }
    let response = req
        .call()
        .map_err(|e| format!("SSE connect failed: {e}"))?;

    let mut reader = BufReader::new(response.into_body().into_reader());
    let mut line = String::new();
    let mut event_name = String::new();
    let mut event_id: Option<u64> = None;
    let mut data_buf = String::new();
    let mut saw_data = false;

    while !stop.load(Ordering::Relaxed) {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("SSE read error: {e}"))?;
        if n == 0 {
            return Err("SSE stream ended".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if saw_data {
                let (ev_type, env_seq) =
                    serde_json::from_str::<ket_core::KetEvent>(&data_buf).map_or_else(
                        |_| (event_name.as_str().to_owned(), None),
                        |env| {
                            let ty = if env.event_type.is_empty() {
                                event_name.clone()
                            } else {
                                env.event_type
                            };
                            (ty, Some(env.seq))
                        },
                    );
                if let Some(seq) = env_seq.or(event_id) {
                    *last_event_id = Some(seq);
                }
                if ev_type != "stream.connected" && ev_type != "connected" {
                    if let Ok(ui) = fetch_ui_state(endpoint) {
                        let state = LspWorkspaceState::from_ui_state(
                            &ui,
                            Some(endpoint.addr.clone()),
                            "connected_sse",
                        );
                        if tx.send(ServerEvent::StateUpdated(state)).is_err() {
                            return Ok(());
                        }
                    }
                }
            }
            event_name.clear();
            event_id = None;
            data_buf.clear();
            saw_data = false;
        } else if let Some(id_val) = trimmed.strip_prefix("id:") {
            if let Ok(parsed) = id_val.trim().parse::<u64>() {
                event_id = Some(parsed);
            }
        } else if let Some(ev) = trimmed.strip_prefix("event:") {
            event_name = ev.trim().to_string();
        } else if let Some(data) = trimmed.strip_prefix("data:") {
            if saw_data {
                data_buf.push('\n');
            }
            data_buf.push_str(data.strip_prefix(' ').unwrap_or(data));
            saw_data = true;
        }
    }
    Ok(())
}

/// Spawn a background thread subscribing to the local daemon's `/events` SSE stream
/// so state updates push immediately with zero manual polling, falling back to a cached
/// read-only `.ket/` snapshot reader when no daemon is active.
pub(crate) fn spawn_sse_watcher(
    workspace_root: PathBuf,
    tx: mpsc::Sender<ServerEvent>,
    stop: Arc<AtomicBool>,
    mut local_cache: LocalWorkspaceCache,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("ket-lsp-sse".to_string())
        .spawn(move || {
            let mut last_event_id: Option<u64> = None;
            let mut last_addr = String::new();
            while !stop.load(Ordering::Relaxed) {
                if let Some(ep) = discover_endpoint(&workspace_root) {
                    if ep.addr != last_addr {
                        last_addr.clone_from(&ep.addr);
                        last_event_id = None;
                    }
                    local_cache.invalidate();
                    if consume_sse_stream(&ep, &tx, &stop, &mut last_event_id).is_ok() {
                        break;
                    }
                } else {
                    for dir in workspace_root.ancestors() {
                        if dir.join(".ket").join("config.json").is_file() {
                            if let Ok(Some(local)) = local_cache.poll_if_changed(dir) {
                                if tx.send(ServerEvent::StateUpdated(local)).is_err() {
                                    return;
                                }
                            }
                            break;
                        }
                    }
                }
                sleep_interruptible(&stop, Duration::from_millis(500));
            }
        })
        .expect("spawn ket-lsp SSE watcher thread")
}

#[cfg(test)]
mod tests {
    use super::normalize_loopback_origin;

    #[test]
    fn normalize_loopback_origin_accepts_loopback_hosts() {
        assert_eq!(
            normalize_loopback_origin("http://127.0.0.1:4173").as_deref(),
            Some("http://127.0.0.1:4173")
        );
        assert_eq!(
            normalize_loopback_origin("http://127.0.0.1:4173/").as_deref(),
            Some("http://127.0.0.1:4173")
        );
        assert_eq!(
            normalize_loopback_origin("http://[::1]:4173").as_deref(),
            Some("http://[::1]:4173")
        );
        assert_eq!(
            normalize_loopback_origin("http://localhost:4173").as_deref(),
            Some("http://localhost:4173")
        );
        assert_eq!(
            normalize_loopback_origin("HTTP://LOCALHOST:4173").as_deref(),
            Some("http://localhost:4173")
        );
        assert_eq!(
            normalize_loopback_origin("https://127.0.0.1:8443").as_deref(),
            Some("https://127.0.0.1:8443")
        );
        assert_eq!(
            normalize_loopback_origin("http://localhost").as_deref(),
            Some("http://localhost")
        );
    }

    #[test]
    fn normalize_loopback_origin_rejects_non_loopback_and_spoofed_hosts() {
        for bad in [
            "",
            "http://127.0.0.1.evil.com:4173",
            "http://localhost.evil.com:4173",
            "http://evil.localhost:4173",
            "http://0.0.0.0:4173",
            "http://[::]:4173",
            "http://[::ffff:127.0.0.1]:4173",
            "http://127.0.0.2:4173",
            "http://0177.0.0.1:4173",
            "http://2130706433:4173",
            "http://169.254.169.254:4173",
            "https://attacker.example:4173",
            "http://127.0.0.1@evil.com:4173",
            "http://user:pass@127.0.0.1:4173",
            "http://127.0.0.1\\@evil.com:4173",
            "http://127.0.0.1:4173/extra",
            "http://127.0.0.1:4173?foo=bar",
            "http://127.0.0.1:4173#frag",
            "http://127.0.0.1:0",
            "http://127.0.0.1:04173",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:4173\r\n",
            "ftp://127.0.0.1:21",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert_eq!(
                normalize_loopback_origin(bad),
                None,
                "expected rejection for {bad:?}"
            );
        }
    }
}
