//! Local daemon discovery, `/api/ui/state` fetcher, and zero-polling SSE subscription thread.

use crate::model::LspWorkspaceState;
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

/// Discover a running `ket serve-http` daemon via env override or `.ket/daemon.json`.
pub(crate) fn discover_endpoint(workspace_root: &Path) -> Option<DaemonEndpoint> {
    if let (Ok(addr), Ok(token)) = (
        std::env::var("KET_DAEMON_ADDR"),
        std::env::var("KET_DAEMON_TOKEN"),
    ) {
        let addr = addr.trim().trim_end_matches('/').to_string();
        let token = token.trim().to_string();
        if !addr.is_empty() && !token.is_empty() {
            return Some(DaemonEndpoint { addr, token });
        }
    }
    for dir in workspace_root.ancestors() {
        if let Ok(Some(client)) = DaemonClient::discover(dir) {
            let addr = client.addr().to_string();
            if let Some(token) = client.token_for(&addr) {
                return Some(DaemonEndpoint {
                    addr,
                    token: token.to_string(),
                });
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
pub(crate) fn load_initial_state(workspace_root: &Path) -> LspWorkspaceState {
    if let Some(ep) = discover_endpoint(workspace_root) {
        if let Ok(ui) = fetch_ui_state(&ep) {
            return LspWorkspaceState::from_ui_state(&ui, Some(ep.addr), "connected_sse");
        }
    }
    for dir in workspace_root.ancestors() {
        if dir.join(".ket").join("config.json").is_file() {
            if let Ok(local) = LspWorkspaceState::from_local_workspace(dir) {
                return local;
            }
        }
    }
    LspWorkspaceState {
        frontier: "F0".to_string(),
        sync_state: "disconnected".to_string(),
        ..LspWorkspaceState::default()
    }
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
) -> Result<(), String> {
    if let Ok(ui) = fetch_ui_state(endpoint) {
        let state = LspWorkspaceState::from_ui_state(&ui, Some(endpoint.addr.clone()), "connected_sse");
        let _ = tx.send(ServerEvent::StateUpdated(state));
    }

    let response = sse_agent()
        .get(format!("{}/events", endpoint.addr))
        .header("Authorization", format!("Bearer {}", endpoint.token))
        .header("Accept", "text/event-stream")
        .call()
        .map_err(|e| format!("SSE connect failed: {e}"))?;

    let mut reader = BufReader::new(response.into_body().into_reader());
    let mut line = String::new();
    let mut event_name = String::new();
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
            if saw_data && event_name != "connected" {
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
            event_name.clear();
            saw_data = false;
        } else if let Some(ev) = trimmed.strip_prefix("event:") {
            event_name = ev.trim().to_string();
        } else if trimmed.starts_with("data:") {
            saw_data = true;
        }
    }
    Ok(())
}

/// Spawn a background thread subscribing to the local daemon's `/events` SSE stream
/// so state updates push immediately with zero manual polling.
pub(crate) fn spawn_sse_watcher(
    workspace_root: PathBuf,
    tx: mpsc::Sender<ServerEvent>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("ket-lsp-sse".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(ep) = discover_endpoint(&workspace_root) {
                    if consume_sse_stream(&ep, &tx, &stop).is_ok() {
                        break;
                    }
                } else {
                    for dir in workspace_root.ancestors() {
                        if dir.join(".ket").join("config.json").is_file() {
                            if let Ok(local) = LspWorkspaceState::from_local_workspace(dir) {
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
