use crate::cli_contract::{self, OutputMode};
use crate::service::{connect_service_for_signer, select_backend_for_store, SelectedStoreBackend};
use clap::Args;
use ket_daemon::server::DaemonClient;
use ket_daemon::service_ipc::{
    CanonicalStoreIdentity, ResumeSubscriptionResponse, DEFAULT_RESUME_WAIT_TIMEOUT_MS,
};
use ket_daemon::user_service::{CallerSigner, SubscriberCancelSignal, UserServiceClient};
use ket_daemon::{DaemonSyncWorktreeRequest, SystemClock};
use ket_workspace::{
    compute_lens_drift,
    compute_remote_freshness,
    human_lens_status,
    refresh_lens_conflicts_sidecar,
    sync_human_lens,
    KetWorkspaceServer,
    LocalLensManifest,
    McpProfile,
    RemoteFreshnessReport,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, SystemTime};

const SSE_RECONNECT_DELAY: Duration = Duration::from_millis(250);

/// Runs standalone by default without starting a daemon. Continuous watch polls
/// local workspace updates and attaches to SSE automatically when a daemon is
/// active; `--once` performs a single standalone snapshot and exits.
#[derive(Args)]
pub(super) struct Watch {
    /// Backing workspace source directory (auto-discovered when run inside a bound lens)
    src_dir: Option<PathBuf>,
    /// Lens working directory (auto-discovered when run inside a lens)
    work_dir: Option<PathBuf>,
    #[arg(long)]
    store: Option<PathBuf>,
    /// Apply incoming changes with the same preservation rules as ket sync
    #[arg(long)]
    sync: bool,
    /// Print the current status once in-process and exit without starting listeners
    #[arg(long)]
    once: bool,
    /// Poll interval in milliseconds
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    interval_ms: u64,
}

type LensStatus = (String, BTreeMap<String, Option<String>>);
type FileStamp = Option<(u64, Option<SystemTime>)>;

#[derive(Default)]
struct WatchState {
    previous: Option<(LensStatus, String)>,
    last_stamp: Option<(FileStamp, FileStamp)>,
    frontier: String,
    expected_revision: Option<String>,
    remote_freshness: Option<RemoteFreshnessReport>,
    standalone_server: Option<KetWorkspaceServer>,
}

enum SseSignal {
    Connected(Option<String>),
    Frontier(String),
    Refresh,
}

struct SseStopGuard {
    stop: Arc<AtomicBool>,
    cancel: Option<SubscriberCancelSignal>,
}

impl SseStopGuard {
    const fn new(stop: Arc<AtomicBool>, cancel: Option<SubscriberCancelSignal>) -> Self {
        Self { stop, cancel }
    }
}

impl Drop for SseStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(ref sig) = self.cancel {
            sig.cancel();
        }
    }
}

fn sse_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(5)))
        .build()
        .into()
}

fn sleep_interruptible(stop: &AtomicBool, total: Duration) {
    let chunk = Duration::from_millis(50);
    let mut elapsed = Duration::ZERO;
    while elapsed < total && !stop.load(Ordering::Relaxed) {
        let nap = chunk.min(total.saturating_sub(elapsed));
        thread::sleep(nap);
        elapsed += nap;
    }
}

fn parse_sse_signal(event_name: &str, data: &str) -> (Option<u64>, Option<SseSignal>) {
    if let Ok(env) = serde_json::from_str::<ket_core::KetEvent>(data) {
        let ev_type = if env.event_type.is_empty() {
            event_name
        } else {
            env.event_type.as_str()
        };
        let signal = match ev_type {
            "stream.connected" | "connected" => {
                let frontier = env.payload["frontier"].as_str().map(str::to_owned);
                Some(SseSignal::Connected(frontier))
            }
            "upstream.frontier" => {
                if let Some(frontier) = env.payload["frontier"].as_str() {
                    if cli_contract::is_jsonl() {
                        let _ = cli_contract::emit_jsonl_value(&json!({
                            "type": "origin_frontier",
                            "frontier": frontier,
                            "nextSteps": ["ket sync"],
                        }));
                    } else if !cli_contract::is_quiet() {
                        eprintln!("Origin frontier {frontier:?} available. Run ket sync to reconcile.");
                    }
                }
                None
            }
            "frontier.advanced" => {
                let frontier = env.payload["frontier"].as_str().map(str::to_owned);
                Some(frontier.map_or(SseSignal::Refresh, SseSignal::Frontier))
            }
            "stream.reset" | "reset" => Some(SseSignal::Refresh),
            other
                if other.starts_with("finality.")
                    || other.starts_with("security.")
                    || other.starts_with("crl.") =>
            {
                Some(SseSignal::Refresh)
            }
            _ => None,
        };
        return (Some(env.seq), signal);
    }
    let signal = match event_name {
        "connected" | "stream.connected" => {
            let frontier = serde_json::from_str::<serde_json::Value>(data)
                .ok()
                .and_then(|v| v["frontier"].as_str().map(str::to_owned));
            Some(SseSignal::Connected(frontier))
        }
        "frontier" => {
            let trimmed = data.trim();
            if trimmed.is_empty() {
                Some(SseSignal::Refresh)
            } else {
                Some(SseSignal::Frontier(trimmed.to_owned()))
            }
        }
        "reset" | "stream.reset" | "excision" => Some(SseSignal::Refresh),
        other
            if other.starts_with("finality.")
                || other.starts_with("security.")
                || other.starts_with("crl.") =>
        {
            Some(SseSignal::Refresh)
        }
        _ => None,
    };
    (None, signal)
}

fn consume_sse_stream(
    client: &DaemonClient,
    tx: &mpsc::Sender<SseSignal>,
    stop: &AtomicBool,
    last_event_id: &mut Option<u64>,
) -> Result<(), String> {
    let addr = client.addr();
    let token = client
        .token_for(addr)
        .ok_or_else(|| "Missing daemon bearer token".to_string())?;
    let mut req = sse_agent()
        .get(format!("{addr}/events"))
        .header("Authorization", format!("Bearer {token}"))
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
                let (env_seq, signal) = parse_sse_signal(&event_name, &data_buf);
                if let Some(seq) = env_seq.or(event_id) {
                    *last_event_id = Some(seq);
                }
                if let Some(signal) = signal {
                    if tx.send(signal).is_err() {
                        return Ok(());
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
            ev.trim().clone_into(&mut event_name);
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

fn spawn_sse_listener(store_root: PathBuf, tx: mpsc::Sender<SseSignal>, stop: Arc<AtomicBool>) {
    let _ = thread::Builder::new()
        .name("ket-watch-sse".to_owned())
        .spawn(move || {
            let mut last_event_id: Option<u64> = None;
            let mut last_addr = String::new();
            while !stop.load(Ordering::Relaxed) {
                if let Ok(Some(client)) = DaemonClient::discover(&store_root) {
                    if client.addr() != last_addr {
                        client.addr().clone_into(&mut last_addr);
                        last_event_id = None;
                    }
                    if consume_sse_stream(&client, &tx, &stop, &mut last_event_id).is_ok() {
                        break;
                    }
                }
                sleep_interruptible(&stop, SSE_RECONNECT_DELAY);
            }
        });
}

fn spawn_service_subscription_listener(
    store: CanonicalStoreIdentity,
    signer: CallerSigner,
    tx: mpsc::Sender<SseSignal>,
    stop: Arc<AtomicBool>,
    cancel: SubscriberCancelSignal,
) {
    let _ = thread::Builder::new()
        .name("ket-watch-svc".to_owned())
        .spawn(move || {
            let clock = SystemClock::new();
            let mut client: Option<UserServiceClient> = None;
            let mut cursor_token: Option<String> = None;
            let mut backoff = SSE_RECONNECT_DELAY;
            let max_backoff = Duration::from_secs(2);
            while !stop.load(Ordering::Relaxed) && !cancel.is_cancelled() {
                if client.is_none() {
                    if let Ok(c) = connect_service_for_signer(&signer, None) {
                        client = Some(c);
                        backoff = SSE_RECONNECT_DELAY;
                    } else {
                        sleep_interruptible(&stop, backoff);
                        backoff = (backoff.saturating_mul(2)).min(max_backoff);
                        continue;
                    }
                }
                let Some(ref c) = client else {
                    continue;
                };
                let token = if let Some(tok) = cursor_token.clone() {
                    tok
                } else if let Ok(sub) = c.subscribe(&store, &signer, None, &clock) {
                    let _ = tx.send(SseSignal::Connected(Some(sub.current_frontier)));
                    cursor_token = Some(sub.cursor_token.clone());
                    backoff = SSE_RECONNECT_DELAY;
                    sub.cursor_token
                } else {
                    client = None;
                    sleep_interruptible(&stop, backoff);
                    backoff = (backoff.saturating_mul(2)).min(max_backoff);
                    continue;
                };
                let blocking = c.supports_blocking_subscription_delivery();
                let wait_ms = blocking.then_some(DEFAULT_RESUME_WAIT_TIMEOUT_MS);
                match c.resume_subscription_blocking(
                    &store,
                    &signer,
                    token,
                    None,
                    None,
                    None,
                    wait_ms,
                    &clock,
                    Some(&cancel),
                ) {
                    Ok(ResumeSubscriptionResponse::Replay {
                        events,
                        next_cursor_token,
                        has_more,
                        ..
                    }) => {
                        backoff = SSE_RECONNECT_DELAY;
                        cursor_token = Some(next_cursor_token);
                        if !events.is_empty() {
                            let latest_frontier = events
                                .iter()
                                .rev()
                                .find_map(|e| {
                                    e.get("frontier")
                                        .and_then(|v| v.as_str())
                                        .or_else(|| {
                                            e.pointer("/payload/frontier").and_then(|v| v.as_str())
                                        })
                                })
                                .map(str::to_owned);
                            let sig = latest_frontier
                                .map_or(SseSignal::Refresh, SseSignal::Frontier);
                            if tx.send(sig).is_err() {
                                return;
                            }
                        }
                        if has_more || blocking {
                            continue;
                        }
                    }
                    Ok(ResumeSubscriptionResponse::ResetRequired {
                        fresh_cursor_token,
                        current_frontier,
                        ..
                    }) => {
                        backoff = SSE_RECONNECT_DELAY;
                        cursor_token = Some(fresh_cursor_token);
                        if tx.send(SseSignal::Frontier(current_frontier)).is_err() {
                            return;
                        }
                        if blocking {
                            continue;
                        }
                    }
                    Err(err)
                        if err.code == ket_workspace::WorkspaceErrorCode::PermissionDenied =>
                    {
                        return;
                    }
                    Err(_) => {
                        if stop.load(Ordering::Relaxed) || cancel.is_cancelled() {
                            return;
                        }
                        client = None;
                        sleep_interruptible(&stop, backoff);
                        backoff = (backoff.saturating_mul(2)).min(max_backoff);
                        continue;
                    }
                }
                sleep_interruptible(&stop, Duration::from_millis(250));
            }
        });
}

fn signal_needs_reload(signal: &SseSignal, current_frontier: &str) -> bool {
    match signal {
        SseSignal::Refresh => true,
        SseSignal::Frontier(next) | SseSignal::Connected(Some(next)) => next != current_frontier,
        SseSignal::Connected(None) => false,
    }
}

impl Watch {
    fn resolve_targets(&self) -> Result<(PathBuf, PathBuf, Option<PathBuf>), String> {
        match (&self.src_dir, &self.work_dir) {
            (Some(src), Some(work)) => Ok((src.clone(), work.clone(), self.store.clone())),
            (Some(single), None) => {
                if let Some(lens) = super::daily::discover_lens_from(single)? {
                    let store = self.store.clone().or(lens.manifest.store_root);
                    let src = lens
                        .manifest
                        .source_dir
                        .or_else(|| store.clone())
                        .or_else(|| super::daily::find_ket_store_root(&lens.lens_root))
                        .unwrap_or_else(|| single.clone());
                    Ok((src, lens.lens_root, store))
                } else {
                    Ok((single.clone(), single.clone(), self.store.clone()))
                }
            }
            (None, None) => {
                let lens = super::daily::discover_lens_cwd()?.ok_or_else(|| {
                    "No .ket-lens workspace here or above. Pass <src_dir> <work_dir> or run inside a lens."
                        .to_string()
                })?;
                let store = self.store.clone().or(lens.manifest.store_root);
                let src = lens
                    .manifest
                    .source_dir
                    .or_else(|| store.clone())
                    .or_else(|| super::daily::find_ket_store_root(&lens.lens_root))
                    .ok_or_else(|| {
                        format!(
                            "Lens at {} has no bound storeRoot/sourceDir. Pass <src_dir> <work_dir>.",
                            lens.lens_root.display()
                        )
                    })?;
                Ok((src, lens.lens_root, store))
            }
            (None, Some(_)) => unreachable!(),
        }
    }

    fn emit_sync_report(frontier: &str, updated: &[String], preserved: &[String]) -> Result<(), String> {
        match cli_contract::output_mode() {
            OutputMode::Jsonl => {
                cli_contract::emit_jsonl_value(&json!({
                    "type": "sync",
                    "frontier": frontier,
                    "updatedCount": updated.len(),
                    "preservedLocalCount": preserved.len(),
                    "updatedFiles": updated,
                    "preservedLocalFiles": preserved,
                }))?;
            }
            OutputMode::Json | OutputMode::Quiet => {}
            OutputMode::Human => {
                println!(
                    "Synced {} (updated={}, preservedLocal={})",
                    frontier,
                    updated.len(),
                    preserved.len()
                );
                let _ = io::stdout().flush();
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn refresh_and_report(
        &self,
        src_dir: &Path,
        work_dir: &Path,
        store: Option<&PathBuf>,
        store_root: &Path,
        active_daemon: Option<&DaemonClient>,
        state: &mut WatchState,
        force_reload: bool,
    ) -> Result<(), String> {
        let expected_revision = state.expected_revision.take();
        let mut status = human_lens_status(work_dir)?;
        let log_stamp = fs::metadata(store_root.join(".ket/log.jsonl"))
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        let state_stamp = fs::metadata(store_root.join(".ket/state.json"))
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        let stamp = (log_stamp, state_stamp);
        let mut refreshed_sidecar = false;
        let mut sync_outcome: Option<(Vec<String>, Vec<String>)> = None;
        let needs_refresh = force_reload
            || state.frontier.is_empty()
            || state.last_stamp.as_ref() != Some(&stamp)
            || (self.sync && status.0 != state.frontier);

        if let Some(client) = active_daemon {
            state.standalone_server = None;
            if needs_refresh {
                if self.sync {
                    let res = client.sync_worktree(&DaemonSyncWorktreeRequest {
                        work_dir: work_dir.to_path_buf(),
                        expected_revision,
                        only_if_behind: true,
                        refresh_conflicts: true,
                        ensure_in_place: false,
                        filesystem_policy: ket_lang::MaterializerConfig::from_env().policy,
                    })?;
                    state.frontier = res.frontier;
                    state.last_stamp = Some(stamp);
                    state.remote_freshness = res.remote_freshness;
                    refreshed_sidecar = true;
                    if res.synced {
                        if matches!(cli_contract::output_mode(), OutputMode::Json) {
                            sync_outcome = Some((res.updated, res.preserved));
                        } else {
                            Self::emit_sync_report(&state.frontier, &res.updated, &res.preserved)?;
                        }
                        status = human_lens_status(work_dir)?;
                    }
                } else {
                    let ctx = client.workspace_context()?;
                    state.frontier = ctx.frontier;
                    state.last_stamp = Some(stamp);
                    state.remote_freshness = ctx.remote_freshness;
                }
            }
        } else if needs_refresh {
            if let Some(ref mut server) = state.standalone_server {
                server.refresh_if_stale()?;
            } else {
                state.standalone_server = Some(if self.sync {
                    KetWorkspaceServer::new(src_dir, store.cloned(), McpProfile::Full)?
                } else {
                    KetWorkspaceServer::open_for_inspection(src_dir.to_path_buf(), store.cloned())?
                });
            }
            let server = state.standalone_server.as_mut().unwrap();
            state.frontier = server.repo.frontier_id();
            state.last_stamp = Some(stamp);
            state.remote_freshness = compute_remote_freshness(server, None).ok();
            if self.sync && status.0 != state.frontier {
                let (registry, graph, frontier) = server.with_snapshot(|ws| {
                    if let Some(ref expected) = expected_revision {
                        if expected != &ws.revision_id()? {
                            return Err(
                                "Workspace advanced during sync. Retry ket watch --sync.".into(),
                            );
                        }
                    }
                    Ok((
                        std::sync::Arc::clone(&ws.registry),
                        ws.repo.graph.clone(),
                        ws.repo.frontier_id(),
                    ))
                })?;
                let (updated, preserved) = sync_human_lens(&registry, &graph, work_dir, &frontier)?;
                state.frontier = frontier;
                if matches!(cli_contract::output_mode(), OutputMode::Json) {
                    sync_outcome = Some((updated, preserved));
                } else {
                    Self::emit_sync_report(&state.frontier, &updated, &preserved)?;
                }
                status = human_lens_status(work_dir)?;
            }
            if self.sync {
                let _ = refresh_lens_conflicts_sidecar(server, work_dir);
                refreshed_sidecar = true;
            }
        }

        let current = (status, state.frontier.clone());
        if state.previous.as_ref() != Some(&current) {
            if self.sync
                && !refreshed_sidecar
                && work_dir.join(".ket-lens/conflicts.json").is_file()
            {
                if let Some(client) = active_daemon {
                    let _ = client.sync_worktree(&DaemonSyncWorktreeRequest {
                        work_dir: work_dir.to_path_buf(),
                        expected_revision: None,
                        only_if_behind: true,
                        refresh_conflicts: true,
                        ensure_in_place: false,
                        filesystem_policy: ket_lang::MaterializerConfig::from_env().policy,
                    });
                } else if let Some(ref server) = state.standalone_server {
                    let _ = refresh_lens_conflicts_sidecar(server, work_dir);
                }
            }
            let ((base, dirty), head) = &current;
            let manifest = LocalLensManifest::load(work_dir)?;
            let drift = compute_lens_drift(&manifest, head, false);
            let dirty_files: Vec<&str> = dirty.keys().map(String::as_str).collect();
            let incoming_available = base != head;
            let next_steps: Vec<&str> = if incoming_available {
                vec!["ket sync", "ket watch --sync"]
            } else {
                Vec::new()
            };
            match cli_contract::output_mode() {
                OutputMode::Json => {
                    let mut payload = json!({
                        "ok": true,
                        "baseFrontier": base,
                        "frontier": head,
                        "drift": drift,
                        "remoteFreshness": state.remote_freshness,
                        "localChanges": dirty_files.len(),
                        "dirtyFiles": dirty_files,
                        "incomingChangesAvailable": incoming_available,
                        "nextSteps": next_steps,
                    });
                    if let Some((updated, preserved)) = sync_outcome {
                        payload["synced"] = json!(true);
                        payload["updatedCount"] = json!(updated.len());
                        payload["preservedLocalCount"] = json!(preserved.len());
                        payload["updatedFiles"] = json!(updated);
                        payload["preservedLocalFiles"] = json!(preserved);
                    }
                    cli_contract::emit_json_value(&payload)?;
                }
                OutputMode::Jsonl => {
                    cli_contract::emit_jsonl_value(&json!({
                        "type": "snapshot",
                        "baseFrontier": base,
                        "frontier": head,
                        "drift": drift,
                        "remoteFreshness": state.remote_freshness,
                        "localChanges": dirty_files.len(),
                        "dirtyFiles": dirty_files,
                        "incomingChangesAvailable": incoming_available,
                        "nextSteps": next_steps,
                    }))?;
                }
                OutputMode::Quiet => {
                    if !dirty_files.is_empty() || incoming_available {
                        println!("{base}\t{head}\t{}", dirty_files.len());
                        let _ = io::stdout().flush();
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Lens {base}, Frontier {head}, local changes={}",
                        dirty.len()
                    );
                    if drift.drifted {
                        println!("{}", drift.format_human());
                    }
                    if let Some(ref rf) = state.remote_freshness {
                        if !rf.remotes.is_empty() {
                            for line in rf.format_human_lines() {
                                println!("{line}");
                            }
                        }
                    }
                    for path in dirty.keys() {
                        println!("  {path}");
                    }
                    if incoming_available {
                        println!("Incoming changes available. Run ket sync or watch with --sync.");
                    }
                    let _ = io::stdout().flush();
                }
            }
            state.previous = Some(current);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn refresh_and_report_service(
        &self,
        work_dir: &Path,
        store_root: &Path,
        client: &mut UserServiceClient,
        store: &CanonicalStoreIdentity,
        signer: &CallerSigner,
        state: &mut WatchState,
        force_reload: bool,
    ) -> Result<(), String> {
        let clock = SystemClock::new();
        let expected_revision = state.expected_revision.take();
        let mut status = human_lens_status(work_dir)?;
        let log_stamp = fs::metadata(store_root.join(".ket/log.jsonl"))
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        let state_stamp = fs::metadata(store_root.join(".ket/state.json"))
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        let stamp = (log_stamp, state_stamp);
        let mut refreshed_sidecar = false;
        let mut sync_outcome: Option<(Vec<String>, Vec<String>)> = None;
        let needs_refresh = force_reload
            || state.frontier.is_empty()
            || state.last_stamp.as_ref() != Some(&stamp)
            || (self.sync && status.0 != state.frontier);

        if needs_refresh {
            if self.sync {
                let req = DaemonSyncWorktreeRequest {
                    work_dir: work_dir.to_path_buf(),
                    expected_revision,
                    only_if_behind: true,
                    refresh_conflicts: true,
                    ensure_in_place: false,
                    filesystem_policy: ket_lang::MaterializerConfig::from_env().policy,
                };
                let res = match client.sync_worktree(store, signer, &req, &clock) {
                    Ok(r) => r,
                    Err(err)
                        if matches!(
                            err.code,
                            ket_workspace::WorkspaceErrorCode::ServiceUnavailable
                                | ket_workspace::WorkspaceErrorCode::StaleState
                        ) =>
                    {
                        *client = connect_service_for_signer(signer, None)?;
                        client
                            .sync_worktree(store, signer, &req, &clock)
                            .map_err(cli_contract::map_workspace_err)?
                    }
                    Err(err) => return Err(cli_contract::map_workspace_err(err)),
                };
                state.frontier = res.frontier;
                state.last_stamp = Some(stamp);
                state.remote_freshness = res.remote_freshness;
                refreshed_sidecar = true;
                if res.synced {
                    if matches!(cli_contract::output_mode(), OutputMode::Json) {
                        sync_outcome = Some((res.updated, res.preserved));
                    } else {
                        Self::emit_sync_report(&state.frontier, &res.updated, &res.preserved)?;
                    }
                    status = human_lens_status(work_dir)?;
                }
            } else {
                let ctx = match client.workspace_context(store, signer, &clock) {
                    Ok(c) => c,
                    Err(err)
                        if matches!(
                            err.code,
                            ket_workspace::WorkspaceErrorCode::ServiceUnavailable
                                | ket_workspace::WorkspaceErrorCode::StaleState
                        ) =>
                    {
                        *client = connect_service_for_signer(signer, None)?;
                        client
                            .workspace_context(store, signer, &clock)
                            .map_err(cli_contract::map_workspace_err)?
                    }
                    Err(err) => return Err(cli_contract::map_workspace_err(err)),
                };
                state.frontier = ctx.frontier;
                state.last_stamp = Some(stamp);
                state.remote_freshness = ctx.remote_freshness;
            }
        }

        let current = (status, state.frontier.clone());
        if state.previous.as_ref() != Some(&current) {
            if self.sync
                && !refreshed_sidecar
                && work_dir.join(".ket-lens/conflicts.json").is_file()
            {
                let _ = client.sync_worktree(
                    store,
                    signer,
                    &DaemonSyncWorktreeRequest {
                        work_dir: work_dir.to_path_buf(),
                        expected_revision: None,
                        only_if_behind: true,
                        refresh_conflicts: true,
                        ensure_in_place: false,
                        filesystem_policy: ket_lang::MaterializerConfig::from_env().policy,
                    },
                    &clock,
                );
            }
            let ((base, dirty), head) = &current;
            let manifest = LocalLensManifest::load(work_dir)?;
            let drift = compute_lens_drift(&manifest, head, false);
            let dirty_files: Vec<&str> = dirty.keys().map(String::as_str).collect();
            let incoming_available = base != head;
            let next_steps: Vec<&str> = if incoming_available {
                vec!["ket sync", "ket watch --sync"]
            } else {
                Vec::new()
            };
            match cli_contract::output_mode() {
                OutputMode::Json => {
                    let mut payload = json!({
                        "ok": true,
                        "baseFrontier": base,
                        "frontier": head,
                        "drift": drift,
                        "remoteFreshness": state.remote_freshness,
                        "localChanges": dirty_files.len(),
                        "dirtyFiles": dirty_files,
                        "incomingChangesAvailable": incoming_available,
                        "nextSteps": next_steps,
                    });
                    if let Some((updated, preserved)) = sync_outcome {
                        payload["synced"] = json!(true);
                        payload["updatedCount"] = json!(updated.len());
                        payload["preservedLocalCount"] = json!(preserved.len());
                        payload["updatedFiles"] = json!(updated);
                        payload["preservedLocalFiles"] = json!(preserved);
                    }
                    cli_contract::emit_json_value(&payload)?;
                }
                OutputMode::Jsonl => {
                    cli_contract::emit_jsonl_value(&json!({
                        "type": "snapshot",
                        "baseFrontier": base,
                        "frontier": head,
                        "drift": drift,
                        "remoteFreshness": state.remote_freshness,
                        "localChanges": dirty_files.len(),
                        "dirtyFiles": dirty_files,
                        "incomingChangesAvailable": incoming_available,
                        "nextSteps": next_steps,
                    }))?;
                }
                OutputMode::Quiet => {
                    if !dirty_files.is_empty() || incoming_available {
                        println!("{base}\t{head}\t{}", dirty_files.len());
                        let _ = io::stdout().flush();
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Lens {base}, Frontier {head}, local changes={}",
                        dirty.len()
                    );
                    if drift.drifted {
                        println!("{}", drift.format_human());
                    }
                    if let Some(ref rf) = state.remote_freshness {
                        if !rf.remotes.is_empty() {
                            for line in rf.format_human_lines() {
                                println!("{line}");
                            }
                        }
                    }
                    for path in dirty.keys() {
                        println!("  {path}");
                    }
                    if incoming_available {
                        println!("Incoming changes available. Run ket sync or watch with --sync.");
                    }
                    let _ = io::stdout().flush();
                }
            }
            state.previous = Some(current);
        }
        Ok(())
    }

    pub(super) fn run(&self) -> Result<(), String> {
        if cli_contract::is_json() && !self.once {
            return Err(cli_contract::CliError::invalid_invocation(
                "--json with continuous `ket watch` would emit multiple documents",
            )
            .with_next_step(
                "Use `ket watch --jsonl` for streaming events or `ket watch --once --json` for a single snapshot.",
            )
            .into_tagged_string());
        }
        let (src_dir, work_dir, store) = {
            let _disc_guard = ket_core::startup_profile_guard("cli.discovery", || {
                if self.once {
                    "cmd=watch_once".to_owned()
                } else {
                    "cmd=watch".to_owned()
                }
            });
            self.resolve_targets()?
        };
        let store_root = store.as_deref().unwrap_or(&src_dir).to_path_buf();
        let manifest = LocalLensManifest::load(&work_dir).ok();
        if let SelectedStoreBackend::PerUserService {
            client: mut svc_client,
            store: canonical_store,
            signer: caller_signer,
        } = select_backend_for_store(
            &store_root,
            Some(&work_dir),
            manifest.as_ref(),
            None,
            None,
        )? {
            let mut state = WatchState::default();
            {
                let _work_guard = ket_core::startup_profile_guard("cli.command_work", || {
                    if self.once {
                        "cmd=watch_once".to_owned()
                    } else {
                        "cmd=watch".to_owned()
                    }
                });
                self.refresh_and_report_service(
                    &work_dir,
                    &store_root,
                    &mut svc_client,
                    &canonical_store,
                    &caller_signer,
                    &mut state,
                    false,
                )?;
            }
            if self.once {
                return Ok(());
            }
            let stop = Arc::new(AtomicBool::new(false));
            let cancel = SubscriberCancelSignal::new();
            let _guard = SseStopGuard::new(stop.clone(), Some(cancel.clone()));
            let (tx, rx) = mpsc::channel();
            spawn_service_subscription_listener(
                canonical_store.clone(),
                caller_signer.clone(),
                tx,
                stop,
                cancel,
            );
            let poll_interval = Duration::from_millis(self.interval_ms);
            let mut last_poll = std::time::Instant::now();
            loop {
                if cli_contract::is_cancelled() {
                    return Err(
                        cli_contract::CliError::cancelled("Command cancelled by signal")
                            .into_tagged_string(),
                    );
                }
                let remaining = poll_interval.saturating_sub(last_poll.elapsed());
                let wait_slice = remaining.min(Duration::from_millis(50));
                match rx.recv_timeout(wait_slice) {
                    Ok(first) => {
                        let mut force = signal_needs_reload(&first, &state.frontier);
                        while let Ok(next) = rx.try_recv() {
                            force |= signal_needs_reload(&next, &state.frontier);
                        }
                        self.refresh_and_report_service(
                            &work_dir,
                            &store_root,
                            &mut svc_client,
                            &canonical_store,
                            &caller_signer,
                            &mut state,
                            force,
                        )?;
                        last_poll = std::time::Instant::now();
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if last_poll.elapsed() >= poll_interval {
                            self.refresh_and_report_service(
                                &work_dir,
                                &store_root,
                                &mut svc_client,
                                &canonical_store,
                                &caller_signer,
                                &mut state,
                                false,
                            )?;
                            last_poll = std::time::Instant::now();
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                }
            }
        }
        let active_daemon = crate::daemon::active_owner(&store_root)?;
        let mut state = WatchState::default();

        {
            let _work_guard = ket_core::startup_profile_guard("cli.command_work", || {
                if self.once {
                    "cmd=watch_once".to_owned()
                } else {
                    "cmd=watch".to_owned()
                }
            });
            self.refresh_and_report(
                &src_dir,
                &work_dir,
                store.as_ref(),
                &store_root,
                active_daemon.as_ref(),
                &mut state,
                false,
            )?;
        }
        if self.once {
            return Ok(());
        }

        let stop = Arc::new(AtomicBool::new(false));
        let _guard = SseStopGuard::new(stop.clone(), None);
        let (tx, rx) = mpsc::channel();
        spawn_sse_listener(store_root.clone(), tx, stop);

        let poll_interval = Duration::from_millis(self.interval_ms);
        let mut last_poll = std::time::Instant::now();
        loop {
            if cli_contract::is_cancelled() {
                return Err(cli_contract::CliError::cancelled("Command cancelled by signal")
                    .into_tagged_string());
            }
            let remaining = poll_interval.saturating_sub(last_poll.elapsed());
            let wait_slice = remaining.min(Duration::from_millis(50));
            match rx.recv_timeout(wait_slice) {
                Ok(first) => {
                    let mut force = signal_needs_reload(&first, &state.frontier);
                    while let Ok(next) = rx.try_recv() {
                        force |= signal_needs_reload(&next, &state.frontier);
                    }
                    let current_daemon = crate::daemon::active_owner(&store_root)?;
                    self.refresh_and_report(
                        &src_dir,
                        &work_dir,
                        store.as_ref(),
                        &store_root,
                        current_daemon.as_ref(),
                        &mut state,
                        force,
                    )?;
                    last_poll = std::time::Instant::now();
                }
                Err(reason) => {
                    if cli_contract::is_cancelled() {
                        return Err(cli_contract::CliError::cancelled("Command cancelled by signal")
                            .into_tagged_string());
                    }
                    if last_poll.elapsed() >= poll_interval {
                        let current_daemon = crate::daemon::active_owner(&store_root)?;
                        self.refresh_and_report(
                            &src_dir,
                            &work_dir,
                            store.as_ref(),
                            &store_root,
                            current_daemon.as_ref(),
                            &mut state,
                            false,
                        )?;
                        last_poll = std::time::Instant::now();
                    } else if reason == mpsc::RecvTimeoutError::Disconnected {
                        thread::sleep(wait_slice);
                    }
                }
            }
        }
    }
}
