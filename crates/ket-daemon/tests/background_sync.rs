//! Deterministic integration tests for explicitly enrolled background `KetKeep` synchronization
//! (`#416`) inside the optional per-user service:
//! - Explicit enrollment only and zero unsolicited network activity
//! - Intermittent connectivity, bounded exponential backoff, retry exhaustion, and recovery
//! - Offline mode pause/resume preserving durable cursors
//! - Local and remote credential expiry handling without hot-loop retries
//! - Revocation via HTTP 403, local workspace revocation, and token revocation
//! - Disabling sync and removing remotes stopping connections immediately
//! - Service restart resuming from durable `Last-Event-ID` cursor with `0600` secret-free storage
//! - Auto-publish off by default and durable proposal submission deduplication across restarts

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ket_crypto::{sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::remote::{remote_config, RemoteAuth};
use ket_daemon::server::{ManualClock, SystemClock};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, SemanticEventCategory,
    ServiceModePolicy, SubscriptionFilter,
};
use ket_daemon::user_service::{
    compute_submission_id, connect_or_select_user_service, load_background_sync_state,
    resolve_local_store_identity, BackgroundSyncAuthResolution, BackgroundSyncCredentialSource,
    BackgroundSyncDisableRequest, BackgroundSyncEnrollRequest, BackgroundSyncPauseReason,
    BackgroundSyncPolicy, BackgroundSyncQueueSubmissionRequest, BackgroundSyncState,
    BackgroundSyncStatusRequest, BackgroundSyncTriggerRequest, CallerSigner,
    DurableSubmissionRecord, ServiceEventBatch, ServiceEventConsumer, SubmissionDeliveryStatus,
    UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    WorkspaceRemotesRequest, SERVICE_BACKGROUND_SYNC_FILE,
};
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile, WorkspaceErrorCode,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

fn init_repo_with_remote(
    root: &Path,
    key_home: &Path,
    actor: &str,
    remotes: &[(&str, &str)],
) -> (ActorKeyPair, CanonicalStoreIdentity) {
    fs::create_dir_all(root).unwrap();
    fs::write(root.join("app.py"), "def compute():\n    return 1\n").unwrap();
    let (_, _, human_key) = init_ket_workspace_in(root, actor, Some(key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    for (name, url) in remotes {
        ws.remotes.insert(
            (*name).to_owned(),
            remote_config((*url).to_owned()).unwrap(),
        );
    }
    ws.persist_all().unwrap();
    let identity = resolve_local_store_identity(root).unwrap();
    drop(ws);
    (human_key, identity)
}

fn connect_client(
    state_dir: &Path,
    client_id: &str,
    caller_id: &str,
    clock: &dyn ket_daemon::server::LifecycleClock,
) -> UserServiceClient {
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 15_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected service backend"),
    }
}

const fn fast_policy() -> BackgroundSyncPolicy {
    BackgroundSyncPolicy {
        auto_publish: false,
        update_working_files: false,
        target_lens_dir: None,
        initial_backoff_ms: 20,
        max_backoff_ms: 80,
        max_consecutive_retries: 3,
        poll_interval_ms: 100,
        sse_read_timeout_ms: 100,
        connect_timeout_ms: 2_000,
        request_timeout_ms: 2_000,
        use_sse: true,
        allow_insecure_http: false,
    }
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    cond()
}

fn write_private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[derive(Clone)]
enum MockMode {
    Healthy {
        event_seq: u64,
        sse_event: Option<(u64, String, Value)>,
        required_bearer: Option<String>,
    },
    HttpStatus {
        status: u16,
        body: String,
    },
}

struct MockKetKeepState {
    mode: Mutex<MockMode>,
    refs_calls: AtomicUsize,
    events_calls: AtomicUsize,
    submit_calls: AtomicUsize,
    observed_last_event_ids: Mutex<Vec<Option<String>>>,
    observed_auth_headers: Mutex<Vec<Option<String>>>,
}

struct MockKetKeepServer {
    repo_url: String,
    state: Arc<MockKetKeepState>,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl MockKetKeepServer {
    fn start(initial_mode: MockMode) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockKetKeepState {
            mode: Mutex::new(initial_mode),
            refs_calls: AtomicUsize::new(0),
            events_calls: AtomicUsize::new(0),
            submit_calls: AtomicUsize::new(0),
            observed_last_event_ids: Mutex::new(Vec::new()),
            observed_auth_headers: Mutex::new(Vec::new()),
        });
        let router_state = Arc::clone(&state);
        let app = Router::new()
            .route("/v1/repos/org/app/sync/refs", get(mock_sync_refs))
            .route("/v1/repos/org/app/events", get(mock_events))
            .route("/v1/repos/org/app/intake/submit", post(mock_intake_submit))
            .with_state(router_state);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let tokio_listener = {
            let _g = runtime.enter();
            tokio::net::TcpListener::from_std(listener).unwrap()
        };
        let (tx, rx) = oneshot::channel();
        let handle = thread::spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    _ = rx => {}
                    _ = axum::serve(tokio_listener, app) => {}
                }
            });
            drop(runtime);
        });
        Self {
            repo_url: format!("http://{addr}/v1/repos/org/app"),
            state,
            stop: Some(tx),
            handle: Some(handle),
        }
    }

    fn set_mode(&self, mode: MockMode) {
        *self.state.mode.lock().unwrap() = mode;
    }

    fn total_calls(&self) -> usize {
        self.state.refs_calls.load(Ordering::SeqCst)
            + self.state.events_calls.load(Ordering::SeqCst)
            + self.state.submit_calls.load(Ordering::SeqCst)
    }

    fn last_event_ids(&self) -> Vec<Option<String>> {
        self.state.observed_last_event_ids.lock().unwrap().clone()
    }
}

impl Drop for MockKetKeepServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

async fn mock_sync_refs(
    State(state): State<Arc<MockKetKeepState>>,
    headers: HeaderMap,
) -> Response {
    state.refs_calls.fetch_add(1, Ordering::SeqCst);
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state
        .observed_auth_headers
        .lock()
        .unwrap()
        .push(auth_hdr.clone());
    let mode = state.mode.lock().unwrap().clone();
    match mode {
        MockMode::Healthy {
            event_seq,
            required_bearer,
            ..
        } => {
            if let Some(expected) = required_bearer {
                if auth_hdr.as_deref() != Some(format!("Bearer {expected}").as_str()) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "ok": false, "error": "token expired" })),
                    )
                        .into_response();
                }
            }
            (
                StatusCode::OK,
                Json(json!({
                    "head": null,
                    "inventory": null,
                    "crl": null,
                    "eventSeq": event_seq,
                })),
            )
                .into_response()
        }
        MockMode::HttpStatus { status, body } => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body,
        )
            .into_response(),
    }
}

async fn mock_events(State(state): State<Arc<MockKetKeepState>>, headers: HeaderMap) -> Response {
    state.events_calls.fetch_add(1, Ordering::SeqCst);
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state.observed_last_event_ids.lock().unwrap().push(last_id);
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mode = state.mode.lock().unwrap().clone();
    match mode {
        MockMode::Healthy {
            event_seq,
            sse_event,
            required_bearer,
        } => {
            if let Some(expected) = required_bearer {
                if auth_hdr.as_deref() != Some(format!("Bearer {expected}").as_str()) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "ok": false, "error": "token expired" })),
                    )
                        .into_response();
                }
            }
            let body = if let Some((seq, ev_type, payload)) = sse_event {
                let frame = json!({
                    "seq": seq,
                    "type": ev_type,
                    "payload": payload,
                });
                format!("id: {seq}\nevent: {ev_type}\ndata: {frame}\n\n")
            } else {
                let frame = json!({
                    "seq": event_seq,
                    "type": "stream.connected",
                    "payload": {
                        "frontier": "F0",
                        "latestSeq": event_seq,
                        "earliestAvailableSeq": 1,
                    },
                });
                format!("id: {event_seq}\nevent: stream.connected\ndata: {frame}\n\n")
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/event-stream")],
                body,
            )
                .into_response()
        }
        MockMode::HttpStatus { status, body } => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body,
        )
            .into_response(),
    }
}

async fn mock_intake_submit(
    State(state): State<Arc<MockKetKeepState>>,
    headers: HeaderMap,
) -> Response {
    state.submit_calls.fetch_add(1, Ordering::SeqCst);
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mode = state.mode.lock().unwrap().clone();
    match mode {
        MockMode::Healthy {
            required_bearer, ..
        } => {
            if let Some(expected) = required_bearer {
                if auth_hdr.as_deref() != Some(format!("Bearer {expected}").as_str()) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "ok": false, "error": "unauthorized" })),
                    )
                        .into_response();
                }
            }
            let count = state.submit_calls.load(Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "slug": format!("prop-{count}"),
                    "hostedIntegration": "queued_in_ketkeep",
                })),
            )
                .into_response()
        }
        MockMode::HttpStatus { status, body } => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body,
        )
            .into_response(),
    }
}

fn collect_all_sync_events(
    consumer: &mut ServiceEventConsumer,
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    signer: &CallerSigner,
    clock: &dyn ket_daemon::server::LifecycleClock,
) -> Vec<Value> {
    let mut out = Vec::new();
    for _ in 0..8 {
        match consumer.poll_batch(client, store, signer, clock).unwrap() {
            ServiceEventBatch::Events {
                events, has_more, ..
            } => {
                out.extend(events);
                if !has_more {
                    break;
                }
            }
            ServiceEventBatch::ResetRequired { .. } | ServiceEventBatch::Revoked { .. } => break,
        }
    }
    out
}

#[test]
fn no_unsolicited_network_activity_when_unenrolled_or_selective_enrollment() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote_a_origin = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 10,
        sse_event: None,
        required_bearer: None,
    });
    let remote_a_backup = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 10,
        sse_event: None,
        required_bearer: None,
    });
    let secondary_repo_remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 10,
        sse_event: None,
        required_bearer: None,
    });

    let (key_a, store_a) = init_repo_with_remote(
        &root.join("repo-a"),
        &key_home,
        "alice",
        &[
            ("origin", &remote_a_origin.repo_url),
            ("backup", &remote_a_backup.repo_url),
        ],
    );
    let (key_b, store_b) = init_repo_with_remote(
        &root.join("repo-b"),
        &key_home,
        "alice",
        &[("origin", &secondary_repo_remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-test", "alice", clock.as_ref());
    let signer_a = CallerSigner::human(key_a).unwrap();
    let signer_b = CallerSigner::human(key_b).unwrap();

    let _ = client
        .workspace_context(&store_a, &signer_a, clock.as_ref())
        .unwrap();
    let _ = client
        .workspace_context(&store_b, &signer_b, clock.as_ref())
        .unwrap();
    let status = client.status().unwrap();
    assert_eq!(status.background_sync.enrolled_count, 0);

    thread::sleep(Duration::from_millis(200));
    assert_eq!(remote_a_origin.total_calls(), 0);
    assert_eq!(remote_a_backup.total_calls(), 0);
    assert_eq!(secondary_repo_remote.total_calls(), 0);

    client
        .background_sync_enroll(
            &store_a,
            &signer_a,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: fast_policy(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        remote_a_origin.state.refs_calls.load(Ordering::SeqCst) > 0
            && remote_a_origin.state.events_calls.load(Ordering::SeqCst) > 0
    }));
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        remote_a_backup.total_calls(),
        0,
        "unenrolled sibling remote on enrolled repo must receive zero requests"
    );
    assert_eq!(
        secondary_repo_remote.total_calls(),
        0,
        "unenrolled sibling repository must receive zero requests"
    );

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn intermittent_connectivity_bounded_retry_backoff_and_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::HttpStatus {
        status: 503,
        body: "upstream temporarily unavailable".to_owned(),
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-retry", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    let mut consumer = ServiceEventConsumer::new(SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Sync]),
        ..SubscriptionFilter::default()
    });
    consumer
        .subscribe(&client, &store, &signer, clock.as_ref())
        .unwrap();

    let mut policy = fast_policy();
    policy.max_consecutive_retries = 3;
    policy.initial_backoff_ms = 20;
    policy.max_backoff_ms = 80;
    policy.use_sse = false;

    assert_eq!(policy.backoff_ms_for_attempt(1), 20);
    assert_eq!(policy.backoff_ms_for_attempt(2), 40);
    assert_eq!(policy.backoff_ms_for_attempt(3), 80);
    assert_eq!(policy.backoff_ms_for_attempt(4), 80);

    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::BackoffExhausted)
    }));

    let calls_at_exhaustion = remote.total_calls();
    assert_eq!(calls_at_exhaustion, 3);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        remote.total_calls(),
        calls_at_exhaustion,
        "exhausted retry budget must stop dialing automatically"
    );

    let st_exhausted = client
        .background_sync_status(
            &store,
            &signer,
            &BackgroundSyncStatusRequest::default(),
            clock.as_ref(),
        )
        .unwrap();
    let entry = &st_exhausted.enrollments[0];
    assert_eq!(entry.cursor.consecutive_failures, 3);
    assert!(!entry.cursor.up_to_date_confirmed);
    assert!(matches!(
        entry.paused_reason,
        Some(BackgroundSyncPauseReason::RetryBudgetExhausted { attempts: 3, .. })
    ));

    remote.set_mode(MockMode::Healthy {
        event_seq: 9,
        sse_event: None,
        required_bearer: None,
    });
    let recovered = client
        .background_sync_trigger(
            &store,
            &signer,
            &BackgroundSyncTriggerRequest {
                remote: "origin".to_owned(),
                reset_retry_budget: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(recovered.state, BackgroundSyncState::Active);
    assert_eq!(recovered.cursor.consecutive_failures, 0);
    assert_eq!(recovered.cursor.last_event_seq, Some(9));
    assert!(recovered.cursor.up_to_date_confirmed);

    let events = collect_all_sync_events(&mut consumer, &client, &store, &signer, clock.as_ref());
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "sync.status" && e["payload"]["state"] == "backoff_exhausted"),
        "expected backoff_exhausted status event in {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "sync.status" && e["payload"]["reason"] == "recovered"),
        "expected recovered status event in {events:?}"
    );

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn offline_mode_pauses_zero_network_and_resumes_from_durable_cursor() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 17,
        sse_event: None,
        required_bearer: None,
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-offline", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: fast_policy(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.cursor.last_event_seq == Some(17))
    }));

    let summary = client.control_set_background_sync_offline(true).unwrap();
    assert!(summary.offline);
    thread::sleep(Duration::from_millis(160));
    let calls_while_offline_start = remote.total_calls();
    let triggered_offline = client
        .background_sync_trigger(
            &store,
            &signer,
            &BackgroundSyncTriggerRequest {
                remote: "origin".to_owned(),
                reset_retry_budget: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(triggered_offline.state, BackgroundSyncState::PausedOffline);
    assert!(!triggered_offline.cursor.up_to_date_confirmed);
    assert_eq!(
        triggered_offline.paused_reason,
        Some(BackgroundSyncPauseReason::Offline)
    );
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        remote.total_calls(),
        calls_while_offline_start,
        "offline mode must execute zero network calls"
    );

    let resumed = client.control_set_background_sync_offline(false).unwrap();
    assert!(!resumed.offline);
    assert!(wait_until(Duration::from_secs(5), || {
        remote
            .last_event_ids()
            .iter()
            .any(|id| id.as_deref() == Some("17"))
    }));

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn credential_expiry_blocks_dialing_locally_and_recovers_after_refresh() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 4,
        sse_event: None,
        required_bearer: Some("fresh-secret-token".to_owned()),
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let token_path = root.join("remote-token.json");
    write_private_file(
        &token_path,
        &json!({
            "token": "expired-secret-token",
            "expiresAtUnix": 1_699_999_999u64,
        })
        .to_string(),
    );

    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-expiry", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;

    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: policy.clone(),
                credential_source: BackgroundSyncCredentialSource::TokenFile {
                    path: token_path.clone(),
                },
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::CredentialExpired)
    }));
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        remote.total_calls(),
        0,
        "expired local credentials must never dial the remote"
    );

    let raw_disk = fs::read_to_string(state_dir.join(SERVICE_BACKGROUND_SYNC_FILE)).unwrap();
    assert!(!raw_disk.contains("expired-secret-token"));

    write_private_file(
        &token_path,
        &json!({
            "token": "fresh-secret-token",
            "expiresAtUnix": 1_700_003_600u64,
        })
        .to_string(),
    );
    let recovered = client
        .background_sync_trigger(
            &store,
            &signer,
            &BackgroundSyncTriggerRequest {
                remote: "origin".to_owned(),
                reset_retry_budget: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(recovered.state, BackgroundSyncState::Active);
    assert!(recovered.cursor.up_to_date_confirmed);
    assert!(remote.total_calls() >= 1);

    let ca = ActorKeyPair::generate("ca").unwrap();
    let subject = ActorKeyPair::generate("alice").unwrap();
    let expired_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "cert-exp-1".to_owned(),
            actor_id: "alice".to_owned(),
            issuer_id: ca.actor_id.clone(),
            not_before: 1_699_000_000,
            not_after: 1_699_500_000,
            subject_public_key_b64: subject.public_key_b64.clone(),
            allowed_nodes: vec![],
            scope: Some(CertScope::default()),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let cert_path = root.join("expired-cert.json");
    let key_path = root.join("subject-key.json");
    write_private_file(&cert_path, &serde_json::to_string(&expired_cert).unwrap());
    write_private_file(&key_path, &serde_json::to_string(&subject).unwrap());

    let disabled = client
        .background_sync_disable(
            &store,
            &signer,
            &BackgroundSyncDisableRequest {
                remote: "origin".to_owned(),
                clear_cursor: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(disabled.state, BackgroundSyncState::Disabled);
    let calls_before_cert = remote.total_calls();
    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::CertFiles {
                    cert_path,
                    subject_key_path: key_path,
                    cert_chain_path: None,
                },
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::CredentialExpired)
    }));
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        remote.total_calls(),
        calls_before_cert,
        "expired ShortLivedCert must never dial the remote"
    );

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn revocation_via_http_403_and_auth_provider_halts_without_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::HttpStatus {
        status: 403,
        body: "actor access revoked".to_owned(),
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let revoked_locally = Arc::new(AtomicBool::new(false));
    let revoked_flag = Arc::clone(&revoked_locally);

    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    cfg.background_sync_auth_provider = Some(Arc::new(move |_, _| {
        if revoked_flag.load(Ordering::SeqCst) {
            BackgroundSyncAuthResolution::Revoked {
                reason: "local revocation test".to_owned(),
            }
        } else {
            BackgroundSyncAuthResolution::Valid {
                auth: Box::new(RemoteAuth::bearer("tok-revoked-on-server")),
                actor_id: Some("alice".to_owned()),
                cert_id: None,
                expires_at_unix: None,
            }
        }
    }));

    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-revoke", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;

    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: policy.clone(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Revoked)
    }));
    let calls_after_403 = remote.total_calls();
    assert_eq!(calls_after_403, 1);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        remote.total_calls(),
        calls_after_403,
        "HTTP 403 revocation must halt permanently with zero retries"
    );

    revoked_locally.store(true, Ordering::SeqCst);
    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Revoked)
    }));
    assert_eq!(
        remote.total_calls(),
        calls_after_403,
        "pre-dial local revocation must make zero network requests"
    );

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn disabling_sync_and_removing_remote_stop_network_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 12,
        sse_event: None,
        required_bearer: None,
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-disable", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: fast_policy(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || remote.total_calls() > 0));

    let disabled = client
        .background_sync_disable(
            &store,
            &signer,
            &BackgroundSyncDisableRequest {
                remote: "origin".to_owned(),
                clear_cursor: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.state, BackgroundSyncState::Disabled);
    let calls_after_disable = remote.total_calls();
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        remote.total_calls(),
        calls_after_disable,
        "disabled sync must stop all outbound network activity"
    );

    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: fast_policy(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        remote.total_calls() > calls_after_disable
    }));

    client
        .workspace_remotes(
            &store,
            &signer,
            &WorkspaceRemotesRequest::Remove {
                name: "origin".to_owned(),
            },
            clock.as_ref(),
        )
        .unwrap();
    let status = client
        .background_sync_status(
            &store,
            &signer,
            &BackgroundSyncStatusRequest::default(),
            clock.as_ref(),
        )
        .unwrap();
    assert!(!status.enrollments[0].enabled);
    assert_eq!(
        status.enrollments[0].paused_reason,
        Some(BackgroundSyncPauseReason::RemoteRemoved)
    );
    let calls_after_remove = remote.total_calls();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(remote.total_calls(), calls_after_remove);

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn service_restart_resumes_from_durable_cursor_and_deduplicates_submissions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 55,
        sse_event: None,
        required_bearer: None,
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server1 = UserServiceServer::start(cfg).unwrap();
    let client1 = connect_client(&state_dir, "cli-restart-1", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    client1
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: fast_policy(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client1
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.cursor.last_event_seq == Some(55))
    }));

    let auto_pub_denied = client1
        .background_sync_queue_submission(
            &store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "main".to_owned(),
                bundle: "{\"signedProposal\":\"bundle-v1\"}".to_owned(),
                publish_now: false,
            },
            clock.as_ref(),
        )
        .unwrap_err();
    assert_eq!(auto_pub_denied.code, WorkspaceErrorCode::InvalidInvocation);
    assert_eq!(remote.state.submit_calls.load(Ordering::SeqCst), 0);

    let first_submit = client1
        .background_sync_queue_submission(
            &store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "main".to_owned(),
                bundle: "{\"signedProposal\":\"bundle-v1\"}".to_owned(),
                publish_now: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(first_submit.submitted);
    assert!(!first_submit.deduplicated);
    assert!(first_submit.hosted_integration_deferred_to_ketkeep);
    assert_eq!(remote.state.submit_calls.load(Ordering::SeqCst), 1);

    let dup_before_restart = client1
        .background_sync_queue_submission(
            &store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "main".to_owned(),
                bundle: "{\"signedProposal\":\"bundle-v1\"}".to_owned(),
                publish_now: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(dup_before_restart.deduplicated);
    assert!(!dup_before_restart.submitted);
    assert_eq!(remote.state.submit_calls.load(Ordering::SeqCst), 1);

    let _ = server1
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(state_dir.join(SERVICE_BACKGROUND_SYNC_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let persisted = load_background_sync_state(&state_dir).unwrap();
    assert_eq!(persisted.enrollments.len(), 1);
    assert_eq!(
        persisted
            .enrollments
            .values()
            .next()
            .unwrap()
            .cursor
            .last_event_seq,
        Some(55)
    );

    remote.state.observed_last_event_ids.lock().unwrap().clear();

    let mut cfg2 = UserServiceConfig::new(&state_dir);
    cfg2.open_options.key_home_override = Some(root.join("keys"));
    cfg2.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg2.respect_env_offline = false;
    let server2 = UserServiceServer::start(cfg2).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        remote
            .last_event_ids()
            .iter()
            .any(|id| id.as_deref() == Some("55"))
    }));

    let client2 = connect_client(&state_dir, "cli-restart-2", "alice", clock.as_ref());
    let dup_after_restart = client2
        .background_sync_queue_submission(
            &store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "main".to_owned(),
                bundle: "{\"signedProposal\":\"bundle-v1\"}".to_owned(),
                publish_now: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(dup_after_restart.deduplicated);
    assert!(!dup_after_restart.submitted);
    assert_eq!(
        remote.state.submit_calls.load(Ordering::SeqCst),
        1,
        "durable submission deduplication must prevent duplicate POST after restart"
    );

    let _ = server2.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn crashed_in_flight_submission_recovers_on_restart_and_honors_offline_and_disable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 61,
        sse_event: None,
        required_bearer: None,
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg1 = UserServiceConfig::new(&state_dir);
    cfg1.open_options.key_home_override = Some(key_home.clone());
    cfg1.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg1.respect_env_offline = false;
    let server1 = UserServiceServer::start(cfg1).unwrap();
    let client1 = connect_client(&state_dir, "cli-crash-1", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;
    client1
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy: policy.clone(),
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        let st = client1
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Active)
    }));
    let _ = server1
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();

    let bundle = "{\"signedProposal\":\"crashed-in-flight-bundle\"}";
    let bundle_digest = hex::encode(Sha256::digest(bundle.as_bytes()));
    let submission_id = compute_submission_id(
        &store.workspace_id,
        "alice",
        &remote.repo_url,
        "main",
        &bundle_digest,
    );
    let mut persisted = load_background_sync_state(&state_dir).unwrap();
    let rec = persisted.enrollments.values_mut().next().unwrap();
    rec.submissions.insert(
        submission_id.clone(),
        DurableSubmissionRecord {
            submission_id: submission_id.clone(),
            actor_id: "alice".to_owned(),
            bound_has_verified_actor: false,
            bound_auth_fingerprint: None,
            remote_url: remote.repo_url.clone(),
            bundle_digest_sha256: bundle_digest,
            target_track: "main".to_owned(),
            explicitly_requested: true,
            delivery: SubmissionDeliveryStatus::InFlight,
            attempts: 1,
            last_attempt_unix: Some(1_700_000_000),
            pending_bundle: Some(bundle.to_owned()),
        },
    );
    write_private_file(
        &state_dir.join(SERVICE_BACKGROUND_SYNC_FILE),
        &serde_json::to_string_pretty(&persisted).unwrap(),
    );

    let mut cfg2 = UserServiceConfig::new(&state_dir);
    cfg2.open_options.key_home_override = Some(key_home);
    cfg2.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg2.respect_env_offline = false;
    cfg2.offline = Some(true);
    let server2 = UserServiceServer::start(cfg2).unwrap();
    let client2 = connect_client(&state_dir, "cli-crash-2", "alice", clock.as_ref());

    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        remote.state.submit_calls.load(Ordering::SeqCst),
        0,
        "offline restart must not dispatch crashed InFlight submissions"
    );
    let st_offline = client2
        .background_sync_status(
            &store,
            &signer,
            &BackgroundSyncStatusRequest::default(),
            clock.as_ref(),
        )
        .unwrap();
    assert_eq!(st_offline.enrollments[0].pending_submissions, 1);

    client2
        .background_sync_disable(
            &store,
            &signer,
            &BackgroundSyncDisableRequest {
                remote: "origin".to_owned(),
                clear_cursor: false,
            },
            clock.as_ref(),
        )
        .unwrap();
    client2.control_set_background_sync_offline(false).unwrap();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        remote.state.submit_calls.load(Ordering::SeqCst),
        0,
        "disabled enrollment must not dispatch crashed InFlight submissions"
    );

    client2
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        let st = client2
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.pending_submissions == 0 && e.submitted_submissions == 1)
    }));
    assert_eq!(remote.state.submit_calls.load(Ordering::SeqCst), 1);

    let after_recovery = load_background_sync_state(&state_dir).unwrap();
    let recovered_rec = after_recovery
        .enrollments
        .values()
        .next()
        .unwrap()
        .submissions
        .get(&submission_id)
        .unwrap();
    assert!(
        matches!(
            recovered_rec.delivery,
            SubmissionDeliveryStatus::Submitted { .. }
        ),
        "expected recovered Submitted status, got {:?}",
        recovered_rec.delivery
    );
    assert_eq!(recovered_rec.attempts, 2);
    assert!(recovered_rec.pending_bundle.is_none());

    let dup = client2
        .background_sync_queue_submission(
            &store,
            &signer,
            &BackgroundSyncQueueSubmissionRequest {
                remote: "origin".to_owned(),
                target_track: "main".to_owned(),
                bundle: bundle.to_owned(),
                publish_now: true,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(dup.deduplicated);
    assert!(!dup.submitted);
    assert_eq!(remote.state.submit_calls.load(Ordering::SeqCst), 1);

    let _ = server2.disable_and_release(BoundedWaitPolicy::default());
}

#[test]
fn crashed_in_flight_submission_never_retries_across_actor_credential_or_remote_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let clock = Arc::new(SystemClock::new());

    {
        let state_dir = root.join("state-actor");
        let key_home = root.join("keys-actor");
        let remote = MockKetKeepServer::start(MockMode::Healthy {
            event_seq: 1,
            sse_event: None,
            required_bearer: None,
        });
        let (key, store) = init_repo_with_remote(
            &root.join("repo-actor"),
            &key_home,
            "alice",
            &[("origin", &remote.repo_url)],
        );
        let auth_actor = Arc::new(Mutex::new("alice".to_owned()));
        let auth_actor_cb = Arc::clone(&auth_actor);

        let mut cfg1 = UserServiceConfig::new(&state_dir);
        cfg1.open_options.key_home_override = Some(key_home.clone());
        cfg1.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
        cfg1.respect_env_offline = false;
        cfg1.background_sync_auth_provider = Some(Arc::new(move |_, _| {
            let actor = auth_actor_cb.lock().unwrap().clone();
            BackgroundSyncAuthResolution::Valid {
                auth: Box::new(RemoteAuth::bearer(format!("tok-{actor}"))),
                actor_id: Some(actor),
                cert_id: None,
                expires_at_unix: None,
            }
        }));
        let server1 = UserServiceServer::start(cfg1).unwrap();
        let client1 = connect_client(&state_dir, "cli-actor-1", "alice", clock.as_ref());
        let signer = CallerSigner::human(key).unwrap();
        let mut policy = fast_policy();
        policy.use_sse = false;
        client1
            .background_sync_enroll(
                &store,
                &signer,
                &BackgroundSyncEnrollRequest {
                    remote: "origin".to_owned(),
                    policy,
                    credential_source: BackgroundSyncCredentialSource::None,
                },
                clock.as_ref(),
            )
            .unwrap();
        let _ = server1
            .stop_intentionally(BoundedWaitPolicy::default())
            .unwrap();

        let bundle = "{\"signedProposal\":\"actor-bound\"}";
        let bundle_digest = hex::encode(Sha256::digest(bundle.as_bytes()));
        let sid = compute_submission_id(
            &store.workspace_id,
            "alice",
            &remote.repo_url,
            "main",
            &bundle_digest,
        );
        let mut persisted = load_background_sync_state(&state_dir).unwrap();
        persisted
            .enrollments
            .values_mut()
            .next()
            .unwrap()
            .submissions
            .insert(
                sid.clone(),
                DurableSubmissionRecord {
                    submission_id: sid.clone(),
                    actor_id: "alice".to_owned(),
                    bound_has_verified_actor: true,
                    bound_auth_fingerprint: None,
                    remote_url: remote.repo_url.clone(),
                    bundle_digest_sha256: bundle_digest,
                    target_track: "main".to_owned(),
                    explicitly_requested: true,
                    delivery: SubmissionDeliveryStatus::InFlight,
                    attempts: 1,
                    last_attempt_unix: Some(1_700_000_000),
                    pending_bundle: Some(bundle.to_owned()),
                },
            );
        write_private_file(
            &state_dir.join(SERVICE_BACKGROUND_SYNC_FILE),
            &serde_json::to_string_pretty(&persisted).unwrap(),
        );

        *auth_actor.lock().unwrap() = "bob".to_owned();
        let auth_actor_cb2 = Arc::clone(&auth_actor);
        let mut cfg2 = UserServiceConfig::new(&state_dir);
        cfg2.open_options.key_home_override = Some(key_home);
        cfg2.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
        cfg2.respect_env_offline = false;
        cfg2.background_sync_auth_provider = Some(Arc::new(move |_, _| {
            let actor = auth_actor_cb2.lock().unwrap().clone();
            BackgroundSyncAuthResolution::Valid {
                auth: Box::new(RemoteAuth::bearer(format!("tok-{actor}"))),
                actor_id: Some(actor),
                cert_id: None,
                expires_at_unix: None,
            }
        }));
        let server2 = UserServiceServer::start(cfg2).unwrap();
        let client2 = connect_client(&state_dir, "cli-actor-2", "alice", clock.as_ref());
        let _ = client2
            .background_sync_trigger(
                &store,
                &signer,
                &BackgroundSyncTriggerRequest {
                    remote: "origin".to_owned(),
                    reset_retry_budget: false,
                },
                clock.as_ref(),
            )
            .unwrap();
        assert_eq!(
            remote.state.submit_calls.load(Ordering::SeqCst),
            0,
            "crashed InFlight submission must never retry after actor change"
        );
        let after = load_background_sync_state(&state_dir).unwrap();
        let sub = after
            .enrollments
            .values()
            .next()
            .unwrap()
            .submissions
            .get(&sid)
            .unwrap();
        assert!(
            matches!(sub.delivery, SubmissionDeliveryStatus::Rejected { .. }),
            "expected Rejected after actor change, got {:?}",
            sub.delivery
        );
        let _ = server2.disable_and_release(BoundedWaitPolicy::default());
    }

    for with_actor_label in [false, true] {
        let token_dir = tempfile::tempdir_in(root).unwrap();
        let root = token_dir.path();
        let state_dir = root.join("state-token");
        let key_home = root.join("keys-token");
        let token_path = root.join("opaque-token.txt");
        let token_file = |token: &str| {
            if with_actor_label {
                serde_json::json!({"token": token, "actorId": "alice"}).to_string()
            } else {
                token.to_owned()
            }
        };
        write_private_file(&token_path, &token_file("tok-alice-account"));
        let remote = MockKetKeepServer::start(MockMode::Healthy {
            event_seq: 1,
            sse_event: None,
            required_bearer: None,
        });
        let (key, store) = init_repo_with_remote(
            &root.join("repo-token"),
            &key_home,
            "alice",
            &[("origin", &remote.repo_url)],
        );

        let mut cfg1 = UserServiceConfig::new(&state_dir);
        cfg1.open_options.key_home_override = Some(key_home.clone());
        cfg1.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
        cfg1.respect_env_offline = false;
        let server1 = UserServiceServer::start(cfg1).unwrap();
        let client1 = connect_client(&state_dir, "cli-tok-1", "alice", clock.as_ref());
        let signer = CallerSigner::human(key).unwrap();
        let mut policy = fast_policy();
        policy.use_sse = false;
        client1
            .background_sync_enroll(
                &store,
                &signer,
                &BackgroundSyncEnrollRequest {
                    remote: "origin".to_owned(),
                    policy,
                    credential_source: BackgroundSyncCredentialSource::TokenFile {
                        path: token_path.clone(),
                    },
                },
                clock.as_ref(),
            )
            .unwrap();
        remote.set_mode(MockMode::HttpStatus {
            status: 503,
            body: "transient outage".to_owned(),
        });
        let outcome = client1
            .background_sync_queue_submission(
                &store,
                &signer,
                &BackgroundSyncQueueSubmissionRequest {
                    remote: "origin".to_owned(),
                    target_track: "main".to_owned(),
                    bundle: "{\"signedProposal\":\"token-bound\"}".to_owned(),
                    publish_now: true,
                },
                clock.as_ref(),
            )
            .unwrap();
        assert!(!outcome.submitted);
        assert_eq!(outcome.record.delivery, SubmissionDeliveryStatus::InFlight);
        let sid = outcome.submission_id;
        let _ = server1
            .stop_intentionally(BoundedWaitPolicy::default())
            .unwrap();

        let calls_before_swap = remote.state.submit_calls.load(Ordering::SeqCst);
        remote.set_mode(MockMode::Healthy {
            event_seq: 2,
            sse_event: None,
            required_bearer: None,
        });
        write_private_file(&token_path, &token_file("tok-bob-different-account"));

        let mut cfg2 = UserServiceConfig::new(&state_dir);
        cfg2.open_options.key_home_override = Some(key_home);
        cfg2.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
        cfg2.respect_env_offline = false;
        let server2 = UserServiceServer::start(cfg2).unwrap();
        let client2 = connect_client(&state_dir, "cli-tok-2", "alice", clock.as_ref());
        let _ = client2
            .background_sync_trigger(
                &store,
                &signer,
                &BackgroundSyncTriggerRequest {
                    remote: "origin".to_owned(),
                    reset_retry_budget: true,
                },
                clock.as_ref(),
            )
            .unwrap();
        assert_eq!(
            remote.state.submit_calls.load(Ordering::SeqCst),
            calls_before_swap,
            "crashed InFlight submission must never retry after opaque bearer token swap"
        );
        let after = load_background_sync_state(&state_dir).unwrap();
        let sub = after
            .enrollments
            .values()
            .next()
            .unwrap()
            .submissions
            .get(&sid)
            .unwrap();
        assert!(
            matches!(sub.delivery, SubmissionDeliveryStatus::Rejected { .. }),
            "expected Rejected after opaque token swap, got {:?}",
            sub.delivery
        );
        let _ = server2.disable_and_release(BoundedWaitPolicy::default());
    }

    {
        let state_dir = root.join("state-remote");
        let key_home = root.join("keys-remote");
        let remote_a = MockKetKeepServer::start(MockMode::Healthy {
            event_seq: 1,
            sse_event: None,
            required_bearer: None,
        });
        let remote_b = MockKetKeepServer::start(MockMode::Healthy {
            event_seq: 1,
            sse_event: None,
            required_bearer: None,
        });
        let (key, store) = init_repo_with_remote(
            &root.join("repo-remote"),
            &key_home,
            "alice",
            &[("origin", &remote_a.repo_url)],
        );

        let mut cfg1 = UserServiceConfig::new(&state_dir);
        cfg1.open_options.key_home_override = Some(key_home);
        cfg1.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
        cfg1.respect_env_offline = false;
        let server1 = UserServiceServer::start(cfg1).unwrap();
        let client1 = connect_client(&state_dir, "cli-rem-1", "alice", clock.as_ref());
        let signer = CallerSigner::human(key).unwrap();
        let mut policy = fast_policy();
        policy.use_sse = false;
        client1
            .background_sync_enroll(
                &store,
                &signer,
                &BackgroundSyncEnrollRequest {
                    remote: "origin".to_owned(),
                    policy: policy.clone(),
                    credential_source: BackgroundSyncCredentialSource::None,
                },
                clock.as_ref(),
            )
            .unwrap();
        remote_a.set_mode(MockMode::HttpStatus {
            status: 503,
            body: "outage".to_owned(),
        });
        let outcome = client1
            .background_sync_queue_submission(
                &store,
                &signer,
                &BackgroundSyncQueueSubmissionRequest {
                    remote: "origin".to_owned(),
                    target_track: "main".to_owned(),
                    bundle: "{\"signedProposal\":\"remote-a-only\"}".to_owned(),
                    publish_now: true,
                },
                clock.as_ref(),
            )
            .unwrap();
        assert_eq!(outcome.record.delivery, SubmissionDeliveryStatus::InFlight);

        client1
            .workspace_remotes(
                &store,
                &signer,
                &WorkspaceRemotesRequest::Remove {
                    name: "origin".to_owned(),
                },
                clock.as_ref(),
            )
            .unwrap();
        client1
            .workspace_remotes(
                &store,
                &signer,
                &WorkspaceRemotesRequest::Add {
                    name: "origin".to_owned(),
                    url: remote_b.repo_url.clone(),
                },
                clock.as_ref(),
            )
            .unwrap();
        client1
            .background_sync_enroll(
                &store,
                &signer,
                &BackgroundSyncEnrollRequest {
                    remote: "origin".to_owned(),
                    policy,
                    credential_source: BackgroundSyncCredentialSource::None,
                },
                clock.as_ref(),
            )
            .unwrap();
        let _ = client1
            .background_sync_trigger(
                &store,
                &signer,
                &BackgroundSyncTriggerRequest {
                    remote: "origin".to_owned(),
                    reset_retry_budget: true,
                },
                clock.as_ref(),
            )
            .unwrap();
        assert_eq!(
            remote_b.state.submit_calls.load(Ordering::SeqCst),
            0,
            "crashed InFlight submission from remote A must never retry against remote B"
        );
        let _ = server1.disable_and_release(BoundedWaitPolicy::default());
    }
}

#[cfg(unix)]
#[test]
fn pre_dispatch_persistence_failure_fails_closed_with_zero_http_requests() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state_dir = root.join("service-state");
    let key_home = root.join("keys");

    let remote = MockKetKeepServer::start(MockMode::Healthy {
        event_seq: 3,
        sse_event: None,
        required_bearer: None,
    });
    let (key, store) = init_repo_with_remote(
        &root.join("repo"),
        &key_home,
        "alice",
        &[("origin", &remote.repo_url)],
    );

    let clock = Arc::new(SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.open_options.key_home_override = Some(key_home);
    cfg.clock = Arc::clone(&clock) as Arc<dyn ket_daemon::server::LifecycleClock>;
    cfg.respect_env_offline = false;
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "cli-persist-fail", "alice", clock.as_ref());
    let signer = CallerSigner::human(key).unwrap();

    let mut policy = fast_policy();
    policy.use_sse = false;
    client
        .background_sync_enroll(
            &store,
            &signer,
            &BackgroundSyncEnrollRequest {
                remote: "origin".to_owned(),
                policy,
                credential_source: BackgroundSyncCredentialSource::None,
            },
            clock.as_ref(),
        )
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        let st = client
            .background_sync_status(
                &store,
                &signer,
                &BackgroundSyncStatusRequest::default(),
                clock.as_ref(),
            )
            .unwrap();
        st.enrollments
            .first()
            .is_some_and(|e| e.state == BackgroundSyncState::Active)
    }));

    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let res = client.background_sync_queue_submission(
        &store,
        &signer,
        &BackgroundSyncQueueSubmissionRequest {
            remote: "origin".to_owned(),
            target_track: "main".to_owned(),
            bundle: "{\"signedProposal\":\"must-not-send\"}".to_owned(),
            publish_now: true,
        },
        clock.as_ref(),
    );
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        res.is_err(),
        "pre-dispatch persistence failure must fail closed"
    );
    assert_eq!(
        remote.state.submit_calls.load(Ordering::SeqCst),
        0,
        "pre-dispatch persistence failure must send zero HTTP requests"
    );

    let persisted = load_background_sync_state(&state_dir).unwrap();
    assert!(
        persisted
            .enrollments
            .values()
            .next()
            .unwrap()
            .submissions
            .is_empty(),
        "failed persistence must leave durable submissions unchanged"
    );

    let _ = server.disable_and_release(BoundedWaitPolicy::default());
}
