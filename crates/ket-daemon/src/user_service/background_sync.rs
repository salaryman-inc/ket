//! Explicitly enrolled per-user background synchronization with `KetKeep` (`#416`).
//!
//! Invariants:
//! - Explicit opt-in only: installing or starting the per-user service or configuring a remote
//!   never starts remote connections; only explicitly enrolled `(repository, remote)` pairs run
//!   background synchronization.
//! - Zero unsolicited networking: unenrolled repositories, disabled enrollments, offline mode,
//!   expired credentials, revoked actors/certificates, and exhausted retry budgets perform zero
//!   outbound network calls.
//! - Safe defaults: `auto_publish` and `update_working_files` are `false` by default. Local edits
//!   and diverged commits are always preserved untouched, duplicate submissions are prevented by
//!   durable idempotency records, and authoritative hosted integration stays in `KetKeep`.
//! - Durable cursors and visibility: SSE `Last-Event-ID` cursors, observed upstream frontiers,
//!   freshness state, retry/backoff progress, and pause/expiry/revocation reasons persist in
//!   user-private `0600` `<state_dir>/background-sync.json` across restarts and feed `#404`
//!   freshness reports and `#415` semantic event subscribers.

use super::paths::{
    redact_service_log_text, refuse_symlink, verify_private_file, SERVICE_BACKGROUND_SYNC_FILE,
};
use crate::remote::{
    apply_background_refs_fast_forward, fetch_sync_refs_classified, is_http_remote, remote_config,
    submit_proposal_classified, valid_remote_name, validate_remote_http_url, BackgroundPullOutcome,
    BackgroundRemoteError, RemoteAuth,
};
use crate::server::LifecycleClock;
use crate::service_ipc::{CanonicalStoreIdentity, SemanticEventCategory};
use crate::workspace::{
    KetWorkspaceServer, LensProjectionSnapshot, ObservedUpstreamFrontier, RemoteFreshnessState,
};
use crate::{WorkspaceError, WorkspaceResult};
use ket_core::{event_types, resolve_config_strict, ConfigPaths, ConfigValue, FrontierId};
use ket_crypto::persistence::write_private;
use ket_crypto::{fast_sha256, ActorKeyPair, ShortLivedCert, SignedCrl};
use ket_lang::{enter_service_worker_thread, enter_worker_scope, WorkerIsolationScope};
use ket_workspace_host::{CanonicalStoreId, LeaseKind, LocalWorkspaceHost};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Current on-disk schema version for `<state_dir>/background-sync.json`.
pub const BACKGROUND_SYNC_SCHEMA_VERSION: u32 = 1;

/// Default initial retry backoff in milliseconds.
pub const DEFAULT_BACKGROUND_SYNC_INITIAL_BACKOFF_MS: u64 = 1_000;
/// Default maximum retry backoff in milliseconds.
pub const DEFAULT_BACKGROUND_SYNC_MAX_BACKOFF_MS: u64 = 60_000;
/// Default maximum consecutive retryable failures before entering bounded exhausted pause.
pub const DEFAULT_BACKGROUND_SYNC_MAX_RETRIES: u32 = 8;
/// Default periodic freshness reconciliation interval in milliseconds when SSE is idle.
pub const DEFAULT_BACKGROUND_SYNC_POLL_INTERVAL_MS: u64 = 30_000;
/// Default SSE socket idle read slice in milliseconds (allows prompt shutdown/offline checks).
pub const DEFAULT_BACKGROUND_SYNC_SSE_READ_TIMEOUT_MS: u64 = 1_000;
/// Default HTTP connect timeout in milliseconds.
pub const DEFAULT_BACKGROUND_SYNC_CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Default HTTP request timeout in milliseconds.
pub const DEFAULT_BACKGROUND_SYNC_REQUEST_TIMEOUT_MS: u64 = 15_000;

const MIN_BACKOFF_MS: u64 = 10;
const MAX_BACKOFF_CAP_MS: u64 = 300_000;
const MAX_RETRY_CAP: u32 = 64;
const MIN_POLL_INTERVAL_MS: u64 = 50;
const MAX_POLL_INTERVAL_MS: u64 = 3_600_000;
const MIN_SSE_READ_TIMEOUT_MS: u64 = 50;
const MAX_SSE_READ_TIMEOUT_MS: u64 = 30_000;
const MIN_HTTP_TIMEOUT_MS: u64 = 100;
const MAX_HTTP_TIMEOUT_MS: u64 = 120_000;
const MAX_SSE_LINE_BYTES: u64 = 1024 * 1024;
const MAX_SUBMISSION_HISTORY_PER_ENROLLMENT: usize = 256;

const fn default_initial_backoff_ms() -> u64 {
    DEFAULT_BACKGROUND_SYNC_INITIAL_BACKOFF_MS
}

const fn default_max_backoff_ms() -> u64 {
    DEFAULT_BACKGROUND_SYNC_MAX_BACKOFF_MS
}

const fn default_max_consecutive_retries() -> u32 {
    DEFAULT_BACKGROUND_SYNC_MAX_RETRIES
}

const fn default_poll_interval_ms() -> u64 {
    DEFAULT_BACKGROUND_SYNC_POLL_INTERVAL_MS
}

const fn default_sse_read_timeout_ms() -> u64 {
    DEFAULT_BACKGROUND_SYNC_SSE_READ_TIMEOUT_MS
}

const fn default_connect_timeout_ms() -> u64 {
    DEFAULT_BACKGROUND_SYNC_CONNECT_TIMEOUT_MS
}

const fn default_request_timeout_ms() -> u64 {
    DEFAULT_BACKGROUND_SYNC_REQUEST_TIMEOUT_MS
}

const fn default_use_sse() -> bool {
    true
}

/// How the per-user service resolves remote `KetKeep` authentication on demand.
///
/// Never stores secret tokens or private keys inside `background-sync.json` or IPC messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackgroundSyncCredentialSource {
    /// No remote credentials configured (anonymous / local test server only).
    None,
    /// Read a bearer token on demand from an environment variable (default `KET_REMOTE_TOKEN`).
    EnvBearer {
        #[serde(default = "default_token_env_var", rename = "envVar")]
        env_var: String,
    },
    /// Read a bearer token (and optional JSON `expiresAtUnix` / `revoked`) from a private `0600` file.
    TokenFile { path: PathBuf },
    /// Read a short-lived ML-DSA-87 certificate and its subject signing key from private files on disk.
    CertFiles {
        #[serde(rename = "certPath")]
        cert_path: PathBuf,
        #[serde(rename = "subjectKeyPath")]
        subject_key_path: PathBuf,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            rename = "certChainPath"
        )]
        cert_chain_path: Option<PathBuf>,
    },
    /// Resolve the cached `ket login` session under `KET_HOME/identities/...` for this remote.
    KetLoginSession {
        #[serde(default, skip_serializing_if = "Option::is_none", rename = "ketHome")]
        ket_home: Option<PathBuf>,
    },
}

fn default_token_env_var() -> String {
    "KET_REMOTE_TOKEN".to_owned()
}

impl Default for BackgroundSyncCredentialSource {
    fn default() -> Self {
        Self::KetLoginSession { ket_home: None }
    }
}

impl BackgroundSyncCredentialSource {
    /// Validate non-secret structural constraints fail-closed before enrolling.
    pub fn validate(&self) -> WorkspaceResult<()> {
        match self {
            Self::None => Ok(()),
            Self::EnvBearer { env_var } => {
                let trimmed = env_var.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 128
                    || !trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(WorkspaceError::invalid_invocation(
                        "Invalid credential environment variable name",
                    ));
                }
                Ok(())
            }
            Self::TokenFile { path } => validate_private_credential_path("tokenFile", path),
            Self::CertFiles {
                cert_path,
                subject_key_path,
                cert_chain_path,
            } => {
                validate_absolute_non_symlink("certPath", cert_path)?;
                validate_private_credential_path("subjectKeyPath", subject_key_path)?;
                if let Some(chain) = cert_chain_path {
                    validate_absolute_non_symlink("certChainPath", chain)?;
                }
                Ok(())
            }
            Self::KetLoginSession { ket_home } => {
                if let Some(home) = ket_home {
                    validate_absolute_non_symlink("ketHome", home)?;
                }
                Ok(())
            }
        }
    }

    /// Return a sanitized label safe for status reports and diagnostic output (never secret contents).
    pub const fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::EnvBearer { .. } => "env_bearer",
            Self::TokenFile { .. } => "token_file",
            Self::CertFiles { .. } => "cert_files",
            Self::KetLoginSession { .. } => "ket_login_session",
        }
    }
}

fn validate_absolute_non_symlink(field: &str, path: &Path) -> WorkspaceResult<()> {
    if !path.is_absolute() {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Background sync {field} must be an absolute path"
        )));
    }
    refuse_symlink(path)
}

fn validate_private_credential_path(field: &str, path: &Path) -> WorkspaceResult<()> {
    validate_absolute_non_symlink(field, path)?;
    if path.exists() {
        verify_private_file(path)?;
    }
    Ok(())
}

/// Per-enrollment synchronization policy.
///
/// Both `auto_publish` and `update_working_files` default to `false` so background sync never
/// publishes local work or modifies working files unless explicitly requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncPolicy {
    /// Keep automatic publishing off unless explicitly requested.
    #[serde(default)]
    pub auto_publish: bool,
    /// Keep automatic working-file updates off unless explicitly requested.
    #[serde(default)]
    pub update_working_files: bool,
    /// Optional local lens directory updated only when `update_working_files == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_lens_dir: Option<PathBuf>,
    /// Initial retry backoff in milliseconds.
    #[serde(default = "default_initial_backoff_ms")]
    pub initial_backoff_ms: u64,
    /// Maximum retry backoff in milliseconds.
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,
    /// Maximum consecutive retryable failures before entering bounded exhausted pause.
    #[serde(default = "default_max_consecutive_retries")]
    pub max_consecutive_retries: u32,
    /// Periodic freshness poll interval in milliseconds.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// SSE read slice timeout in milliseconds so shutdown, offline, and expiry checks stay bounded.
    #[serde(default = "default_sse_read_timeout_ms")]
    pub sse_read_timeout_ms: u64,
    /// HTTP connect timeout in milliseconds.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    /// Subscribe to `KetKeep` `/events` SSE stream in addition to `/sync/refs` reconciliation.
    #[serde(default = "default_use_sse")]
    pub use_sse: bool,
    /// Permit plaintext `http://` to non-loopback hosts (loopback `http://127.0.0.1` is always allowed).
    #[serde(default)]
    pub allow_insecure_http: bool,
}

impl Default for BackgroundSyncPolicy {
    fn default() -> Self {
        Self {
            auto_publish: false,
            update_working_files: false,
            target_lens_dir: None,
            initial_backoff_ms: DEFAULT_BACKGROUND_SYNC_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_BACKGROUND_SYNC_MAX_BACKOFF_MS,
            max_consecutive_retries: DEFAULT_BACKGROUND_SYNC_MAX_RETRIES,
            poll_interval_ms: DEFAULT_BACKGROUND_SYNC_POLL_INTERVAL_MS,
            sse_read_timeout_ms: DEFAULT_BACKGROUND_SYNC_SSE_READ_TIMEOUT_MS,
            connect_timeout_ms: DEFAULT_BACKGROUND_SYNC_CONNECT_TIMEOUT_MS,
            request_timeout_ms: DEFAULT_BACKGROUND_SYNC_REQUEST_TIMEOUT_MS,
            use_sse: true,
            allow_insecure_http: false,
        }
    }
}

impl BackgroundSyncPolicy {
    /// Validate and clamp bounded timing and retry parameters fail-closed.
    pub fn validated(mut self) -> WorkspaceResult<Self> {
        if self.update_working_files {
            let Some(ref lens_dir) = self.target_lens_dir else {
                return Err(WorkspaceError::invalid_invocation(
                    "updateWorkingFiles requires an explicit targetLensDir path",
                ));
            };
            validate_absolute_non_symlink("targetLensDir", lens_dir)?;
        } else if let Some(ref lens_dir) = self.target_lens_dir {
            validate_absolute_non_symlink("targetLensDir", lens_dir)?;
        }
        if self.max_consecutive_retries == 0 {
            return Err(WorkspaceError::invalid_invocation(
                "maxConsecutiveRetries must be at least 1",
            ));
        }
        self.initial_backoff_ms = self
            .initial_backoff_ms
            .clamp(MIN_BACKOFF_MS, MAX_BACKOFF_CAP_MS);
        self.max_backoff_ms = self
            .max_backoff_ms
            .clamp(self.initial_backoff_ms, MAX_BACKOFF_CAP_MS);
        self.max_consecutive_retries = self.max_consecutive_retries.clamp(1, MAX_RETRY_CAP);
        self.poll_interval_ms = self
            .poll_interval_ms
            .clamp(MIN_POLL_INTERVAL_MS, MAX_POLL_INTERVAL_MS);
        self.sse_read_timeout_ms = self
            .sse_read_timeout_ms
            .clamp(MIN_SSE_READ_TIMEOUT_MS, MAX_SSE_READ_TIMEOUT_MS);
        self.connect_timeout_ms = self
            .connect_timeout_ms
            .clamp(MIN_HTTP_TIMEOUT_MS, MAX_HTTP_TIMEOUT_MS);
        self.request_timeout_ms = self
            .request_timeout_ms
            .clamp(MIN_HTTP_TIMEOUT_MS, MAX_HTTP_TIMEOUT_MS);
        Ok(self)
    }

    /// Compute bounded exponential backoff in milliseconds for failure attempt `attempt` (1-indexed).
    pub fn backoff_ms_for_attempt(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(20);
        self.initial_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.max_backoff_ms)
    }
}

/// Lifecycle and freshness state of one explicitly enrolled `(repository, remote)` sync pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundSyncState {
    Disabled,
    EnrolledIdle,
    Active,
    Drifted,
    Conflict,
    Retrying,
    BackoffExhausted,
    PausedOffline,
    CredentialExpired,
    Revoked,
}

/// Explicit reason an enrolled background sync pair is paused or halted without dialing the remote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackgroundSyncPauseReason {
    Offline,
    CredentialExpired {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            rename = "expiredAtUnix"
        )]
        expired_at_unix: Option<u64>,
        message: String,
    },
    Revoked {
        message: String,
    },
    RetryBudgetExhausted {
        attempts: u32,
        #[serde(rename = "lastError")]
        last_error: String,
    },
    RemoteRemoved,
    TerminalError {
        message: String,
    },
}

/// Durable synchronization cursor, visible freshness, and bounded retry state persisted across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncCursor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_frontier: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_frontier: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_crl_sequence: Option<u64>,
    pub freshness_state: RemoteFreshnessState,
    pub up_to_date_confirmed: bool,
    pub drift_detected: bool,
    pub conflict_detected: bool,
    pub local_ahead_entries: usize,
    pub consecutive_failures: u32,
    pub total_retries: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_retry_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backoff_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_kind: Option<String>,
}

impl Default for BackgroundSyncCursor {
    fn default() -> Self {
        Self {
            last_event_seq: None,
            remote_frontier: None,
            last_synced_frontier: None,
            last_synced_at_unix: None,
            last_checked_at_unix: None,
            last_event_at_unix: None,
            last_crl_sequence: None,
            freshness_state: RemoteFreshnessState::Unknown,
            up_to_date_confirmed: false,
            drift_detected: false,
            conflict_detected: false,
            local_ahead_entries: 0,
            consecutive_failures: 0,
            total_retries: 0,
            next_retry_at_unix: None,
            last_backoff_ms: None,
            last_error: None,
            last_error_kind: None,
        }
    }
}

/// Durable delivery state of an explicitly queued hosted proposal submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SubmissionDeliveryStatus {
    Pending,
    InFlight,
    Submitted {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            rename = "remoteProposalSlug"
        )]
        remote_proposal_slug: Option<String>,
        #[serde(rename = "submittedAtUnix")]
        submitted_at_unix: u64,
    },
    Rejected {
        reason: String,
    },
}

/// Durable idempotency record preventing duplicate proposal submissions across retries and restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DurableSubmissionRecord {
    pub submission_id: String,
    #[serde(default)]
    pub actor_id: String,
    #[serde(default)]
    pub bound_has_verified_actor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_auth_fingerprint: Option<String>,
    #[serde(default)]
    pub remote_url: String,
    pub bundle_digest_sha256: String,
    pub target_track: String,
    #[serde(default)]
    pub explicitly_requested: bool,
    pub delivery: SubmissionDeliveryStatus,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_bundle: Option<String>,
}

/// Durable enrollment record persisted in `<state_dir>/background-sync.json` (never holds secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncEnrollmentRecord {
    pub store_key: String,
    pub store_root: PathBuf,
    pub workspace_id: String,
    pub store_fingerprint: String,
    pub remote_name: String,
    pub remote_url: String,
    pub enabled: bool,
    pub enrolled_by_actor_id: String,
    pub enrolled_at_unix: u64,
    pub policy: BackgroundSyncPolicy,
    pub credential_source: BackgroundSyncCredentialSource,
    pub state: BackgroundSyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_reason: Option<BackgroundSyncPauseReason>,
    pub cursor: BackgroundSyncCursor,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub submissions: BTreeMap<String, DurableSubmissionRecord>,
}

/// Sanitized status view returned by IPC, control endpoints, CLI, and `ket doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncStatusEntry {
    pub store_key: String,
    pub workspace_id: String,
    pub remote_name: String,
    pub remote_url: String,
    pub enabled: bool,
    pub enrolled_by_actor_id: String,
    pub enrolled_at_unix: u64,
    pub credential_source_kind: String,
    pub auto_publish: bool,
    pub update_working_files: bool,
    pub max_consecutive_retries: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub poll_interval_ms: u64,
    pub state: BackgroundSyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_reason: Option<BackgroundSyncPauseReason>,
    pub cursor: BackgroundSyncCursor,
    pub pending_submissions: usize,
    pub submitted_submissions: usize,
}

impl BackgroundSyncStatusEntry {
    /// Construct a secret-free status view from a persisted enrollment record.
    pub fn from_record(rec: &BackgroundSyncEnrollmentRecord) -> Self {
        let pending_submissions = rec
            .submissions
            .values()
            .filter(|s| {
                matches!(
                    s.delivery,
                    SubmissionDeliveryStatus::Pending | SubmissionDeliveryStatus::InFlight
                )
            })
            .count();
        let submitted_submissions = rec
            .submissions
            .values()
            .filter(|s| matches!(s.delivery, SubmissionDeliveryStatus::Submitted { .. }))
            .count();
        Self {
            store_key: rec.store_key.clone(),
            workspace_id: rec.workspace_id.clone(),
            remote_name: rec.remote_name.clone(),
            remote_url: rec.remote_url.clone(),
            enabled: rec.enabled,
            enrolled_by_actor_id: rec.enrolled_by_actor_id.clone(),
            enrolled_at_unix: rec.enrolled_at_unix,
            credential_source_kind: rec.credential_source.label().to_owned(),
            auto_publish: rec.policy.auto_publish,
            update_working_files: rec.policy.update_working_files,
            max_consecutive_retries: rec.policy.max_consecutive_retries,
            initial_backoff_ms: rec.policy.initial_backoff_ms,
            max_backoff_ms: rec.policy.max_backoff_ms,
            poll_interval_ms: rec.policy.poll_interval_ms,
            state: rec.state,
            paused_reason: rec.paused_reason.clone(),
            cursor: rec.cursor.clone(),
            pending_submissions,
            submitted_submissions,
        }
    }
}

/// Compact summary included in [`super::operations::ServiceStatusReport`] without waking cold stores.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSyncSummary {
    pub offline: bool,
    pub enrolled_count: usize,
    pub active_count: usize,
    pub drifted_count: usize,
    pub conflict_count: usize,
    pub retrying_count: usize,
    pub paused_count: usize,
    pub expired_count: usize,
    pub revoked_count: usize,
}

/// Persisted root structure for `<state_dir>/background-sync.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedBackgroundSyncState {
    pub schema_version: u32,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub enrollments: BTreeMap<String, BackgroundSyncEnrollmentRecord>,
}

impl Default for PersistedBackgroundSyncState {
    fn default() -> Self {
        Self {
            schema_version: BACKGROUND_SYNC_SCHEMA_VERSION,
            offline: false,
            enrollments: BTreeMap::new(),
        }
    }
}

/// Result of resolving credentials before dialing a `KetKeep` remote.
#[derive(Debug, Clone)]
pub enum BackgroundSyncAuthResolution {
    /// No remote credentials configured.
    None,
    /// Valid remote credentials with optional subject metadata and expiry timestamp.
    Valid {
        auth: Box<RemoteAuth>,
        actor_id: Option<String>,
        cert_id: Option<String>,
        expires_at_unix: Option<u64>,
    },
    /// Credentials are expired; do not dial the remote.
    Expired {
        expired_at_unix: Option<u64>,
        reason: String,
    },
    /// Actor or certificate is revoked; halt syncing permanently without dialing.
    Revoked { reason: String },
    /// Credentials are temporarily unavailable or misconfigured.
    Unavailable { reason: String },
}

/// Optional injectable credential resolver for custom credential backends and deterministic tests.
pub type BackgroundSyncAuthProvider =
    Arc<dyn Fn(&BackgroundSyncEnrollmentRecord, u64) -> BackgroundSyncAuthResolution + Send + Sync>;

/// Structured background sync semantic event dispatched into `#415` [`super::events::StoreEventStream`].
#[derive(Debug, Clone)]
pub struct BackgroundSyncEventNotification {
    pub store: CanonicalStoreIdentity,
    pub event_type: String,
    pub category: SemanticEventCategory,
    pub frontier: FrontierId,
    pub merkle_root: Option<String>,
    pub payload: Value,
}

/// Callback invoked by [`BackgroundSyncManager`] to publish sync notifications and sync committed
/// workspace changes into `#415` event streams.
pub type BackgroundSyncEventSink = Arc<dyn Fn(BackgroundSyncEventNotification) + Send + Sync>;

/// Callback invoked after a verified remote fast-forward pull mutates a workspace so `#415`
/// committed-state symbol, dependency, superposition, and lens drift events are recorded.
pub type BackgroundSyncWorkspaceHook =
    Arc<dyn Fn(&CanonicalStoreIdentity, &mut KetWorkspaceServer) + Send + Sync>;

/// Outcome of queuing an explicit hosted proposal submission through background sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueSubmissionOutcome {
    pub submission_id: String,
    pub deduplicated: bool,
    pub submitted: bool,
    pub hosted_integration_deferred_to_ketkeep: bool,
    pub record: DurableSubmissionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_response: Option<Value>,
}

/// Compute the deterministic map key for an enrolled `(store_key, remote_name)` pair.
pub fn enrollment_key(store_key: &str, remote_name: &str) -> String {
    format!("{store_key}::{remote_name}")
}

/// Compute the deterministic SHA-256 idempotency key for a hosted proposal submission bound to
/// `(workspace_id, actor_id, remote_url, target_track, bundle_digest_sha256)`.
pub fn compute_submission_id(
    workspace_id: &str,
    actor_id: &str,
    remote_url: &str,
    target_track: &str,
    bundle_digest_sha256: &str,
) -> String {
    let mut input = Vec::with_capacity(
        40 + workspace_id.len()
            + actor_id.len()
            + remote_url.len()
            + target_track.len()
            + bundle_digest_sha256.len(),
    );
    input.extend_from_slice(b"ket-bg-submission-v2:");
    input.extend_from_slice(workspace_id.as_bytes());
    input.push(0);
    input.extend_from_slice(actor_id.as_bytes());
    input.push(0);
    input.extend_from_slice(remote_url.as_bytes());
    input.push(0);
    input.extend_from_slice(target_track.as_bytes());
    input.push(0);
    input.extend_from_slice(bundle_digest_sha256.as_bytes());
    format!("sub_{}", hex::encode(&fast_sha256(&input)[..16]))
}

/// Load `<state_dir>/background-sync.json` read-only without starting any service or network I/O.
pub fn load_background_sync_state(
    state_dir: &Path,
) -> WorkspaceResult<PersistedBackgroundSyncState> {
    let path = state_dir.join(SERVICE_BACKGROUND_SYNC_FILE);
    refuse_symlink(&path)?;
    if !path.exists() {
        return Ok(PersistedBackgroundSyncState::default());
    }
    verify_private_file(&path)?;
    let bytes = fs::read(&path)
        .map_err(|e| WorkspaceError::from_io_error("Read background-sync.json", &e))?;
    let parsed: PersistedBackgroundSyncState = serde_json::from_slice(&bytes).map_err(|e| {
        WorkspaceError::integrity_error(format!("Malformed background-sync.json: {e}"))
    })?;
    if parsed.schema_version != BACKGROUND_SYNC_SCHEMA_VERSION {
        return Err(WorkspaceError::integrity_error(format!(
            "Unsupported background-sync.json schemaVersion {}",
            parsed.schema_version
        )));
    }
    Ok(parsed)
}

fn persist_background_sync_state(
    state_dir: &Path,
    state: &PersistedBackgroundSyncState,
) -> WorkspaceResult<()> {
    let path = state_dir.join(SERVICE_BACKGROUND_SYNC_FILE);
    refuse_symlink(&path)?;
    let encoded = serde_json::to_vec_pretty(state)
        .map_err(|e| WorkspaceError::general(format!("Encode background-sync.json: {e}")))?;
    write_private(&path, &encoded, true).map_err(WorkspaceError::from_legacy_message)
}

fn env_offline_enabled() -> bool {
    let cfg_paths = ConfigPaths::discover(None, None, |k| std::env::var(k).ok());
    if let Ok(resolved) = resolve_config_strict(&cfg_paths, &[]) {
        if resolved
            .value("plugins.offline")
            .and_then(ConfigValue::as_bool)
            .unwrap_or(false)
        {
            return true;
        }
    }
    std::env::var("KET_OFFLINE")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

struct WorkerHandle {
    stop_flag: Arc<AtomicBool>,
    wake: Arc<(Mutex<u64>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl WorkerHandle {
    fn notify_wake(&self) {
        let (lock, cv) = &*self.wake;
        let mut gen = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *gen = gen.wrapping_add(1);
        cv.notify_all();
    }

    fn stop_and_join(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.notify_wake();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Coordinates explicitly enrolled background `KetKeep` synchronizations inside [`super::UserServiceServer`].
pub struct BackgroundSyncManager {
    state_dir: PathBuf,
    host: Arc<LocalWorkspaceHost>,
    clock: Arc<dyn LifecycleClock>,
    open_options: ket_workspace_host::LocalOpenOptions,
    auth_provider: Option<BackgroundSyncAuthProvider>,
    event_sink: Mutex<Option<BackgroundSyncEventSink>>,
    workspace_hook: Mutex<Option<BackgroundSyncWorkspaceHook>>,
    state: Mutex<PersistedBackgroundSyncState>,
    rejected_credential_fingerprints: Mutex<HashMap<String, String>>,
    next_retry_monotonic: Mutex<HashMap<String, Duration>>,
    active_in_flight_submissions: Arc<Mutex<HashSet<String>>>,
    pass_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    workers: Mutex<HashMap<String, WorkerHandle>>,
    shutdown: AtomicBool,
    respect_env_offline: bool,
}

impl std::fmt::Debug for BackgroundSyncManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let summary = self.summary();
        f.debug_struct("BackgroundSyncManager")
            .field("state_dir", &self.state_dir)
            .field("summary", &summary)
            .finish_non_exhaustive()
    }
}

impl BackgroundSyncManager {
    /// Load durable enrollment state from `state_dir` without starting any worker threads yet.
    pub fn open(
        state_dir: PathBuf,
        host: Arc<LocalWorkspaceHost>,
        open_options: ket_workspace_host::LocalOpenOptions,
        clock: Arc<dyn LifecycleClock>,
        initial_offline: Option<bool>,
        auth_provider: Option<BackgroundSyncAuthProvider>,
        respect_env_offline: bool,
    ) -> WorkspaceResult<Arc<Self>> {
        let mut persisted = load_background_sync_state(&state_dir)?;
        if let Some(off) = initial_offline {
            persisted.offline = off;
            if state_dir.join(SERVICE_BACKGROUND_SYNC_FILE).exists() || off {
                persist_background_sync_state(&state_dir, &persisted)?;
            }
        }
        Ok(Arc::new(Self {
            state_dir,
            host,
            clock,
            open_options,
            auth_provider,
            event_sink: Mutex::new(None),
            workspace_hook: Mutex::new(None),
            state: Mutex::new(persisted),
            rejected_credential_fingerprints: Mutex::new(HashMap::new()),
            next_retry_monotonic: Mutex::new(HashMap::new()),
            active_in_flight_submissions: Arc::new(Mutex::new(HashSet::new())),
            pass_locks: Mutex::new(HashMap::new()),
            workers: Mutex::new(HashMap::new()),
            shutdown: AtomicBool::new(false),
            respect_env_offline,
        }))
    }

    /// Install the `#415` event notification sink and workspace commit hook.
    pub fn set_hooks(
        &self,
        event_sink: BackgroundSyncEventSink,
        workspace_hook: BackgroundSyncWorkspaceHook,
    ) {
        *self
            .event_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(event_sink);
        *self
            .workspace_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(workspace_hook);
    }

    /// Start background workers ONLY for already-enrolled enabled `(repo, remote)` pairs.
    /// Spawns zero threads when no enrollments exist.
    pub fn start_enrolled_workers(self: &Arc<Self>) {
        let keys: Vec<String> = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .enrollments
                .iter()
                .filter(|(_, rec)| rec.enabled)
                .map(|(k, _)| k.clone())
                .collect()
        };
        for key in keys {
            self.ensure_worker_running(&key);
        }
    }

    /// Return `true` when offline mode is active (either explicitly set on the service or via config/env).
    pub fn is_offline(&self) -> bool {
        let persisted_offline = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .offline;
        persisted_offline || (self.respect_env_offline && env_offline_enabled())
    }

    /// Toggle global offline mode for background sync and immediately pause or resume workers.
    pub fn set_offline(self: &Arc<Self>, offline: bool) -> WorkspaceResult<BackgroundSyncSummary> {
        let affected: Vec<(CanonicalStoreIdentity, String, BackgroundSyncState)> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.offline = offline;
            let mut out = Vec::new();
            for rec in guard.enrollments.values_mut() {
                if !rec.enabled {
                    continue;
                }
                if offline {
                    if !matches!(
                        rec.state,
                        BackgroundSyncState::Revoked | BackgroundSyncState::Disabled
                    ) {
                        rec.state = BackgroundSyncState::PausedOffline;
                        rec.paused_reason = Some(BackgroundSyncPauseReason::Offline);
                        rec.cursor.up_to_date_confirmed = false;
                        out.push((
                            identity_from_record(rec),
                            rec.remote_name.clone(),
                            rec.state,
                        ));
                    }
                } else if rec.state == BackgroundSyncState::PausedOffline {
                    rec.state = BackgroundSyncState::EnrolledIdle;
                    rec.paused_reason = None;
                    out.push((
                        identity_from_record(rec),
                        rec.remote_name.clone(),
                        rec.state,
                    ));
                }
            }
            persist_background_sync_state(&self.state_dir, &guard)?;
            out
        };
        for (store, remote, st) in affected {
            self.emit_status_event(&store, &remote, st, None, None, None, None);
        }
        self.wake_all_workers();
        Ok(self.summary())
    }

    /// Explicitly enroll one `(store, remote_name)` pair for background `KetKeep` synchronization.
    pub fn enroll(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        remote_name: &str,
        remote_url: &str,
        enrolled_by_actor_id: &str,
        policy: BackgroundSyncPolicy,
        credential_source: BackgroundSyncCredentialSource,
    ) -> WorkspaceResult<BackgroundSyncStatusEntry> {
        if !valid_remote_name(remote_name) {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Invalid remote name '{remote_name}'"
            )));
        }
        if !is_http_remote(remote_url) {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Background sync only supports HTTP(S) KetKeep remotes; '{remote_name}' uses '{remote_url}'"
            )));
        }
        let policy = policy.validated()?;
        validate_remote_http_url(remote_url, policy.allow_insecure_http)
            .map_err(WorkspaceError::invalid_invocation)?;
        credential_source.validate()?;
        let normalized_url = remote_config(remote_url.to_owned())
            .map_err(WorkspaceError::invalid_invocation)?
            .url;

        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let key = enrollment_key(&store_key, remote_name);
        self.rejected_credential_fingerprints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        self.next_retry_monotonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        let now = self.clock.now_unix_secs();
        let offline = self.is_offline();

        let entry = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let existing = guard.enrollments.get(&key).cloned();
            let mut cursor = existing
                .as_ref()
                .filter(|r| r.remote_url == normalized_url)
                .map_or_default(|r| r.cursor.clone());
            cursor.consecutive_failures = 0;
            cursor.next_retry_at_unix = None;
            cursor.last_error = None;
            cursor.last_error_kind = None;
            let submissions = existing
                .as_ref()
                .filter(|r| {
                    r.remote_url == normalized_url
                        && r.enrolled_by_actor_id == enrolled_by_actor_id
                        && r.credential_source == credential_source
                })
                .map_or_default(|r| r.submissions.clone());
            let (initial_state, paused_reason) = if offline {
                (
                    BackgroundSyncState::PausedOffline,
                    Some(BackgroundSyncPauseReason::Offline),
                )
            } else {
                (BackgroundSyncState::EnrolledIdle, None)
            };
            let record = BackgroundSyncEnrollmentRecord {
                store_key,
                store_root: store.canonical_store_root.clone(),
                workspace_id: store.workspace_id.clone(),
                store_fingerprint: store.store_fingerprint.clone(),
                remote_name: remote_name.to_owned(),
                remote_url: normalized_url,
                enabled: true,
                enrolled_by_actor_id: enrolled_by_actor_id.to_owned(),
                enrolled_at_unix: now,
                policy,
                credential_source,
                state: initial_state,
                paused_reason,
                cursor,
                submissions,
            };
            let status = BackgroundSyncStatusEntry::from_record(&record);
            guard.enrollments.insert(key.clone(), record);
            persist_background_sync_state(&self.state_dir, &guard)?;
            status
        };

        self.emit_status_event(
            store,
            remote_name,
            entry.state,
            entry.paused_reason.as_ref(),
            entry.cursor.last_event_seq,
            entry.cursor.remote_frontier.as_deref(),
            Some("enrolled"),
        );
        self.ensure_worker_running(&key);
        self.wake_worker(&key);
        Ok(entry)
    }

    /// Explicitly disable background synchronization for `(store, remote_name)` and immediately
    /// stop any active remote connection or retry timer.
    pub fn disable(
        &self,
        store: &CanonicalStoreIdentity,
        remote_name: &str,
        clear_cursor: bool,
        reason: Option<BackgroundSyncPauseReason>,
    ) -> WorkspaceResult<BackgroundSyncStatusEntry> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let key = enrollment_key(&store_key, remote_name);
        self.stop_worker(&key);

        let entry = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = guard.enrollments.get_mut(&key).ok_or_else(|| {
                WorkspaceError::missing_dependency(format!(
                    "Remote '{remote_name}' is not enrolled for background sync in this repository"
                ))
            })?;
            rec.enabled = false;
            rec.state = BackgroundSyncState::Disabled;
            rec.paused_reason = reason;
            rec.cursor.up_to_date_confirmed = false;
            rec.cursor.next_retry_at_unix = None;
            if clear_cursor {
                rec.cursor = BackgroundSyncCursor::default();
            }
            let status = BackgroundSyncStatusEntry::from_record(rec);
            persist_background_sync_state(&self.state_dir, &guard)?;
            status
        };

        self.emit_status_event(
            store,
            remote_name,
            BackgroundSyncState::Disabled,
            entry.paused_reason.as_ref(),
            entry.cursor.last_event_seq,
            entry.cursor.remote_frontier.as_deref(),
            Some("disabled"),
        );
        Ok(entry)
    }

    /// Disable an enrolled remote silently if present (used when a remote is removed or changed).
    pub fn disable_if_enrolled(
        &self,
        store: &CanonicalStoreIdentity,
        remote_name: &str,
        reason: BackgroundSyncPauseReason,
    ) {
        let _ = self.disable(store, remote_name, false, Some(reason));
    }

    /// List status entries for one store (optionally filtered to one remote) with zero network I/O.
    pub fn status_for_store(
        &self,
        store: &CanonicalStoreIdentity,
        remote_filter: Option<&str>,
    ) -> Vec<BackgroundSyncStatusEntry> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .enrollments
            .values()
            .filter(|rec| rec.store_key == store_key)
            .filter(|rec| remote_filter.is_none_or(|name| rec.remote_name == name))
            .map(BackgroundSyncStatusEntry::from_record)
            .collect()
    }

    /// List all enrolled `(repo, remote)` entries across the user service without waking cold stores.
    pub fn list_all(&self) -> Vec<BackgroundSyncStatusEntry> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .enrollments
            .values()
            .map(BackgroundSyncStatusEntry::from_record)
            .collect()
    }

    /// Compute a compact service-wide summary without waking cold stores.
    pub fn summary(&self) -> BackgroundSyncSummary {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let offline = guard.offline || (self.respect_env_offline && env_offline_enabled());
        let mut s = BackgroundSyncSummary {
            offline,
            ..BackgroundSyncSummary::default()
        };
        for rec in guard.enrollments.values() {
            if !rec.enabled {
                continue;
            }
            s.enrolled_count += 1;
            match rec.state {
                BackgroundSyncState::Active | BackgroundSyncState::EnrolledIdle => {
                    s.active_count += 1;
                }
                BackgroundSyncState::Drifted => s.drifted_count += 1,
                BackgroundSyncState::Conflict => s.conflict_count += 1,
                BackgroundSyncState::Retrying => s.retrying_count += 1,
                BackgroundSyncState::PausedOffline | BackgroundSyncState::BackoffExhausted => {
                    s.paused_count += 1;
                }
                BackgroundSyncState::CredentialExpired => s.expired_count += 1,
                BackgroundSyncState::Revoked => s.revoked_count += 1,
                BackgroundSyncState::Disabled => {}
            }
        }
        s
    }

    /// Return the latest observed upstream remote frontiers for `store` to feed `#404`
    /// [`crate::workspace::compute_remote_freshness_multi`] without triggering any network calls.
    pub fn observed_upstreams_for_store(
        &self,
        store: &CanonicalStoreIdentity,
    ) -> Vec<ObservedUpstreamFrontier> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .enrollments
            .values()
            .filter(|rec| rec.store_key == store_key)
            .filter_map(|rec| {
                rec.cursor
                    .remote_frontier
                    .as_ref()
                    .map(|frontier| ObservedUpstreamFrontier {
                        remote: rec.remote_name.clone(),
                        frontier: frontier.clone(),
                        seq: rec.cursor.last_event_seq,
                        diverged: rec.cursor.freshness_state == RemoteFreshnessState::Diverged,
                    })
            })
            .collect()
    }

    /// Execute one bounded synchronization pass immediately for an enrolled `(store, remote)` pair.
    ///
    /// Fails closed if the remote is not enrolled or is disabled, and strictly honors offline mode,
    /// credential expiry, and actor/certificate revocation.
    pub fn trigger_sync_once(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        remote_name: &str,
        reset_retry_budget: bool,
    ) -> WorkspaceResult<BackgroundSyncStatusEntry> {
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let key = enrollment_key(&store_key, remote_name);
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = guard.enrollments.get_mut(&key).ok_or_else(|| {
                WorkspaceError::missing_dependency(format!(
                    "Remote '{remote_name}' is not enrolled for background sync"
                ))
            })?;
            if !rec.enabled {
                return Err(WorkspaceError::stale_state(format!(
                    "Background sync for remote '{remote_name}' is disabled; enroll it first"
                )));
            }
            if reset_retry_budget && rec.state == BackgroundSyncState::BackoffExhausted {
                rec.cursor.consecutive_failures = 0;
                rec.cursor.next_retry_at_unix = None;
                rec.state = BackgroundSyncState::EnrolledIdle;
                rec.paused_reason = None;
                persist_background_sync_state(&self.state_dir, &guard)?;
            }
        }
        self.run_single_sync_pass(&key);
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = guard.enrollments.get(&key).ok_or_else(|| {
            WorkspaceError::missing_dependency(format!(
                "Remote '{remote_name}' enrollment disappeared"
            ))
        })?;
        Ok(BackgroundSyncStatusEntry::from_record(rec))
    }

    /// Stage and optionally submit an already-signed proposal bundle to `KetKeep`.
    ///
    /// Deduplicates durably across retries and restarts. Automatic publishing remains disabled
    /// unless `policy.auto_publish == true` or the caller explicitly sets `publish_now == true`.
    /// Authoritative hosted integration stays in `KetKeep`.
    pub fn queue_submission(
        self: &Arc<Self>,
        store: &CanonicalStoreIdentity,
        remote_name: &str,
        caller_actor_id: &str,
        target_track: &str,
        bundle: &str,
        publish_now: bool,
    ) -> WorkspaceResult<QueueSubmissionOutcome> {
        if target_track.trim().is_empty() || bundle.trim().is_empty() {
            return Err(WorkspaceError::invalid_invocation(
                "targetTrack and bundle must be non-empty",
            ));
        }
        let store_key = CanonicalStoreId::local(store.canonical_store_root.clone()).as_key();
        let key = enrollment_key(&store_key, remote_name);
        let bundle_digest = hex::encode(Sha256::digest(bundle.as_bytes()));

        let rec_snapshot = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = guard.enrollments.get(&key).ok_or_else(|| {
                WorkspaceError::missing_dependency(format!(
                    "Remote '{remote_name}' is not enrolled for background sync"
                ))
            })?;
            if !rec.enabled {
                return Err(WorkspaceError::stale_state(format!(
                    "Background sync for remote '{remote_name}' is disabled"
                )));
            }
            if rec.state == BackgroundSyncState::Revoked {
                return Err(WorkspaceError::permission_denied(format!(
                    "Background sync for remote '{remote_name}' is halted due to revocation"
                )));
            }
            if rec.enrolled_by_actor_id != caller_actor_id {
                return Err(WorkspaceError::permission_denied(format!(
                    "Submission actor '{caller_actor_id}' does not match enrollment owner '{}'",
                    rec.enrolled_by_actor_id
                )));
            }
            rec.clone()
        };

        let now = self.clock.now_unix_secs();
        let (bound_actor, bound_has_verified_actor, bound_auth_fingerprint) =
            match self.resolve_auth_for_record(&rec_snapshot, now) {
                BackgroundSyncAuthResolution::Valid { auth, actor_id, .. } => {
                    let verified = has_certificate_identity(&auth, actor_id.as_deref());
                    (
                        actor_id.unwrap_or_else(|| caller_actor_id.to_owned()),
                        verified,
                        (!verified).then(|| auth_fingerprint(&auth)),
                    )
                }
                _ => (caller_actor_id.to_owned(), false, None),
            };

        let submission_id = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = guard.enrollments.get_mut(&key).ok_or_else(|| {
                WorkspaceError::missing_dependency(format!(
                    "Remote '{remote_name}' is not enrolled for background sync"
                ))
            })?;
            if !rec.enabled {
                return Err(WorkspaceError::stale_state(format!(
                    "Background sync for remote '{remote_name}' is disabled"
                )));
            }
            if rec.state == BackgroundSyncState::Revoked {
                return Err(WorkspaceError::permission_denied(format!(
                    "Background sync for remote '{remote_name}' is halted due to revocation"
                )));
            }
            let submission_id = compute_submission_id(
                &rec.workspace_id,
                &bound_actor,
                &rec.remote_url,
                target_track,
                &bundle_digest,
            );
            let is_active_here = self
                .active_in_flight_submissions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&submission_id);
            let mut needs_insert = true;
            let mut prev_existing: Option<DurableSubmissionRecord> = None;
            if let Some(existing) = rec.submissions.get_mut(&submission_id) {
                match existing.delivery {
                    SubmissionDeliveryStatus::Submitted { .. } => {
                        return Ok(QueueSubmissionOutcome {
                            submission_id,
                            deduplicated: true,
                            submitted: false,
                            hosted_integration_deferred_to_ketkeep: true,
                            record: existing.clone(),
                            remote_response: None,
                        });
                    }
                    SubmissionDeliveryStatus::InFlight if is_active_here => {
                        return Ok(QueueSubmissionOutcome {
                            submission_id,
                            deduplicated: true,
                            submitted: false,
                            hosted_integration_deferred_to_ketkeep: true,
                            record: existing.clone(),
                            remote_response: None,
                        });
                    }
                    SubmissionDeliveryStatus::Pending | SubmissionDeliveryStatus::InFlight => {
                        if !rec.policy.auto_publish
                            && !publish_now
                            && !existing.explicitly_requested
                        {
                            return Err(WorkspaceError::invalid_invocation(
                                "Automatic publishing is disabled for this background sync enrollment; pass publishNow=true or re-enroll with autoPublish=true",
                            )
                            .with_details(json!({
                                "kind": "auto_publish_disabled",
                                "remote": remote_name,
                            })));
                        }
                        prev_existing = Some(existing.clone());
                        if publish_now || rec.policy.auto_publish {
                            existing.explicitly_requested = true;
                        }
                        if existing.pending_bundle.is_none() {
                            existing.pending_bundle = Some(bundle.to_owned());
                        }
                        needs_insert = false;
                    }
                    SubmissionDeliveryStatus::Rejected { .. } => {}
                }
            }
            if needs_insert {
                if !rec.policy.auto_publish && !publish_now {
                    return Err(WorkspaceError::invalid_invocation(
                        "Automatic publishing is disabled for this background sync enrollment; pass publishNow=true or re-enroll with autoPublish=true",
                    )
                    .with_details(json!({
                        "kind": "auto_publish_disabled",
                        "remote": remote_name,
                    })));
                }
                let new_rec = DurableSubmissionRecord {
                    submission_id: submission_id.clone(),
                    actor_id: bound_actor,
                    bound_has_verified_actor,
                    bound_auth_fingerprint,
                    remote_url: rec.remote_url.clone(),
                    bundle_digest_sha256: bundle_digest,
                    target_track: target_track.to_owned(),
                    explicitly_requested: publish_now || rec.policy.auto_publish,
                    delivery: SubmissionDeliveryStatus::Pending,
                    attempts: 0,
                    last_attempt_unix: None,
                    pending_bundle: Some(bundle.to_owned()),
                };
                let prev = rec.submissions.insert(submission_id.clone(), new_rec);
                prune_old_submissions(&mut rec.submissions);
                if let Err(err) = persist_background_sync_state(&self.state_dir, &guard) {
                    if let Some(rec) = guard.enrollments.get_mut(&key) {
                        if let Some(old) = prev {
                            rec.submissions.insert(submission_id, old);
                        } else {
                            rec.submissions.remove(&submission_id);
                        }
                    }
                    return Err(err);
                }
            } else if let Err(err) = persist_background_sync_state(&self.state_dir, &guard) {
                if let Some(old) = prev_existing {
                    if let Some(rec) = guard.enrollments.get_mut(&key) {
                        rec.submissions.insert(submission_id, old);
                    }
                }
                return Err(err);
            }
            submission_id
        };

        let remote_response = self.deliver_submission(&key, &submission_id)?;
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = guard
            .enrollments
            .get(&key)
            .and_then(|r| r.submissions.get(&submission_id))
            .cloned()
            .ok_or_else(|| WorkspaceError::general("Submission record missing after delivery"))?;
        let submitted = matches!(record.delivery, SubmissionDeliveryStatus::Submitted { .. });
        Ok(QueueSubmissionOutcome {
            submission_id,
            deduplicated: false,
            submitted,
            hosted_integration_deferred_to_ketkeep: true,
            record,
            remote_response,
        })
    }

    /// Gracefully stop all active background sync workers and join their threads.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let mut workers = {
            let mut guard = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for (_, mut handle) in workers.drain() {
            handle.stop_and_join();
        }
    }

    fn wake_worker(&self, key: &str) {
        let guard = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = guard.get(key) {
            handle.notify_wake();
        }
    }

    fn wake_all_workers(&self) {
        let guard = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in guard.values() {
            handle.notify_wake();
        }
    }

    fn stop_worker(&self, key: &str) {
        let handle = {
            let mut guard = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(key)
        };
        if let Some(mut handle) = handle {
            handle.stop_and_join();
        }
    }

    fn ensure_worker_running(self: &Arc<Self>, key: &str) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.contains_key(key) {
            return;
        }
        let stop_flag = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(0u64), Condvar::new()));
        let manager = Arc::clone(self);
        let worker_key = key.to_owned();
        let worker_stop = Arc::clone(&stop_flag);
        let worker_wake = Arc::clone(&wake);
        let join = thread::Builder::new()
            .name("ket-bg-sync".into())
            .spawn(move || {
                manager.worker_loop(&worker_key, &worker_stop, &worker_wake);
            })
            .ok();
        if join.is_some() {
            guard.insert(
                key.to_owned(),
                WorkerHandle {
                    stop_flag,
                    wake,
                    join,
                },
            );
        }
    }

    fn worker_loop(
        self: &Arc<Self>,
        key: &str,
        stop_flag: &AtomicBool,
        wake: &(Mutex<u64>, Condvar),
    ) {
        let mut last_gen = 0u64;
        while !stop_flag.load(Ordering::SeqCst) && !self.shutdown.load(Ordering::SeqCst) {
            let snapshot = {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.enrollments.get(key).cloned()
            };
            let Some(rec) = snapshot else {
                break;
            };
            if !rec.enabled {
                break;
            }
            if self.is_offline() {
                if rec.state != BackgroundSyncState::PausedOffline
                    && rec.state != BackgroundSyncState::Revoked
                {
                    self.mark_paused_offline(key);
                }
                last_gen = wait_interruptible(wake, last_gen, Duration::from_millis(200));
                continue;
            }
            if rec.state == BackgroundSyncState::Revoked
                || rec.state == BackgroundSyncState::BackoffExhausted
            {
                last_gen = wait_interruptible(wake, last_gen, Duration::from_millis(250));
                continue;
            }
            if rec.state == BackgroundSyncState::Retrying {
                let mono_due = self
                    .next_retry_monotonic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(key)
                    .copied();
                if let Some(due) = mono_due {
                    let now_mono = self.clock.now_monotonic();
                    if now_mono < due {
                        let remaining =
                            due.saturating_sub(now_mono).min(Duration::from_millis(100));
                        last_gen = wait_interruptible(wake, last_gen, remaining);
                        continue;
                    }
                } else if let Some(next_retry) = rec.cursor.next_retry_at_unix {
                    let now = self.clock.now_unix_secs();
                    if now < next_retry {
                        let wait_ms = rec
                            .cursor
                            .last_backoff_ms
                            .unwrap_or(rec.policy.initial_backoff_ms)
                            .min(100);
                        last_gen =
                            wait_interruptible(wake, last_gen, Duration::from_millis(wait_ms));
                        continue;
                    }
                }
            }

            self.run_single_sync_pass(key);

            if stop_flag.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
                break;
            }

            let post = {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.enrollments.get(key).cloned()
            };
            let Some(post_rec) = post else {
                break;
            };
            if !post_rec.enabled {
                break;
            }
            if matches!(
                post_rec.state,
                BackgroundSyncState::Active
                    | BackgroundSyncState::Drifted
                    | BackgroundSyncState::Conflict
            ) {
                if post_rec.policy.use_sse && !self.is_offline() {
                    let triggered_reconcile = self.listen_sse_slice(key, &post_rec, stop_flag);
                    if triggered_reconcile {
                        continue;
                    }
                }
                let wait_ms = post_rec.policy.poll_interval_ms.min(500);
                last_gen = wait_interruptible(wake, last_gen, Duration::from_millis(wait_ms));
            } else if post_rec.state == BackgroundSyncState::Retrying {
                let wait_ms = post_rec
                    .cursor
                    .last_backoff_ms
                    .unwrap_or(post_rec.policy.initial_backoff_ms)
                    .min(100);
                last_gen = wait_interruptible(wake, last_gen, Duration::from_millis(wait_ms));
            } else {
                last_gen = wait_interruptible(wake, last_gen, Duration::from_millis(250));
            }
        }
    }

    fn mark_paused_offline(&self, key: &str) {
        let notify = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return;
            };
            if !rec.enabled || rec.state == BackgroundSyncState::Revoked {
                return;
            }
            let changed = rec.state != BackgroundSyncState::PausedOffline;
            rec.state = BackgroundSyncState::PausedOffline;
            rec.paused_reason = Some(BackgroundSyncPauseReason::Offline);
            rec.cursor.up_to_date_confirmed = false;
            let info = (
                identity_from_record(rec),
                rec.remote_name.clone(),
                rec.cursor.last_event_seq,
                rec.cursor.remote_frontier.clone(),
                changed,
            );
            let _ = persist_background_sync_state(&self.state_dir, &guard);
            info
        };
        if notify.4 {
            self.emit_status_event(
                &notify.0,
                &notify.1,
                BackgroundSyncState::PausedOffline,
                Some(&BackgroundSyncPauseReason::Offline),
                notify.2,
                notify.3.as_deref(),
                Some("offline"),
            );
        }
    }

    fn resolve_auth_for_record(
        &self,
        rec: &BackgroundSyncEnrollmentRecord,
        now: u64,
    ) -> BackgroundSyncAuthResolution {
        if let Some(ref provider) = self.auth_provider {
            return provider(rec, now);
        }
        resolve_credential_source(&rec.credential_source, &rec.remote_url, now)
    }

    fn lease_store_for_record(
        &self,
        rec: &BackgroundSyncEnrollmentRecord,
        kind: LeaseKind,
    ) -> WorkspaceResult<ket_workspace_host::LeasedStore<ket_workspace_host::LocalWorkspaceRuntime>>
    {
        let store_id = CanonicalStoreId::local(rec.store_root.clone());
        let _ = self.host.register_store(
            store_id.clone(),
            Some(rec.workspace_id.clone()),
            ket_workspace_host::DiscoveryTrigger::FirstAccess,
        );
        self.host
            .acquire_lease(&store_id, &self.open_options, kind, "background-sync")
            .map_err(ket_workspace_host::HostError::into_workspace_error)
    }

    fn preflight_workspace_authority(
        &self,
        rec: &BackgroundSyncEnrollmentRecord,
        resolved_actor_id: Option<&str>,
        resolved_cert_id: Option<&str>,
    ) -> Result<(), BackgroundSyncPauseReason> {
        let Ok(leased) = self.lease_store_for_record(rec, LeaseKind::ReadSession) else {
            return Ok(());
        };
        let check = leased.runtime().with_workspace(|ws| {
            let _lock = ws.lock_current()?;
            let Some(configured) = ws.remotes.get(&rec.remote_name) else {
                return Ok(Err(BackgroundSyncPauseReason::RemoteRemoved));
            };
            if configured.url != rec.remote_url {
                return Ok(Err(BackgroundSyncPauseReason::RemoteRemoved));
            }
            if let Some(reason) = check_workspace_revocation(
                ws,
                &rec.enrolled_by_actor_id,
                resolved_actor_id,
                resolved_cert_id,
            ) {
                return Ok(Err(BackgroundSyncPauseReason::Revoked { message: reason }));
            }
            Ok(Ok(()))
        });
        drop(leased);
        match check {
            Ok(Err(reason)) => Err(reason),
            Ok(Ok(())) | Err(_) => Ok(()),
        }
    }

    fn pass_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut guard = self
            .pass_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(key.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn run_single_sync_pass(self: &Arc<Self>, key: &str) {
        let pass_mutex = self.pass_lock(key);
        let _pass_guard = pass_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.enrollments.get(key).cloned()
        };
        let Some(rec) = rec else {
            return;
        };
        if !rec.enabled || rec.state == BackgroundSyncState::Revoked {
            return;
        }
        if self.is_offline() {
            self.mark_paused_offline(key);
            return;
        }
        let now = self.clock.now_unix_secs();

        let (auth, resolved_actor_id, resolved_cert_id, auth_fp) =
            match self.resolve_auth_for_record(&rec, now) {
                BackgroundSyncAuthResolution::None => (None, None, None, None),
                BackgroundSyncAuthResolution::Valid {
                    auth,
                    actor_id,
                    cert_id,
                    expires_at_unix,
                } => {
                    if expires_at_unix.is_some_and(|exp| now >= exp) {
                        self.record_credential_expired(
                            key,
                            expires_at_unix,
                            "Remote credential has expired",
                            None,
                        );
                        return;
                    }
                    let fp = auth_fingerprint(&auth);
                    if rec.state == BackgroundSyncState::CredentialExpired
                        && self
                            .rejected_credential_fingerprints
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(key)
                            .is_some_and(|prev| prev == &fp)
                    {
                        return;
                    }
                    (Some(*auth), actor_id, cert_id, Some(fp))
                }
                BackgroundSyncAuthResolution::Expired {
                    expired_at_unix,
                    reason,
                } => {
                    self.record_credential_expired(key, expired_at_unix, &reason, None);
                    return;
                }
                BackgroundSyncAuthResolution::Revoked { reason } => {
                    self.record_revoked(key, &reason);
                    return;
                }
                BackgroundSyncAuthResolution::Unavailable { reason } => {
                    self.record_retryable_failure(key, &reason, "credential_unavailable", now);
                    return;
                }
            };

        if let Err(pause_reason) = self.preflight_workspace_authority(
            &rec,
            resolved_actor_id.as_deref(),
            resolved_cert_id.as_deref(),
        ) {
            match pause_reason {
                BackgroundSyncPauseReason::Revoked { message } => {
                    self.record_revoked(key, &message);
                }
                BackgroundSyncPauseReason::RemoteRemoved => {
                    let store = identity_from_record(&rec);
                    let _ = self.disable(
                        &store,
                        &rec.remote_name,
                        false,
                        Some(BackgroundSyncPauseReason::RemoteRemoved),
                    );
                }
                other => {
                    self.record_terminal_error(key, &other);
                }
            }
            return;
        }

        if self.is_offline() || self.shutdown.load(Ordering::SeqCst) {
            self.mark_paused_offline(key);
            return;
        }

        let refs = match fetch_sync_refs_classified(
            &rec.remote_url,
            auth.as_ref(),
            rec.policy.allow_insecure_http,
            Duration::from_millis(rec.policy.connect_timeout_ms),
            Duration::from_millis(rec.policy.request_timeout_ms),
        ) {
            Ok(r) => r,
            Err(err) => {
                self.handle_remote_error(key, &err, now, auth_fp.as_deref());
                return;
            }
        };

        let store_identity = identity_from_record(&rec);
        let Ok(leased) = self.lease_store_for_record(&rec, LeaseKind::WriteOperation) else {
            self.record_retryable_failure(
                key,
                "Unable to lease local workspace for background sync",
                "workspace_unavailable",
                now,
            );
            return;
        };

        let mut pull_result: Option<Result<BackgroundPullOutcome, BackgroundRemoteError>> = None;
        let mut post_pull_revoked: Option<String> = None;
        let mut lens_projection_snapshot: Option<(LensProjectionSnapshot, PathBuf)> = None;
        let mut local_frontier = String::from("F0");
        let mut local_merkle: Option<String> = None;
        let mut latest_crl_seq: Option<u64> = None;

        let ws_res = leased.runtime().with_workspace(|ws| {
            let outcome = apply_background_refs_fast_forward(
                ws,
                &rec.remote_url,
                auth.as_ref(),
                refs,
                rec.policy.allow_insecure_http,
                Duration::from_millis(rec.policy.connect_timeout_ms),
                Duration::from_millis(rec.policy.request_timeout_ms),
            );
            latest_crl_seq = ws.signed_crls.iter().map(|c| c.sequence).max();
            post_pull_revoked = check_workspace_revocation(
                ws,
                &rec.enrolled_by_actor_id,
                resolved_actor_id.as_deref(),
                resolved_cert_id.as_deref(),
            );
            if let Ok(BackgroundPullOutcome::FastForwarded { .. }) = &outcome {
                if rec.policy.update_working_files {
                    if let Some(ref lens_dir) = rec.policy.target_lens_dir {
                        if lens_dir.join(".ket-lens").join("manifest.json").is_file() {
                            if let Ok(snap) =
                                ws.with_snapshot(LensProjectionSnapshot::capture_locked)
                            {
                                lens_projection_snapshot = Some((snap, lens_dir.clone()));
                            }
                        }
                    }
                }
                let hook = self
                    .workspace_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some(hook) = hook {
                    hook(&store_identity, ws);
                }
            }
            local_frontier = ws.repo.frontier_id();
            local_merkle = Some(ws.repo.graph.merkle_root_hex());
            pull_result = Some(outcome);
            Ok(())
        });
        drop(leased);

        let updated_working_files = lens_projection_snapshot.and_then(|(snap, lens_dir)| {
            let _service_guard = enter_service_worker_thread();
            let policy_fp = format!("remote:{}", rec.remote_name);
            let scope = WorkerIsolationScope::new(
                rec.store_key.clone(),
                rec.workspace_id.clone(),
                rec.enrolled_by_actor_id.clone(),
                "background_sync",
                &policy_fp,
                auth_fp.clone().unwrap_or_else(|| "no_auth".to_owned()),
            );
            let _scope_guard = enter_worker_scope(scope);
            snap.sync_human_lens(&lens_dir).ok()
        });

        if let Err(err) = ws_res {
            self.record_retryable_failure(key, &err, "workspace_error", now);
            return;
        }
        if let Some(reason) = post_pull_revoked {
            self.record_revoked(key, &reason);
            return;
        }
        let Some(outcome) = pull_result else {
            return;
        };

        match outcome {
            Err(err) => self.handle_remote_error(key, &err, now, auth_fp.as_deref()),
            Ok(pull_outcome) => {
                self.rejected_credential_fingerprints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(key);
                self.next_retry_monotonic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(key);
                self.record_pull_outcome(
                    key,
                    &store_identity,
                    pull_outcome,
                    &local_frontier,
                    local_merkle.as_deref(),
                    latest_crl_seq,
                    updated_working_files.as_ref(),
                    now,
                );
                self.drain_pending_submissions(key);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_pull_outcome(
        &self,
        key: &str,
        store: &CanonicalStoreIdentity,
        outcome: BackgroundPullOutcome,
        local_frontier: &str,
        local_merkle: Option<&str>,
        latest_crl_seq: Option<u64>,
        updated_working_files: Option<&(Vec<String>, Vec<String>)>,
        now: u64,
    ) {
        let mut notifications: Vec<BackgroundSyncEventNotification> = Vec::new();
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return;
            };
            let prev_state = rec.state;
            let prev_remote_frontier = rec.cursor.remote_frontier.clone();
            let has_retrying_submissions = rec.submissions.values().any(|s| {
                (rec.policy.auto_publish || s.explicitly_requested)
                    && s.attempts > 0
                    && matches!(
                        s.delivery,
                        SubmissionDeliveryStatus::Pending | SubmissionDeliveryStatus::InFlight
                    )
                    && s.pending_bundle.is_some()
            });
            if !has_retrying_submissions {
                rec.cursor.consecutive_failures = 0;
                rec.cursor.next_retry_at_unix = None;
                rec.cursor.last_backoff_ms = None;
                rec.cursor.last_error = None;
                rec.cursor.last_error_kind = None;
            }
            rec.cursor.last_checked_at_unix = Some(now);
            if let Some(crl_seq) = latest_crl_seq {
                rec.cursor.last_crl_sequence = Some(crl_seq);
            }
            rec.paused_reason = None;

            match outcome {
                BackgroundPullOutcome::EmptyRemote {
                    event_seq,
                    local_ahead_entries,
                    ..
                } => {
                    advance_event_seq(&mut rec.cursor.last_event_seq, event_seq);
                    rec.cursor.local_ahead_entries = local_ahead_entries;
                    rec.cursor.drift_detected = false;
                    rec.cursor.conflict_detected = false;
                    if local_ahead_entries > 0 {
                        rec.cursor.freshness_state = RemoteFreshnessState::Ahead;
                        rec.cursor.up_to_date_confirmed = false;
                    } else {
                        rec.cursor.freshness_state = RemoteFreshnessState::Unverified;
                        rec.cursor.up_to_date_confirmed = true;
                    }
                    rec.state = BackgroundSyncState::Active;
                }
                BackgroundPullOutcome::UpToDate {
                    frontier,
                    event_seq,
                    ..
                } => {
                    advance_event_seq(&mut rec.cursor.last_event_seq, event_seq);
                    rec.cursor.remote_frontier = Some(frontier.clone());
                    rec.cursor.last_synced_frontier = Some(frontier);
                    rec.cursor.last_synced_at_unix = Some(now);
                    rec.cursor.freshness_state = RemoteFreshnessState::Unverified;
                    rec.cursor.up_to_date_confirmed = true;
                    rec.cursor.drift_detected = false;
                    rec.cursor.conflict_detected = false;
                    rec.cursor.local_ahead_entries = 0;
                    rec.state = BackgroundSyncState::Active;
                }
                BackgroundPullOutcome::LocalAhead {
                    local_frontier: lf,
                    remote_frontier,
                    local_ahead_entries,
                    event_seq,
                    ..
                } => {
                    advance_event_seq(&mut rec.cursor.last_event_seq, event_seq);
                    rec.cursor.remote_frontier = Some(remote_frontier.clone());
                    rec.cursor.freshness_state = RemoteFreshnessState::Ahead;
                    rec.cursor.up_to_date_confirmed = false;
                    rec.cursor.drift_detected = true;
                    rec.cursor.conflict_detected = false;
                    rec.cursor.local_ahead_entries = local_ahead_entries;
                    rec.state = BackgroundSyncState::Drifted;
                    if prev_state != BackgroundSyncState::Drifted
                        || prev_remote_frontier.as_deref() != Some(remote_frontier.as_str())
                    {
                        notifications.push(BackgroundSyncEventNotification {
                            store: store.clone(),
                            event_type: event_types::SYNC_DRIFT.to_owned(),
                            category: SemanticEventCategory::Sync,
                            frontier: lf.clone(),
                            merkle_root: local_merkle.map(str::to_owned),
                            payload: json!({
                                "remote": rec.remote_name,
                                "state": "ahead",
                                "localFrontier": lf,
                                "remoteFrontier": remote_frontier,
                                "localAheadEntries": local_ahead_entries,
                                "localEditsPreserved": true,
                                "autoPublish": rec.policy.auto_publish,
                                "lastEventSeq": rec.cursor.last_event_seq,
                            }),
                        });
                    }
                }
                BackgroundPullOutcome::FastForwarded {
                    transfer,
                    event_seq,
                    ..
                } => {
                    advance_event_seq(&mut rec.cursor.last_event_seq, event_seq);
                    let has_conflict = transfer.superpositions > 0 || transfer.conflicts > 0;
                    rec.cursor.remote_frontier = Some(transfer.frontier.clone());
                    rec.cursor.last_synced_frontier = Some(transfer.frontier.clone());
                    rec.cursor.last_synced_at_unix = Some(now);
                    rec.cursor.freshness_state = RemoteFreshnessState::Unverified;
                    rec.cursor.up_to_date_confirmed = !has_conflict;
                    rec.cursor.drift_detected = false;
                    rec.cursor.conflict_detected = has_conflict;
                    rec.cursor.local_ahead_entries = 0;
                    rec.state = if has_conflict {
                        BackgroundSyncState::Conflict
                    } else {
                        BackgroundSyncState::Active
                    };
                    let (updated_count, preserved_count) =
                        updated_working_files.map_or((0usize, 0usize), |(u, p)| (u.len(), p.len()));
                    notifications.push(BackgroundSyncEventNotification {
                        store: store.clone(),
                        event_type: event_types::SYNC_UPDATED.to_owned(),
                        category: SemanticEventCategory::Sync,
                        frontier: transfer.frontier.clone(),
                        merkle_root: local_merkle.map(str::to_owned),
                        payload: json!({
                            "remote": rec.remote_name,
                            "frontier": transfer.frontier,
                            "newEntries": transfer.new_entries,
                            "superpositions": transfer.superpositions,
                            "conflicts": transfer.conflicts,
                            "workingFilesUpdated": rec.policy.update_working_files,
                            "updatedFileCount": updated_count,
                            "preservedFileCount": preserved_count,
                            "lastEventSeq": rec.cursor.last_event_seq,
                        }),
                    });
                    if has_conflict {
                        notifications.push(BackgroundSyncEventNotification {
                            store: store.clone(),
                            event_type: event_types::SYNC_CONFLICT.to_owned(),
                            category: SemanticEventCategory::Sync,
                            frontier: transfer.frontier,
                            merkle_root: local_merkle.map(str::to_owned),
                            payload: json!({
                                "remote": rec.remote_name,
                                "kind": "remote_superposition",
                                "superpositions": transfer.superpositions,
                                "conflicts": transfer.conflicts,
                                "localEditsPreserved": true,
                                "lastEventSeq": rec.cursor.last_event_seq,
                            }),
                        });
                    }
                }
                BackgroundPullOutcome::Diverged {
                    local_frontier: lf,
                    remote_frontier,
                    local_ahead_entries,
                    remote_ahead_entries,
                    event_seq,
                    ..
                } => {
                    advance_event_seq(&mut rec.cursor.last_event_seq, event_seq);
                    rec.cursor.remote_frontier = Some(remote_frontier.clone());
                    rec.cursor.freshness_state = RemoteFreshnessState::Diverged;
                    rec.cursor.up_to_date_confirmed = false;
                    rec.cursor.drift_detected = true;
                    rec.cursor.conflict_detected = true;
                    rec.cursor.local_ahead_entries = local_ahead_entries;
                    rec.state = BackgroundSyncState::Conflict;
                    if prev_state != BackgroundSyncState::Conflict
                        || prev_remote_frontier.as_deref() != Some(remote_frontier.as_str())
                    {
                        notifications.push(BackgroundSyncEventNotification {
                            store: store.clone(),
                            event_type: event_types::SYNC_DRIFT.to_owned(),
                            category: SemanticEventCategory::Sync,
                            frontier: lf.clone(),
                            merkle_root: local_merkle.map(str::to_owned),
                            payload: json!({
                                "remote": rec.remote_name,
                                "state": "diverged",
                                "localFrontier": lf,
                                "remoteFrontier": remote_frontier,
                                "localAheadEntries": local_ahead_entries,
                                "remoteAheadEntries": remote_ahead_entries,
                                "localEditsPreserved": true,
                                "lastEventSeq": rec.cursor.last_event_seq,
                            }),
                        });
                        notifications.push(BackgroundSyncEventNotification {
                            store: store.clone(),
                            event_type: event_types::SYNC_CONFLICT.to_owned(),
                            category: SemanticEventCategory::Sync,
                            frontier: lf.clone(),
                            merkle_root: local_merkle.map(str::to_owned),
                            payload: json!({
                                "remote": rec.remote_name,
                                "kind": "diverged_history",
                                "localFrontier": lf,
                                "remoteFrontier": remote_frontier,
                                "localAheadEntries": local_ahead_entries,
                                "remoteAheadEntries": remote_ahead_entries,
                                "localEditsPreserved": true,
                                "hostedIntegrationDeferredToKetKeep": true,
                                "lastEventSeq": rec.cursor.last_event_seq,
                            }),
                        });
                    }
                }
            }

            if prev_state != rec.state
                && matches!(
                    prev_state,
                    BackgroundSyncState::Retrying
                        | BackgroundSyncState::BackoffExhausted
                        | BackgroundSyncState::PausedOffline
                        | BackgroundSyncState::CredentialExpired
                        | BackgroundSyncState::EnrolledIdle
                )
            {
                notifications.push(BackgroundSyncEventNotification {
                    store: store.clone(),
                    event_type: event_types::SYNC_STATUS.to_owned(),
                    category: SemanticEventCategory::Sync,
                    frontier: local_frontier.to_owned(),
                    merkle_root: local_merkle.map(str::to_owned),
                    payload: json!({
                        "remote": rec.remote_name,
                        "state": rec.state,
                        "reason": "recovered",
                        "freshnessState": rec.cursor.freshness_state,
                        "upToDateConfirmed": rec.cursor.up_to_date_confirmed,
                        "lastEventSeq": rec.cursor.last_event_seq,
                        "remoteFrontier": rec.cursor.remote_frontier,
                    }),
                });
            }

            let _ = persist_background_sync_state(&self.state_dir, &guard);
        }

        for ev in notifications {
            self.emit_notification(ev);
        }
    }

    fn listen_sse_slice(
        &self,
        key: &str,
        rec: &BackgroundSyncEnrollmentRecord,
        stop_flag: &AtomicBool,
    ) -> bool {
        if stop_flag.load(Ordering::SeqCst)
            || self.shutdown.load(Ordering::SeqCst)
            || self.is_offline()
        {
            return false;
        }
        let now = self.clock.now_unix_secs();
        let (auth, auth_fp) = match self.resolve_auth_for_record(rec, now) {
            BackgroundSyncAuthResolution::None => (None, None),
            BackgroundSyncAuthResolution::Valid {
                auth,
                expires_at_unix,
                ..
            } => {
                if expires_at_unix.is_some_and(|exp| now >= exp) {
                    self.record_credential_expired(
                        key,
                        expires_at_unix,
                        "Remote credential expired before SSE subscribe",
                        None,
                    );
                    return false;
                }
                let fp = auth_fingerprint(&auth);
                (Some(*auth), Some(fp))
            }
            BackgroundSyncAuthResolution::Expired {
                expired_at_unix,
                reason,
            } => {
                self.record_credential_expired(key, expired_at_unix, &reason, None);
                return false;
            }
            BackgroundSyncAuthResolution::Revoked { reason } => {
                self.record_revoked(key, &reason);
                return false;
            }
            BackgroundSyncAuthResolution::Unavailable { reason } => {
                self.record_retryable_failure(key, &reason, "credential_unavailable", now);
                return false;
            }
        };

        let trimmed = rec.remote_url.trim().trim_end_matches('/');
        let base_url = trimmed.strip_suffix("/sync").unwrap_or(trimmed);
        let endpoint = format!("{base_url}/events");
        if let Err(msg) = validate_remote_http_url(&endpoint, rec.policy.allow_insecure_http) {
            self.record_terminal_error(
                key,
                &BackgroundSyncPauseReason::TerminalError { message: msg },
            );
            return false;
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_idle_connections(0)
            .timeout_connect(Some(Duration::from_millis(rec.policy.connect_timeout_ms)))
            .timeout_recv_response(Some(Duration::from_millis(rec.policy.request_timeout_ms)))
            .timeout_recv_body(Some(Duration::from_millis(rec.policy.sse_read_timeout_ms)))
            .build()
            .into();

        let mut req = agent.get(&endpoint).header("Accept", "text/event-stream");
        if let Some(seq) = rec.cursor.last_event_seq {
            req = req.header("Last-Event-ID", &seq.to_string());
        }
        if let Some(ref auth) = auth {
            match auth.apply_headers("GET", &endpoint, &[], req) {
                Ok(signed) => req = signed,
                Err(msg) => {
                    self.record_retryable_failure(key, &msg, "auth_header_error", now);
                    return false;
                }
            }
        }

        let mut resp = match req.call() {
            Ok(r) => r,
            Err(err) => {
                self.record_retryable_failure(
                    key,
                    &format!("SSE connect {endpoint}: {err}"),
                    "sse_connect_error",
                    now,
                );
                return false;
            }
        };

        let status = resp.status().as_u16();
        if status != 200 {
            let body = resp
                .body_mut()
                .read_to_string()
                .unwrap_or_else(|_| String::new());
            let err = match status {
                401 => BackgroundRemoteError::Unauthorized {
                    revoked: body.to_ascii_lowercase().contains("revok"),
                    message: format!("SSE HTTP 401: {body}"),
                },
                403 => BackgroundRemoteError::Forbidden {
                    message: format!("SSE HTTP 403: {body}"),
                },
                404 | 410 => BackgroundRemoteError::NotFound {
                    message: format!("SSE HTTP {status}: {body}"),
                },
                300..=399 => BackgroundRemoteError::RedirectBlocked {
                    status,
                    message: format!("SSE HTTP {status} redirect blocked"),
                },
                429 | 500..=599 => BackgroundRemoteError::Retryable {
                    status: Some(status),
                    message: format!("SSE HTTP {status}: {body}"),
                },
                _ => BackgroundRemoteError::Integrity {
                    message: format!("SSE HTTP {status}: {body}"),
                },
            };
            self.handle_remote_error(key, &err, now, auth_fp.as_deref());
            return false;
        }
        if resp.body().mime_type() != Some("text/event-stream") {
            self.record_retryable_failure(
                key,
                "Remote /events did not return text/event-stream",
                "invalid_sse_content_type",
                now,
            );
            return false;
        }

        let mut reader = BufReader::new(resp.into_body().into_reader());
        let mut received_any_event = false;
        let mut pending_id: Option<u64> = None;
        let mut pending_event_name: Option<String> = None;
        let mut data_buf = String::new();

        loop {
            if stop_flag.load(Ordering::SeqCst)
                || self.shutdown.load(Ordering::SeqCst)
                || self.is_offline()
            {
                return false;
            }
            let mut line = String::new();
            match (&mut reader).take(MAX_SSE_LINE_BYTES).read_line(&mut line) {
                Ok(0) => {
                    if !data_buf.is_empty() {
                        received_any_event = true;
                        let trigger = self.process_sse_event_json(
                            key,
                            pending_id,
                            pending_event_name.as_deref(),
                            &data_buf,
                        );
                        if trigger {
                            return true;
                        }
                    }
                    if !received_any_event {
                        self.record_retryable_failure(
                            key,
                            "Remote SSE stream closed immediately with zero events",
                            "sse_empty_eof",
                            self.clock.now_unix_secs(),
                        );
                    }
                    return false;
                }
                Ok(len) if (len as u64) >= MAX_SSE_LINE_BYTES => {
                    self.record_retryable_failure(
                        key,
                        "Remote SSE line exceeded safety bound",
                        "sse_oversized_frame",
                        self.clock.now_unix_secs(),
                    );
                    return false;
                }
                Ok(_) => {
                    let trimmed_line = line.trim_end_matches(['\r', '\n']);
                    if trimmed_line.is_empty() {
                        if !data_buf.is_empty() {
                            received_any_event = true;
                            let trigger = self.process_sse_event_json(
                                key,
                                pending_id,
                                pending_event_name.as_deref(),
                                &data_buf,
                            );
                            pending_id = None;
                            pending_event_name = None;
                            data_buf.clear();
                            if trigger {
                                return true;
                            }
                        }
                    } else if let Some(rest) = trimmed_line.strip_prefix("id:") {
                        pending_id = rest.trim().parse::<u64>().ok();
                    } else if let Some(rest) = trimmed_line.strip_prefix("event:") {
                        pending_event_name = Some(rest.trim().to_owned());
                    } else if let Some(rest) = trimmed_line.strip_prefix("data:") {
                        if !data_buf.is_empty() {
                            data_buf.push('\n');
                        }
                        data_buf.push_str(rest.trim_start());
                    }
                }
                Err(io_err)
                    if matches!(io_err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    return false;
                }
                Err(io_err) => {
                    self.record_retryable_failure(
                        key,
                        &format!("SSE read error: {io_err}"),
                        "sse_read_error",
                        self.clock.now_unix_secs(),
                    );
                    return false;
                }
            }
        }
    }

    fn process_sse_event_json(
        &self,
        key: &str,
        sse_id: Option<u64>,
        sse_event_name: Option<&str>,
        raw_json: &str,
    ) -> bool {
        let Ok(event) = serde_json::from_str::<Value>(raw_json) else {
            return false;
        };
        let now = self.clock.now_unix_secs();
        let event_type = event
            .get("type")
            .and_then(Value::as_str)
            .or(sse_event_name)
            .unwrap_or_default();
        let payload = event.get("payload").unwrap_or(&Value::Null);
        let event_seq = event.get("seq").and_then(Value::as_u64).or(sse_id);
        let frontier_hint = payload
            .get("frontier")
            .and_then(Value::as_str)
            .or_else(|| payload.get("frontierId").and_then(Value::as_str))
            .map(str::to_owned);

        let mut notification: Option<BackgroundSyncEventNotification> = None;
        let mut should_reconcile = false;

        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return false;
            };
            rec.cursor.last_event_at_unix = Some(now);
            rec.cursor.consecutive_failures = 0;

            if event_type == event_types::STREAM_CONNECTED {
                let latest = payload
                    .get("latestSeq")
                    .and_then(Value::as_u64)
                    .or(event_seq);
                advance_event_seq(&mut rec.cursor.last_event_seq, latest);
                if let Some(ref f) = frontier_hint {
                    if rec.cursor.remote_frontier.as_deref() != Some(f.as_str()) {
                        rec.cursor.remote_frontier = Some(f.clone());
                        if rec.cursor.last_synced_frontier.as_deref() != Some(f.as_str()) {
                            should_reconcile = true;
                        }
                    }
                }
            } else if event_type == event_types::STREAM_RESET {
                let latest = payload
                    .get("latestSeq")
                    .and_then(Value::as_u64)
                    .or(event_seq);
                if let Some(seq) = latest {
                    rec.cursor.last_event_seq = Some(seq);
                }
                should_reconcile = true;
                notification = Some(BackgroundSyncEventNotification {
                    store: identity_from_record(rec),
                    event_type: event_types::SYNC_STATUS.to_owned(),
                    category: SemanticEventCategory::Sync,
                    frontier: rec
                        .cursor
                        .last_synced_frontier
                        .clone()
                        .unwrap_or_else(|| "F0".to_owned()),
                    merkle_root: None,
                    payload: json!({
                        "remote": rec.remote_name,
                        "state": rec.state,
                        "reason": "remote_stream_reset",
                        "lastEventSeq": rec.cursor.last_event_seq,
                    }),
                });
            } else {
                advance_event_seq(&mut rec.cursor.last_event_seq, event_seq);
                if let Some(ref f) = frontier_hint {
                    rec.cursor.remote_frontier = Some(f.clone());
                    should_reconcile = true;
                }
                if event_type == event_types::FRONTIER_ADVANCED
                    || event_type.starts_with("crl.")
                    || event_type.starts_with("security.")
                {
                    should_reconcile = true;
                } else if event_type.starts_with("superposition.")
                    || event_type == event_types::SUPERPOSITION_ESCALATED
                {
                    rec.cursor.conflict_detected = true;
                    rec.state = BackgroundSyncState::Conflict;
                    notification = Some(BackgroundSyncEventNotification {
                        store: identity_from_record(rec),
                        event_type: event_types::SYNC_CONFLICT.to_owned(),
                        category: SemanticEventCategory::Sync,
                        frontier: rec
                            .cursor
                            .remote_frontier
                            .clone()
                            .unwrap_or_else(|| "F0".to_owned()),
                        merkle_root: None,
                        payload: json!({
                            "remote": rec.remote_name,
                            "kind": "remote_superposition_event",
                            "remoteEventType": event_type,
                            "lastEventSeq": rec.cursor.last_event_seq,
                        }),
                    });
                } else if event_type.starts_with("proposal.") {
                    notification = Some(BackgroundSyncEventNotification {
                        store: identity_from_record(rec),
                        event_type: event_types::SYNC_UPDATED.to_owned(),
                        category: SemanticEventCategory::Sync,
                        frontier: rec
                            .cursor
                            .remote_frontier
                            .clone()
                            .unwrap_or_else(|| "F0".to_owned()),
                        merkle_root: None,
                        payload: json!({
                            "remote": rec.remote_name,
                            "kind": "remote_proposal_event",
                            "remoteEventType": event_type,
                            "hostedIntegrationDeferredToKetKeep": true,
                            "lastEventSeq": rec.cursor.last_event_seq,
                        }),
                    });
                }
            }
            let _ = persist_background_sync_state(&self.state_dir, &guard);
        }

        if let Some(ev) = notification {
            self.emit_notification(ev);
        }
        should_reconcile
    }

    fn drain_pending_submissions(&self, key: &str) {
        if self.is_offline() || self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let pending_ids: Vec<String> = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get(key) else {
                return;
            };
            if !rec.enabled
                || matches!(
                    rec.state,
                    BackgroundSyncState::Disabled
                        | BackgroundSyncState::Revoked
                        | BackgroundSyncState::PausedOffline
                        | BackgroundSyncState::CredentialExpired
                )
            {
                return;
            }
            let active = self
                .active_in_flight_submissions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rec.submissions
                .values()
                .filter(|s| {
                    (rec.policy.auto_publish || s.explicitly_requested)
                        && matches!(
                            s.delivery,
                            SubmissionDeliveryStatus::Pending | SubmissionDeliveryStatus::InFlight
                        )
                        && s.pending_bundle.is_some()
                        && !active.contains(&s.submission_id)
                })
                .map(|s| s.submission_id.clone())
                .collect()
        };
        for sid in pending_ids {
            if self.is_offline() || self.shutdown.load(Ordering::SeqCst) {
                break;
            }
            if let Err(err) = self.deliver_submission(key, &sid) {
                self.record_retryable_failure(
                    key,
                    &err.to_string(),
                    "persistence_error",
                    self.clock.now_unix_secs(),
                );
                break;
            }
        }
    }

    fn deliver_submission(&self, key: &str, submission_id: &str) -> WorkspaceResult<Option<Value>> {
        let Some(_active_guard) =
            ActiveSubmissionGuard::try_acquire(&self.active_in_flight_submissions, submission_id)
        else {
            return Ok(None);
        };
        if self.is_offline() {
            self.mark_paused_offline(key);
            return Ok(None);
        }
        if self.shutdown.load(Ordering::SeqCst) {
            return Ok(None);
        }

        let rec = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get(key) else {
                return Ok(None);
            };
            if !rec.enabled
                || matches!(
                    rec.state,
                    BackgroundSyncState::Disabled | BackgroundSyncState::Revoked
                )
            {
                return Ok(None);
            }
            rec.clone()
        };

        let now = self.clock.now_unix_secs();
        let (auth, resolved_actor, resolved_cert, auth_fp) =
            match self.resolve_auth_for_record(&rec, now) {
                BackgroundSyncAuthResolution::None => (None, None, None, None),
                BackgroundSyncAuthResolution::Valid {
                    auth,
                    actor_id,
                    cert_id,
                    expires_at_unix,
                } => {
                    if expires_at_unix.is_some_and(|exp| now >= exp) {
                        self.record_credential_expired(
                            key,
                            expires_at_unix,
                            "Remote credential expired before proposal submission",
                            None,
                        );
                        return Ok(None);
                    }
                    let fp = auth_fingerprint(&auth);
                    (Some(*auth), actor_id, cert_id, Some(fp))
                }
                BackgroundSyncAuthResolution::Expired {
                    expired_at_unix,
                    reason,
                } => {
                    self.record_credential_expired(key, expired_at_unix, &reason, None);
                    return Ok(None);
                }
                BackgroundSyncAuthResolution::Revoked { reason } => {
                    self.record_revoked(key, &reason);
                    return Ok(None);
                }
                BackgroundSyncAuthResolution::Unavailable { reason } => {
                    self.record_retryable_failure(key, &reason, "credential_unavailable", now);
                    return Ok(None);
                }
            };

        if let Err(pause_reason) = self.preflight_workspace_authority(
            &rec,
            resolved_actor.as_deref(),
            resolved_cert.as_deref(),
        ) {
            match pause_reason {
                BackgroundSyncPauseReason::Revoked { message } => {
                    self.record_revoked(key, &message);
                }
                BackgroundSyncPauseReason::RemoteRemoved => {
                    let store = identity_from_record(&rec);
                    let _ = self.disable(
                        &store,
                        &rec.remote_name,
                        false,
                        Some(BackgroundSyncPauseReason::RemoteRemoved),
                    );
                }
                other => {
                    self.record_terminal_error(key, &other);
                }
            }
            return Ok(None);
        }

        if self.is_offline() {
            self.mark_paused_offline(key);
            return Ok(None);
        }
        if self.shutdown.load(Ordering::SeqCst) {
            return Ok(None);
        }

        let dispatch = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(enrollment) = guard.enrollments.get_mut(key) else {
                return Ok(None);
            };
            if !enrollment.enabled
                || matches!(
                    enrollment.state,
                    BackgroundSyncState::Disabled
                        | BackgroundSyncState::Revoked
                        | BackgroundSyncState::PausedOffline
                )
            {
                return Ok(None);
            }
            let workspace_id = enrollment.workspace_id.clone();
            let current_remote_url = enrollment.remote_url.clone();
            let enrolled_actor = enrollment.enrolled_by_actor_id.clone();
            let allow_insecure_http = enrollment.policy.allow_insecure_http;
            let connect_timeout_ms = enrollment.policy.connect_timeout_ms;
            let request_timeout_ms = enrollment.policy.request_timeout_ms;
            let remote_name = enrollment.remote_name.clone();
            let last_synced_frontier = enrollment.cursor.last_synced_frontier.clone();
            let store = identity_from_record(enrollment);

            let Some(sub) = enrollment.submissions.get_mut(submission_id) else {
                return Ok(None);
            };
            if !matches!(
                sub.delivery,
                SubmissionDeliveryStatus::Pending | SubmissionDeliveryStatus::InFlight
            ) {
                return Ok(None);
            }
            let Some(bundle) = sub.pending_bundle.clone() else {
                sub.delivery = SubmissionDeliveryStatus::Rejected {
                    reason: "Retry blocked: durable submission payload missing".to_owned(),
                };
                let _ = persist_background_sync_state(&self.state_dir, &guard);
                return Ok(None);
            };

            let effective_actor = resolved_actor.as_deref().unwrap_or(enrolled_actor.as_str());
            let actual_bundle_digest = hex::encode(Sha256::digest(bundle.as_bytes()));
            let expected_id = compute_submission_id(
                &workspace_id,
                &sub.actor_id,
                &sub.remote_url,
                &sub.target_track,
                &sub.bundle_digest_sha256,
            );
            let actor_matches = !sub.actor_id.is_empty()
                && sub.actor_id == effective_actor
                && (resolved_actor.is_none()
                    || resolved_actor.as_deref() == Some(sub.actor_id.as_str()));
            let verified = auth.as_ref().is_some_and(|credential| {
                has_certificate_identity(credential, resolved_actor.as_deref())
            });
            let credential_binding_matches = if sub.bound_has_verified_actor {
                verified && resolved_actor.as_deref() == Some(sub.actor_id.as_str())
            } else if sub.bound_auth_fingerprint.is_some() {
                auth_fp == sub.bound_auth_fingerprint
            } else if sub.attempts > 0 || matches!(sub.delivery, SubmissionDeliveryStatus::InFlight)
            {
                resolved_actor.is_none() && auth_fp.is_none()
            } else {
                true
            };
            let destination_matches =
                !sub.remote_url.is_empty() && sub.remote_url == current_remote_url;
            let bundle_matches = actual_bundle_digest == sub.bundle_digest_sha256;
            let target_matches = !sub.target_track.trim().is_empty();
            let id_matches = expected_id == sub.submission_id;

            if !(actor_matches
                && credential_binding_matches
                && destination_matches
                && bundle_matches
                && target_matches
                && id_matches)
            {
                sub.delivery = SubmissionDeliveryStatus::Rejected {
                    reason: "Retry blocked: submission actor, credential, destination, target, or bundle binding changed".to_owned(),
                };
                sub.pending_bundle = None;
                let _ = persist_background_sync_state(&self.state_dir, &guard);
                return Ok(None);
            }

            let prev_delivery = sub.delivery.clone();
            let prev_attempts = sub.attempts;
            let prev_last_attempt = sub.last_attempt_unix;
            let prev_bound_verified = sub.bound_has_verified_actor;
            let prev_bound_fp = sub.bound_auth_fingerprint.clone();
            if sub.attempts == 0 && !matches!(sub.delivery, SubmissionDeliveryStatus::InFlight) {
                if verified {
                    sub.bound_has_verified_actor = true;
                    sub.bound_auth_fingerprint = None;
                } else if sub.bound_auth_fingerprint.is_none() {
                    sub.bound_auth_fingerprint.clone_from(&auth_fp);
                }
            }
            sub.delivery = SubmissionDeliveryStatus::InFlight;
            sub.attempts = sub.attempts.saturating_add(1);
            sub.last_attempt_unix = Some(now);
            let target_track = sub.target_track.clone();
            let bound_remote_url = sub.remote_url.clone();

            if let Err(err) = persist_background_sync_state(&self.state_dir, &guard) {
                if let Some(sub) = guard
                    .enrollments
                    .get_mut(key)
                    .and_then(|e| e.submissions.get_mut(submission_id))
                {
                    sub.delivery = prev_delivery;
                    sub.attempts = prev_attempts;
                    sub.last_attempt_unix = prev_last_attempt;
                    sub.bound_has_verified_actor = prev_bound_verified;
                    sub.bound_auth_fingerprint = prev_bound_fp;
                }
                return Err(err);
            }
            (
                bound_remote_url,
                target_track,
                bundle,
                allow_insecure_http,
                connect_timeout_ms,
                request_timeout_ms,
                store,
                remote_name,
                last_synced_frontier,
            )
        };

        let (
            bound_remote_url,
            target_track,
            bundle,
            allow_insecure_http,
            connect_timeout_ms,
            request_timeout_ms,
            store,
            remote_name,
            last_synced_frontier,
        ) = dispatch;

        let still_allowed = !self.is_offline()
            && !self.shutdown.load(Ordering::SeqCst)
            && self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .enrollments
                .get(key)
                .is_some_and(|e| {
                    e.enabled
                        && !matches!(
                            e.state,
                            BackgroundSyncState::Disabled
                                | BackgroundSyncState::Revoked
                                | BackgroundSyncState::PausedOffline
                        )
                        && e.remote_url == bound_remote_url
                });
        if !still_allowed {
            return Ok(None);
        }

        let submit_res = submit_proposal_classified(
            &bound_remote_url,
            auth.as_ref(),
            &target_track,
            &bundle,
            allow_insecure_http,
            Duration::from_millis(connect_timeout_ms),
            Duration::from_millis(request_timeout_ms),
        );

        match submit_res {
            Ok(resp) => {
                let slug = resp
                    .get("slug")
                    .or_else(|| resp.get("proposalSlug"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(enrollment) = guard.enrollments.get_mut(key) {
                        if let Some(sub) = enrollment.submissions.get_mut(submission_id) {
                            sub.delivery = SubmissionDeliveryStatus::Submitted {
                                remote_proposal_slug: slug.clone(),
                                submitted_at_unix: now,
                            };
                            sub.pending_bundle = None;
                        }
                        let still_retrying = enrollment.submissions.values().any(|s| {
                            (enrollment.policy.auto_publish || s.explicitly_requested)
                                && s.attempts > 0
                                && matches!(
                                    s.delivery,
                                    SubmissionDeliveryStatus::Pending
                                        | SubmissionDeliveryStatus::InFlight
                                )
                                && s.pending_bundle.is_some()
                        });
                        if !still_retrying {
                            enrollment.cursor.consecutive_failures = 0;
                            enrollment.cursor.next_retry_at_unix = None;
                            enrollment.cursor.last_backoff_ms = None;
                            enrollment.cursor.last_error = None;
                            enrollment.cursor.last_error_kind = None;
                            if enrollment.state == BackgroundSyncState::Retrying {
                                enrollment.state = BackgroundSyncState::Active;
                                enrollment.paused_reason = None;
                            }
                        }
                        let _ = persist_background_sync_state(&self.state_dir, &guard);
                    }
                }
                self.emit_notification(BackgroundSyncEventNotification {
                    store,
                    event_type: event_types::SYNC_UPDATED.to_owned(),
                    category: SemanticEventCategory::Sync,
                    frontier: last_synced_frontier.unwrap_or_else(|| "F0".to_owned()),
                    merkle_root: None,
                    payload: json!({
                        "remote": remote_name,
                        "kind": "proposal_submitted",
                        "submissionId": submission_id,
                        "targetTrack": target_track,
                        "remoteProposalSlug": slug,
                        "hostedIntegrationDeferredToKetKeep": true,
                    }),
                });
                Ok(Some(resp))
            }
            Err(err) => {
                let safe_msg = redact_service_log_text(err.message(), Some(&self.state_dir));
                {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(sub) = guard
                        .enrollments
                        .get_mut(key)
                        .and_then(|e| e.submissions.get_mut(submission_id))
                    {
                        match err {
                            BackgroundRemoteError::Retryable { .. } => {
                                sub.delivery = SubmissionDeliveryStatus::InFlight;
                            }
                            BackgroundRemoteError::Unauthorized { revoked: false, .. } => {
                                sub.delivery = SubmissionDeliveryStatus::Pending;
                            }
                            _ => {
                                sub.delivery =
                                    SubmissionDeliveryStatus::Rejected { reason: safe_msg };
                                sub.pending_bundle = None;
                            }
                        }
                        let _ = persist_background_sync_state(&self.state_dir, &guard);
                    }
                }
                self.handle_remote_error(key, &err, now, auth_fp.as_deref());
                Ok(None)
            }
        }
    }

    fn handle_remote_error(
        &self,
        key: &str,
        err: &BackgroundRemoteError,
        now: u64,
        auth_fingerprint: Option<&str>,
    ) {
        let safe_msg = redact_service_log_text(err.message(), Some(&self.state_dir));
        match err {
            BackgroundRemoteError::Unauthorized { revoked: true, .. }
            | BackgroundRemoteError::Forbidden { .. } => {
                self.record_revoked(key, &safe_msg);
            }
            BackgroundRemoteError::Unauthorized { revoked: false, .. } => {
                self.record_credential_expired(key, None, &safe_msg, auth_fingerprint);
            }
            BackgroundRemoteError::Retryable { .. } => {
                self.record_retryable_failure(key, &safe_msg, err.kind(), now);
            }
            BackgroundRemoteError::NotFound { .. }
            | BackgroundRemoteError::RedirectBlocked { .. }
            | BackgroundRemoteError::Integrity { .. } => {
                self.record_terminal_error(
                    key,
                    &BackgroundSyncPauseReason::TerminalError { message: safe_msg },
                );
            }
        }
    }

    fn record_credential_expired(
        &self,
        key: &str,
        expired_at_unix: Option<u64>,
        message: &str,
        rejected_fingerprint: Option<&str>,
    ) {
        if let Some(fp) = rejected_fingerprint {
            self.rejected_credential_fingerprints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.to_owned(), fp.to_owned());
        }
        let safe_msg = redact_service_log_text(message, Some(&self.state_dir));
        let reason = BackgroundSyncPauseReason::CredentialExpired {
            expired_at_unix,
            message: safe_msg.clone(),
        };
        let notify = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return;
            };
            let changed = rec.state != BackgroundSyncState::CredentialExpired;
            rec.state = BackgroundSyncState::CredentialExpired;
            rec.paused_reason = Some(reason.clone());
            rec.cursor.up_to_date_confirmed = false;
            rec.cursor.next_retry_at_unix = None;
            rec.cursor.last_error = Some(safe_msg);
            rec.cursor.last_error_kind = Some("credential_expired".to_owned());
            let info = (
                identity_from_record(rec),
                rec.remote_name.clone(),
                rec.cursor.last_event_seq,
                rec.cursor.remote_frontier.clone(),
                changed,
            );
            let _ = persist_background_sync_state(&self.state_dir, &guard);
            info
        };
        if notify.4 {
            self.emit_status_event(
                &notify.0,
                &notify.1,
                BackgroundSyncState::CredentialExpired,
                Some(&reason),
                notify.2,
                notify.3.as_deref(),
                Some("credential_expired"),
            );
        }
    }

    fn record_revoked(&self, key: &str, message: &str) {
        let safe_msg = redact_service_log_text(message, Some(&self.state_dir));
        let reason = BackgroundSyncPauseReason::Revoked {
            message: safe_msg.clone(),
        };
        let notify = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return;
            };
            let changed = rec.state != BackgroundSyncState::Revoked;
            rec.state = BackgroundSyncState::Revoked;
            rec.paused_reason = Some(reason.clone());
            rec.cursor.up_to_date_confirmed = false;
            rec.cursor.next_retry_at_unix = None;
            rec.cursor.last_error = Some(safe_msg);
            rec.cursor.last_error_kind = Some("revoked".to_owned());
            let info = (
                identity_from_record(rec),
                rec.remote_name.clone(),
                rec.cursor.last_event_seq,
                rec.cursor.remote_frontier.clone(),
                changed,
            );
            let _ = persist_background_sync_state(&self.state_dir, &guard);
            info
        };
        if notify.4 {
            self.emit_status_event(
                &notify.0,
                &notify.1,
                BackgroundSyncState::Revoked,
                Some(&reason),
                notify.2,
                notify.3.as_deref(),
                Some("revoked"),
            );
        }
    }

    fn record_retryable_failure(&self, key: &str, message: &str, err_kind: &str, now: u64) {
        let safe_msg = redact_service_log_text(message, Some(&self.state_dir));
        let notify = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return;
            };
            let prev_state = rec.state;
            rec.cursor.consecutive_failures = rec.cursor.consecutive_failures.saturating_add(1);
            rec.cursor.total_retries = rec.cursor.total_retries.saturating_add(1);
            rec.cursor.up_to_date_confirmed = false;
            rec.cursor.last_error = Some(safe_msg.clone());
            rec.cursor.last_error_kind = Some(err_kind.to_owned());

            if rec.cursor.consecutive_failures >= rec.policy.max_consecutive_retries {
                let reason = BackgroundSyncPauseReason::RetryBudgetExhausted {
                    attempts: rec.cursor.consecutive_failures,
                    last_error: safe_msg,
                };
                rec.state = BackgroundSyncState::BackoffExhausted;
                rec.paused_reason = Some(reason.clone());
                rec.cursor.next_retry_at_unix = None;
                let info = (
                    identity_from_record(rec),
                    rec.remote_name.clone(),
                    rec.state,
                    Some(reason),
                    rec.cursor.last_event_seq,
                    rec.cursor.remote_frontier.clone(),
                    prev_state != rec.state,
                );
                let _ = persist_background_sync_state(&self.state_dir, &guard);
                info
            } else {
                let backoff_ms = rec
                    .policy
                    .backoff_ms_for_attempt(rec.cursor.consecutive_failures);
                self.next_retry_monotonic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(
                        key.to_owned(),
                        self.clock
                            .now_monotonic()
                            .saturating_add(Duration::from_millis(backoff_ms)),
                    );
                rec.state = BackgroundSyncState::Retrying;
                rec.paused_reason = None;
                rec.cursor.last_backoff_ms = Some(backoff_ms);
                rec.cursor.next_retry_at_unix = Some(now.saturating_add(backoff_ms.div_ceil(1000)));
                let info = (
                    identity_from_record(rec),
                    rec.remote_name.clone(),
                    rec.state,
                    None,
                    rec.cursor.last_event_seq,
                    rec.cursor.remote_frontier.clone(),
                    prev_state != rec.state,
                );
                let _ = persist_background_sync_state(&self.state_dir, &guard);
                info
            }
        };
        if notify.6 {
            self.emit_status_event(
                &notify.0,
                &notify.1,
                notify.2,
                notify.3.as_ref(),
                notify.4,
                notify.5.as_deref(),
                Some(err_kind),
            );
        }
    }

    fn record_terminal_error(&self, key: &str, reason: &BackgroundSyncPauseReason) {
        let notify = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.enrollments.get_mut(key) else {
                return;
            };
            let prev_state = rec.state;
            rec.state = BackgroundSyncState::BackoffExhausted;
            rec.paused_reason = Some(reason.clone());
            rec.cursor.up_to_date_confirmed = false;
            rec.cursor.next_retry_at_unix = None;
            if let BackgroundSyncPauseReason::TerminalError { ref message } = reason {
                rec.cursor.last_error = Some(message.clone());
            }
            rec.cursor.last_error_kind = Some("terminal_error".to_owned());
            let info = (
                identity_from_record(rec),
                rec.remote_name.clone(),
                rec.cursor.last_event_seq,
                rec.cursor.remote_frontier.clone(),
                prev_state != rec.state,
            );
            let _ = persist_background_sync_state(&self.state_dir, &guard);
            info
        };
        if notify.4 {
            self.emit_status_event(
                &notify.0,
                &notify.1,
                BackgroundSyncState::BackoffExhausted,
                Some(reason),
                notify.2,
                notify.3.as_deref(),
                Some("terminal_error"),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_status_event(
        &self,
        store: &CanonicalStoreIdentity,
        remote: &str,
        state: BackgroundSyncState,
        paused_reason: Option<&BackgroundSyncPauseReason>,
        last_event_seq: Option<u64>,
        remote_frontier: Option<&str>,
        reason_label: Option<&str>,
    ) {
        self.emit_notification(BackgroundSyncEventNotification {
            store: store.clone(),
            event_type: event_types::SYNC_STATUS.to_owned(),
            category: SemanticEventCategory::Sync,
            frontier: remote_frontier.unwrap_or("F0").to_owned(),
            merkle_root: None,
            payload: json!({
                "remote": remote,
                "state": state,
                "pausedReason": paused_reason,
                "reason": reason_label,
                "lastEventSeq": last_event_seq,
                "remoteFrontier": remote_frontier,
            }),
        });
    }

    fn emit_notification(&self, notification: BackgroundSyncEventNotification) {
        let sink = self
            .event_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = sink {
            cb(notification);
        }
    }
}

impl Drop for BackgroundSyncManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ActiveSubmissionGuard {
    active: Arc<Mutex<HashSet<String>>>,
    submission_id: String,
}

impl ActiveSubmissionGuard {
    fn try_acquire(active: &Arc<Mutex<HashSet<String>>>, submission_id: &str) -> Option<Self> {
        let mut guard = active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.insert(submission_id.to_owned()) {
            Some(Self {
                active: Arc::clone(active),
                submission_id: submission_id.to_owned(),
            })
        } else {
            None
        }
    }
}

impl Drop for ActiveSubmissionGuard {
    fn drop(&mut self) {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.submission_id);
    }
}

fn has_certificate_identity(auth: &RemoteAuth, actor: Option<&str>) -> bool {
    auth.bearer_token.is_none()
        && auth
            .cert
            .as_ref()
            .is_some_and(|cert| Some(cert.actor_id.as_str()) == actor)
}

fn auth_fingerprint(auth: &RemoteAuth) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"ket-bg-auth-fp-v1:");
    if let Some(ref tok) = auth.bearer_token {
        input.extend_from_slice(tok.as_bytes());
    }
    input.push(0);
    if let Some(ref cert) = auth.cert {
        input.extend_from_slice(cert.cert_id.as_bytes());
        input.push(0);
        if let Some(ref sig) = cert.issuer_signature {
            input.extend_from_slice(sig.as_bytes());
        }
    }
    hex::encode(fast_sha256(&input))
}

fn identity_from_record(rec: &BackgroundSyncEnrollmentRecord) -> CanonicalStoreIdentity {
    CanonicalStoreIdentity {
        workspace_id: rec.workspace_id.clone(),
        canonical_store_root: rec.store_root.clone(),
        store_fingerprint: rec.store_fingerprint.clone(),
    }
}

fn advance_event_seq(slot: &mut Option<u64>, incoming: Option<u64>) {
    if let Some(seq) = incoming {
        *slot = Some(slot.map_or(seq, |prev| prev.max(seq)));
    }
}

fn wait_interruptible(wake: &(Mutex<u64>, Condvar), last_gen: u64, timeout: Duration) -> u64 {
    let (lock, cv) = wake;
    let guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *guard != last_gen {
        return *guard;
    }
    let (next, _) = cv
        .wait_timeout(guard, timeout)
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *next
}

fn prune_old_submissions(submissions: &mut BTreeMap<String, DurableSubmissionRecord>) {
    while submissions.len() > MAX_SUBMISSION_HISTORY_PER_ENROLLMENT {
        let oldest = submissions
            .iter()
            .filter(|(_, r)| matches!(r.delivery, SubmissionDeliveryStatus::Rejected { .. }))
            .map(|(k, _)| k.clone())
            .next();
        let Some(k) = oldest else {
            break;
        };
        submissions.remove(&k);
    }
}

fn check_workspace_revocation(
    ws: &KetWorkspaceServer,
    enrolled_by_actor_id: &str,
    resolved_actor_id: Option<&str>,
    resolved_cert_id: Option<&str>,
) -> Option<String> {
    if ws.access.revoked_actors.contains_key(enrolled_by_actor_id) {
        return Some(format!(
            "Enrolling actor '{enrolled_by_actor_id}' is revoked in workspace"
        ));
    }
    if let Some(actor) = resolved_actor_id {
        if ws.access.revoked_actors.contains_key(actor) {
            return Some(format!(
                "Sync credential actor '{actor}' is revoked in workspace"
            ));
        }
    }
    if let Some(policy) = ws.policies.get(enrolled_by_actor_id) {
        if !policy.can_sync_remote {
            return Some(format!(
                "Enrolling actor '{enrolled_by_actor_id}' no longer holds canSyncRemote"
            ));
        }
    }
    for crl in &ws.signed_crls {
        for entry in &crl.entries {
            if entry.actor_id.as_deref() == Some(enrolled_by_actor_id) {
                return Some(format!(
                    "Enrolling actor '{enrolled_by_actor_id}' is revoked by signed CRL"
                ));
            }
            if let Some(actor) = resolved_actor_id {
                if entry.actor_id.as_deref() == Some(actor) {
                    return Some(format!(
                        "Sync credential actor '{actor}' is revoked by signed CRL"
                    ));
                }
            }
            if let Some(cert_id) = resolved_cert_id {
                if !entry.cert_id.is_empty() && entry.cert_id == cert_id {
                    return Some(format!(
                        "Sync certificate '{cert_id}' is revoked by signed CRL"
                    ));
                }
            }
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenFileJson {
    token: String,
    #[serde(default)]
    actor_id: Option<String>,
    #[serde(default)]
    expires_at_unix: Option<u64>,
    #[serde(default)]
    revoked: bool,
}

#[derive(Deserialize)]
struct SavedLoginIdentity {
    key: ActorKeyPair,
}

#[derive(Deserialize)]
struct SavedLoginSession {
    server: String,
    repo: String,
    cert: ShortLivedCert,
    crl: SignedCrl,
}

fn resolve_credential_source(
    source: &BackgroundSyncCredentialSource,
    remote_url: &str,
    now: u64,
) -> BackgroundSyncAuthResolution {
    match source {
        BackgroundSyncCredentialSource::None => BackgroundSyncAuthResolution::None,
        BackgroundSyncCredentialSource::EnvBearer { env_var } => match std::env::var(env_var) {
            Ok(token) if !token.trim().is_empty() => BackgroundSyncAuthResolution::Valid {
                auth: Box::new(RemoteAuth::bearer(token.trim().to_owned())),
                actor_id: None,
                cert_id: None,
                expires_at_unix: None,
            },
            _ => BackgroundSyncAuthResolution::Unavailable {
                reason: format!("Bearer token environment variable '{env_var}' is unset or empty"),
            },
        },
        BackgroundSyncCredentialSource::TokenFile { path } => {
            if let Err(err) = validate_private_credential_path("tokenFile", path) {
                return BackgroundSyncAuthResolution::Unavailable {
                    reason: err.into_message(),
                };
            }
            let Ok(raw) = fs::read_to_string(path) else {
                return BackgroundSyncAuthResolution::Unavailable {
                    reason: "Unable to read background sync token file".to_owned(),
                };
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return BackgroundSyncAuthResolution::Unavailable {
                    reason: "Background sync token file is empty".to_owned(),
                };
            }
            if trimmed.starts_with('{') {
                match serde_json::from_str::<TokenFileJson>(trimmed) {
                    Ok(parsed) => {
                        if parsed.revoked {
                            return BackgroundSyncAuthResolution::Revoked {
                                reason: "Token file marks credential as revoked".to_owned(),
                            };
                        }
                        if parsed.expires_at_unix.is_some_and(|exp| now >= exp) {
                            return BackgroundSyncAuthResolution::Expired {
                                expired_at_unix: parsed.expires_at_unix,
                                reason: "Bearer token in token file has expired".to_owned(),
                            };
                        }
                        if parsed.token.trim().is_empty() {
                            return BackgroundSyncAuthResolution::Unavailable {
                                reason: "Token field in token file is empty".to_owned(),
                            };
                        }
                        return BackgroundSyncAuthResolution::Valid {
                            auth: Box::new(RemoteAuth::bearer(parsed.token.trim().to_owned())),
                            actor_id: parsed.actor_id.filter(|a| !a.trim().is_empty()),
                            cert_id: None,
                            expires_at_unix: parsed.expires_at_unix,
                        };
                    }
                    Err(_) => {
                        return BackgroundSyncAuthResolution::Unavailable {
                            reason: "Malformed JSON in token file".to_owned(),
                        };
                    }
                }
            }
            BackgroundSyncAuthResolution::Valid {
                auth: Box::new(RemoteAuth::bearer(trimmed.to_owned())),
                actor_id: None,
                cert_id: None,
                expires_at_unix: None,
            }
        }
        BackgroundSyncCredentialSource::CertFiles {
            cert_path,
            subject_key_path,
            cert_chain_path,
        } => resolve_cert_files(cert_path, subject_key_path, cert_chain_path.as_deref(), now),
        BackgroundSyncCredentialSource::KetLoginSession { ket_home } => {
            resolve_ket_login_session(ket_home.as_deref(), remote_url, now)
        }
    }
}

fn resolve_cert_files(
    cert_path: &Path,
    subject_key_path: &Path,
    cert_chain_path: Option<&Path>,
    now: u64,
) -> BackgroundSyncAuthResolution {
    if let Err(err) = validate_absolute_non_symlink("certPath", cert_path) {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: err.into_message(),
        };
    }
    if let Err(err) = validate_private_credential_path("subjectKeyPath", subject_key_path) {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: err.into_message(),
        };
    }
    let Ok(cert_bytes) = fs::read(cert_path) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Unable to read background sync certificate file".to_owned(),
        };
    };
    let Ok(cert) = serde_json::from_slice::<ShortLivedCert>(&cert_bytes) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Invalid short-lived certificate JSON".to_owned(),
        };
    };
    if now >= cert.not_after {
        return BackgroundSyncAuthResolution::Expired {
            expired_at_unix: Some(cert.not_after),
            reason: format!(
                "Short-lived certificate '{}' expired at unix {}",
                cert.cert_id, cert.not_after
            ),
        };
    }
    if now < cert.not_before {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: format!(
                "Short-lived certificate '{}' is not valid until unix {}",
                cert.cert_id, cert.not_before
            ),
        };
    }
    let Ok(key_bytes) = fs::read(subject_key_path) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Unable to read background sync subject key file".to_owned(),
        };
    };
    let Ok(key) = serde_json::from_slice::<ActorKeyPair>(&key_bytes) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Invalid subject key JSON".to_owned(),
        };
    };
    if key.private_key_b64.is_none() || key.actor_id != cert.actor_id {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Subject key does not match certificate actor or lacks private key".to_owned(),
        };
    }
    let chain = match cert_chain_path {
        Some(path) => {
            if let Err(err) = validate_absolute_non_symlink("certChainPath", path) {
                return BackgroundSyncAuthResolution::Unavailable {
                    reason: err.into_message(),
                };
            }
            let Ok(bytes) = fs::read(path) else {
                return BackgroundSyncAuthResolution::Unavailable {
                    reason: "Unable to read background sync certificate chain file".to_owned(),
                };
            };
            let Ok(parsed) = serde_json::from_slice::<Vec<ShortLivedCert>>(&bytes) else {
                return BackgroundSyncAuthResolution::Unavailable {
                    reason: "Invalid certificate chain JSON".to_owned(),
                };
            };
            parsed
        }
        None => Vec::new(),
    };
    let actor_id = cert.actor_id.clone();
    let cert_id = cert.cert_id.clone();
    let expires_at = cert.not_after;
    BackgroundSyncAuthResolution::Valid {
        auth: Box::new(RemoteAuth::with_cert(cert, key).with_cert_chain(chain)),
        actor_id: Some(actor_id),
        cert_id: Some(cert_id),
        expires_at_unix: Some(expires_at),
    }
}

fn resolve_ket_login_session(
    ket_home_override: Option<&Path>,
    remote_url: &str,
    now: u64,
) -> BackgroundSyncAuthResolution {
    let Some((server, repo)) = remote_url.split_once("/v1/repos/") else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Remote URL does not target a hosted /v1/repos/ endpoint".to_owned(),
        };
    };
    let Some((_, host)) = server.split_once("://") else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Invalid server origin in remote URL".to_owned(),
        };
    };
    let home = ket_home_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("KET_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".ket")));
    let Some(home) = home.filter(|p| p.is_absolute()) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Unable to locate KET_HOME for ket login session".to_owned(),
        };
    };
    let dir_name = format!(
        "{}-{}",
        host.replace([':', '[', ']'], "_"),
        hex::encode(Sha256::digest(server.as_bytes()))
    );
    let session_dir = home.join("identities").join(dir_name);
    let session_path = session_dir.join("session.json");
    let identity_path = session_dir.join("identity.json");
    if !session_path.is_file() || !identity_path.is_file() {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "No saved ket login session for remote; run ket login or configure credentials"
                .to_owned(),
        };
    }
    if verify_private_file(&session_path).is_err() || verify_private_file(&identity_path).is_err() {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Saved ket login session files failed privacy check".to_owned(),
        };
    }
    let Ok(session_bytes) = fs::read(&session_path) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Unable to read ket login session.json".to_owned(),
        };
    };
    let Ok(session) = serde_json::from_slice::<SavedLoginSession>(&session_bytes) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Malformed ket login session.json".to_owned(),
        };
    };
    if session.server != server || session.repo != repo {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Saved ket login session targets a different repository".to_owned(),
        };
    }
    if session.crl.entries.iter().any(|entry| {
        (!entry.cert_id.is_empty() && entry.cert_id == session.cert.cert_id)
            || entry.actor_id.as_deref() == Some(session.cert.actor_id.as_str())
    }) {
        return BackgroundSyncAuthResolution::Revoked {
            reason: format!(
                "Saved login certificate '{}' is revoked by cached CRL",
                session.cert.cert_id
            ),
        };
    }
    if now >= session.cert.not_after {
        return BackgroundSyncAuthResolution::Expired {
            expired_at_unix: Some(session.cert.not_after),
            reason: format!(
                "Saved login certificate '{}' expired at unix {}",
                session.cert.cert_id, session.cert.not_after
            ),
        };
    }
    let Ok(id_bytes) = fs::read(&identity_path) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Unable to read ket login identity.json".to_owned(),
        };
    };
    let Ok(identity) = serde_json::from_slice::<SavedLoginIdentity>(&id_bytes) else {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Malformed ket login identity.json".to_owned(),
        };
    };
    if identity.key.private_key_b64.is_none() || identity.key.actor_id != session.cert.actor_id {
        return BackgroundSyncAuthResolution::Unavailable {
            reason: "Saved login identity key does not match session certificate".to_owned(),
        };
    }
    let actor_id = session.cert.actor_id.clone();
    let cert_id = session.cert.cert_id.clone();
    let expires_at = session.cert.not_after;
    BackgroundSyncAuthResolution::Valid {
        auth: Box::new(RemoteAuth::with_cert(session.cert, identity.key)),
        actor_id: Some(actor_id),
        cert_id: Some(cert_id),
        expires_at_unix: Some(expires_at),
    }
}
