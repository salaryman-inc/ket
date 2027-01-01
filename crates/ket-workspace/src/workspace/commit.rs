//! Cross-process commit coordination, per-lens locks, and submission idempotency.
//!
//! Shared by standalone CLI, MCP, daemon, and future #403 candidate verification.
//!
//! # Global Lock Order
//!
//! To eliminate deadlocks across independent lenses, standalone writers,
//! local services, sync, GC, and recovery, locks MUST always be acquired in
//! strictly ascending level order and never inverted:
//!
//! 1. **Level 1 — Per-lens lock (`<lens>/.ket-lens/lock`)**: serializes
//!    working-file and manifest mutations inside one lens. Independent lenses
//!    use distinct lock files and never block each other.
//! 2. **Level 2 — Daemon coordination locks (`.ket/daemon.start.lock`,
//!    `.ket/daemon.land.lock`)**: serializes daemon startup or daemon HTTP
//!    land submissions when a local service is active.
//! 3. **Level 3 — Exclusive store commit lock (`.ket/lock`, `WorkspaceLock`)**:
//!    protects `.ket/transaction.json`, `config.json`, `state.json`,
//!    `log.jsonl`, `log.klog`, `metrics.jsonl`, checkpoints, and GC sweeps.
//!    Expensive verification MUST run outside this lock; commits recheck
//!    snapshot, frontier, assumptions, and authority under this lock.
//! 4. **Level 4 — Auxiliary store sub-locks (`.ket/webhook_outbox.lock`,
//!    `.ket/lenses.lock`, `.ket/probes.lock`, `<key>.lock`, remote `LOCK`)**:
//!    leaf locks that never acquire Level 1–3 locks while held.

use ket_core::{FrontierId, NodeId, PatchId};
use ket_crypto::persistence::{ensure_directory, WorkspaceLock};
use ket_crypto::schema;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use ket_core::OPERATION_ID_METADATA_KEY;

const LENS_LOCK_FILE: &str = ".ket-lens/lock";
const PENDING_SUBMISSION_FILE: &str = ".ket-lens/pending-submission.json";

/// Default maximum optimistic verification retries after the initial attempt.
pub const DEFAULT_COMMIT_MAX_RETRIES: usize = 4;
/// Default initial backoff (milliseconds) between optimistic commit retries.
pub const DEFAULT_COMMIT_INITIAL_BACKOFF_MS: u64 = 15;
/// Default maximum backoff (milliseconds) between optimistic commit retries.
pub const DEFAULT_COMMIT_MAX_BACKOFF_MS: u64 = 200;
/// Default exclusive lock acquisition timeout (milliseconds).
pub const DEFAULT_COMMIT_LOCK_TIMEOUT_MS: u64 = 30_000;

/// Bounded retry and lock-wait configuration for snapshot-verify-commit operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRetryPolicy {
    /// Maximum number of retries after the initial attempt (`0` = 1 attempt, no retries).
    pub max_retries: usize,
    /// Base backoff duration in milliseconds before the first retry.
    pub initial_backoff_ms: u64,
    /// Upper bound on backoff duration in milliseconds.
    pub max_backoff_ms: u64,
    /// Maximum duration in milliseconds to wait for `.ket/lock` or `.ket-lens/lock`.
    pub lock_timeout_ms: u64,
}

impl Default for CommitRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_COMMIT_MAX_RETRIES,
            initial_backoff_ms: DEFAULT_COMMIT_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_COMMIT_MAX_BACKOFF_MS,
            lock_timeout_ms: DEFAULT_COMMIT_LOCK_TIMEOUT_MS,
        }
    }
}

impl CommitRetryPolicy {
    /// Lock acquisition timeout derived from `lock_timeout_ms`.
    pub const fn lock_timeout(self) -> Duration {
        Duration::from_millis(self.lock_timeout_ms)
    }

    /// Total attempts allowed (`1 + max_retries`).
    pub const fn max_attempts(self) -> usize {
        self.max_retries.saturating_add(1)
    }

    /// Sleep a bounded, jittered exponential backoff before retry `attempt` (0-indexed).
    pub fn sleep_backoff(self, attempt: usize) {
        if self.initial_backoff_ms == 0 && self.max_backoff_ms == 0 {
            return;
        }
        let shift = u32::try_from(attempt.min(10)).unwrap_or(10);
        let base = self
            .initial_backoff_ms
            .saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX))
            .min(self.max_backoff_ms.max(self.initial_backoff_ms));
        let mut jitter_byte = [0u8; 1];
        let jitter = if OsRng.try_fill_bytes(&mut jitter_byte).is_ok() {
            u64::from(jitter_byte[0] % 17)
        } else {
            0
        };
        let total = base
            .saturating_add(jitter)
            .min(self.max_backoff_ms.max(base));
        if total > 0 {
            std::thread::sleep(Duration::from_millis(total));
        }
    }
}

/// Structured contention report returned when an optimistic commit exhausts its
/// bounded retry budget because concurrent writers kept advancing the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitContention {
    pub attempts: usize,
    pub retries_exhausted: usize,
    pub initial_frontier: FrontierId,
    pub latest_frontier: FrontierId,
    pub reason: String,
}

impl fmt::Display for CommitContention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Commit contention after {} attempt(s) ({} retries exhausted; frontier moved {} -> {}): {}. Retry the operation.",
            self.attempts,
            self.retries_exhausted,
            self.initial_frontier,
            self.latest_frontier,
            self.reason
        )
    }
}

/// Consistent snapshot identity captured under `.ket/lock` before running
/// expensive verification outside the exclusive commit lock.
///
/// Rechecked under `.ket/lock` before publishing so stale verification results
/// or authority/policy changes are never committed against a moved frontier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotToken {
    pub disk_revision: [u8; 64],
    pub frontier_id: FrontierId,
    pub frontier_index: usize,
    pub patch_counter: usize,
    pub authority_fingerprint: String,
    pub log_entry_count: usize,
}

/// Authoritative fate of a previously submitted operation discovered during
/// uncertain-submission reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SubmissionState {
    /// The operation is durably committed in the signed audit log.
    Committed {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
        #[serde(rename = "logIndex")]
        log_index: usize,
        #[serde(rename = "patchDigestSha512", default, skip_serializing_if = "Option::is_none")]
        patch_digest_sha512: Option<String>,
        #[serde(rename = "changeSetId", default, skip_serializing_if = "Option::is_none")]
        change_set_id: Option<String>,
        #[serde(rename = "memberPatchIds", default, skip_serializing_if = "Vec::is_empty")]
        member_patch_ids: Vec<PatchId>,
    },
    /// The operation collided with a concurrent edit and is recorded in an active superposition.
    Superposition {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        frontier: FrontierId,
    },
    /// The operation is queued in `pending_patches`.
    Queued {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
    },
    /// The operation was quarantined during solve.
    Quarantined {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        reason: String,
        frontier: FrontierId,
    },
    /// No authoritative record exists; the caller may safely retry with the same operation ID.
    NotFound { frontier: FrontierId },
    /// The same `(actorId, operationId)` already exists with a different patch payload.
    Conflict {
        #[serde(rename = "operationId")]
        operation_id: String,
        #[serde(rename = "existingPatchId", default, skip_serializing_if = "Option::is_none")]
        existing_patch_id: Option<PatchId>,
        reason: String,
    },
}

/// Recorded batch identity inside [`PendingLensSubmission`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingLensBatch {
    pub batch_index: usize,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_id: Option<PatchId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_digest_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_ids: Vec<NodeId>,
}

/// Persistent per-lens submission intent record in `.ket-lens/pending-submission.json`.
///
/// Written before submitting patches so retries after process death (before, during, or
/// after store publication) remain identifiable and idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingLensSubmission {
    pub operation_id: String,
    pub actor_id: String,
    pub base_frontier: FrontierId,
    pub input_fingerprint: String,
    pub created_at_unix: u64,
    #[serde(default)]
    pub batches: Vec<PendingLensBatch>,
}

/// Exclusive per-lens advisory lock (`<lens>/.ket-lens/lock`, Level 1 in the
/// global lock hierarchy).
///
/// The lock file is never unlinked so concurrent processes on Linux, macOS,
/// and Windows always synchronize on the same inode.
#[derive(Debug)]
pub struct LensLock {
    _lock: WorkspaceLock,
}

impl LensLock {
    /// Acquire the per-lens lock for `work_dir` using the default 30s timeout.
    pub fn acquire(work_dir: &Path) -> Result<Self, String> {
        Self::acquire_with_timeout(work_dir, Duration::from_millis(DEFAULT_COMMIT_LOCK_TIMEOUT_MS))
    }

    /// Acquire the per-lens lock for `work_dir` with an explicit timeout.
    pub fn acquire_with_timeout(work_dir: &Path, timeout: Duration) -> Result<Self, String> {
        let lens_dir = work_dir.join(".ket-lens");
        if let Ok(meta) = fs::symlink_metadata(&lens_dir) {
            if meta.is_symlink() {
                return Err("Refusing to lock through a .ket-lens symlink".into());
            }
        }
        ensure_directory(&lens_dir)?;
        let lock_path = work_dir.join(LENS_LOCK_FILE);
        let lock = WorkspaceLock::acquire_file(&lock_path, timeout)?;
        Ok(Self { _lock: lock })
    }
}

/// Validate a caller-supplied or generated `operationId` so it safely fits in
/// `CausalPatch.metadata["ket.operationId"]`.
pub fn validate_operation_id(op_id: &str) -> Result<(), String> {
    let trimmed = op_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.chars().any(char::is_control)
        || trimmed != op_id
    {
        return Err(
            "operationId must be 1–200 characters without leading/trailing whitespace or control characters"
                .into(),
        );
    }
    Ok(())
}

/// Generate a cryptographically random operation identifier with `prefix`.
pub fn generate_operation_id(prefix: &str) -> Result<String, String> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| format!("Failed to generate operation ID: {e}"))?;
    Ok(format!("{prefix}_{}", hex::encode(bytes)))
}

/// Derive a deterministic per-batch operation identifier from `base_op_id`.
pub fn batch_operation_id(base_op_id: &str, batch_index: usize, total_batches: usize) -> String {
    if total_batches <= 1 {
        base_op_id.to_owned()
    } else {
        format!("{base_op_id}:b{batch_index}")
    }
}

/// Compute a deterministic SHA-512 fingerprint over a lens landing's inputs so
/// an interrupted landing can recognize whether a retry is for the same edits.
pub fn compute_lens_submission_fingerprint(
    actor_id: &str,
    base_frontier: &str,
    intent: &str,
    goal_id: Option<&str>,
    session_id: Option<&str>,
    changed_paths: &BTreeMap<String, Option<String>>,
) -> String {
    let mut hasher = Sha512::new();
    hasher.update(b"ket-lens-submission-v1:");
    hasher.update(actor_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(base_frontier.as_bytes());
    hasher.update([0u8]);
    hasher.update(intent.as_bytes());
    hasher.update([0u8]);
    if let Some(g) = goal_id {
        hasher.update(g.as_bytes());
    }
    hasher.update([0u8]);
    if let Some(s) = session_id {
        hasher.update(s.as_bytes());
    }
    hasher.update([0u8]);
    for (rel, hash) in changed_paths {
        hasher.update(rel.as_bytes());
        hasher.update([1u8]);
        match hash {
            Some(h) => {
                hasher.update([1u8]);
                hasher.update(h.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

fn pending_submission_path(work_dir: &Path) -> Result<PathBuf, String> {
    let lens_dir = work_dir.join(".ket-lens");
    if let Ok(meta) = fs::symlink_metadata(&lens_dir) {
        if meta.is_symlink() {
            return Err("Refusing to access pending submission through a .ket-lens symlink".into());
        }
    }
    let path = work_dir.join(PENDING_SUBMISSION_FILE);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.is_symlink() {
            return Err("Refusing to access symlinked .ket-lens/pending-submission.json".into());
        }
    }
    Ok(path)
}

/// Load `<work_dir>/.ket-lens/pending-submission.json` if present.
pub fn load_pending_lens_submission(
    work_dir: &Path,
) -> Result<Option<PendingLensSubmission>, String> {
    let path = pending_submission_path(work_dir)?;
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let record: PendingLensSubmission = schema::decode(&bytes)
        .map_err(|e| format!("Invalid {}: {e}", path.display()))?;
    validate_operation_id(&record.operation_id)?;
    Ok(Some(record))
}

/// Atomically persist `<work_dir>/.ket-lens/pending-submission.json`.
pub fn save_pending_lens_submission(
    work_dir: &Path,
    record: &PendingLensSubmission,
) -> Result<(), String> {
    validate_operation_id(&record.operation_id)?;
    let path = pending_submission_path(work_dir)?;
    let encoded = schema::encode(record)?;
    crate::write_atomic(&path, encoded.as_bytes())
}

/// Remove `<work_dir>/.ket-lens/pending-submission.json` once reconciled or completed.
pub fn clear_pending_lens_submission(work_dir: &Path) -> Result<(), String> {
    let path = pending_submission_path(work_dir)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Remove {}: {e}", path.display())),
    }
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Compute a deterministic SHA-512 digest over a patch's semantic payload.
///
/// Covers `author`, `intent`, `goal_id`, `mutates`, `assumes`, `witnesses`, and
/// `removed_witnesses` independent of commit-time `patch.id`, `parents`, or
/// `base_frontier` so retries across frontier advancement verify equivalence while
/// rejecting conflicting reuses of the same `operationId`.
pub fn semantic_patch_payload_digest(patch: &ket_core::CausalPatch) -> Result<String, String> {
    let payload = serde_json::json!({
        "author": patch.author,
        "intent": patch.intent,
        "goalId": patch.goal_id,
        "mutates": patch.mutates,
        "assumes": patch.assumes,
        "witnesses": patch.witnesses,
        "removedWitnesses": patch.removed_witnesses,
    });
    let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut hasher = Sha512::new();
    hasher.update(b"ket-semantic-payload-v1:");
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

/// Attach `operationId` to a metadata map under [`OPERATION_ID_METADATA_KEY`],
/// rejecting conflicting values or exceeding Ket's metadata entry cap.
pub(crate) fn attach_operation_id_metadata(
    metadata: &mut BTreeMap<String, String>,
    operation_id: &str,
) -> Result<(), String> {
    validate_operation_id(operation_id)?;
    if let Some(existing) = metadata.get(OPERATION_ID_METADATA_KEY) {
        if existing != operation_id {
            return Err(format!(
                "Conflicting operationId: metadata has '{existing}', argument has '{operation_id}'"
            ));
        }
        return Ok(());
    }
    metadata.insert(OPERATION_ID_METADATA_KEY.to_owned(), operation_id.to_owned());
    ket_core::validate_metadata(metadata)
}
