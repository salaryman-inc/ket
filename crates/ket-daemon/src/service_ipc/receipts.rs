//! Durable idempotence and uncertain-outcome reconciliation receipts tied to Ket's `#405`
//! commit journal (`inspect_submission`, `SubmissionState`, and `ket.operationId`).
//!
//! # Global Lock Hierarchy Compliance
//!
//! `DurableReceiptStore` uses a Level 4 leaf lock (`receipts.lock`) and NEVER acquires Level 1–3
//! locks while holding it. When reconciling against a [`KetWorkspaceServer`], callers ALWAYS
//! inspect the authoritative `#405` commit journal first (which acquires and releases Level 3
//! `.ket/lock` and replays any pending `.ket/transaction.json`) before updating receipts under
//! the Level 4 receipt lock.

use super::routing::{reject_private_key_material, validate_caller_id, validate_workspace_id};
use crate::server::LifecycleClock;
use crate::{
    validate_operation_id, KetWorkspaceServer, SubmissionState, WorkspaceError, WorkspaceErrorCode,
    WorkspaceResult,
};
use ket_core::{FrontierId, NodeId, PatchId};
use ket_crypto::persistence::{ensure_directory, write_private, WorkspaceLock};
use ket_crypto::{fast_sha256, fast_sha512};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Wire schema version for persisted [`MutationReceipt`] records.
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of terminal receipts retained per store receipt directory.
pub const DEFAULT_MAX_RETAINED_RECEIPTS: usize = 512;

/// Default TTL in seconds before expired terminal receipts are eligible for pruning.
pub const DEFAULT_RECEIPT_TTL_SECS: u64 = 24 * 60 * 60;

/// Default Level 4 lock acquisition timeout for receipt persistence.
pub const DEFAULT_RECEIPT_LOCK_TIMEOUT_MS: u64 = 5_000;

const RECEIPTS_LOCK_FILE: &str = "receipts.lock";

/// Compute a deterministic SHA-512 payload digest over an operation name and canonical JSON payload.
pub fn compute_payload_digest_sha512(operation: &str, payload: &Value) -> WorkspaceResult<String> {
    reject_private_key_material(payload)?;
    let encoded = serde_json::to_vec(&json!({
        "operation": operation,
        "payload": payload,
    }))
    .map_err(|e| WorkspaceError::invalid_invocation(format!("Encode receipt payload: {e}")))?;
    let mut input = Vec::with_capacity(28 + encoded.len());
    input.extend_from_slice(b"ket-ipc-receipt-payload-v1:");
    input.extend_from_slice(&encoded);
    Ok(hex::encode(fast_sha512(&input)))
}

/// Durable lifecycle state of a mutating IPC request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MutationReceiptStatus {
    /// Service accepted the request and began execution; commit fate is uncertain until reconciled.
    InFlight,
    /// Mutation durably committed in the workspace audit log.
    Committed {
        #[serde(rename = "patchId", default, skip_serializing_if = "Option::is_none")]
        patch_id: Option<PatchId>,
        frontier: FrontierId,
        #[serde(rename = "logIndex", default, skip_serializing_if = "Option::is_none")]
        log_index: Option<usize>,
        #[serde(
            rename = "patchDigestSha512",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        patch_digest_sha512: Option<String>,
    },
    /// Mutation collided with a concurrent edit and landed in an active superposition.
    Superposition {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        frontier: FrontierId,
    },
    /// Mutation is queued in `pending_patches`.
    Queued {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        frontier: FrontierId,
    },
    /// Mutation was quarantined during solve.
    Quarantined {
        #[serde(rename = "patchId")]
        patch_id: PatchId,
        reason: String,
        frontier: FrontierId,
    },
    /// Mutation terminated with a structured failure.
    Failed {
        #[serde(rename = "errorCode")]
        error_code: WorkspaceErrorCode,
        message: String,
        retryable: bool,
    },
}

impl MutationReceiptStatus {
    /// Return `true` when this receipt represents a completed terminal outcome that must not be re-executed.
    pub const fn is_terminal_non_retryable(&self) -> bool {
        match self {
            Self::InFlight => false,
            Self::Committed { .. }
            | Self::Superposition { .. }
            | Self::Queued { .. }
            | Self::Quarantined { .. } => true,
            Self::Failed { retryable, .. } => !*retryable,
        }
    }
}

/// Durable receipt tying an IPC `request_id` (`ket.operationId`) to its store, actor,
/// payload digest, fencing epoch, and reconciled outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationReceipt {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Caller-supplied or generated durable operation ID (`ket.operationId`).
    pub request_id: String,
    /// Canonical workspace ID (`ket-ws-v1:<hex>`).
    pub workspace_id: String,
    /// Authenticated actor ID that initiated the mutation.
    pub actor_id: String,
    /// Logical operation name (for example `"lens.land"` or `"mcp.ket_edit"`).
    pub operation: String,
    /// Deterministic SHA-512 digest of the request's semantic payload.
    pub payload_digest_sha512: String,
    /// Service instance ID that recorded or reconciled this receipt.
    pub service_id: String,
    /// Service fencing epoch when this receipt was recorded or reconciled.
    pub service_epoch: u64,
    /// Unix timestamp in seconds when the receipt was first created.
    pub created_at_unix: u64,
    /// Unix timestamp in seconds of the latest state transition.
    pub updated_at_unix: u64,
    /// Current durable status of the request.
    pub status: MutationReceiptStatus,
    /// Optional bounded serialized outcome returned verbatim on idempotent replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_json: Option<Value>,
}

/// Result of reconciling an uncertain mutation against the `#405` commit journal and receipt store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ReconciliationOutcome {
    /// The mutation already reached an authoritative outcome; callers MUST NOT retry it.
    AlreadyCompleted {
        receipt: MutationReceipt,
        #[serde(rename = "fromCommitJournal")]
        from_commit_journal: bool,
    },
    /// The mutation is actively running in the current live service epoch; wait before retrying.
    StillInFlight { receipt: MutationReceipt },
    /// Verified absent from the commit journal after transaction recovery; caller may safely retry
    /// using the exact same `request_id`.
    SafeToRetry {
        #[serde(rename = "requestId")]
        request_id: String,
        reason: String,
    },
    /// Same `(workspace_id, actor_id, request_id)` was previously used for a different payload.
    Conflict {
        #[serde(rename = "requestId")]
        request_id: String,
        #[serde(
            rename = "existingPatchId",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        existing_patch_id: Option<PatchId>,
        reason: String,
    },
}

/// Result of attempting to begin a mutating request under [`DurableReceiptStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BeginMutationDecision {
    /// Receipt was durably recorded as `InFlight`; the caller is the sole admitted executor.
    Admitted {
        receipt: MutationReceipt,
        #[serde(rename = "recoveredFromCrash")]
        recovered_from_crash: bool,
    },
    /// Mutation already completed (either from `#405` commit journal or a prior terminal receipt);
    /// callers MUST NOT re-execute it.
    AlreadyCompleted {
        receipt: MutationReceipt,
        #[serde(rename = "fromCommitJournal")]
        from_commit_journal: bool,
    },
    /// Identical request is already actively executing in the current live service epoch;
    /// duplicate concurrent execution MUST NOT be admitted.
    AlreadyInFlight { receipt: MutationReceipt },
}

/// Parameters describing a mutation to record or reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptLookupKey {
    /// Durable request / operation ID (`ket.operationId`).
    pub request_id: String,
    /// Canonical workspace ID (`ket-ws-v1:<hex>`).
    pub workspace_id: String,
    /// Authenticated actor ID.
    pub actor_id: String,
    /// Logical operation name.
    pub operation: String,
    /// Expected semantic payload SHA-512 digest.
    pub payload_digest_sha512: String,
    /// Optional exact `patch_digest_sha512` checked against the `#405` commit journal.
    pub expected_patch_digest_sha512: Option<String>,
}

impl ReceiptLookupKey {
    /// Validate all identifier fields fail-closed.
    pub fn validate(&self) -> WorkspaceResult<()> {
        validate_operation_id(&self.request_id).map_err(WorkspaceError::invalid_invocation)?;
        validate_workspace_id(&self.workspace_id)?;
        validate_caller_id(&self.actor_id)?;
        let op = self.operation.trim();
        if op.is_empty() || op.len() > 128 || op != self.operation || op.chars().any(char::is_control)
        {
            return Err(WorkspaceError::invalid_invocation(
                "Receipt operation must be 1..=128 printable characters",
            ));
        }
        if self.payload_digest_sha512.len() != 128
            || !self
                .payload_digest_sha512
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(WorkspaceError::invalid_invocation(
                "Receipt payloadDigestSha512 must be a 128-character hex SHA-512 digest",
            ));
        }
        Ok(())
    }
}

/// Atomic, symlink-safe durable store for [`MutationReceipt`] records.
#[derive(Debug, Clone)]
pub struct DurableReceiptStore {
    root_dir: PathBuf,
    max_receipts: usize,
    ttl_secs: u64,
    lock_timeout: Duration,
}

impl DurableReceiptStore {
    /// Open or prepare a durable receipt directory (for example `<store_root>/.ket/service-receipts`).
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            max_receipts: DEFAULT_MAX_RETAINED_RECEIPTS,
            ttl_secs: DEFAULT_RECEIPT_TTL_SECS,
            lock_timeout: Duration::from_millis(DEFAULT_RECEIPT_LOCK_TIMEOUT_MS),
        }
    }

    /// Override retention bounds for testing or custom deployments.
    pub fn with_retention(mut self, max_receipts: usize, ttl_secs: u64) -> Self {
        self.max_receipts = max_receipts.max(1);
        self.ttl_secs = ttl_secs.max(1);
        self
    }

    /// Return the receipt directory path.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn receipt_file_path(&self, workspace_id: &str, actor_id: &str, request_id: &str) -> PathBuf {
        let mut input = Vec::new();
        input.extend_from_slice(b"ket-ipc-receipt-key-v1:");
        input.extend_from_slice(workspace_id.as_bytes());
        input.push(0);
        input.extend_from_slice(actor_id.as_bytes());
        input.push(0);
        input.extend_from_slice(request_id.as_bytes());
        let digest = hex::encode(fast_sha256(&input));
        self.root_dir.join(format!("{digest}.json"))
    }

    fn refuse_symlink(path: &Path) -> WorkspaceResult<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_symlink() => Err(WorkspaceError::integrity_error(format!(
                "Refusing to access symlinked receipt path {}",
                path.display()
            ))),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(WorkspaceError::from_io_error("Stat receipt path", &e)),
        }
    }

    fn acquire_leaf_lock(&self) -> WorkspaceResult<WorkspaceLock> {
        Self::refuse_symlink(&self.root_dir)?;
        ensure_directory(&self.root_dir).map_err(WorkspaceError::from_legacy_message)?;
        let lock_path = self.root_dir.join(RECEIPTS_LOCK_FILE);
        Self::refuse_symlink(&lock_path)?;
        WorkspaceLock::acquire_file(&lock_path, self.lock_timeout)
            .map_err(WorkspaceError::resource_limit)
    }

    fn load_unlocked(
        &self,
        workspace_id: &str,
        actor_id: &str,
        request_id: &str,
    ) -> WorkspaceResult<Option<MutationReceipt>> {
        let path = self.receipt_file_path(workspace_id, actor_id, request_id);
        Self::refuse_symlink(&path)?;
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(WorkspaceError::from_io_error("Read receipt", &e)),
        };
        let receipt: MutationReceipt = serde_json::from_slice(&bytes)
            .map_err(|e| WorkspaceError::integrity_error(format!("Corrupt receipt JSON: {e}")))?;
        if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
            return Err(WorkspaceError::integrity_error(format!(
                "Unsupported receipt schemaVersion {}",
                receipt.schema_version
            )));
        }
        Ok(Some(receipt))
    }

    fn save_unlocked(&self, receipt: &MutationReceipt) -> WorkspaceResult<()> {
        if let Some(ref outcome) = receipt.outcome_json {
            reject_private_key_material(outcome)?;
        }
        let path = self.receipt_file_path(
            &receipt.workspace_id,
            &receipt.actor_id,
            &receipt.request_id,
        );
        Self::refuse_symlink(&path)?;
        let encoded = serde_json::to_vec_pretty(receipt)
            .map_err(|e| WorkspaceError::general(format!("Encode receipt: {e}")))?;
        write_private(&path, &encoded, true).map_err(WorkspaceError::from_legacy_message)
    }

    fn prune_unlocked(&self, now: u64) {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return;
        };
        let mut terminal: Vec<(u64, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(rec) = serde_json::from_slice::<MutationReceipt>(&bytes) else {
                continue;
            };
            if !matches!(rec.status, MutationReceiptStatus::InFlight) {
                if now.saturating_sub(rec.updated_at_unix) >= self.ttl_secs {
                    let _ = fs::remove_file(&path);
                } else {
                    terminal.push((rec.updated_at_unix, path));
                }
            }
        }
        if terminal.len() > self.max_receipts {
            terminal.sort_by_key(|(ts, _)| *ts);
            let excess = terminal.len() - self.max_receipts;
            for (_, path) in terminal.into_iter().take(excess) {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// Load a stored receipt for `(workspace_id, actor_id, request_id)` if present.
    pub fn get(
        &self,
        workspace_id: &str,
        actor_id: &str,
        request_id: &str,
    ) -> WorkspaceResult<Option<MutationReceipt>> {
        validate_workspace_id(workspace_id)?;
        validate_caller_id(actor_id)?;
        validate_operation_id(request_id).map_err(WorkspaceError::invalid_invocation)?;
        let _lock = self.acquire_leaf_lock()?;
        self.load_unlocked(workspace_id, actor_id, request_id)
    }

    /// Record an `InFlight` intent receipt before executing a mutation without a workspace handle.
    ///
    /// Fail-closed invariants:
    /// - Conflicting payload or operation reuse returns `Err(E_CONFLICT)`.
    /// - A repeated `InFlight` in the same `(service_id, service_epoch)` returns `Err(E_CONFLICT)`
    ///   (`kind: "duplicate_in_flight"`) so concurrent duplicate execution is never admitted.
    /// - A leftover `InFlight` from a different `(service_id, service_epoch)` returns
    ///   `Err(E_STALE_STATE)` (`kind: "reconciliation_required"`) so callers must reconcile the
    ///   `#405` commit journal first (or call [`Self::begin_or_reconcile_with_workspace`]).
    /// - A terminal non-retryable receipt returns [`BeginMutationDecision::AlreadyCompleted`].
    pub fn begin_in_flight(
        &self,
        key: &ReceiptLookupKey,
        service_id: &str,
        service_epoch: u64,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BeginMutationDecision> {
        key.validate()?;
        let _lock = self.acquire_leaf_lock()?;
        let now = clock.now_unix_secs();
        if let Some(existing) =
            self.load_unlocked(&key.workspace_id, &key.actor_id, &key.request_id)?
        {
            if existing.payload_digest_sha512 != key.payload_digest_sha512
                || existing.operation != key.operation
            {
                return Err(WorkspaceError::conflict(format!(
                    "Conflicting reuse of requestId '{}' for actor '{}' with different payload or operation",
                    key.request_id, key.actor_id
                ))
                .with_details(json!({
                    "kind": "operation_id_conflict",
                    "requestId": key.request_id,
                    "existingOperation": existing.operation,
                    "requestedOperation": key.operation,
                })));
            }
            if existing.status.is_terminal_non_retryable() {
                return Ok(BeginMutationDecision::AlreadyCompleted {
                    receipt: existing,
                    from_commit_journal: false,
                });
            }
            if matches!(existing.status, MutationReceiptStatus::InFlight) {
                if existing.service_id == service_id && existing.service_epoch == service_epoch {
                    return Err(WorkspaceError::conflict(format!(
                        "Mutation requestId '{}' is already in-flight on service '{}' (epoch {service_epoch}); refusing duplicate concurrent execution",
                        key.request_id, service_id
                    ))
                    .with_next_step("Wait for the active mutation to finish or query `/v1/receipts/reconcile`.")
                    .with_details(json!({
                        "kind": "duplicate_in_flight",
                        "requestId": key.request_id,
                        "serviceId": service_id,
                        "serviceEpoch": service_epoch,
                    })));
                }
                return Err(WorkspaceError::stale_state(format!(
                    "Prior in-flight receipt for requestId '{}' from service '{}' (epoch {}) must be reconciled against the commit journal before retry",
                    key.request_id, existing.service_id, existing.service_epoch
                ))
                .with_next_step("Call `begin_or_reconcile_with_workspace` or `/v1/receipts/reconcile` before retrying.")
                .with_details(json!({
                    "kind": "reconciliation_required",
                    "requestId": key.request_id,
                    "priorServiceId": existing.service_id,
                    "priorServiceEpoch": existing.service_epoch,
                    "activeServiceId": service_id,
                    "activeServiceEpoch": service_epoch,
                })));
            }
            let updated = MutationReceipt {
                service_id: service_id.to_owned(),
                service_epoch,
                updated_at_unix: now,
                status: MutationReceiptStatus::InFlight,
                outcome_json: None,
                ..existing
            };
            self.save_unlocked(&updated)?;
            return Ok(BeginMutationDecision::Admitted {
                receipt: updated,
                recovered_from_crash: false,
            });
        }

        let receipt = MutationReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION,
            request_id: key.request_id.clone(),
            workspace_id: key.workspace_id.clone(),
            actor_id: key.actor_id.clone(),
            operation: key.operation.clone(),
            payload_digest_sha512: key.payload_digest_sha512.clone(),
            service_id: service_id.to_owned(),
            service_epoch,
            created_at_unix: now,
            updated_at_unix: now,
            status: MutationReceiptStatus::InFlight,
            outcome_json: None,
        };
        self.save_unlocked(&receipt)?;
        Ok(BeginMutationDecision::Admitted {
            receipt,
            recovered_from_crash: false,
        })
    }

    /// Reconcile against the `#405` commit journal FIRST (Level 3 `.ket/lock`), then atomically
    /// admit or deduplicate under the Level 4 receipt lock (`receipts.lock`).
    ///
    /// Guarantees:
    /// - Never admits duplicate concurrent execution when already `InFlight` in the active epoch.
    /// - Never re-executes a mutation that already committed before a crash.
    /// - Safely recovers and re-admits an abandoned prior-epoch `InFlight` ONLY after verifying
    ///   `SubmissionState::NotFound` in the recovered `#405` commit journal.
    pub fn begin_or_reconcile_with_workspace(
        &self,
        workspace: &mut KetWorkspaceServer,
        key: &ReceiptLookupKey,
        active_service_id: &str,
        active_service_epoch: u64,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BeginMutationDecision> {
        key.validate()?;
        let live_ws_id = workspace.workspace_id();
        if key.workspace_id != live_ws_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Receipt workspaceId '{}' does not match target workspace '{live_ws_id}'",
                key.workspace_id
            )));
        }

        let journal_state = workspace
            .inspect_submission(
                &key.actor_id,
                &key.request_id,
                key.expected_patch_digest_sha512.as_deref(),
            )
            .map_err(WorkspaceError::from_legacy_message)?;

        let _lock = self.acquire_leaf_lock()?;
        let now = clock.now_unix_secs();
        let existing = self.load_unlocked(&key.workspace_id, &key.actor_id, &key.request_id)?;

        if let Some(ref rec) = existing {
            if rec.payload_digest_sha512 != key.payload_digest_sha512
                || rec.operation != key.operation
            {
                return Err(WorkspaceError::conflict(format!(
                    "Conflicting reuse of requestId '{}' for actor '{}' with different payload or operation",
                    key.request_id, key.actor_id
                ))
                .with_details(json!({
                    "kind": "operation_id_conflict",
                    "requestId": key.request_id,
                    "existingOperation": rec.operation,
                    "requestedOperation": key.operation,
                })));
            }
        }

        match journal_state {
            SubmissionState::Conflict {
                operation_id,
                existing_patch_id,
                reason,
            } => Err(WorkspaceError::conflict(reason).with_details(json!({
                "kind": "operation_id_conflict",
                "requestId": operation_id,
                "existingPatchId": existing_patch_id,
            }))),
            SubmissionState::Committed {
                patch_id,
                frontier,
                log_index,
                patch_digest_sha512,
                change_set_id,
                member_patch_ids,
            } => {
                let status = MutationReceiptStatus::Committed {
                    patch_id: Some(patch_id),
                    frontier: frontier.clone(),
                    log_index: Some(log_index),
                    patch_digest_sha512: change_set_id.clone().or(patch_digest_sha512),
                };
                let mut promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                if promoted.outcome_json.is_none() {
                    if let Some(ref cs_id) = change_set_id {
                        promoted.outcome_json = synthesize_reconciled_change_set_outcome(
                            workspace,
                            &key.operation,
                            cs_id,
                            &member_patch_ids,
                            &frontier,
                        );
                    }
                }
                self.save_unlocked(&promoted)?;
                Ok(BeginMutationDecision::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::Superposition {
                patch_id,
                node_id,
                frontier,
            } => {
                let status = MutationReceiptStatus::Superposition {
                    patch_id,
                    node_id,
                    frontier,
                };
                let promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                self.save_unlocked(&promoted)?;
                Ok(BeginMutationDecision::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::Queued { patch_id, frontier } => {
                let status = MutationReceiptStatus::Queued { patch_id, frontier };
                let promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                self.save_unlocked(&promoted)?;
                Ok(BeginMutationDecision::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::Quarantined {
                patch_id,
                reason,
                frontier,
            } => {
                let status = MutationReceiptStatus::Quarantined {
                    patch_id,
                    reason,
                    frontier,
                };
                let promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                self.save_unlocked(&promoted)?;
                Ok(BeginMutationDecision::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::NotFound { .. } => match existing {
                Some(rec) if rec.status.is_terminal_non_retryable() => {
                    Ok(BeginMutationDecision::AlreadyCompleted {
                        receipt: rec,
                        from_commit_journal: false,
                    })
                }
                Some(rec) if matches!(rec.status, MutationReceiptStatus::InFlight) => {
                    if rec.service_id == active_service_id
                        && rec.service_epoch == active_service_epoch
                    {
                        Ok(BeginMutationDecision::AlreadyInFlight { receipt: rec })
                    } else {
                        let recovered = MutationReceipt {
                            service_id: active_service_id.to_owned(),
                            service_epoch: active_service_epoch,
                            updated_at_unix: now,
                            status: MutationReceiptStatus::InFlight,
                            outcome_json: None,
                            ..rec
                        };
                        self.save_unlocked(&recovered)?;
                        Ok(BeginMutationDecision::Admitted {
                            receipt: recovered,
                            recovered_from_crash: true,
                        })
                    }
                }
                Some(rec) => {
                    let retried = MutationReceipt {
                        service_id: active_service_id.to_owned(),
                        service_epoch: active_service_epoch,
                        updated_at_unix: now,
                        status: MutationReceiptStatus::InFlight,
                        outcome_json: None,
                        ..rec
                    };
                    self.save_unlocked(&retried)?;
                    Ok(BeginMutationDecision::Admitted {
                        receipt: retried,
                        recovered_from_crash: false,
                    })
                }
                None => {
                    let receipt = MutationReceipt {
                        schema_version: RECEIPT_SCHEMA_VERSION,
                        request_id: key.request_id.clone(),
                        workspace_id: key.workspace_id.clone(),
                        actor_id: key.actor_id.clone(),
                        operation: key.operation.clone(),
                        payload_digest_sha512: key.payload_digest_sha512.clone(),
                        service_id: active_service_id.to_owned(),
                        service_epoch: active_service_epoch,
                        created_at_unix: now,
                        updated_at_unix: now,
                        status: MutationReceiptStatus::InFlight,
                        outcome_json: None,
                    };
                    self.save_unlocked(&receipt)?;
                    Ok(BeginMutationDecision::Admitted {
                        receipt,
                        recovered_from_crash: false,
                    })
                }
            },
        }
    }

    /// Record a terminal outcome for `key` atomically under the Level 4 receipt lock.
    pub fn record_terminal(
        &self,
        key: &ReceiptLookupKey,
        service_id: &str,
        service_epoch: u64,
        status: MutationReceiptStatus,
        outcome_json: Option<Value>,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<MutationReceipt> {
        key.validate()?;
        if let Some(ref outcome) = outcome_json {
            reject_private_key_material(outcome)?;
        }
        let _lock = self.acquire_leaf_lock()?;
        let now = clock.now_unix_secs();
        let created_at_unix = match self.load_unlocked(
            &key.workspace_id,
            &key.actor_id,
            &key.request_id,
        )? {
            Some(existing) => {
                if existing.payload_digest_sha512 != key.payload_digest_sha512
                    || existing.operation != key.operation
                {
                    return Err(WorkspaceError::conflict(format!(
                        "Conflicting reuse of requestId '{}' for actor '{}'",
                        key.request_id, key.actor_id
                    )));
                }
                existing.created_at_unix
            }
            None => now,
        };

        let receipt = MutationReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION,
            request_id: key.request_id.clone(),
            workspace_id: key.workspace_id.clone(),
            actor_id: key.actor_id.clone(),
            operation: key.operation.clone(),
            payload_digest_sha512: key.payload_digest_sha512.clone(),
            service_id: service_id.to_owned(),
            service_epoch,
            created_at_unix,
            updated_at_unix: now,
            status,
            outcome_json,
        };
        self.save_unlocked(&receipt)?;
        self.prune_unlocked(now);
        Ok(receipt)
    }

    /// Reconcile an uncertain mutation before any retry by inspecting the authoritative `#405`
    /// commit journal first and synchronizing the durable receipt store.
    ///
    /// - Crash **before** commit journal: journal returns `NotFound`, stale/previous-epoch
    ///   `InFlight` receipt yields [`ReconciliationOutcome::SafeToRetry`].
    /// - Crash **mid-publication** (`.ket/transaction.json` present): `inspect_submission`
    ///   replays the redo journal via `lock_current()` and reports `Committed`.
    /// - Crash **after** commit journal before receipt/response flush: journal returns
    ///   `Committed` / `Superposition` / `Queued` / `Quarantined`, receipt is promoted, and
    ///   [`ReconciliationOutcome::AlreadyCompleted`] prevents duplicate execution.
    pub fn reconcile_with_workspace(
        &self,
        workspace: &mut KetWorkspaceServer,
        key: &ReceiptLookupKey,
        active_service_id: &str,
        active_service_epoch: u64,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<ReconciliationOutcome> {
        key.validate()?;
        let live_ws_id = workspace.workspace_id();
        if key.workspace_id != live_ws_id {
            return Err(WorkspaceError::permission_denied(format!(
                "Receipt workspaceId '{}' does not match target workspace '{live_ws_id}'",
                key.workspace_id
            )));
        }

        let journal_state = workspace
            .inspect_submission(
                &key.actor_id,
                &key.request_id,
                key.expected_patch_digest_sha512.as_deref(),
            )
            .map_err(WorkspaceError::from_legacy_message)?;

        let _lock = self.acquire_leaf_lock()?;
        let now = clock.now_unix_secs();
        let existing = self.load_unlocked(&key.workspace_id, &key.actor_id, &key.request_id)?;

        if let Some(ref rec) = existing {
            if rec.payload_digest_sha512 != key.payload_digest_sha512
                || rec.operation != key.operation
            {
                return Ok(ReconciliationOutcome::Conflict {
                    request_id: key.request_id.clone(),
                    existing_patch_id: extract_patch_id(&rec.status),
                    reason: format!(
                        "Durable receipt for requestId '{}' has a different operation or payload digest",
                        key.request_id
                    ),
                });
            }
        }

        match journal_state {
            SubmissionState::Conflict {
                operation_id,
                existing_patch_id,
                reason,
            } => Ok(ReconciliationOutcome::Conflict {
                request_id: operation_id,
                existing_patch_id,
                reason,
            }),
            SubmissionState::Committed {
                patch_id,
                frontier,
                log_index,
                patch_digest_sha512,
                change_set_id,
                member_patch_ids,
            } => {
                let status = MutationReceiptStatus::Committed {
                    patch_id: Some(patch_id),
                    frontier: frontier.clone(),
                    log_index: Some(log_index),
                    patch_digest_sha512: change_set_id.clone().or(patch_digest_sha512),
                };
                let mut promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                if promoted.outcome_json.is_none() {
                    if let Some(ref cs_id) = change_set_id {
                        promoted.outcome_json = synthesize_reconciled_change_set_outcome(
                            workspace,
                            &key.operation,
                            cs_id,
                            &member_patch_ids,
                            &frontier,
                        );
                    }
                }
                self.save_unlocked(&promoted)?;
                Ok(ReconciliationOutcome::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::Superposition {
                patch_id,
                node_id,
                frontier,
            } => {
                let status = MutationReceiptStatus::Superposition {
                    patch_id,
                    node_id,
                    frontier,
                };
                let promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                self.save_unlocked(&promoted)?;
                Ok(ReconciliationOutcome::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::Queued { patch_id, frontier } => {
                let status = MutationReceiptStatus::Queued { patch_id, frontier };
                let promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                self.save_unlocked(&promoted)?;
                Ok(ReconciliationOutcome::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::Quarantined {
                patch_id,
                reason,
                frontier,
            } => {
                let status = MutationReceiptStatus::Quarantined {
                    patch_id,
                    reason,
                    frontier,
                };
                let promoted = promote_receipt(
                    existing,
                    key,
                    active_service_id,
                    active_service_epoch,
                    now,
                    status,
                );
                self.save_unlocked(&promoted)?;
                Ok(ReconciliationOutcome::AlreadyCompleted {
                    receipt: promoted,
                    from_commit_journal: true,
                })
            }
            SubmissionState::NotFound { .. } => match existing {
                Some(rec) if rec.status.is_terminal_non_retryable() => {
                    Ok(ReconciliationOutcome::AlreadyCompleted {
                        receipt: rec,
                        from_commit_journal: false,
                    })
                }
                Some(rec) if matches!(rec.status, MutationReceiptStatus::InFlight) => {
                    if rec.service_id == active_service_id
                        && rec.service_epoch == active_service_epoch
                    {
                        Ok(ReconciliationOutcome::StillInFlight { receipt: rec })
                    } else {
                        Ok(ReconciliationOutcome::SafeToRetry {
                            request_id: key.request_id.clone(),
                            reason: format!(
                                "Previous in-flight attempt from service '{}' (epoch {}) did not publish to the commit journal; safe to retry with the same requestId",
                                rec.service_id, rec.service_epoch
                            ),
                        })
                    }
                }
                Some(rec) => Ok(ReconciliationOutcome::SafeToRetry {
                    request_id: key.request_id.clone(),
                    reason: format!(
                        "Prior receipt recorded a retryable failure ({:?}) and no commit journal entry exists",
                        rec.status
                    ),
                }),
                None => Ok(ReconciliationOutcome::SafeToRetry {
                    request_id: key.request_id.clone(),
                    reason: "No commit journal entry or receipt exists for this requestId".to_owned(),
                }),
            },
        }
    }
}

fn extract_patch_id(status: &MutationReceiptStatus) -> Option<PatchId> {
    match status {
        MutationReceiptStatus::Committed { patch_id, .. } => patch_id.clone(),
        MutationReceiptStatus::Superposition { patch_id, .. }
        | MutationReceiptStatus::Queued { patch_id, .. }
        | MutationReceiptStatus::Quarantined { patch_id, .. } => Some(patch_id.clone()),
        MutationReceiptStatus::InFlight | MutationReceiptStatus::Failed { .. } => None,
    }
}

fn synthesize_reconciled_change_set_outcome(
    workspace: &KetWorkspaceServer,
    operation: &str,
    change_set_id: &str,
    member_patch_ids: &[PatchId],
    frontier: &str,
) -> Option<Value> {
    let mut finality = std::collections::BTreeMap::new();
    for pid in member_patch_ids {
        if let Some(rec) = workspace.finality.records.get(pid) {
            finality.insert(pid.clone(), rec.clone());
        }
    }
    let goal_id = workspace
        .lookup_change_set(change_set_id)
        .ok()
        .flatten()
        .and_then(|e| e.envelope().and_then(|env| env.header.goal_id.clone()));
    if operation == crate::user_service::OP_LENS_LAND_SUBMIT_CHANGE_SET {
        let outcomes: Vec<crate::workspace::LensPatchOutcome> = member_patch_ids
            .iter()
            .map(|pid| crate::workspace::LensPatchOutcome::Landed {
                patch_id: pid.clone(),
                frontier: frontier.to_owned(),
            })
            .collect();
        let resp = crate::user_service::LandChangeSetOutcomeResponse {
            ok: true,
            status: crate::workspace::LensLandStatus::Landed,
            change_set_id: change_set_id.to_owned(),
            member_patch_ids: member_patch_ids.to_vec(),
            goal_id,
            frontier: frontier.to_owned(),
            finality,
            outcomes,
            superpositions: Vec::new(),
            causal_conflicts: Vec::new(),
            structural_conflicts: Vec::new(),
            verification_failures: Vec::new(),
            contention: None,
            evidence: None,
            reconciled: true,
            attempts: 1,
            explanation: None,
            diagnostics: None,
        };
        return serde_json::to_value(resp).ok();
    }
    let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
    let primary_finality = finality.get(&primary_patch_id).cloned();
    Some(json!({
        "ok": true,
        "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
        "changeSetId": change_set_id,
        "memberPatchIds": member_patch_ids,
        "patchId": primary_patch_id,
        "goalId": goal_id,
        "status": "collapsed",
        "frontier": frontier,
        "finality": primary_finality,
        "memberFinality": finality,
        "reconciled": true,
        "reconciledFrom": "authoritative_log",
    }))
}

fn promote_receipt(
    existing: Option<MutationReceipt>,
    key: &ReceiptLookupKey,
    service_id: &str,
    service_epoch: u64,
    now: u64,
    status: MutationReceiptStatus,
) -> MutationReceipt {
    let (created_at_unix, outcome_json) = existing.map_or((now, None), |rec| {
        (rec.created_at_unix, rec.outcome_json)
    });
    MutationReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        request_id: key.request_id.clone(),
        workspace_id: key.workspace_id.clone(),
        actor_id: key.actor_id.clone(),
        operation: key.operation.clone(),
        payload_digest_sha512: key.payload_digest_sha512.clone(),
        service_id: service_id.to_owned(),
        service_epoch,
        created_at_unix,
        updated_at_unix: now,
        status,
        outcome_json,
    }
}
