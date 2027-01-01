//! Exclusive backend ownership selection, monotonic handoff fencing, and bounded readiness waits.
//!
//! Enforces the core `#410` invariant:
//! - When disabled ([`ServiceModePolicy::Disabled`]), select embedded execution only if no
//!   competing service owner holds the ownership lock.
//! - When enabled ([`ServiceModePolicy::Enabled`]), the per-user service is the SOLE workspace
//!   backend; NEVER silently fall back to embedded execution after a failure.
//! - Enable, disable, restart, and `#409` upgrade transitions advance a durable monotonic fencing
//!   epoch and hold OS advisory locks (`owner.lock` / `ownership.lock`) at Level 2 of Ket's lock
//!   hierarchy so competing owners, zombie pre-handoff writers, and crashes are cleanly detected.

use super::auth::{discover_service_descriptor, DescriptorDiscovery, ServiceEndpointDescriptor};
use crate::server::LifecycleClock;
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::{ensure_directory, write_private, WorkspaceLock};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Wire schema version for [`OwnershipFenceRecord`].
pub const OWNERSHIP_FENCE_SCHEMA_VERSION: u32 = 1;

/// Default readiness wait timeout in milliseconds.
pub const DEFAULT_READINESS_TIMEOUT_MS: u64 = 5_000;

/// Default bounded restart/upgrade wait timeout in milliseconds.
pub const DEFAULT_RESTART_TIMEOUT_MS: u64 = 15_000;

/// Default handoff drain timeout in milliseconds.
pub const DEFAULT_HANDOFF_DRAIN_TIMEOUT_MS: u64 = 10_000;

/// Default poll interval in milliseconds for readiness probes.
pub const DEFAULT_WAIT_POLL_INTERVAL_MS: u64 = 25;

/// Default hard ceiling on readiness probe attempts.
pub const DEFAULT_WAIT_MAX_ATTEMPTS: usize = 200;

const OWNERSHIP_FILE: &str = "ownership.json";
const OWNERSHIP_TRANSITION_LOCK_FILE: &str = "ownership.lock";
const SERVICE_OWNER_LOCK_FILE: &str = "owner.lock";
const TRANSITION_LOCK_TIMEOUT_MS: u64 = 5_000;

/// User-configured execution mode controlling whether standalone or the per-user service owns stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceModePolicy {
    /// Standalone embedded execution (Ket's default installation behavior).
    #[default]
    Disabled,
    /// Per-user service is the sole local workspace backend; never silently fall back to embedded.
    Enabled,
}

/// Reason why a live service entered drain fencing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DrainReason {
    /// `ket service restart`.
    Restart,
    /// `#409` coordinated binary/protocol upgrade.
    Upgrade {
        #[serde(rename = "targetSoftwareVersion")]
        target_software_version: String,
    },
    /// `ket service disable`.
    Disable,
    /// `ket service uninstall`.
    Uninstall,
}

/// Durable ownership lifecycle phase persisted in `ownership.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum OwnershipPhase {
    /// Embedded standalone CLI execution is permitted and no service owns workspaces.
    Standalone,
    /// `ket service enable` is in progress; standalone writers are fenced until the service is ready.
    HandoffToService {
        #[serde(rename = "startedAtUnix")]
        started_at_unix: u64,
        #[serde(rename = "deadlineUnix")]
        deadline_unix: u64,
    },
    /// One authenticated service instance exclusively owns local workspace execution.
    ServiceOwned {
        #[serde(rename = "ownerServiceId")]
        owner_service_id: String,
        #[serde(rename = "ownerPid")]
        owner_pid: u32,
        #[serde(rename = "activatedAtUnix")]
        activated_at_unix: u64,
    },
    /// Service stopped admitting new mutations and is draining for a bounded restart or `#409` upgrade.
    DrainingForRestart {
        #[serde(rename = "ownerServiceId")]
        owner_service_id: String,
        reason: DrainReason,
        #[serde(rename = "startedAtUnix")]
        started_at_unix: u64,
        #[serde(rename = "deadlineUnix")]
        deadline_unix: u64,
    },
    /// `ket service disable` / `uninstall` is draining and releasing service ownership back to standalone.
    HandoffToStandalone {
        #[serde(rename = "releasingServiceId")]
        releasing_service_id: String,
        reason: DrainReason,
        #[serde(rename = "startedAtUnix")]
        started_at_unix: u64,
        #[serde(rename = "deadlineUnix")]
        deadline_unix: u64,
    },
    /// `ket service stop` intentionally stopped the service while keeping `Enabled` policy active.
    IntentionallyStopped {
        #[serde(rename = "stoppedAtUnix")]
        stopped_at_unix: u64,
    },
}

/// Durable fencing state persisted under `<service_state_dir>/ownership.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipFenceRecord {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Strictly monotonic fencing epoch incremented on every ownership transition.
    pub epoch: u64,
    /// Current ownership phase.
    pub phase: OwnershipPhase,
    /// Unix timestamp of the last transition.
    pub updated_at_unix: u64,
}

impl OwnershipFenceRecord {
    /// Initial standalone fence at epoch 0.
    pub const fn initial_standalone(now_unix: u64) -> Self {
        Self {
            schema_version: OWNERSHIP_FENCE_SCHEMA_VERSION,
            epoch: 0,
            phase: OwnershipPhase::Standalone,
            updated_at_unix: now_unix,
        }
    }

    /// Return `true` when the active service is permitted to admit new mutating operations.
    pub const fn admits_service_mutations(&self) -> bool {
        matches!(self.phase, OwnershipPhase::ServiceOwned { .. })
    }

    /// Return `true` when embedded standalone execution is permitted by the fence record.
    pub const fn permits_standalone(&self) -> bool {
        matches!(self.phase, OwnershipPhase::Standalone)
    }
}

/// Bounded timeout and retry budget for readiness, restart, and handoff waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundedWaitPolicy {
    /// Maximum time to wait for service readiness.
    pub readiness_timeout_ms: u64,
    /// Maximum time to wait for a restart or `#409` upgrade reconnect.
    pub restart_timeout_ms: u64,
    /// Maximum time allowed for enable/disable drain handoffs.
    pub handoff_drain_timeout_ms: u64,
    /// Poll interval between probes.
    pub poll_interval_ms: u64,
    /// Explicit attempt ceiling guaranteeing termination even under deterministic clocks.
    pub max_attempts: usize,
}

impl Default for BoundedWaitPolicy {
    fn default() -> Self {
        Self {
            readiness_timeout_ms: DEFAULT_READINESS_TIMEOUT_MS,
            restart_timeout_ms: DEFAULT_RESTART_TIMEOUT_MS,
            handoff_drain_timeout_ms: DEFAULT_HANDOFF_DRAIN_TIMEOUT_MS,
            poll_interval_ms: DEFAULT_WAIT_POLL_INTERVAL_MS,
            max_attempts: DEFAULT_WAIT_MAX_ATTEMPTS,
        }
    }
}

impl BoundedWaitPolicy {
    /// Clamp durations and attempt counts into safe, non-zero upper-bounded limits.
    pub fn normalized(self) -> Self {
        Self {
            readiness_timeout_ms: self.readiness_timeout_ms.clamp(1, 60_000),
            restart_timeout_ms: self.restart_timeout_ms.clamp(1, 120_000),
            handoff_drain_timeout_ms: self.handoff_drain_timeout_ms.clamp(1, 120_000),
            poll_interval_ms: self.poll_interval_ms.clamp(1, 5_000),
            max_attempts: self.max_attempts.clamp(1, 10_000),
        }
    }

    /// Return the normalized readiness timeout as a [`Duration`].
    pub fn readiness_timeout(self) -> Duration {
        Duration::from_millis(self.normalized().readiness_timeout_ms)
    }

    /// Return the normalized restart/upgrade timeout as a [`Duration`].
    pub fn restart_timeout(self) -> Duration {
        Duration::from_millis(self.normalized().restart_timeout_ms)
    }

    /// Return the normalized handoff drain timeout as a [`Duration`].
    pub fn handoff_drain_timeout(self) -> Duration {
        Duration::from_millis(self.normalized().handoff_drain_timeout_ms)
    }
}

/// Non-blocking live lease proving that one service process exclusively holds `owner.lock`.
#[derive(Debug)]
pub struct ServiceOwnerLease {
    service_id: String,
    epoch: u64,
    pid: u32,
    _owner_lock: File,
}

impl ServiceOwnerLease {
    /// Return the unique service instance identifier holding this lease.
    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    /// Return the monotonic fencing epoch assigned to this owner lease.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Return the OS process ID of the owner.
    pub const fn pid(&self) -> u32 {
        self.pid
    }
}

/// Diagnostic snapshot of ownership lock health, fence state, and endpoint descriptor alignment.
#[derive(Debug, Clone)]
pub struct OwnershipDiagnostics {
    /// Current persisted fence record (or initial standalone if absent).
    pub fence: OwnershipFenceRecord,
    /// Whether `owner.lock` is currently held by a live process.
    pub owner_lock_held: bool,
    /// Discovery state of `service.json` / `service.lock`.
    pub descriptor: DescriptorDiscovery,
}

/// Result of backend selection for a local Ket invocation.
#[derive(Debug, Clone)]
pub enum BackendSelection {
    /// Run embedded standalone execution (only permitted when [`ServiceModePolicy::Disabled`]).
    Embedded,
    /// Route exclusively through the live authenticated per-user service.
    Service {
        descriptor: Box<ServiceEndpointDescriptor>,
        fence: OwnershipFenceRecord,
    },
}

/// Per-user ownership fence and exclusive lock coordinator.
#[derive(Debug, Clone)]
pub struct OwnershipCoordinator {
    state_dir: PathBuf,
}

impl OwnershipCoordinator {
    /// Create a coordinator backed by `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    /// Return the backing state directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn refuse_symlink(path: &Path) -> WorkspaceResult<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_symlink() => Err(WorkspaceError::integrity_error(format!(
                "Refusing to access symlinked ownership path {}",
                path.display()
            ))),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(WorkspaceError::from_io_error("Stat ownership path", &e)),
        }
    }

    fn acquire_transition_lock(&self) -> WorkspaceResult<WorkspaceLock> {
        Self::refuse_symlink(&self.state_dir)?;
        ensure_directory(&self.state_dir).map_err(WorkspaceError::from_legacy_message)?;
        let path = self.state_dir.join(OWNERSHIP_TRANSITION_LOCK_FILE);
        Self::refuse_symlink(&path)?;
        WorkspaceLock::acquire_file(&path, Duration::from_millis(TRANSITION_LOCK_TIMEOUT_MS))
            .map_err(WorkspaceError::resource_limit)
    }

    fn open_owner_lock(&self) -> WorkspaceResult<File> {
        Self::refuse_symlink(&self.state_dir)?;
        ensure_directory(&self.state_dir).map_err(WorkspaceError::from_legacy_message)?;
        let path = self.state_dir.join(SERVICE_OWNER_LOCK_FILE);
        Self::refuse_symlink(&path)?;
        File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| WorkspaceError::from_io_error("Open owner.lock", &e))
    }

    fn is_owner_lock_held(&self) -> WorkspaceResult<bool> {
        let path = self.state_dir.join(SERVICE_OWNER_LOCK_FILE);
        Self::refuse_symlink(&path)?;
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(WorkspaceError::from_io_error("Open owner.lock", &e)),
        };
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(e)) => {
                Err(WorkspaceError::from_io_error("Inspect owner.lock", &e))
            }
        }
    }

    fn load_fence_unlocked(&self, fallback_now: u64) -> WorkspaceResult<OwnershipFenceRecord> {
        let path = self.state_dir.join(OWNERSHIP_FILE);
        Self::refuse_symlink(&path)?;
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(OwnershipFenceRecord::initial_standalone(fallback_now));
            }
            Err(e) => return Err(WorkspaceError::from_io_error("Read ownership.json", &e)),
        };
        let record: OwnershipFenceRecord = serde_json::from_slice(&bytes).map_err(|e| {
            WorkspaceError::integrity_error(format!("Malformed ownership.json: {e}"))
        })?;
        if record.schema_version != OWNERSHIP_FENCE_SCHEMA_VERSION {
            return Err(WorkspaceError::integrity_error(format!(
                "Unsupported ownership.json schemaVersion {}",
                record.schema_version
            )));
        }
        Ok(record)
    }

    fn save_fence_unlocked(&self, record: &OwnershipFenceRecord) -> WorkspaceResult<()> {
        let path = self.state_dir.join(OWNERSHIP_FILE);
        Self::refuse_symlink(&path)?;
        let encoded = serde_json::to_vec_pretty(record)
            .map_err(|e| WorkspaceError::general(format!("Encode ownership.json: {e}")))?;
        write_private(&path, &encoded, true).map_err(WorkspaceError::from_legacy_message)
    }

    /// Begin a bounded `enable` handoff transition, fencing standalone writers until the service starts.
    pub fn begin_enable_handoff(
        &self,
        policy: BoundedWaitPolicy,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        let _guard = self.acquire_transition_lock()?;
        let now = clock.now_unix_secs();
        let current = self.load_fence_unlocked(now)?;
        if self.is_owner_lock_held()? {
            return Err(WorkspaceError::conflict(
                "Cannot begin enable handoff while an active service owner already holds owner.lock",
            )
            .with_next_step("Run `ket service status` to inspect the active service instance.")
            .with_details(json!({
                "kind": "competing_service_owner",
                "currentEpoch": current.epoch,
            })));
        }
        let deadline = now.saturating_add(policy.handoff_drain_timeout().as_secs().max(1));
        let next = OwnershipFenceRecord {
            schema_version: OWNERSHIP_FENCE_SCHEMA_VERSION,
            epoch: current.epoch.saturating_add(1),
            phase: OwnershipPhase::HandoffToService {
                started_at_unix: now,
                deadline_unix: deadline,
            },
            updated_at_unix: now,
        };
        self.save_fence_unlocked(&next)?;
        Ok(next)
    }

    /// Acquire exclusive service ownership (`owner.lock`) and advance the monotonic fencing epoch.
    ///
    /// Fails closed with `E_CONFLICT` if a competing owner already holds `owner.lock`.
    pub fn acquire_service_owner_lease(
        &self,
        service_id: impl Into<String>,
        pid: u32,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<(ServiceOwnerLease, OwnershipFenceRecord)> {
        let service_id = service_id.into();
        if service_id.trim().is_empty() {
            return Err(WorkspaceError::invalid_invocation(
                "service_id must be non-empty",
            ));
        }
        let _guard = self.acquire_transition_lock()?;
        let owner_lock = self.open_owner_lock()?;
        let lock_deadline = std::time::Instant::now() + Duration::from_millis(150);
        loop {
            match owner_lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock)
                    if std::time::Instant::now() < lock_deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(TryLockError::WouldBlock) => {
                    let current = self.load_fence_unlocked(clock.now_unix_secs()).ok();
                    return Err(WorkspaceError::conflict(
                        "Competing per-user service owner detected: owner.lock is already held",
                    )
                    .with_next_step("Run `ket service status` to inspect the live owner, or `ket service restart` to perform a fenced restart.")
                    .with_details(json!({
                        "kind": "competing_service_owner",
                        "existingFence": current,
                    })));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(WorkspaceError::from_io_error("Lock owner.lock", &e));
                }
            }
        }
        let now = clock.now_unix_secs();
        let current = self.load_fence_unlocked(now)?;
        let next_epoch = current.epoch.saturating_add(1);
        let next = OwnershipFenceRecord {
            schema_version: OWNERSHIP_FENCE_SCHEMA_VERSION,
            epoch: next_epoch,
            phase: OwnershipPhase::ServiceOwned {
                owner_service_id: service_id.clone(),
                owner_pid: pid,
                activated_at_unix: now,
            },
            updated_at_unix: now,
        };
        self.save_fence_unlocked(&next)?;
        let lease = ServiceOwnerLease {
            service_id,
            epoch: next_epoch,
            pid,
            _owner_lock: owner_lock,
        };
        Ok((lease, next))
    }

    /// Enter bounded drain fencing for restart, `#409` upgrade, disable, or uninstall.
    ///
    /// Rejects stale owners whose lease epoch no longer matches the persisted fence epoch.
    pub fn begin_drain(
        &self,
        lease: &ServiceOwnerLease,
        reason: DrainReason,
        policy: BoundedWaitPolicy,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        let _guard = self.acquire_transition_lock()?;
        let now = clock.now_unix_secs();
        let current = self.load_fence_unlocked(now)?;
        if current.epoch != lease.epoch {
            return Err(WorkspaceError::stale_state(format!(
                "Stale owner lease epoch {} cannot begin drain (active fence epoch is {})",
                lease.epoch, current.epoch
            ))
            .with_details(json!({
                "kind": "stale_owner_epoch",
                "leaseEpoch": lease.epoch,
                "activeEpoch": current.epoch,
            })));
        }
        let deadline = now.saturating_add(policy.handoff_drain_timeout().as_secs().max(1));
        let phase = match reason {
            DrainReason::Restart | DrainReason::Upgrade { .. } => {
                OwnershipPhase::DrainingForRestart {
                    owner_service_id: lease.service_id.clone(),
                    reason,
                    started_at_unix: now,
                    deadline_unix: deadline,
                }
            }
            DrainReason::Disable | DrainReason::Uninstall => OwnershipPhase::HandoffToStandalone {
                releasing_service_id: lease.service_id.clone(),
                reason,
                started_at_unix: now,
                deadline_unix: deadline,
            },
        };
        let next = OwnershipFenceRecord {
            schema_version: OWNERSHIP_FENCE_SCHEMA_VERSION,
            epoch: current.epoch,
            phase,
            updated_at_unix: now,
        };
        self.save_fence_unlocked(&next)?;
        Ok(next)
    }

    /// Complete a fenced `disable` or `uninstall` handoff, advancing the epoch and releasing `owner.lock`.
    pub fn complete_disable_handoff(
        &self,
        lease: ServiceOwnerLease,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        let _guard = self.acquire_transition_lock()?;
        let now = clock.now_unix_secs();
        let current = self.load_fence_unlocked(now)?;
        if current.epoch != lease.epoch {
            return Err(WorkspaceError::stale_state(format!(
                "Stale owner lease epoch {} cannot release ownership (active fence epoch is {})",
                lease.epoch, current.epoch
            )));
        }
        let next = OwnershipFenceRecord {
            schema_version: OWNERSHIP_FENCE_SCHEMA_VERSION,
            epoch: current.epoch.saturating_add(1),
            phase: OwnershipPhase::Standalone,
            updated_at_unix: now,
        };
        self.save_fence_unlocked(&next)?;
        drop(lease);
        Ok(next)
    }

    /// Record an intentional `ket service stop` while keeping `ServiceModePolicy::Enabled` active
    /// so clients distinguish an intentional stop from a crash and never fall back silently.
    pub fn record_intentional_stop(
        &self,
        lease: ServiceOwnerLease,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<OwnershipFenceRecord> {
        let _guard = self.acquire_transition_lock()?;
        let now = clock.now_unix_secs();
        let current = self.load_fence_unlocked(now)?;
        if current.epoch != lease.epoch {
            return Err(WorkspaceError::stale_state(format!(
                "Stale owner lease epoch {} cannot record stop (active fence epoch is {})",
                lease.epoch, current.epoch
            )));
        }
        let next = OwnershipFenceRecord {
            schema_version: OWNERSHIP_FENCE_SCHEMA_VERSION,
            epoch: current.epoch.saturating_add(1),
            phase: OwnershipPhase::IntentionallyStopped {
                stopped_at_unix: now,
            },
            updated_at_unix: now,
        };
        self.save_fence_unlocked(&next)?;
        drop(lease);
        Ok(next)
    }

    /// Verify that a service or caller's fencing epoch still matches the persisted authoritative epoch.
    pub fn verify_active_epoch(&self, claimed_epoch: u64, clock: &dyn LifecycleClock) -> WorkspaceResult<()> {
        let current = self.load_fence_unlocked(clock.now_unix_secs())?;
        if claimed_epoch != current.epoch {
            return Err(WorkspaceError::stale_state(format!(
                "Fencing epoch mismatch: claimed epoch {claimed_epoch}, active epoch {}",
                current.epoch
            ))
            .with_next_step("Reconnect to the active backend and reconcile any uncertain mutation via its requestId.")
            .with_details(json!({
                "kind": "fencing_epoch_mismatch",
                "claimedEpoch": claimed_epoch,
                "activeEpoch": current.epoch,
            })));
        }
        Ok(())
    }

    /// Inspect live ownership locks, persisted fence state, and endpoint descriptor health.
    pub fn inspect(&self, clock: &dyn LifecycleClock) -> WorkspaceResult<OwnershipDiagnostics> {
        let fence = self.load_fence_unlocked(clock.now_unix_secs())?;
        let owner_lock_held = self.is_owner_lock_held()?;
        let descriptor = discover_service_descriptor(&self.state_dir)?;
        Ok(OwnershipDiagnostics {
            fence,
            owner_lock_held,
            descriptor,
        })
    }

    /// Select the sole authoritative execution backend for `mode` with zero silent fallback.
    pub fn select_backend(
        &self,
        mode: ServiceModePolicy,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<BackendSelection> {
        let diag = self.inspect(clock)?;
        match mode {
            ServiceModePolicy::Disabled => {
                if diag.owner_lock_held {
                    return Err(WorkspaceError::conflict(
                        "Standalone execution blocked: a per-user service still holds owner.lock",
                    )
                    .with_next_step("Run `ket service disable` to drain and release service ownership before running standalone.")
                    .with_details(json!({
                        "kind": "competing_service_owner",
                        "fence": diag.fence,
                    })));
                }
                if !diag.fence.permits_standalone() {
                    return Err(WorkspaceError::service_unavailable(format!(
                        "Standalone execution fenced during ownership transition ({:?})",
                        diag.fence.phase
                    ))
                    .with_next_step("Wait for the ownership transition to finish or run `ket service disable` to restore standalone ownership.")
                    .with_details(json!({
                        "kind": "standalone_fenced",
                        "fence": diag.fence,
                    })));
                }
                Ok(BackendSelection::Embedded)
            }
            ServiceModePolicy::Enabled => match &diag.fence.phase {
                OwnershipPhase::IntentionallyStopped { stopped_at_unix } => {
                    Err(WorkspaceError::service_unavailable(format!(
                        "Per-user service is intentionally stopped (stoppedAt={stopped_at_unix}); refusing silent fallback to standalone execution"
                    ))
                    .with_next_step("Run `ket service start` to resume the service.")
                    .with_next_step("Or run `ket service disable` to explicitly return to standalone execution.")
                    .with_details(json!({
                        "kind": "service_intentionally_stopped",
                        "stoppedAtUnix": stopped_at_unix,
                        "epoch": diag.fence.epoch,
                    })))
                }
                OwnershipPhase::HandoffToService { deadline_unix, .. } => {
                    Err(WorkspaceError::service_unavailable(
                        "Per-user service enable handoff is still in progress; refusing silent fallback",
                    )
                    .with_next_step("Wait for readiness or inspect `ket service status`.")
                    .with_details(json!({
                        "kind": "handoff_to_service_in_progress",
                        "deadlineUnix": deadline_unix,
                        "epoch": diag.fence.epoch,
                    })))
                }
                OwnershipPhase::DrainingForRestart {
                    reason,
                    deadline_unix,
                    ..
                } => Err(WorkspaceError::service_unavailable(format!(
                    "Per-user service is draining for {reason:?}; reconnect after restart completes"
                ))
                .with_next_step("Wait for the bounded restart/upgrade to finish and reconnect, or run `ket service status`.")
                .with_details(json!({
                    "kind": "service_draining",
                    "reason": reason,
                    "deadlineUnix": deadline_unix,
                    "epoch": diag.fence.epoch,
                }))),
                OwnershipPhase::HandoffToStandalone { deadline_unix, .. } => {
                    Err(WorkspaceError::service_unavailable(
                        "Per-user service is releasing ownership back to standalone mode",
                    )
                    .with_next_step("Wait for `ket service disable` to complete, then retry.")
                    .with_details(json!({
                        "kind": "handoff_to_standalone_in_progress",
                        "deadlineUnix": deadline_unix,
                        "epoch": diag.fence.epoch,
                    })))
                }
                OwnershipPhase::Standalone => Err(WorkspaceError::service_unavailable(
                    "Per-user service mode is enabled but no active service owns workspaces; refusing silent fallback",
                )
                .with_next_step("Run `ket service start` or `ket service enable` to start the service.")
                .with_next_step("Or run `ket service disable` to explicitly return to standalone execution.")
                .with_details(json!({
                    "kind": "service_not_running",
                    "epoch": diag.fence.epoch,
                }))),
                OwnershipPhase::ServiceOwned {
                    owner_service_id,
                    owner_pid,
                    ..
                } => {
                    if !diag.owner_lock_held {
                        return Err(WorkspaceError::service_unavailable(format!(
                            "Per-user service '{owner_service_id}' (pid {owner_pid}) crashed unexpectedly without releasing ownership; refusing silent fallback"
                        ))
                        .with_next_step("Run `ket service restart` to recover ownership and reconcile in-flight mutations.")
                        .with_next_step("Or run `ket service disable` to explicitly return to standalone mode.")
                        .with_details(json!({
                            "kind": "service_crashed",
                            "ownerServiceId": owner_service_id,
                            "ownerPid": owner_pid,
                            "epoch": diag.fence.epoch,
                        })));
                    }
                    match diag.descriptor {
                        DescriptorDiscovery::Live(descriptor) => {
                            if &descriptor.service_id != owner_service_id
                                || descriptor.service_epoch != diag.fence.epoch
                            {
                                return Err(WorkspaceError::stale_state(format!(
                                    "Stale service descriptor '{}' (epoch {}) does not match active owner '{}' (epoch {})",
                                    descriptor.service_id,
                                    descriptor.service_epoch,
                                    owner_service_id,
                                    diag.fence.epoch
                                ))
                                .with_next_step("Run `ket service status` or `ket service restart` to repair ownership metadata.")
                                .with_details(json!({
                                    "kind": "descriptor_owner_mismatch",
                                    "descriptorServiceId": descriptor.service_id,
                                    "descriptorEpoch": descriptor.service_epoch,
                                    "ownerServiceId": owner_service_id,
                                    "ownerEpoch": diag.fence.epoch,
                                })));
                            }
                            Ok(BackendSelection::Service {
                                descriptor,
                                fence: diag.fence,
                            })
                        }
                        DescriptorDiscovery::Stale { descriptor_path } => {
                            Err(WorkspaceError::service_unavailable(format!(
                                "Stale service descriptor at {} (service.lock not held); refusing silent fallback",
                                descriptor_path.display()
                            ))
                            .with_next_step("Run `ket service restart` to launch a healthy service instance.")
                            .with_details(json!({
                                "kind": "stale_service_descriptor",
                                "descriptorPath": descriptor_path,
                            })))
                        }
                        DescriptorDiscovery::Absent => Err(WorkspaceError::service_unavailable(
                            "Service owner holds owner.lock but has not published service.json yet",
                        )
                        .with_next_step("Wait for bounded readiness or inspect `ket service status`.")
                        .with_details(json!({
                            "kind": "descriptor_not_ready",
                            "ownerServiceId": owner_service_id,
                            "epoch": diag.fence.epoch,
                        }))),
                    }
                }
            },
        }
    }
}

/// Outcome returned by one iteration of a bounded readiness or restart probe.
#[derive(Debug)]
pub enum ProbeOutcome<T> {
    /// Service is authenticated and ready.
    Ready(T),
    /// Transient unavailability (still starting, draining, or restarting); keep waiting up to bound.
    NotReady(String),
    /// Non-retryable terminal error (incompatible version, spoofed endpoint, auth denied, intentional stop).
    Fatal(WorkspaceError),
}

/// Execute a bounded readiness or restart wait driven by `clock` and `policy`.
///
/// Stops immediately on [`ProbeOutcome::Ready`] or [`ProbeOutcome::Fatal`], and fails closed
/// with actionable diagnostics once either `timeout` or `policy.max_attempts` is exhausted.
pub fn wait_until_ready<T, F>(
    clock: &dyn LifecycleClock,
    timeout: Duration,
    policy: BoundedWaitPolicy,
    sleep_between_probes: bool,
    mut probe: F,
) -> WorkspaceResult<T>
where
    F: FnMut(usize) -> ProbeOutcome<T>,
{
    let normalized = policy.normalized();
    let start = clock.now_monotonic();
    let poll_interval = Duration::from_millis(normalized.poll_interval_ms);
    let mut last_reason = String::from("service did not become ready");

    for attempt in 1..=normalized.max_attempts {
        match probe(attempt) {
            ProbeOutcome::Ready(value) => return Ok(value),
            ProbeOutcome::Fatal(err) => return Err(err),
            ProbeOutcome::NotReady(reason) => {
                last_reason = reason;
            }
        }
        let elapsed = clock.now_monotonic().saturating_sub(start);
        if elapsed >= timeout || attempt == normalized.max_attempts {
            return Err(WorkspaceError::service_unavailable(format!(
                "Timed out waiting for per-user service readiness after {attempt} attempt(s) ({} ms): {last_reason}",
                elapsed.as_millis()
            ))
            .with_next_step("Run `ket service status` and `ket service logs` to inspect startup or upgrade progress.")
            .with_next_step("Run `ket service restart` or `ket service disable` if the service cannot recover.")
            .with_details(json!({
                "kind": "readiness_timeout",
                "attempts": attempt,
                "elapsedMs": elapsed.as_millis(),
                "timeoutMs": timeout.as_millis(),
                "lastReason": last_reason,
            })));
        }
        if sleep_between_probes {
            let remaining = timeout.saturating_sub(elapsed);
            std::thread::sleep(poll_interval.min(remaining));
        }
    }

    Err(WorkspaceError::service_unavailable(format!(
        "Timed out waiting for per-user service readiness: {last_reason}"
    )))
}
