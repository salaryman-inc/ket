//! Safe transition from legacy per-repository `.ket/daemon.lock` / `.ket/daemon.json`
//! descriptors and processes without competing writers, implicit promotion, or repository
//! migration.

use crate::server::DaemonClient;
use crate::{WorkspaceError, WorkspaceResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LEGACY_STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const LEGACY_STOP_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Observed state of legacy per-repository daemon files inside `<store_root>/.ket/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LegacyDaemonStatus {
    /// No legacy per-repository daemon lock or descriptor exists.
    Absent,
    /// A stale `.ket/daemon.json` was left behind after a legacy process exited without holding `daemon.lock`.
    StaleDescriptor { descriptor_path: PathBuf },
    /// A live legacy per-repository daemon currently holds `.ket/daemon.lock`.
    Active {
        addr: Option<String>,
        lock_path: PathBuf,
    },
}

/// Outcome of transitioning a repository from legacy per-repository daemon state to the per-user service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum LegacyTransitionOutcome {
    /// Repository already had no legacy daemon state.
    Clean,
    /// Removed a stale `.ket/daemon.json` left by an exited legacy daemon.
    CleanedStaleDescriptor { removed_path: PathBuf },
    /// Gracefully stopped an active legacy per-repository daemon and verified `.ket/daemon.lock` release.
    StoppedLegacyDaemon { previous_addr: String },
}

fn refuse_symlink(path: &Path) -> WorkspaceResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(WorkspaceError::integrity_error(format!(
            "Refusing to access symlinked legacy daemon file {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WorkspaceError::from_io_error(
            "Inspect legacy daemon file",
            &e,
        )),
    }
}

/// Inspect `<store_root>/.ket/daemon.lock` and `.ket/daemon.json` read-only without
/// mutating repository state or waking the workspace.
pub fn inspect_legacy_daemon(store_root: &Path) -> WorkspaceResult<LegacyDaemonStatus> {
    let ket_dir = store_root.join(".ket");
    let lock_path = ket_dir.join("daemon.lock");
    let desc_path = ket_dir.join("daemon.json");
    refuse_symlink(&ket_dir)?;
    refuse_symlink(&lock_path)?;
    refuse_symlink(&desc_path)?;

    let lock_held = match File::open(&lock_path) {
        Ok(file) => match file.try_lock_shared() {
            Ok(()) => false,
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(e)) => {
                return Err(WorkspaceError::from_io_error(
                    "Inspect legacy daemon.lock",
                    &e,
                ));
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(WorkspaceError::from_io_error(
                "Open legacy daemon.lock",
                &e,
            ));
        }
    };

    if lock_held {
        let addr = DaemonClient::discover_typed(store_root)
            .ok()
            .flatten()
            .map(|c| c.addr().to_owned());
        return Ok(LegacyDaemonStatus::Active { addr, lock_path });
    }

    if desc_path.is_file() {
        return Ok(LegacyDaemonStatus::StaleDescriptor {
            descriptor_path: desc_path,
        });
    }

    Ok(LegacyDaemonStatus::Absent)
}

/// Safely remove a stale `.ket/daemon.json` once `.ket/daemon.lock` is confirmed unheld.
pub fn cleanup_stale_legacy_descriptor(store_root: &Path) -> WorkspaceResult<bool> {
    match inspect_legacy_daemon(store_root)? {
        LegacyDaemonStatus::StaleDescriptor { descriptor_path } => {
            refuse_symlink(&descriptor_path)?;
            match fs::remove_file(&descriptor_path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(WorkspaceError::from_io_error(
                    "Remove stale legacy daemon.json",
                    &e,
                )),
            }
        }
        LegacyDaemonStatus::Absent => Ok(false),
        LegacyDaemonStatus::Active { lock_path, .. } => Err(WorkspaceError::conflict(format!(
            "Cannot remove legacy daemon descriptor while live process holds {}",
            lock_path.display()
        ))
        .with_next_step("Run `ket daemon stop` or allow graceful transition before accessing via the per-user service.")
        .with_details(json!({
            "kind": "legacy_daemon_competing_writer",
            "lockPath": lock_path,
        }))),
    }
}

/// Ensure no competing legacy per-repository daemon owns `store_root` before the per-user
/// service activates or writes to it.
///
/// - If no legacy daemon is present: returns [`LegacyTransitionOutcome::Clean`].
/// - If a stale `.ket/daemon.json` remains without a held `daemon.lock`: removes the stale
///   descriptor without touching any repository data.
/// - If a live legacy daemon holds `.ket/daemon.lock`:
///   - When `allow_graceful_stop` is `true`, requests graceful shutdown via `DaemonClient::shutdown_typed`,
///     waits boundedly for `daemon.lock` release, cleans any leftover descriptor, and returns
///     [`LegacyTransitionOutcome::StoppedLegacyDaemon`].
///   - When `allow_graceful_stop` is `false` (or shutdown fails/times out), fails closed with
///     `E_CONFLICT` so two writers can never operate on the same repository concurrently.
pub fn transition_legacy_daemon(
    store_root: &Path,
    allow_graceful_stop: bool,
    stop_timeout: Option<Duration>,
) -> WorkspaceResult<LegacyTransitionOutcome> {
    match inspect_legacy_daemon(store_root)? {
        LegacyDaemonStatus::Absent => Ok(LegacyTransitionOutcome::Clean),
        LegacyDaemonStatus::StaleDescriptor { descriptor_path } => {
            refuse_symlink(&descriptor_path)?;
            let _ = fs::remove_file(&descriptor_path);
            Ok(LegacyTransitionOutcome::CleanedStaleDescriptor {
                removed_path: descriptor_path,
            })
        }
        LegacyDaemonStatus::Active { addr, lock_path } => {
            if !allow_graceful_stop {
                return Err(WorkspaceError::conflict(format!(
                    "Competing legacy per-repository daemon owns {} (lock {})",
                    store_root.display(),
                    lock_path.display()
                ))
                .with_next_step("Stop the legacy daemon with `ket daemon stop`, then retry.")
                .with_next_step("Or run `ket service enable` to transition cleanly.")
                .with_details(json!({
                    "kind": "legacy_daemon_competing_writer",
                    "storeRoot": store_root,
                    "legacyAddr": addr,
                })));
            }
            let client = DaemonClient::discover_typed(store_root)?
                .ok_or_else(|| {
                    WorkspaceError::conflict(format!(
                        "Legacy daemon.lock at {} is held but descriptor is unreadable; refusing competing writer",
                        lock_path.display()
                    ))
                    .with_next_step("Inspect and stop the legacy daemon process (`ket daemon status` / `ket daemon stop`).")
                    .with_details(json!({
                        "kind": "legacy_daemon_competing_writer",
                        "lockPath": lock_path,
                    }))
                })?;
            let previous_addr = client.addr().to_owned();
            client.shutdown_typed().map_err(|err| {
                WorkspaceError::conflict(format!(
                    "Failed to stop competing legacy daemon at {previous_addr}: {err}"
                ))
                .with_next_step("Run `ket daemon stop` in this repository and retry.")
                .with_details(json!({
                    "kind": "legacy_daemon_competing_writer",
                    "legacyAddr": previous_addr,
                }))
            })?;

            let timeout = stop_timeout.unwrap_or(LEGACY_STOP_WAIT_TIMEOUT);
            let deadline = Instant::now() + timeout;
            let lock_file = File::options()
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|e| WorkspaceError::from_io_error("Open legacy daemon.lock", &e))?;
            loop {
                match lock_file.try_lock() {
                    Ok(()) => {
                        drop(lock_file);
                        let desc_path = store_root.join(".ket").join("daemon.json");
                        if desc_path.is_file() {
                            refuse_symlink(&desc_path)?;
                            let _ = fs::remove_file(&desc_path);
                        }
                        return Ok(LegacyTransitionOutcome::StoppedLegacyDaemon { previous_addr });
                    }
                    Err(TryLockError::WouldBlock) => {
                        if Instant::now() >= deadline {
                            return Err(WorkspaceError::conflict(format!(
                                "Timed out waiting for competing legacy daemon at {previous_addr} to release {}",
                                lock_path.display()
                            ))
                            .with_next_step("Inspect `ket daemon status` / `ket daemon logs` and stop the legacy process before retrying.")
                            .with_details(json!({
                                "kind": "legacy_daemon_competing_writer",
                                "legacyAddr": previous_addr,
                                "lockPath": lock_path,
                            })));
                        }
                        std::thread::sleep(LEGACY_STOP_POLL_INTERVAL);
                    }
                    Err(TryLockError::Error(e)) => {
                        return Err(WorkspaceError::from_io_error(
                            "Wait for legacy daemon.lock release",
                            &e,
                        ));
                    }
                }
            }
        }
    }
}
