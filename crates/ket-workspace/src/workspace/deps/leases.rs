//! Active dependency generation leases and in-process / cross-process installation coalescing.

use super::state::{inflight_dir, leases_dir, now_unix_secs};
use crate::workspace::lens::canonicalize_best_effort;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex, OnceLock,
    },
};

const DEFAULT_LEASE_TTL_SECS: u64 = 3600;

static NEXT_LEASE_SEQ: AtomicU64 = AtomicU64::new(1);
static INSTALLS_STARTED: AtomicU64 = AtomicU64::new(0);
static COALESCED_WAITERS: AtomicU64 = AtomicU64::new(0);

/// Telemetry snapshot of dependency installation coalescing in the current process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyCoalescingStats {
    pub installs_started: u64,
    pub coalesced_waiters: u64,
}

/// Read current in-process dependency installation coalescing statistics.
pub fn dependency_coalescing_stats() -> DependencyCoalescingStats {
    DependencyCoalescingStats {
        installs_started: INSTALLS_STARTED.load(Ordering::Relaxed),
        coalesced_waiters: COALESCED_WAITERS.load(Ordering::Relaxed),
    }
}

/// Durable active-use lease record protecting a published dependency generation from reclamation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerationLeaseRecord {
    pub lease_id: String,
    pub generation_id: String,
    pub env_fingerprint: String,
    pub ecosystem: String,
    pub dir_name: String,
    pub lens_id: String,
    pub pid: u32,
    pub owner_tag: String,
    pub acquired_at_unix: u64,
    pub expires_at_unix: u64,
}

impl GenerationLeaseRecord {
    /// Return `true` if this lease is unexpired and its owning local process is still alive.
    pub(super) fn is_live(&self, now_unix: u64) -> bool {
        self.expires_at_unix > now_unix && crate::remote::is_local_pid_alive(self.pid)
    }
}

fn process_lease_counts() -> &'static Mutex<BTreeMap<String, usize>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<String, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn lease_key(ket_dir: &Path, generation_id: &str) -> String {
    let canon = canonicalize_best_effort(ket_dir);
    format!("{}::{generation_id}", canon.display())
}

/// RAII lease guard keeping a published dependency environment generation protected while in use.
#[derive(Debug)]
pub struct GenerationLeaseGuard {
    lease_path: PathBuf,
    process_key: String,
    record: GenerationLeaseRecord,
    released: bool,
}

impl GenerationLeaseGuard {
    /// Borrow the durable lease record metadata.
    pub const fn record(&self) -> &GenerationLeaseRecord {
        &self.record
    }

    /// Explicitly release this generation lease before dropping.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let _ = fs::remove_file(&self.lease_path);
        let mut counts = process_lease_counts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.process_key) {
            if *count <= 1 {
                counts.remove(&self.process_key);
            } else {
                *count -= 1;
            }
        }
    }
}

impl Drop for GenerationLeaseGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Acquire a live active-generation lease stored under `.ket/deps-runtime/leases/`.
#[allow(clippy::too_many_arguments)]
pub(super) fn acquire_generation_lease(
    ket_dir: &Path,
    generation_id: &str,
    env_fingerprint: &str,
    ecosystem: &str,
    dir_name: &str,
    lens_id: &str,
    owner_tag: &str,
    ttl_secs: Option<u64>,
) -> Result<GenerationLeaseGuard, String> {
    let dir = leases_dir(ket_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    let seq = NEXT_LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let now = now_unix_secs();
    let ttl = ttl_secs.unwrap_or(DEFAULT_LEASE_TTL_SECS).max(1);
    let lease_id = format!("lease-{pid}-{now}-{seq}");
    let record = GenerationLeaseRecord {
        lease_id: lease_id.clone(),
        generation_id: generation_id.to_owned(),
        env_fingerprint: env_fingerprint.to_owned(),
        ecosystem: ecosystem.to_owned(),
        dir_name: dir_name.to_owned(),
        lens_id: lens_id.to_owned(),
        pid,
        owner_tag: owner_tag.to_owned(),
        acquired_at_unix: now,
        expires_at_unix: now.saturating_add(ttl),
    };
    let lease_path = dir.join(format!("{lease_id}.json"));
    let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    crate::write_atomic(&lease_path, &bytes)?;

    let process_key = lease_key(ket_dir, generation_id);
    {
        let mut counts = process_lease_counts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *counts.entry(process_key.clone()).or_insert(0) += 1;
    }

    Ok(GenerationLeaseGuard {
        lease_path,
        process_key,
        record,
        released: false,
    })
}

/// Inspect all currently live generation leases strictly read-only.
pub(super) fn active_leases_readonly(ket_dir: &Path, now_unix: u64) -> Vec<GenerationLeaseRecord> {
    let dir = leases_dir(ket_dir);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if let Ok(rec) = serde_json::from_slice::<GenerationLeaseRecord>(&bytes) {
            if rec.is_live(now_unix) {
                out.push(rec);
            }
        }
    }
    out.sort_by(|a, b| a.lease_id.cmp(&b.lease_id));
    out
}

/// Return `true` when `generation_id` has an active in-process or on-disk lease.
pub(super) fn is_generation_leased(ket_dir: &Path, generation_id: &str, now_unix: u64) -> bool {
    let key = lease_key(ket_dir, generation_id);
    if process_lease_counts()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
        .unwrap_or(0)
        > 0
    {
        return true;
    }
    active_leases_readonly(ket_dir, now_unix)
        .iter()
        .any(|rec| rec.generation_id == generation_id)
}

/// Count live active dependency generation leases protecting a store (used by `ket-workspace-host` `#407`/`#412`).
pub fn active_dependency_environment_lease_count(store_root: &Path, now_unix: u64) -> usize {
    let ket_dir = store_root.join(".ket");
    active_leases_readonly(&ket_dir, now_unix).len()
}

/// Reap expired or dead-process generation lease files during crash recovery.
pub(super) fn reap_stale_leases(ket_dir: &Path, now_unix: u64) -> usize {
    let dir = leases_dir(ket_dir);
    let Ok(rd) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut reaped = 0usize;
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_symlink() || !meta.is_file() {
            continue;
        }
        let stale = match fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<GenerationLeaseRecord>(&b).ok())
        {
            Some(rec) => !rec.is_live(now_unix),
            None => true,
        };
        if stale && fs::remove_file(&path).is_ok() {
            reaped += 1;
        }
    }
    reaped
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InflightKey {
    ket_dir: PathBuf,
    ecosystem: String,
    env_fingerprint: String,
}

struct InflightSlot {
    result: Mutex<Option<Result<String, String>>>,
    cv: Condvar,
}

impl InflightSlot {
    const fn new() -> Self {
        Self {
            result: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, res: Result<String, String>) {
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(res);
        self.cv.notify_all();
    }

    fn wait(&self) -> Result<String, String> {
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(ref res) = *guard {
                return res.clone();
            }
            guard = self
                .cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

fn inflight_table() -> &'static Mutex<HashMap<InflightKey, Arc<InflightSlot>>> {
    static TABLE: OnceLock<Mutex<HashMap<InflightKey, Arc<InflightSlot>>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct InflightSlotCleanup {
    key: InflightKey,
    slot: Arc<InflightSlot>,
    completed: bool,
}

impl InflightSlotCleanup {
    fn finish(mut self, result: Result<String, String>) -> Result<String, String> {
        self.completed = true;
        {
            let mut map = inflight_table()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(&self.key);
        }
        self.slot.complete(result.clone());
        result
    }
}

impl Drop for InflightSlotCleanup {
    fn drop(&mut self) {
        if !self.completed {
            let mut map = inflight_table()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(&self.key);
            drop(map);
            self.slot.complete(Err(
                "deps_changed: dependency installation aborted unexpectedly".to_owned(),
            ));
        }
    }
}

/// Acquire a per-fingerprint cross-process file lock so concurrent processes requesting the same
/// environment coalesce while distinct fingerprints proceed concurrently.
pub(super) fn acquire_inflight_file_lock(
    ket_dir: &Path,
    env_fingerprint: &str,
) -> Result<File, String> {
    let dir = inflight_dir(ket_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    let safe_name: String = env_fingerprint
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(96)
        .collect();
    let lock_path = dir.join(format!("{safe_name}.lock"));
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("Open {}: {e}", lock_path.display()))?;
    file.lock()
        .map_err(|e| format!("Lock {}: {e}", lock_path.display()))?;
    Ok(file)
}

/// Execute `install_fn` with in-process single-flight coalescing plus cross-process file locking
/// for `(ket_dir, ecosystem, env_fingerprint)`.
pub(super) fn coalesce_install<F>(
    ket_dir: &Path,
    ecosystem: &str,
    env_fingerprint: &str,
    install_fn: F,
) -> Result<String, String>
where
    F: FnOnce() -> Result<String, String>,
{
    let key = InflightKey {
        ket_dir: canonicalize_best_effort(ket_dir),
        ecosystem: ecosystem.to_owned(),
        env_fingerprint: env_fingerprint.to_owned(),
    };
    let existing = {
        let mut map = inflight_table()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = map.get(&key) {
            Some(Arc::clone(slot))
        } else {
            let slot = Arc::new(InflightSlot::new());
            map.insert(key.clone(), Arc::clone(&slot));
            None
        }
    };
    if let Some(slot) = existing {
        COALESCED_WAITERS.fetch_add(1, Ordering::Relaxed);
        return slot.wait();
    }
    let slot = {
        let map = inflight_table()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&map[&key])
    };
    let guard = InflightSlotCleanup { key, slot, completed: false };
    INSTALLS_STARTED.fetch_add(1, Ordering::Relaxed);
    let _file_lock = match acquire_inflight_file_lock(ket_dir, env_fingerprint) {
        Ok(lock) => lock,
        Err(err) => return guard.finish(Err(err)),
    };
    let result = install_fn();
    guard.finish(result)
}
