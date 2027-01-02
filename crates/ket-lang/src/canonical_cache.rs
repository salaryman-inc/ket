//! Non-authoritative, versioned rendered-output cache for deterministic canonical projection (`#323`).
//!
//! Entries are keyed by:
//! - exact `SHA-512` of the authorized rendered input bytes (post-visibility/post-redaction)
//! - language (`rs`, `ts`)
//! - virtual relative file path
//! - `SHA-512` of effective canonical formatting configuration
//! - language plugin version + pin digest
//! - formatter backend + verified formatter version/binary identity
//! - visibility context (`public:*`, `checkout:*`, `authorized-confidential:*`, `private-lens:*`, `personal:*`)
//!
//! Confidential, private-lens, and personal visibility contexts are strictly isolated in memory
//! and are never written to shared disk caches.

use ket_core::CanonicalVisibilityContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Persisted schema version for `.ket/cache/canonical-projection.json`.
pub const CANONICAL_PROJECTION_CACHE_SCHEMA_VERSION: u32 = 1;

const MAX_CACHE_ENTRIES: usize = 8_192;
const MAX_CACHE_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Composite lookup key for a canonically formatted module output.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalProjectionCacheKey {
    pub rendered_input_sha512: String,
    pub language: String,
    pub file_path: String,
    pub config_digest: String,
    pub plugin_version: String,
    pub formatter_backend: String,
    pub formatter_version: String,
    pub visibility_context: String,
}

/// Cached canonical formatting output paired with provenance digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalProjectionCacheEntry {
    pub code: String,
    pub code_sha512: String,
    pub plugin_version: String,
    pub formatter_backend: String,
    pub formatter_version: String,
}

/// Runtime telemetry counters for [`CanonicalProjectionCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalProjectionCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub total_bytes: usize,
    pub backend_invocations: u64,
}

#[derive(Debug, Clone)]
struct StoredEntry {
    entry: CanonicalProjectionCacheEntry,
    persist_to_disk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedCanonicalEntry {
    key: CanonicalProjectionCacheKey,
    entry: CanonicalProjectionCacheEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedCanonicalCache {
    schema_version: u32,
    entries: Vec<PersistedCanonicalEntry>,
}

#[derive(Debug, Default)]
struct CacheState {
    map: BTreeMap<CanonicalProjectionCacheKey, StoredEntry>,
    order: VecDeque<CanonicalProjectionCacheKey>,
    total_bytes: usize,
    hits: u64,
    misses: u64,
    backend_invocations: u64,
    dirty: bool,
}

impl CacheState {
    fn insert(
        &mut self,
        key: CanonicalProjectionCacheKey,
        entry: CanonicalProjectionCacheEntry,
        persist_to_disk: bool,
    ) {
        let entry_bytes = entry.code.len();
        if entry_bytes > MAX_CACHE_TOTAL_BYTES / 4 {
            return;
        }
        if let Some(existing) = self.map.get_mut(&key) {
            if existing.entry == entry && existing.persist_to_disk == persist_to_disk {
                return;
            }
            self.total_bytes = self.total_bytes.saturating_sub(existing.entry.code.len());
            self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
            existing.entry = entry;
            existing.persist_to_disk = persist_to_disk;
            if persist_to_disk {
                self.dirty = true;
            }
            return;
        }
        while self.map.len() >= MAX_CACHE_ENTRIES
            || self.total_bytes.saturating_add(entry_bytes) > MAX_CACHE_TOTAL_BYTES
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.entry.code.len());
                if removed.persist_to_disk {
                    self.dirty = true;
                }
            }
        }
        self.order.push_back(key.clone());
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.map.insert(
            key,
            StoredEntry {
                entry,
                persist_to_disk,
            },
        );
        if persist_to_disk {
            self.dirty = true;
        }
    }
}

/// Bounded in-memory and optional disk-backed cache for canonical projection outputs.
#[derive(Debug)]
pub struct CanonicalProjectionCache {
    path: Option<PathBuf>,
    read_only: bool,
    state: Mutex<CacheState>,
}

impl Default for CanonicalProjectionCache {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl CanonicalProjectionCache {
    /// Create a bounded in-memory canonical projection cache.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            read_only: false,
            state: Mutex::new(CacheState::default()),
        }
    }

    /// Open a non-authoritative disk-backed canonical projection cache at `path`.
    ///
    /// Corrupt, mismatched-schema, or symlinked cache files are ignored cleanly.
    pub fn open(path: PathBuf, read_only: bool) -> Self {
        let mut state = CacheState::default();
        if !path_has_symlink_component(&path) {
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(persisted) = serde_json::from_slice::<PersistedCanonicalCache>(&bytes) {
                    if persisted.schema_version == CANONICAL_PROJECTION_CACHE_SCHEMA_VERSION {
                        for item in persisted.entries {
                            let valid = item.entry.code_sha512
                                == crate::sha512_hex(item.entry.code.as_bytes())
                                && item.entry.plugin_version == item.key.plugin_version
                                && item.entry.formatter_backend == item.key.formatter_backend
                                && item.entry.formatter_version == item.key.formatter_version
                                && !item.key.visibility_context.starts_with("authorized-confidential:")
                                && !item.key.visibility_context.starts_with("private-lens:")
                                && !item.key.visibility_context.starts_with("personal:");
                            if valid {
                                state.insert(item.key, item.entry, true);
                            }
                        }
                        state.dirty = false;
                    }
                }
            }
        }
        Self {
            path: Some(path),
            read_only,
            state: Mutex::new(state),
        }
    }

    /// Look up a cached canonical projection output by its exact composite key.
    pub fn get(
        &self,
        key: &CanonicalProjectionCacheKey,
    ) -> Option<CanonicalProjectionCacheEntry> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(found) = guard.map.get(key) {
            let entry = found.entry.clone();
            guard.hits = guard.hits.saturating_add(1);
            Some(entry)
        } else {
            guard.misses = guard.misses.saturating_add(1);
            None
        }
    }

    /// Insert a formatted output under `key`, honoring `visibility.allow_shared_disk_cache`.
    pub fn put(
        &self,
        key: CanonicalProjectionCacheKey,
        entry: CanonicalProjectionCacheEntry,
        visibility: &CanonicalVisibilityContext,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(key, entry, visibility.allow_shared_disk_cache);
    }

    /// Record a live language-plugin formatter backend invocation.
    pub fn record_backend_invocation(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.backend_invocations = guard.backend_invocations.saturating_add(1);
    }

    /// Return current hit/miss/invocation/size statistics.
    pub fn stats(&self) -> CanonicalProjectionCacheStats {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CanonicalProjectionCacheStats {
            hits: guard.hits,
            misses: guard.misses,
            entries: guard.map.len(),
            total_bytes: guard.total_bytes,
            backend_invocations: guard.backend_invocations,
        }
    }

    /// Atomically persist shared non-confidential cache entries to disk when writable.
    pub fn flush(&self) -> Result<(), String> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if self.read_only {
            return Ok(());
        }
        let snapshot = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.dirty {
                return Ok(());
            }
            guard.dirty = false;
            PersistedCanonicalCache {
                schema_version: CANONICAL_PROJECTION_CACHE_SCHEMA_VERSION,
                entries: guard
                    .map
                    .iter()
                    .filter(|(_, stored)| stored.persist_to_disk)
                    .map(|(k, stored)| PersistedCanonicalEntry {
                        key: k.clone(),
                        entry: stored.entry.clone(),
                    })
                    .collect(),
            }
        };
        write_cache_atomic(path, &snapshot)
    }
}

fn path_has_symlink_component(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

fn write_cache_atomic(path: &Path, payload: &PersistedCanonicalCache) -> Result<(), String> {
    if path_has_symlink_component(path) {
        return Err(format!(
            "Refusing to write canonical projection cache through symlink {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid canonical projection cache path".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| format!("Create canonical cache dir: {e}"))?;
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| format!("Serialize canonical projection cache: {e}"))?;
    let tmp = parent.join(format!(
        ".canonical-projection-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::write(&tmp, &bytes).map_err(|e| format!("Write canonical cache temp file: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Rename canonical cache file: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::BodyOnlyExportPolicy;
    use std::collections::BTreeSet;

    fn sample_key(vis: &str, ver: &str) -> CanonicalProjectionCacheKey {
        CanonicalProjectionCacheKey {
            rendered_input_sha512: "aa".repeat(64),
            language: "rs".to_owned(),
            file_path: "src/lib.rs".to_owned(),
            config_digest: "bb".repeat(64),
            plugin_version: "1.0.0:cc".to_owned(),
            formatter_backend: "builtin".to_owned(),
            formatter_version: ver.to_owned(),
            visibility_context: vis.to_owned(),
        }
    }

    fn sample_entry(code: &str, ver: &str) -> CanonicalProjectionCacheEntry {
        CanonicalProjectionCacheEntry {
            code: code.to_owned(),
            code_sha512: crate::sha512_hex(code.as_bytes()),
            plugin_version: "1.0.0:cc".to_owned(),
            formatter_backend: "builtin".to_owned(),
            formatter_version: ver.to_owned(),
        }
    }

    #[test]
    fn persists_public_entries_and_excludes_confidential_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("canonical-projection.json");
        let cache = CanonicalProjectionCache::open(cache_path.clone(), false);

        let pub_vis = CanonicalVisibilityContext::public(BodyOnlyExportPolicy::ContractStubs);
        let pub_key = sample_key(pub_vis.key_string(), "ket-rust-fmt-v1");
        cache.put(
            pub_key.clone(),
            sample_entry("pub fn a() -> i32 {\n    1\n}\n", "ket-rust-fmt-v1"),
            &pub_vis,
        );

        let conf_vis = CanonicalVisibilityContext::authorized_lens(
            true,
            false,
            &BTreeSet::from(["secret_fn".to_owned()]),
        );
        let conf_key = sample_key(conf_vis.key_string(), "ket-rust-fmt-v1");
        cache.put(
            conf_key.clone(),
            sample_entry("pub fn secret() -> i32 {\n    42\n}\n", "ket-rust-fmt-v1"),
            &conf_vis,
        );
        cache.flush().unwrap();

        let disk_raw = fs::read_to_string(&cache_path).unwrap();
        assert!(disk_raw.contains("pub fn a()"));
        assert!(!disk_raw.contains("pub fn secret()"));

        let reopened = CanonicalProjectionCache::open(cache_path, true);
        assert!(reopened.get(&pub_key).is_some());
        assert!(reopened.get(&conf_key).is_none());

        let upgraded_key = sample_key(pub_vis.key_string(), "ket-rust-fmt-v2");
        assert!(reopened.get(&upgraded_key).is_none());
    }
}
