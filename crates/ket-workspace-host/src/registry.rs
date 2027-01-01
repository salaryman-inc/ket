//! Disposable, non-authoritative store registry with atomic persistence and
//! automatic corruption/loss tolerance.
//!
//! The registry stores only routing hints (canonical store identity, observed aliases,
//! last-seen genesis `workspace_id` hint, discovery trigger, and stat metadata). It NEVER
//! stores private keys, credentials, graphs, audit logs, tracks, proposals, or capability
//! policies. Deleting or corrupting the registry file never loses repository state; every
//! repository is lazily rediscovered on demand on first access or clone.

use crate::error::HostError;
use crate::identity::{CanonicalStoreId, DiscoveryResolution, DiscoveryTrigger, StoreFingerprint};
use ket_workspace::write_atomic;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Schema version for the disposable registry JSON cache file.
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Non-authoritative routing and diagnostic metadata for one registered store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryEntry {
    pub store_id: CanonicalStoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub trigger: DiscoveryTrigger,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub aliases: BTreeSet<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fingerprint: Option<StoreFingerprint>,
    pub registered_at_unix: u64,
    pub last_accessed_unix: u64,
}

/// Persisted representation of the disposable store registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySnapshot {
    pub schema_version: u32,
    pub entries: BTreeMap<String, RegistryEntry>,
}

impl Default for RegistrySnapshot {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// Outcome of loading a disposable registry file from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryLoadStatus {
    /// In-memory registry with no backing file configured.
    InMemory,
    /// Loaded cleanly from an existing disposable registry file.
    Loaded,
    /// Registry file was absent; started empty for lazy rediscovery.
    MissingStartedEmpty,
    /// Registry file was corrupt or unreadable; safely reset empty for lazy rediscovery.
    CorruptResetEmpty,
}

/// Disposable multi-repository routing registry.
#[derive(Debug)]
pub struct DisposableRegistry {
    backing_path: Option<PathBuf>,
    load_status: RegistryLoadStatus,
    entries: BTreeMap<String, RegistryEntry>,
    workspace_index: BTreeMap<String, BTreeSet<String>>,
}

impl DisposableRegistry {
    /// Create an in-memory disposable registry (e.g. for hosted `ket-server` or tests).
    pub const fn in_memory() -> Self {
        Self {
            backing_path: None,
            load_status: RegistryLoadStatus::InMemory,
            entries: BTreeMap::new(),
            workspace_index: BTreeMap::new(),
        }
    }

    /// Load a disposable registry from `path`, gracefully starting empty if the file is
    /// missing, truncated, or corrupted JSON.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let Ok(raw) = fs::read(&path) else {
            return Self {
                backing_path: Some(path),
                load_status: RegistryLoadStatus::MissingStartedEmpty,
                entries: BTreeMap::new(),
                workspace_index: BTreeMap::new(),
            };
        };
        match serde_json::from_slice::<RegistrySnapshot>(&raw) {
            Ok(snapshot) if snapshot.schema_version == REGISTRY_SCHEMA_VERSION => {
                let mut reg = Self {
                    backing_path: Some(path),
                    load_status: RegistryLoadStatus::Loaded,
                    entries: BTreeMap::new(),
                    workspace_index: BTreeMap::new(),
                };
                for (_, entry) in snapshot.entries {
                    let key = entry.store_id.as_key();
                    if let Some(ref ws_id) = entry.workspace_id {
                        reg.workspace_index
                            .entry(ws_id.clone())
                            .or_default()
                            .insert(key.clone());
                    }
                    reg.entries.insert(key, entry);
                }
                reg
            }
            _ => Self {
                backing_path: Some(path),
                load_status: RegistryLoadStatus::CorruptResetEmpty,
                entries: BTreeMap::new(),
                workspace_index: BTreeMap::new(),
            },
        }
    }

    /// Return how this disposable registry was initialized.
    pub const fn load_status(&self) -> RegistryLoadStatus {
        self.load_status
    }

    /// Return the optional on-disk cache path for this disposable registry.
    pub fn backing_path(&self) -> Option<&Path> {
        self.backing_path.as_deref()
    }

    /// Number of currently indexed repositories.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when no repositories are currently registered.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up an entry by canonical store identifier.
    pub fn get(&self, store_id: &CanonicalStoreId) -> Option<&RegistryEntry> {
        self.entries.get(&store_id.as_key())
    }

    /// Look up an entry by canonical string key.
    pub fn get_by_key(&self, store_key: &str) -> Option<&RegistryEntry> {
        self.entries.get(store_key)
    }

    /// List all registered entries in deterministic key order.
    pub fn list(&self) -> Vec<RegistryEntry> {
        self.entries.values().cloned().collect()
    }

    /// Resolve a stable genesis `workspace_id` (`ket-ws-v1:...`) to its canonical store ID.
    ///
    /// Returns [`HostError::AmbiguousWorkspaceId`] if multiple independent local clones
    /// share the same genesis identity.
    pub fn resolve_by_workspace_id(
        &self,
        workspace_id: &str,
    ) -> Result<Option<CanonicalStoreId>, HostError> {
        let Some(keys) = self.workspace_index.get(workspace_id) else {
            return Ok(None);
        };
        if keys.is_empty() {
            return Ok(None);
        }
        if keys.len() > 1 {
            return Err(HostError::AmbiguousWorkspaceId {
                workspace_id: workspace_id.to_owned(),
                candidates: keys.iter().cloned().collect(),
            });
        }
        let only_key = keys.iter().next().expect("checked non-empty");
        Ok(self.entries.get(only_key).map(|e| e.store_id.clone()))
    }

    /// Record or update a local discovery resolution in the disposable registry.
    pub fn upsert_local_discovery(
        &mut self,
        resolution: &DiscoveryResolution,
        trigger: DiscoveryTrigger,
        now_unix: u64,
    ) -> RegistryEntry {
        let key = resolution.store_id.as_key();
        let old_ws_id = self
            .entries
            .get(&key)
            .and_then(|existing| existing.workspace_id.clone());

        let entry = self
            .entries
            .entry(key.clone())
            .and_modify(|existing| {
                if resolution.workspace_id.is_some() {
                    existing.workspace_id.clone_from(&resolution.workspace_id);
                }
                existing.last_fingerprint = Some(resolution.fingerprint.clone());
                existing.last_accessed_unix = now_unix;
                if resolution.resolved_from_alias {
                    existing.aliases.insert(resolution.requested_path.clone());
                }
                if let Some(ref lens) = resolution.lens_root {
                    existing.aliases.insert(lens.clone());
                }
            })
            .or_insert_with(|| {
                let mut aliases = BTreeSet::new();
                if resolution.resolved_from_alias {
                    aliases.insert(resolution.requested_path.clone());
                }
                if let Some(ref lens) = resolution.lens_root {
                    aliases.insert(lens.clone());
                }
                RegistryEntry {
                    store_id: resolution.store_id.clone(),
                    workspace_id: resolution.workspace_id.clone(),
                    trigger,
                    aliases,
                    last_fingerprint: Some(resolution.fingerprint.clone()),
                    registered_at_unix: now_unix,
                    last_accessed_unix: now_unix,
                }
            })
            .clone();

        if old_ws_id != entry.workspace_id {
            if let Some(prev) = old_ws_id {
                self.remove_workspace_index_entry(&prev, &key);
            }
            if let Some(ref next) = entry.workspace_id {
                self.workspace_index
                    .entry(next.clone())
                    .or_default()
                    .insert(key);
            }
        } else if let Some(ref ws_id) = entry.workspace_id {
            self.workspace_index
                .entry(ws_id.clone())
                .or_default()
                .insert(key);
        }

        entry
    }

    /// Record or update a canonical store (local or hosted) in the disposable registry.
    pub fn upsert_store(
        &mut self,
        store_id: CanonicalStoreId,
        workspace_id: Option<String>,
        trigger: DiscoveryTrigger,
        now_unix: u64,
    ) -> RegistryEntry {
        let key = store_id.as_key();
        let old_ws_id = self
            .entries
            .get(&key)
            .and_then(|existing| existing.workspace_id.clone());

        let entry = if let Some(existing) = self.entries.get_mut(&key) {
            if let Some(ws_id) = workspace_id {
                existing.workspace_id = Some(ws_id);
            }
            existing.last_accessed_unix = now_unix;
            existing.clone()
        } else {
            let fresh = RegistryEntry {
                store_id,
                workspace_id,
                trigger,
                aliases: BTreeSet::new(),
                last_fingerprint: None,
                registered_at_unix: now_unix,
                last_accessed_unix: now_unix,
            };
            self.entries.insert(key.clone(), fresh.clone());
            fresh
        };

        if old_ws_id != entry.workspace_id {
            if let Some(prev) = old_ws_id {
                self.remove_workspace_index_entry(&prev, &key);
            }
        }
        if let Some(ref ws_id) = entry.workspace_id {
            self.workspace_index
                .entry(ws_id.clone())
                .or_default()
                .insert(key);
        }

        entry
    }

    /// Update the cached genesis `workspace_id` hint for an already registered store.
    pub fn update_workspace_id(&mut self, store_id: &CanonicalStoreId, workspace_id: String) {
        let key = store_id.as_key();
        let old_ws_id = self.entries.get(&key).and_then(|e| e.workspace_id.clone());
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.workspace_id = Some(workspace_id.clone());
        }
        if let Some(prev) = old_ws_id {
            if prev != workspace_id {
                self.remove_workspace_index_entry(&prev, &key);
            }
        }
        self.workspace_index
            .entry(workspace_id)
            .or_default()
            .insert(key);
    }

    /// Remove an entry (for example after deletion or move detection).
    pub fn remove(&mut self, store_id: &CanonicalStoreId) -> Option<RegistryEntry> {
        let key = store_id.as_key();
        let removed = self.entries.remove(&key)?;
        if let Some(ref ws_id) = removed.workspace_id {
            self.remove_workspace_index_entry(ws_id, &key);
        }
        Some(removed)
    }

    /// Clear every entry from memory (and persist empty snapshot if backed on disk).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.workspace_index.clear();
    }

    /// Capture a serializable snapshot of this disposable registry.
    pub fn snapshot(&self) -> RegistrySnapshot {
        RegistrySnapshot {
            schema_version: REGISTRY_SCHEMA_VERSION,
            entries: self.entries.clone(),
        }
    }

    /// Atomically persist the disposable registry snapshot when a backing path is configured.
    pub fn persist(&self) -> Result<(), HostError> {
        let Some(ref path) = self.backing_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| HostError::RegistryIo {
                path: path.clone(),
                message: err.to_string(),
            })?;
        }
        let encoded = serde_json::to_vec_pretty(&self.snapshot()).map_err(|err| {
            HostError::RegistryIo {
                path: path.clone(),
                message: err.to_string(),
            }
        })?;
        write_atomic(path, &encoded).map_err(|message| HostError::RegistryIo {
            path: path.clone(),
            message,
        })
    }

    fn remove_workspace_index_entry(&mut self, workspace_id: &str, store_key: &str) {
        if let Some(set) = self.workspace_index.get_mut(workspace_id) {
            set.remove(store_key);
            if set.is_empty() {
                self.workspace_index.remove(workspace_id);
            }
        }
    }
}
