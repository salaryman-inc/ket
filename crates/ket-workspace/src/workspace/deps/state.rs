//! Durable per-lens and per-ecosystem dependency environment state, failure tracking, and switch journals.

use super::fingerprint::FingerprintInputsSummary;
use crate::workspace::lens::canonicalize_best_effort;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    collections::BTreeMap,
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const DEPS_STATE_SCHEMA_VERSION: u32 = 2;
pub(super) const ENV_META_FILENAME: &str = ".ket-env-meta.json";
const MAX_DEPS_STATE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_FAILURES_BYTES: u64 = 512 * 1024;

const fn default_schema_version() -> u32 {
    DEPS_STATE_SCHEMA_VERSION
}

/// Return current UNIX timestamp in seconds.
pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Provenance and certification level of a resolved dependency environment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentOrigin {
    /// Staged in isolation, validated completely, and published atomically under `.ket/deps/`.
    VerifiedImmutable,
    /// Validated empty environment produced after all manifests for an ecosystem were removed.
    EmptyVerified,
    /// Initial host workspace baseline preserved for compatibility without package certification.
    HostUnverified,
    /// No environment is currently provisioned or matched.
    #[default]
    Unprovisioned,
}

impl EnvironmentOrigin {
    /// Return `true` only when Ket staged and validated this environment itself.
    pub const fn is_certified(self) -> bool {
        matches!(self, Self::VerifiedImmutable | Self::EmptyVerified)
    }

    /// Return `true` when relying on unverified host assumptions.
    pub const fn is_host_unverified(self) -> bool {
        matches!(self, Self::HostUnverified)
    }
}

/// Durable immutable metadata record for a published dependency environment generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentRecord {
    pub generation_id: String,
    pub env_fingerprint: String,
    pub manifest_fingerprint: String,
    pub ecosystem: String,
    pub dir_name: String,
    pub origin: EnvironmentOrigin,
    pub certified: bool,
    pub validated: bool,
    pub created_at_unix: u64,
    pub artifact_digest_sha384: String,
    pub inputs: FingerprintInputsSummary,
}

/// Sanitized provisioning, validation, or generation-switch failure record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisioningFailure {
    pub ecosystem: String,
    pub desired_fingerprint: String,
    pub stage: String,
    pub message: String,
    pub rolled_back: bool,
    pub occurred_at_unix: u64,
}

/// Durable per-lens, per-ecosystem desired and active environment tracking record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensEcosystemBinding {
    pub desired_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_generation: Option<String>,
    #[serde(default)]
    pub origin: EnvironmentOrigin,
    #[serde(default)]
    pub certified: bool,
    #[serde(default)]
    pub drifted: bool,
    #[serde(default)]
    pub updated_at_unix: u64,
}

/// Durable per-lens environment state persisted independently of process lifetime.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensDepsState {
    pub lens_id: String,
    pub lens_path: String,
    #[serde(default)]
    pub ecosystems: BTreeMap<String, LensEcosystemBinding>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

/// On-disk crash-recovery switch journal written before updating a lens's active generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SwitchJournalEntry {
    pub(super) lens_id: String,
    pub(super) lens_path: String,
    pub(super) ecosystem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) previous_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) previous_generation: Option<String>,
    pub(super) target_fingerprint: String,
    pub(super) target_generation: String,
    pub(super) target_dir_name: String,
    pub(super) pid: u32,
    pub(super) started_at_unix: u64,
}

/// Durable `.ket/deps-state.json` v2 structure, preserving legacy v1 `installations` and `last_synced`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct State {
    #[serde(default)]
    pub(super) installations: BTreeMap<String, String>,
    #[serde(default)]
    pub(super) last_synced: BTreeMap<String, String>,
    #[serde(default = "default_schema_version", rename = "schemaVersion")]
    pub(super) schema_version: u32,
    #[serde(default, rename = "nextGenerationSeq")]
    pub(super) next_generation_seq: u64,
    #[serde(default)]
    pub(super) environments: BTreeMap<String, EnvironmentRecord>,
    #[serde(default, rename = "fingerprintToGeneration")]
    pub(super) fingerprint_to_generation: BTreeMap<String, String>,
    #[serde(default)]
    pub(super) lenses: BTreeMap<String, LensDepsState>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            installations: BTreeMap::new(),
            last_synced: BTreeMap::new(),
            schema_version: DEPS_STATE_SCHEMA_VERSION,
            next_generation_seq: 0,
            environments: BTreeMap::new(),
            fingerprint_to_generation: BTreeMap::new(),
            lenses: BTreeMap::new(),
        }
    }
}

impl State {
    /// Allocate the next monotonic generation identifier (`g1`, `g2`, ...).
    pub(super) fn allocate_generation_id(&mut self) -> String {
        self.next_generation_seq = self.next_generation_seq.saturating_add(1);
        format!("g{}", self.next_generation_seq)
    }

    /// Resolve the generation identifier for `env_fingerprint`, upgrading legacy v1 entries if needed.
    pub(super) fn generation_id_for_fingerprint(&self, env_fingerprint: &str) -> Option<String> {
        if let Some(gen_id) = self.fingerprint_to_generation.get(env_fingerprint) {
            return Some(gen_id.clone());
        }
        self.installations
            .get(env_fingerprint)
            .and_then(|dir_name| dir_name.strip_prefix(&format!("{env_fingerprint}-")))
            .map(ToOwned::to_owned)
    }
}

/// Persisted sidecar `.ket/deps-runtime/failures.json` exposing provisioning failures without
/// mutating `.ket/deps-state.json` on failed or rolled-back syncs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FailuresState {
    #[serde(default)]
    pub(super) lenses: BTreeMap<String, BTreeMap<String, ProvisioningFailure>>,
}

/// Strictly non-mutating snapshot of persisted `.ket/deps-state.json`, failures, and installed caches.
#[derive(Debug, Clone, Default)]
pub(crate) struct DepsPersistedSnapshot {
    pub(crate) installations: BTreeMap<String, String>,
    pub(crate) last_synced: BTreeMap<String, String>,
    pub(crate) lenses: BTreeMap<String, LensDepsState>,
    pub(crate) failures: BTreeMap<String, BTreeMap<String, ProvisioningFailure>>,
}

/// Return the sibling runtime directory `.ket/deps-runtime` on the same filesystem as `.ket/deps`.
pub(super) fn runtime_dir(ket_dir: &Path) -> PathBuf {
    ket_dir.join("deps-runtime")
}

/// Return the staging directory `.ket/deps-runtime/staging`.
pub(super) fn staging_dir(ket_dir: &Path) -> PathBuf {
    runtime_dir(ket_dir).join("staging")
}

/// Return the per-fingerprint cross-process inflight lock directory `.ket/deps-runtime/inflight`.
pub(super) fn inflight_dir(ket_dir: &Path) -> PathBuf {
    runtime_dir(ket_dir).join("inflight")
}

/// Return the active generation lease directory `.ket/deps-runtime/leases`.
pub(super) fn leases_dir(ket_dir: &Path) -> PathBuf {
    runtime_dir(ket_dir).join("leases")
}

/// Return the switch journal directory `.ket/deps-runtime/journal`.
pub(super) fn journal_dir(ket_dir: &Path) -> PathBuf {
    runtime_dir(ket_dir).join("journal")
}

/// Return the failure diagnostic sidecar file `.ket/deps-runtime/failures.json`.
pub(super) fn failures_path(ket_dir: &Path) -> PathBuf {
    runtime_dir(ket_dir).join("failures.json")
}

/// Return the deterministic durable `(lens_id, normalized_lens_path)` for `lens_dir`.
pub(crate) fn canonical_lens_identity(
    source_root: &Path,
    lens_dir: Option<&Path>,
) -> (String, String) {
    let canon_source = canonicalize_best_effort(source_root);
    let target = lens_dir.map_or_else(|| canon_source.clone(), canonicalize_best_effort);
    let normalized = target.to_string_lossy().replace('\\', "/");
    if target == canon_source {
        ("workspace".to_owned(), normalized)
    } else {
        let digest = hex::encode(Sha384::digest(format!("ket-lens-v1:{normalized}")));
        (format!("lens-{}", &digest[..16]), normalized)
    }
}

/// Validate a published environment directory name strictly (`<hash>-<alnum-dash>`).
pub(super) fn is_valid_published_dir_name(hash: &str, name: &str) -> bool {
    name.starts_with(&format!("{hash}-"))
        && name.len() > hash.len() + 1
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Read `.ket/deps-runtime/failures.json` strictly read-only without mutating disk.
pub(super) fn read_failures_readonly(ket_dir: &Path) -> FailuresState {
    let path = failures_path(ket_dir);
    let Ok((file, meta)) = ket_lang::filesystem::open_regular_file_nonblocking_nofollow(&path)
    else {
        return FailuresState::default();
    };
    if meta.len() > MAX_FAILURES_BYTES {
        return FailuresState::default();
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(16 * 1024));
    if file
        .take(MAX_FAILURES_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_FAILURES_BYTES
    {
        return FailuresState::default();
    }
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// Inspect `.ket/deps-state.json` strictly read-only without creating locks or directories,
/// rejecting symlinks/reparse points/FIFOs and enforcing a hard byte cap.
pub(crate) fn read_deps_state_readonly(ket_dir: &Path) -> Result<DepsPersistedSnapshot, String> {
    let state_path = ket_dir.join("deps-state.json");
    let deps_dir = ket_dir.join("deps");
    if let Ok(meta) = fs::symlink_metadata(&deps_dir) {
        if ket_lang::filesystem::is_meta_link_or_reparse(&meta) || !meta.is_dir() {
            return Err("Unsafe dependency state symlink or non-directory at .ket/deps".into());
        }
    }
    let failures = read_failures_readonly(ket_dir).lenses;
    let (file, meta) =
        match ket_lang::filesystem::open_regular_file_nonblocking_nofollow(&state_path) {
            Ok(pair) => pair,
            Err(err) if err.kind == ket_lang::MaterializationErrorKind::NotFound => {
                return Ok(DepsPersistedSnapshot {
                    failures,
                    ..DepsPersistedSnapshot::default()
                });
            }
            Err(err) if err.kind == ket_lang::MaterializationErrorKind::ContainmentViolation => {
                return Err(format!(
                    "Unsafe dependency state symlink or non-regular file: {err}"
                ));
            }
            Err(err) if err.kind == ket_lang::MaterializationErrorKind::PermissionDenied => {
                return Err(format!("Permission denied reading deps-state.json: {err}"));
            }
            Err(err) => return Err(err.to_string()),
        };
    if meta.len() > MAX_DEPS_STATE_BYTES {
        return Err(format!(
            "Size limit exceeded reading deps-state.json (max {MAX_DEPS_STATE_BYTES} B)"
        ));
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_DEPS_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_DEPS_STATE_BYTES {
        return Err(format!(
            "Size limit exceeded reading deps-state.json (max {MAX_DEPS_STATE_BYTES} B)"
        ));
    }
    let parsed: State = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid deps-state.json: {e}"))?;
    Ok(DepsPersistedSnapshot {
        installations: parsed.installations,
        last_synced: parsed.last_synced,
        lenses: parsed.lenses,
        failures,
    })
}

/// Check whether `hash` has a valid non-symlink installation directory under `.ket/deps/`.
pub(crate) fn is_dep_hash_installed(
    ket_dir: &Path,
    snapshot: &DepsPersistedSnapshot,
    hash: &str,
) -> bool {
    let Some(name) = snapshot.installations.get(hash) else {
        return false;
    };
    if !is_valid_published_dir_name(hash, name) {
        return false;
    }
    let dir = ket_dir.join("deps").join(name);
    if !dir.is_dir() || dir.is_symlink() {
        return false;
    }
    let meta_path = dir.join(ENV_META_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&meta_path) {
        if meta.is_symlink() || !meta.is_file() {
            return false;
        }
        let Ok(raw) = fs::read(&meta_path) else {
            return false;
        };
        let Ok(rec) = serde_json::from_slice::<EnvironmentRecord>(&raw) else {
            return false;
        };
        return rec.validated && rec.env_fingerprint == hash && rec.dir_name == *name;
    }
    true
}
