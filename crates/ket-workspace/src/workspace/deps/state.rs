//! Durable per-lens and per-ecosystem dependency environment state, integrity verification,
//! failure tracking, and switch journals.

use super::fingerprint::FingerprintInputsSummary;
use crate::workspace::lens::canonicalize_best_effort;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha384};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const DEPS_STATE_SCHEMA_VERSION: u32 = 2;
pub(super) const ENV_META_FILENAME: &str = ".ket-env-meta.json";
pub(super) const STAGING_INCOMPLETE_MARKER: &str = ".ket-staging-incomplete";
const MAX_DEPS_STATE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ENV_META_BYTES: u64 = 512 * 1024;
const MAX_FAILURES_BYTES: u64 = 512 * 1024;
const MAX_VALIDATED_ENTRIES: usize = 50_000;

const fn default_legacy_schema_version() -> u32 {
    1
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
    #[serde(default = "default_legacy_schema_version", rename = "schemaVersion")]
    pub(super) schema_version: u32,
    #[serde(default, rename = "nextGenerationSeq")]
    pub(super) next_generation_seq: u64,
    #[serde(default)]
    pub(super) environments: BTreeMap<String, EnvironmentRecord>,
    #[serde(default, rename = "fingerprintToGeneration")]
    pub(super) fingerprint_to_generation: BTreeMap<String, String>,
    #[serde(default, rename = "legacyInstallations", skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub(super) legacy_installations: std::collections::BTreeSet<String>,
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
            legacy_installations: std::collections::BTreeSet::new(),
            lenses: BTreeMap::new(),
        }
    }
}

impl State {
    /// Upgrade a legacy v1 state in-place before writing v2 metadata, preserving genuine
    /// pre-existing legacy installation hashes so they stay distinct from modern generations.
    pub(super) fn upgrade_legacy_schema_before_write(&mut self, ket_dir: &Path) {
        if self.schema_version < DEPS_STATE_SCHEMA_VERSION {
            for (hash, dir_name) in &self.installations {
                if self.fingerprint_to_generation.contains_key(hash)
                    || self
                        .environments
                        .values()
                        .any(|rec| rec.env_fingerprint == *hash || rec.dir_name == *dir_name)
                {
                    continue;
                }
                let meta_path = ket_dir.join("deps").join(dir_name).join(ENV_META_FILENAME);
                if matches!(
                    ket_lang::filesystem::open_regular_file_nonblocking_nofollow(&meta_path),
                    Err(ref e) if e.kind == ket_lang::MaterializationErrorKind::NotFound
                ) {
                    self.legacy_installations.insert(hash.clone());
                }
            }
            self.schema_version = DEPS_STATE_SCHEMA_VERSION;
        }
    }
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
    pub(crate) schema_version: u32,
    pub(crate) installations: BTreeMap<String, String>,
    pub(crate) last_synced: BTreeMap<String, String>,
    pub(crate) environments: BTreeMap<String, EnvironmentRecord>,
    pub(crate) fingerprint_to_generation: BTreeMap<String, String>,
    pub(crate) legacy_installations: std::collections::BTreeSet<String>,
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

fn dir_exists_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn dir_has_entries(path: &Path) -> bool {
    fs::read_dir(path)
        .ok()
        .and_then(|mut rd| rd.next())
        .is_some()
}

fn package_json_declares_dependencies(root: &Path) -> bool {
    let pkg_path = root.join("package.json");
    let Ok(bytes) = fs::read(&pkg_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    for field in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if val
            .get(field)
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
        {
            return true;
        }
    }
    false
}

fn cargo_manifest_declares_external_dependencies(root: &Path) -> bool {
    if let Ok(lock) = fs::read_to_string(root.join("Cargo.lock")) {
        let pkg_count = lock
            .lines()
            .filter(|l| l.trim() == "[[package]]")
            .count();
        if pkg_count > 1 {
            return true;
        }
    }
    let Ok(toml_text) = fs::read_to_string(root.join("Cargo.toml")) else {
        return false;
    };
    let Ok(parsed) = toml_text.parse::<toml::Value>() else {
        return false;
    };
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if parsed
            .get(section)
            .and_then(toml::Value::as_table)
            .is_some_and(|t| !t.is_empty())
        {
            return true;
        }
    }
    false
}

fn is_allowed_venv_python_symlink(rel: &str, target: &Path) -> bool {
    (rel.starts_with(".venv/bin/")
        || rel.starts_with("venv/bin/")
        || rel.starts_with(".venv/Scripts/")
        || rel.starts_with("venv/Scripts/"))
        && target.is_file()
        && target
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().starts_with("python"))
}

/// Validate directory containment, reject unsafe or incomplete entries, and compute a full
/// content + symlink-target SHA-384 artifact digest (excluding root `.ket-env-meta.json`).
pub(super) fn validate_tree_containment_and_digest(root: &Path) -> Result<String, String> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| format!("Stat environment root {}: {e}", root.display()))?;
    if ket_lang::filesystem::is_meta_link_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Err(format!(
            "environment root '{}' is not a real directory",
            root.display()
        ));
    }
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("Canonicalize environment root: {e}"))?;
    let mut stack = vec![root.to_path_buf()];
    let mut entries: Vec<(String, u8, u64, [u8; 48])> = Vec::new();

    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir)
            .map_err(|e| format!("Read environment directory {}: {e}", dir.display()))?;
        for item in rd {
            let item = item.map_err(|e| e.to_string())?;
            let path = item.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("Stat environment path {}: {e}", path.display()))?;
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if rel == ENV_META_FILENAME {
                continue;
            }
            if rel == STAGING_INCOMPLETE_MARKER
                || rel.ends_with(&format!("/{STAGING_INCOMPLETE_MARKER}"))
            {
                return Err(format!(
                    "staged installation left incomplete marker '{rel}'"
                ));
            }
            if entries.len() >= MAX_VALIDATED_ENTRIES {
                return Err(format!(
                    "environment exceeded maximum validated entry cap ({MAX_VALIDATED_ENTRIES})"
                ));
            }
            if ket_lang::filesystem::is_meta_link_or_reparse(&meta) {
                let raw_target = fs::read_link(&path).map_err(|e| {
                    format!("unreadable symlink in environment at '{rel}': {e}")
                })?;
                let target = path.canonicalize().map_err(|e| {
                    format!("broken or unreadable symlink in staged install at '{rel}': {e}")
                })?;
                if !target.starts_with(&canon_root)
                    && !is_allowed_venv_python_symlink(&rel, &target)
                {
                    return Err(format!(
                        "symlink escape in staged install at '{rel}' pointing outside staging root"
                    ));
                }
                let normalized_target = if let Ok(rel_target) = target.strip_prefix(&canon_root) {
                    format!("rel:{}", rel_target.to_string_lossy().replace('\\', "/"))
                } else {
                    format!("ext:{}", target.to_string_lossy().replace('\\', "/"))
                };
                let mut lh = Sha384::new();
                lh.update(b"symlink:");
                lh.update(raw_target.to_string_lossy().as_bytes());
                lh.update([0u8]);
                lh.update(normalized_target.as_bytes());
                let digest: [u8; 48] = lh.finalize().into();
                entries.push((rel, 2, 0, digest));
                continue;
            }
            if meta.is_dir() {
                let mut dh = Sha384::new();
                dh.update(b"dir:");
                dh.update(rel.as_bytes());
                let digest: [u8; 48] = dh.finalize().into();
                entries.push((rel, 1, 0, digest));
                stack.push(path);
            } else if meta.is_file() {
                let (mut file, opened_meta) =
                    ket_lang::filesystem::open_regular_file_nonblocking_nofollow(&path).map_err(
                        |e| format!("unable to open regular file '{rel}' for integrity check: {e}"),
                    )?;
                let mut fh = Sha384::new();
                io::copy(&mut file, &mut fh).map_err(|e| {
                    format!("unable to hash file '{rel}' for integrity check: {e}")
                })?;
                let digest: [u8; 48] = fh.finalize().into();
                entries.push((rel, 0, opened_meta.len(), digest));
            } else {
                return Err(format!(
                    "unsafe non-regular filesystem entry in staged install at '{rel}'"
                ));
            }
        }
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha384::new();
    h.update(b"ket-dep-artifact-v3:");
    for (rel, kind, len, entry_digest) in entries {
        h.update((rel.len() as u64).to_be_bytes());
        h.update(rel.as_bytes());
        h.update([kind]);
        h.update(len.to_be_bytes());
        h.update(entry_digest);
    }
    Ok(hex::encode(h.finalize()))
}

/// Validate containment, ecosystem artifact completeness, and compute the artifact content digest.
pub(super) fn validate_install_dir(
    ecosystem_key: &str,
    root: &Path,
    is_empty_env: bool,
) -> Result<String, String> {
    let artifact_digest = validate_tree_containment_and_digest(root)?;
    if is_empty_env {
        return Ok(artifact_digest);
    }
    match ecosystem_key {
        "npm" => {
            let nm = root.join("node_modules");
            let pnp = root.join(".pnp.cjs").is_file() || root.join(".pnp.mjs").is_file();
            if !dir_exists_non_symlink(&nm) && !pnp {
                return Err(
                    "incomplete npm installation: expected node_modules directory or PnP manifest"
                        .into(),
                );
            }
            if !pnp && package_json_declares_dependencies(root) && !dir_has_entries(&nm) {
                return Err(
                    "incomplete npm installation: package.json declares dependencies but node_modules is empty"
                        .into(),
                );
            }
        }
        "python" => {
            let has_env = dir_exists_non_symlink(&root.join(".venv"))
                || dir_exists_non_symlink(&root.join("venv"))
                || dir_exists_non_symlink(&root.join(".uv-cache"))
                || dir_exists_non_symlink(&root.join("site-packages"));
            if !has_env {
                return Err(
                    "incomplete python installation: expected .venv, venv, .uv-cache, or site-packages directory"
                        .into(),
                );
            }
        }
        "cargo" if cargo_manifest_declares_external_dependencies(root) => {
            let cargo_home = root.join(".cargo-home");
            let target_dir = root.join("target");
            let has_artifacts = (dir_exists_non_symlink(&cargo_home)
                && dir_has_entries(&cargo_home))
                || (dir_exists_non_symlink(&target_dir) && dir_has_entries(&target_dir));
            if !has_artifacts {
                return Err(
                    "incomplete cargo installation: external dependencies declared without populated .cargo-home or target"
                        .into(),
                );
            }
        }
        _ => {}
    }
    Ok(artifact_digest)
}

fn is_modern_generation_entry(
    schema_version: u32,
    fingerprint_to_generation: &BTreeMap<String, String>,
    environments: &BTreeMap<String, EnvironmentRecord>,
    legacy_installations: &std::collections::BTreeSet<String>,
    hash: &str,
    dir_name: &str,
) -> bool {
    if fingerprint_to_generation.contains_key(hash)
        || environments
            .values()
            .any(|rec| rec.env_fingerprint == hash || rec.dir_name == dir_name)
    {
        return true;
    }
    schema_version >= DEPS_STATE_SCHEMA_VERSION && !legacy_installations.contains(hash)
}

/// Strictly verify a published generation directory on disk before reuse, activation, leasing, or
/// readiness reporting.
///
/// Modern generations (`schemaVersion >= 2` unless explicitly migrated from v1, or any entry
/// tracked in `environments`/`fingerprintToGeneration`) require a readable, non-symlink
/// `.ket-env-meta.json` and a matching recomputed full-tree content/symlink artifact digest plus
/// ecosystem completeness check. Genuine legacy v1 entries (absent `schemaVersion` and absent
/// metadata) remain reusable only after passing containment verification.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_published_generation_dir(
    ket_dir: &Path,
    schema_version: u32,
    installations: &BTreeMap<String, String>,
    fingerprint_to_generation: &BTreeMap<String, String>,
    environments: &BTreeMap<String, EnvironmentRecord>,
    legacy_installations: &std::collections::BTreeSet<String>,
    hash: &str,
) -> Option<(PathBuf, String, String)> {
    let name = installations.get(hash)?;
    if !is_valid_published_dir_name(hash, name) {
        return None;
    }
    let dir = ket_dir.join("deps").join(name);
    let dir_meta = fs::symlink_metadata(&dir).ok()?;
    if ket_lang::filesystem::is_meta_link_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return None;
    }

    let modern = is_modern_generation_entry(
        schema_version,
        fingerprint_to_generation,
        environments,
        legacy_installations,
        hash,
        name,
    );
    let meta_path = dir.join(ENV_META_FILENAME);
    match ket_lang::filesystem::open_regular_file_nonblocking_nofollow(&meta_path) {
        Ok((file, meta)) => {
            if meta.len() > MAX_ENV_META_BYTES {
                return None;
            }
            let mut raw = Vec::with_capacity((meta.len() as usize).min(16 * 1024));
            file.take(MAX_ENV_META_BYTES + 1)
                .read_to_end(&mut raw)
                .ok()?;
            if raw.len() as u64 > MAX_ENV_META_BYTES {
                return None;
            }
            let rec: EnvironmentRecord = serde_json::from_slice(&raw).ok()?;
            if !rec.validated
                || !rec.certified
                || rec.env_fingerprint != hash
                || rec.dir_name != *name
                || rec.artifact_digest_sha384.is_empty()
            {
                return None;
            }
            if let Some(expected_gen) = fingerprint_to_generation.get(hash) {
                if expected_gen != &rec.generation_id {
                    return None;
                }
            }
            if let Some(state_rec) = environments.get(&rec.generation_id) {
                if !state_rec.validated
                    || !state_rec.certified
                    || state_rec.env_fingerprint != hash
                    || state_rec.dir_name != *name
                    || state_rec.ecosystem != rec.ecosystem
                    || state_rec.artifact_digest_sha384 != rec.artifact_digest_sha384
                {
                    return None;
                }
            } else if modern {
                return None;
            }
            let is_empty = rec.origin == EnvironmentOrigin::EmptyVerified;
            let actual_digest = validate_install_dir(&rec.ecosystem, &dir, is_empty).ok()?;
            if actual_digest != rec.artifact_digest_sha384 {
                return None;
            }
            Some((dir, rec.generation_id, name.clone()))
        }
        Err(err) if err.kind == ket_lang::MaterializationErrorKind::NotFound => {
            if modern {
                return None;
            }
            validate_tree_containment_and_digest(&dir).ok()?;
            let legacy_gen = name
                .strip_prefix(&format!("{hash}-"))
                .unwrap_or(name)
                .to_owned();
            Some((dir, legacy_gen, name.clone()))
        }
        Err(_) => None,
    }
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
        schema_version: parsed.schema_version,
        installations: parsed.installations,
        last_synced: parsed.last_synced,
        environments: parsed.environments,
        fingerprint_to_generation: parsed.fingerprint_to_generation,
        legacy_installations: parsed.legacy_installations,
        lenses: parsed.lenses,
        failures,
    })
}

/// Check whether `hash` has a valid, integrity-verified non-symlink installation directory under
/// `.ket/deps/`.
pub(crate) fn is_dep_hash_installed(
    ket_dir: &Path,
    snapshot: &DepsPersistedSnapshot,
    hash: &str,
) -> bool {
    verify_published_generation_dir(
        ket_dir,
        snapshot.schema_version,
        &snapshot.installations,
        &snapshot.fingerprint_to_generation,
        &snapshot.environments,
        &snapshot.legacy_installations,
        hash,
    )
    .is_some()
}
