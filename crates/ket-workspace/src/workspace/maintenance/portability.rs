//! Portable state classification, consistent verified backup, backup verification,
//! validated atomic restore, and non-authoritative derived index health checks.
//!
//! Authoritative repository state lives under `.ket/` and must survive removal of
//! the local daemon/service, workspace/lens registries, and all rebuildable caches
//! without carrying private signing keys or machine-local credentials.

use super::{exists, inspect_locked, io, Plan, Result, VerifiedStoreSummary};
use crate::{open_human_lens, write_atomic};
use ket_crypto::persistence::{sync_directory, WorkspaceLock};
use ket_crypto::schema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Schema format version for `backup-manifest.json`.
pub const BACKUP_FORMAT_VERSION: u32 = 1;
/// Filename of the signed-state-verified backup manifest inside a backup directory.
pub const BACKUP_MANIFEST_FILE: &str = "backup-manifest.json";

/// Authoritative classification for entries stored inside `.ket/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreEntryClass {
    /// Authoritative repository data required for portable recovery, history replay,
    /// signature verification, permissions, and frontiers. Included in portable backups.
    PortableAuthoritative,
    /// Derived, rebuildable indexes, packs, caches, and local dependency builds.
    /// Safely deleted or rebuilt from authoritative state; excluded from portable backups.
    DerivedRebuildable,
    /// Machine-local locks, daemon logs/sockets, lens registries, ephemeral leases,
    /// in-flight transaction journals, and temp staging artifacts. Never portable.
    MachineLocalRuntime,
    /// Signing secrets, local trust-anchor keys, LMS counters, and daemon bearer tokens.
    /// Kept outside `.ket/` under `KET_HOME` and NEVER included in portable backups by default.
    CredentialSecret,
}

impl StoreEntryClass {
    /// Canonical human-readable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortableAuthoritative => "portable_authoritative",
            Self::DerivedRebuildable => "derived_rebuildable",
            Self::MachineLocalRuntime => "machine_local_runtime",
            Self::CredentialSecret => "credential_secret",
        }
    }
}

/// Returns `true` when `name` matches a known crash-interrupted temp/staging artifact prefix.
pub(crate) fn is_temp_artifact_name(name: &str) -> bool {
    name.starts_with(".tmp")
        || name.starts_with(".staging-objects-")
        || name.starts_with(".staging-chunks-")
        || name.starts_with(".ket-pack-tmp-")
        || name.starts_with(".ket-log-tmp-")
        || name.starts_with(".ket-kgraph-tmp-")
        || name.starts_with(".ket-sseg-tmp-")
        || name.starts_with(".ket-backup-tmp-")
        || name.starts_with(".ket-restore-tmp-")
}

fn has_ascii_ext(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

fn looks_like_secret_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    has_ascii_ext(&lower, "key")
        || has_ascii_ext(&lower, "pem")
        || has_ascii_ext(&lower, "p12")
        || has_ascii_ext(&lower, "pfx")
        || lower.contains("private-key")
        || lower.contains("signer-key")
        || lower.contains("human-key")
        || lower.contains("lms-release-key")
        || lower.contains("trust-anchor")
        || lower == "daemon.json"
        || lower == "agent.key"
        || lower == "agent.cert"
}

/// Classify a path relative to `.ket/` (e.g. `"config.json"`, `"objects/ab/..."`,
/// `"checkpoints/latest.pack"`, `"graph/foo.kgraph"`, `"daemon.json"`).
///
/// Uses an explicit allowlist for [`StoreEntryClass::PortableAuthoritative`] so
/// unknown files, runtime artifacts, derived caches, and credentials never leak into
/// portable backups.
pub fn classify_ket_rel_path(rel: &str) -> StoreEntryClass {
    let normalized = rel.replace('\\', "/");
    let trimmed = normalized
        .trim_start_matches("./")
        .trim_start_matches(".ket/")
        .trim_matches('/');
    if trimmed.is_empty() {
        return StoreEntryClass::MachineLocalRuntime;
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|seg| is_temp_artifact_name(seg)) {
        return StoreEntryClass::MachineLocalRuntime;
    }
    if segments.iter().any(|seg| looks_like_secret_filename(seg)) {
        return StoreEntryClass::CredentialSecret;
    }

    let top = segments[0];
    match top {
        "lock"
        | "daemon.lock"
        | "daemon.start.lock"
        | "daemon.land.lock"
        | "daemon.log"
        | "lenses.json"
        | "lenses.lock"
        | "probes.lock"
        | "webhook_outbox.lock"
        | "advisory.json"
        | "preview-nonces.json"
        | "transaction.json" => StoreEntryClass::MachineLocalRuntime,
        n if n.starts_with("migration-backup-") => StoreEntryClass::MachineLocalRuntime,
        "graph" | "search" | "witness-index.bin" | "cache" | "deps" | "deps-runtime"
        | "deps-state.json" | "gc" | "history" | "schema-prep" | "verification" => {
            StoreEntryClass::DerivedRebuildable
        }
        "checkpoints" => {
            if segments.len() == 1 {
                return StoreEntryClass::PortableAuthoritative;
            }
            let leaf = segments[segments.len() - 1];
            if has_ascii_ext(leaf, "pack") || has_ascii_ext(leaf, "prefix") {
                StoreEntryClass::DerivedRebuildable
            } else if has_ascii_ext(leaf, "json") && segments.len() == 2 {
                StoreEntryClass::PortableAuthoritative
            } else {
                StoreEntryClass::MachineLocalRuntime
            }
        }
        "config.json"
        | "state.json"
        | "log.jsonl"
        | "log.klog"
        | "objects"
        | "keyring.json"
        | "migrations.json"
        | "plugins.lock.json"
        | "metrics.jsonl"
        | "log-tip.json"
        | "releases"
        | "provenance"
        | "webhook_outbox.json" => StoreEntryClass::PortableAuthoritative,
        n if n.starts_with("git-") && has_ascii_ext(n, "json") && segments.len() == 1 => {
            StoreEntryClass::PortableAuthoritative
        }
        _ => StoreEntryClass::MachineLocalRuntime,
    }
}

/// Single entry reported by [`storage_inventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageInventoryEntry {
    pub path: String,
    pub class: StoreEntryClass,
    pub bytes: u64,
    pub is_dir: bool,
}

/// Classified inventory of `.ket/` contents for a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageInventoryReport {
    pub store_root: String,
    pub portable_authoritative_bytes: u64,
    pub derived_rebuildable_bytes: u64,
    pub machine_local_runtime_bytes: u64,
    pub credential_secret_bytes: u64,
    pub entries: Vec<StorageInventoryEntry>,
}

/// Single authoritative file tracked in [`BackupManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupFileEntry {
    pub path: String,
    pub sha512: String,
    pub bytes: u64,
    pub class: StoreEntryClass,
}

/// Count of non-portable entries intentionally excluded during backup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupExcludedCounts {
    pub derived_rebuildable: usize,
    pub machine_local_runtime: usize,
    pub credential_secret: usize,
}

/// Manifest written atomically as `backup-manifest.json` inside every portable backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupManifest {
    pub format_version: u32,
    pub workspace_id: String,
    pub frontier_id: String,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub log_entry_count: usize,
    pub log_tip_hash: String,
    pub created_at_unix: u64,
    pub contains_secrets: bool,
    pub excluded_counts: BackupExcludedCounts,
    pub files: Vec<BackupFileEntry>,
}

/// Options for [`backup_workspace`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupOptions {
    /// Optional detached `LogTipAttestation` file verified against the source before backup.
    pub tip: Option<PathBuf>,
    /// Finish a pending `.ket/transaction.json` recovery before capturing the snapshot.
    pub recover_pending: bool,
}

/// Summary returned by [`backup_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupReport {
    pub backup_dir: String,
    pub total_bytes: u64,
    pub manifest: BackupManifest,
}

/// Summary returned by [`verify_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupVerifyReport {
    pub backup_dir: String,
    pub workspace_id: String,
    pub frontier_id: String,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub log_entry_count: usize,
    pub log_tip_hash: String,
    pub files_verified: usize,
    pub total_bytes: u64,
    pub tip_attested: bool,
    pub contains_secrets: bool,
}

/// Options for [`restore_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Optional detached `LogTipAttestation` file required to match the restored log tip.
    pub tip: Option<PathBuf>,
    /// Materialize the verified latest frontier working tree and portable `.ket-lens/manifest.json`.
    pub checkout: bool,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            tip: None,
            checkout: true,
        }
    }
}

/// Summary returned by [`restore_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub target_dir: String,
    pub workspace_id: String,
    pub frontier_id: String,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub log_entry_count: usize,
    pub log_tip_hash: String,
    pub files_restored: usize,
    pub checked_out_files: usize,
    pub contains_secrets: bool,
    #[serde(default)]
    pub requires_trust_reapproval: bool,
    pub credential_recovery_hint: String,
}

/// Summary of derived index and stale runtime artifact inspection inside `ket fsck`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct DerivedIndexReport {
    pub(super) graph_valid: usize,
    pub(super) graph_corrupt: usize,
    pub(super) search_valid: usize,
    pub(super) search_corrupt: usize,
    pub(super) witness_valid: usize,
    pub(super) witness_corrupt: usize,
    pub(super) stale_temp_artifacts: usize,
    pub(super) stale_daemon_files: usize,
    pub(super) pruned: usize,
}

impl DerivedIndexReport {
    pub(super) const fn any_present_or_issue(&self) -> bool {
        self.graph_valid > 0
            || self.graph_corrupt > 0
            || self.search_valid > 0
            || self.search_corrupt > 0
            || self.witness_valid > 0
            || self.witness_corrupt > 0
            || self.stale_temp_artifacts > 0
            || self.stale_daemon_files > 0
            || self.pruned > 0
    }

    pub(super) fn format_note(&self) -> String {
        if !self.any_present_or_issue() {
            return String::new();
        }
        let valid = self.graph_valid + self.search_valid + self.witness_valid;
        let corrupt = self.graph_corrupt + self.search_corrupt + self.witness_corrupt;
        let mut note = format!(" Derived indexes: {valid} valid, {corrupt} corrupt");
        if self.stale_temp_artifacts > 0 {
            let _ = write!(note, ", {} stale temp", self.stale_temp_artifacts);
        }
        if self.stale_daemon_files > 0 {
            let _ = write!(note, ", {} stale daemon", self.stale_daemon_files);
        }
        if self.pruned > 0 {
            let _ = write!(note, " ({} pruned; non-authoritative).", self.pruned);
        } else {
            note.push_str(" (non-authoritative).");
        }
        note
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn validate_safe_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\\') || rel.starts_with('/') {
        return Err(format!("Unsafe backup relative path '{rel}'"));
    }
    let path = Path::new(rel);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            _ => return Err(format!("Unsafe backup relative path '{rel}'")),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("Empty backup relative path '{rel}'"));
    }
    Ok(clean)
}

fn sha512_file(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn copy_file_streaming_sha512(src: &Path, dst: &Path) -> Result<(String, u64)> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut reader = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let mut writer = File::create(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", src.display()))?;
        if n == 0 {
            break;
        }
        std::io::Write::write_all(&mut writer, &buf[..n])
            .map_err(|e| format!("{}: {e}", dst.display()))?;
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    writer
        .sync_all()
        .map_err(|e| format!("{}: {e}", dst.display()))?;
    Ok((hex::encode(hasher.finalize()), total))
}

fn dir_size_bytes(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(io)?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&path)?);
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

/// Produce a read-only classified inventory of all entries currently in `<root>/.ket/`.
pub fn storage_inventory(root: &Path) -> Result<StorageInventoryReport> {
    let ket_dir = root.join(".ket");
    if !exists(&ket_dir)? || !ket_dir.is_dir() {
        return Err(format!(
            "Missing .ket store at {}. Run ket init or specify a valid workspace root.",
            root.display()
        ));
    }
    let mut entries = Vec::new();
    let mut portable_bytes = 0u64;
    let mut derived_bytes = 0u64;
    let mut runtime_bytes = 0u64;
    let mut secret_bytes = 0u64;

    let mut top_paths: Vec<PathBuf> = fs::read_dir(&ket_dir)
        .map_err(|e| format!("{}: {e}", ket_dir.display()))?
        .map(|item| item.map(|e| e.path()).map_err(io))
        .collect::<Result<Vec<_>>>()?;
    top_paths.sort();

    for path in top_paths {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("Invalid UTF-8 path {}", path.display()))?;
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_symlink() {
            return Err(format!("Refusing symlink {}", path.display()));
        }
        if name == "checkpoints" && meta.is_dir() {
            let mut cp_paths: Vec<PathBuf> = fs::read_dir(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .map(|item| item.map(|e| e.path()).map_err(io))
                .collect::<Result<Vec<_>>>()?;
            cp_paths.sort();
            for cp_path in cp_paths {
                let cp_name = cp_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| format!("Invalid UTF-8 path {}", cp_path.display()))?;
                let cp_meta = fs::symlink_metadata(&cp_path)
                    .map_err(|e| format!("{}: {e}", cp_path.display()))?;
                if cp_meta.is_symlink() {
                    return Err(format!("Refusing symlink {}", cp_path.display()));
                }
                let rel = format!("checkpoints/{cp_name}");
                let class = classify_ket_rel_path(&rel);
                let bytes = if cp_meta.is_dir() {
                    dir_size_bytes(&cp_path)?
                } else {
                    cp_meta.len()
                };
                match class {
                    StoreEntryClass::PortableAuthoritative => {
                        portable_bytes = portable_bytes.saturating_add(bytes);
                    }
                    StoreEntryClass::DerivedRebuildable => {
                        derived_bytes = derived_bytes.saturating_add(bytes);
                    }
                    StoreEntryClass::MachineLocalRuntime => {
                        runtime_bytes = runtime_bytes.saturating_add(bytes);
                    }
                    StoreEntryClass::CredentialSecret => {
                        secret_bytes = secret_bytes.saturating_add(bytes);
                    }
                }
                entries.push(StorageInventoryEntry {
                    path: rel,
                    class,
                    bytes,
                    is_dir: cp_meta.is_dir(),
                });
            }
            continue;
        }
        let class = classify_ket_rel_path(name);
        let bytes = if meta.is_dir() {
            dir_size_bytes(&path)?
        } else {
            meta.len()
        };
        match class {
            StoreEntryClass::PortableAuthoritative => {
                portable_bytes = portable_bytes.saturating_add(bytes);
            }
            StoreEntryClass::DerivedRebuildable => {
                derived_bytes = derived_bytes.saturating_add(bytes);
            }
            StoreEntryClass::MachineLocalRuntime => {
                runtime_bytes = runtime_bytes.saturating_add(bytes);
            }
            StoreEntryClass::CredentialSecret => {
                secret_bytes = secret_bytes.saturating_add(bytes);
            }
        }
        entries.push(StorageInventoryEntry {
            path: name.to_string(),
            class,
            bytes,
            is_dir: meta.is_dir(),
        });
    }

    Ok(StorageInventoryReport {
        store_root: root.display().to_string(),
        portable_authoritative_bytes: portable_bytes,
        derived_rebuildable_bytes: derived_bytes,
        machine_local_runtime_bytes: runtime_bytes,
        credential_secret_bytes: secret_bytes,
        entries,
    })
}

fn prepare_output_parent(
    source_root: Option<&Path>,
    target: &Path,
    label: &str,
) -> Result<(PathBuf, PathBuf, bool)> {
    if target.as_os_str().is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir().map_err(io)?.join(target)
    };
    let parent = abs_target
        .parent()
        .ok_or_else(|| format!("{label} {} has no parent directory", abs_target.display()))?;
    if !parent.is_dir() {
        return Err(format!(
            "{label} parent directory {} is unavailable (missing path or disconnected drive)",
            parent.display()
        ));
    }
    let canon_parent = parent
        .canonicalize()
        .map_err(|e| format!("{}: {e}", parent.display()))?;
    let leaf = abs_target
        .file_name()
        .ok_or_else(|| format!("{label} {} has no final path component", abs_target.display()))?;
    let resolved_target = canon_parent.join(leaf);

    if let Some(src) = source_root {
        let canon_src = src
            .canonicalize()
            .map_err(|e| format!("{}: {e}", src.display()))?;
        if resolved_target == canon_src || resolved_target.starts_with(&canon_src) {
            return Err(format!(
                "{label} {} must be outside the source workspace {}",
                resolved_target.display(),
                canon_src.display()
            ));
        }
    }

    let existed_empty = match fs::symlink_metadata(&resolved_target) {
        Ok(meta) => {
            if meta.is_symlink() {
                return Err(format!(
                    "Refusing symlink {label} {}",
                    resolved_target.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "{label} {} already exists and is not a directory",
                    resolved_target.display()
                ));
            }
            if fs::read_dir(&resolved_target)
                .map_err(|e| format!("{}: {e}", resolved_target.display()))?
                .next()
                .is_some()
            {
                return Err(format!(
                    "{label} {} already exists and is not empty; choose a new directory",
                    resolved_target.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("{}: {e}", resolved_target.display())),
    };

    Ok((canon_parent, resolved_target, existed_empty))
}

fn activate_staged_dir(
    staging: tempfile::TempDir,
    parent: &Path,
    target: &Path,
    existed_empty: bool,
) -> Result<()> {
    let staged_path = staging.keep();
    if existed_empty {
        if let Err(e) = fs::remove_dir(target) {
            let _ = fs::remove_dir_all(&staged_path);
            return Err(format!(
                "Cannot replace empty target {}: {e}",
                target.display()
            ));
        }
    }
    if let Err(e) = fs::rename(&staged_path, target) {
        let _ = fs::remove_dir_all(&staged_path);
        if existed_empty {
            let _ = fs::create_dir(target);
        }
        return Err(format!(
            "Failed to activate staged directory into {}: {e}",
            target.display()
        ));
    }
    sync_directory(parent)
}

fn walk_portable_ket_files(
    current_dir: &Path,
    rel_prefix: &str,
    dst_ket_root: &Path,
    out_files: &mut Vec<BackupFileEntry>,
    excluded: &mut BackupExcludedCounts,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(current_dir)
        .map_err(|e| format!("{}: {e}", current_dir.display()))?
        .map(|item| item.map(|e| e.path()).map_err(io))
        .collect::<Result<Vec<_>>>()?;
    entries.sort();

    for path in entries {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("Invalid UTF-8 path {}", path.display()))?;
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_symlink() {
            return Err(format!("Refusing symlink {}", path.display()));
        }

        let class = classify_ket_rel_path(&rel);
        match class {
            StoreEntryClass::PortableAuthoritative => {
                if meta.is_dir() {
                    walk_portable_ket_files(&path, &rel, dst_ket_root, out_files, excluded)?;
                } else if meta.is_file() {
                    let safe_rel = validate_safe_rel_path(&rel)?;
                    let dst = dst_ket_root.join(&safe_rel);
                    let (sha512, bytes) = copy_file_streaming_sha512(&path, &dst)?;
                    out_files.push(BackupFileEntry {
                        path: rel,
                        sha512,
                        bytes,
                        class,
                    });
                }
            }
            StoreEntryClass::DerivedRebuildable => {
                excluded.derived_rebuildable += 1;
            }
            StoreEntryClass::MachineLocalRuntime => {
                excluded.machine_local_runtime += 1;
            }
            StoreEntryClass::CredentialSecret => {
                excluded.credential_secret += 1;
            }
        }
    }
    Ok(())
}

/// Create a consistent, offline-verified portable backup of `<root>/.ket` at `out_dir`.
///
/// Acquires `.ket/lock`, verifies all authoritative objects, chunks, signed log entries,
/// permissions, tracks, proposals, finality, and checkpoints, excludes all derived caches,
/// machine-local runtime files, and signing secrets, and activates `out_dir` atomically.
pub fn backup_workspace(
    root: &Path,
    out_dir: &Path,
    options: &BackupOptions,
) -> Result<BackupReport> {
    let ket_dir = root.join(".ket");
    if !exists(&ket_dir)? || !ket_dir.is_dir() {
        return Err(format!(
            "Missing .ket store at {}. Run ket init or specify the workspace root.",
            root.display()
        ));
    }
    let (parent, resolved_out, existed_empty) =
        prepare_output_parent(Some(root), out_dir, "Backup directory")?;

    exists(&ket_dir.join("lock"))?;
    let _lock = WorkspaceLock::acquire(&ket_dir)?;

    if exists(&ket_dir.join("transaction.json"))? {
        if options.recover_pending {
            crate::transaction::Transaction::recover_with_key_home(root, None)?;
        } else {
            let _: crate::transaction::Transaction =
                schema::read(&ket_dir.join("transaction.json"))?;
            return Err(
                "Pending transaction in .ket/transaction.json. Pass --recover to complete transaction recovery first, or run ket status before backing up."
                    .into(),
            );
        }
    }

    let mut plan = Plan {
        require_derived_packs: false,
        ..Plan::default()
    };
    let verified: VerifiedStoreSummary = inspect_locked(root, &mut plan, options.tip.as_deref())?;

    let staging = tempfile::Builder::new()
        .prefix(".ket-backup-tmp-")
        .tempdir_in(&parent)
        .map_err(|e| format!("Create backup staging dir in {}: {e}", parent.display()))?;
    let staged_ket = staging.path().join(".ket");
    fs::create_dir_all(&staged_ket).map_err(io)?;

    let mut files = Vec::new();
    let mut excluded = BackupExcludedCounts::default();
    walk_portable_ket_files(&ket_dir, "", &staged_ket, &mut files, &mut excluded)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let total_bytes: u64 = files.iter().map(|f| f.bytes).sum();
    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        workspace_id: verified.workspace_id,
        frontier_id: verified.frontier_id,
        frontier_index: verified.frontier_index,
        merkle_root_hex: verified.merkle_root_hex,
        log_entry_count: verified.log_entry_count,
        log_tip_hash: verified.log_tip_hash,
        created_at_unix: unix_now_secs(),
        contains_secrets: false,
        excluded_counts: excluded,
        files,
    };

    let manifest_encoded = schema::encode(&manifest)?;
    write_atomic(
        &staging.path().join(BACKUP_MANIFEST_FILE),
        manifest_encoded.as_bytes(),
    )?;
    sync_directory(staging.path())?;

    activate_staged_dir(staging, &parent, &resolved_out, existed_empty)?;

    Ok(BackupReport {
        backup_dir: resolved_out.display().to_string(),
        total_bytes,
        manifest,
    })
}

fn collect_actual_ket_files(
    dir: &Path,
    rel_prefix: &str,
    found: &mut BTreeSet<String>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|item| item.map(|e| e.path()).map_err(io))
        .collect::<Result<Vec<_>>>()?;
    entries.sort();

    for path in entries {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("Invalid UTF-8 path {}", path.display()))?;
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_symlink() {
            return Err(format!("Refusing symlink in backup {}", path.display()));
        }
        if meta.is_dir() {
            collect_actual_ket_files(&path, &rel, found)?;
        } else if meta.is_file() {
            found.insert(rel);
        } else {
            return Err(format!("Unsupported entry in backup {}", path.display()));
        }
    }
    Ok(())
}

fn load_and_check_backup_manifest(backup_dir: &Path) -> Result<(BackupManifest, u64)> {
    if !exists(backup_dir)? || !backup_dir.is_dir() {
        return Err(format!(
            "Backup directory {} is unavailable (missing path or disconnected drive)",
            backup_dir.display()
        ));
    }
    let manifest_path = backup_dir.join(BACKUP_MANIFEST_FILE);
    if !exists(&manifest_path)? || !manifest_path.is_file() {
        return Err(format!(
            "Missing {} in backup {}",
            BACKUP_MANIFEST_FILE,
            backup_dir.display()
        ));
    }
    let manifest: BackupManifest = schema::read(&manifest_path)?;
    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(format!(
            "Unsupported backup formatVersion {} (supported: {BACKUP_FORMAT_VERSION}). Upgrade ket.",
            manifest.format_version
        ));
    }
    if manifest.contains_secrets {
        return Err(
            "Refusing backup marked containsSecrets=true: portable backups must not contain signing secrets"
                .into(),
        );
    }

    let backup_ket = backup_dir.join(".ket");
    if !exists(&backup_ket)? || !backup_ket.is_dir() {
        return Err(format!("Backup {} is missing .ket/", backup_dir.display()));
    }

    let mut actual_files = BTreeSet::new();
    collect_actual_ket_files(&backup_ket, "", &mut actual_files)?;

    let mut declared_map: BTreeMap<String, &BackupFileEntry> = BTreeMap::new();
    let mut total_bytes = 0u64;
    for entry in &manifest.files {
        let safe_rel = validate_safe_rel_path(&entry.path)?;
        let class = classify_ket_rel_path(&entry.path);
        if class != StoreEntryClass::PortableAuthoritative
            || entry.class != StoreEntryClass::PortableAuthoritative
        {
            return Err(format!(
                "Backup contains disallowed non-authoritative entry '{}' ({})",
                entry.path,
                class.as_str()
            ));
        }
        if declared_map.insert(entry.path.clone(), entry).is_some() {
            return Err(format!(
                "Duplicate file entry '{}' in {}",
                entry.path, BACKUP_MANIFEST_FILE
            ));
        }
        let file_path = backup_ket.join(&safe_rel);
        if !exists(&file_path)? || !file_path.is_file() {
            return Err(format!(
                "Backup file '{}' listed in manifest is missing",
                entry.path
            ));
        }
        let (actual_sha, actual_bytes) = sha512_file(&file_path)?;
        if actual_bytes != entry.bytes || actual_sha != entry.sha512 {
            return Err(format!(
                "Backup corruption detected in '{}': digest or size mismatch (manifest bytes={}, actual bytes={actual_bytes})",
                entry.path, entry.bytes
            ));
        }
        total_bytes = total_bytes.saturating_add(actual_bytes);
    }

    for actual in &actual_files {
        if !declared_map.contains_key(actual) {
            return Err(format!(
                "Backup contains unexpected undeclared file '.ket/{actual}'"
            ));
        }
    }

    Ok((manifest, total_bytes))
}

fn stage_and_validate_backup(
    backup_dir: &Path,
    manifest: &BackupManifest,
    staged_root: &Path,
    tip: Option<&Path>,
    capture_latest_graph: bool,
) -> Result<VerifiedStoreSummary> {
    let backup_ket = backup_dir.join(".ket");
    let staged_ket = staged_root.join(".ket");
    fs::create_dir_all(&staged_ket).map_err(io)?;

    for entry in &manifest.files {
        let safe_rel = validate_safe_rel_path(&entry.path)?;
        let src = backup_ket.join(&safe_rel);
        let dst = staged_ket.join(&safe_rel);
        let (sha, bytes) = copy_file_streaming_sha512(&src, &dst)?;
        if bytes != entry.bytes || sha != entry.sha512 {
            return Err(format!(
                "Backup changed during staging for '{}'; aborting without activation",
                entry.path
            ));
        }
    }

    let _lock = WorkspaceLock::acquire(&staged_ket)?;
    let mut repair_plan = Plan {
        repair: true,
        require_derived_packs: true,
        capture_latest_graph,
        ..Plan::default()
    };
    let summary = inspect_locked(staged_root, &mut repair_plan, tip)?;

    if summary.workspace_id != manifest.workspace_id {
        return Err(format!(
            "Backup workspaceId mismatch: manifest={}, verified={}",
            manifest.workspace_id, summary.workspace_id
        ));
    }
    if summary.frontier_id != manifest.frontier_id
        || summary.frontier_index != manifest.frontier_index
    {
        return Err(format!(
            "Backup frontier mismatch: manifest={}, verified={}",
            manifest.frontier_id, summary.frontier_id
        ));
    }
    if summary.merkle_root_hex != manifest.merkle_root_hex {
        return Err(format!(
            "Backup Merkle root mismatch: manifest={}, verified={}",
            manifest.merkle_root_hex, summary.merkle_root_hex
        ));
    }
    if summary.log_entry_count != manifest.log_entry_count
        || summary.log_tip_hash != manifest.log_tip_hash
    {
        return Err(format!(
            "Backup log tip mismatch: manifest count={}, verified count={}",
            manifest.log_entry_count, summary.log_entry_count
        ));
    }

    let mut strict_plan = Plan {
        repair: false,
        require_derived_packs: true,
        capture_latest_graph: false,
        ..Plan::default()
    };
    let _ = inspect_locked(staged_root, &mut strict_plan, tip)?;
    Ok(summary)
}

/// Verify a portable backup snapshot strictly read-only without modifying `backup_dir`.
///
/// Validates `backup-manifest.json`, SHA-512 checksums of every file, absence of undeclared
/// or secret files, and full cryptographic store integrity in an isolated temporary staging area.
pub fn verify_backup(backup_dir: &Path, tip: Option<&Path>) -> Result<BackupVerifyReport> {
    let (manifest, total_bytes) = load_and_check_backup_manifest(backup_dir)?;
    let staging = tempfile::Builder::new()
        .prefix(".ket-verify-tmp-")
        .tempdir()
        .map_err(|e| format!("Create temporary verification directory: {e}"))?;
    let summary = stage_and_validate_backup(backup_dir, &manifest, staging.path(), tip, false)?;

    Ok(BackupVerifyReport {
        backup_dir: backup_dir.display().to_string(),
        workspace_id: summary.workspace_id,
        frontier_id: summary.frontier_id,
        frontier_index: summary.frontier_index,
        merkle_root_hex: summary.merkle_root_hex,
        log_entry_count: summary.log_entry_count,
        log_tip_hash: summary.log_tip_hash,
        files_verified: manifest.files.len(),
        total_bytes,
        tip_attested: summary.attested,
        contains_secrets: manifest.contains_secrets,
    })
}

/// Validate a portable backup snapshot and atomically restore it into `target_dir`.
///
/// Stages into a sibling temporary directory on the same filesystem, verifies every manifest
/// digest and full cryptographic store integrity (rebuilding derived checkpoint packs and
/// prefix cache), optionally checks out the latest frontier working tree, and atomically
/// activates `target_dir` only after all checks succeed.
pub fn restore_workspace(
    backup_dir: &Path,
    target_dir: &Path,
    options: &RestoreOptions,
) -> Result<RestoreReport> {
    let (manifest, _) = load_and_check_backup_manifest(backup_dir)?;
    let (parent, resolved_target, existed_empty) =
        prepare_output_parent(Some(backup_dir), target_dir, "Restore target")?;

    let staging = tempfile::Builder::new()
        .prefix(".ket-restore-tmp-")
        .tempdir_in(&parent)
        .map_err(|e| format!("Create restore staging dir in {}: {e}", parent.display()))?;

    let summary = stage_and_validate_backup(
        backup_dir,
        &manifest,
        staging.path(),
        options.tip.as_deref(),
        options.checkout,
    )?;

    let checked_out_files = if options.checkout {
        let graph = summary
            .latest_graph
            .as_ref()
            .ok_or("Internal error: missing verified graph for restore checkout")?;
        let graph_with_store = graph.clone().with_store_root(staging.path());
        let mut registry = ket_lang::create_default_language_registry();
        let config_path = staging.path().join(".ket/config.json");
        if config_path.is_file() {
            let cfg: super::PersistedKetConfig = schema::read(&config_path)?;
            registry.formatters = cfg.formatters;
            registry.set_opaque_paths(&cfg.superposition.opaque_paths);
        }
        let mut lens = open_human_lens(
            &registry,
            &graph_with_store,
            staging.path(),
            &summary.frontier_id,
        )?;
        lens.store_root = None;
        lens.source_dir = None;
        lens.save(staging.path())?;
        lens.file_hashes.len()
    } else {
        0
    };

    sync_directory(staging.path())?;
    activate_staged_dir(staging, &parent, &resolved_target, existed_empty)?;

    let requires_trust_reapproval = super::inspect_workspace_trust(&resolved_target, None)
        .is_ok_and(|report| report.requires_reapproval);
    let mut credential_recovery_hint = "Signing secrets are excluded from portable backups. To sign new commits, reconnect an enrolled key (`ket actor reconnect-key --key <path>` or `KET_SIGNING_KEY`) or enroll a new identity (`ket actor keygen` + `ket actor add`). Never restore stale LMS release key counters.".to_owned();
    if requires_trust_reapproval {
        credential_recovery_hint.push_str(" Restored configuration contains remotes or externalPlugins that remain unauthenticated on this host; review them with `ket trust inspect` and explicitly approve or drop them with `ket trust reanchor` before opening the live workspace.");
    }

    Ok(RestoreReport {
        target_dir: resolved_target.display().to_string(),
        workspace_id: summary.workspace_id,
        frontier_id: summary.frontier_id,
        frontier_index: summary.frontier_index,
        merkle_root_hex: summary.merkle_root_hex,
        log_entry_count: summary.log_entry_count,
        log_tip_hash: summary.log_tip_hash,
        files_restored: manifest.files.len(),
        checked_out_files,
        contains_secrets: false,
        requires_trust_reapproval,
        credential_recovery_hint,
    })
}

/// Inspect non-authoritative derived indexes (`.ket/graph/*.kgraph`, `.ket/search/*`,
/// `.ket/witness-index.bin`) and stale interrupted temp/daemon runtime artifacts.
///
/// Only removes corrupt derived indexes or stale temp/daemon files when `repair == true`
/// (always called AFTER all authoritative integrity checks have succeeded).
pub(super) fn inspect_derived_indexes(root: &Path, repair: bool) -> Result<DerivedIndexReport> {
    let ket_dir = root.join(".ket");
    let mut report = DerivedIndexReport::default();

    if let Ok(entries) = fs::read_dir(&ket_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let lossy = name.to_string_lossy();
            if is_temp_artifact_name(&lossy) {
                let path = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.is_symlink() {
                        continue;
                    }
                    report.stale_temp_artifacts += 1;
                    if repair {
                        let removed = if meta.is_dir() {
                            fs::remove_dir_all(&path).is_ok()
                        } else {
                            fs::remove_file(&path).is_ok()
                        };
                        if removed {
                            report.pruned += 1;
                        }
                    }
                }
            }
        }
    }

    let daemon_json = ket_dir.join("daemon.json");
    if exists(&daemon_json)? && daemon_json.is_file() {
        let registration = fs::File::options()
            .read(true)
            .write(repair)
            .create(repair)
            .truncate(false)
            .open(ket_dir.join("daemon.lock"));
        let unowned = match &registration {
            Ok(lock) => lock.try_lock_shared().is_ok(),
            Err(e) => !repair && e.kind() == std::io::ErrorKind::NotFound,
        };
        if unowned {
            let bytes = fs::read(&daemon_json).unwrap_or_default();
            let valid_json = serde_json::from_slice::<serde_json::Value>(&bytes).is_ok();
            if !valid_json {
                report.stale_daemon_files += 1;
                if repair && fs::remove_file(&daemon_json).is_ok() {
                    report.pruned += 1;
                }
            }
        }
    }

    let graph_dir = crate::graph_store::graph_index_dir(root);
    let packs_dir = ket_dir.join("objects/packs");
    if exists(&graph_dir)? && graph_dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&graph_dir)
            .map_err(|e| format!("{}: {e}", graph_dir.display()))?
            .map(|item| item.map(|e| e.path()).map_err(io))
            .collect::<Result<Vec<_>>>()?;
        entries.sort();
        for path in entries {
            let name = path
                .file_name()
                .map_or_default(|s| s.to_string_lossy().into_owned());
            let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.is_symlink() {
                continue;
            }
            if is_temp_artifact_name(&name) {
                report.stale_temp_artifacts += 1;
                if repair && fs::remove_file(&path).is_ok() {
                    report.pruned += 1;
                }
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) == Some("kgraph") && meta.is_file() {
                if crate::graph_store::verify_kgraph_file(&path, &packs_dir).is_ok() {
                    report.graph_valid += 1;
                } else {
                    report.graph_corrupt += 1;
                    if repair && fs::remove_file(&path).is_ok() {
                        report.pruned += 1;
                    }
                }
            }
        }
    }

    let search_dir = ket_dir.join("search");
    if exists(&search_dir)? && search_dir.is_dir() {
        let (valid, corrupt, stale_tmp, pruned) =
            crate::workspace::search_index::inspect_search_index_dir(&search_dir, repair);
        report.search_valid += valid;
        report.search_corrupt += corrupt;
        report.stale_temp_artifacts += stale_tmp;
        report.pruned += pruned;
    }

    let witness_path = crate::workspace::witness_index::witness_index_path(root);
    if exists(&witness_path)? && witness_path.is_file() {
        if crate::workspace::witness_index::load_persisted(root).is_some() {
            report.witness_valid += 1;
        } else {
            report.witness_corrupt += 1;
            if repair && fs::remove_file(&witness_path).is_ok() {
                report.pruned += 1;
            }
        }
    }

    let (_cs_valid, _cs_corrupt, cs_repaired) =
        crate::change_set_index::inspect_and_repair_change_set_index(root, repair)?;
    report.pruned += cs_repaired;

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_separates_authoritative_derived_runtime_and_secrets() {
        for path in [
            "config.json",
            "state.json",
            "log.jsonl",
            "log.klog",
            "objects/schema.json",
            "objects/ab/deadbeef.json",
            "objects/packs/0123.kpack",
            "objects/chunks/manifests/01/abcd",
            "checkpoints/genesis.json",
            "checkpoints/latest.json",
            "keyring.json",
            "migrations.json",
            "plugins.lock.json",
            "metrics.jsonl",
            "log-tip.json",
            "releases/v1.json",
            "provenance/v1.json",
            "git-origin.json",
            "webhook_outbox.json",
        ] {
            assert_eq!(
                classify_ket_rel_path(path),
                StoreEntryClass::PortableAuthoritative,
                "{path}"
            );
        }

        for path in [
            "graph/abc.kgraph",
            "search/index.v1.bin",
            "search/delta.v1.bin",
            "witness-index.bin",
            "cache/v1.json",
            "deps/cargo-123",
            "deps-state.json",
            "gc/marks.json",
            "history/x",
            "schema-prep/x",
            "verification/x",
            "checkpoints/genesis.pack",
            "checkpoints/latest.pack",
            "checkpoints/latest.prefix",
        ] {
            assert_eq!(
                classify_ket_rel_path(path),
                StoreEntryClass::DerivedRebuildable,
                "{path}"
            );
        }

        for path in [
            "lock",
            "daemon.lock",
            "daemon.start.lock",
            "daemon.land.lock",
            "daemon.log",
            "lenses.json",
            "lenses.lock",
            "probes.lock",
            "webhook_outbox.lock",
            "advisory.json",
            "preview-nonces.json",
            "transaction.json",
            "migration-backup-abc/config.json",
            ".staging-objects-123/blob",
            "objects/packs/.ket-pack-tmp-123",
            "unknown-local-file.dat",
        ] {
            assert_eq!(
                classify_ket_rel_path(path),
                StoreEntryClass::MachineLocalRuntime,
                "{path}"
            );
        }

        for path in [
            "daemon.json",
            "signer-key.json",
            "human-key.json",
            "lms-release-key.json",
            "trust-anchor.key",
            "agent.key",
            "agent.cert",
            "custom.pem",
            "nested/backup.key",
        ] {
            assert_eq!(
                classify_ket_rel_path(path),
                StoreEntryClass::CredentialSecret,
                "{path}"
            );
        }
    }
}
