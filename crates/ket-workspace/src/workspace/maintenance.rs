//! Offline maintenance. Never open a live server here: startup can replay a
//! transaction, recover torn JSONL tails, or create genesis from working files.
mod history;
mod legacy;
mod objects;
mod portability;
mod trust_reapproval;

pub use legacy::{
    apply_legacy_recovery_entry, inspect_legacy_history, prepare_legacy_recovery,
    LegacyEntryReport, LegacyEntryStatus, LegacyInspectionReport, RecoveryBundle,
    RecoveryCandidate,
};
pub use portability::{
    backup_workspace, classify_ket_rel_path, restore_workspace, storage_inventory, verify_backup,
    BackupExcludedCounts, BackupFileEntry, BackupManifest, BackupOptions, BackupReport,
    BackupVerifyReport, RestoreOptions, RestoreReport, StorageInventoryEntry,
    StorageInventoryReport, StoreEntryClass, BACKUP_FORMAT_VERSION, BACKUP_MANIFEST_FILE,
};
pub use trust_reapproval::{
    apply_trust_reapproval, inspect_workspace_trust, plan_trust_reapproval,
    preflight_trust_reapproval, redact_remote_url, verify_plugin_remap_candidate,
    ExternalPluginTrustEntry, RemoteTrustEntry, TrustAnchorStatus, TrustInspectionReport,
    TrustReapprovalPlan, TrustReapprovalReport, TrustReapprovalSelection,
    TrustSelectionPreflight,
};
pub(super) use portability::is_temp_artifact_name;

use super::{KetWorkspaceServer, LocalLensManifest, PersistedKetConfig, WorkspaceState};
use crate::{write_atomic, ContentObjectStore};
use ket_core::MetricEvent;
use ket_crypto::change_set::{
    mixed_log_tip_hash, parse_audit_log_line, verify_mixed_audit_log_integrity,
    verify_mixed_log_tip, AuditLogEntry, RepositoryBinding,
};
use ket_crypto::{
    persistence::WorkspaceLock, schema, ActorKeyPair, KeyRegistry, LmsReleaseKeyPair,
    LogTipAttestation,
};
use serde::de::DeserializeOwned;
use std::fs;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, String>;

fn io(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(format!("Refusing symlink {}", path.display())),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn children(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|item| item.map(|entry| entry.path()).map_err(io))
        .collect::<Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    if !exists(path)? || !path.is_file() {
        return Err(format!("Missing regular file {}", path.display()));
    }
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

struct Change {
    path: PathBuf,
    original: Option<Vec<u8>>,
    replacement: Vec<u8>,
}

struct Plan {
    migrate: bool,
    repair: bool,
    require_derived_packs: bool,
    capture_latest_graph: bool,
    changes: Vec<Change>,
    removals: Vec<PathBuf>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            migrate: false,
            repair: false,
            require_derived_packs: true,
            capture_latest_graph: false,
            changes: Vec::new(),
            removals: Vec::new(),
        }
    }
}

pub(super) struct VerifiedStoreSummary {
    pub(super) objects: usize,
    pub(super) checkpoints: usize,
    pub(super) workspace_id: String,
    pub(super) frontier_id: String,
    pub(super) frontier_index: usize,
    pub(super) merkle_root_hex: String,
    pub(super) log_entry_count: usize,
    pub(super) log_tip_hash: String,
    pub(super) attested: bool,
    pub(super) latest_graph: Option<ket_core::SemanticGraph>,
    pub(super) publish_note: String,
}

impl Plan {
    fn replace(&mut self, path: &Path, original: Option<Vec<u8>>, replacement: Vec<u8>) {
        self.changes.push(Change {
            path: path.to_owned(),
            original,
            replacement,
        });
    }

    fn record<T: DeserializeOwned>(&mut self, path: &Path) -> Result<T> {
        let bytes = read(path)?;
        let value = schema::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if self.migrate && !schema::current(&bytes).map_err(io)? {
            let replacement = schema::upgrade(std::str::from_utf8(&bytes).map_err(io)?)?;
            self.replace(path, Some(bytes), replacement.into_bytes());
        }
        Ok(value)
    }

    fn lines<T: DeserializeOwned>(&mut self, path: &Path) -> Result<Vec<T>> {
        if !exists(path)? {
            return Ok(vec![]);
        }
        let bytes = read(path)?;
        let mut records = Vec::new();
        let mut updated = String::new();
        for (i, line) in std::str::from_utf8(&bytes)
            .map_err(io)?
            .split_inclusive('\n')
            .enumerate()
        {
            if line.trim().is_empty() {
                if self.migrate {
                    updated.push_str(line);
                }
                continue;
            }
            records.push(
                schema::decode(line.as_bytes())
                    .map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))?,
            );
            if self.migrate {
                updated.push_str(&schema::upgrade(line)?);
            }
        }
        if self.migrate && updated.as_bytes() != bytes {
            self.replace(path, Some(bytes), updated.into_bytes());
        }
        Ok(records)
    }

    fn audit_lines(&mut self, path: &Path) -> Result<Vec<AuditLogEntry>> {
        if !exists(path)? {
            return Ok(vec![]);
        }
        let bytes = read(path)?;
        let mut records = Vec::new();
        let mut updated = String::new();
        for (i, line) in std::str::from_utf8(&bytes)
            .map_err(io)?
            .split_inclusive('\n')
            .enumerate()
        {
            if line.trim().is_empty() {
                if self.migrate {
                    updated.push_str(line);
                }
                continue;
            }
            let entry = parse_audit_log_line(line.as_bytes())
                .map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))?;
            if self.migrate {
                match &entry {
                    AuditLogEntry::V1(_) => updated.push_str(&schema::upgrade(line)?),
                    AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => updated.push_str(line),
                }
            }
            records.push(entry);
        }
        if self.migrate && updated.as_bytes() != bytes {
            self.replace(path, Some(bytes), updated.into_bytes());
        }
        Ok(records)
    }

    fn remove(&mut self, path: PathBuf) {
        self.removals.push(path);
    }

    /// Only metadata being replaced needs backup. Secret files are never staged.
    fn publish(&self, root: &Path) -> Result<String> {
        if self.changes.is_empty() && self.removals.is_empty() {
            return Ok("No changes needed".into());
        }
        let mut message = if self.changes.is_empty() {
            format!("Removed {} temp artifact(s)", self.removals.len())
        } else {
            format!("Updated {} file(s)", self.changes.len())
        };
        if self.migrate && !self.changes.is_empty() {
            let backup = tempfile::Builder::new()
                .prefix("migration-backup-")
                .tempdir_in(root.join(".ket"))
                .map_err(io)?;
            for change in &self.changes {
                if let Some(original) = &change.original {
                    let rel = change.path.strip_prefix(root).map_err(io)?;
                    write_atomic(&backup.path().join(rel), original)?;
                }
            }
            message = format!("{message}. Backup at {}", backup.keep().display());
        }
        for (i, change) in self.changes.iter().enumerate() {
            if let Err(e) = write_atomic(&change.path, &change.replacement) {
                let mut failures = Vec::new();
                for old in self.changes[..=i].iter().rev() {
                    let result = if let Some(data) = &old.original {
                        write_atomic(&old.path, data)
                    } else if old.path.exists() {
                        fs::remove_file(&old.path).map_err(io)
                    } else {
                        Ok(())
                    };
                    if let Err(error) = result {
                        failures.push(error);
                    }
                }
                if !failures.is_empty() {
                    return Err(format!(
                        "{e}. Rollback incomplete: {}. {message}",
                        failures.join(", ")
                    ));
                }
                return Err(format!("{e}. Changes rolled back"));
            }
        }
        for path in &self.removals {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if !meta.is_symlink() {
                    let _ = if meta.is_dir() {
                        fs::remove_dir_all(path)
                    } else {
                        fs::remove_file(path)
                    };
                }
            }
        }
        Ok(message)
    }
}

/// Audit an existing store without startup recovery. Repairs only rebuild packs.
pub fn fsck(root: &Path, repair: bool, tip: Option<&Path>) -> Result<String> {
    inspect(
        root,
        Plan {
            repair,
            ..Plan::default()
        },
        tip,
    )
}

/// Audit an existing store without startup recovery, returning a typed [`crate::WorkspaceError`].
pub fn fsck_typed(
    root: &Path,
    repair: bool,
    tip: Option<&Path>,
) -> crate::WorkspaceResult<String> {
    map_maintenance_result(root, fsck(root, repair, tip))
}

/// Upgrade legacy disk envelopes only after verifying the complete store.
pub fn migrate(root: &Path) -> Result<String> {
    inspect(
        root,
        Plan {
            migrate: true,
            ..Plan::default()
        },
        None,
    )
}

/// Upgrade legacy disk envelopes after verifying the complete store, returning a typed
/// [`crate::WorkspaceError`].
pub fn migrate_typed(root: &Path) -> crate::WorkspaceResult<String> {
    map_maintenance_result(root, migrate(root))
}

fn map_maintenance_result(root: &Path, res: Result<String>) -> crate::WorkspaceResult<String> {
    let dir = root.join(".ket");
    res.map_err(|err| match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_symlink() => crate::WorkspaceError::integrity_error(err),
        Ok(meta) if !meta.is_dir() => crate::WorkspaceError::missing_dependency(err),
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            crate::WorkspaceError::missing_dependency(err)
        }
        Err(_) => crate::WorkspaceError::from_legacy_message(err),
        Ok(_) => {
            let lower = err.to_ascii_lowercase();
            if lower.contains("lock") && (lower.contains("busy") || lower.contains("wouldblock")) {
                crate::WorkspaceError::resource_limit(err)
            } else {
                crate::WorkspaceError::integrity_error(err)
            }
        }
    })
}

fn inspect(root: &Path, mut plan: Plan, tip: Option<&Path>) -> Result<String> {
    let dir = root.join(".ket");
    if !exists(&dir)? || !dir.is_dir() {
        return Err("Missing .ket store. Run ket init or specify the workspace root.".into());
    }
    exists(&dir.join("lock"))?;
    let _lock = match WorkspaceLock::acquire(&dir) {
        Ok(lock) => Some(lock),
        Err(err)
            if !plan.repair
                && !plan.migrate
                && KetWorkspaceServer::is_readonly_lock_error(&err) =>
        {
            None
        }
        Err(err) => return Err(err),
    };
    let summary = inspect_locked(root, &mut plan, tip)?;
    let tip_status = if summary.attested {
        "verified"
    } else {
        "not supplied"
    };
    let (cache_note, index_note) = if plan.migrate {
        (String::new(), String::new())
    } else {
        let cache_report = ket_lang::inspect_cache_dir(&dir.join("cache"), plan.repair);
        let cache_note = if cache_report.present {
            if cache_report.pruned_entries > 0 {
                format!(
                    " Verification cache: {} valid, {} corrupt ({} pruned; non-authoritative).",
                    cache_report.valid_entries,
                    cache_report.corrupt_entries,
                    cache_report.pruned_entries
                )
            } else {
                format!(
                    " Verification cache: {} valid, {} corrupt (non-authoritative).",
                    cache_report.valid_entries, cache_report.corrupt_entries
                )
            }
        } else {
            String::new()
        };
        let index_report = portability::inspect_derived_indexes(root, plan.repair)?;
        (cache_note, index_report.format_note())
    };
    Ok(format!(
        "OK. Objects {}, checkpoints {}, signed entries {}. Tip attestation {tip_status}.{cache_note}{index_note} {}",
        summary.objects, summary.checkpoints, summary.log_entry_count, summary.publish_note
    ))
}

fn inspect_locked(
    root: &Path,
    plan: &mut Plan,
    tip: Option<&Path>,
) -> Result<VerifiedStoreSummary> {
    let dir = root.join(".ket");
    if exists(&dir.join("transaction.json"))? {
        let _: crate::transaction::Transaction = schema::read(&dir.join("transaction.json"))?;
        return Err("Pending transaction. Back up the store, run ket status to finish recovery, then retry.".into());
    }
    let config: PersistedKetConfig = plan.record(&dir.join("config.json"))?;
    config.validate_version()?;
    let mut keys = KeyRegistry::default();
    for (actor, key) in &config.public_keys {
        keys.register_public_key(actor, key);
    }
    let log_path = dir.join("log.jsonl");
    let sealed_pack = crate::log_pack::open_optional_audit_log_pack(&dir)?;
    let tail_entries = plan.audit_lines(&log_path)?;
    let audit_entries = if let Some(pack) = sealed_pack {
        let reconciled =
            crate::log_pack::reconcile_audit_tail_entries_with_sealed(&pack, tail_entries)?;
        let mut combined = pack.read_all_audit_entries()?;
        combined.extend(reconciled);
        combined
    } else {
        tail_entries
    };
    let state_path = dir.join("state.json");
    let state: Option<WorkspaceState> = if exists(&state_path)? {
        if !exists(&log_path)? && !exists(&crate::log_pack::log_pack_path(&dir))? {
            return Err("Missing log.jsonl for state.json".into());
        }
        Some(plan.record(&state_path)?)
    } else if !audit_entries.is_empty() {
        return Err("Missing state.json for signed history".into());
    } else {
        None
    };
    if let Some(ref st) = state {
        if config.format_activation.is_some()
            && st.format_activation.is_some()
            && config.format_activation != st.format_activation
        {
            return Err("config.json and state.json formatActivation disagree".into());
        }
    }
    let format_activation = config
        .format_activation
        .as_ref()
        .or_else(|| state.as_ref().and_then(|s| s.format_activation.as_ref()));
    let expected_repo = match ContentObjectStore::open_readonly(root)
        .ok()
        .and_then(|s| s.load_checkpoint_meta("genesis").ok().flatten())
    {
        Some(cp) => Some(
            RepositoryBinding::from_genesis_root(cp.merkle_root_hex)
                .map_err(|e| format!("genesis checkpoint binding invalid: {e}"))?,
        ),
        None => None,
    };
    let integrity = verify_mixed_audit_log_integrity(
        &audit_entries,
        expected_repo.as_ref(),
        Some(&keys),
        Some(&config.access.issued_certs),
        format_activation,
    );
    if !integrity.ok {
        return Err(format!("log.jsonl: {}", integrity.errors.join(", ")));
    }
    let default_tip = dir.join("log-tip.json");
    let has_local_tip = exists(&default_tip)?;
    let attested = has_local_tip || tip.is_some();
    if has_local_tip {
        verify_tip(&audit_entries, &keys, &plan.record(&default_tip)?)?;
    }
    if let Some(path) = tip {
        verify_tip(&audit_entries, &keys, &schema::read(path)?)?;
    }
    let trust_verified =
        super::identity::verify_trust_anchors(root, None, &config, state.as_ref())?;
    let mut registry = ket_lang::create_default_language_registry();
    if trust_verified {
        for pin in &config.external_plugins {
            let policy = ket_lang::SandboxPolicy::default()
                .with_unsafe_allow_unsandboxed(ket_lang::unsafe_unsandboxed_env_enabled());
            registry.register_external_plugin(pin.clone(), policy)?;
        }
    }
    plan.lines::<MetricEvent>(&dir.join("metrics.jsonl"))?;
    let mut keyring_workspace = None;
    let mut shredded_scope_ids = std::collections::BTreeSet::new();
    for path in children(&dir)? {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match name.as_ref() {
            "signer-key.json" | "human-key.json" => {
                schema::decode::<ActorKeyPair>(&read(&path)?)?;
            }
            "lms-release-key.json" => {
                schema::decode::<LmsReleaseKeyPair>(&read(&path)?)?;
            }
            "daemon.json" => {
                let bytes = read(&path)?;
                match schema::current(&bytes) {
                    Err(e) if e.is_data() && e.to_string().contains("schemaVersion") => {
                        return Err(format!("{}: {e}", path.display()));
                    }
                    Err(e) if plan.migrate => {
                        return Err(format!("{}: {e}", path.display()));
                    }
                    Ok(_) | Err(_) => {}
                }
            }
            "webhook_outbox.json" => {
                schema::decode::<super::WebhookOutbox>(&read(&path)?)?;
            }
            "keyring.json" => {
                let manifest: ket_crypto::KeyringManifest = plan.record(&path)?;
                manifest.verify(&keys)?;
                shredded_scope_ids.extend(manifest.shredded_scopes.keys().cloned());
                keyring_workspace = Some(manifest.workspace_id);
            }
            n if n.starts_with("git-") && path.extension().is_some_and(|ext| ext == "json") => {
                plan.record::<crate::git::Cursor>(&path)?;
            }
            _ => {}
        }
    }
    for entry in &audit_entries {
        for tomb in entry.tombstones() {
            if let Some(ref scope_id) = tomb.shredded_scope_id {
                if !shredded_scope_ids.contains(scope_id) {
                    return Err(format!(
                        "Shredded tombstone at log entry {} references unattested scope '{scope_id}'",
                        entry.index()
                    ));
                }
            }
        }
    }
    let lens = root.join(".ket-lens");
    if exists(&lens)? && exists(&lens.join("manifest.json"))? {
        plan.record::<LocalLensManifest>(&lens.join("manifest.json"))?;
    }
    if exists(&lens.join("base"))? {
        use sha2::{Digest, Sha512};
        for path in children(&lens.join("base"))? {
            let hash = hex::encode(Sha512::digest(read(&path)?));
            if path.file_name().is_none_or(|name| name != hash.as_str()) {
                return Err(format!("Lens base SHA-512 mismatch at {}", path.display()));
            }
        }
    }
    let (objects, checkpoints, workspace_id, frontier_index, final_graph) =
        objects::inspect(root, plan, &audit_entries, state.as_ref(), &keys, &registry)?;
    if keyring_workspace.is_some_and(|id| id != workspace_id) {
        return Err("Keyring workspace mismatch".into());
    }
    let publish_note = plan.publish(root)?;
    let merkle_root_hex = final_graph.merkle_root_hex();
    Ok(VerifiedStoreSummary {
        objects,
        checkpoints,
        workspace_id,
        frontier_id: format!("F{frontier_index}"),
        frontier_index,
        merkle_root_hex,
        log_entry_count: audit_entries.len(),
        log_tip_hash: mixed_log_tip_hash(&audit_entries),
        attested,
        latest_graph: plan.capture_latest_graph.then_some(final_graph),
        publish_note,
    })
}

fn verify_tip(entries: &[AuditLogEntry], keys: &KeyRegistry, tip: &LogTipAttestation) -> Result<()> {
    if !keys
        .get(&tip.signer_id)
        .is_some_and(|key| verify_mixed_log_tip(entries, key, tip))
    {
        return Err("Invalid or untrusted log tip attestation".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_failed_migration_rolls_back_all_prior_replacements() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join(".ket");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        fs::write(&path, b"legacy").unwrap();
        let mut plan = Plan {
            migrate: true,
            ..Plan::default()
        };
        plan.replace(&path, Some(b"legacy".to_vec()), b"v1".to_vec());
        let added = dir.join("new.json");
        plan.replace(&added, None, b"v1".to_vec());
        plan.replace(&path.join("blocked.json"), None, b"blocked".to_vec());
        assert!(plan.publish(root).unwrap_err().contains("rolled back"));
        assert_eq!(read(&path).unwrap(), b"legacy");
        assert!(!added.exists());
    }
}
