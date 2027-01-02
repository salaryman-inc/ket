//! The log, tracks, actor keys, metrics, and webhook outbox form a single commit.
//! A synced redo record makes publishing them idempotent across process death. Append-only
//! JSONL files (`log.jsonl` and `metrics.jsonl`) use suffix journaling (`prev_len`,
//! `prev_sha512`, `appended_suffix`) so commits stay `O(1)` in history size while remaining
//! crash-safe with truncation rollback and full-replacement fallback. Checkpoints are derived
//! caches and can safely lag the transaction.

use crate::log_pack::{
    log_pack_path, open_optional_audit_log_pack, reconcile_audit_tail_entries_with_sealed,
};
use crate::workspace::identity;
use crate::write_atomic;
use ket_core::FinalityState;
use ket_crypto::change_set::{
    inspect_audit_log_schema_version, mixed_log_tip_hash, parse_audit_log_line,
    verify_mixed_audit_log_integrity, AuditLogEntry, RepositoryBinding,
};
use ket_crypto::persistence::sync_directory;
use ket_crypto::KeyRegistry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::UNIX_EPOCH;

const JOURNAL: &str = "transaction.json";

/// Return `true` when a pending `.ket/transaction.json` recovery journal exists on disk.
#[allow(dead_code)]
pub(crate) fn has_pending_journal(dir: &Path) -> bool {
    dir.join(JOURNAL).is_file()
}

/// Maximum trailing byte window hashed by [`file_tail_fingerprint`] for `O(1)` revision checks.
pub(crate) const REVISION_TAIL_WINDOW_BYTES: u64 = 64 * 1024;

/// Append-only suffix or full-file replacement payload for JSONL metadata files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum JournalFileUpdate {
    /// Append-only suffix record for `O(1)` commits without rewriting the entire file.
    Append {
        prev_len: u64,
        prev_sha512: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_sha512: Option<String>,
        appended_suffix: String,
    },
    /// Full replacement content (initial creation, rotation, excision/sync replace, or legacy journal).
    Replace(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Transaction {
    pub(crate) config: String,
    pub(crate) state: String,
    pub(crate) log: JournalFileUpdate,
    pub(crate) metrics: JournalFileUpdate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) migrations: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) webhook_outbox: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) plugin_lock: Option<String>,
}

fn sha512_prefix_of_file(file: &mut File, len: u64) -> Result<String, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Seek journal target: {e}"))?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|e| format!("Read journal target prefix: {e}"))?;
        if n == 0 {
            return Err("Unexpected EOF while verifying journal prefix".into());
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hex::encode(hasher.finalize()))
}

fn apply_jsonl_update(dir: &Path, name: &str, update: &JournalFileUpdate) -> Result<(), String> {
    let path = dir.join(name);
    match update {
        JournalFileUpdate::Replace(content) => write_atomic(&path, content.as_bytes()),
        JournalFileUpdate::Append {
            prev_len,
            prev_sha512,
            appended_suffix,
            ..
        } => {
            if appended_suffix.is_empty() {
                if *prev_len == 0 && !path.exists() {
                    write_atomic(&path, b"")?;
                }
                return Ok(());
            }
            let existed = path.exists();
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .map_err(|e| format!("Open {} for append: {e}", path.display()))?;
            let current_len = file
                .metadata()
                .map_err(|e| format!("Stat {}: {e}", path.display()))?
                .len();
            if current_len < *prev_len {
                return Err(format!(
                    "Corrupt {name}: length {current_len} is shorter than transaction prev_len {prev_len}"
                ));
            }
            let suffix_bytes = appended_suffix.as_bytes();
            let expected_new_len = prev_len.saturating_add(suffix_bytes.len() as u64);
            if current_len > *prev_len {
                let actual_prefix = sha512_prefix_of_file(&mut file, *prev_len)?;
                if actual_prefix != *prev_sha512 {
                    return Err(format!(
                        "Corrupt {name}: prefix SHA-512 mismatch before suffix replay"
                    ));
                }
                if current_len == expected_new_len {
                    let mut existing_tail = vec![0u8; suffix_bytes.len()];
                    file.seek(SeekFrom::Start(*prev_len))
                        .map_err(|e| format!("Seek {}: {e}", path.display()))?;
                    file.read_exact(&mut existing_tail)
                        .map_err(|e| format!("Read tail {}: {e}", path.display()))?;
                    if existing_tail == suffix_bytes {
                        file.sync_all()
                            .map_err(|e| format!("Sync {}: {e}", path.display()))?;
                        if !existed {
                            sync_directory(dir)?;
                        }
                        return Ok(());
                    }
                }
                file.set_len(*prev_len)
                    .map_err(|e| format!("Rollback torn tail of {}: {e}", path.display()))?;
                file.sync_all()
                    .map_err(|e| format!("Sync rollback of {}: {e}", path.display()))?;
            }
            file.seek(SeekFrom::Start(*prev_len))
                .map_err(|e| format!("Seek {}: {e}", path.display()))?;
            file.write_all(suffix_bytes)
                .map_err(|e| format!("Append {}: {e}", path.display()))?;
            file.sync_all()
                .map_err(|e| format!("Sync {}: {e}", path.display()))?;
            if !existed {
                sync_directory(dir)?;
            }
            Ok(())
        }
    }
}

fn check_jsonl_line_schema(name: &str, line: &[u8]) -> Result<(), serde_json::Error> {
    if name == "log.jsonl" {
        inspect_audit_log_schema_version(line).map(|_| ())
    } else {
        ket_crypto::schema::current(line).map(|_| ())
    }
}

fn resolve_jsonl_for_recovery(
    dir: &Path,
    name: &str,
    update: &JournalFileUpdate,
) -> Result<String, String> {
    let path = dir.join(name);
    let existing_bytes = match fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Read {name} before recovery: {e}")),
    };
    match update {
        JournalFileUpdate::Replace(content) => {
            if let Some(ref existing) = existing_bytes {
                for line in existing.split_inclusive(|b| *b == b'\n') {
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    match check_jsonl_line_schema(name, line) {
                        Ok(()) => {}
                        Err(err) if err.is_eof() && !line.ends_with(b"\n") => {
                            break;
                        }
                        Err(err) => return Err(err.to_string()),
                    }
                }
            }
            for line in content.lines().filter(|line| !line.trim().is_empty()) {
                check_jsonl_line_schema(name, line.as_bytes()).map_err(|e| e.to_string())?;
            }
            Ok(content.clone())
        }
        JournalFileUpdate::Append {
            prev_len,
            prev_sha512,
            new_sha512,
            appended_suffix,
        } => {
            for line in appended_suffix
                .lines()
                .filter(|line| !line.trim().is_empty())
            {
                check_jsonl_line_schema(name, line.as_bytes()).map_err(|e| e.to_string())?;
            }
            let existing = existing_bytes.unwrap_or_default();
            let prev_len_usize = usize::try_from(*prev_len)
                .map_err(|_| format!("Invalid prev_len {prev_len} for {name}"))?;
            if existing.len() < prev_len_usize {
                return Err(format!(
                    "Corrupt workspace transaction: {name} truncated below prev_len ({} < {prev_len})",
                    existing.len()
                ));
            }
            let prefix = &existing[..prev_len_usize];
            let actual_prefix_sha512 = hex::encode(Sha512::digest(prefix));
            if actual_prefix_sha512 != *prev_sha512 {
                return Err(format!(
                    "Corrupt workspace transaction: {name} prefix SHA-512 mismatch"
                ));
            }
            let prefix_text = std::str::from_utf8(prefix)
                .map_err(|e| format!("Invalid UTF-8 in {name} prefix: {e}"))?;
            for line in prefix_text.lines().filter(|line| !line.trim().is_empty()) {
                check_jsonl_line_schema(name, line.as_bytes()).map_err(|e| e.to_string())?;
            }
            let tail = &existing[prev_len_usize..];
            if !tail.is_empty() && tail != appended_suffix.as_bytes() {
                for line in tail.split_inclusive(|b| *b == b'\n') {
                    if line.ends_with(b"\n") && !line.iter().all(u8::is_ascii_whitespace) {
                        if let Err(err) = check_jsonl_line_schema(name, line) {
                            let msg = err.to_string();
                            if msg.contains("schemaVersion") {
                                return Err(msg);
                            }
                        }
                    }
                }
            }
            let mut combined = String::with_capacity(prefix_text.len() + appended_suffix.len());
            combined.push_str(prefix_text);
            combined.push_str(appended_suffix);
            if let Some(expected_new) = new_sha512 {
                let actual_new = hex::encode(Sha512::digest(combined.as_bytes()));
                if actual_new != *expected_new {
                    return Err(format!(
                        "Corrupt workspace transaction: {name} post-append SHA-512 mismatch"
                    ));
                }
            }
            Ok(combined)
        }
    }
}

impl Transaction {
    pub(crate) fn commit(&self, dir: &Path) -> Result<(), String> {
        write_atomic(
            &dir.join(JOURNAL),
            ket_crypto::schema::encode(self)?.as_bytes(),
        )?;
        self.publish(dir)
    }

    pub(crate) fn recover(dir: &Path) -> Result<(), String> {
        let store_root = dir.parent().unwrap_or(dir);
        Self::recover_with_key_home(store_root, None)
    }

    pub(crate) fn recover_with_key_home(
        store_root: &Path,
        key_home: Option<&Path>,
    ) -> Result<(), String> {
        let dir = store_root.join(".ket");
        let bytes = match fs::read(dir.join(JOURNAL)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("Read workspace transaction: {e}")),
        };
        let tx: Self = ket_crypto::schema::decode(&bytes)
            .map_err(|e| format!("Corrupt workspace transaction: {e}"))?;
        let config: crate::PersistedKetConfig = ket_crypto::schema::decode(tx.config.as_bytes())?;
        config.validate_version()?;
        ket_crypto::schema::current(tx.state.as_bytes()).map_err(|e| e.to_string())?;
        let tx_state: crate::workspace::WorkspaceState =
            serde_json::from_slice(tx.state.as_bytes())
                .map_err(|e| format!("Corrupt workspace transaction state: {e}"))?;
        if let Some(ref lock) = tx.plugin_lock {
            ket_crypto::schema::current(lock.as_bytes()).map_err(|e| e.to_string())?;
        }
        if let Some(ref mig) = tx.migrations {
            ket_crypto::schema::current(mig.as_bytes()).map_err(|e| e.to_string())?;
        }
        if let Some(ref outbox) = tx.webhook_outbox {
            ket_crypto::schema::current(outbox.as_bytes()).map_err(|e| e.to_string())?;
        }

        for name in [
            "config.json",
            "state.json",
            "migrations.json",
            "webhook_outbox.json",
        ] {
            let contents = match fs::read_to_string(dir.join(name)) {
                Ok(data) => data,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("Read {name} before recovery: {e}")),
            };
            if name == "config.json" {
                let previous: crate::PersistedKetConfig =
                    ket_crypto::schema::decode(contents.as_bytes())?;
                previous.validate_version()?;
            } else {
                ket_crypto::schema::current(contents.as_bytes()).map_err(|e| e.to_string())?;
            }
        }

        let resolved_log = resolve_jsonl_for_recovery(&dir, "log.jsonl", &tx.log)?;
        let _resolved_metrics = resolve_jsonl_for_recovery(&dir, "metrics.jsonl", &tx.metrics)?;

        let mut tail_entries = Vec::new();
        for line in resolved_log.lines().filter(|line| !line.trim().is_empty()) {
            let entry: AuditLogEntry = parse_audit_log_line(line.as_bytes())
                .map_err(|e| format!("Corrupt workspace transaction log entry: {e}"))?;
            tail_entries.push(entry);
        }
        let tx_entries = if let Some(sealed) = open_optional_audit_log_pack(&dir)? {
            let reconciled = reconcile_audit_tail_entries_with_sealed(&sealed, tail_entries)?;
            let mut combined = sealed.read_all_audit_entries()?;
            combined.extend(reconciled);
            combined
        } else {
            tail_entries
        };

        identity::verify_trust_anchors(store_root, key_home, &config, Some(&tx_state))?;
        let mut keys = KeyRegistry::default();
        for (actor, pk) in &config.public_keys {
            keys.register_public_key(actor, pk);
        }
        if config.format_activation.is_some()
            && tx_state.format_activation.is_some()
            && config.format_activation != tx_state.format_activation
        {
            return Err(
                "Corrupt workspace transaction: config and state formatActivation disagree".into(),
            );
        }
        let format_activation = config
            .format_activation
            .as_ref()
            .or(tx_state.format_activation.as_ref());
        let expected_repo = match crate::ContentObjectStore::open_readonly(store_root)
            .ok()
            .and_then(|s| s.load_checkpoint_meta("genesis").ok().flatten())
        {
            Some(cp) => Some(
                RepositoryBinding::from_genesis_root(cp.merkle_root_hex)
                    .map_err(|e| format!("Corrupt genesis binding: {e}"))?,
            ),
            None => None,
        };
        let integrity = verify_mixed_audit_log_integrity(
            &tx_entries,
            expected_repo.as_ref(),
            Some(&keys),
            Some(&config.access.issued_certs),
            format_activation,
        );
        if !integrity.ok {
            return Err(format!(
                "Corrupt workspace transaction log: {}",
                integrity.errors.join(", ")
            ));
        }
        for entry in &tx_entries {
            if entry.is_v2() {
                let mut settled_count = 0usize;
                let mut unsettled_count = 0usize;
                for pid in entry.patch_ids() {
                    if tx_state.track.excised_patch_ids.contains(&pid) {
                        continue;
                    }
                    match tx_state.finality.records.get(&pid).map(|r| &r.state) {
                        Some(FinalityState::Settled) => settled_count += 1,
                        Some(_) | None => unsettled_count += 1,
                    }
                }
                if settled_count > 0 && unsettled_count > 0 {
                    return Err(format!(
                        "Corrupt workspace transaction: change set {} exposes a partially settled group",
                        entry.change_set_id().unwrap_or("<unknown>")
                    ));
                }
            }
        }
        if let Some(ref tip) = tx_state.log_tip {
            let actual = if tx_state.log_entry_count == 0 {
                Some(ket_crypto::PatchLogStore::genesis_hash())
            } else if tx_state.log_entry_count <= tx_entries.len() {
                Some(mixed_log_tip_hash(&tx_entries[..tx_state.log_entry_count]))
            } else {
                None
            };
            if actual.as_deref() != Some(tip.as_str()) {
                return Err("Corrupt workspace transaction: state log tip mismatch".into());
            }
        }
        tx.publish(&dir)?;
        ket_crypto::persistence::sweep_stale_staging_dirs(&dir);
        ket_crypto::persistence::sweep_stale_staging_dirs(&dir.join("objects"));
        Ok(())
    }

    fn publish(&self, dir: &Path) -> Result<(), String> {
        if let Some(ref lock) = self.plugin_lock {
            write_atomic(&dir.join("plugins.lock.json"), lock.as_bytes())?;
        }
        write_atomic(&dir.join("config.json"), self.config.as_bytes())?;
        apply_jsonl_update(dir, "log.jsonl", &self.log)?;
        write_atomic(&dir.join("state.json"), self.state.as_bytes())?;
        apply_jsonl_update(dir, "metrics.jsonl", &self.metrics)?;
        if let Some(ref migrations) = self.migrations {
            write_atomic(&dir.join("migrations.json"), migrations.as_bytes())?;
        }
        if let Some(ref outbox) = self.webhook_outbox {
            write_atomic(&dir.join("webhook_outbox.json"), outbox.as_bytes())?;
        }
        fs::remove_file(dir.join(JOURNAL))
            .map_err(|e| format!("Retire workspace transaction: {e}"))?;
        sync_directory(dir)
    }
}

/// Hash an in-memory file buffer for workspace revision tracking.
pub(crate) fn bytes_digest(bytes: &[u8]) -> (usize, [u8; 64]) {
    (bytes.len(), Sha512::digest(bytes).into())
}

/// Stream a file in fixed chunks to compute `(byte_len, sha512)` without buffering
/// the entire file in memory.
pub(crate) fn file_digest(path: &Path) -> Result<Option<(usize, [u8; 64])>, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n;
        hasher.update(&buf[..n]);
    }
    Ok(Some((total, hasher.finalize().into())))
}

/// Stream a file once to initialize a running `(byte_len, Sha512)` append tracker.
pub(crate) fn file_sha512_state(path: &Path) -> Result<Option<(u64, Sha512)>, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok(Some((total, hasher)))
}

/// Compute a cheap `O(1)` fingerprint for large append-only files (`log.jsonl`, `metrics.jsonl`)
/// combining byte length, filesystem modification/inode metadata, and a SHA-512 digest of the
/// trailing [`REVISION_TAIL_WINDOW_BYTES`] (64 KiB) window.
pub(crate) fn file_tail_fingerprint(path: &Path) -> Result<Option<(usize, [u8; 64])>, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("Stat {}: {e}", path.display()))?;
    let len = meta.len();
    let start = len.saturating_sub(REVISION_TAIL_WINDOW_BYTES);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|e| format!("Seek {}: {e}", path.display()))?;
    }
    let mut hasher = Sha512::new();
    hasher.update(b"ket-rev-tail-v1:");
    hasher.update(len.to_le_bytes());
    match meta.modified() {
        Ok(modified) => match modified.duration_since(UNIX_EPOCH) {
            Ok(dur) => {
                hasher.update([1u8]);
                hasher.update(dur.as_secs().to_le_bytes());
                hasher.update(dur.subsec_nanos().to_le_bytes());
            }
            Err(err) => {
                let dur = err.duration();
                hasher.update([2u8]);
                hasher.update(dur.as_secs().to_le_bytes());
                hasher.update(dur.subsec_nanos().to_le_bytes());
            }
        },
        Err(_) => hasher.update([0u8]),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hasher.update(meta.ino().to_le_bytes());
        hasher.update(meta.ctime().to_le_bytes());
        hasher.update(meta.ctime_nsec().to_le_bytes());
    }
    let mut buf = [0u8; 16 * 1024];
    let mut remaining = usize::try_from(len - start).unwrap_or(0);
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|e| format!("Read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
    Ok(Some((len_usize, hasher.finalize().into())))
}

/// Combine per-file digests for `config.json`, `log.jsonl`, `state.json`, `metrics.jsonl`,
/// and optional `migrations.json` into a single revision digest.
pub(crate) fn combine_revision(parts: &[Option<(usize, [u8; 64])>]) -> [u8; 64] {
    let mut digest = Sha512::new();
    for part in parts {
        match part {
            Some((len, hash)) => {
                digest.update(len.to_le_bytes());
                digest.update(hash);
            }
            None => digest.update(usize::MAX.to_le_bytes()),
        }
    }
    digest.finalize().into()
}

/// Compute a cheap workspace revision digest: full SHA-512 over the small metadata files
/// (`config.json`, `state.json`, `migrations.json`) and `O(1)` `(len, mtime/inode, tail_hash)`
/// fingerprints over append-only `log.jsonl` and `metrics.jsonl`.
pub(crate) fn revision(dir: &Path) -> Result<[u8; 64], String> {
    Ok(combine_revision(&[
        file_digest(&dir.join("config.json"))?,
        file_tail_fingerprint(&dir.join("log.jsonl"))?,
        file_tail_fingerprint(&log_pack_path(dir))?,
        file_digest(&dir.join("state.json"))?,
        file_tail_fingerprint(&dir.join("metrics.jsonl"))?,
        file_digest(&dir.join("migrations.json"))?,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::AccessControl;
    use crate::{McpProfile, PersistedKetConfig};
    use ket_core::{CausalPatch, FinalityController, GraphOp, MetricEvent, PersistedTrackState};
    use ket_crypto::{schema, sign_patch, ActorKeyPair, CapabilityPolicy, PatchLogStore};
    use ket_lang::suites::TestPolicy;
    use std::collections::{BTreeMap, BTreeSet};

    fn make_valid_store(
        root: &Path,
        entry_count: usize,
    ) -> (ActorKeyPair, PersistedKetConfig, crate::workspace::WorkspaceState, PatchLogStore) {
        let dir = root.join(".ket");
        fs::create_dir_all(&dir).unwrap();
        let kp = ActorKeyPair::generate("alice").unwrap();
        let mut public_keys = BTreeMap::new();
        public_keys.insert("alice".to_string(), kp.public_key_b64.clone());
        let mut policies = BTreeMap::new();
        policies.insert("alice".to_string(), CapabilityPolicy::default());
        let cfg = PersistedKetConfig {
            remotes: BTreeMap::new(),
            superposition: crate::workspace::SuperpositionPolicy::default(),
            require_explicit_goals: false,
            version: 1,
            domain: "ket.local".to_string(),
            policies,
            public_keys,
            human_actors: BTreeSet::new(),
            webhook_urls: vec![],
            tracks: None,
            tests: TestPolicy::default(),
            deps: None,
            access: AccessControl::default(),
            trusted_ca_keys: BTreeMap::new(),
            revoked_cert_ids: vec![],
            signed_crls: vec![],
            release_trust_roots: vec![],
            key_id: None,
            policy_model_version: 1,
            external_plugins: vec![],
            git_export: ket_core::GitExportPolicy::default(),
            formatters: None,
            canonical_projection: None,
            format_activation: None,
            trust_anchor_mac: None,
        };
        let mut log = PatchLogStore::from_entries(dir.join("log.jsonl"), vec![]);
        for i in 1..=entry_count {
            let mut p = CausalPatch {
                metadata: std::collections::BTreeMap::new(),
                id: format!("p_{i}"),
                author: "alice".to_string(),
                intent: format!("edit {i}"),
                goal_id: None,
                base_frontier: format!("F{}", i - 1),
                parents: if i == 1 {
                    vec![]
                } else {
                    vec![format!("p_{}", i - 1)]
                },
                assumes: vec![],
                mutates: vec![GraphOp::MutateBody {
                    node_id: "fn_m_f".to_string(),
                    new_body: format!("def f():\n    return {i}\n"),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                witnesses: vec![],
                principal: None,
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: false,
                authorization: None,
            };
            sign_patch(&mut p, &kp).unwrap();
            log.stage(p).unwrap();
        }
        let state = crate::workspace::WorkspaceState {
            track: PersistedTrackState::default(),
            patch_counter: entry_count,
            log_entry_count: log.entries.len(),
            log_tip: Some(log.tip_hash()),
            frontier_tips: BTreeMap::new(),
            finality: FinalityController::default(),
            pending: vec![],
            pending_certs: BTreeMap::new(),
            pending_cosigner_certs: BTreeMap::new(),
            pending_change_sets: BTreeMap::new(),
            superposition_change_sets: BTreeMap::new(),
            quarantined_patches: vec![],
            restrictions: crate::security::Restrictions::default(),
            superpositions: vec![],
            conflicts: vec![],
            proposal_journal: BTreeMap::new(),
            goals: BTreeMap::new(),
            consumed_action_nonces: vec![],
            excision_records: vec![],
            releases: BTreeMap::new(),
            remote_sync_anchors: BTreeMap::new(),
            format_activation: None,
            trust_anchor_mac: None,
        };
        (kp, cfg, state, log)
    }

    #[test]
    fn suffix_journal_recovers_before_append_mid_torn_append_and_idempotently_after_append() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join(".ket");
        let (kp, cfg, mut state, mut log) = make_valid_store(root, 12);

        let initial_log = log.encode().unwrap();
        let initial_metric = format!(
            "{}\n",
            schema::encode(&MetricEvent {
                kind: "edit_collapsed".into(),
                duration_ms: None,
                detail: "p_12".into(),
            })
            .unwrap()
        );
        let init_tx = Transaction {
            config: schema::encode(&cfg).unwrap(),
            state: schema::encode(&state).unwrap(),
            log: JournalFileUpdate::Replace(initial_log.clone()),
            metrics: JournalFileUpdate::Replace(initial_metric.clone()),
            migrations: None,
            webhook_outbox: None,
            plugin_lock: None,
        };
        init_tx.commit(&dir).unwrap();

        let prev_log_len = initial_log.len() as u64;
        let prev_log_sha = hex::encode(Sha512::digest(initial_log.as_bytes()));
        let prev_metrics_len = initial_metric.len() as u64;
        let prev_metrics_sha = hex::encode(Sha512::digest(initial_metric.as_bytes()));

        let mut next_patch = CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_13".to_string(),
            author: "alice".to_string(),
            intent: "edit 13".to_string(),
            goal_id: None,
            base_frontier: "F12".to_string(),
            parents: vec!["p_12".to_string()],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: "fn_m_f".to_string(),
                new_body: "def f():\n    return 13\n".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        sign_patch(&mut next_patch, &kp).unwrap();
        let entry_13 = log.stage(next_patch).unwrap();
        let log_suffix = format!("{}\n", schema::encode(&entry_13).unwrap());
        let metrics_suffix = format!(
            "{}\n",
            schema::encode(&MetricEvent {
                kind: "edit_collapsed".into(),
                duration_ms: None,
                detail: "p_13".into(),
            })
            .unwrap()
        );
        state.patch_counter = 13;
        state.log_entry_count = 13;
        state.log_tip = Some(log.tip_hash());

        let expected_final_log = format!("{initial_log}{log_suffix}");
        let expected_final_metrics = format!("{initial_metric}{metrics_suffix}");
        let suffix_tx = Transaction {
            config: schema::encode(&cfg).unwrap(),
            state: schema::encode(&state).unwrap(),
            log: JournalFileUpdate::Append {
                prev_len: prev_log_len,
                prev_sha512: prev_log_sha,
                new_sha512: Some(hex::encode(Sha512::digest(expected_final_log.as_bytes()))),
                appended_suffix: log_suffix.clone(),
            },
            metrics: JournalFileUpdate::Append {
                prev_len: prev_metrics_len,
                prev_sha512: prev_metrics_sha,
                new_sha512: Some(hex::encode(Sha512::digest(
                    expected_final_metrics.as_bytes(),
                ))),
                appended_suffix: metrics_suffix.clone(),
            },
            migrations: None,
            webhook_outbox: None,
            plugin_lock: None,
        };
        let encoded_journal = schema::encode(&suffix_tx).unwrap();
        assert!(
            encoded_journal.len() < initial_log.len(),
            "suffix journal ({}) must be O(1) and much smaller than full log ({})",
            encoded_journal.len(),
            initial_log.len()
        );

        let mut torn_log = initial_log;
        torn_log.push_str(&log_suffix[..log_suffix.len() / 2]);
        fs::write(dir.join("log.jsonl"), &torn_log).unwrap();
        let mut torn_metrics = initial_metric;
        torn_metrics.push_str(&metrics_suffix[..10]);
        fs::write(dir.join("metrics.jsonl"), &torn_metrics).unwrap();
        fs::write(dir.join(JOURNAL), encoded_journal.as_bytes()).unwrap();

        Transaction::recover_with_key_home(root, None).unwrap();
        assert!(!dir.join(JOURNAL).exists());
        assert_eq!(
            fs::read_to_string(dir.join("log.jsonl")).unwrap(),
            expected_final_log
        );
        assert_eq!(
            fs::read_to_string(dir.join("metrics.jsonl")).unwrap(),
            expected_final_metrics
        );

        fs::write(dir.join(JOURNAL), encoded_journal.as_bytes()).unwrap();
        Transaction::recover_with_key_home(root, None).unwrap();
        assert!(!dir.join(JOURNAL).exists());
        assert_eq!(
            fs::read_to_string(dir.join("log.jsonl")).unwrap(),
            expected_final_log
        );
        assert_eq!(
            fs::read_to_string(dir.join("metrics.jsonl")).unwrap(),
            expected_final_metrics
        );

        let bad_prefix_tx = Transaction {
            config: schema::encode(&cfg).unwrap(),
            state: schema::encode(&state).unwrap(),
            log: JournalFileUpdate::Append {
                prev_len: prev_log_len,
                prev_sha512: "0".repeat(128),
                new_sha512: None,
                appended_suffix: log_suffix,
            },
            metrics: JournalFileUpdate::Replace(expected_final_metrics),
            migrations: None,
            webhook_outbox: None,
            plugin_lock: None,
        };
        fs::write(dir.join(JOURNAL), schema::encode(&bad_prefix_tx).unwrap()).unwrap();
        let err = Transaction::recover_with_key_home(root, None).unwrap_err();
        assert!(err.contains("prefix SHA-512 mismatch"), "{err}");
    }

    #[test]
    fn cheap_revision_detects_edits_on_large_logs_and_small_metadata_files() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let store = tmp.path().join("store");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("m.py"), "def f():\n    return 1\n").unwrap();

        let ws = crate::KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full)
            .unwrap();
        ws.persist_all().unwrap();
        let dir = store.join(".ket");

        let large_log = format!("{}\n", "a".repeat(160 * 1024));
        fs::write(dir.join("log.jsonl"), &large_log).unwrap();
        let r0 = revision(&dir).unwrap();
        let r0_again = revision(&dir).unwrap();
        assert_eq!(r0, r0_again);

        let mut appended = large_log;
        appended.push_str("tail-append\n");
        fs::write(dir.join("log.jsonl"), &appended).unwrap();
        let r1 = revision(&dir).unwrap();
        assert_ne!(r0, r1);

        let mut same_len_tail_edit = appended.clone().into_bytes();
        let last_non_nl = same_len_tail_edit.len() - 2;
        same_len_tail_edit[last_non_nl] = b'X';
        fs::write(dir.join("log.jsonl"), &same_len_tail_edit).unwrap();
        let r2 = revision(&dir).unwrap();
        assert_ne!(r1, r2);

        let cfg_bytes = fs::read(dir.join("config.json")).unwrap();
        let mut cfg_same_len = cfg_bytes;
        if let Some(pos) = cfg_same_len.windows(9).position(|w| w == b"ket.local") {
            cfg_same_len[pos] = b'x';
        }
        fs::write(dir.join("config.json"), &cfg_same_len).unwrap();
        let r3 = revision(&dir).unwrap();
        assert_ne!(r2, r3);
    }

    #[test]
    fn transaction_recovery_succeeds_with_sealed_log_pack_and_jsonl_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join(".ket");
        let (kp, cfg, mut state, mut log) = make_valid_store(root, 4);

        let initial_entries = log.entries.to_vec();
        crate::log_pack::write_log_pack(&crate::log_pack::log_pack_path(&dir), &initial_entries)
            .unwrap();
        fs::write(dir.join("config.json"), schema::encode(&cfg).unwrap()).unwrap();
        fs::write(dir.join("state.json"), schema::encode(&state).unwrap()).unwrap();
        fs::write(dir.join("log.jsonl"), b"").unwrap();
        fs::write(dir.join("metrics.jsonl"), b"").unwrap();

        let mut next_patch = CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_5".to_string(),
            author: "alice".to_string(),
            intent: "tail edit after seal".to_string(),
            goal_id: None,
            base_frontier: "F4".to_string(),
            parents: vec!["p_4".to_string()],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: "fn_m_f".to_string(),
                new_body: "def f():\n    return 5\n".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        sign_patch(&mut next_patch, &kp).unwrap();
        let entry5 = log.stage(next_patch).unwrap();
        let suffix = format!("{}\n", schema::encode(&entry5).unwrap());

        state.patch_counter = 5;
        state.log_entry_count = 5;
        state.log_tip = Some(entry5.entry_hash.clone());

        let tx = Transaction {
            config: schema::encode(&cfg).unwrap(),
            state: schema::encode(&state).unwrap(),
            log: JournalFileUpdate::Append {
                prev_len: 0,
                prev_sha512: hex::encode(Sha512::digest([])),
                new_sha512: Some(hex::encode(Sha512::digest(suffix.as_bytes()))),
                appended_suffix: suffix.clone(),
            },
            metrics: JournalFileUpdate::Replace(String::new()),
            migrations: None,
            webhook_outbox: None,
            plugin_lock: None,
        };
        fs::write(dir.join(JOURNAL), schema::encode(&tx).unwrap()).unwrap();

        Transaction::recover_with_key_home(root, None).unwrap();
        assert!(!dir.join(JOURNAL).exists());
        assert_eq!(fs::read_to_string(dir.join("log.jsonl")).unwrap(), suffix);
        let combined = crate::log_pack::read_combined_log_entries_readonly(&dir).unwrap();
        assert_eq!(combined.len(), 5);
        assert_eq!(combined[4].entry_hash, entry5.entry_hash);
    }
}
