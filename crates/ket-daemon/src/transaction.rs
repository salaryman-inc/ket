//! The log, environments, actor keys and metrics form a single commit. A synced
//! redo record makes publishing them idempotent across process death. Checkpoints
//! are derived caches and can safely lag the transaction.

use crate::write_atomic;
use ket_crypto::persistence::sync_directory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

const JOURNAL: &str = "transaction.json";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Transaction {
    pub(crate) config: String,
    pub(crate) state: String,
    pub(crate) log: String,
    pub(crate) metrics: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) migrations: Option<String>,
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
        if let Some(ref mig) = tx.migrations {
            ket_crypto::schema::current(mig.as_bytes()).map_err(|e| e.to_string())?;
        }
        for line in tx
            .log
            .lines()
            .chain(tx.metrics.lines())
            .filter(|line| !line.trim().is_empty())
        {
            ket_crypto::schema::current(line.as_bytes()).map_err(|e| e.to_string())?;
        }
        for name in [
            "config.json",
            "state.json",
            "log.jsonl",
            "metrics.jsonl",
            "migrations.json",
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
            } else if matches!(name, "state.json" | "migrations.json") {
                ket_crypto::schema::current(contents.as_bytes()).map_err(|e| e.to_string())?;
            } else {
                for line in contents.lines().filter(|line| !line.trim().is_empty()) {
                    ket_crypto::schema::current(line.as_bytes()).map_err(|e| e.to_string())?;
                }
            }
        }
        tx.publish(dir)
    }

    fn publish(&self, dir: &Path) -> Result<(), String> {
        for (name, content) in [
            ("config.json", &self.config),
            ("log.jsonl", &self.log),
            ("state.json", &self.state),
            ("metrics.jsonl", &self.metrics),
        ] {
            write_atomic(&dir.join(name), content.as_bytes())?;
        }
        if let Some(ref migrations) = self.migrations {
            write_atomic(&dir.join("migrations.json"), migrations.as_bytes())?;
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

/// Combine per-file `(byte_len, sha512)` digests for `config.json`, `log.jsonl`,
/// `state.json`, `metrics.jsonl`, and optional `migrations.json` into a single revision digest.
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

/// Compare content, not mtimes. Two writers can produce equal-length files in
/// one timestamp tick. Also detects changes made outside a daemon transaction.
pub(crate) fn revision(dir: &Path) -> Result<[u8; 64], String> {
    Ok(combine_revision(&[
        file_digest(&dir.join("config.json"))?,
        file_digest(&dir.join("log.jsonl"))?,
        file_digest(&dir.join("state.json"))?,
        file_digest(&dir.join("metrics.jsonl"))?,
        file_digest(&dir.join("migrations.json"))?,
    ]))
}
