//! The log, environments, actor keys and metrics form a single commit. A synced
//! redo record makes publishing them idempotent across process death. Checkpoints
//! are derived caches and can safely lag the transaction.

use crate::write_atomic;
use ket_crypto::persistence::sync_directory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

const JOURNAL: &str = "transaction.json";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Transaction {
    pub(crate) config: String,
    pub(crate) state: String,
    pub(crate) log: String,
    pub(crate) metrics: String,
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
        for line in tx
            .log
            .lines()
            .chain(tx.metrics.lines())
            .filter(|line| !line.trim().is_empty())
        {
            ket_crypto::schema::current(line.as_bytes()).map_err(|e| e.to_string())?;
        }
        for name in ["config.json", "state.json", "log.jsonl", "metrics.jsonl"] {
            let contents = match fs::read_to_string(dir.join(name)) {
                Ok(data) => data,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("Read {name} before recovery: {e}")),
            };
            if name == "config.json" {
                let previous: crate::PersistedKetConfig =
                    ket_crypto::schema::decode(contents.as_bytes())?;
                previous.validate_version()?;
            } else if name == "state.json" {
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
        fs::remove_file(dir.join(JOURNAL))
            .map_err(|e| format!("Retire workspace transaction: {e}"))?;
        sync_directory(dir)
    }
}

/// Compare content, not mtimes. Two writers can produce equal-length files in
/// one timestamp tick. Also detects changes made outside a daemon transaction.
pub(crate) fn revision(dir: &Path) -> Result<[u8; 64], String> {
    let mut digest = Sha512::new();
    for name in ["config.json", "log.jsonl", "state.json", "metrics.jsonl"] {
        match fs::read(dir.join(name)) {
            Ok(bytes) => {
                digest.update(bytes.len().to_le_bytes());
                digest.update(bytes);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => digest.update(usize::MAX.to_le_bytes()),
            Err(e) => return Err(format!("Read {name}: {e}")),
        }
    }
    Ok(digest.finalize().into())
}
