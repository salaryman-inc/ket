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
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        write_atomic(&dir.join(JOURNAL), &bytes)?;
        self.publish(dir)
    }

    pub(crate) fn recover(dir: &Path) -> Result<(), String> {
        let bytes = match fs::read(dir.join(JOURNAL)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("Read workspace transaction: {e}")),
        };
        let tx: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Corrupt workspace transaction: {e}"))?;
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
