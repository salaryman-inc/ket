use ket_core::CausalPatch;
use ket_crypto::persistence::write_private;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    schema_version: u32,
    addr: String,
    token: String,
    pid: u32,
}

pub(super) struct Registration {
    path: PathBuf,
    _lock: File,
}

fn open_lock(dir: &Path) -> Result<File, String> {
    File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("daemon.lock"))
        .map_err(|e| format!("Open daemon.lock: {e}"))
}

impl Registration {
    pub(super) fn publish(root: &Path, addr: &str, token: &str) -> Result<Self, String> {
        let dir = root.join(".ket");
        let lock = open_lock(&dir)?;
        lock.try_lock()
            .map_err(|e| format!("Daemon already running or cannot lock daemon.lock: {e}"))?;
        let path = dir.join("daemon.json");
        let descriptor = Descriptor {
            schema_version: 1,
            addr: addr.to_owned(),
            token: token.to_owned(),
            pid: std::process::id(),
        };
        write_private(
            &path,
            &serde_json::to_vec_pretty(&descriptor).map_err(|e| e.to_string())?,
            true,
        )?;
        Ok(Self { path, _lock: lock })
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn random_token() -> Result<String, String> {
    let mut bytes = [0; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(hex::encode(bytes))
}

/// A held OS lock distinguishes an active daemon from a descriptor left by a crash.
///
/// Only a numeric loopback address is trusted. Never forward credentials to a
/// proxy, follow a redirect, or retry a possibly committed POST on disk.
pub struct DaemonClient(Descriptor);

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("addr", &self.0.addr)
            .finish_non_exhaustive()
    }
}

impl DaemonClient {
    /// Return the live loopback origin URL discovered from `.ket/daemon.json`.
    pub fn addr(&self) -> &str {
        &self.0.addr
    }

    /// Return the bearer token only for the exact live loopback origin.
    pub fn token_for(&self, origin: &str) -> Option<&str> {
        (origin == self.0.addr).then_some(&self.0.token)
    }

    pub fn discover(root: &Path) -> Result<Option<Self>, String> {
        let dir = root.join(".ket");
        if !dir
            .join("daemon.lock")
            .try_exists()
            .map_err(|e| e.to_string())?
        {
            return Ok(None);
        }
        let lock = open_lock(&dir)?;
        match lock.try_lock() {
            Ok(()) => return Ok(None),
            Err(TryLockError::WouldBlock) => {}
            Err(e) => return Err(e.to_string()),
        }
        let bytes = fs::read(dir.join("daemon.json"))
            .map_err(|e| format!("Read active daemon.json: {e}"))?;
        let descriptor: Descriptor =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid daemon.json: {e}"))?;
        if descriptor.schema_version != 1
            || descriptor
                .addr
                .strip_prefix("http://127.0.0.1:")
                .and_then(|p| p.parse::<u16>().ok())
                .is_none_or(|port| port == 0)
            || descriptor.token.is_empty()
        {
            return Err("Invalid local daemon address, token or schemaVersion".into());
        }
        Ok(Some(Self(descriptor)))
    }
    fn post(&self, path: &str, body: impl Serialize) -> Result<Option<String>, String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_mins(10)))
            .build()
            .into();
        agent
            .post(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(body)
            .and_then(|mut r| r.body_mut().read_json::<Result<Option<String>, String>>())
            .map_err(|e| format!("Daemon request failed ({path}): {e}"))?
    }
    pub(crate) fn land(&self, patch: &CausalPatch) -> Result<Option<String>, String> {
        self.post("/api/lens/land", patch)
    }
    /// Refresh the daemon and return the committed revision for local projection.
    pub fn sync(&self) -> Result<String, String> {
        self.post("/api/lens/sync", ())?
            .ok_or_else(|| "Missing daemon revision".into())
    }
}
