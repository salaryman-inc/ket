use crate::workspace::{
    LensCheckEditReport, LensCheckEditRequest, LensPatchOutcome, ObservedUpstreamFrontier,
};
use ket_core::CausalPatch;
use ket_crypto::persistence::write_private;
use ket_crypto::ShortLivedCert;
use rand_core::{OsRng, RngCore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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
        let lock_path = dir.join("daemon.lock");
        if !lock_path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        let lock = match File::open(&lock_path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Open daemon.lock: {e}")),
        };
        let deadline = std::time::Instant::now() + Duration::from_millis(250);
        let bytes = loop {
            match lock.try_lock_shared() {
                Ok(()) => return Ok(None),
                Err(TryLockError::WouldBlock) => {}
                Err(e) => return Err(e.to_string()),
            }
            match fs::read(dir.join("daemon.json")) {
                Ok(bytes) => break bytes,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("Read active daemon.json: {e}")),
            }
        };
        let descriptor: Descriptor =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid daemon.json: {e}"))?;
        if descriptor.schema_version != 1
            || descriptor
                .addr
                .strip_prefix("http://127.0.0.1:")
                .and_then(|p| p.parse::<u16>().ok())
                .is_none_or(|port| port == 0)
            || descriptor.token.is_empty()
            || !descriptor.token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("Invalid local daemon address, token or schemaVersion".into());
        }
        Ok(Some(Self(descriptor)))
    }

    pub fn ping(&self) -> Result<(), String> {
        let response = Self::fast_http_agent()
            .get(format!("{}/api/daemon/ping", self.addr()))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .call()
            .map_err(|e| match e {
                ureq::Error::StatusCode(503) => "Daemon is shutting down".to_string(),
                other => format!("Daemon unavailable: {other}"),
            })?;
        if response.status() != 204 {
            return Err(format!(
                "Unexpected daemon ping response ({})",
                response.status()
            ));
        }
        Ok(())
    }

    pub fn shutdown(&self) -> Result<(), String> {
        let response = Self::fast_http_agent()
            .post(format!("{}/api/daemon/stop", self.addr()))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_empty()
            .map_err(|e| format!("Daemon stop failed: {e}"))?;
        if response.status() != 204 {
            return Err("Unexpected daemon shutdown response".into());
        }
        Ok(())
    }

    fn http_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_mins(10)))
            .build()
            .into()
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: impl Serialize) -> Result<T, String> {
        Self::http_agent()
            .post(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(body)
            .and_then(|mut r| r.body_mut().read_json::<Result<T, String>>())
            .map_err(|e| format!("Daemon request failed ({path}): {e}"))?
    }

    pub(crate) fn land_with_options(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        if cert.is_some() || fresh {
            self.post(
                "/api/lens/land",
                json!({ "patch": patch, "cert": cert, "fresh": fresh }),
            )
        } else {
            self.post("/api/lens/land", patch)
        }
    }

    fn fast_http_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into()
    }

    /// Run a fast, lock-free single-file check-edit query against the daemon's in-memory snapshot.
    pub fn check_edit(&self, req: &LensCheckEditRequest) -> Result<LensCheckEditReport, String> {
        Self::fast_http_agent()
            .post(format!("{}/api/lens/check-edit", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(req)
            .and_then(|mut r| r.body_mut().read_json::<Result<LensCheckEditReport, String>>())
            .map_err(|e| format!("Daemon request failed (/api/lens/check-edit): {e}"))?
    }

    /// Read the daemon's cached non-authoritative upstream Frontier notification, if any.
    pub fn observed_upstream(&self) -> Option<ObservedUpstreamFrontier> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_millis(500)))
            .build()
            .into();
        let body: Value = agent
            .get(format!("{}/api/status", self.addr()))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .call()
            .ok()?
            .body_mut()
            .read_json::<Value>()
            .ok()?;
        let upstream = body.get("upstream")?.as_object()?;
        let remote = upstream.get("remote")?.as_str()?.to_owned();
        let frontier = upstream.get("frontier")?.as_str()?.to_owned();
        let seq = upstream.get("seq").and_then(Value::as_u64);
        Some(ObservedUpstreamFrontier {
            remote,
            frontier,
            seq,
        })
    }

    /// Refresh the daemon and return the committed revision for local projection.
    pub fn sync(&self) -> Result<String, String> {
        self.post::<Option<String>>("/api/lens/sync", ())?
            .ok_or_else(|| "Missing daemon revision".into())
    }

    /// Invoke a workspace MCP tool via the live loopback daemon's JSON-RPC `/rpc` endpoint.
    pub fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let resp: Value = Self::http_agent()
            .post(format!("{}/rpc", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(req)
            .and_then(|mut r| r.body_mut().read_json::<Value>())
            .map_err(|e| format!("Daemon RPC failed ({name}): {e}"))?;
        if let Some(err) = resp.get("error") {
            let msg = err["message"]
                .as_str()
                .map_or_else(|| err.to_string(), str::to_owned);
            return Err(msg);
        }
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| format!("Unexpected daemon RPC response for {name}: {resp}"))?;
        serde_json::from_str(text)
            .map_err(|e| format!("Invalid JSON tool payload from daemon ({name}): {e}"))
    }
}

impl ket_workspace::WorkspaceSubmissionTransport for DaemonClient {
    fn land_signed_patch(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        self.land_with_options(patch, cert, false)
    }

    fn land_signed_patch_with_options(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.land_with_options(patch, cert, fresh)
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        Self::call_tool(self, name, args)
    }

    fn submission_lock_name(&self) -> Option<&str> {
        Some("daemon.land.lock")
    }
}
