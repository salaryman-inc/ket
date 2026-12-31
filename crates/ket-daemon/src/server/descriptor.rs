use crate::workspace::{
    LensCheckEditReport, LensCheckEditRequest, LensPatchOutcome, ObservedUpstreamFrontier,
};
use crate::{
    IpcResultEnvelope, WorkspaceError, WorkspaceErrorCode, WorkspaceResult, IPC_ERROR_CODE_HEADER,
    IPC_ERROR_PAYLOAD_HEADER,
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
        Self::discover_typed(root).map_err(WorkspaceError::into_message)
    }

    /// Discover an active loopback daemon from `.ket/daemon.lock` and `.ket/daemon.json`,
    /// returning a typed [`WorkspaceError`] on unreadable or malformed registration state.
    pub fn discover_typed(root: &Path) -> WorkspaceResult<Option<Self>> {
        let dir = root.join(".ket");
        if !dir
            .join("daemon.lock")
            .try_exists()
            .map_err(|e| WorkspaceError::from_io_error("Check daemon.lock", &e))?
        {
            return Ok(None);
        }
        let lock = open_lock(&dir).map_err(WorkspaceError::service_unavailable)?;
        let deadline = std::time::Instant::now() + Duration::from_millis(250);
        let bytes = loop {
            match lock.try_lock_shared() {
                Ok(()) => return Ok(None),
                Err(TryLockError::WouldBlock) => {}
                Err(e) => return Err(WorkspaceError::service_unavailable(e.to_string())),
            }
            match fs::read(dir.join("daemon.json")) {
                Ok(bytes) => break bytes,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(WorkspaceError::service_unavailable(format!(
                        "Read active daemon.json: {e}"
                    )));
                }
            }
        };
        let descriptor: Descriptor = serde_json::from_slice(&bytes)
            .map_err(|e| WorkspaceError::service_unavailable(format!("Invalid daemon.json: {e}")))?;
        if descriptor.schema_version != 1
            || descriptor
                .addr
                .strip_prefix("http://127.0.0.1:")
                .and_then(|p| p.parse::<u16>().ok())
                .is_none_or(|port| port == 0)
            || descriptor.token.is_empty()
            || !descriptor.token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(WorkspaceError::service_unavailable(
                "Invalid local daemon address, token or schemaVersion",
            ));
        }
        Ok(Some(Self(descriptor)))
    }

    fn extract_header_error(
        response: &ureq::http::Response<ureq::Body>,
    ) -> (Option<WorkspaceError>, Option<WorkspaceErrorCode>) {
        let header_err = response
            .headers()
            .get(IPC_ERROR_PAYLOAD_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(WorkspaceError::decode_header_payload);
        let header_code = header_err.as_ref().map(|e| e.code).or_else(|| {
            response
                .headers()
                .get(IPC_ERROR_CODE_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(WorkspaceErrorCode::from_code_str)
        });
        (header_err, header_code)
    }

    fn map_non_2xx_response(
        response: &mut ureq::http::Response<ureq::Body>,
        fallback_message: String,
    ) -> WorkspaceError {
        let status = response.status().as_u16();
        let (header_err, header_code) = Self::extract_header_error(response);
        if let Some(err) = header_err {
            return err;
        }
        if let Ok(body) = response.body_mut().read_json::<Value>() {
            if let Some(ket_err) = body.get("ketError") {
                if let Ok(parsed) = serde_json::from_value::<WorkspaceError>(ket_err.clone()) {
                    return parsed;
                }
            }
            let body_msg = body
                .get("error")
                .or_else(|| body.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(code_str) = body.get("errorCode").and_then(Value::as_str) {
                if let Some(code) = WorkspaceErrorCode::from_code_str(code_str) {
                    return WorkspaceError::new(code, body_msg.unwrap_or(fallback_message));
                }
            }
            if let Some(code) = header_code {
                return WorkspaceError::new(code, body_msg.unwrap_or(fallback_message));
            }
            if let Some(msg) = body_msg {
                return WorkspaceError::from_http_status(status, msg);
            }
        }
        if let Some(code) = header_code {
            return WorkspaceError::new(code, fallback_message);
        }
        WorkspaceError::from_http_status(status, fallback_message)
    }

    pub fn ping(&self) -> Result<(), String> {
        self.ping_typed().map_err(WorkspaceError::into_message)
    }

    /// Verify that the registered daemon responds and authenticates.
    ///
    /// Returns `E_PERMISSION_DENIED` on HTTP 401/403 and `E_SERVICE_UNAVAILABLE`
    /// on shutdown, transport, or unexpected status failures.
    pub fn ping_typed(&self) -> WorkspaceResult<()> {
        let mut response = Self::fast_http_agent()
            .get(format!("{}/api/daemon/ping", self.addr()))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .call()
            .map_err(|e| WorkspaceError::service_unavailable(format!("Daemon unavailable: {e}")))?;
        let status = response.status().as_u16();
        if status == 204 {
            return Ok(());
        }
        let fallback = if status == 503 {
            "Daemon is shutting down".to_string()
        } else if matches!(status, 401 | 403) {
            format!("Daemon unavailable: http status: {status}")
        } else {
            format!("Unexpected daemon ping response ({status})")
        };
        let err = Self::map_non_2xx_response(&mut response, fallback);
        if matches!(status, 401 | 403) {
            return Err(err);
        }
        if err.code == WorkspaceErrorCode::General {
            return Err(WorkspaceError::service_unavailable(err.into_message()));
        }
        Err(err)
    }

    pub fn shutdown(&self) -> Result<(), String> {
        self.shutdown_typed().map_err(WorkspaceError::into_message)
    }

    /// Request graceful shutdown of the registered daemon, returning a typed [`WorkspaceError`].
    pub fn shutdown_typed(&self) -> WorkspaceResult<()> {
        let mut response = Self::fast_http_agent()
            .post(format!("{}/api/daemon/stop", self.addr()))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_empty()
            .map_err(|e| WorkspaceError::service_unavailable(format!("Daemon stop failed: {e}")))?;
        let status = response.status().as_u16();
        if status == 204 {
            return Ok(());
        }
        let err = Self::map_non_2xx_response(
            &mut response,
            "Unexpected daemon shutdown response".to_string(),
        );
        if matches!(status, 401 | 403) {
            return Err(err);
        }
        if err.code == WorkspaceErrorCode::General {
            return Err(WorkspaceError::service_unavailable(err.into_message()));
        }
        Err(err)
    }

    fn http_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_mins(10)))
            .build()
            .into()
    }

    fn post_typed_with<T: DeserializeOwned>(
        &self,
        agent: &ureq::Agent,
        path: &str,
        body: impl Serialize,
    ) -> WorkspaceResult<T> {
        let mut response = agent
            .post(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(body)
            .map_err(|e| {
                WorkspaceError::service_unavailable(format!("Daemon request failed ({path}): {e}"))
            })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Self::map_non_2xx_response(
                &mut response,
                format!("Daemon request failed ({path}): http status: {status}"),
            ));
        }
        let (header_err, header_code) = Self::extract_header_error(&response);
        let envelope: IpcResultEnvelope<T> = response.body_mut().read_json().map_err(|e| {
            WorkspaceError::service_unavailable(format!("Daemon request failed ({path}): {e}"))
        })?;
        envelope.map_err(|payload| payload.into_workspace_error(header_err, header_code))
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: impl Serialize) -> WorkspaceResult<T> {
        self.post_typed_with(&Self::http_agent(), path, body)
    }

    pub(crate) fn land_with_options(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.land_with_options_typed(patch, cert, fresh)
            .map_err(WorkspaceError::into_message)
    }

    pub(crate) fn land_with_options_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> WorkspaceResult<LensPatchOutcome> {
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
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into()
    }

    /// Run a fast, lock-free single-file check-edit query against the daemon's in-memory snapshot.
    pub fn check_edit(&self, req: &LensCheckEditRequest) -> Result<LensCheckEditReport, String> {
        self.check_edit_typed(req)
            .map_err(WorkspaceError::into_message)
    }

    /// Run a fast, lock-free single-file check-edit query returning a typed [`WorkspaceError`].
    pub fn check_edit_typed(
        &self,
        req: &LensCheckEditRequest,
    ) -> WorkspaceResult<LensCheckEditReport> {
        self.post_typed_with(&Self::fast_http_agent(), "/api/lens/check-edit", req)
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
        self.sync_typed().map_err(WorkspaceError::into_message)
    }

    /// Refresh the daemon and return the committed revision or a typed [`WorkspaceError`].
    pub fn sync_typed(&self) -> WorkspaceResult<String> {
        self.post::<Option<String>>("/api/lens/sync", ())?
            .ok_or_else(|| WorkspaceError::service_unavailable("Missing daemon revision"))
    }

    /// Invoke a workspace MCP tool via the live loopback daemon's JSON-RPC `/rpc` endpoint.
    pub fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        self.call_tool_typed(name, args)
            .map_err(WorkspaceError::into_message)
    }

    /// Invoke a workspace MCP tool via `/rpc`, returning a typed [`WorkspaceError`] on
    /// transport, auth, or JSON-RPC failure while preserving legacy daemon compatibility.
    pub fn call_tool_typed(&self, name: &str, args: &Value) -> WorkspaceResult<Value> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let mut response = Self::http_agent()
            .post(format!("{}/rpc", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(req)
            .map_err(|e| {
                WorkspaceError::service_unavailable(format!("Daemon RPC failed ({name}): {e}"))
            })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Self::map_non_2xx_response(
                &mut response,
                format!("Daemon RPC failed ({name}): http status: {status}"),
            ));
        }
        let (header_err, header_code) = Self::extract_header_error(&response);
        let resp: Value = response.body_mut().read_json().map_err(|e| {
            WorkspaceError::service_unavailable(format!("Daemon RPC failed ({name}): {e}"))
        })?;
        if let Some(err) = resp.get("error") {
            if let Some(typed) = WorkspaceError::from_json_rpc_error(err) {
                return Err(typed);
            }
            if let Some(typed) = header_err {
                return Err(typed);
            }
            let msg = err["message"]
                .as_str()
                .map_or_else(|| err.to_string(), str::to_owned);
            if let Some(code) = header_code {
                return Err(WorkspaceError::new(code, msg));
            }
            return Err(WorkspaceError::from_legacy_message(msg));
        }
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| {
                WorkspaceError::service_unavailable(format!(
                    "Unexpected daemon RPC response for {name}: {resp}"
                ))
            })?;
        serde_json::from_str(text).map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Invalid JSON tool payload from daemon ({name}): {e}"
            ))
        })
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

    fn land_signed_patch_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> WorkspaceResult<LensPatchOutcome> {
        self.land_with_options_typed(patch, cert, false)
    }

    fn land_signed_patch_with_options_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> WorkspaceResult<LensPatchOutcome> {
        self.land_with_options_typed(patch, cert, fresh)
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        Self::call_tool(self, name, args)
    }

    fn call_tool_typed(&self, name: &str, args: &Value) -> WorkspaceResult<Value> {
        Self::call_tool_typed(self, name, args)
    }

    fn submission_lock_name(&self) -> Option<&str> {
        Some("daemon.land.lock")
    }
}
