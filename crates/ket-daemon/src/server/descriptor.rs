use crate::remote::{RemoteAuth, Transfer};
use crate::workspace::{
    DaemonCleanResolutionRequest, DaemonCleanResolutionResponse, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandPrepareResponse, DaemonLandReconcileRequest,
    DaemonLandReconcileResponse, LensBinding, LensCheckEditReport, LensCheckEditRequest,
    LensMaterializationMode, LensMaterializationSummary, LensPatchOutcome, LensPatchSubmission,
    ObservedUpstreamFrontier, RemoteFreshnessReport,
};
use ket_lang::MaterializerPolicy;
use crate::{
    IpcResultEnvelope, WorkspaceError, WorkspaceErrorCode, WorkspaceResult, IPC_ERROR_CODE_HEADER,
    IPC_ERROR_PAYLOAD_HEADER,
};
use ket_core::{CausalPatch, FrontierId};
use ket_crypto::persistence::write_private;
use ket_crypto::{ActorKeyPair, ShortLivedCert};
use rand_core::{OsRng, RngCore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Lightweight workspace context served by an active daemon so CLI commands
/// can validate bindings, resolve local credentials, and choose execution paths
/// without opening a duplicate `KetWorkspaceServer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonWorkspaceContext {
    pub source_dir: PathBuf,
    pub store_root: PathBuf,
    pub workspace_id: String,
    pub frontier: FrontierId,
    pub revision: String,
    pub default_landing_track: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub unsafe_unsandboxed_witnesses: bool,
    #[serde(default)]
    pub remotes: BTreeMap<String, String>,
    #[serde(default)]
    pub revoked_actors: BTreeSet<String>,
    #[serde(default)]
    pub public_keys: BTreeMap<String, String>,
    #[serde(default)]
    pub enrolled_actors: BTreeSet<String>,
    #[serde(default)]
    pub active_certs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_freshness: Option<RemoteFreshnessReport>,
    #[serde(default)]
    pub change_set_protocol_active: bool,
}

/// Request payload for `POST /api/lens/sync-worktree`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonSyncWorktreeRequest {
    pub work_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub only_if_behind: bool,
    #[serde(default)]
    pub refresh_conflicts: bool,
    #[serde(default)]
    pub ensure_in_place: bool,
    #[serde(default)]
    pub filesystem_policy: MaterializerPolicy,
}

/// Response payload for `POST /api/lens/sync-worktree`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonSyncWorktreeResponse {
    pub frontier: FrontierId,
    pub revision: String,
    pub synced: bool,
    pub updated: Vec<String>,
    pub preserved: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_freshness: Option<RemoteFreshnessReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub materialization: Option<LensMaterializationSummary>,
}

/// Serializable loopback authentication parameters for `POST /api/remote/sync`.
///
/// Never carries raw private signing keys; `X-Ket-Cert` proof-of-possession,
/// `SyncHead`, and reconciled patch signatures stay strictly client-side via
/// [`DaemonSignerCallback`].
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonRemoteAuth {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chain: Vec<ShortLivedCert>,
}

impl std::fmt::Debug for DaemonRemoteAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonRemoteAuth")
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_cert", &self.cert.is_some())
            .field("cert_chain_len", &self.cert_chain.len())
            .finish()
    }
}

impl From<DaemonRemoteAuth> for RemoteAuth {
    fn from(auth: DaemonRemoteAuth) -> Self {
        Self {
            bearer_token: auth.bearer_token,
            cert: auth.cert,
            cert_key: None,
            cert_chain: auth.cert_chain,
        }
    }
}

/// Ephemeral loopback signing callback endpoint hosted by the CLI during a single
/// warm-service `POST /api/remote/sync` request so private keys never leave the client.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonSignerCallback {
    pub addr: String,
    pub token: String,
}

impl std::fmt::Debug for DaemonSignerCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonSignerCallback")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// Typed signing challenge sent by the daemon to the CLI's ephemeral [`DaemonSignerCallback`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteSignRequest {
    /// Sign an `X-Ket-Cert` HTTP proof-of-possession header for a remote sync request.
    HttpPop {
        method: String,
        #[serde(rename = "pathAndQuery")]
        path_and_query: String,
        #[serde(rename = "bodySha384")]
        body_sha384: String,
        #[serde(rename = "certId")]
        cert_id: String,
        timestamp: u64,
        nonce: String,
    },
    /// Sign a `ket-sync-v1:<manifest>` `SyncHead` digest for remote push with full manifest
    /// and sync provenance context for client-side verification.
    SyncHead {
        context: Box<crate::remote::SyncHeadSignContext>,
    },
    /// Sign an algebraically reconciled [`CausalPatch`] during a diverged remote pull,
    /// bound to the source local patch and verified remote snapshot.
    ReconciledPatch {
        context: Box<crate::remote::ReconciledPatchSignContext>,
    },
}

/// Signed ML-DSA-87 signature returned by the CLI's ephemeral [`DaemonSignerCallback`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSignResponse {
    pub signature: String,
}

/// Request payload for `POST /api/remote/sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonRemoteSyncRequest {
    pub remote: String,
    pub max_retries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<PathBuf>,
    #[serde(default)]
    pub trusted_keys: Vec<ActorKeyPair>,
    #[serde(default)]
    pub trusted_cas: Vec<ActorKeyPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<DaemonRemoteAuth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<ActorKeyPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_callback: Option<DaemonSignerCallback>,
    #[serde(default)]
    pub reconcile_mixed: bool,
}

/// Response payload for `POST /api/remote/sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonRemoteSyncResponse {
    pub stats: Transfer,
    pub frontier: FrontierId,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_files: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_files: Option<Vec<String>>,
}

/// Request payload for `POST /api/lens/spawn` (contains public keys and signed cert only).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLensSpawnRequest {
    pub work_dir: PathBuf,
    pub cert: ShortLivedCert,
    pub issuer_public_key: ActorKeyPair,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cert: Option<ShortLivedCert>,
    pub subject_public_key: ActorKeyPair,
    pub ttl: u64,
    pub binding: LensBinding,
    #[serde(default)]
    pub materialization_mode: LensMaterializationMode,
    #[serde(default)]
    pub filesystem_policy: MaterializerPolicy,
}

/// Response payload for `POST /api/lens/spawn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLensSpawnResponse {
    pub base_frontier: FrontierId,
    pub files: usize,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub materialization: Option<LensMaterializationSummary>,
}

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
        let start = std::time::Instant::now();
        let res = Self::discover_inner(root);
        if ket_core::startup_profile_enabled() {
            let found = matches!(res, Ok(Some(_)));
            ket_core::startup_profile_span("daemon.discover", start, &format!("found={found}"));
        }
        res
    }

    /// Wait for the spawned child to publish before probing its ownership lock.
    /// An early shared probe can prevent the child acquiring its exclusive lock.
    pub fn discover_spawned(root: &Path, child_pid: u32) -> Option<Self> {
        let bytes = fs::read(root.join(".ket/daemon.json")).ok()?;
        let descriptor: Descriptor = serde_json::from_slice(&bytes).ok()?;
        if descriptor.pid != child_pid {
            return None;
        }
        Self::discover_typed(root).ok().flatten().filter(|client| {
            client.0.pid == child_pid && client.0.addr == descriptor.addr
        })
    }

    fn discover_inner(root: &Path) -> WorkspaceResult<Option<Self>> {
        let dir = root.join(".ket");
        let lock = match File::open(dir.join("daemon.lock")) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(WorkspaceError::from_io_error("Open daemon.lock", &e)),
        };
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
        let _ping_guard = ket_core::startup_profile_guard("daemon.ping", String::new);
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

    fn get<T: DeserializeOwned>(&self, path: &str) -> WorkspaceResult<T> {
        let response = Self::http_agent()
            .get(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .call()
            .map_err(|e| WorkspaceError::service_unavailable(format!("Daemon request failed ({path}): {e}")))?;
        Self::decode_response(path, response)
    }

    fn post_typed_with<T: DeserializeOwned>(
        &self,
        agent: &ureq::Agent,
        path: &str,
        body: impl Serialize,
    ) -> WorkspaceResult<T> {
        let response = agent
            .post(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(body)
            .map_err(|e| {
                WorkspaceError::service_unavailable(format!("Daemon request failed ({path}): {e}"))
            })?;
        Self::decode_response(path, response)
    }

    fn decode_response<T: DeserializeOwned>(
        path: &str,
        mut response: ureq::http::Response<ureq::Body>,
    ) -> WorkspaceResult<T> {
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

    /// Fetch lightweight workspace metadata from the active daemon without opening a local workspace.
    pub fn workspace_context(&self) -> Result<DaemonWorkspaceContext, String> {
        self.workspace_context_typed().map_err(WorkspaceError::into_message)
    }

    pub fn workspace_context_typed(&self) -> WorkspaceResult<DaemonWorkspaceContext> {
        self.get("/api/workspace/context")
    }

    /// Prepare unsigned lens landing batches on the authoritative daemon.
    pub fn prepare_lens_land(
        &self,
        req: &DaemonLandPrepareRequest,
    ) -> Result<DaemonLandPrepareResponse, String> {
        self.prepare_lens_land_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn prepare_lens_land_typed(
        &self,
        req: &DaemonLandPrepareRequest,
    ) -> WorkspaceResult<DaemonLandPrepareResponse> {
        self.post("/api/lens/land/prepare", req)
    }

    /// Build the next unsigned lens patch for multi-batch landings using current daemon state.
    pub fn build_next_lens_patch(
        &self,
        req: &DaemonLandPatchRequest,
    ) -> Result<CausalPatch, String> {
        self.build_next_lens_patch_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn build_next_lens_patch_typed(
        &self,
        req: &DaemonLandPatchRequest,
    ) -> WorkspaceResult<CausalPatch> {
        self.post("/api/lens/land/patch", req)
    }

    /// Prepare a clean auto-resolution candidate on the daemon for client verification and signing.
    pub fn prepare_clean_resolution(
        &self,
        req: &DaemonCleanResolutionRequest,
    ) -> Result<DaemonCleanResolutionResponse, String> {
        self.prepare_clean_resolution_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn prepare_clean_resolution_typed(
        &self,
        req: &DaemonCleanResolutionRequest,
    ) -> WorkspaceResult<DaemonCleanResolutionResponse> {
        self.post("/api/lens/land/clean-resolution", req)
    }

    /// Reconcile a local lens directory against the daemon's committed Frontier after landing.
    pub fn reconcile_lens_land(
        &self,
        req: &DaemonLandReconcileRequest,
    ) -> Result<DaemonLandReconcileResponse, String> {
        self.reconcile_lens_land_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn reconcile_lens_land_typed(
        &self,
        req: &DaemonLandReconcileRequest,
    ) -> WorkspaceResult<DaemonLandReconcileResponse> {
        self.post("/api/lens/land/reconcile", req)
    }

    /// Submit a client-signed lens patch and optional certificate to the active daemon.
    pub fn land_with_cert(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        self.land_with_options(patch, cert, false)
    }

    /// Submit a client-signed lens patch, optional certificate, and fresh-verification option.
    pub fn land_with_options(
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
        self.land_with_evidence_typed(patch, cert, fresh)
            .map(|submission| submission.outcome)
    }

    /// Submit a client-signed lens patch, optional certificate, and fresh-verification option,
    /// returning the solver outcome together with any actual verification evidence summary.
    pub fn land_with_evidence(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        self.land_with_evidence_typed(patch, cert, fresh)
            .map_err(WorkspaceError::into_message)
    }

    pub(crate) fn land_with_evidence_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> WorkspaceResult<LensPatchSubmission> {
        let _rpc_guard = ket_core::startup_profile_guard("daemon.rpc", || "op=land".to_owned());
        let submission: LensPatchSubmission = if cert.is_some() || fresh {
            self.post(
                "/api/lens/land",
                json!({ "patch": patch, "cert": cert, "fresh": fresh }),
            )?
        } else {
            self.post("/api/lens/land", patch)?
        };
        Ok(LensPatchSubmission::new(
            submission.outcome,
            submission.evidence,
        ))
    }

    /// Submit a client-signed `ket-change-set-v1` lens change set to an active daemon.
    pub fn land_change_set_with_options(
        &self,
        req: &crate::user_service::LandChangeSetSubmitRequest,
    ) -> Result<crate::user_service::LandChangeSetOutcomeResponse, String> {
        self.land_change_set_with_options_typed(req)
            .map_err(WorkspaceError::into_message)
    }

    pub(crate) fn land_change_set_with_options_typed(
        &self,
        req: &crate::user_service::LandChangeSetSubmitRequest,
    ) -> WorkspaceResult<crate::user_service::LandChangeSetOutcomeResponse> {
        let _rpc_guard =
            ket_core::startup_profile_guard("daemon.rpc", || "op=land_change_set".to_owned());
        self.post("/api/lens/land-change-set", req)
    }

    /// Sync a local lens directory directly through the active daemon without opening a second workspace.
    pub fn sync_worktree(
        &self,
        req: &DaemonSyncWorktreeRequest,
    ) -> Result<DaemonSyncWorktreeResponse, String> {
        self.sync_worktree_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn sync_worktree_typed(
        &self,
        req: &DaemonSyncWorktreeRequest,
    ) -> WorkspaceResult<DaemonSyncWorktreeResponse> {
        self.post("/api/lens/sync-worktree", req)
    }

    /// Execute remote sync (and optional local lens projection) through the active daemon.
    pub fn remote_sync(
        &self,
        req: &DaemonRemoteSyncRequest,
    ) -> Result<DaemonRemoteSyncResponse, String> {
        self.remote_sync_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn remote_sync_typed(
        &self,
        req: &DaemonRemoteSyncRequest,
    ) -> WorkspaceResult<DaemonRemoteSyncResponse> {
        self.post("/api/remote/sync", req)
    }

    /// Register a client-signed agent certificate and materialize its scoped lens through the daemon.
    pub fn spawn_lens(
        &self,
        req: &DaemonLensSpawnRequest,
    ) -> Result<DaemonLensSpawnResponse, String> {
        self.spawn_lens_typed(req).map_err(WorkspaceError::into_message)
    }

    pub fn spawn_lens_typed(
        &self,
        req: &DaemonLensSpawnRequest,
    ) -> WorkspaceResult<DaemonLensSpawnResponse> {
        self.post("/api/lens/spawn", req)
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
        let _rpc_guard =
            ket_core::startup_profile_guard("daemon.rpc", || "op=observed_upstream".to_owned());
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
            diverged: false,
        })
    }

    /// Refresh the daemon and return the committed revision for local projection.
    pub fn sync(&self) -> Result<String, String> {
        self.sync_typed().map_err(WorkspaceError::into_message)
    }

    /// Refresh the daemon and return the committed revision or a typed [`WorkspaceError`].
    pub fn sync_typed(&self) -> WorkspaceResult<String> {
        let _rpc_guard = ket_core::startup_profile_guard("daemon.rpc", || "op=sync".to_owned());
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

    fn land_signed_patch_with_evidence(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        self.land_with_evidence(patch, cert, fresh)
    }

    fn land_signed_patch_with_evidence_typed(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> WorkspaceResult<LensPatchSubmission> {
        self.land_with_evidence_typed(patch, cert, fresh)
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
