use crate::remote::{RemoteAuth, Transfer};
use crate::workspace::{
    DaemonCleanResolutionRequest, DaemonCleanResolutionResponse, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandPrepareResponse, DaemonLandReconcileRequest,
    DaemonLandReconcileResponse, LensBinding, LensCheckEditReport, LensCheckEditRequest,
    LensPatchOutcome, ObservedUpstreamFrontier, RemoteFreshnessReport,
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
    /// Sign a `ket-sync-v1:<manifest>` `SyncHead` digest for remote push.
    SyncHead { manifest: String },
    /// Sign an algebraically reconciled [`CausalPatch`] during a diverged remote pull.
    ReconciledPatch { patch: Box<CausalPatch> },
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
}

/// Response payload for `POST /api/lens/spawn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLensSpawnResponse {
    pub base_frontier: FrontierId,
    pub files: usize,
    pub revision: String,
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
        let start = std::time::Instant::now();
        let res = Self::discover_inner(root);
        if ket_core::startup_profile_enabled() {
            let found = matches!(res, Ok(Some(_)));
            ket_core::startup_profile_span("daemon.discover", start, &format!("found={found}"));
        }
        res
    }

    fn discover_inner(root: &Path) -> Result<Option<Self>, String> {
        let dir = root.join(".ket");
        if !dir
            .join("daemon.lock")
            .try_exists()
            .map_err(|e| e.to_string())?
        {
            return Ok(None);
        }
        let lock = open_lock(&dir)?;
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
        let _ping_guard = ket_core::startup_profile_guard("daemon.ping", String::new);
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

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        Self::http_agent()
            .get(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .call()
            .and_then(|mut r| r.body_mut().read_json::<Result<T, String>>())
            .map_err(|e| format!("Daemon request failed ({path}): {e}"))?
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: impl Serialize) -> Result<T, String> {
        Self::http_agent()
            .post(format!("{}{path}", self.0.addr))
            .header("Authorization", format!("Bearer {}", self.0.token))
            .send_json(body)
            .and_then(|mut r| r.body_mut().read_json::<Result<T, String>>())
            .map_err(|e| format!("Daemon request failed ({path}): {e}"))?
    }

    /// Fetch lightweight workspace metadata from the active daemon without opening a local workspace.
    pub fn workspace_context(&self) -> Result<DaemonWorkspaceContext, String> {
        self.get("/api/workspace/context")
    }

    /// Prepare unsigned lens landing batches on the authoritative daemon.
    pub fn prepare_lens_land(
        &self,
        req: &DaemonLandPrepareRequest,
    ) -> Result<DaemonLandPrepareResponse, String> {
        self.post("/api/lens/land/prepare", req)
    }

    /// Build the next unsigned lens patch for multi-batch landings using current daemon state.
    pub fn build_next_lens_patch(
        &self,
        req: &DaemonLandPatchRequest,
    ) -> Result<CausalPatch, String> {
        self.post("/api/lens/land/patch", req)
    }

    /// Prepare a clean auto-resolution candidate on the daemon for client verification and signing.
    pub fn prepare_clean_resolution(
        &self,
        req: &DaemonCleanResolutionRequest,
    ) -> Result<DaemonCleanResolutionResponse, String> {
        self.post("/api/lens/land/clean-resolution", req)
    }

    /// Reconcile a local lens directory against the daemon's committed Frontier after landing.
    pub fn reconcile_lens_land(
        &self,
        req: &DaemonLandReconcileRequest,
    ) -> Result<DaemonLandReconcileResponse, String> {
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
        let _rpc_guard = ket_core::startup_profile_guard("daemon.rpc", || "op=land".to_owned());
        if cert.is_some() || fresh {
            self.post(
                "/api/lens/land",
                json!({ "patch": patch, "cert": cert, "fresh": fresh }),
            )
        } else {
            self.post("/api/lens/land", patch)
        }
    }

    /// Sync a local lens directory directly through the active daemon without opening a second workspace.
    pub fn sync_worktree(
        &self,
        req: &DaemonSyncWorktreeRequest,
    ) -> Result<DaemonSyncWorktreeResponse, String> {
        self.post("/api/lens/sync-worktree", req)
    }

    /// Execute remote sync (and optional local lens projection) through the active daemon.
    pub fn remote_sync(
        &self,
        req: &DaemonRemoteSyncRequest,
    ) -> Result<DaemonRemoteSyncResponse, String> {
        self.post("/api/remote/sync", req)
    }

    /// Register a client-signed agent certificate and materialize its scoped lens through the daemon.
    pub fn spawn_lens(
        &self,
        req: &DaemonLensSpawnRequest,
    ) -> Result<DaemonLensSpawnResponse, String> {
        self.post("/api/lens/spawn", req)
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
        })
    }

    /// Refresh the daemon and return the committed revision for local projection.
    pub fn sync(&self) -> Result<String, String> {
        let _rpc_guard = ket_core::startup_profile_guard("daemon.rpc", || "op=sync".to_owned());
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
