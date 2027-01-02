use clap::{Args, Subcommand};
use ket_crypto::{ActorKeyPair, ShortLivedCert};
use ket_workspace::{git, remote, KetWorkspaceServer, McpProfile};
use std::fs;
use std::path::PathBuf;

#[derive(Args)]
pub(super) struct Workspace {
    src_dir: PathBuf,
    #[arg(long)]
    store: Option<PathBuf>,
}

impl Workspace {
    fn open(self) -> Result<KetWorkspaceServer, String> {
        crate::service::fail_closed_if_service_enabled(
            "bridge",
            Some(self.store.as_deref().unwrap_or(&self.src_dir)),
            None,
        )?;
        KetWorkspaceServer::new(self.src_dir, self.store, McpProfile::Full)
    }
}

#[derive(Args, Default)]
pub(super) struct RemoteAuthArgs {
    /// Optional bearer token for hosted HTTP(S) ket-server remotes (or `KET_REMOTE_TOKEN`)
    #[arg(long)]
    token: Option<String>,
    /// Optional short-lived ML-DSA-87 certificate JSON file (or `KET_REMOTE_CERT`)
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Optional ML-DSA-87 subject private key JSON file for `X-Ket-Cert` proof-of-possession (or `KET_REMOTE_KEY`)
    #[arg(long)]
    key: Option<PathBuf>,
    /// Optional delegation certificate chain JSON array file for sub-delegated certs (or `KET_REMOTE_CERT_CHAIN`)
    #[arg(long)]
    cert_chain: Option<PathBuf>,
}

impl RemoteAuthArgs {
    pub(super) fn resolve_for(self, url: &str) -> Result<Option<remote::RemoteAuth>, String> {
        match self.resolve()? {
            Some(auth) => Ok(Some(auth)),
            None => crate::onboarding::auth(url),
        }
    }

    pub(super) fn resolve(self) -> Result<Option<remote::RemoteAuth>, String> {
        let bearer_token = self
            .token
            .or_else(|| std::env::var("KET_REMOTE_TOKEN").ok())
            .filter(|v| !v.trim().is_empty());
        let cert_path = self
            .cert
            .or_else(|| std::env::var_os("KET_REMOTE_CERT").map(PathBuf::from));
        let cert = match cert_path {
            Some(path) => {
                let raw = fs::read(&path)
                    .map_err(|e| format!("Read remote cert {}: {e}", path.display()))?;
                let parsed: ShortLivedCert = serde_json::from_slice(&raw)
                    .map_err(|e| format!("Invalid remote cert {}: {e}", path.display()))?;
                Some(parsed)
            }
            None => None,
        };
        let key_path = self
            .key
            .or_else(|| std::env::var_os("KET_REMOTE_KEY").map(PathBuf::from));
        let cert_key = match key_path {
            Some(path) => {
                let raw = fs::read(&path)
                    .map_err(|e| format!("Read remote key {}: {e}", path.display()))?;
                let parsed: ActorKeyPair = serde_json::from_slice(&raw)
                    .map_err(|e| format!("Invalid remote key {}: {e}", path.display()))?;
                Some(parsed)
            }
            None => None,
        };
        let chain_path = self
            .cert_chain
            .or_else(|| std::env::var_os("KET_REMOTE_CERT_CHAIN").map(PathBuf::from));
        let cert_chain = match chain_path {
            Some(path) => {
                let raw = fs::read(&path)
                    .map_err(|e| format!("Read remote cert chain {}: {e}", path.display()))?;
                serde_json::from_slice::<Vec<ShortLivedCert>>(&raw)
                    .map_err(|e| format!("Invalid remote cert chain {}: {e}", path.display()))?
            }
            None => Vec::new(),
        };
        if bearer_token.is_none() && cert.is_none() {
            Ok(None)
        } else {
            Ok(Some(remote::RemoteAuth {
                bearer_token,
                cert,
                cert_key,
                cert_chain,
            }))
        }
    }
}

pub(super) fn parse_trusted_keys_and_cas(
    trusted_keys: &[PathBuf],
    trusted_cas: &[PathBuf],
) -> Result<(Vec<ActorKeyPair>, Vec<ActorKeyPair>), String> {
    let mut keys = Vec::with_capacity(trusted_keys.len());
    for key_path in trusted_keys {
        let raw = fs::read(key_path)
            .map_err(|e| format!("Read trusted public key {}: {e}", key_path.display()))?;
        let kp: ActorKeyPair = ket_crypto::schema::decode(&raw)
            .map_err(|e| format!("Invalid trusted public key {}: {e}", key_path.display()))?;
        kp.validate_public()?;
        keys.push(kp.public_only());
    }
    let mut cas = Vec::with_capacity(trusted_cas.len());
    for ca_path in trusted_cas {
        let raw = fs::read(ca_path)
            .map_err(|e| format!("Read trusted CA key {}: {e}", ca_path.display()))?;
        let kp: ActorKeyPair = ket_crypto::schema::decode(&raw)
            .map_err(|e| format!("Invalid trusted CA key {}: {e}", ca_path.display()))?;
        kp.validate_public()?;
        cas.push(kp.public_only());
    }
    Ok((keys, cas))
}

pub(super) fn load_trusted_keys_and_cas(
    ws: &mut KetWorkspaceServer,
    trusted_keys: &[PathBuf],
    trusted_cas: &[PathBuf],
) -> Result<(), String> {
    let (keys, cas) = parse_trusted_keys_and_cas(trusted_keys, trusted_cas)?;
    for kp in keys {
        if ws
            .keys
            .get(&kp.actor_id)
            .is_some_and(|old| old.public_key_b64 != kp.public_key_b64)
        {
            return Err(format!("Trusted key mismatch for actor '{}'", kp.actor_id));
        }
        ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
    }
    for kp in cas {
        ws.add_trusted_ca(&kp);
    }
    Ok(())
}

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Import a local Git branch or fetch and import a remote branch
    GitImport {
        #[command(flatten)]
        workspace: Workspace,
        git_dir: PathBuf,
        #[arg(long)]
        remote: Option<String>,
        /// Defaults to HEAD locally and main with --remote
        #[arg(long)]
        branch: Option<String>,
    },
    /// Fetch, reconcile and fast-forward a Git remote with the verified public-surface Frontier
    GitSync {
        #[command(flatten)]
        workspace: Workspace,
        git_dir: PathBuf,
        #[arg(long, default_value = "origin")]
        remote: String,
        #[arg(long, default_value = "main")]
        branch: String,
        /// Override `BodyOnly` export policy (`contract-stubs` or `omit`)
        #[arg(long)]
        body_only_policy: Option<String>,
        /// Override maximum `BlobRef` size in bytes exported inline to Git (default 50 MiB)
        #[arg(long)]
        max_blob_bytes: Option<u64>,
        /// Override oversized `BlobRef` policy (`fail-closed`, `skip-with-manifest`, or `git-lfs-pointer`)
        #[arg(long)]
        oversized_blob_mode: Option<String>,
        /// Projection mode (`preserved` default for minimal Git diffs, or `canonical`)
        #[arg(long)]
        projection: Option<String>,
        /// Optional explicit versioned canonical projection config JSON file
        #[arg(long)]
        projection_config: Option<PathBuf>,
    },
    /// Publish a signed checkpoint and missing objects to a local directory or hosted HTTP(S) ket-server
    Push {
        #[command(flatten)]
        workspace: Workspace,
        /// Local Ket remote directory or hosted HTTP(S) repo URL (e.g. `<http://host:4180/v1/repos/org/repo>`)
        remote: String,
        #[command(flatten)]
        auth: RemoteAuthArgs,
    },
    /// Fast-forward from a trusted local Ket object store or hosted HTTP(S) ket-server
    Pull {
        #[command(flatten)]
        workspace: Workspace,
        /// Local Ket remote directory or hosted HTTP(S) repo URL (e.g. `<http://host:4180/v1/repos/org/repo>`)
        remote: String,
        #[command(flatten)]
        auth: RemoteAuthArgs,
        /// Optional trusted peer ML-DSA-87 public key JSON file(s) for zero-trust bootstrap
        #[arg(long = "trusted-key")]
        trusted_keys: Vec<PathBuf>,
        /// Optional trusted CA ML-DSA-87 public key JSON file(s) for CA-chained cert verification
        #[arg(long = "trusted-ca")]
        trusted_cas: Vec<PathBuf>,
        /// Explicitly reconcile diverged mixed v1/v2 history while preserving original signatures, dependencies, and atomic groups
        #[arg(long)]
        reconcile: bool,
    },
}

pub(super) fn run(command: Commands) -> Result<(), String> {
    match command {
        Commands::GitImport {
            workspace,
            git_dir,
            branch,
            remote,
        } => {
            let mut ws = workspace.open()?;
            let branch =
                branch
                    .as_deref()
                    .unwrap_or_else(|| if remote.is_some() { "main" } else { "HEAD" });
            let sha = git::import(&mut ws, &git_dir, remote.as_deref(), branch)?;
            println!("Imported {sha} at {}", ws.repo.frontier_id());
        }
        Commands::GitSync {
            workspace,
            git_dir,
            remote,
            branch,
            body_only_policy,
            max_blob_bytes,
            oversized_blob_mode,
            projection,
            projection_config,
        } => {
            let mut ws = workspace.open()?;
            let mut policy = ws.git_export_policy.clone();
            if let Some(ref raw) = body_only_policy {
                policy.body_only_policy = ket_core::BodyOnlyExportPolicy::parse_policy(raw)?;
            }
            if let Some(bytes) = max_blob_bytes {
                policy.blob_policy.max_blob_bytes = bytes;
            }
            if let Some(ref raw) = oversized_blob_mode {
                policy.blob_policy.oversized_mode = ket_core::OversizedBlobMode::parse_mode(raw)?;
            }
            let projection_mode = projection
                .as_deref()
                .map(ket_core::ProjectionMode::parse_mode)
                .transpose()?
                .unwrap_or(ket_core::ProjectionMode::Preserved);
            let mut options = ket_workspace::GitExportOptions::from_policy(policy)
                .with_projection_mode(projection_mode);
            if let Some(ref cfg_path) = projection_config {
                options = options
                    .with_canonical_projection(crate::load_canonical_projection_config(cfg_path)?);
            }
            let sha = git::sync_with_options(&mut ws, &git_dir, &remote, &branch, &options)?;
            println!("Synced {} at {sha}", ws.repo.frontier_id());
        }
        Commands::Push {
            workspace,
            remote,
            auth,
        } => {
            let mut ws = workspace.open()?;
            let remote_target = ws
                .remotes
                .get(&remote)
                .map_or_else(|| remote.clone(), |configured| configured.url.clone());
            let auth = auth.resolve_for(&remote_target)?;
            let stats = remote::push_target(&ws, &remote_target, auth.as_ref())?;
            let _ = remote::record_push_anchor(&mut ws, &remote_target);
            println!(
                "{}",
                serde_json::to_string(&stats).map_err(|e| e.to_string())?
            );
        }
        Commands::Pull {
            workspace,
            remote,
            auth,
            trusted_keys,
            trusted_cas,
            reconcile,
        } => {
            let mut ws = workspace.open()?;
            let remote_target = ws
                .remotes
                .get(&remote)
                .map_or_else(|| remote.clone(), |configured| configured.url.clone());
            let auth = auth.resolve_for(&remote_target)?;
            load_trusted_keys_and_cas(&mut ws, &trusted_keys, &trusted_cas)?;
            let mode = if reconcile {
                remote::MixedReconcileMode::Explicit
            } else {
                remote::MixedReconcileMode::FailClosed
            };
            let stats =
                remote::pull_target_with_reconcile(&mut ws, &remote_target, auth.as_ref(), mode)?;
            println!(
                "{}",
                serde_json::to_string(&stats).map_err(|e| e.to_string())?
            );
        }
    }
    Ok(())
}
