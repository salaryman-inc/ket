use clap::{Args, Subcommand};
use ket_crypto::{ActorKeyPair, ShortLivedCert};
use ket_daemon::{git, remote, KetWorkspaceServer, McpProfile};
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
        KetWorkspaceServer::new(self.src_dir, self.store, McpProfile::Full)
    }
}

#[derive(Args)]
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
    /// Fetch, reconcile and fast-forward a Git remote with the verified Frontier
    GitSync {
        #[command(flatten)]
        workspace: Workspace,
        git_dir: PathBuf,
        #[arg(long, default_value = "origin")]
        remote: String,
        #[arg(long, default_value = "main")]
        branch: String,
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
        } => {
            let mut ws = workspace.open()?;
            let sha = git::sync(&mut ws, &git_dir, &remote, &branch)?;
            println!("Synced {} at {sha}", ws.repo.frontier_id());
        }
        Commands::Push {
            workspace,
            remote,
            auth,
        } => {
            let auth = auth.resolve()?;
            let stats = remote::push_target(&workspace.open()?, &remote, auth.as_ref())?;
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
        } => {
            let auth = auth.resolve()?;
            let mut ws = workspace.open()?;
            for key_path in trusted_keys {
                let raw = fs::read(&key_path).map_err(|e| {
                    format!("Read trusted public key {}: {e}", key_path.display())
                })?;
                let kp: ActorKeyPair = ket_crypto::schema::decode(&raw).map_err(|e| {
                    format!("Invalid trusted public key {}: {e}", key_path.display())
                })?;
                kp.validate_public()?;
                if ws
                    .keys
                    .get(&kp.actor_id)
                    .is_some_and(|old| old.public_key_b64 != kp.public_key_b64)
                {
                    return Err(format!(
                        "Trusted key mismatch for actor '{}'",
                        kp.actor_id
                    ));
                }
                ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
            }
            for ca_path in trusted_cas {
                let raw = fs::read(&ca_path).map_err(|e| {
                    format!("Read trusted CA key {}: {e}", ca_path.display())
                })?;
                let kp: ActorKeyPair = ket_crypto::schema::decode(&raw).map_err(|e| {
                    format!("Invalid trusted CA key {}: {e}", ca_path.display())
                })?;
                kp.validate_public()?;
                ws.add_trusted_ca(&kp.public_only());
            }
            let stats = remote::pull_target(&mut ws, &remote, auth.as_ref())?;
            println!(
                "{}",
                serde_json::to_string(&stats).map_err(|e| e.to_string())?
            );
        }
    }
    Ok(())
}
