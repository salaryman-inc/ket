//! First-class `ket server` administrative CLI for managing hosted `ket-server`
//! organizations, repositories, enrolled actors, policies, tenant tokens, and release trust roots.

use clap::{Args, Subcommand};
use ket_crypto::{
    ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, ReleaseTrustRoot, RepoCapabilityOverride,
};
use ket_daemon::remote::{
    allow_insecure_http_from_env, build_remote_http_agent, validate_remote_http_url,
    DEFAULT_REMOTE_CONNECT_TIMEOUT, DEFAULT_REMOTE_REQUEST_TIMEOUT,
};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

#[derive(Args)]
pub(super) struct ServerCommand {
    /// Base URL of the hosted `ket-server` (or `KET_SERVER_URL`, defaults to `http://127.0.0.1:4180`)
    #[arg(long, global = true)]
    url: Option<String>,
    /// Admin bearer token (or `KET_SERVER_ADMIN_TOKEN`)
    #[arg(long, global = true)]
    token: Option<String>,
    /// File containing the admin bearer token (or `KET_SERVER_ADMIN_TOKEN_FILE`)
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,
    #[command(subcommand)]
    action: ServerAction,
}

#[derive(Subcommand)]
enum ServerAction {
    /// Check `ket-server` health (`GET /healthz`)
    Health,
    /// Create, inspect, or update organizations and org-wide capability policies
    Org {
        #[command(subcommand)]
        action: OrgAction,
    },
    /// Create, list, or configure repository policy overrides
    Repo {
        #[command(subcommand)]
        action: RepoAction,
    },
    /// Enroll or revoke actor ML-DSA-87 public keys on a repository
    Actor {
        #[command(subcommand)]
        action: ActorAction,
    },
    /// Issue or revoke scoped repository bearer tokens
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Pin or revoke RFC 8554 LMS/HSS release trust roots on a repository
    ReleaseRoot {
        #[command(subcommand)]
        action: ReleaseRootAction,
    },
    /// Run reachability-based two-phase GC and optional scope crypto-shredding on a hosted repository
    Gc {
        org: String,
        repo: String,
        /// Report reclaimable objects and bytes by category without deleting or updating marks
        #[arg(long)]
        dry_run: bool,
        /// Override two-phase grace window in seconds (0 sweeps immediately)
        #[arg(long)]
        grace_secs: Option<u64>,
        /// Immediately crypto-shred one or more confidentiality scopes before sweeping
        #[arg(long = "shred-scope")]
        shred_scopes: Vec<String>,
        /// Optional audit reason recorded on crypto-shredded scope tombstones
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand)]
enum OrgAction {
    /// Create an organization with an org-wide baseline capability policy
    Create {
        org_id: String,
        #[arg(long)]
        display_name: Option<String>,
        /// Optional JSON file containing an `OrgCapabilityPolicy`
        #[arg(long)]
        policy_file: Option<PathBuf>,
        /// Enable `canSyncRemote` on the default org baseline when `--policy-file` is not set
        #[arg(long)]
        allow_sync_remote: bool,
    },
    /// Show an organization record and active policy
    Show { org_id: String },
    /// Update an organization's `OrgCapabilityPolicy` from a JSON file
    Policy {
        org_id: String,
        #[arg(long)]
        policy_file: PathBuf,
    },
    /// Inspect or update an organization's retention and storage quota policy
    Retention {
        org_id: String,
        #[arg(long)]
        max_storage_bytes: Option<u64>,
        #[arg(long)]
        abandoned_upload_ttl_secs: Option<u64>,
        #[arg(long)]
        gc_grace_secs: Option<u64>,
        #[arg(long)]
        retired_proposal_retention_secs: Option<u64>,
        #[arg(long)]
        retained_audit_entries: Option<usize>,
    },
}

#[derive(Subcommand)]
enum RepoAction {
    /// Create a repository inside an organization
    Create {
        org: String,
        repo: String,
        /// Optional JSON file containing a `RepoCapabilityOverride`
        #[arg(long)]
        override_file: Option<PathBuf>,
    },
    /// List all repositories in an organization
    List { org: String },
    /// Update a repository's `RepoCapabilityOverride` from a JSON file
    Policy {
        org: String,
        repo: String,
        #[arg(long)]
        override_file: PathBuf,
    },
    /// Inspect or update a repository's retention and storage quota override
    Retention {
        org: String,
        repo: String,
        #[arg(long)]
        max_storage_bytes: Option<u64>,
        #[arg(long)]
        abandoned_upload_ttl_secs: Option<u64>,
        #[arg(long)]
        gc_grace_secs: Option<u64>,
        #[arg(long)]
        retired_proposal_retention_secs: Option<u64>,
        #[arg(long)]
        retained_audit_entries: Option<usize>,
    },
}

#[derive(Subcommand)]
enum ActorAction {
    /// Enroll an actor's ML-DSA-87 public key (and optional attenuated policy) in a repository
    Enroll {
        org: String,
        repo: String,
        /// Actor ID (inferred from `--key-file` when omitted)
        #[arg(long)]
        actor_id: Option<String>,
        /// Base64-encoded ML-DSA-87 public key (mutually exclusive with `--key-file`)
        #[arg(long, conflicts_with = "key_file")]
        public_key_b64: Option<String>,
        /// JSON keypair file (only `actorId` and `publicKeyB64` are read; private keys are never transmitted)
        #[arg(long, conflicts_with = "public_key_b64")]
        key_file: Option<PathBuf>,
        /// Optional JSON file containing a `CapabilityPolicy`
        #[arg(long)]
        policy_file: Option<PathBuf>,
        /// Enable `canSyncRemote` when creating a default actor policy without `--policy-file`
        #[arg(long)]
        allow_sync_remote: bool,
    },
    /// Revoke an enrolled actor's public key from a repository
    Revoke {
        org: String,
        repo: String,
        actor_id: String,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// Issue a scoped bearer token bound strictly to `<org>/<repo>`
    Issue {
        org: String,
        repo: String,
        #[arg(long)]
        actor: String,
        /// Grant write/push permission on the repository
        #[arg(long)]
        write: bool,
        /// Grant repo-level policy management permission
        #[arg(long)]
        manage_policy: bool,
        /// Token lifetime in seconds (server default: 86400)
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Revoke a previously issued repository bearer token by token ID or token value
    Revoke {
        org: String,
        repo: String,
        #[arg(long, conflicts_with = "token_value")]
        token_id: Option<String>,
        #[arg(long, conflicts_with = "token_id")]
        token_value: Option<String>,
    },
}

#[derive(Subcommand)]
enum ReleaseRootAction {
    /// Pin an RFC 8554 LMS/HSS release trust root JSON file on a repository
    Pin {
        org: String,
        repo: String,
        #[arg(long)]
        root_file: PathBuf,
    },
    /// Revoke a pinned release trust root by key ID
    Revoke {
        org: String,
        repo: String,
        key_id: String,
    },
}

struct AdminClient {
    base_url: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl AdminClient {
    fn new(
        url: Option<String>,
        token: Option<String>,
        token_file: Option<PathBuf>,
    ) -> Result<Self, String> {
        let base_url = url
            .or_else(|| std::env::var("KET_SERVER_URL").ok())
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:4180".to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        validate_remote_http_url(&base_url, allow_insecure_http_from_env())?;

        let resolved_token = if let Some(t) = token.filter(|v| !v.trim().is_empty()) {
            Some(t)
        } else if let Some(path) = token_file
            .or_else(|| std::env::var_os("KET_SERVER_ADMIN_TOKEN_FILE").map(PathBuf::from))
        {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("Read admin token file {}: {e}", path.display()))?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(format!("Admin token file {} is empty", path.display()));
            }
            Some(trimmed)
        } else {
            std::env::var("KET_SERVER_ADMIN_TOKEN")
                .ok()
                .filter(|v| !v.trim().is_empty())
        };

        Ok(Self {
            base_url,
            token: resolved_token,
            agent: build_remote_http_agent(
                DEFAULT_REMOTE_CONNECT_TIMEOUT,
                DEFAULT_REMOTE_REQUEST_TIMEOUT,
            ),
        })
    }

    fn require_token(&self) -> Result<&str, String> {
        self.token.as_deref().ok_or_else(|| {
            "Admin bearer token required: pass --token, --token-file, or set KET_SERVER_ADMIN_TOKEN"
                .to_string()
        })
    }

    fn read_response(mut resp: ureq::http::Response<ureq::Body>, ctx: &str) -> Result<Value, String> {
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("{ctx}: failed to read response body: {e}"))?;
        if !(200..300).contains(&status) {
            return Err(format!("{ctx} failed with HTTP {status}: {text}"));
        }
        serde_json::from_str(&text)
            .map_err(|e| format!("{ctx}: invalid JSON response ({e}): {text}"))
    }

    fn get(&self, path: &str, authenticated: bool) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.agent.get(&url);
        if authenticated {
            req = req.header("Authorization", &format!("Bearer {}", self.require_token()?));
        }
        let resp = req.call().map_err(|e| format!("GET {path}: {e}"))?;
        Self::read_response(resp, &format!("GET {path}"))
    }

    fn post_json(&self, path: &str, body: &Value) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let req = self
            .agent
            .post(&url)
            .header("Authorization", &format!("Bearer {}", self.require_token()?));
        let resp = req
            .send_json(body)
            .map_err(|e| format!("POST {path}: {e}"))?;
        Self::read_response(resp, &format!("POST {path}"))
    }

    fn put_json(&self, path: &str, body: &Value) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let req = self
            .agent
            .put(&url)
            .header("Authorization", &format!("Bearer {}", self.require_token()?));
        let resp = req
            .send_json(body)
            .map_err(|e| format!("PUT {path}: {e}"))?;
        Self::read_response(resp, &format!("PUT {path}"))
    }

    fn delete(&self, path: &str) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let req = self
            .agent
            .delete(&url)
            .header("Authorization", &format!("Bearer {}", self.require_token()?));
        let resp = req.call().map_err(|e| format!("DELETE {path}: {e}"))?;
        Self::read_response(resp, &format!("DELETE {path}"))
    }
}

fn read_json_file<T: serde::de::DeserializeOwned>(path: &PathBuf, label: &str) -> Result<T, String> {
    let raw = fs::read(path).map_err(|e| format!("Read {label} {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("Invalid {label} {}: {e}", path.display()))
}

pub(super) fn run(cmd: ServerCommand) -> Result<(), String> {
    let client = AdminClient::new(cmd.url, cmd.token, cmd.token_file)?;
    let out = match cmd.action {
        ServerAction::Health => client.get("/healthz", false)?,
        ServerAction::Org { action } => match action {
            OrgAction::Create {
                org_id,
                display_name,
                policy_file,
                allow_sync_remote,
            } => {
                let policy = if let Some(path) = policy_file {
                    read_json_file::<OrgCapabilityPolicy>(&path, "org policy")?
                } else {
                    let baseline = CapabilityPolicy {
                        can_sync_remote: allow_sync_remote,
                        ..CapabilityPolicy::default()
                    };
                    OrgCapabilityPolicy::new(&org_id, baseline)
                };
                let body = json!({
                    "orgId": org_id,
                    "displayName": display_name.unwrap_or_else(|| org_id.clone()),
                    "policy": policy,
                });
                client.post_json("/v1/orgs", &body)?
            }
            OrgAction::Show { org_id } => client.get(&format!("/v1/orgs/{org_id}"), true)?,
            OrgAction::Policy {
                org_id,
                policy_file,
            } => {
                let policy = read_json_file::<OrgCapabilityPolicy>(&policy_file, "org policy")?;
                let body = serde_json::to_value(policy).map_err(|e| e.to_string())?;
                client.put_json(&format!("/v1/orgs/{org_id}/policy"), &body)?
            }
            OrgAction::Retention {
                org_id,
                max_storage_bytes,
                abandoned_upload_ttl_secs,
                gc_grace_secs,
                retired_proposal_retention_secs,
                retained_audit_entries,
            } => {
                let has_updates = max_storage_bytes.is_some()
                    || abandoned_upload_ttl_secs.is_some()
                    || gc_grace_secs.is_some()
                    || retired_proposal_retention_secs.is_some()
                    || retained_audit_entries.is_some();
                if has_updates {
                    let mut current = client.get(&format!("/v1/orgs/{org_id}/retention"), true)?;
                    if let Some(v) = max_storage_bytes {
                        current["maxStorageBytes"] = json!(v);
                    }
                    if let Some(v) = abandoned_upload_ttl_secs {
                        current["abandonedUploadTtlSecs"] = json!(v);
                    }
                    if let Some(v) = gc_grace_secs {
                        current["gcGraceSecs"] = json!(v);
                    }
                    if let Some(v) = retired_proposal_retention_secs {
                        current["retiredProposalRetentionSecs"] = json!(v);
                    }
                    if let Some(v) = retained_audit_entries {
                        current["retainedAuditEntries"] = json!(v);
                    }
                    client.put_json(&format!("/v1/orgs/{org_id}/retention"), &current)?
                } else {
                    client.get(&format!("/v1/orgs/{org_id}/retention"), true)?
                }
            }
        },
        ServerAction::Repo { action } => match action {
            RepoAction::Create {
                org,
                repo,
                override_file,
            } => {
                let repo_override = match override_file {
                    Some(path) => read_json_file::<RepoCapabilityOverride>(&path, "repo override")?,
                    None => RepoCapabilityOverride::default(),
                };
                let body = json!({
                    "repo": repo,
                    "repoOverride": repo_override,
                });
                client.post_json(&format!("/v1/orgs/{org}/repos"), &body)?
            }
            RepoAction::List { org } => client.get(&format!("/v1/orgs/{org}/repos"), true)?,
            RepoAction::Policy {
                org,
                repo,
                override_file,
            } => {
                let repo_override =
                    read_json_file::<RepoCapabilityOverride>(&override_file, "repo override")?;
                let body = serde_json::to_value(repo_override).map_err(|e| e.to_string())?;
                client.put_json(&format!("/v1/repos/{org}/{repo}/policy"), &body)?
            }
            RepoAction::Retention {
                org,
                repo,
                max_storage_bytes,
                abandoned_upload_ttl_secs,
                gc_grace_secs,
                retired_proposal_retention_secs,
                retained_audit_entries,
            } => {
                let has_updates = max_storage_bytes.is_some()
                    || abandoned_upload_ttl_secs.is_some()
                    || gc_grace_secs.is_some()
                    || retired_proposal_retention_secs.is_some()
                    || retained_audit_entries.is_some();
                if has_updates {
                    let body = json!({
                        "maxStorageBytes": max_storage_bytes,
                        "abandonedUploadTtlSecs": abandoned_upload_ttl_secs,
                        "gcGraceSecs": gc_grace_secs,
                        "retiredProposalRetentionSecs": retired_proposal_retention_secs,
                        "retainedAuditEntries": retained_audit_entries,
                    });
                    client.put_json(&format!("/v1/repos/{org}/{repo}/retention"), &body)?
                } else {
                    client.get(&format!("/v1/repos/{org}/{repo}/retention"), true)?
                }
            }
        },
        ServerAction::Actor { action } => match action {
            ActorAction::Enroll {
                org,
                repo,
                actor_id,
                public_key_b64,
                key_file,
                policy_file,
                allow_sync_remote,
            } => {
                let (resolved_actor, resolved_pk) = if let Some(path) = key_file {
                    let raw = fs::read(&path)
                        .map_err(|e| format!("Read actor key file {}: {e}", path.display()))?;
                    let kp: ActorKeyPair = ket_crypto::schema::decode(&raw)
                        .map_err(|e| format!("Invalid actor key file {}: {e}", path.display()))?;
                    kp.validate_public()?;
                    let id = actor_id.unwrap_or(kp.actor_id);
                    (id, kp.public_key_b64)
                } else {
                    let id = actor_id
                        .ok_or("--actor-id is required when --key-file is not provided")?;
                    let pk = public_key_b64
                        .ok_or("Provide either --key-file or --public-key-b64")?;
                    (id, pk)
                };
                let policy = match policy_file {
                    Some(path) => Some(read_json_file::<CapabilityPolicy>(&path, "actor policy")?),
                    None if allow_sync_remote => Some(CapabilityPolicy {
                        can_sync_remote: true,
                        ..CapabilityPolicy::default()
                    }),
                    None => None,
                };
                let body = json!({
                    "actorId": resolved_actor,
                    "publicKeyB64": resolved_pk,
                    "policy": policy,
                });
                client.post_json(&format!("/v1/repos/{org}/{repo}/actors"), &body)?
            }
            ActorAction::Revoke {
                org,
                repo,
                actor_id,
            } => client.delete(&format!("/v1/repos/{org}/{repo}/actors/{actor_id}"))?,
        },
        ServerAction::Token { action } => match action {
            TokenAction::Issue {
                org,
                repo,
                actor,
                write,
                manage_policy,
                ttl_secs,
            } => {
                let body = json!({
                    "actorId": actor,
                    "canWrite": write,
                    "canManagePolicy": manage_policy,
                    "ttlSecs": ttl_secs,
                });
                client.post_json(&format!("/v1/repos/{org}/{repo}/tokens"), &body)?
            }
            TokenAction::Revoke {
                org,
                repo,
                token_id,
                token_value,
            } => {
                if let Some(tid) = token_id {
                    client.delete(&format!("/v1/repos/{org}/{repo}/tokens/{tid}"))?
                } else if let Some(tok) = token_value {
                    client.post_json(
                        &format!("/v1/repos/{org}/{repo}/tokens/revoke"),
                        &json!({ "token": tok }),
                    )?
                } else {
                    return Err("Provide either --token-id or --token-value".into());
                }
            }
        },
        ServerAction::ReleaseRoot { action } => match action {
            ReleaseRootAction::Pin {
                org,
                repo,
                root_file,
            } => {
                let root = read_json_file::<ReleaseTrustRoot>(&root_file, "release trust root")?;
                let body = serde_json::to_value(root).map_err(|e| e.to_string())?;
                client.post_json(&format!("/v1/repos/{org}/{repo}/release-roots"), &body)?
            }
            ReleaseRootAction::Revoke { org, repo, key_id } => client.post_json(
                &format!("/v1/repos/{org}/{repo}/release-roots/{key_id}/revoke"),
                &json!({}),
            )?,
        },
        ServerAction::Gc {
            org,
            repo,
            dry_run,
            grace_secs,
            shred_scopes,
            reason,
        } => {
            let body = json!({
                "dryRun": dry_run,
                "graceSecs": grace_secs,
                "shredScopes": shred_scopes,
                "shredReason": reason,
            });
            client.post_json(&format!("/v1/repos/{org}/{repo}/gc"), &body)?
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}
