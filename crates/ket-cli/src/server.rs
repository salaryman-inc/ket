//! First-class `ket server` administrative CLI for managing hosted `ket-server`
//! organizations, repositories, enrolled actors, policies, tenant tokens, and release trust roots.

use crate::cli_contract::{self, CliError};
use clap::{Args, Subcommand};
use ket_crypto::{
    ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, ReleaseTrustRoot, RepoCapabilityOverride,
};
use ket_workspace::remote::{
    allow_insecure_http_from_env, build_remote_http_agent, validate_remote_http_url,
    DEFAULT_REMOTE_CONNECT_TIMEOUT, DEFAULT_REMOTE_REQUEST_TIMEOUT,
};
use serde_json::{json, Value};
use std::fmt::Write as _;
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
    /// Manage hosted OIDC/SSO ML-DSA-87 CA certificate revocations
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
    /// Run reachability-based two-phase GC and optional scope crypto-shredding on a hosted repository
    Gc {
        org: String,
        repo: String,
        /// Report reclaimable objects and bytes by category and emit a server-bound plan ID without mutating state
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
        /// Authorize destructive hosted GC (required for `--shred-scope`) bound to the exact plan ID from `--dry-run`
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
        /// Prompt for interactive plan confirmation in a TTY for `--shred-scope`
        #[arg(long, conflicts_with_all = ["dry_run", "plan"])]
        interactive: bool,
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
        /// Preview organization policy update impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize policy update only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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
        /// Preview organization retention update impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize retention update only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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
        /// Preview repository policy update impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize policy update only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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
        /// Preview repository retention update impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize retention update only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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
        /// Preview actor revocation impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize revocation only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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
        /// Preview token revocation impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize revocation only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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
        /// Preview release trust root revocation impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize revocation only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
    },
}

#[derive(Subcommand)]
enum CaAction {
    /// Revoke an OIDC/SSO short-lived CA certificate and publish a freshly signed CRL
    Revoke {
        /// Certificate ID to revoke
        cert_id: String,
        /// Optional actor ID to revoke or excise alongside the certificate
        #[arg(long)]
        actor_id: Option<String>,
        /// Optional organization ID for org-scoped CRL excision fanout
        #[arg(long)]
        org: Option<String>,
        /// Audit reason recorded in the signed CRL entry
        #[arg(long, default_value = "revoked_by_ca")]
        reason: String,
        /// Optional Unix timestamp when a cert-only revocation entry may be pruned
        #[arg(long)]
        expires_at: Option<u64>,
        /// Flag the revocation for retroactive actor history excision
        #[arg(long)]
        excise_history: bool,
        /// Preview CA certificate revocation impact and emit a server-bound plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize revocation only if live server state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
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

        if let Some(ref secret) = resolved_token {
            cli_contract::register_runtime_secret(secret);
        }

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
        Self::read_response_with_hints(&mut resp, ctx, None, None)
    }

    fn read_response_with_hints(
        resp: &mut ureq::http::Response<ureq::Body>,
        ctx: &str,
        refresh_hint: Option<&str>,
        apply_hint_prefix: Option<&str>,
    ) -> Result<Value, String> {
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("{ctx}: failed to read response body: {e}"))?;
        if !(200..300).contains(&status) {
            return Err(decode_server_http_error(
                status,
                &text,
                ctx,
                refresh_hint,
                apply_hint_prefix,
            ));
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
        self.post_json_with_hints(path, body, None, None)
    }

    fn post_json_with_hints(
        &self,
        path: &str,
        body: &Value,
        refresh_hint: Option<&str>,
        apply_hint_prefix: Option<&str>,
    ) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let req = self
            .agent
            .post(&url)
            .header("Authorization", &format!("Bearer {}", self.require_token()?));
        let mut resp = req
            .send_json(body)
            .map_err(|e| format!("POST {path}: {e}"))?;
        Self::read_response_with_hints(&mut resp, &format!("POST {path}"), refresh_hint, apply_hint_prefix)
    }

    fn put_json_with_hints(
        &self,
        path: &str,
        body: &Value,
        refresh_hint: Option<&str>,
        apply_hint_prefix: Option<&str>,
    ) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let req = self
            .agent
            .put(&url)
            .header("Authorization", &format!("Bearer {}", self.require_token()?));
        let mut resp = req
            .send_json(body)
            .map_err(|e| format!("PUT {path}: {e}"))?;
        Self::read_response_with_hints(&mut resp, &format!("PUT {path}"), refresh_hint, apply_hint_prefix)
    }

    fn delete_with_hints(
        &self,
        path: &str,
        refresh_hint: Option<&str>,
        apply_hint_prefix: Option<&str>,
    ) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let req = self
            .agent
            .delete(&url)
            .header("Authorization", &format!("Bearer {}", self.require_token()?));
        let mut resp = req.call().map_err(|e| format!("DELETE {path}: {e}"))?;
        Self::read_response_with_hints(&mut resp, &format!("DELETE {path}"), refresh_hint, apply_hint_prefix)
    }
}

fn decode_server_http_error(
    status: u16,
    body_text: &str,
    ctx: &str,
    refresh_hint: Option<&str>,
    apply_hint_prefix: Option<&str>,
) -> String {
    if let Ok(parsed) = serde_json::from_str::<Value>(body_text) {
        let server_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .map_or_else(|| format!("{ctx} failed with HTTP {status}"), str::to_owned);
        let code = parsed.get("code").and_then(Value::as_str);
        let details = parsed.get("details").cloned();
        if code == Some("E_STALE_PLAN") {
            let mut err = CliError::stale_plan(server_msg);
            if let Some(hint) = refresh_hint {
                err = err.with_next_step(format!(
                    "Re-run `{hint}` to review the updated impact and obtain the current --plan digest."
                ));
            }
            if let Some(d) = details {
                err = err.with_details(d);
            }
            return err.into_tagged_string();
        }
        if code == Some("E_CONFIRMATION_REQUIRED") {
            let mut err = CliError::confirmation_required(server_msg);
            if let Some(hint) = refresh_hint {
                err = err.with_next_step(format!("Preview impact: `{hint}`"));
            }
            if let (Some(prefix), Some(plan_id)) = (
                apply_hint_prefix,
                details
                    .as_ref()
                    .and_then(|d| d.get("planId"))
                    .and_then(Value::as_str),
            ) {
                err = err.with_next_step(format!(
                    "Authorize reviewed plan: `{prefix} --plan {plan_id}`"
                ));
            }
            if let Some(d) = details {
                err = err.with_details(d);
            }
            return err.into_tagged_string();
        }
        if code == Some("QuotaExceeded") {
            return CliError::resource_limit(server_msg).into_tagged_string();
        }
        let mapped = match status {
            400 => CliError::invalid_invocation(server_msg),
            401 | 403 => CliError::permission_denied(server_msg),
            404 => CliError::missing_dependency(server_msg),
            409 => CliError::conflict(server_msg),
            500..=599 => CliError::service_unavailable(server_msg),
            _ => CliError::from_message(format!("{ctx} failed with HTTP {status}: {server_msg}")),
        };
        return mapped.into_tagged_string();
    }
    format!("{ctx} failed with HTTP {status}: {body_text}")
}

fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn append_plan_query(base_path: &str, dry_run: bool, plan: Option<&str>) -> String {
    if dry_run {
        format!("{base_path}?dryRun=true")
    } else if let Some(plan_id) = plan {
        format!("{base_path}?planId={}", percent_encode_query_value(plan_id))
    } else {
        base_path.to_owned()
    }
}

fn attach_preview_next_step(out: &mut Value, apply_cmd: &str) {
    if let Some(obj) = out.as_object_mut() {
        obj.insert("nextSteps".into(), json!([apply_cmd]));
    }
}

fn server_retention_command_prefix(
    scope_prefix: &str,
    max_storage_bytes: Option<u64>,
    abandoned_upload_ttl_secs: Option<u64>,
    gc_grace_secs: Option<u64>,
    retired_proposal_retention_secs: Option<u64>,
    retained_audit_entries: Option<usize>,
) -> String {
    let mut parts = vec![scope_prefix.to_owned()];
    if let Some(v) = max_storage_bytes {
        parts.push(format!("--max-storage-bytes {v}"));
    }
    if let Some(v) = abandoned_upload_ttl_secs {
        parts.push(format!("--abandoned-upload-ttl-secs {v}"));
    }
    if let Some(v) = gc_grace_secs {
        parts.push(format!("--gc-grace-secs {v}"));
    }
    if let Some(v) = retired_proposal_retention_secs {
        parts.push(format!("--retired-proposal-retention-secs {v}"));
    }
    if let Some(v) = retained_audit_entries {
        parts.push(format!("--retained-audit-entries {v}"));
    }
    parts.join(" ")
}

fn server_ca_revoke_command_prefix(
    cert_id: &str,
    actor_id: Option<&str>,
    org: Option<&str>,
    reason: &str,
    expires_at: Option<u64>,
    excise_history: bool,
) -> String {
    let mut parts = vec![
        "ket".to_owned(),
        "server".to_owned(),
        "ca".to_owned(),
        "revoke".to_owned(),
        cert_id.to_owned(),
    ];
    if let Some(actor) = actor_id {
        parts.push("--actor-id".to_owned());
        parts.push(actor.to_owned());
    }
    if let Some(org_id) = org {
        parts.push("--org".to_owned());
        parts.push(org_id.to_owned());
    }
    if reason != "revoked_by_ca" {
        parts.push("--reason".to_owned());
        parts.push(reason.to_owned());
    }
    if let Some(exp) = expires_at {
        parts.push("--expires-at".to_owned());
        parts.push(exp.to_string());
    }
    if excise_history {
        parts.push("--excise-history".to_owned());
    }
    parts.join(" ")
}

fn server_gc_command_prefix(
    org: &str,
    repo: &str,
    grace_secs: Option<u64>,
    shred_scopes: &[String],
) -> String {
    let mut parts = vec![
        "ket".to_owned(),
        "server".to_owned(),
        "gc".to_owned(),
        org.to_owned(),
        repo.to_owned(),
    ];
    if let Some(grace) = grace_secs {
        parts.push("--grace-secs".to_owned());
        parts.push(grace.to_string());
    }
    for scope in shred_scopes {
        parts.push("--shred-scope".to_owned());
        parts.push(scope.clone());
    }
    parts.join(" ")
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
                dry_run,
                plan,
            } => {
                let policy = read_json_file::<OrgCapabilityPolicy>(&policy_file, "org policy")?;
                let body = serde_json::to_value(policy).map_err(|e| e.to_string())?;
                let apply_prefix = format!(
                    "ket server org policy {org_id} --policy-file {}",
                    policy_file.display()
                );
                let refresh_cmd = format!("{apply_prefix} --dry-run");
                let path = append_plan_query(
                    &format!("/v1/orgs/{org_id}/policy"),
                    dry_run,
                    plan.as_deref(),
                );
                let mut res = client.put_json_with_hints(
                    &path,
                    &body,
                    Some(&refresh_cmd),
                    Some(&apply_prefix),
                )?;
                if dry_run {
                    if let Some(plan_id) =
                        res.get("planId").and_then(Value::as_str).map(str::to_owned)
                    {
                        attach_preview_next_step(
                            &mut res,
                            &format!("{apply_prefix} --plan {plan_id}"),
                        );
                    }
                }
                res
            }
            OrgAction::Retention {
                org_id,
                max_storage_bytes,
                abandoned_upload_ttl_secs,
                gc_grace_secs,
                retired_proposal_retention_secs,
                retained_audit_entries,
                dry_run,
                plan,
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
                    let apply_prefix = server_retention_command_prefix(
                        &format!("ket server org retention {org_id}"),
                        max_storage_bytes,
                        abandoned_upload_ttl_secs,
                        gc_grace_secs,
                        retired_proposal_retention_secs,
                        retained_audit_entries,
                    );
                    let refresh_cmd = format!("{apply_prefix} --dry-run");
                    let path = append_plan_query(
                        &format!("/v1/orgs/{org_id}/retention"),
                        dry_run,
                        plan.as_deref(),
                    );
                    let mut res = client.put_json_with_hints(
                        &path,
                        &current,
                        Some(&refresh_cmd),
                        Some(&apply_prefix),
                    )?;
                    if dry_run {
                        if let Some(plan_id) =
                            res.get("planId").and_then(Value::as_str).map(str::to_owned)
                        {
                            attach_preview_next_step(
                                &mut res,
                                &format!("{apply_prefix} --plan {plan_id}"),
                            );
                        }
                    }
                    res
                } else if dry_run || plan.is_some() {
                    return Err(CliError::invalid_invocation(
                        "Specify at least one retention option when using --dry-run or --plan",
                    )
                    .into_tagged_string());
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
                dry_run,
                plan,
            } => {
                let repo_override =
                    read_json_file::<RepoCapabilityOverride>(&override_file, "repo override")?;
                let body = serde_json::to_value(repo_override).map_err(|e| e.to_string())?;
                let apply_prefix = format!(
                    "ket server repo policy {org} {repo} --override-file {}",
                    override_file.display()
                );
                let refresh_cmd = format!("{apply_prefix} --dry-run");
                let path = append_plan_query(
                    &format!("/v1/repos/{org}/{repo}/policy"),
                    dry_run,
                    plan.as_deref(),
                );
                let mut res = client.put_json_with_hints(
                    &path,
                    &body,
                    Some(&refresh_cmd),
                    Some(&apply_prefix),
                )?;
                if dry_run {
                    if let Some(plan_id) =
                        res.get("planId").and_then(Value::as_str).map(str::to_owned)
                    {
                        attach_preview_next_step(
                            &mut res,
                            &format!("{apply_prefix} --plan {plan_id}"),
                        );
                    }
                }
                res
            }
            RepoAction::Retention {
                org,
                repo,
                max_storage_bytes,
                abandoned_upload_ttl_secs,
                gc_grace_secs,
                retired_proposal_retention_secs,
                retained_audit_entries,
                dry_run,
                plan,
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
                    let apply_prefix = server_retention_command_prefix(
                        &format!("ket server repo retention {org} {repo}"),
                        max_storage_bytes,
                        abandoned_upload_ttl_secs,
                        gc_grace_secs,
                        retired_proposal_retention_secs,
                        retained_audit_entries,
                    );
                    let refresh_cmd = format!("{apply_prefix} --dry-run");
                    let path = append_plan_query(
                        &format!("/v1/repos/{org}/{repo}/retention"),
                        dry_run,
                        plan.as_deref(),
                    );
                    let mut res = client.put_json_with_hints(
                        &path,
                        &body,
                        Some(&refresh_cmd),
                        Some(&apply_prefix),
                    )?;
                    if dry_run {
                        if let Some(plan_id) =
                            res.get("planId").and_then(Value::as_str).map(str::to_owned)
                        {
                            attach_preview_next_step(
                                &mut res,
                                &format!("{apply_prefix} --plan {plan_id}"),
                            );
                        }
                    }
                    res
                } else if dry_run || plan.is_some() {
                    return Err(CliError::invalid_invocation(
                        "Specify at least one retention option when using --dry-run or --plan",
                    )
                    .into_tagged_string());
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
                dry_run,
                plan,
            } => {
                let refresh_cmd = format!("ket server actor revoke {org} {repo} {actor_id} --dry-run");
                let apply_prefix = format!("ket server actor revoke {org} {repo} {actor_id}");
                let path = append_plan_query(
                    &format!("/v1/repos/{org}/{repo}/actors/{actor_id}"),
                    dry_run,
                    plan.as_deref(),
                );
                let mut res = client.delete_with_hints(
                    &path,
                    Some(&refresh_cmd),
                    Some(&apply_prefix),
                )?;
                if dry_run {
                    if let Some(plan_id) = res.get("planId").and_then(Value::as_str).map(str::to_owned) {
                        attach_preview_next_step(&mut res, &format!("{apply_prefix} --plan {plan_id}"));
                    }
                }
                res
            }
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
                dry_run,
                plan,
            } => {
                if let Some(tid) = token_id {
                    let refresh_cmd =
                        format!("ket server token revoke {org} {repo} --token-id {tid} --dry-run");
                    let apply_prefix =
                        format!("ket server token revoke {org} {repo} --token-id {tid}");
                    let path = append_plan_query(
                        &format!("/v1/repos/{org}/{repo}/tokens/{tid}"),
                        dry_run,
                        plan.as_deref(),
                    );
                    let mut res = client.delete_with_hints(
                        &path,
                        Some(&refresh_cmd),
                        Some(&apply_prefix),
                    )?;
                    if dry_run {
                        if let Some(plan_id) =
                            res.get("planId").and_then(Value::as_str).map(str::to_owned)
                        {
                            attach_preview_next_step(
                                &mut res,
                                &format!("{apply_prefix} --plan {plan_id}"),
                            );
                        }
                    }
                    res
                } else if let Some(tok) = token_value {
                    cli_contract::register_runtime_secret(&tok);
                    let refresh_cmd = format!(
                        "ket server token revoke {org} {repo} --token-value <REDACTED:secret> --dry-run"
                    );
                    let mut res = client.post_json_with_hints(
                        &format!("/v1/repos/{org}/{repo}/tokens/revoke"),
                        &json!({
                            "token": tok,
                            "dryRun": dry_run,
                            "planId": plan,
                        }),
                        Some(&refresh_cmd),
                        None,
                    )?;
                    if dry_run {
                        if let (Some(plan_id), Some(tid)) = (
                            res.get("planId").and_then(Value::as_str).map(str::to_owned),
                            res.get("tokenId")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                        ) {
                            attach_preview_next_step(
                                &mut res,
                                &format!(
                                    "ket server token revoke {org} {repo} --token-id {tid} --plan {plan_id}"
                                ),
                            );
                        }
                    }
                    res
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
            ReleaseRootAction::Revoke {
                org,
                repo,
                key_id,
                dry_run,
                plan,
            } => {
                let refresh_cmd =
                    format!("ket server release-root revoke {org} {repo} {key_id} --dry-run");
                let apply_prefix = format!("ket server release-root revoke {org} {repo} {key_id}");
                let mut res = client.post_json_with_hints(
                    &format!("/v1/repos/{org}/{repo}/release-roots/{key_id}/revoke"),
                    &json!({
                        "dryRun": dry_run,
                        "planId": plan,
                    }),
                    Some(&refresh_cmd),
                    Some(&apply_prefix),
                )?;
                if dry_run {
                    if let Some(plan_id) = res.get("planId").and_then(Value::as_str).map(str::to_owned) {
                        attach_preview_next_step(&mut res, &format!("{apply_prefix} --plan {plan_id}"));
                    }
                }
                res
            }
        },
        ServerAction::Ca { action } => match action {
            CaAction::Revoke {
                cert_id,
                actor_id,
                org,
                reason,
                expires_at,
                excise_history,
                dry_run,
                plan,
            } => {
                let apply_prefix = server_ca_revoke_command_prefix(
                    &cert_id,
                    actor_id.as_deref(),
                    org.as_deref(),
                    &reason,
                    expires_at,
                    excise_history,
                );
                let refresh_cmd = format!("{apply_prefix} --dry-run");
                let mut res = client.post_json_with_hints(
                    "/v1/ca/revoke",
                    &json!({
                        "certId": cert_id,
                        "actorId": actor_id,
                        "org": org,
                        "reason": reason,
                        "expiresAt": expires_at,
                        "exciseHistory": excise_history,
                        "dryRun": dry_run,
                        "planId": plan,
                    }),
                    Some(&refresh_cmd),
                    Some(&apply_prefix),
                )?;
                if dry_run {
                    if let Some(plan_id) =
                        res.get("planId").and_then(Value::as_str).map(str::to_owned)
                    {
                        attach_preview_next_step(
                            &mut res,
                            &format!("{apply_prefix} --plan {plan_id}"),
                        );
                    }
                }
                res
            }
        },
        ServerAction::Gc {
            org,
            repo,
            dry_run,
            grace_secs,
            shred_scopes,
            reason,
            plan,
            interactive,
        } => {
            let apply_prefix = server_gc_command_prefix(&org, &repo, grace_secs, &shred_scopes);
            let refresh_cmd = format!("{apply_prefix} --dry-run");
            let path = format!("/v1/repos/{org}/{repo}/gc");

            let resolved_plan = if interactive {
                let flow = if shred_scopes.is_empty() {
                    "server gc"
                } else {
                    "server gc --shred-scope"
                };
                cli_contract::require_interactive_tty(flow, &refresh_cmd)?;
                let preview = client.post_json_with_hints(
                    &path,
                    &json!({
                        "dryRun": true,
                        "graceSecs": grace_secs,
                        "shredScopes": shred_scopes,
                        "shredReason": reason,
                    }),
                    Some(&refresh_cmd),
                    Some(&apply_prefix),
                )?;
                let plan_id = preview
                    .get("planId")
                    .and_then(Value::as_str)
                    .ok_or("Server GC dry-run response did not include planId")?
                    .to_owned();
                let apply_cmd = format!("{apply_prefix} --plan {plan_id}");
                eprintln!(
                    "Hosted GC impact on {org}/{repo}: scopes=[{}], liveObjects={}",
                    shred_scopes.join(", "),
                    preview
                        .get("liveObjects")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                );
                cli_contract::confirm_destructive_plan_tty(flow, &plan_id, &apply_cmd)?;
                Some(plan_id)
            } else {
                plan
            };

            let body = json!({
                "dryRun": dry_run,
                "graceSecs": grace_secs,
                "shredScopes": shred_scopes,
                "shredReason": reason,
                "planId": resolved_plan,
            });
            let mut res = client.post_json_with_hints(
                &path,
                &body,
                Some(&refresh_cmd),
                Some(&apply_prefix),
            )?;
            if dry_run {
                if let Some(plan_id) = res.get("planId").and_then(Value::as_str).map(str::to_owned) {
                    attach_preview_next_step(&mut res, &format!("{apply_prefix} --plan {plan_id}"));
                }
            }
            res
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}
