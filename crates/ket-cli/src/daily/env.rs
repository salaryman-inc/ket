use super::{call_signed_tool, signer};
use clap::{Args, Subcommand};
use ket_core::{SecretScopeConfig, VerificationTier};
use ket_daemon::KetWorkspaceServer;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct CreateArgs {
    name: String,
    /// Seed initial patches from an existing environment instead of genesis
    #[arg(long = "from")]
    from_env: Option<String>,
    /// Allowed upstream environments in the promotion DAG (comma-separated)
    #[arg(long, value_delimiter = ',')]
    promote_from: Vec<String>,
    /// Require independent approval (approver != author)
    #[arg(long)]
    require_approval: bool,
    /// Minimum verification attestation tier: `none`, `self_attested`, or `runner_attested`
    #[arg(long)]
    min_verification_tier: Option<String>,
    /// Confidentiality secret scope (defaults to secrets/<name>; pass "none" to disable)
    #[arg(long)]
    secret_scope: Option<String>,
    /// Protect environment from accidental deletion
    #[arg(long)]
    protected: bool,
    /// Initialize the configured secretScope in .ket/keyring.json immediately
    #[arg(long)]
    init_secret_scope: bool,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    cert_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct UpdateArgs {
    name: String,
    #[arg(long, action = clap::ArgAction::Set)]
    require_approval: Option<bool>,
    /// Comma-separated allowed upstream environments (pass empty string "" to clear)
    #[arg(long)]
    promote_from: Option<String>,
    /// Minimum verification attestation tier: `none`, `self_attested`, or `runner_attested`
    #[arg(long)]
    min_verification_tier: Option<String>,
    /// Confidentiality secret scope ("none" to disable, "default" for secrets/<name>)
    #[arg(long)]
    secret_scope: Option<String>,
    #[arg(long, action = clap::ArgAction::Set)]
    protected: Option<bool>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    cert_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct SetDefaultArgs {
    name: String,
    #[arg(long)]
    proposal_base: Option<String>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    cert_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum Action {
    /// List environments, promotion graph, Frontier labels, active gates, secret scopes, and open proposals
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show detailed topology, gates, Frontier label, and secret scope binding for one environment
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Create a new project environment (requires canManagePolicy + ML-DSA-87 signing)
    Create(Box<CreateArgs>),
    /// Update declarative gates on an existing environment (requires canManagePolicy + ML-DSA-87 signing)
    Update(Box<UpdateArgs>),
    /// Set defaultLanding and optionally defaultProposalBase (requires canManagePolicy + ML-DSA-87 signing)
    SetDefault(Box<SetDefaultArgs>),
    /// Delete a non-protected, non-default environment not targeted by active proposals
    Delete {
        name: String,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
    /// Configure whether an environment requires independent approval
    SetApproval {
        /// Target environment name
        env: String,
        #[arg(action = clap::ArgAction::Set)]
        require_approval: bool,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
    /// Promote an environment or proposal
    Promote(Promote),
    /// Manage proposals
    Proposal {
        #[command(subcommand)]
        action: Box<Proposal>,
    },
}

#[derive(Args)]
pub(crate) struct Promote {
    /// Source environment or proposal:<slug>
    from: String,
    /// Target environment
    to: String,
}

#[derive(Subcommand)]
pub(crate) enum Proposal {
    /// Create a proposal from landed patch IDs
    Create {
        slug: String,
        /// Base environment (defaults to environments.defaultProposalBase in .ket/config.json)
        #[arg(long)]
        base: Option<String>,
        patches: Vec<String>,
    },
    /// Algebraically combine two or more proposals onto a shared base environment
    Combine {
        slug: String,
        #[arg(long)]
        base: Option<String>,
        #[arg(required = true, num_args = 2..)]
        sources: Vec<String>,
    },
    /// Sign approval with an authorized principal's signing key
    Approve {
        slug: String,
        /// Target environment being approved (defaults to proposal baseEnv)
        #[arg(long)]
        target_env: Option<String>,
        /// Use the key of a different authorized principal
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional short-lived certificate for a cert-authenticated approver
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
    /// List active proposals
    List,
}

fn load_signer_and_cert(
    ws: &KetWorkspaceServer,
    key_file: Option<PathBuf>,
    cert_file: Option<PathBuf>,
) -> Result<(ket_crypto::ActorKeyPair, Option<Value>), String> {
    match (key_file, cert_file) {
        (Some(path), Some(cpath)) => {
            let raw_k =
                std::fs::read(&path).map_err(|e| format!("Read {}: {e}", path.display()))?;
            let key: ket_crypto::ActorKeyPair = ket_crypto::schema::decode(&raw_k)?;
            let raw_c =
                std::fs::read(&cpath).map_err(|e| format!("Read {}: {e}", cpath.display()))?;
            let cert: Value = serde_json::from_slice(&raw_c)
                .map_err(|e| format!("Invalid {}: {e}", cpath.display()))?;
            Ok((key, Some(cert)))
        }
        (Some(path), None) => Ok((ws.signer_at(&path)?, None)),
        (None, Some(_)) => Err("Supply --key-file alongside --cert-file".into()),
        (None, None) => Ok((signer(ws)?, None)),
    }
}

fn secret_scope_to_json(raw: &str) -> Result<Value, String> {
    match SecretScopeConfig::parse_cli(raw)? {
        SecretScopeConfig::Default => Ok(Value::String("default".into())),
        SecretScopeConfig::Disabled => Ok(Value::Null),
        SecretScopeConfig::Custom(scope) => Ok(Value::String(scope)),
    }
}

fn list_proposals(ws: &KetWorkspaceServer) {
    for p in ws.envs.proposals.values() {
        let authors = if p.authors.is_empty() {
            p.author.clone()
        } else {
            p.authors.join(", ")
        };
        println!(
            "proposal:{} by {} on {}  clean={}  conflicts={}  approved=[{}]  patches=[{}]",
            p.slug,
            authors,
            p.base_frontier,
            p.clean,
            p.conflict_count,
            p.approved_by.join(", "),
            p.patch_ids.join(", ")
        );
    }
}

fn list(ws: &KetWorkspaceServer) {
    let default_landing = ws.default_landing_env();
    let default_proposal_base = ws.default_proposal_base();
    println!("defaults: landing={default_landing}  proposalBase={default_proposal_base}");
    for env in ws.envs.environments.values() {
        let mut flags = Vec::new();
        if env.name == default_landing {
            flags.push("defaultLanding".to_string());
        }
        if env.name == default_proposal_base {
            flags.push("defaultProposalBase".to_string());
        }
        if env.require_approval {
            flags.push("approval required".to_string());
        }
        if !env.min_verification_tier.is_none() {
            flags.push(format!("minTier={}", env.min_verification_tier.as_str()));
        }
        if env.protected {
            flags.push("protected".to_string());
        }
        if !env.promote_from.is_empty() {
            flags.push(format!("promoteFrom=[{}]", env.promote_from.join(",")));
        }
        match env.resolved_secret_scope() {
            Some(scope) => flags.push(format!("secretScope={scope}")),
            None => flags.push("secretScope=none".to_string()),
        }
        let meta = if flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", flags.join(", "))
        };
        println!(
            "{}{}  {}",
            env.frontier_label(),
            meta,
            env.patch_ids.join(" ")
        );
    }
    list_proposals(ws);
}

fn show(ws: &mut KetWorkspaceServer, name: &str, as_json: bool) -> Result<(), String> {
    let res = ws.call_tool("ket_env_show", &json!({ "name": name }))?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let env = &res["environment"];
    println!(
        "{}",
        env["frontierLabel"].as_str().unwrap_or(name)
    );
    println!(
        "  defaultLanding:      {}",
        env["isDefaultLanding"].as_bool().unwrap_or(false)
    );
    println!(
        "  defaultProposalBase: {}",
        env["isDefaultProposalBase"].as_bool().unwrap_or(false)
    );
    println!(
        "  requireApproval:     {}",
        env["requireApproval"].as_bool().unwrap_or(false)
    );
    println!(
        "  minVerificationTier: {}",
        env["minVerificationTier"].as_str().unwrap_or("none")
    );
    println!(
        "  protected:           {}",
        env["protected"].as_bool().unwrap_or(false)
    );
    let promote_from: Vec<&str> = env["promoteFrom"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!(
        "  promoteFrom:         {}",
        if promote_from.is_empty() {
            "(any)".to_string()
        } else {
            promote_from.join(", ")
        }
    );
    let downstream: Vec<&str> = env["downstreamEnvs"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!(
        "  downstreamEnvs:      {}",
        if downstream.is_empty() {
            "(none)".to_string()
        } else {
            downstream.join(", ")
        }
    );
    println!(
        "  secretScope:         {}",
        env["resolvedSecretScope"]
            .as_str()
            .unwrap_or("disabled (null)")
    );
    let patches: Vec<&str> = env["patchIds"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!("  patches ({}):         {}", patches.len(), patches.join(" "));
    Ok(())
}

fn proposal(ws: &mut KetWorkspaceServer, action: Proposal) -> Result<Option<Value>, String> {
    match action {
        Proposal::List => {
            if ws.envs.proposals.is_empty() {
                println!("No active proposals.");
            } else {
                list_proposals(ws);
            }
            Ok(None)
        }
        Proposal::Create {
            slug,
            base,
            patches,
        } => {
            if ws.envs.proposals.contains_key(&slug) {
                return Err(format!("Proposal {slug} already exists"));
            }
            for id in &patches {
                if !ws.log.entries.iter().any(|e| e.patch.id == *id)
                    || ws.excised_patch_ids.contains(id)
                {
                    return Err(format!("Unknown or excised patch {id}"));
                }
            }
            let base_env = base.unwrap_or_else(|| ws.default_proposal_base());
            let key = signer(ws)?;
            call_signed_tool(
                ws,
                "ket_proposal_create",
                json!({
                    "slug": slug, "actorId": key.actor_id, "baseEnv": base_env, "patchIds": patches,
                }),
                &key,
                None,
            )
            .map(Some)
        }
        Proposal::Combine {
            slug,
            base,
            sources,
        } => {
            let key = signer(ws)?;
            call_signed_tool(
                ws,
                "ket_proposal_combine",
                json!({
                    "slug": slug,
                    "actorId": key.actor_id,
                    "baseEnv": base,
                    "sourceSlugs": sources,
                }),
                &key,
                None,
            )
            .map(Some)
        }
        Proposal::Approve {
            slug,
            target_env,
            key_file,
            cert_file,
        } => {
            let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
            let mut args = json!({
                "slug": slug,
                "approverId": key.actor_id,
            });
            if let Some(env) = target_env {
                args["targetEnv"] = json!(env);
            }
            call_signed_tool(ws, "ket_proposal_approve", args, &key, cert.as_ref()).map(Some)
        }
    }
}

pub(super) fn run(ws: &mut KetWorkspaceServer, action: Action) -> Result<(), String> {
    let result = match action {
        Action::List { json: as_json } => {
            if as_json {
                let res = ws.call_tool("ket_envs", &json!({}))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                list(ws);
            }
            return Ok(());
        }
        Action::Show {
            name,
            json: as_json,
        } => {
            return show(ws, &name, as_json);
        }
        Action::Create(create) => {
            let CreateArgs {
                name,
                from_env,
                promote_from,
                require_approval,
                min_verification_tier,
                secret_scope,
                protected,
                init_secret_scope,
                key_file,
                cert_file,
            } = *create;
            if let Some(ref tier) = min_verification_tier {
                let _ = VerificationTier::parse(tier)?;
            }
            let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
            let mut args = json!({
                "name": name,
                "actorId": key.actor_id,
                "promoteFrom": promote_from,
                "requireApproval": require_approval,
                "protected": protected,
                "initSecretScope": init_secret_scope,
            });
            if let Some(from) = from_env {
                args["fromEnv"] = json!(from);
            }
            if let Some(tier) = min_verification_tier {
                args["minVerificationTier"] = json!(tier);
            }
            if let Some(scope) = secret_scope {
                args["secretScope"] = secret_scope_to_json(&scope)?;
            }
            call_signed_tool(ws, "ket_env_create", args, &key, cert.as_ref())?
        }
        Action::Update(update) => {
            let UpdateArgs {
                name,
                require_approval,
                promote_from,
                min_verification_tier,
                secret_scope,
                protected,
                key_file,
                cert_file,
            } = *update;
            if let Some(ref tier) = min_verification_tier {
                let _ = VerificationTier::parse(tier)?;
            }
            let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
            let mut args = json!({
                "name": name,
                "actorId": key.actor_id,
            });
            if let Some(req) = require_approval {
                args["requireApproval"] = json!(req);
            }
            if let Some(pf) = promote_from {
                let items: Vec<String> = pf
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                args["promoteFrom"] = json!(items);
            }
            if let Some(tier) = min_verification_tier {
                args["minVerificationTier"] = json!(tier);
            }
            if let Some(scope) = secret_scope {
                args["secretScope"] = secret_scope_to_json(&scope)?;
            }
            if let Some(prot) = protected {
                args["protected"] = json!(prot);
            }
            call_signed_tool(ws, "ket_env_update", args, &key, cert.as_ref())?
        }
        Action::SetDefault(set_default) => {
            let SetDefaultArgs {
                name,
                proposal_base,
                key_file,
                cert_file,
            } = *set_default;
            let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
            let mut args = json!({
                "defaultLanding": name,
                "actorId": key.actor_id,
            });
            if let Some(pb) = proposal_base {
                args["defaultProposalBase"] = json!(pb);
            }
            call_signed_tool(ws, "ket_env_set_default", args, &key, cert.as_ref())?
        }
        Action::Delete {
            name,
            key_file,
            cert_file,
        } => {
            let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
            call_signed_tool(
                ws,
                "ket_env_delete",
                json!({
                    "name": name,
                    "actorId": key.actor_id,
                }),
                &key,
                cert.as_ref(),
            )?
        }
        Action::SetApproval {
            env,
            require_approval,
            key_file,
            cert_file,
        } => {
            let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
            call_signed_tool(
                ws,
                "ket_env_update",
                json!({
                    "name": env,
                    "requireApproval": require_approval,
                    "actorId": key.actor_id,
                }),
                &key,
                cert.as_ref(),
            )?
        }
        Action::Proposal { action } => match proposal(ws, *action)? {
            Some(v) => v,
            None => return Ok(()),
        },
        Action::Promote(Promote { from, to }) => {
            let key = signer(ws)?;
            call_signed_tool(
                ws,
                "ket_promote",
                json!({
                    "fromEnv": from,
                    "toEnv": to,
                    "proposalSlug": from.strip_prefix("proposal:"),
                    "promotedBy": key.actor_id,
                }),
                &key,
                None,
            )?
        }
    };
    if result["ok"] != true {
        return Err(result["reason"]
            .as_str()
            .unwrap_or("Environment update rejected")
            .into());
    }
    list(ws);
    Ok(())
}

pub(super) fn excise(
    ws: &mut KetWorkspaceServer,
    actor: &str,
    key_file: Option<PathBuf>,
    cert_file: Option<PathBuf>,
) -> Result<(), String> {
    if !ws.log.entries.iter().any(|e| e.patch.author == actor)
        && !ws.repo.pending_patches.iter().any(|p| p.author == actor)
    {
        return Err(format!("No patches by {actor}"));
    }
    let (key, cert) = load_signer_and_cert(ws, key_file, cert_file)?;
    let result = call_signed_tool(
        ws,
        "ket_excise_actor",
        json!({
            "actorId": actor,
            "requesterId": key.actor_id,
        }),
        &key,
        cert.as_ref(),
    )?;
    if result["ok"] != true {
        return Err(result["reason"]
            .as_str()
            .unwrap_or("Actor excision rejected")
            .into());
    }
    println!(
        "Excised {actor} -> {} ({} total excised patches). Run 'ket sync' to update files.",
        ws.repo.frontier_id(),
        result["excisedCount"]
    );
    Ok(())
}
