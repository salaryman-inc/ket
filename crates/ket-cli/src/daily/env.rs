use super::{call_signed_tool, signer};
use clap::{Args, Subcommand};
use ket_daemon::KetWorkspaceServer;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub(crate) enum Action {
    /// List environment frontiers and open proposals
    List,
    /// Configure whether an environment requires independent approval
    SetApproval {
        /// Target environment (e.g., dev, staging, prod)
        env: String,
        #[arg(action = clap::ArgAction::Set)]
        require_approval: bool,
    },
    /// Promote an environment or proposal
    Promote(Promote),
    /// Manage proposals
    Proposal {
        #[command(subcommand)]
        action: Proposal,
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
        key_file: Option<std::path::PathBuf>,
        /// Optional short-lived certificate for a cert-authenticated approver
        #[arg(long)]
        cert_file: Option<std::path::PathBuf>,
    },
    /// List active proposals
    List,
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
    for env in ws.envs.environments.values() {
        let gate = if env.require_approval {
            " (approval required)"
        } else {
            ""
        };
        println!(
            "{}{}  {}",
            env.frontier_label(),
            gate,
            env.patch_ids.join(" ")
        );
    }
    list_proposals(ws);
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
            let (key, cert) = match (key_file, cert_file) {
                (Some(path), Some(cpath)) => {
                    let raw_k = std::fs::read(&path)
                        .map_err(|e| format!("Read {}: {e}", path.display()))?;
                    let key: ket_crypto::ActorKeyPair = ket_crypto::schema::decode(&raw_k)?;
                    let raw_c = std::fs::read(&cpath)
                        .map_err(|e| format!("Read {}: {e}", cpath.display()))?;
                    let cert: Value = serde_json::from_slice(&raw_c)
                        .map_err(|e| format!("Invalid {}: {e}", cpath.display()))?;
                    (key, Some(cert))
                }
                (Some(path), None) => (ws.signer_at(&path)?, None),
                (None, Some(_)) => {
                    return Err("Supply --key-file alongside --cert-file".into());
                }
                (None, None) => (signer(ws)?, None),
            };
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
        Action::List => {
            list(ws);
            return Ok(());
        }
        Action::SetApproval {
            env,
            require_approval,
        } => {
            ws.set_env_require_approval(&env, require_approval)?;
            list(ws);
            return Ok(());
        }
        Action::Proposal { action } => match proposal(ws, action)? {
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
    key_file: Option<std::path::PathBuf>,
    cert_file: Option<std::path::PathBuf>,
) -> Result<(), String> {
    if !ws.log.entries.iter().any(|e| e.patch.author == actor)
        && !ws.repo.pending_patches.iter().any(|p| p.author == actor)
    {
        return Err(format!("No patches by {actor}"));
    }
    let (key, cert) = match (key_file, cert_file) {
        (Some(path), Some(cpath)) => {
            let raw_k =
                std::fs::read(&path).map_err(|e| format!("Read {}: {e}", path.display()))?;
            let key: ket_crypto::ActorKeyPair = ket_crypto::schema::decode(&raw_k)?;
            let raw_c =
                std::fs::read(&cpath).map_err(|e| format!("Read {}: {e}", cpath.display()))?;
            let cert: Value = serde_json::from_slice(&raw_c)
                .map_err(|e| format!("Invalid {}: {e}", cpath.display()))?;
            (key, Some(cert))
        }
        (Some(path), None) => (ws.signer_at(&path)?, None),
        (None, Some(_)) => {
            return Err("Supply --key-file alongside --cert-file".into());
        }
        (None, None) => (signer(ws)?, None),
    };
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
