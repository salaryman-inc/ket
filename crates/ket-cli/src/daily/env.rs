use super::signer;
use clap::{Args, Subcommand};
use ket_daemon::{canonical_preview_approval_payload, KetWorkspaceServer};
use serde_json::{json, Value};

#[derive(Subcommand)]
pub(crate) enum Action {
    /// List environment frontiers and open previews
    List,
    /// Promote an environment or preview
    Promote(Promote),
    /// Manage a preview
    Preview {
        #[command(subcommand)]
        action: Preview,
    },
}

#[derive(Args)]
pub(crate) struct Promote {
    /// Source environment or preview:<slug>
    from: String,
    /// Target environment
    to: String,
}

#[derive(Subcommand)]
pub(crate) enum Preview {
    /// Create a preview from landed patch IDs
    Create {
        slug: String,
        #[arg(long, default_value = "prod")]
        base: String,
        patches: Vec<String>,
    },
    /// Algebraically combine two or more previews onto a shared base environment
    Combine {
        slug: String,
        #[arg(long)]
        base: Option<String>,
        #[arg(required = true, num_args = 2..)]
        sources: Vec<String>,
    },
    /// Sign approval with the enrolled human key
    Approve {
        slug: String,
        /// Use the key of a different enrolled human
        #[arg(long)]
        key_file: Option<std::path::PathBuf>,
    },
    /// Record a deployment callback
    Deploy {
        slug: String,
        #[arg(value_parser = ["pending", "building", "failed", "ready"])]
        status: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        message: Option<String>,
    },
}

fn list(ws: &KetWorkspaceServer) {
    for env in ws.envs.environments.values() {
        let gate = if env.require_human_approval {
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
    for p in ws.envs.previews.values() {
        println!(
            "preview:{} by {} on {}  {:?} {}  conflicts={}  approved=[{}]  patches=[{}]",
            p.slug,
            p.author,
            p.base_frontier,
            p.deploy_status,
            p.preview_url.as_deref().unwrap_or_default(),
            p.conflict_count,
            p.approved_by.join(", "),
            p.patch_ids.join(", ")
        );
    }
}

fn preview(ws: &mut KetWorkspaceServer, action: Preview) -> Result<Value, String> {
    match action {
        Preview::Create {
            slug,
            base,
            patches,
        } => {
            if ws.envs.previews.contains_key(&slug) {
                return Err(format!("Preview {slug} already exists"));
            }
            for id in &patches {
                if !ws.log.entries.iter().any(|e| e.patch.id == *id)
                    || ws.excised_patch_ids.contains(id)
                {
                    return Err(format!("Unknown or excised patch {id}"));
                }
            }
            ws.call_tool("ket_preview_create", &json!({
                "slug": slug, "author": signer(ws)?.actor_id, "baseEnv": base, "patchIds": patches,
            }))
        }
        Preview::Combine {
            slug,
            base,
            sources,
        } => ws.call_tool(
            "ket_preview_combine",
            &json!({
                "slug": slug,
                "author": signer(ws)?.actor_id,
                "baseEnv": base,
                "sourceSlugs": sources,
            }),
        ),
        Preview::Approve { slug, key_file } => {
            let key = match key_file {
                Some(path) => ws.signer_at(&path)?,
                None => signer(ws)?,
            };
            let sig = key.sign_bytes(&canonical_preview_approval_payload(&slug, &key.actor_id))?;
            ws.call_tool(
                "ket_preview_approve",
                &json!({
                    "slug": slug, "approverId": key.actor_id, "approverSignature": sig,
                }),
            )
        }
        Preview::Deploy {
            slug,
            status,
            url,
            message,
        } => ws.call_tool(
            "ket_preview_set_deployment",
            &json!({
                "slug": slug, "status": status, "previewUrl": url, "message": message,
            }),
        ),
    }
}

pub(super) fn run(ws: &mut KetWorkspaceServer, action: Action) -> Result<(), String> {
    let result = match action {
        Action::List => {
            list(ws);
            return Ok(());
        }
        Action::Preview { action } => preview(ws, action)?,
        Action::Promote(Promote { from, to }) => ws.call_tool(
            "ket_promote",
            &json!({
                "fromEnv": from, "toEnv": to, "previewSlug": from.strip_prefix("preview:"),
                "promotedBy": signer(ws)?.actor_id,
            }),
        )?,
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

pub(super) fn excise(ws: &mut KetWorkspaceServer, actor: &str) -> Result<(), String> {
    if !ws.log.entries.iter().any(|e| e.patch.author == actor)
        && !ws.repo.pending_patches.iter().any(|p| p.author == actor)
    {
        return Err(format!("No patches by {actor}"));
    }
    let result = ws.call_tool("ket_excise_actor", &json!({"actorId": actor}))?;
    println!(
        "Excised {actor} -> {} ({} total excised patches). Run 'ket sync' to update files.",
        ws.repo.frontier_id(),
        result["excisedCount"]
    );
    Ok(())
}
