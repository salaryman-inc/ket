use super::{
    call_signed_tool, ensure_lens, json, signer, track, KetWorkspaceServer, LocalLensManifest,
    Path, Value,
};

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    Policy {
        #[arg(value_parser=["explicit","implicit"])]
        mode: String,
    },
    Create {
        slug: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        metadata: Option<String>,
        #[arg(long = "target-track")]
        target_tracks: Vec<String>,
    },
    List {
        #[arg(long,value_parser=["open","complete","aborted","degraded"])]
        status: Option<String>,
        #[arg(long)]
        query: Option<String>,
    },
    Show {
        slug: String,
    },
    Switch {
        slug: String,
    },
    Complete {
        slug: String,
    },
    Abort {
        slug: String,
        #[arg(long)]
        dry_run: bool,
        /// Authorize goal abort bound to the exact plan ID from `--dry-run`
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
        /// Prompt for interactive plan confirmation in a TTY
        #[arg(long, conflicts_with_all = ["dry_run", "plan"])]
        interactive: bool,
    },
    Revert {
        slug: String,
        #[arg(long)]
        track: String,
    },
}

pub(super) fn run(ws: &mut KetWorkspaceServer, dir: &Path, action: Action) -> Result<(), String> {
    let (name, mut args) = match action {
        Action::Policy { mode } => return ws.set_goal_policy(mode == "explicit"),
        Action::List { status, query } => {
            println!(
                "{}",
                json!(ws.goal_views(status.as_deref(), query.as_deref()))
            );
            return Ok(());
        }
        Action::Show { slug } => {
            let view = ws
                .goal_views(None, None)
                .into_iter()
                .find(|v| v["goalId"] == slug)
                .ok_or("Unknown Goal")?;
            println!("{view}");
            return Ok(());
        }
        Action::Switch { slug } => {
            if !ws.goals.contains_key(&slug) {
                return Err("Unknown Goal".into());
            }
            ensure_lens(ws, dir)?;
            let mut manifest = LocalLensManifest::load(dir)?;
            manifest.goal_id = Some(slug);
            return manifest.save(dir);
        }
        Action::Abort {
            slug,
            dry_run,
            plan,
            interactive,
        } => {
            return track::excise(
                ws,
                None,
                Some(&slug),
                false,
                None,
                None,
                dry_run,
                plan.as_deref(),
                interactive,
            )
        }
        Action::Revert { slug, track } => ("ket_goal_revert", json!({"goalId":slug,"track":track})),
        Action::Complete { slug } => ("ket_goal_complete", json!({"goalId":slug})),
        Action::Create {
            slug,
            title,
            description,
            metadata,
            target_tracks,
        } => {
            let meta = metadata
                .map(|s| serde_json::from_str::<Value>(&s))
                .transpose()
                .map_err(|e| e.to_string())?;
            let tracks = (!target_tracks.is_empty()).then_some(target_tracks);
            (
                "ket_goal_create",
                json!({"goalId":slug,"title":title,"description":description,"metadata":meta,"targetTracks":tracks}),
            )
        }
    };
    let key = signer(ws)?;
    args["actorId"] = json!(key.actor_id);
    let result = call_signed_tool(ws, name, args, &key, None)?;
    if result["ok"] != true {
        return Err(result.to_string());
    }
    println!("{result}");
    Ok(())
}
