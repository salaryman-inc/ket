mod env;
mod history;
mod resolve;
mod tree;

use clap::Subcommand;
use ket_crypto::ActorKeyPair;
use ket_daemon::{KetWorkspaceServer, McpProfile};
use std::path::PathBuf;

pub(super) use tree::{after_land, ensure_lens, initialize, prepare_land};

#[derive(Subcommand)]
pub(super) enum Command {
    /// Inspect local edits, pending patches and conflicts
    Status,
    /// Show semantic and unified changes, optionally for a file or symbol
    Diff { target: Option<String> },
    /// List signed audit entries and causal parents
    Log,
    /// Inspect one patch or frontier (e.g. F2)
    Show { revision: String },
    /// Compare competing variants and sign a resolution
    Resolve(resolve::Args),
    /// Land a signed inverse without changing working files
    Revert { patch: String },
    /// Inspect a frontier or export it into a new directory
    Checkout {
        frontier: String,
        #[arg(long, visible_alias = "out-dir")]
        out: Option<PathBuf>,
    },
    /// Inspect and promote environments or manage previews
    Env {
        #[command(subcommand)]
        action: Option<env::Action>,
    },
    /// Promote an environment or preview
    Promote(env::Promote),
    /// Create, approve or update a preview
    Preview {
        #[command(subcommand)]
        action: env::Preview,
    },
    /// Excise a compromised actor and causally tainted changes
    Excise { actor: String },
}

pub(super) fn work_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    cwd.ancestors()
        .find(|p| {
            let store = p.join(".ket");
            ["config.json", "state.json", "transaction.json"]
                .iter()
                .any(|marker| store.join(marker).is_file())
        })
        .map(PathBuf::from)
        .ok_or_else(|| "No .ket workspace here or above. Run 'ket init' at the project root".into())
}

pub(super) fn signer(ws: &KetWorkspaceServer) -> Result<ActorKeyPair, String> {
    ws.local_signer()
}

pub(super) fn run(command: Command) -> Result<(), String> {
    let root = work_dir(None)?;
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
    match command {
        Command::Status => tree::inspect(&ws, false, None),
        Command::Diff { target } => tree::inspect(&ws, true, target.as_deref()),
        Command::Log => history::print(&ws, None),
        Command::Show { revision } => history::print(&ws, Some(&revision)),
        Command::Checkout { frontier, out } => history::checkout(&ws, &frontier, out.as_deref()),
        Command::Revert { patch } => history::revert(&mut ws, &patch),
        Command::Resolve(args) => resolve::run(&mut ws, &args),
        Command::Env { action } => env::run(&mut ws, action.unwrap_or(env::Action::List)),
        Command::Promote(args) => env::run(&mut ws, env::Action::Promote(args)),
        Command::Preview { action } => env::run(&mut ws, env::Action::Preview { action }),
        Command::Excise { actor } => env::excise(&mut ws, &actor),
    }
}
