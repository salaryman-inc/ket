use clap::{Args, Subcommand};
use ket_daemon::{git, remote, KetWorkspaceServer, McpProfile};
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
    /// Publish a signed checkpoint and missing objects to a local Ket object store
    Push {
        #[command(flatten)]
        workspace: Workspace,
        remote_dir: PathBuf,
    },
    /// Fast-forward from a trusted local Ket object store
    Pull {
        #[command(flatten)]
        workspace: Workspace,
        remote_dir: PathBuf,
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
            remote_dir,
        } => {
            let stats = remote::push(&workspace.open()?, &remote_dir)?;
            println!(
                "{}",
                serde_json::to_string(&stats).map_err(|e| e.to_string())?
            );
        }
        Commands::Pull {
            workspace,
            remote_dir,
        } => {
            let stats = remote::pull(&mut workspace.open()?, &remote_dir)?;
            println!(
                "{}",
                serde_json::to_string(&stats).map_err(|e| e.to_string())?
            );
        }
    }
    Ok(())
}
