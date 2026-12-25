use crate::daily;
use clap::Subcommand;
use ket_daemon::workspace::maintenance;
use std::path::PathBuf;

mod doctor;

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Upgrade legacy workspace metadata after verification and backup
    Migrate { root: Option<PathBuf> },
    /// Verify all objects, checkpoints, signatures and saved workspace state
    Fsck {
        root: Option<PathBuf>,
        /// Rebuild missing or damaged packs from verified objects
        #[arg(long)]
        repair: bool,
        /// Also require a detached signed log tip from this file
        #[arg(long)]
        tip: Option<PathBuf>,
    },
    /// Diagnose tools, isolation, private keys, workspace lock and daemon
    Doctor { root: Option<PathBuf> },
}

pub(super) fn run(command: Commands) -> Result<(), String> {
    let report = match command {
        Commands::Migrate { root } => maintenance::migrate(&daily::work_dir(root)?)?,
        Commands::Fsck { root, repair, tip } => {
            maintenance::fsck(&daily::work_dir(root)?, repair, tip.as_deref())?
        }
        Commands::Doctor { root } => {
            let root = daily::work_dir(root)
                .or_else(|_| std::env::current_dir().map_err(|e| e.to_string()))?;
            doctor::run(&root);
            return Ok(());
        }
    };
    println!("{report}");
    Ok(())
}
