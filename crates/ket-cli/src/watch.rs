use clap::Args;
use ket_daemon::{human_lens_status, sync_human_lens, KetWorkspaceServer, McpProfile};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

#[derive(Args)]
pub(super) struct Watch {
    src_dir: PathBuf,
    work_dir: PathBuf,
    #[arg(long)]
    store: Option<PathBuf>,
    /// Apply incoming changes with the same preservation rules as ket sync
    #[arg(long)]
    sync: bool,
    /// Print the current status and exit
    #[arg(long)]
    once: bool,
    /// Poll interval in milliseconds
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    interval_ms: u64,
}

impl Watch {
    pub(super) fn run(&self) -> Result<(), String> {
        let log = self
            .store
            .as_ref()
            .unwrap_or(&self.src_dir)
            .join(".ket/log.jsonl");
        let mut previous = None;
        let mut last_log = None;
        let mut frontier = String::new();
        loop {
            let mut status = human_lens_status(&self.work_dir)?;
            let stamp = fs::metadata(&log)
                .ok()
                .map(|m| (m.len(), m.modified().ok()));
            if frontier.is_empty() || stamp != last_log || (self.sync && status.0 != frontier) {
                let server =
                    KetWorkspaceServer::new(&self.src_dir, self.store.clone(), McpProfile::Full)?;
                frontier = server.repo.frontier_id();
                last_log = stamp;
                if self.sync && status.0 != frontier {
                    let (updated, preserved) = sync_human_lens(
                        &server.registry,
                        &server.repo.graph,
                        &self.work_dir,
                        &frontier,
                    )?;
                    println!(
                        "Synced {frontier} (updated={}, preservedLocal={})",
                        updated.len(),
                        preserved.len()
                    );
                    status = human_lens_status(&self.work_dir)?;
                }
            }
            let current = (status, frontier.clone());
            if previous.as_ref() != Some(&current) {
                let ((base, dirty), head) = &current;
                println!(
                    "Lens {base}, Frontier {head}, local changes={}",
                    dirty.len()
                );
                for path in dirty.keys() {
                    println!("  {path}");
                }
                if base != head {
                    println!("Incoming changes available. Run ket sync or watch with --sync.");
                }
                previous = Some(current);
            }
            if self.once {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(self.interval_ms));
        }
    }
}
