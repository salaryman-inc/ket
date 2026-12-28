//! Explicit per-machine trust and per-workspace package activation.
use ket_daemon::{
    plugins::{Lock, Manager},
    KetWorkspaceServer, McpProfile,
};
use ket_lang::ExternalLanguagePluginPin;
use std::{
    io::IsTerminal,
    path::{Path, PathBuf},
};

#[derive(clap::Args)]
pub(super) struct Args {
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    #[arg(long, global = true)]
    offline: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    Source {
        #[command(subcommand)]
        action: Source,
    },
    Install {
        spec: String,
    },
    Sync {
        #[arg(long)]
        path: Vec<String>,
        #[arg(long)]
        discover: bool,
    },
    List,
    Verify,
    Remove {
        id: String,
    },
    Bundle {
        output: PathBuf,
    },
    Test {
        binary: PathBuf,
        #[arg(long)]
        fixture: Option<PathBuf>,
    },
}

#[derive(clap::Subcommand)]
enum Source {
    Add {
        name: String,
        url: String,
        #[arg(long)]
        public_key: String,
    },
    List,
    Remove {
        name: String,
    },
}

pub(super) fn init(
    src: &Path,
    root: &Path,
    auto: bool,
    offline: bool,
) -> Result<Vec<ExternalLanguagePluginPin>, String> {
    let offline = offline || ket_daemon::plugins::offline();
    let manager = Manager::open()?;
    let mut lock = Lock::read(root)?;
    if manager.sources().next().is_none() && lock.packages.is_empty() {
        return Ok(vec![]);
    }
    let needed = manager.detect(src, &lock, &[], true)?;
    if needed.packages.is_empty() {
        return Ok(vec![]);
    }
    let ids = needed
        .packages
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if offline {
        manager.resolve(&needed, true)?;
    }
    if !auto {
        if !std::io::stdin().is_terminal() {
            return Err(format!(
                "Plugins available: {ids}. Review and pass --auto-install-plugins to activate"
            ));
        }
        eprintln!("Install trusted plugins {ids}? [y/N]");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            if !lock.packages.is_empty() {
                return Err("Required plugins declined".into());
            }
            return Ok(vec![]);
        }
    }
    let pins = manager.resolve(&needed, offline)?;
    lock.packages.extend(needed.packages);
    lock.save(root)?;
    Ok(pins)
}

impl Args {
    pub(super) fn run(mut self) -> Result<(), String> {
        self.offline |= ket_daemon::plugins::offline();
        let mut manager = Manager::open()?;
        let root = &self.root;
        let mut lock = Lock::read(root)?;
        let mut selected = Lock::default();
        let mut removed = None;
        match self.command {
            Command::Source { action } => {
                return match action {
                    Source::List => {
                        for (name, url) in manager.sources() {
                            println!("{name} {url}");
                        }
                        Ok(())
                    }
                    Source::Add {
                        name,
                        url,
                        public_key,
                    } => {
                        if self.offline && url.contains("://") {
                            return Err("Cannot add network source offline".into());
                        }
                        manager.source(name, Some((url, public_key)))
                    }
                    Source::Remove { name } => manager.source(name, None),
                }
            }
            Command::List => {
                for (id, r) in lock.packages {
                    let p = r.release.package;
                    println!("{id}@{} {} {:?}", p.version, r.source, p.capabilities);
                }
                return Ok(());
            }
            Command::Test { binary, fixture } => {
                return ket_lang::plugin::conformance(&binary, fixture.as_deref())
            }
            Command::Bundle { output } => return manager.bundle(&lock, &output),
            Command::Verify => {
                manager.resolve(&lock, true)?;
                println!("Verified {} packages", lock.packages.len());
                return Ok(());
            }
            Command::Install { spec } => {
                if !self.offline {
                    manager.refresh()?;
                }
                selected.add(manager.select(&spec, None)?);
            }
            Command::Sync { path, discover } => {
                if discover && !self.offline {
                    manager.refresh()?;
                }
                selected = if path.is_empty() && !discover {
                    lock.clone()
                } else {
                    manager.detect(root, &lock, &path, discover)?
                };
            }
            Command::Remove { id } => {
                lock.packages.remove(&id).ok_or("Plugin is not pinned")?;
                removed = Some(id);
            }
        }
        let pins = manager.resolve(&selected, self.offline)?;
        if root.join(".ket/config.json").exists() {
            let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
            ws.external_plugins.retain(|pin| {
                !selected.packages.contains_key(&pin.id) && removed.as_ref() != Some(&pin.id)
            });
            ws.external_plugins.extend(pins);
            lock.packages.extend(selected.packages);
            let mut registry = ket_lang::create_default_language_registry();
            ket_daemon::plugins::register_lock(&mut registry, &lock, true)?;
            return ws.persist_plugin_lock(&lock);
        }
        lock.packages.extend(selected.packages);
        lock.save(root)
    }
}
