//! Explicit per-machine trust and per-workspace package activation.
use crate::cli_contract::{self, CliError};
use ket_workspace::{
    plugins::{Contract, Lock, Manager, Operation, FILE},
    KetWorkspaceServer, McpProfile,
};
use ket_lang::ExternalLanguagePluginPin;
use std::path::{Path, PathBuf};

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
    /// Preview a schema transition or apply the exact reviewed digest.
    Migrate(Box<Migration>),
    /// Trace historical files and warm the disposable parse index.
    #[command(visible_alias = "index")]
    History(Box<History>),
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
    /// Print the committed contract, or only changes since a previous digest.
    Show {
        #[arg(long)]
        frontier: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long, conflicts_with = "frontier")]
        track: Option<String>,
    },
    /// Propose portable equivalents for authenticated externalPlugins.
    Import,
    Resolve {
        operation: String,
        #[arg(long)]
        path: Vec<String>,
        #[arg(long)]
        frontier: Option<String>,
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

#[derive(clap::Args)]
struct History {
    /// Interpret only this Frontier and its predecessor.
    #[arg(long, conflicts_with_all = ["from", "to"])]
    at: Option<String>,
    #[arg(long)]
    from: Option<String>,
    #[arg(long)]
    to: Option<String>,
    #[arg(long)]
    format: Option<String>,
    #[arg(long)]
    path: Option<String>,
}

#[derive(clap::Args)]
struct Migration {
    #[arg(long)]
    apply: Option<String>,
    #[arg(long,conflicts_with_all=["exclude","lineage"])]
    rollback: Option<String>,
    #[arg(long)]
    exclude: Vec<String>,
    #[arg(long)]
    lineage: Option<PathBuf>,
    #[arg(long)]
    refresh: bool,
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
    interactive: bool,
    offline: bool,
) -> Result<Vec<ExternalLanguagePluginPin>, String> {
    let offline = offline || ket_workspace::plugins::offline();
    let manager = Manager::open()?;
    if src.join(FILE).is_file() {
        let contract = read_contract(src)?;
        let needed = manager.detect_excluding(src, &contract.lock, &[], false, &contract.opaque)?;
        if !auto && !needed.packages.is_empty() {
            return Err(CliError::missing_dependency(
                "Review ket.plugins and pass --auto-install-plugins",
            )
            .with_next_step("Inspect `ket.plugins`, then re-run `ket init --auto-install-plugins`.")
            .into_tagged_string());
        }
        contract.check(&needed)?;
        manager.resolve(&needed, offline)?;
        return Ok(vec![]);
    }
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
        if !interactive {
            return Err(CliError::missing_dependency(format!(
                "Plugins available: {ids}. Review and pass --auto-install-plugins to activate"
            ))
            .with_next_step(
                "Re-run with `ket init --auto-install-plugins` (or `ket init --interactive` in a TTY).",
            )
            .into_tagged_string());
        }
        cli_contract::require_interactive_tty(
            "plugin installation",
            "Re-run with `ket init --auto-install-plugins` for non-interactive automation.",
        )?;
        eprintln!("Install trusted plugins {ids}? [y/N]");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            if !lock.packages.is_empty() {
                return Err(CliError::confirmation_required("Required plugins declined")
                    .with_next_step(
                        "Re-run with `ket init --auto-install-plugins` once plugins are reviewed.",
                    )
                    .into_tagged_string());
            }
            return Ok(vec![]);
        }
    }
    manager.resolve(&needed, offline)?;
    lock.packages.extend(needed.packages);
    lock.save(root)?;
    let mut contract = Contract::default();
    for req in lock.packages.into_values() {
        contract.add(&manager, req)?;
    }
    contract.propose(src)?;
    Ok(vec![])
}

fn read_contract(root: &Path) -> Result<Contract, String> {
    Contract::decode(&std::fs::read(root.join(FILE)).map_err(|e| e.to_string())?)
}

fn selected_graph(
    ws: &KetWorkspaceServer,
    frontier: Option<&str>,
) -> Result<ket_core::SemanticGraph, String> {
    if let Some(name) = frontier.and_then(|f| f.strip_prefix("track:")) {
        return ket_workspace::plugins::track_graph(ws, name);
    }
    if let Some(id) = frontier {
        return ws
            .load_frontier_snapshot_readonly(id)?
            .ok_or_else(|| format!("Unknown frontier {id}"));
    }
    Ok(ws.repo.graph.clone())
}

impl Args {
    pub(super) fn run(mut self) -> Result<(), String> {
        self.offline |= ket_workspace::plugins::offline();
        let mut manager = Manager::open()?;
        let root = &self.root;
        let workspace = root.join(".ket/config.json").exists();
        let mut contract = if root.join(FILE).is_file()
            && (!workspace
                || matches!(
                    self.command,
                    Command::Install { .. }
                        | Command::Remove { .. }
                        | Command::Import
                        | Command::List
                )) {
            read_contract(root)?
        } else {
            Contract::default()
        };
        let mut lock = if root.join(FILE).is_file() {
            contract.lock.clone()
        } else {
            Lock::read(root)?
        };
        let mut selected = Lock::default();
        if workspace
            && matches!(
                self.command,
                Command::Sync { .. } | Command::Verify | Command::Bundle { .. }
            )
        {
            crate::service::fail_closed_if_service_enabled("plugin", Some(root), None)?;
            let ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
            if let Some(active) = Contract::read(&ws.repo.graph)? {
                if let Command::Sync { path, discover } = &self.command {
                    if *discover {
                        let suggestions = manager.detect_excluding(
                            root,
                            &active.lock,
                            path,
                            true,
                            &active.opaque,
                        )?;
                        for id in suggestions
                            .packages
                            .keys()
                            .filter(|id| !active.manifest.contains_key(*id))
                        {
                            println!("Suggested: ket plugin install {id}");
                        }
                    }
                    active.resolve(&ws.repo.graph, Operation::Project, path, self.offline)?;
                    return Ok(());
                }
                lock = active.lock.clone();
                contract = active;
            }
        }
        if matches!(self.command, Command::Verify | Command::Bundle { .. })
            && !contract.manifest.is_empty()
        {
            contract.check(&lock)?;
        }
        let syncing = matches!(self.command, Command::Sync { .. });
        match self.command {
            Command::History(args) => {
                if !workspace {
                    return Err("Expected an initialized workspace".into());
                }
                crate::service::fail_closed_if_service_enabled("plugin history", Some(root), None)?;
                let ws = KetWorkspaceServer::open_for_review(root.clone(), None)?;
                let rows = ws.plugin_history(
                    args.at.as_deref().or(args.from.as_deref()),
                    args.at.as_deref().or(args.to.as_deref()),
                    args.format.as_deref(),
                    args.path.as_deref(),
                )?;
                println!(
                    "{}",
                    serde_json::to_string(&rows).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            Command::Migrate(args) => {
                if !workspace {
                    return Err("Expected an initialized workspace".into());
                }
                crate::service::fail_closed_if_service_enabled("plugin migrate", Some(root), None)?;
                let mut ws = KetWorkspaceServer::open_for_review(root.clone(), None)?;
                let proposal = if args.rollback.is_none() {
                    let mut c = read_contract(root)?;
                    c.opaque.extend(args.exclude);
                    Some(c)
                } else {
                    None
                };
                let lineage = if let Some(file) = args.lineage {
                    serde_json::from_slice(&std::fs::read(file).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?
                } else {
                    std::collections::BTreeMap::new()
                };
                let result = ws.migrate_plugins(
                    proposal,
                    args.rollback.as_deref(),
                    lineage,
                    self.offline,
                    args.refresh,
                    args.apply.as_deref(),
                )?;
                println!("{result}");
                return Ok(());
            }
            Command::Show {
                frontier,
                since,
                track,
            } => {
                crate::service::fail_closed_if_service_enabled("plugin show", Some(root), None)?;
                let ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
                let graph = if let Some(name) = track {
                    ket_workspace::plugins::track_graph(&ws, &name)?
                } else {
                    selected_graph(&ws, frontier.as_deref())?
                };
                if let Some(change) = Contract::changed(&graph, since.as_deref())? {
                    println!("{change}");
                }
                return Ok(());
            }
            Command::Resolve {
                operation,
                path,
                frontier,
            } => {
                crate::service::fail_closed_if_service_enabled("plugin resolve", Some(root), None)?;
                let ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
                let graph = selected_graph(&ws, frontier.as_deref())?;
                let op = serde_json::from_value(serde_json::Value::String(operation))
                    .map_err(|e| e.to_string())?;
                let resolved = Contract::read(&graph)?.unwrap_or_default().resolve(
                    &graph,
                    op,
                    &path,
                    self.offline,
                )?;
                println!("{}", serde_json::json!(resolved));
                return Ok(());
            }
            Command::Import => {
                crate::service::fail_closed_if_service_enabled("plugin import", Some(root), None)?;
                let ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
                for pin in ws.external_plugins {
                    let req = manager.select(&pin.id, Some(&pin.expected_sha512))?;
                    if req.release.package.extensions != pin.extensions
                        || !req.release.package.capabilities.contains("language")
                    {
                        return Err(format!("Association mismatch for {}", pin.id));
                    }
                    selected.add(req);
                }
            }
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
            Command::Bundle { output } => {
                manager.bundle(&lock, &output)?;
                if !contract.manifest.is_empty() {
                    contract.propose(&output)?;
                }
                return Ok(());
            }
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
                if workspace && discover {
                    let suggestions = manager.detect(root, &lock, &path, true)?;
                    for id in suggestions.packages.keys() {
                        println!("Suggested: ket plugin install {id}");
                    }
                    return Ok(());
                }
                selected = if path.is_empty() && !discover {
                    lock.clone()
                } else {
                    manager.detect(root, &lock, &path, discover)?
                };
            }
            Command::Remove { id } => {
                lock.packages.remove(&id).ok_or("Plugin is not pinned")?;
                contract.manifest.remove(&id);
                contract.lock.packages.remove(&id);
            }
        }
        if !workspace && root.join(FILE).is_file() && syncing {
            contract.check(&selected)?;
        }
        manager.resolve(&selected, self.offline)?;
        if workspace && syncing {
            return Ok(());
        }
        if workspace {
            for req in selected.packages.into_values() {
                contract.add(&manager, req)?;
            }
            contract.registry(true)?;
            contract.propose(root)?;
            println!("Review ket.plugins with ket diff and submit with ket land");
            return Ok(());
        }
        lock.packages.extend(selected.packages);
        lock.save(root)
    }
}
