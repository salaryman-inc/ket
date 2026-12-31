use crate::{daily, KetWorkspaceServer, McpProfile};
use ket_daemon::remote::{remote_config, valid_remote_name};

#[derive(clap::Args)]
pub(super) struct Options {
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    Add { name: String, url: String },
    SetUrl { name: String, url: String },
    Remove { name: String },
    List,
}

impl Options {
    pub(super) fn run(self) -> Result<(), String> {
        let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
        crate::service::fail_closed_if_service_enabled(
            "remote",
            Some(store.as_deref().unwrap_or(&src)),
            None,
        )?;
        let mut ws = KetWorkspaceServer::new(src, store, McpProfile::Full)?;
        if !ws.store_root.join(".ket/config.json").is_file() {
            return Err("Run ket init first".into());
        }
        match self.action {
            Action::List => {
                for (name, remote) in &ws.remotes {
                    println!("{name}\t{}", remote.url);
                }
                return Ok(());
            }
            Action::Add { name, url } => {
                if !valid_remote_name(&name) {
                    return Err("Invalid remote name".into());
                }
                if ws.remotes.contains_key(&name) {
                    return Err("Remote already exists".into());
                }
                ws.remotes.insert(name, remote_config(url)?);
            }
            Action::SetUrl { name, url } => {
                *ws.remotes.get_mut(&name).ok_or("Unknown remote")? = remote_config(url)?;
            }
            Action::Remove { name } => {
                ws.remotes.remove(&name).ok_or("Unknown remote")?;
            }
        }
        ws.persist_all()
    }
}
