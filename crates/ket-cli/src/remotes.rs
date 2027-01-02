use crate::{daily, KetWorkspaceServer, McpProfile};
use ket_workspace::remote::{remote_config, valid_remote_name};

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
        let store_root = store.as_deref().unwrap_or(&src);
        if let crate::service::SelectedStoreBackend::PerUserService {
            client: svc_client,
            store: canonical_store,
            signer: caller_signer,
        } = crate::service::select_backend_for_store(store_root, None, None, None, None)?
        {
            let req = match self.action {
                Action::List => ket_daemon::user_service::WorkspaceRemotesRequest::List,
                Action::Add { name, url } => {
                    ket_daemon::user_service::WorkspaceRemotesRequest::Add { name, url }
                }
                Action::SetUrl { name, url } => {
                    ket_daemon::user_service::WorkspaceRemotesRequest::SetUrl { name, url }
                }
                Action::Remove { name } => {
                    ket_daemon::user_service::WorkspaceRemotesRequest::Remove { name }
                }
            };
            let is_list = matches!(
                req,
                ket_daemon::user_service::WorkspaceRemotesRequest::List
            );
            let resp = svc_client
                .workspace_remotes(
                    &canonical_store,
                    &caller_signer,
                    &req,
                    &ket_daemon::SystemClock::new(),
                )
                .map_err(crate::cli_contract::map_workspace_err)?;
            if is_list {
                if let Some(map) = resp["remotes"].as_object() {
                    for (name, url) in map {
                        println!("{name}\t{}", url.as_str().unwrap_or(""));
                    }
                }
            }
            return Ok(());
        }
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
