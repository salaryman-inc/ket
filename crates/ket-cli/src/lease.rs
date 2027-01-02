use crate::{bridge::RemoteAuthArgs, daily, KetWorkspaceServer, McpProfile};
#[derive(clap::Args)]
pub(super) struct Options {
    #[arg(long, default_value = "origin")]
    remote: String,
    #[command(flatten)]
    auth: RemoteAuthArgs,
    #[command(subcommand)]
    action: Action,
}
#[derive(clap::Subcommand)]
enum Action {
    List,
    Acquire {
        path: String,
        #[arg(long,default_value_t=3600,value_parser=clap::value_parser!(u64).range(1..=86400))]
        seconds: u64,
    },
    Release {
        path: String,
    },
}
impl Options {
    pub(super) fn run(self) -> Result<(), String> {
        let (src, store, _, _) = daily::resolve_workspace_context(None, None)?;
        crate::service::fail_closed_if_service_enabled(
            "lease",
            Some(store.as_deref().unwrap_or(&src)),
            None,
        )?;
        let ws = KetWorkspaceServer::new(src, store, McpProfile::Full)?;
        let url = &ws.remotes.get(&self.remote).ok_or("Unknown remote")?.url;
        let (path, seconds) = match self.action {
            Action::List => (None, 0),
            Action::Acquire { path, seconds } => (Some(path), seconds),
            Action::Release { path } => (Some(path), 0),
        };
        let leases = ket_workspace::remote::refresh_leases(
            &ws,
            url,
            self.auth.resolve_for(url)?.as_ref(),
            &ket_workspace::advisory::Request { path, seconds },
        )?;
        println!(
            "{}",
            serde_json::to_string_pretty(&leases).map_err(|e| e.to_string())?
        );
        Ok(())
    }
}
