use ket_agent::{AgentClient, AgentSigner};
use ket_daemon::server::DaemonClient;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

#[derive(clap::Args)]
pub(super) struct Options {
    #[arg(long)]
    daemon: String,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
}

fn emit(message: &Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{message}")?;
    out.flush()
}

impl Options {
    pub(super) fn run(self) -> Result<(), String> {
        let origin = self.daemon.trim_end_matches('/').trim_end_matches("/mcp");
        let token = if let Ok(token) = std::env::var("KET_DAEMON_TOKEN") {
            token
        } else {
            DaemonClient::discover(std::path::Path::new("."))?
                .and_then(|client| client.token_for(origin).map(String::from))
                .ok_or("Set KET_DAEMON_TOKEN or run in the matching daemon workspace")?
        };
        let key = serde_json::from_slice(&fs::read(self.key).map_err(|e| e.to_string())?)
            .map_err(|_| "Invalid agent key file")?;
        let cert = serde_json::from_slice(&fs::read(self.cert).map_err(|e| e.to_string())?)
            .map_err(|_| "Invalid agent certificate file")?;
        let mut client = AgentClient::new(
            &self.daemon,
            &token,
            AgentSigner::new(key, cert)?,
            |message| {
                let _ = emit(&message);
            },
        )?;
        for line in io::stdin().lock().lines() {
            let line = line.map_err(|e| e.to_string())?;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(request) = serde_json::from_str::<Value>(&line) else {
                emit(&json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})).map_err(|e| e.to_string())?;
                continue;
            };
            let id = request.get("id").cloned();
            let result = client.request(request);
            if let Some(id) = id {
                let response = result.unwrap_or_else(|message| json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":message}}));
                emit(&response).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}
