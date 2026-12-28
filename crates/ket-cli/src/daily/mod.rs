mod env;
mod history;
mod resolve;
mod tree;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::Subcommand;
use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::path::PathBuf;

pub(super) use tree::{after_land, ensure_lens, initialize, prepare_land};

#[derive(Subcommand)]
pub(super) enum Command {
    /// Inspect local edits, pending patches and conflicts
    Status {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show semantic and unified changes, optionally for a file or symbol
    Diff {
        target: Option<String>,
        /// Output format for superposition diffs (defaults to stacked when non-TTY, side-by-side in a TTY)
        #[arg(long, value_enum)]
        format: Option<resolve::DiffFormat>,
    },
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
    /// Inspect and promote environments or manage proposals
    Env {
        #[command(subcommand)]
        action: Option<env::Action>,
    },
    /// Promote an environment or proposal
    Promote(env::Promote),
    /// Create, combine, approve, or list proposals
    Proposal {
        #[command(subcommand)]
        action: env::Proposal,
    },
    /// Excise a compromised actor and causally tainted changes
    Excise {
        actor: String,
        /// Use the signing key of an authorized principal (required when excising the default local actor)
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional short-lived certificate for a cert-authenticated requester
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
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

pub(crate) fn call_signed_tool(
    ws: &mut KetWorkspaceServer,
    name: &str,
    mut args: Value,
    key: &ActorKeyPair,
    cert: Option<&Value>,
) -> Result<Value, String> {
    if let Some(c) = cert {
        match name {
            "ket_proposal_approve" => args["approverCert"] = c.clone(),
            "ket_excise_actor" => args["requesterCert"] = c.clone(),
            _ => args["cert"] = c.clone(),
        }
    }
    args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool(name, &args)?;
    if prepared["ok"] != true {
        return Ok(prepared);
    }
    args["prepareOnly"] = json!(false);
    if !prepared["unsignedPatch"].is_null() {
        let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone())
            .map_err(|e| format!("Failed to decode prepared unsignedPatch: {e}"))?;
        let sig = sign_patch(&mut patch, key)?;
        args["clientSignature"] = json!(sig);
    } else if let Some(b64) = prepared["canonicalPayloadB64"].as_str() {
        let payload = B64
            .decode(b64)
            .map_err(|e| format!("Failed to decode canonicalPayloadB64: {e}"))?;
        let sig = key.sign_bytes(&payload)?;
        args["nonce"] = prepared["nonce"].clone();
        args["timestamp"] = prepared["timestamp"].clone();
        match name {
            "ket_proposal_approve" => args["approverSignature"] = json!(sig),
            "ket_excise_actor" => args["requesterSignature"] = json!(sig),
            _ => args["signature"] = json!(sig),
        }
    } else {
        return Err(format!("Unexpected prepareOnly response for {name}: {prepared}"));
    }
    ws.call_tool(name, &args)
}

pub(super) fn run(command: Command) -> Result<(), String> {
    if let Command::Resolve(args) = command {
        let root = work_dir(args.src.clone())?;
        let mut ws = KetWorkspaceServer::new(root, args.store.clone(), McpProfile::Full)?;
        return resolve::run(&mut ws, &args);
    }
    let root = work_dir(None)?;
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
    match command {
        Command::Status { json } => tree::inspect(&ws, false, None, json, None),
        Command::Diff { target, format } => tree::inspect(&ws, true, target.as_deref(), false, format),
        Command::Log => history::print(&ws, None),
        Command::Show { revision } => history::print(&ws, Some(&revision)),
        Command::Checkout { frontier, out } => history::checkout(&ws, &frontier, out.as_deref()),
        Command::Revert { patch } => history::revert(&mut ws, &patch),
        Command::Resolve(_) => unreachable!(),
        Command::Env { action } => env::run(&mut ws, action.unwrap_or(env::Action::List)),
        Command::Promote(args) => env::run(&mut ws, env::Action::Promote(args)),
        Command::Proposal { action } => env::run(&mut ws, env::Action::Proposal { action }),
        Command::Excise {
            actor,
            key_file,
            cert_file,
        } => env::excise(&mut ws, &actor, key_file, cert_file),
    }
}
