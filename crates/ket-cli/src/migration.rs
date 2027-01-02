use clap::Subcommand;
use ket_core::BilingualNode;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use ket_lang::unsafe_unsandboxed_env_enabled;
use serde_json::json;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Track, verify, and safely cut over node-by-node bilingual migrations
    Migration {
        #[arg(long, global = true)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        action: MigrationAction,
    },
}

#[derive(Subcommand)]
pub(super) enum MigrationAction {
    /// Register a node or module bilingual migration pair (old -> new)
    Register {
        /// Source node ID or `module::name` symbol (omit when using --module)
        source: Option<String>,
        /// Target language identifier (e.g. rs, py, ts)
        #[arg(long)]
        target_lang: String,
        /// Optional target twin node ID or `module::name` symbol
        #[arg(long)]
        target: Option<String>,
        /// Register all source nodes in the specified module
        #[arg(long)]
        module: Option<String>,
        /// Optional target module whose matching symbol names pair with --module
        #[arg(long)]
        target_module: Option<String>,
    },
    /// Record or run differential equivalence verification for a migrating node
    Verify {
        /// Migrating node ID or `module::name` symbol
        source: String,
        /// Explicit verification result (omit to run workspace verification)
        #[arg(long, action = clap::ArgAction::Set)]
        passed: Option<bool>,
        /// Optional note explaining verification evidence
        #[arg(long)]
        note: Option<String>,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    /// Display active, verified, stale, and cutover migrations with dependency blockers
    Status {
        /// Optional single node ID or `module::name` symbol
        source: Option<String>,
    },
    /// Perform bottom-up safe cutover once equivalence and dependency prerequisites hold
    Cutover {
        /// Migrating node ID or `module::name` symbol (omit when using --module)
        source: Option<String>,
        /// Cut over all migrating nodes in a module in topological bottom-up order
        #[arg(long)]
        module: Option<String>,
    },
}

fn open_workspace(
    store: Option<PathBuf>,
    allow_unsandboxed: bool,
) -> Result<KetWorkspaceServer, String> {
    let root = super::daily::work_dir(store)?;
    if !root.join(".ket/config.json").is_file() {
        return Err("Run ket init first".into());
    }
    crate::service::fail_closed_if_service_enabled("migration", Some(&root), None)?;
    Ok(KetWorkspaceServer::new(root, None, McpProfile::Full)?
        .with_unsafe_unsandboxed_witnesses(allow_unsandboxed))
}

pub(super) fn run(command: Commands) -> Result<(), String> {
    match command {
        Commands::Migration { store, action } => match action {
            MigrationAction::Register {
                source,
                target_lang,
                target,
                module,
                target_module,
            } => {
                let mut ws = open_workspace(store, unsafe_unsandboxed_env_enabled())?;
                let key = super::daily::signer(&ws)?;
                if let Some(mod_name) = module {
                    let mut payload = json!({
                        "actorId": key.actor_id,
                        "module": mod_name,
                        "targetLang": target_lang,
                    });
                    if let Some(tm) = target_module {
                        payload["targetModule"] = json!(tm);
                    }
                    let res = super::daily::call_signed_tool(
                        &mut ws,
                        "ket_migration_register",
                        payload,
                        &key,
                        None,
                    )?;
                    if res["ok"] != true {
                        return Err(res["reason"]
                            .as_str()
                            .unwrap_or("Migration registration rejected")
                            .to_string());
                    }
                    let nodes: Vec<BilingualNode> = serde_json::from_value(res["migrations"].clone())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Registered {} migration(s) in module {} -> {}",
                        nodes.len(),
                        mod_name,
                        target_lang
                    );
                    for n in nodes {
                        println!(
                            "  {} ({} -> {}) [{}]",
                            n.node_id,
                            n.source_lang,
                            n.target_lang,
                            n.status.as_oracle_str()
                        );
                    }
                } else {
                    let src = source.ok_or_else(|| {
                        "ket migration register requires <SOURCE> or --module <MODULE>".to_string()
                    })?;
                    let mut payload = json!({
                        "actorId": key.actor_id,
                        "symbol": src,
                        "targetLang": target_lang,
                    });
                    if let Some(t) = target {
                        payload["targetSymbol"] = json!(t);
                    }
                    let res = super::daily::call_signed_tool(
                        &mut ws,
                        "ket_migration_register",
                        payload,
                        &key,
                        None,
                    )?;
                    if res["ok"] != true {
                        return Err(res["reason"]
                            .as_str()
                            .unwrap_or("Migration registration rejected")
                            .to_string());
                    }
                    let entry: BilingualNode = serde_json::from_value(res["migration"].clone())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Registered migration {} ({} -> {}, target={}) [{}]",
                        entry.node_id,
                        entry.source_lang,
                        entry.target_lang,
                        entry.target_node_id.as_deref().unwrap_or("<unpaired>"),
                        entry.status.as_oracle_str()
                    );
                }
                Ok(())
            }
            MigrationAction::Verify {
                source,
                passed,
                note,
                unsafe_unsandboxed_witnesses,
            } => {
                let allow_unsandboxed =
                    unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled();
                let mut ws = open_workspace(store, allow_unsandboxed)?;
                let key = super::daily::signer(&ws)?;
                let mut payload = json!({
                    "actorId": key.actor_id,
                    "symbol": source,
                });
                if let Some(p) = passed {
                    payload["passed"] = json!(p);
                }
                if let Some(n) = note {
                    payload["note"] = json!(n);
                }
                let res = super::daily::call_signed_tool(
                    &mut ws,
                    "ket_migration_verify",
                    payload,
                    &key,
                    None,
                )?;
                if res["status"] == "security_rejected" {
                    return Err(res["reason"]
                        .as_str()
                        .unwrap_or("Migration verification rejected")
                        .to_string());
                }
                let entry: BilingualNode = serde_json::from_value(res["migration"].clone())
                    .map_err(|e| e.to_string())?;
                println!(
                    "Migration {} status: {}",
                    entry.node_id,
                    entry.status.as_oracle_str()
                );
                if res["ok"] != true {
                    let detail = entry
                        .last_verification_note
                        .as_deref()
                        .unwrap_or("equivalence evidence not freshly verified");
                    return Err(format!(
                        "Differential equivalence verification failed for {} (status: {}): {detail}",
                        entry.node_id,
                        entry.status.as_oracle_str()
                    ));
                }
                Ok(())
            }
            MigrationAction::Status { source } => {
                let mut ws = open_workspace(store, unsafe_unsandboxed_env_enabled())?;
                let payload = ws.migration_status(source.as_deref())?;
                if crate::cli_contract::is_json() {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                    );
                    return Ok(());
                }
                if let Some(single) = payload.get("migration") {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(single).map_err(|e| e.to_string())?
                    );
                    return Ok(());
                }
                let summary = &payload["summary"];
                println!(
                    "Bilingual migrations @ {} (total={}, unmigrated={}, draft={}, equivalent={}, stale={}, cutover={})",
                    payload["frontier"].as_str().unwrap_or("F0"),
                    summary["total"].as_u64().unwrap_or(0),
                    summary["unmigrated"].as_u64().unwrap_or(0),
                    summary["draft"].as_u64().unwrap_or(0),
                    summary["equivalent"].as_u64().unwrap_or(0),
                    summary["stale"].as_u64().unwrap_or(0),
                    summary["cutover"].as_u64().unwrap_or(0),
                );
                if let Some(entries) = summary["entries"].as_array() {
                    for e in entries {
                        let nid = e["nodeId"].as_str().unwrap_or("");
                        let from = e["sourceLang"].as_str().unwrap_or("");
                        let to = e["targetLang"].as_str().unwrap_or("");
                        let st = e["status"]["status"].as_str().unwrap_or("unknown");
                        let ready = e["readyForCutover"].as_bool().unwrap_or(false);
                        let blockers: Vec<&str> = e["blockingDependencies"]
                            .as_array()
                            .map_or_default(|a| a.iter().filter_map(|v| v.as_str()).collect());
                        let blocker_str = if blockers.is_empty() {
                            String::new()
                        } else {
                            format!(" blockers=[{}]", blockers.join(", "))
                        };
                        println!(
                            "  {nid} ({from} -> {to}) status={st} readyForCutover={ready}{blocker_str}"
                        );
                    }
                }
                Ok(())
            }
            MigrationAction::Cutover { source, module } => {
                let mut ws = open_workspace(store, unsafe_unsandboxed_env_enabled())?;
                let key = super::daily::signer(&ws)?;
                if let Some(mod_name) = module {
                    let res = super::daily::call_signed_tool(
                        &mut ws,
                        "ket_migration_cutover",
                        json!({
                            "actorId": key.actor_id,
                            "module": mod_name,
                        }),
                        &key,
                        None,
                    )?;
                    if res["ok"] != true {
                        return Err(res["reason"]
                            .as_str()
                            .unwrap_or("Module cutover rejected")
                            .to_string());
                    }
                    let entries: Vec<BilingualNode> = serde_json::from_value(res["migrations"].clone())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Cut over {} node(s) in module {} cleanly",
                        entries.len(),
                        mod_name
                    );
                    for entry in entries {
                        println!("  {} -> cutover", entry.node_id);
                    }
                } else {
                    let src = source.ok_or_else(|| {
                        "ket migration cutover requires <SOURCE> or --module <MODULE>".to_string()
                    })?;
                    let res = super::daily::call_signed_tool(
                        &mut ws,
                        "ket_migration_cutover",
                        json!({
                            "actorId": key.actor_id,
                            "symbol": src,
                        }),
                        &key,
                        None,
                    )?;
                    if res["ok"] != true {
                        return Err(res["reason"]
                            .as_str()
                            .unwrap_or("Migration cutover rejected")
                            .to_string());
                    }
                    let entry: BilingualNode = serde_json::from_value(res["migration"].clone())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Cut over {} ({} -> {}) cleanly",
                        entry.node_id, entry.source_lang, entry.target_lang
                    );
                }
                Ok(())
            }
        },
    }
}
