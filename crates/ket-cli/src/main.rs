mod access;
mod agent_proxy;
mod bench;
mod bridge;
mod maintenance;
mod daily;

use clap::{Parser, Subcommand};
use ket_crypto::{
    verify_lms_release_attestation, LmsReleaseAttestation, LmsReleaseKeyPair, LmsReleasePublicKey,
};
use ket_daemon::server::DaemonClient;
use ket_daemon::workspace::land_human_lens_with_daemon;
use ket_daemon::{
    export_frontier_to_git, init_ket_workspace_with_mode, open_human_lens, serve_stdio,
    sync_human_lens, write_atomic, InitKeyMode, KetHttpDaemon, KetWorkspaceServer, McpProfile,
};
use ket_lang::{
    create_default_language_registry, unsafe_unsandboxed_env_enabled, SandboxPolicy,
};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

mod watch;

#[derive(Parser)]
#[command(
    name = "ket",
    version = "0.2.0",
    about = "ket — Semantic Version Control & Agentic Frontier Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(flatten)]
    Bridge(bridge::Commands),
    #[command(flatten)]
    Access(access::Commands),
    #[command(flatten)]
    Maintenance(maintenance::Commands),
    /// Report saved lens edits and incoming Frontiers until interrupted
    Watch(watch::Watch),
    /// Initialize durable .ket/ workspace config & local ML-DSA-87 signing keypair
    Init {
        #[arg(default_value = ".")]
        src_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        actor: Option<String>,
        /// Generate a fresh key in a new bucket without disturbing an existing key at this path
        #[arg(long, conflicts_with = "recover_key")]
        new_identity: bool,
        /// Recover an interrupted init by verifying and enrolling an existing private key file
        #[arg(long, conflicts_with = "new_identity")]
        recover_key: Option<PathBuf>,
    },
    /// Open a local IDE Lens workspace from the active Frontier
    Open {
        src_dir: PathBuf,
        work_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Land local IDE edits back into the Semantic Frontier
    Land {
        work_dir: Option<PathBuf>,
        #[arg(long)]
        src: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(short = 'm', long, default_value = "Local lens edit")]
        message: String,
        #[arg(long)]
        actor: Option<String>,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    /// Sync local IDE Lens with latest Frontier while preserving uncommitted edits
    Sync {
        src_dir: Option<PathBuf>,
        work_dir: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Auto-detect languages (TS/TSX/Rust/Svelte/Python) and ingest into a `SemanticGraph`
    Ingest { dir: PathBuf },
    #[command(hide = true)]
    ProbeWorker { source: PathBuf, store: PathBuf },
    /// Typecheck the projected project, including its installed dependencies
    Check {
        dir: PathBuf,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    /// Export unified `SemanticGraph` to disk
    Export { src_dir: PathBuf, out_dir: PathBuf },
    /// Export verified Frontier to a Git commit
    GitExport { src_dir: PathBuf, git_dir: PathBuf },
    /// Print dogfood telemetry summary
    Metrics { store_dir: PathBuf },
    /// Benchmark agent workflows and Frontier scaling in temporary repositories
    Bench(bench::Options),
    /// Sign or offline-verify CNSA 2.0 LMS (SP 800-208) release attestations
    Release {
        #[command(subcommand)]
        action: ReleaseAction,
    },
    /// Run JSON-RPC 2.0 MCP server over stdio
    Serve {
        src_dir: PathBuf,
        #[arg(long, default_value = "full")]
        profile: String,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    /// Connect a stdio MCP host to a loopback daemon and sign edits locally
    AgentProxy(agent_proxy::Options),
    /// Run shared multi-agent HTTP + SSE + JSON-RPC daemon
    ServeHttp {
        src_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long, default_value_t = 4173)]
        port: u16,
        #[arg(long, default_value = "full")]
        profile: String,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_secret: Option<String>,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    #[command(flatten)]
    Daily(daily::Command),
}

#[derive(Subcommand)]
enum ReleaseAction {
    /// Sign a frozen Frontier snapshot using a persistent stateful LMS keypair
    Sign {
        src_dir: PathBuf,
        #[arg(long)]
        tag: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        pubkey_out: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Verify a signed LMS release attestation completely offline
    Verify {
        attestation: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
    },
}

fn parse_profile(s: &str) -> McpProfile {
    if s == "agent" {
        McpProfile::Agent
    } else {
        McpProfile::Full
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("ket error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    if !matches!(
        cli.command,
        Commands::Serve { .. } | Commands::ServeHttp { .. } | Commands::ProbeWorker { .. }
    ) {
        ket_daemon::workspace::use_probe_process()?;
    }
    match cli.command {
        Commands::ProbeWorker { source, store } => {
            return ket_daemon::workspace::run_probe_worker(&source, &store)
        }
        Commands::Access(command) => access::run(command)?,
        Commands::Bridge(command) => bridge::run(command)?,
        Commands::Maintenance(command) => return maintenance::run(command),
        Commands::Watch(options) => return options.run(),
        Commands::AgentProxy(options) => return options.run(),
        Commands::Init {
            src_dir,
            store,
            actor,
            new_identity,
            recover_key,
        } => {
            let store_root = store.as_ref().unwrap_or(&src_dir);
            if store_root.join(".ket/config.json").exists() {
                return Err(
                    "Workspace already initialized. Refusing to replace keys or policies".into(),
                );
            }
            let mode = if let Some(path) = recover_key {
                InitKeyMode::RecoverKey(path)
            } else if new_identity {
                InitKeyMode::NewIdentity
            } else {
                InitKeyMode::Default
            };
            let (cfg, key, kp) =
                init_ket_workspace_with_mode(store_root, actor.as_deref(), None, &mode)?;
            if store.is_none() {
                let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
                ws.with_snapshot(daily::initialize)?;
            }
            println!("Initialized ket workspace in {}", store_root.display());
            println!("  config:  {}", cfg.display());
            println!("  keypair: {} (ML-DSA-87 local private key)", key.display());
            println!("  actorId: {}", kp.actor_id);
        }
        Commands::Open {
            src_dir,
            work_dir,
            store,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
            let manifest = ws.with_snapshot(|ws| {
                open_human_lens(
                    &ws.registry,
                    &ws.repo.graph,
                    &work_dir,
                    &ws.repo.frontier_id(),
                )
            })?;
            println!(
                "Opened local Lens at {} ({} files @ {})",
                work_dir.display(),
                manifest.file_hashes.len(),
                manifest.base_frontier
            );
        }
        Commands::Land {
            work_dir,
            src,
            store,
            message,
            actor,
            unsafe_unsandboxed_witnesses,
        } => {
            let work_dir = daily::work_dir(work_dir.or_else(|| src.clone()))?;
            let src_dir = src.unwrap_or_else(|| work_dir.clone());
            let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?
                .with_unsafe_unsandboxed_witnesses(
                    unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled(),
                );
            let actor = match actor {
                Some(id) => id,
                None => daily::signer(&ws)?.actor_id,
            };
            daily::prepare_land(&mut ws, &work_dir)?;
            let client = DaemonClient::discover(&ws.store_root)?;
            let (patches, files, frontier) = land_human_lens_with_daemon(
                &work_dir, &mut ws, &actor, &message, client.as_ref(),
            )?;
            daily::after_land(&work_dir, &files)?;
            println!(
                "Landed {} patch(es) from {} file(s) -> {frontier}",
                patches.len(),
                files.len()
            );
            for id in patches {
                println!("  {id}");
            }
        }
        Commands::Sync {
            src_dir,
            work_dir,
            store,
        } => {
            let src_dir = daily::work_dir(src_dir)?;
            let work_dir = work_dir.unwrap_or_else(|| src_dir.clone());
            let client = DaemonClient::discover(store.as_ref().unwrap_or(&src_dir))?;
            let revision = client.as_ref().map(DaemonClient::sync).transpose()?;
            let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
            let (updated, preserved) = ws.with_snapshot(|ws| {
                if let Some(expected) = revision {
                    if expected != ws.revision_id()? {
                        return Err("Workspace advanced during sync. Retry ket sync.".into());
                    }
                }
                daily::ensure_lens(ws, &work_dir)?;
                sync_human_lens(
                    &ws.registry,
                    &ws.repo.graph,
                    &work_dir,
                    &ws.repo.frontier_id(),
                )
            })?;
            println!(
                "Synced {} -> {} (updated={}, preservedLocal={})",
                work_dir.display(),
                ws.repo.frontier_id(),
                updated.len(),
                preserved.len()
            );
        }
        Commands::Check {
            dir,
            unsafe_unsandboxed_witnesses,
        } => {
            let allow_unsandboxed =
                unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled();
            let result = if dir.join(".ket/config.json").is_file() {
                let mut ws = KetWorkspaceServer::new(&dir, None, McpProfile::Full)?
                    .with_unsafe_unsandboxed_witnesses(allow_unsandboxed);
                ws.with_snapshot(KetWorkspaceServer::check_project)?
            } else {
                let registry = create_default_language_registry();
                let project = registry.ingest_polyglot_repo(&dir)?;
                let policy = SandboxPolicy::default()
                    .with_unsafe_allow_unsandboxed(allow_unsandboxed);
                registry.verify_polyglot_graph_with_sandbox(&project.graph, &[], &policy)?
            };
            for witness in &result.witness_results {
                println!(
                    "{} {}",
                    if witness.passed { "PASS" } else { "FAIL" },
                    witness.witness_id
                );
            }
            if !result.ok {
                let mut errors = result.type_errors;
                errors.extend(result.witness_results.into_iter().filter_map(|w| w.error));
                return Err(errors.join("\n"));
            }
            println!("Checked {}", dir.display());
        }
        Commands::Daily(command) => return daily::run(command),
        Commands::Ingest { dir } => {
            let reg = create_default_language_registry();
            let res = reg.ingest_polyglot_repo(&dir)?;
            println!("ket ingest summary (Rust engine):");
            println!("  sourceDir:         {}", dir.display());
            println!("  languagesDetected: {}", res.languages_detected.join(", "));
            println!("  filesIngested:     {}", res.files_ingested);
            println!("  assetsIngested:    {}", res.assets_ingested);
            println!("  nodesExtracted:    {}", res.nodes_extracted);
            println!("  edgesResolved:     {}", res.edges_resolved);
            println!("  polyglotResources: {}", res.polyglot_resources_linked);
        }
        Commands::Export { src_dir, out_dir } => {
            let reg = create_default_language_registry();
            let res = reg.ingest_polyglot_repo(&src_dir)?;
            let written = reg.export_polyglot_graph(&res.graph, &out_dir)?;
            println!(
                "Exported {} file(s) to {}",
                written.len(),
                out_dir.display()
            );
        }
        Commands::GitExport { src_dir, git_dir } => {
            let ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let (sha, files, ok) = export_frontier_to_git(&ws, &git_dir)?;
            println!(
                "Exported Frontier {} -> Git commit {} ({files} files, logVerified={ok})",
                ws.repo.frontier_id(),
                &sha[..8.min(sha.len())]
            );
        }
        Commands::Metrics { store_dir } => {
            let ws =
                KetWorkspaceServer::new(&store_dir, Some(store_dir.clone()), McpProfile::Full)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&ws.metrics.summarize()).map_err(|e| e.to_string())?
            );
        }
        Commands::Bench(options) => return options.run(),
        Commands::Release { action } => match action {
            ReleaseAction::Sign {
                src_dir,
                tag,
                out,
                pubkey_out,
                key_file,
            } => {
                let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
                let (att, state_path) = ws.with_snapshot(|ws| {
                    let state_path = match key_file {
                        Some(path) => path,
                        None => ws.release_key_path()?,
                    };
                    let mut lms =
                        LmsReleaseKeyPair::load_or_create(&state_path, "ket-release-key")?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let manifest = ket_crypto::ReleaseManifest {
                        release_tag: tag.clone(),
                        frontier_id: ws.repo.frontier_id(),
                        graph_sha512: ws.graph_sha512(),
                        log_tip_sha512: ws.log.tip_hash(),
                        issued_at_unix: now,
                    };
                    let att = lms.sign_release_persisted(&state_path, manifest)?;
                    write_atomic(
                        &out,
                        &serde_json::to_vec_pretty(&att).map_err(|e| e.to_string())?,
                    )?;
                    write_atomic(
                        &pubkey_out,
                        &serde_json::to_vec_pretty(&lms.public).map_err(|e| e.to_string())?,
                    )?;
                    Ok((att, state_path))
                })?;
                println!(
                    "Signed release {tag} @ {} with {} (leaf #{}, state persisted to {})",
                    att.manifest.frontier_id,
                    att.algorithm,
                    att.leaf_index,
                    state_path.display()
                );
            }
            ReleaseAction::Verify {
                attestation,
                pubkey,
            } => {
                let att: LmsReleaseAttestation = serde_json::from_str(
                    &fs::read_to_string(&attestation).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                let pk: LmsReleasePublicKey =
                    serde_json::from_str(&fs::read_to_string(&pubkey).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                let valid = verify_lms_release_attestation(&pk, &att);
                if valid {
                    println!(
                        "VERIFIED OK: release {} @ {} (LMS root={}..., leaf #{})",
                        att.manifest.release_tag,
                        att.manifest.frontier_id,
                        &pk.root_hex[..16],
                        att.leaf_index
                    );
                } else {
                    return Err("LMS release attestation verification FAILED".to_string());
                }
            }
        },
        Commands::Serve {
            src_dir,
            profile,
            unsafe_unsandboxed_witnesses,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, None, parse_profile(&profile))?
                .with_unsafe_unsandboxed_witnesses(
                    unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled(),
                );
            serve_stdio(&mut ws)?;
        }
        Commands::ServeHttp {
            src_dir,
            store,
            port,
            profile,
            webhook_url,
            webhook_secret,
            unsafe_unsandboxed_witnesses,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, store, parse_profile(&profile))?
                .with_unsafe_unsandboxed_witnesses(
                    unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled(),
                );
            let secret = webhook_secret.or_else(|| std::env::var("KET_WEBHOOK_SECRET").ok());
            if let Some(u) = webhook_url {
                if let Some(ref s) = secret {
                    ws.add_deploy_webhook_with_secret(u, s);
                } else {
                    ws.add_deploy_webhook(u);
                }
            }
            let shared = Arc::new(Mutex::new(ws));
            let (stop, stopped) = std::sync::mpsc::sync_channel(1);
            ctrlc::set_handler(move || {
                let _ = stop.try_send(());
            })
            .map_err(|e| format!("Cannot install daemon shutdown handler: {e}"))?;
            let daemon = KetHttpDaemon::start_with_auth(
                shared,
                port,
                std::env::var("KET_DAEMON_TOKEN").ok(),
                secret,
            )?;
            println!(
                "ket Rust daemon listening at {} (MCP /mcp, POST /rpc, GET /, GET /api/snapshot, POST /api/preview/deployment, GET /events)",
                daemon.addr
            );
            stopped.recv().map_err(|e| e.to_string())?;
            drop(daemon);
        }
    }
    Ok(())
}
