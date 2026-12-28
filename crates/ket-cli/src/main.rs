mod access;
mod agent_proxy;
mod bench;
mod bridge;
mod maintenance;
mod migration;
mod daily;
mod provenance;
mod release;
mod secret;
mod server;
mod witness;

use clap::{Parser, Subcommand};
use ket_daemon::server::DaemonClient;
use ket_daemon::workspace::{dry_check_human_lens, land_human_lens_with_daemon};
use ket_daemon::{
    export_frontier_to_git_with_options, init_ket_workspace_with_mode, open_human_lens,
    serve_stdio, sync_human_lens, GitExportOptions, InitKeyMode, KetHttpDaemon,
    KetWorkspaceServer, McpProfile,
};
use ket_lang::{
    create_default_language_registry, unsafe_unsandboxed_env_enabled, SandboxPolicy,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

mod watch;

#[derive(Parser)]
#[command(
    name = "ket",
    version = env!("CARGO_PKG_VERSION"),
    about = "ket — Semantic Version Control & Agentic Frontier Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(flatten)]
    Bridge(Box<bridge::Commands>),
    #[command(flatten)]
    Access(Box<access::Commands>),
    #[command(flatten)]
    Maintenance(Box<maintenance::Commands>),
    #[command(flatten)]
    Migration(Box<migration::Commands>),
    #[command(flatten)]
    Witness(Box<witness::Commands>),
    /// Report saved lens edits and incoming Frontiers until interrupted
    Watch(Box<watch::Watch>),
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
        /// Emit structured JSON output matching the typed land report
        #[arg(long)]
        json: bool,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    /// Sync local IDE Lens with latest Frontier, or pull -> algebraically reconcile -> push with a Ket remote
    Sync {
        /// Workspace source directory, or an HTTP(S) `ket-server` remote URL
        src_dir: Option<PathBuf>,
        work_dir: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Optional Ket remote directory or hosted HTTP(S) `ket-server` repo URL for pull -> reconcile -> push sync
        #[arg(long)]
        remote: Option<String>,
        #[command(flatten)]
        auth: bridge::RemoteAuthArgs,
        /// Optional trusted peer ML-DSA-87 public key JSON file(s) for zero-trust remote sync
        #[arg(long = "trusted-key")]
        trusted_keys: Vec<PathBuf>,
        /// Optional trusted CA ML-DSA-87 public key JSON file(s) for CA-chained cert verification
        #[arg(long = "trusted-ca")]
        trusted_cas: Vec<PathBuf>,
        /// Maximum CAS retry attempts when racing concurrent remote pushes
        #[arg(long, default_value_t = ket_daemon::remote::DEFAULT_SYNC_MAX_RETRIES)]
        max_retries: usize,
    },
    /// Auto-detect languages (TS/TSX/Rust/Svelte/Python) and ingest into a `SemanticGraph`
    Ingest { dir: PathBuf },
    #[command(hide = true)]
    ProbeWorker { source: PathBuf, store: PathBuf },
    /// Typecheck the projected project and dry-solve local lens edits against the live Frontier
    Check {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        src: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Dry-solve local lens edits against the live Frontier (default inside an initialized lens)
        #[arg(long, conflicts_with = "no_against_frontier")]
        against_frontier: bool,
        /// Skip live-Frontier conflict dry-solving and run local verification only
        #[arg(long, conflicts_with = "against_frontier")]
        no_against_frontier: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
    /// Export unified `SemanticGraph` to disk
    Export { src_dir: PathBuf, out_dir: PathBuf },
    /// Export verified public-surface Frontier to a Git commit
    GitExport {
        src_dir: PathBuf,
        git_dir: PathBuf,
        /// Override `BodyOnly` export policy (`contract-stubs` or `omit`)
        #[arg(long)]
        body_only_policy: Option<String>,
        /// Override maximum `BlobRef` size in bytes exported inline to Git (default 50 MiB)
        #[arg(long)]
        max_blob_bytes: Option<u64>,
        /// Override oversized `BlobRef` policy (`fail-closed`, `skip-with-manifest`, or `git-lfs-pointer`)
        #[arg(long)]
        oversized_blob_mode: Option<String>,
    },
    /// Print dogfood telemetry summary
    Metrics { store_dir: PathBuf },
    /// Benchmark agent workflows and Frontier scaling in temporary repositories
    Bench(Box<bench::Options>),
    /// Sign, verify, inspect, rotate, or revoke RFC 8554 / SP 800-208 LMS/HSS release attestations
    Release {
        #[command(subcommand)]
        action: Box<release::ReleaseAction>,
    },
    /// Export or offline-verify SLSA v1.0 / audit provenance bundles
    Provenance {
        #[command(subcommand)]
        action: Box<provenance::ProvenanceAction>,
    },
    /// Manage post-quantum ML-KEM-1024 encrypted secrets and confidentiality scopes
    Secret {
        #[command(subcommand)]
        action: Box<secret::SecretAction>,
    },
    /// Manage hosted `ket-server` orgs, repos, actors, policies, tokens, and release trust roots
    Server(Box<server::ServerCommand>),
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
    AgentProxy(Box<agent_proxy::Options>),
    /// Run Language Server Protocol (`ket-lsp`) over stdio for live IDE diagnostics
    Lsp {
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Sign a base64-encoded canonical payload locally with an ML-DSA-87 private key
    Sign {
        #[arg(long)]
        payload_b64: String,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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
    Daily(Box<daily::Command>),
}

fn parse_profile(s: &str) -> McpProfile {
    if s == "agent" {
        McpProfile::Agent
    } else {
        McpProfile::Full
    }
}

fn find_ket_workspace_root(start: &Path) -> Option<PathBuf> {
    let resolved = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
    let anchor = if resolved.is_file() {
        resolved.parent()?.to_path_buf()
    } else {
        resolved
    };
    anchor
        .ancestors()
        .find(|p| {
            let store = p.join(".ket");
            ["config.json", "state.json", "transaction.json"]
                .iter()
                .any(|marker| store.join(marker).is_file())
        })
        .map(PathBuf::from)
}

fn main() {
    let cli = Cli::parse();
    let result = std::thread::Builder::new()
        .name("ket-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || run(cli))
        .map_err(|e| format!("Failed to spawn CLI execution thread: {e}"))
        .and_then(|handle| {
            handle
                .join()
                .map_err(|_| "CLI execution thread panicked".to_string())?
        });
    if let Err(err) = result {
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
        Commands::Access(command) => access::run(*command)?,
        Commands::Bridge(command) => bridge::run(*command)?,
        Commands::Maintenance(command) => return maintenance::run(*command),
        Commands::Migration(command) => return migration::run(*command),
        Commands::Server(command) => return server::run(*command),
        Commands::Witness(command) => return witness::run(*command),
        Commands::Watch(options) => return options.run(),
        Commands::AgentProxy(options) => return options.run(),
        Commands::Lsp { workspace } => return ket_lsp::run_stdio(workspace),
        Commands::Sign {
            payload_b64,
            key_file,
            store,
            json,
        } => {
            use base64::engine::general_purpose::STANDARD as B64;
            use base64::Engine;
            let bytes = B64
                .decode(payload_b64.trim())
                .map_err(|e| format!("Invalid --payload-b64: {e}"))?;
            let key = if let Some(path) = key_file {
                let raw = std::fs::read(&path)
                    .map_err(|e| format!("Read {}: {e}", path.display()))?;
                ket_crypto::schema::decode::<ket_crypto::ActorKeyPair>(&raw)?
            } else {
                let root = daily::work_dir(store)?;
                let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)?;
                daily::signer(&ws)?
            };
            let sig = key.sign_bytes(&bytes)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "actorId": key.actor_id,
                        "algorithm": key.algorithm,
                        "signature": sig,
                    })
                );
            } else {
                println!("{sig}");
            }
            return Ok(());
        }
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
            json,
            unsafe_unsandboxed_witnesses,
        } => {
            let land_result = (|| -> Result<ket_daemon::LensLandReport, String> {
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
                let report = land_human_lens_with_daemon(
                    &work_dir,
                    &mut ws,
                    &actor,
                    &message,
                    client.as_ref(),
                )?;
                if report.ok || !report.landed_patches.is_empty() {
                    daily::after_land(&work_dir, &report.files)?;
                }
                Ok(report)
            })();
            match land_result {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                        );
                        if !report.ok {
                            std::process::exit(1);
                        }
                    } else if !report.ok {
                        return Err(report.format_human());
                    } else {
                        println!(
                            "Landed {} patch(es) from {} file(s) -> {}",
                            report.landed_patches.len(),
                            report.files.len(),
                            report.frontier
                        );
                        for id in report.landed_patches {
                            println!("  {id}");
                        }
                    }
                }
                Err(err) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": false,
                                "status": "error",
                                "error": err,
                            }))
                            .map_err(|e| e.to_string())?
                        );
                        std::process::exit(1);
                    }
                    return Err(err);
                }
            }
        }
        Commands::Sync {
            src_dir,
            work_dir,
            store,
            remote,
            auth,
            trusted_keys,
            trusted_cas,
            max_retries,
        } => {
            let positional_remote = if remote.is_none() {
                src_dir
                    .as_ref()
                    .and_then(|p| p.to_str())
                    .filter(|s| {
                        ket_daemon::remote::is_http_remote(s)
                            || (work_dir.is_none()
                                && PathBuf::from(s).join("HEAD").is_file()
                                && !PathBuf::from(s).join(".ket").exists())
                    })
                    .map(String::from)
            } else {
                None
            };
            let effective_remote = remote.or_else(|| positional_remote.clone());
            let effective_src = if positional_remote.is_some() {
                None
            } else {
                src_dir
            };

            if let Some(remote_target) = effective_remote {
                let auth = auth.resolve()?;
                let src_dir = daily::work_dir(effective_src)?;
                let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
                bridge::load_trusted_keys_and_cas(&mut ws, &trusted_keys, &trusted_cas)?;
                let stats = ket_daemon::remote::sync_target(
                    &mut ws,
                    &remote_target,
                    auth.as_ref(),
                    max_retries,
                )?;
                if let Some(ref lens_dir) = work_dir {
                    let _ = ws.with_snapshot(|ws| {
                        daily::ensure_lens(ws, lens_dir)?;
                        sync_human_lens(
                            &ws.registry,
                            &ws.repo.graph,
                            lens_dir,
                            &ws.repo.frontier_id(),
                        )
                    });
                }
                println!(
                    "{}",
                    serde_json::to_string(&stats).map_err(|e| e.to_string())?
                );
            } else {
                let src_dir = daily::work_dir(effective_src)?;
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
        }
        Commands::Check {
            dir,
            src,
            store,
            against_frontier,
            no_against_frontier,
            json,
            unsafe_unsandboxed_witnesses,
        } => {
            let allow_unsandboxed =
                unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled();
            let ws_root = src
                .or_else(|| store.clone())
                .or_else(|| find_ket_workspace_root(&dir));
            if let Some(root) = ws_root {
                let lens_dir: &Path = if dir.join(".ket-lens/manifest.json").is_file() {
                    &dir
                } else if root.join(".ket-lens/manifest.json").is_file() {
                    &root
                } else {
                    &dir
                };
                let has_lens = lens_dir.join(".ket-lens/manifest.json").is_file();
                let run_against_frontier = if no_against_frontier {
                    false
                } else if against_frontier {
                    true
                } else {
                    has_lens
                };
                let mut ws = KetWorkspaceServer::new(&root, store, McpProfile::Full)?
                    .with_unsafe_unsandboxed_witnesses(allow_unsandboxed);
                let actor = daily::signer(&ws).ok().map(|kp| kp.actor_id);
                let report = ws.with_snapshot(|ws| {
                    dry_check_human_lens(lens_dir, ws, actor.as_deref(), run_against_frontier)
                })?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                    if !report.ok {
                        std::process::exit(1);
                    }
                    return Ok(());
                }
                for witness in &report.verification.witness_results {
                    println!(
                        "{} {}",
                        if witness.passed { "PASS" } else { "FAIL" },
                        witness.witness_id
                    );
                }
                if !report.ok {
                    let mut errors = report.verification.type_errors.clone();
                    errors.extend(
                        report
                            .verification
                            .witness_results
                            .iter()
                            .filter(|w| !w.passed)
                            .filter_map(|w| w.error.clone()),
                    );
                    let conflicts = report.format_conflicts_human();
                    if !conflicts.is_empty() {
                        errors.push(conflicts);
                    }
                    return Err(errors.join("\n"));
                }
            } else {
                if against_frontier {
                    return Err(
                        "No .ket workspace found for --against-frontier. Pass --src <workspace> or run inside a ket workspace."
                            .into(),
                    );
                }
                let registry = create_default_language_registry();
                let project = registry.ingest_polyglot_repo(&dir)?;
                let policy = SandboxPolicy::default()
                    .with_unsafe_allow_unsandboxed(allow_unsandboxed);
                let result =
                    registry.verify_polyglot_graph_with_sandbox(&project.graph, &[], &policy)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": result.ok,
                            "dryRun": true,
                            "checkedAgainstFrontier": false,
                            "verification": result,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    if !result.ok {
                        std::process::exit(1);
                    }
                    return Ok(());
                }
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
            }
            println!("Checked {}", dir.display());
        }
        Commands::Daily(command) => return daily::run(*command),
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
        Commands::GitExport {
            src_dir,
            git_dir,
            body_only_policy,
            max_blob_bytes,
            oversized_blob_mode,
        } => {
            let ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let mut policy = ws.git_export_policy.clone();
            if let Some(ref raw) = body_only_policy {
                policy.body_only_policy = ket_core::BodyOnlyExportPolicy::parse_policy(raw)?;
            }
            if let Some(bytes) = max_blob_bytes {
                policy.blob_policy.max_blob_bytes = bytes;
            }
            if let Some(ref raw) = oversized_blob_mode {
                policy.blob_policy.oversized_mode = ket_core::OversizedBlobMode::parse_mode(raw)?;
            }
            let options = GitExportOptions::from_policy(policy);
            let (sha, files, ok) = export_frontier_to_git_with_options(&ws, &git_dir, &options)?;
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
        Commands::Release { action } => return release::run(*action),
        Commands::Provenance { action } => return provenance::run(*action),
        Commands::Secret { action } => return secret::run(*action),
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
                    ws.add_proposal_webhook_with_secret(u, s);
                } else {
                    ws.add_proposal_webhook(u);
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
            )?;
            println!(
                "ket Rust daemon listening at {} (MCP /mcp, POST /rpc, GET /, GET /api/snapshot, GET /events)",
                daemon.addr
            );
            stopped.recv().map_err(|e| e.to_string())?;
            drop(daemon);
        }
    }
    Ok(())
}
