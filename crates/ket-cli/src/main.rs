mod access;
mod agent_proxy;
mod bridge;
mod daily;

use clap::{Parser, Subcommand};
use ket_core::{
    apply_patch_set, CausalPatch, Contract, Edge, EdgeKind, GraphOp, NodeKind, SemanticGraph,
    SemanticNode, Witness,
};
use ket_crypto::{
    verify_lms_release_attestation, LmsReleaseAttestation, LmsReleaseKeyPair, LmsReleasePublicKey,
};
use ket_daemon::server::DaemonClient;
use ket_daemon::workspace::land_human_lens_with_daemon;
use ket_daemon::{
    export_frontier_to_git, init_ket_workspace, open_human_lens, serve_stdio,
    sync_human_lens, write_atomic, KetHttpDaemon, KetWorkspaceServer, McpProfile,
};
use ket_lang::create_default_language_registry;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
    /// Report saved lens edits and incoming Frontiers until interrupted
    Watch(watch::Watch),
    /// Initialize durable .ket/ workspace config & local ML-DSA-87 human keypair
    Init {
        #[arg(default_value = ".")]
        src_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long, default_value = "human-local")]
        actor: String,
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
        #[arg(short = 'm', long, default_value = "Human IDE edit")]
        message: String,
        #[arg(long)]
        actor: Option<String>,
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
    /// Typecheck the projected project, including its installed dependencies
    Check { dir: PathBuf },
    /// Export unified `SemanticGraph` to disk
    Export { src_dir: PathBuf, out_dir: PathBuf },
    /// Export verified Frontier to a Git commit
    GitExport { src_dir: PathBuf, git_dir: PathBuf },
    /// Print dogfood telemetry summary
    Metrics { store_dir: PathBuf },
    /// Run Track B systems scaling ladder benchmark (1k -> 10k -> 50k -> 100k semantic nodes)
    Bench {
        #[arg(long, default_value_t = 100_000)]
        max_nodes: usize,
    },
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
    match cli.command {
        Commands::Access(command) => access::run(command)?,
        Commands::Bridge(command) => bridge::run(command)?,
        Commands::Watch(options) => return options.run(),
        Commands::AgentProxy(options) => return options.run(),
        Commands::Init {
            src_dir,
            store,
            actor,
        } => {
            let store_root = store.as_ref().unwrap_or(&src_dir);
            if store_root.join(".ket/config.json").exists() {
                return Err(
                    "Workspace already initialized. Refusing to replace keys or policies".into(),
                );
            }
            let (cfg, key, _kp) = init_ket_workspace(store_root, &actor)?;
            if store.is_none() {
                let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
                ws.with_snapshot(daily::initialize)?;
            }
            println!("Initialized ket workspace in {}", store_root.display());
            println!("  config:  {}", cfg.display());
            println!("  keypair: {} (ML-DSA-87 local private key)", key.display());
            println!("  actorId: {actor}");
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
        } => {
            let work_dir = daily::work_dir(work_dir.or_else(|| src.clone()))?;
            let src_dir = src.unwrap_or_else(|| work_dir.clone());
            let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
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
        Commands::Check { dir } => {
            let registry = create_default_language_registry();
            let project = registry.ingest_polyglot_repo(&dir)?;
            let result = registry.verify_polyglot_graph(&project.graph, &[])?;
            if !result.ok {
                return Err(result.type_errors.join("\n"));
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
        Commands::Bench { max_nodes } => {
            run_scale_benchmark(max_nodes);
        }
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
        Commands::Serve { src_dir, profile } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, None, parse_profile(&profile))?;
            serve_stdio(&mut ws)?;
        }
        Commands::ServeHttp {
            src_dir,
            store,
            port,
            profile,
            webhook_url,
        } => {
            let mut ws = KetWorkspaceServer::new(&src_dir, store, parse_profile(&profile))?;
            if let Some(u) = webhook_url {
                ws.add_deploy_webhook(u);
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
                std::env::var("KET_WEBHOOK_SECRET").ok(),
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

fn run_scale_benchmark(max_nodes: usize) {
    let mut tiers = vec![1_000usize, 10_000usize];
    if max_nodes >= 50_000 {
        tiers.push(50_000);
    }
    if max_nodes > 50_000 {
        tiers.push(max_nodes);
    }
    println!(
        "{:<10} {:>10} {:>12} {:>12} {:>12} {:>12}",
        "Nodes", "Build(ms)", "Clone(us)", "Apply(us)", "Diff(us)", "Cone(us)"
    );
    for count in tiers {
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let module = format!("mod_{}", i / 50);
            let mut edges = Vec::new();
            if i > 0 && i % 50 != 0 {
                edges.push(Edge {
                    to: format!("fn_{}", i - 1),
                    kind: EdgeKind::Calls,
                });
            }
            nodes.push(SemanticNode {
                id: format!("fn_{i}"),
                module,
                kind: NodeKind::Function,
                name: format!("func_{i}"),
                language: "ts".to_string(),
                file_path: None,
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("export function func_{i}()"),
                    behavior_tags: vec![],
                },
                body: "export function @{self}(x: number) { return x + 1; }".to_string(),
                edges,
                external_imports: vec![],
            });
        }
        let t_build = Instant::now();
        let graph = SemanticGraph::new(nodes);
        let build_ms = t_build.elapsed().as_millis();

        let target_id = format!("fn_{}", count / 2);
        let t_clone = Instant::now();
        let cloned = graph.clone();
        let clone_us = t_clone.elapsed().as_micros();
        assert_eq!(cloned.merkle_root_hex(), graph.merkle_root_hex());

        let t_apply = Instant::now();
        let res = apply_patch_set(
            &graph,
            &[
                CausalPatch {
                    id: "p_b1".to_string(),
                    author: "bench-a".to_string(),
                    intent: "rename".to_string(),
                    goal_id: None,
                    base_frontier: "F0".to_string(),
                    parents: vec![],
                    assumes: vec![],
                    mutates: vec![GraphOp::RenameSymbol {
                        node_id: target_id.clone(),
                        new_name: "bench_renamed".to_string(),
                    }],
                    witnesses: vec![],
                    principal: None,
                    signature: None,
                    read_deps: vec![],
                    removed_witnesses: vec![],
                    human_co_signed: false,
                },
                CausalPatch {
                    id: "p_b2".to_string(),
                    author: "bench-b".to_string(),
                    intent: "mutate".to_string(),
                    goal_id: None,
                    base_frontier: "F0".to_string(),
                    parents: vec![],
                    assumes: vec![],
                    mutates: vec![GraphOp::MutateBody {
                        node_id: target_id,
                        new_body: "export function @{self}(x: number) { return x + 2; }"
                            .to_string(),
                        new_edges: vec![],
                    }],
                    witnesses: vec![],
                    principal: None,
                    signature: None,
                    read_deps: vec![],
                    removed_witnesses: vec![],
                    human_co_signed: false,
                },
            ],
        );
        let apply_us = t_apply.elapsed().as_micros();

        let t_diff = Instant::now();
        let changed = graph.diff_node_ids(&res.graph);
        let diff_us = t_diff.elapsed().as_micros();

        let witnesses: Vec<Witness> = (0..(count / 50))
            .map(|m| Witness {
                id: format!("w_{m}"),
                description: format!("w_{m}"),
                code: "true".to_string(),
                target_nodes: vec![format!("fn_{}", m * 50)],
            })
            .collect();
        let t_witness = Instant::now();
        let selected = res.graph.select_affected_witnesses(&changed, &witnesses);
        let witness_us = t_witness.elapsed().as_micros();
        assert_eq!(selected.len(), 1);

        println!(
            "{count:<10} {build_ms:>10} {clone_us:>12} {apply_us:>12} {diff_us:>12} {witness_us:>12}"
        );
    }
}
