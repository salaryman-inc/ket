mod access;
mod agent_proxy;
mod bench;
mod bridge;
mod cli_contract;
mod daemon;
mod daily;
mod lease;
mod lens;
mod maintenance;
mod migration;
mod onboarding;
mod plugin;
mod private_lens;
mod provenance;
mod release;
mod remote_signer;
mod remotes;
mod runner;
mod secret;
mod server;
mod witness;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use cli_contract::{CliError, ErrorCode, OutputMode};
use ket_daemon::server::{
    DaemonClient, DaemonRemoteAuth, DaemonRemoteSyncRequest, DaemonSyncWorktreeRequest,
    DaemonWorkspaceContext,
};
use ket_daemon::workspace::{dry_check_human_lens, land_human_lens_with_options, LensLandOptions};
use ket_daemon::{
    enrich_causal_conflicts_from_symbols, export_frontier_to_git_with_options,
    init_ket_workspace_with_options, open_human_lens, register_lens, serve_stdio, sync_human_lens,
    verify_and_sign_clean_resolution, DaemonCleanResolutionRequest, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandReconcileRequest, GitExportOptions, InitKeyMode,
    KetHttpDaemon, KetWorkspaceServer, LensLandReport, LensLandStatus, LensPatchOutcome,
    LensRegistryEntry, LocalLensManifest, McpProfile, SuperpositionDetail, TracksConfig,
    VerificationFailureDetail,
};
use ket_lang::{create_default_language_registry, unsafe_unsandboxed_env_enabled, SandboxPolicy};
use serde_json::json;
use std::path::{Path, PathBuf};

mod watch;

#[derive(clap::Args)]
struct InitArgs {
    #[arg(long)]
    auto_install_plugins: bool,
    /// Allow interactive prompts when a TTY is attached (never waits on pipes or closed stdin)
    #[arg(long)]
    interactive: bool,
    #[arg(long)]
    offline: bool,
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
    /// Comma-separated declarative track topology (e.g. `main` or `dev,staging,prod`)
    #[arg(long, value_delimiter = ',')]
    tracks: Option<Vec<String>>,
}

#[derive(Parser)]
#[command(
    name = "ket",
    help_template = grouped_help(),
    version = env!("CARGO_PKG_VERSION"),
    about = "ket — Semantic Version Control & Agentic Frontier Engine"
)]
struct Cli {
    /// Suppress non-essential human summaries and next-step hints
    #[arg(short = 'q', long, global = true, conflicts_with_all = ["json", "jsonl"])]
    quiet: bool,
    /// Emit structured JSON output to stdout (and JSON error envelopes to stderr)
    #[arg(long, global = true, conflicts_with_all = ["quiet", "jsonl"])]
    json: bool,
    /// Stream newline-delimited JSON records on streaming commands (watch, log, daemon logs, doctor, lens list)
    #[arg(long, global = true, conflicts_with_all = ["quiet", "json"])]
    jsonl: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum DepsCommand {
    /// Compare installed environments with the Frontier and working copy
    Status,
    /// Install working copy dependencies, or the committed Frontier with --frontier
    Sync {
        #[arg(long)]
        frontier: bool,
    },
}

#[derive(clap::Args)]
struct DepsArgs {
    #[command(subcommand)]
    command: DepsCommand,
    #[arg(long, global = true)]
    src: Option<PathBuf>,
    #[arg(long, global = true)]
    store: Option<PathBuf>,
}

#[derive(clap::Args)]
struct SuperpositionPolicyArgs {
    /// JSON file containing the complete superposition policy
    file: PathBuf,
    #[arg(long, default_value = ".")]
    src: PathBuf,
    #[arg(long)]
    store: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CorrelationArgs {
    /// Story goal identifier
    #[arg(long, alias = "goal-id")]
    goal: Option<String>,
    /// Principal session identifier
    #[arg(long, alias = "session-id")]
    session: Option<String>,
    /// Public signed correlation tag (repeatable)
    #[arg(long, value_name = "KEY=VALUE")]
    meta: Vec<String>,
}

impl CorrelationArgs {
    fn parse(&self) -> Result<ket_core::PatchCorrelation, String> {
        let mut metadata = std::collections::BTreeMap::new();
        for item in &self.meta {
            let (key, value) = item.split_once('=').ok_or("--meta requires KEY=VALUE")?;
            if metadata.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err("duplicate --meta key".into());
            }
        }
        ket_core::validate_metadata(&metadata)?;
        Ok(ket_core::PatchCorrelation {
            goal_id: self.goal.clone(),
            session_id: self.session.clone(),
            metadata,
        })
    }
}

#[derive(clap::Args)]
struct LandArgs {
    work_dir: Option<PathBuf>,
    #[arg(long)]
    src: Option<PathBuf>,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(short = 'm', long, default_value = "Local lens edit")]
    message: String,
    #[arg(long)]
    actor: Option<String>,
    #[command(flatten)]
    correlation: CorrelationArgs,
    /// Optional explicit ML-DSA-87 private key file (overrides lens manifest keyFile)
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Optional explicit short-lived certificate file (overrides lens manifest certFile)
    #[arg(long)]
    cert_file: Option<PathBuf>,
    /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
}

#[derive(clap::Args)]
struct SyncArgs {
    /// Workspace source directory, or an HTTP(S) `ket-server` remote URL
    src_dir: Option<PathBuf>,
    work_dir: Option<PathBuf>,
    #[arg(long)]
    store: Option<PathBuf>,
    /// Named remote, directory, or hosted repository URL (defaults to origin for bare sync)
    #[arg(long)]
    remote: Option<String>,
    /// Only update the local lens, even when origin is configured
    #[arg(long, conflicts_with = "remote")]
    local: bool,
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
}

#[derive(clap::Args)]
struct CheckArgs {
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
    /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
}

#[derive(clap::Args)]
struct GitExportArgs {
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
}

#[derive(clap::Args)]
struct SignArgs {
    #[arg(long)]
    payload_b64: String,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    store: Option<PathBuf>,
}

#[derive(clap::Args)]
struct OpenArgs {
    src_dir: PathBuf,
    work_dir: PathBuf,
    #[arg(long)]
    store: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ServeArgs {
    src_dir: PathBuf,
    #[arg(long, default_value = "full")]
    profile: String,
    /// Optional total evictable workspace cache byte budget (e.g. `16MiB` or `4194304`)
    #[arg(long)]
    cache_budget_bytes: Option<String>,
    /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
}

#[derive(clap::Args)]
struct DeriveArgs {
    sidecar: String,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect dependencies offline in a directory or local Git commit (JSON)
    Scan {
        #[arg(default_value = ".")]
        directory: PathBuf,
        /// Resolve a local commit or tree without checking it out
        #[arg(long)]
        rev: Option<String>,
    },
    /// Manage signed language, resource and storage packages
    Plugin(Box<plugin::Args>),
    /// Reproduce a pinned binary output and update its .ket-derived lock
    Derive(Box<DeriveArgs>),
    /// Replace the workspace superposition policy and update the config trust anchor
    SuperpositionPolicy(Box<SuperpositionPolicyArgs>),
    /// Inspect or refresh local dependency environments
    Deps(Box<DepsArgs>),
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
    /// Report saved lens edits and incoming Frontiers standalone (or via active daemon SSE)
    ///
    /// Runs standalone by default without starting a daemon. Continuous watch
    /// polls local changes and attaches to SSE automatically when a daemon is
    /// active; `--once` performs a single standalone snapshot and exits.
    Watch(Box<watch::Watch>),
    /// Spawn, inspect, and close self-contained agent lens workspaces
    Lens(Box<lens::LensCommand>),
    /// Collaborate on a client-encrypted hosted proposal
    PrivateLens(Box<private_lens::Args>),
    /// Sign in with an OIDC device code or workload token
    Login(Box<onboarding::Login>),
    /// Display the current login and certificate scope
    Whoami { server: Option<String> },
    /// Remove cached session credentials
    Logout { server: String },
    /// Verify and project an existing Ket repository
    Clone(Box<onboarding::CloneArgs>),
    /// Initialize durable .ket/ workspace config & local ML-DSA-87 signing keypair
    Init(Box<InitArgs>),
    /// Open a local IDE Lens workspace from the active Frontier
    Open(Box<OpenArgs>),
    /// Land local IDE edits back into the Semantic Frontier
    Land(Box<LandArgs>),
    /// Sync local IDE Lens with latest Frontier, or pull -> algebraically reconcile -> push with a Ket remote
    Sync(Box<SyncArgs>),
    /// Auto-detect languages (TS/TSX/Rust/Svelte/Python) and ingest into a `SemanticGraph`
    Ingest { dir: PathBuf },
    #[command(hide = true)]
    ProbeWorker { source: PathBuf, store: PathBuf },
    /// Typecheck the projected project and dry-solve local lens edits against the live Frontier
    Check(Box<CheckArgs>),
    /// Export unified `SemanticGraph` to disk
    Export { src_dir: PathBuf, out_dir: PathBuf },
    /// Export verified public-surface Frontier to a Git commit
    GitExport(Box<GitExportArgs>),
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
    /// Run an isolated ket.verifier/v1 worker
    Runner(Box<runner::Runner>),
    /// Manage hosted `ket-server` orgs, repos, actors, policies, tokens, and release trust roots
    Server(Box<server::ServerCommand>),
    /// Run JSON-RPC 2.0 MCP server over stdio
    Serve(Box<ServeArgs>),
    /// Connect a stdio MCP host to a loopback daemon and sign edits locally
    AgentProxy(Box<agent_proxy::Options>),
    /// Sign a base64-encoded canonical payload locally with an ML-DSA-87 private key
    Sign(Box<SignArgs>),
    /// Start, stop, or inspect the optional shared local workspace daemon
    ///
    /// Ordinary CLI commands run standalone by default without starting a
    /// daemon, and automatically respect an active daemon when one is already
    /// running. Start a daemon explicitly for shared HTTP/MCP access, origin
    /// `/events` advisories, or the local Web Review UI.
    Daemon(Box<daemon::Options>),
    /// Configure named repository URLs and filesystem remotes
    Remote(Box<remotes::Options>),
    /// List, acquire or release an advisory asset lease
    Lease(Box<lease::Options>),
    #[command(flatten)]
    Daily(Box<daily::Command>),
}

fn grouped_help() -> &'static str {
    static TEMPLATE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEMPLATE.get_or_init(|| {
        use std::fmt::Write;
        let mut groups = [String::new(), String::new(), String::new()];
        let commands = Commands::augment_subcommands(clap::Command::new("ket"));
        for cmd in commands.get_subcommands().filter(|c| !c.is_hide_set()) {
            let name = cmd.get_name();
            let group = match name {
                "clone" | "init" | "status" | "diff" | "check" | "land" | "sync" | "resolve"
                | "goal" | "proposal" | "promote" | "log" | "show" | "revert" | "checkout"
                | "track" | "integrate" | "push" | "pull" => 0,
                "daemon" | "lens" | "watch" | "agent-proxy" | "runner" | "serve" | "open" => 1,
                _ => 2,
            };
            let about = cmd
                .get_about()
                .map_or_else(String::new, ToString::to_string);
            writeln!(groups[group], "  {name:14}  {about}").unwrap();
        }
        let [daily, agents, admin] = groups;
        format!(
            "{{about}}\n\n{{usage-heading}} {{usage}}\n\nDaily Workflow:\n{daily}\n\
             Agents, Lenses & Daemon:\n{agents}\n\
             Environments, Security & Admin:\n{admin}\nOptions:\n{{options}}"
        )
    })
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

fn parse_cli() -> Result<Cli, Option<CliError>> {
    let argv_mode = cli_contract::detect_output_mode_from_argv();
    cli_contract::set_output_mode(argv_mode);
    let color = if cli_contract::stderr_decorations_enabled() {
        clap::ColorChoice::Auto
    } else {
        clap::ColorChoice::Never
    };
    let cmd = Cli::command().color(color);
    let matches = match cmd.try_get_matches() {
        Ok(m) => m,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return Err(None);
            }
            return Err(Some(cli_contract::from_clap_error(&err)));
        }
    };
    match Cli::from_arg_matches(&matches) {
        Ok(cli) => Ok(cli),
        Err(err) => Err(Some(cli_contract::from_clap_error(&err))),
    }
}

fn supports_jsonl(command: &Commands) -> bool {
    match command {
        Commands::Watch(_) => true,
        Commands::Daily(daily) => matches!(**daily, daily::Command::Log),
        Commands::Daemon(opts) => opts.is_logs(),
        Commands::Maintenance(maint) => matches!(**maint, maintenance::Commands::Doctor { .. }),
        Commands::Lens(lens) => lens.is_list(),
        _ => false,
    }
}

fn command_label(command: &Commands) -> &'static str {
    match command {
        Commands::Scan { .. } => "scan",
        Commands::Plugin(_) => "plugin",
        Commands::Derive(_) => "derive",
        Commands::SuperpositionPolicy(_) => "superposition-policy",
        Commands::Deps(_) => "deps",
        Commands::Bridge(_) => "bridge",
        Commands::Access(_) => "access",
        Commands::Maintenance(_) => "maintenance",
        Commands::Migration(_) => "migration",
        Commands::Witness(_) => "witness",
        Commands::Watch(_) => "watch",
        Commands::Lens(_) => "lens",
        Commands::PrivateLens(_) => "private-lens",
        Commands::Login(_) => "login",
        Commands::Whoami { .. } => "whoami",
        Commands::Logout { .. } => "logout",
        Commands::Clone(_) => "clone",
        Commands::Init(_) => "init",
        Commands::Open(_) => "open",
        Commands::Land(_) => "land",
        Commands::Sync(_) => "sync",
        Commands::Ingest { .. } => "ingest",
        Commands::ProbeWorker { .. } => "probe-worker",
        Commands::Check(_) => "check",
        Commands::Export { .. } => "export",
        Commands::GitExport(_) => "git-export",
        Commands::Metrics { .. } => "metrics",
        Commands::Bench(_) => "bench",
        Commands::Release { .. } => "release",
        Commands::Provenance { .. } => "provenance",
        Commands::Secret { .. } => "secret",
        Commands::Runner(_) => "runner",
        Commands::Server(_) => "server",
        Commands::Serve(_) => "serve",
        Commands::AgentProxy(_) => "agent-proxy",
        Commands::Sign(_) => "sign",
        Commands::Daemon(_) => "daemon",
        Commands::Remote(_) => "remote",
        Commands::Lease(_) => "lease",
        Commands::Daily(daily) => match **daily {
            daily::Command::Goal { .. } => "goal",
            daily::Command::Status => "status",
            daily::Command::Diff(_) => "diff",
            daily::Command::Inventory { .. } => "inventory",
            daily::Command::Log => "log",
            daily::Command::Show { .. } => "show",
            daily::Command::Resolve(_) => "resolve",
            daily::Command::Revert { .. } => "revert",
            daily::Command::Checkout(_) => "checkout",
            daily::Command::Track { .. } => "track",
            daily::Command::Integrate(_) => "integrate",
            daily::Command::Proposal { .. } => "proposal",
            daily::Command::Security(_) => "security",
            daily::Command::Excise(_) => "excise",
        },
    }
}

fn main() {
    let result = std::thread::Builder::new()
        .name("ket-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| match parse_cli() {
            Ok(cli) => {
                let mode = if cli.jsonl {
                    OutputMode::Jsonl
                } else if cli.json {
                    OutputMode::Json
                } else if cli.quiet {
                    OutputMode::Quiet
                } else {
                    OutputMode::Human
                };
                cli_contract::set_output_mode(mode);
                if mode == OutputMode::Jsonl && !supports_jsonl(&cli.command) {
                    return Err(Some(cli_contract::unsupported_jsonl(command_label(
                        &cli.command,
                    ))));
                }
                run(cli).map_err(|err| Some(CliError::from_message(err)))
            }
            Err(err) => Err(err),
        })
        .map_err(|e| {
            Some(CliError::new(
                ErrorCode::General,
                format!("Failed to spawn CLI execution thread: {e}"),
            ))
        })
        .and_then(|handle| {
            handle.join().unwrap_or_else(|_| {
                Err(Some(CliError::new(
                    ErrorCode::General,
                    "CLI execution thread panicked",
                )))
            })
        });
    match result {
        Ok(()) => {}
        Err(None) => std::process::exit(cli_contract::ExitCategory::Success.exit_code()),
        Err(Some(cli_err)) => {
            cli_err.emit_stderr();
            std::process::exit(cli_err.exit_code());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn land_via_active_daemon(
    client: &DaemonClient,
    effective_work_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    message: &str,
    actor: Option<String>,
    correlation: ket_core::PatchCorrelation,
    key_file: Option<&Path>,
    cert_file: Option<&Path>,
    unsafe_unsandboxed_witnesses: bool,
) -> Result<LensLandReport, String> {
    let ctx = client.workspace_context()?;
    if unsafe_unsandboxed_witnesses && !ctx.unsafe_unsandboxed_witnesses {
        return Err(
            "Active workspace daemon enforces sandboxed witnesses; stop the daemon or restart it with `ket daemon start --unsafe-unsandboxed-witnesses` instead of bypassing sandbox policy."
                .into(),
        );
    }
    let _submission = {
        let file = std::fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(ctx.store_root.join(".ket/daemon.land.lock"))
            .map_err(|e| format!("Open daemon submission lock: {e}"))?;
        file.lock()
            .map_err(|e| format!("Serialize daemon submissions: {e}"))?;
        file
    };
    let (signer_key, cert, key_overridden) = daily::resolve_lens_credentials_from_context(
        &ctx,
        Some(effective_work_dir),
        manifest,
        key_file,
        cert_file,
    )?;
    let effective_actor = if let Some(id) = actor {
        id
    } else if key_overridden {
        signer_key.actor_id.clone()
    } else {
        manifest
            .and_then(|m| m.actor_id.clone())
            .unwrap_or_else(|| signer_key.actor_id.clone())
    };
    if signer_key.actor_id != effective_actor {
        return Err(format!(
            "Signing key belongs to '{}', not '{effective_actor}'",
            signer_key.actor_id
        ));
    }
    if signer_key.private_key_b64.is_none() {
        return Err(format!(
            "Signing key for '{effective_actor}' does not contain a private key"
        ));
    }

    let prepared = client.prepare_lens_land(&DaemonLandPrepareRequest {
        work_dir: effective_work_dir.to_path_buf(),
        actor_id: effective_actor.clone(),
        intent: message.to_owned(),
        correlation,
    })?;

    let mut accepted = prepared.accepted;
    let mut submitted = prepared.submitted;
    let mut landed = Vec::new();
    let mut landed_nodes = std::collections::BTreeSet::new();
    let mut outcomes = Vec::new();
    let mut superpositions_by_node: std::collections::BTreeMap<String, SuperpositionDetail> =
        std::collections::BTreeMap::new();
    let mut causal_conflicts = Vec::new();
    let mut structural_conflicts = Vec::new();
    let mut verification_failures = Vec::new();
    let mut unresolved_status: Option<LensLandStatus> = None;
    let mut frontier = prepared.live_frontier;

    for (idx, batch) in prepared.batches.into_iter().enumerate() {
        let mut patch = match (idx, batch.unsigned_patch) {
            (0, Some(p)) => p,
            _ => client.build_next_lens_patch(&DaemonLandPatchRequest {
                actor_id: effective_actor.clone(),
                intent: message.to_owned(),
                correlation: prepared.correlation.clone(),
                base_frontier: batch.base_frontier.clone(),
                assumes: batch.assumes.clone(),
                ops: batch.ops.clone(),
                read_deps: batch.read_deps.clone(),
            })?,
        };
        if patch.author != effective_actor
            || patch.intent != message
            || patch.correlation() != prepared.correlation
            || patch.mutates != batch.ops
            || patch.assumes != batch.assumes
            || patch.read_deps != batch.read_deps
            || patch.authorization.as_ref().is_none_or(|auth| {
                auth.workspace_id != ctx.workspace_id || auth.solve_mode != "immediate"
            })
        {
            return Err("Prepared lens patch failed local verification before signing".into());
        }
        ket_crypto::sign_patch(&mut patch, &signer_key)?;

        match client.land_with_cert(&patch, cert.as_ref()) {
            Ok(mut outcome) => {
                if matches!(outcome, LensPatchOutcome::Superposition { .. }) {
                    let clean_resp =
                        client.prepare_clean_resolution(&DaemonCleanResolutionRequest {
                            outcome,
                            actor_id: effective_actor.clone(),
                            correlation: prepared.correlation.clone(),
                            cert: cert.clone(),
                        })?;
                    outcome = clean_resp.outcome;
                    if let Some(candidate) = clean_resp.candidate {
                        if let Some((signed_req, resolved_patch_id)) =
                            verify_and_sign_clean_resolution(&candidate, &signer_key)?
                        {
                            let resolve_result = client.call_tool("ket_resolve", &signed_req)?;
                            if resolve_result["ok"] == true {
                                if let Some(path) = candidate.merged_path {
                                    if let Some(hash) = submitted.remove(&path) {
                                        accepted.insert(path, hash);
                                    }
                                }
                                if let LensPatchOutcome::Superposition { patch_id, .. } = &outcome {
                                    landed.push(patch_id.clone());
                                }
                                let next_frontier = resolve_result["frontier"]
                                    .as_str()
                                    .map_or_else(|| frontier.clone(), str::to_owned);
                                frontier.clone_from(&next_frontier);
                                outcome = LensPatchOutcome::Landed {
                                    patch_id: resolved_patch_id,
                                    frontier: next_frontier,
                                };
                            }
                        }
                    }
                }
                if let LensPatchOutcome::CausalConflict {
                    causal_conflicts: ref mut cc,
                    ..
                } = outcome
                {
                    enrich_causal_conflicts_from_symbols(
                        cc,
                        &batch.read_dep_only_nodes,
                        &batch.static_assumed_nodes,
                        &batch.base_symbols,
                    );
                }
                match &outcome {
                    LensPatchOutcome::NoOp { frontier: f } => {
                        frontier.clone_from(f);
                    }
                    LensPatchOutcome::Landed {
                        patch_id,
                        frontier: f,
                    } => {
                        frontier.clone_from(f);
                        landed.push(patch_id.clone());
                        landed_nodes.extend(batch.batch_node_ids);
                    }
                    LensPatchOutcome::Superposition {
                        superpositions,
                        frontier: f,
                        ..
                    } => {
                        frontier.clone_from(f);
                        unresolved_status.get_or_insert(LensLandStatus::Superposition);
                        for sup in superpositions {
                            superpositions_by_node.insert(sup.node_id.clone(), sup.clone());
                        }
                    }
                    LensPatchOutcome::CausalConflict {
                        causal_conflicts: cc,
                        frontier: f,
                        ..
                    } => {
                        frontier.clone_from(f);
                        unresolved_status.get_or_insert(LensLandStatus::CausalConflict);
                        causal_conflicts.extend(cc.iter().cloned());
                    }
                    LensPatchOutcome::StructuralConflict {
                        structural_conflicts: sc,
                        frontier: f,
                        ..
                    } => {
                        frontier.clone_from(f);
                        unresolved_status.get_or_insert(LensLandStatus::StructuralConflict);
                        structural_conflicts.extend(sc.iter().cloned());
                    }
                    LensPatchOutcome::VerificationFailed {
                        type_errors,
                        witness_results,
                        detail,
                        frontier: f,
                        ..
                    } => {
                        frontier.clone_from(f);
                        unresolved_status.get_or_insert_with(|| {
                            if type_errors.iter().any(|e| e.contains("ket deps sync")) {
                                LensLandStatus::DepsChanged
                            } else {
                                LensLandStatus::VerificationFailed
                            }
                        });
                        verification_failures.push(VerificationFailureDetail {
                            type_errors: type_errors.clone(),
                            witness_results: witness_results.clone(),
                            detail: detail.clone(),
                        });
                    }
                }
                outcomes.push(outcome);
            }
            Err(err) => {
                if !landed.is_empty() {
                    let _ = client.reconcile_lens_land(&DaemonLandReconcileRequest {
                        work_dir: effective_work_dir.to_path_buf(),
                        processed: prepared.processed,
                        accepted: std::collections::BTreeMap::new(),
                        landed_nodes,
                        clear_reads: false,
                    });
                }
                return Err(err);
            }
        }
    }

    let ok = unresolved_status.is_none();
    if ok {
        if !landed.is_empty() || !prepared.current || prepared.has_preserved_bases {
            let rec = client.reconcile_lens_land(&DaemonLandReconcileRequest {
                work_dir: effective_work_dir.to_path_buf(),
                processed: prepared.processed.clone(),
                accepted,
                landed_nodes,
                clear_reads: !landed.is_empty(),
            })?;
            frontier = rec.frontier;
        }
    } else if !landed.is_empty() {
        let rec = client.reconcile_lens_land(&DaemonLandReconcileRequest {
            work_dir: effective_work_dir.to_path_buf(),
            processed: prepared.processed.clone(),
            accepted: std::collections::BTreeMap::new(),
            landed_nodes,
            clear_reads: false,
        })?;
        frontier = rec.frontier;
    }

    Ok(LensLandReport {
        correlation: prepared.correlation,
        ok,
        status: unresolved_status.unwrap_or(LensLandStatus::Landed),
        partial: !ok && !landed.is_empty(),
        frontier,
        landed_patches: landed,
        files: prepared.processed,
        outcomes,
        superpositions: superpositions_by_node.into_values().collect(),
        causal_conflicts,
        structural_conflicts,
        verification_failures,
    })
}

fn prepare_warm_remote_sync_credentials(
    ctx: &DaemonWorkspaceContext,
    resolved_remote: &str,
    raw_auth: Option<ket_daemon::remote::RemoteAuth>,
) -> Result<(Option<DaemonRemoteAuth>, Option<ket_crypto::ActorKeyPair>), String> {
    let Some(raw) = raw_auth else {
        let signer = if std::env::var_os("KET_SIGNING_KEY").is_some() {
            Some(daily::local_signer_from_context(ctx)?)
        } else {
            daily::local_signer_from_context(ctx).ok()
        };
        return Ok((None, signer));
    };
    let daemon_auth = DaemonRemoteAuth {
        bearer_token: raw.bearer_token,
        cert: raw.cert.clone(),
        cert_chain: raw.cert_chain,
    };
    let signer = if let Some(ref cert) = raw.cert {
        if let Some(cert_key) = raw.cert_key {
            if cert_key.private_key_b64.is_none() {
                return Err(
                    "X-Ket-Cert authentication requires the subject's ML-DSA-87 private key for proof-of-possession"
                        .into(),
                );
            }
            cert_key.validate_public()?;
            if cert_key.public_key_b64 != cert.subject_public_key_b64 {
                return Err(
                    "Signing key public key does not match X-Ket-Cert subjectPublicKeyB64".into(),
                );
            }
            Some(cert_key)
        } else if ket_daemon::remote::is_http_remote(resolved_remote) {
            match daily::local_signer_from_context(ctx) {
                Ok(local) if local.public_key_b64 == cert.subject_public_key_b64 => Some(local),
                _ => {
                    return Err(
                        "X-Ket-Cert authentication requires the subject's ML-DSA-87 private key for proof-of-possession"
                            .into(),
                    );
                }
            }
        } else {
            Some(daily::local_signer_from_context(ctx)?)
        }
    } else if std::env::var_os("KET_SIGNING_KEY").is_some() {
        Some(daily::local_signer_from_context(ctx)?)
    } else {
        daily::local_signer_from_context(ctx).ok()
    };
    Ok((Some(daemon_auth), signer))
}

fn run_sync(args: SyncArgs) -> Result<(), String> {
    let SyncArgs {
        src_dir,
        work_dir,
        store,
        remote,
        local,
        auth,
        trusted_keys,
        trusted_cas,
        max_retries,
    } = args;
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
    if local && positional_remote.is_some() {
        return Err("--local cannot be used with a remote".into());
    }
    let mut effective_remote = remote.or_else(|| positional_remote.clone());
    let effective_src = if positional_remote.is_some() {
        None
    } else {
        src_dir
    };
    let bare_sync =
        !local && effective_remote.is_none() && effective_src.is_none() && work_dir.is_none();
    let mut standalone_ws: Option<Box<KetWorkspaceServer>> = None;
    let mut prechecked_client: Option<(PathBuf, Option<DaemonClient>)> = None;
    let mut prechecked_ctx: Option<DaemonWorkspaceContext> = None;
    let mut prechecked_revision: Option<String> = None;

    if bare_sync {
        let (src, st, _, _) = daily::resolve_workspace_context(None, store.clone())?;
        let store_root = st.as_deref().unwrap_or(&src).to_path_buf();
        let client = daemon::active_owner(&store_root)?;
        if let Some(ref c) = client {
            let ctx = c.workspace_context()?;
            if let Some(origin_url) = ctx.remotes.get("origin") {
                effective_remote = Some(origin_url.clone());
            }
            prechecked_revision = Some(ctx.revision.clone());
            prechecked_ctx = Some(ctx);
        } else {
            let ws = KetWorkspaceServer::new(&src, st, McpProfile::Full)?;
            if let Some(configured) = ws.remotes.get("origin") {
                effective_remote = Some(configured.url.clone());
            }
            standalone_ws = Some(Box::new(ws));
        }
        prechecked_client = Some((store_root, client));
    }

    if let Some(remote_target) = effective_remote {
        let (resolved_src, resolved_store, resolved_lens) = if effective_src.is_none() {
            if let Some(lens) = daily::discover_lens_cwd()? {
                let st = store.or(lens.manifest.store_root);
                let src = lens
                    .manifest
                    .source_dir
                    .or_else(|| st.clone())
                    .or_else(|| daily::find_ket_store_root(&lens.lens_root))
                    .ok_or_else(|| {
                        "No .ket workspace bound to this lens. Pass <src_dir>.".to_string()
                    })?;
                (src, st, work_dir.or(Some(lens.lens_root)))
            } else {
                (daily::work_dir(None)?, store, work_dir)
            }
        } else {
            (daily::work_dir(effective_src)?, store, work_dir)
        };
        let store_root = resolved_store.as_deref().unwrap_or(&resolved_src);
        let (client, cached_ctx) = match prechecked_client {
            Some((ref prev_root, client)) if prev_root == store_root => (client, prechecked_ctx),
            _ => (daemon::active_owner(store_root)?, None),
        };
        let stats = if let Some(ref client) = client {
            let (parsed_keys, parsed_cas) =
                bridge::parse_trusted_keys_and_cas(&trusted_keys, &trusted_cas)?;
            let ctx = match cached_ctx {
                Some(ctx) => ctx,
                None => client.workspace_context()?,
            };
            let resolved_remote = if ket_daemon::remote::is_http_remote(&remote_target) {
                remote_target
            } else {
                ctx.remotes
                    .get(&remote_target)
                    .cloned()
                    .unwrap_or(remote_target)
            };
            let raw_auth = auth.resolve_for(&resolved_remote)?;
            let (daemon_auth, client_signer_key) =
                prepare_warm_remote_sync_credentials(&ctx, &resolved_remote, raw_auth)?;
            let (signer_public_key, signer_callback, _callback_guard) =
                if let Some(signer_key) = client_signer_key {
                    let pub_key = signer_key.public_only();
                    let server = remote_signer::RemoteSyncCallbackServer::start(
                        signer_key,
                        daemon_auth.as_ref().and_then(|a| a.cert.as_ref()),
                        &resolved_remote,
                        ctx.workspace_id,
                    )?;
                    let desc = server.descriptor();
                    (Some(pub_key), Some(desc), Some(server))
                } else {
                    (None, None, None)
                };
            let resp = client.remote_sync(&DaemonRemoteSyncRequest {
                remote: resolved_remote,
                max_retries,
                work_dir: resolved_lens,
                trusted_keys: parsed_keys,
                trusted_cas: parsed_cas,
                auth: daemon_auth,
                signer_public_key,
                signer_callback,
            })?;
            resp.stats
        } else {
            let mut ws = match standalone_ws {
                Some(ws) => ws,
                None => Box::new(KetWorkspaceServer::new(
                    &resolved_src,
                    resolved_store,
                    McpProfile::Full,
                )?),
            };
            bridge::load_trusted_keys_and_cas(&mut ws, &trusted_keys, &trusted_cas)?;
            let remote_target = ws
                .remotes
                .get(&remote_target)
                .map_or(remote_target, |configured| configured.url.clone());
            let auth = auth.resolve_for(&remote_target)?;
            let stats = ket_daemon::remote::sync_target(
                &mut ws,
                &remote_target,
                auth.as_ref(),
                max_retries,
            )?;
            if let Some(ref lens_dir) = resolved_lens {
                ws.with_snapshot(|ws| {
                    daily::ensure_lens(ws, lens_dir)?;
                    sync_human_lens(
                        &ws.registry,
                        &ws.repo.graph,
                        lens_dir,
                        &ws.repo.frontier_id(),
                    )
                })?;
            }
            stats
        };
        if cli_contract::is_json() {
            cli_contract::emit_json_value(
                &serde_json::to_value(&stats).map_err(|e| e.to_string())?,
            )?;
        } else if !cli_contract::is_quiet() {
            println!(
                "Synced remote -> {} (pulled={}, pushed={}, rebased={}, superpositions={}, conflicts={})",
                stats.frontier,
                stats.new_entries,
                stats.pushed_entries,
                stats.rebased_patches,
                stats.superpositions,
                stats.conflicts
            );
            if stats.superpositions > 0 || stats.conflicts > 0 {
                println!(
                    "Next: inspect conflicts with `ket status` and `ket diff`, then resolve with `ket resolve <target> --from-lens`."
                );
            }
        }
    } else {
        let (resolved_src, resolved_work, resolved_store) = match (effective_src, work_dir) {
            (None, None) => {
                if let Some(lens) = daily::discover_lens_cwd()? {
                    let st = store.or(lens.manifest.store_root);
                    let src = lens
                        .manifest
                        .source_dir
                        .or_else(|| st.clone())
                        .or_else(|| daily::find_ket_store_root(&lens.lens_root))
                        .ok_or_else(|| {
                            "No .ket workspace bound to this lens. Pass <src_dir> <work_dir>."
                                .to_string()
                        })?;
                    (src, lens.lens_root, st)
                } else {
                    let root = daily::work_dir(None)?;
                    (root.clone(), root, store)
                }
            }
            (Some(single), None) => {
                if daily::is_ket_store_dir(&single) {
                    (single.clone(), single, store)
                } else if let Some(lens) = daily::discover_lens_from(&single)? {
                    let st = store.or(lens.manifest.store_root);
                    let src = lens
                        .manifest
                        .source_dir
                        .or_else(|| st.clone())
                        .or_else(|| daily::find_ket_store_root(&lens.lens_root))
                        .unwrap_or_else(|| single.clone());
                    (src, lens.lens_root, st)
                } else {
                    (single.clone(), single, store)
                }
            }
            (Some(s), Some(w)) => (s, w, store),
            (None, Some(w)) => {
                let root = daily::work_dir(None)?;
                (root, w, store)
            }
        };
        let store_root = resolved_store.as_deref().unwrap_or(&resolved_src);
        let client = match prechecked_client {
            Some((ref prev_root, client)) if prev_root == store_root => client,
            _ => daemon::active_owner(store_root)?,
        };
        let (frontier, updated, preserved) = if let Some(ref client) = client {
            let resp = client.sync_worktree(&DaemonSyncWorktreeRequest {
                work_dir: resolved_work.clone(),
                expected_revision: prechecked_revision,
                only_if_behind: false,
                refresh_conflicts: false,
                ensure_in_place: true,
            })?;
            (resp.frontier, resp.updated, resp.preserved)
        } else {
            let mut ws = match standalone_ws {
                Some(ws) => ws,
                None => Box::new(KetWorkspaceServer::new(
                    &resolved_src,
                    resolved_store,
                    McpProfile::Full,
                )?),
            };
            let (updated, preserved) = ws.with_snapshot(|ws| {
                daily::ensure_lens(ws, &resolved_work)?;
                sync_human_lens(
                    &ws.registry,
                    &ws.repo.graph,
                    &resolved_work,
                    &ws.repo.frontier_id(),
                )
            })?;
            (ws.repo.frontier_id(), updated, preserved)
        };
        if cli_contract::is_json() {
            cli_contract::emit_json_value(&json!({
                "ok": true,
                "mode": "local",
                "workDir": resolved_work,
                "frontier": frontier,
                "updatedCount": updated.len(),
                "preservedLocalCount": preserved.len(),
                "updatedFiles": updated,
                "preservedLocalFiles": preserved,
            }))?;
        } else if !cli_contract::is_quiet() {
            println!(
                "Synced {} -> {} (updated={}, preservedLocal={})",
                resolved_work.display(),
                frontier,
                updated.len(),
                preserved.len()
            );
        }
    }
    Ok(())
}

fn run(cli: Cli) -> Result<(), String> {
    ket_core::startup_profile_mark_epoch();
    if !matches!(
        cli.command,
        Commands::Serve(_)
            | Commands::Daemon(_)
            | Commands::ProbeWorker { .. }
            | Commands::Scan { .. }
    ) {
        ket_daemon::workspace::use_probe_process()?;
    }
    match cli.command {
        Commands::Scan { directory, rev } => {
            let report = ket_daemon::range::inventory::scan::scan(&directory, rev.as_deref());
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            if report.is_fatal() {
                return Err("offline scan failed".into());
            }
        }
        Commands::SuperpositionPolicy(args) => {
            let bytes = std::fs::read(&args.file).map_err(|e| e.to_string())?;
            let policy = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            return KetWorkspaceServer::new(args.src, args.store, McpProfile::Full)?
                .set_superposition_policy(policy);
        }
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
        Commands::PrivateLens(command) => return private_lens::run(*command),
        Commands::Lens(command) => return lens::run(*command),
        Commands::AgentProxy(options) => return options.run(),
        Commands::Sign(args) => {
            use base64::engine::general_purpose::STANDARD as B64;
            use base64::Engine;
            let SignArgs {
                payload_b64,
                key_file,
                store,
            } = *args;
            let bytes = B64
                .decode(payload_b64.trim())
                .map_err(|e| format!("Invalid --payload-b64: {e}"))?;
            let key = if let Some(path) = key_file {
                let raw =
                    std::fs::read(&path).map_err(|e| format!("Read {}: {e}", path.display()))?;
                ket_crypto::schema::decode::<ket_crypto::ActorKeyPair>(&raw)?
            } else {
                let root = daily::work_dir(store)?;
                let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)?;
                daily::signer(&ws)?
            };
            let sig = key.sign_bytes(&bytes)?;
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "actorId": key.actor_id,
                    "algorithm": key.algorithm,
                    "signature": sig,
                }))?;
            } else {
                println!("{sig}");
            }
            return Ok(());
        }
        Commands::Login(args) => return args.run(),
        Commands::Clone(args) => return args.run(),
        Commands::Whoami { server } => return onboarding::whoami(server),
        Commands::Logout { server } => return onboarding::logout(&server),
        Commands::Plugin(args) => return args.run(),
        Commands::Init(args) => {
            let InitArgs {
                auto_install_plugins,
                interactive,
                offline,
                src_dir,
                store,
                actor,
                new_identity,
                recover_key,
                tracks,
            } = *args;
            let store_root = store.as_ref().unwrap_or(&src_dir);
            if store_root.join(".ket/config.json").exists() {
                return Err(CliError::conflict(
                    "Workspace already initialized. Refusing to replace keys or policies",
                )
                .with_next_step("Inspect the existing workspace with `ket status` or `ket doctor`.")
                .into_tagged_string());
            }
            let tracks_cfg = match tracks {
                Some(ref names) => Some(TracksConfig::from_track_names(names, true)?),
                None => None,
            };
            let mode = if let Some(path) = recover_key {
                InitKeyMode::RecoverKey(path)
            } else if new_identity {
                InitKeyMode::NewIdentity
            } else {
                InitKeyMode::Default
            };
            let pins =
                plugin::init(&src_dir, store_root, auto_install_plugins, interactive, offline)?;
            let (cfg, key, kp) = ket_daemon::workspace::init_with_plugins(
                store_root,
                actor.as_deref(),
                None,
                &mode,
                tracks_cfg,
                pins,
            )?;
            if store.is_none() {
                let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
                ws.with_snapshot(daily::initialize)?;
            }
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "storeRoot": store_root,
                    "config": cfg,
                    "keypair": key,
                    "actorId": kp.actor_id,
                    "nextSteps": [
                        "ket status",
                        "ket check",
                    ],
                }))?;
            } else if !cli_contract::is_quiet() {
                println!("Initialized ket workspace in {}", store_root.display());
                println!("  config:  {}", cfg.display());
                println!("  keypair: {} (ML-DSA-87 local private key)", key.display());
                println!("  actorId: {}", kp.actor_id);
                println!("Next: run `ket status` to inspect the workspace or `ket check` to verify.");
            }
        }
        Commands::Open(args) => {
            let OpenArgs {
                src_dir,
                work_dir,
                store,
            } = *args;
            let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
            let manifest = ws.with_snapshot(|ws| {
                let mut manifest = open_human_lens(
                    &ws.registry,
                    &ws.repo.graph,
                    &work_dir,
                    &ws.repo.frontier_id(),
                )?;
                manifest.store_root = Some(
                    ws.store_root
                        .canonicalize()
                        .unwrap_or_else(|_| ws.store_root.clone()),
                );
                manifest.source_dir = Some(
                    ws.source_dir
                        .canonicalize()
                        .unwrap_or_else(|_| ws.source_dir.clone()),
                );
                manifest.save(&work_dir)?;
                Ok(manifest)
            })?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let _ = register_lens(
                &ws.store_root,
                LensRegistryEntry {
                    path: work_dir.clone(),
                    actor_id: None,
                    goal_id: None,
                    cert_id: None,
                    cert_file: None,
                    key_file: None,
                    allowed_modules: Vec::new(),
                    allowed_tracks: Vec::new(),
                    created_at: now,
                },
            );
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "path": work_dir,
                    "files": manifest.file_hashes.len(),
                    "baseFrontier": manifest.base_frontier,
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Opened local Lens at {} ({} files @ {})",
                    work_dir.display(),
                    manifest.file_hashes.len(),
                    manifest.base_frontier
                );
                println!("Next: edit files in {} and run `ket check` or `ket land`.", work_dir.display());
            }
        }
        Commands::Land(args) => {
            let LandArgs {
                work_dir,
                src,
                store,
                message,
                actor,
                correlation,
                key_file,
                cert_file,
                unsafe_unsandboxed_witnesses,
            } = *args;
            let as_json = cli_contract::is_json();
            let land_result = (|| -> Result<ket_daemon::LensLandReport, String> {
                let discovered = match work_dir.as_deref() {
                    Some(dir) => daily::discover_lens_from(dir)?,
                    None => daily::discover_lens_cwd()?,
                };
                let (effective_work_dir, effective_src, effective_store, manifest) =
                    if let Some(lens) = discovered {
                        let resolved_store = store.or_else(|| lens.manifest.store_root.clone());
                        let resolved_src = src
                            .or_else(|| lens.manifest.source_dir.clone())
                            .or_else(|| resolved_store.clone())
                            .or_else(|| daily::find_ket_store_root(&lens.lens_root))
                            .unwrap_or_else(|| lens.lens_root.clone());
                        (
                            lens.lens_root,
                            resolved_src,
                            resolved_store,
                            Some(lens.manifest),
                        )
                    } else {
                        let resolved_work = daily::work_dir(work_dir.or_else(|| src.clone()))?;
                        let resolved_src = src.unwrap_or_else(|| resolved_work.clone());
                        (resolved_work, resolved_src, store, None)
                    };
                let client =
                    daemon::active_owner(effective_store.as_deref().unwrap_or(&effective_src))?;
                let parsed_correlation = correlation.parse()?;
                let report = if let Some(ref client) = client {
                    land_via_active_daemon(
                        client,
                        &effective_work_dir,
                        manifest.as_ref(),
                        &message,
                        actor,
                        parsed_correlation,
                        key_file.as_deref(),
                        cert_file.as_deref(),
                        unsafe_unsandboxed_witnesses,
                    )?
                } else {
                    let mut ws =
                        KetWorkspaceServer::new(&effective_src, effective_store, McpProfile::Full)?
                            .with_unsafe_unsandboxed_witnesses(
                                unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled(),
                            );
                    let (signer_key, cert, key_overridden) = daily::resolve_lens_credentials(
                        &ws,
                        Some(&effective_work_dir),
                        manifest.as_ref(),
                        key_file.as_deref(),
                        cert_file.as_deref(),
                    )?;
                    let effective_actor = if let Some(id) = actor {
                        id
                    } else if key_overridden {
                        signer_key.actor_id.clone()
                    } else {
                        manifest
                            .as_ref()
                            .and_then(|m| m.actor_id.clone())
                            .unwrap_or_else(|| signer_key.actor_id.clone())
                    };
                    daily::prepare_land(&mut ws, &effective_work_dir)?;
                    let options = LensLandOptions {
                        goal_id: parsed_correlation.goal_id,
                        session_id: parsed_correlation.session_id,
                        metadata: parsed_correlation.metadata,
                        signer: Some(signer_key),
                        cert,
                    };
                    land_human_lens_with_options(
                        &effective_work_dir,
                        &mut ws,
                        &effective_actor,
                        &message,
                        None,
                        &options,
                    )?
                };
                if report.ok || !report.landed_patches.is_empty() {
                    daily::after_land(&effective_work_dir, &report.files)?;
                }
                Ok(report)
            })();
            match land_result {
                Ok(report) => {
                    let failure_code = match report.status {
                        LensLandStatus::Landed => None,
                        LensLandStatus::Superposition
                        | LensLandStatus::CausalConflict
                        | LensLandStatus::StructuralConflict => Some(ErrorCode::Conflict),
                        LensLandStatus::VerificationFailed => Some(ErrorCode::VerificationFailed),
                        LensLandStatus::DepsChanged => Some(ErrorCode::MissingDependency),
                    };
                    let next_steps = match report.status {
                        LensLandStatus::Landed => Vec::new(),
                        LensLandStatus::Superposition => vec![
                            "Inspect competing variants with `ket diff` and resolve with `ket resolve <target> --from-lens` or `--take <N>`.".into(),
                        ],
                        LensLandStatus::CausalConflict | LensLandStatus::StructuralConflict => vec![
                            "Run `ket diff` and `ket sync` to inspect and reconcile concurrent changes, then retry `ket land`.".into(),
                        ],
                        LensLandStatus::VerificationFailed => vec![
                            "Fix the verification errors and re-run `ket check` before `ket land`.".into(),
                        ],
                        LensLandStatus::DepsChanged => vec![
                            "Run `ket deps sync` to synchronize local dependencies, then retry `ket land`.".into(),
                        ],
                    };
                    if as_json {
                        let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                        if !report.ok {
                            let code = failure_code.unwrap_or(ErrorCode::General);
                            cli_contract::enrich_negative_json_report(&mut val, code, &next_steps);
                            cli_contract::emit_json_value(&val)?;
                            let mut err = CliError::new(code, report.format_human())
                                .mark_stdout_emitted();
                            for step in next_steps {
                                err = err.with_next_step(step);
                            }
                            return Err(err.into_tagged_string());
                        }
                        cli_contract::emit_json_value(&val)?;
                    } else if !report.ok {
                        let code = failure_code.unwrap_or(ErrorCode::General);
                        let mut err = CliError::new(code, report.format_human());
                        for step in next_steps {
                            err = err.with_next_step(step);
                        }
                        return Err(err.into_tagged_string());
                    } else if !cli_contract::is_quiet() {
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
                    return Err(err);
                }
            }
        }
        Commands::Sync(args) => return run_sync(*args),
        Commands::Deps(args) => {
            let DepsArgs {
                command,
                src,
                store,
            } = *args;
            let lens = daily::discover_lens_cwd()?;
            let store = store.or_else(|| lens.as_ref()?.manifest.store_root.clone());
            let root = src
                .or_else(|| lens.as_ref()?.manifest.source_dir.clone())
                .or_else(|| store.clone())
                .or_else(|| find_ket_workspace_root(Path::new(".")))
                .ok_or("No Ket workspace found. Run ket init first.")?;
            let dir = lens.map_or_else(|| root.clone(), |l| l.lens_root);
            let mut ws = KetWorkspaceServer::new(root, store, McpProfile::Full)?;
            let sync = matches!(command, DepsCommand::Sync { .. });
            let frontier = matches!(command, DepsCommand::Sync { frontier: true });
            let status = ws.with_snapshot(|ws| ws.dependencies(&dir, sync, frontier))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
            );
        }
        Commands::Derive(args) => ket_lang::derived::regenerate(Path::new("."), &args.sidecar)?,
        Commands::Check(args) => {
            let CheckArgs {
                dir,
                src,
                store,
                against_frontier,
                no_against_frontier,
                unsafe_unsandboxed_witnesses,
            } = *args;
            let as_json = cli_contract::is_json();
            let allow_unsandboxed =
                unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled();
            let discovered_lens = daily::discover_lens_from(&dir)?;
            let effective_store = store.or_else(|| {
                discovered_lens
                    .as_ref()
                    .and_then(|l| l.manifest.store_root.clone())
            });
            let ws_root = src
                .or_else(|| {
                    discovered_lens
                        .as_ref()
                        .and_then(|l| l.manifest.source_dir.clone())
                })
                .or_else(|| effective_store.clone())
                .or_else(|| find_ket_workspace_root(&dir));
            if let Some(root) = ws_root {
                let lens_dir: &Path = if let Some(ref lens) = discovered_lens {
                    &lens.lens_root
                } else if dir.join(".ket-lens/manifest.json").is_file() {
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
                let mut ws = KetWorkspaceServer::new(&root, effective_store, McpProfile::Full)?
                    .with_unsafe_unsandboxed_witnesses(allow_unsandboxed);
                let actor = discovered_lens
                    .as_ref()
                    .and_then(|l| l.manifest.actor_id.clone())
                    .or_else(|| daily::signer(&ws).ok().map(|kp| kp.actor_id));
                let report = ws.with_snapshot(|ws| {
                    dry_check_human_lens(lens_dir, ws, actor.as_deref(), run_against_frontier)
                })?;
                let failure_code = if report.ok {
                    None
                } else if report.status.as_deref() == Some("deps_changed") {
                    Some(ErrorCode::MissingDependency)
                } else if report.has_conflicts() {
                    Some(ErrorCode::Conflict)
                } else if report
                    .verification
                    .type_errors
                    .iter()
                    .any(|e| e.to_ascii_lowercase().contains("max_bytes"))
                {
                    Some(ErrorCode::ResourceLimit)
                } else {
                    Some(ErrorCode::VerificationFailed)
                };
                let next_steps: Vec<String> = match failure_code {
                    None => Vec::new(),
                    Some(ErrorCode::MissingDependency) => vec![
                        "Run `ket deps sync` to update local dependencies, then re-run `ket check`.".into(),
                    ],
                    Some(ErrorCode::Conflict) => vec![
                        "Inspect conflicts with `ket diff` and sync with `ket sync`, then re-run `ket check`.".into(),
                    ],
                    Some(ErrorCode::ResourceLimit) => vec![
                        "Reduce asset size or update `ket.assets` size budgets, then re-run `ket check`.".into(),
                    ],
                    Some(_) => vec![
                        "Fix the reported type or witness failures, then re-run `ket check` before `ket land`.".into(),
                    ],
                };
                if as_json {
                    let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                    if !report.ok {
                        let code = failure_code.unwrap_or(ErrorCode::VerificationFailed);
                        cli_contract::enrich_negative_json_report(&mut val, code, &next_steps);
                        cli_contract::emit_json_value(&val)?;
                        let mut err = CliError::new(code, "ket check failed").mark_stdout_emitted();
                        for step in next_steps {
                            err = err.with_next_step(step);
                        }
                        return Err(err.into_tagged_string());
                    }
                    cli_contract::emit_json_value(&val)?;
                    return Ok(());
                }
                if !cli_contract::is_quiet() {
                    for witness in &report.verification.witness_results {
                        println!(
                            "{} {}",
                            if witness.passed { "PASS" } else { "FAIL" },
                            witness.witness_id
                        );
                    }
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
                    let code = failure_code.unwrap_or(ErrorCode::VerificationFailed);
                    let mut err = CliError::new(code, errors.join("\n"));
                    for step in next_steps {
                        err = err.with_next_step(step);
                    }
                    return Err(err.into_tagged_string());
                }
                if !cli_contract::is_quiet() {
                    println!("Checked {}", dir.display());
                    if !report.files.is_empty() {
                        println!(
                            "Next: run `ket land -m \"<summary>\"` to land {} verified file(s).",
                            report.files.len()
                        );
                    }
                }
                return Ok(());
            }
            if against_frontier {
                return Err(CliError::missing_dependency(
                    "No .ket workspace found for --against-frontier. Pass --src <workspace> or run inside a ket workspace.",
                )
                .with_next_step("Run `ket init` at the project root or pass `--src <workspace>`.")
                .into_tagged_string());
            }
            let registry = create_default_language_registry();
            let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
            let chunks = ket_lang::ChunkStore::open(scratch.path())?;
            let mut project = registry.ingest_polyglot_repo_with_store(
                &dir,
                Some(&chunks),
                &ket_lang::StorageCodecRegistry::default(),
            )?;
            project.graph = project.graph.with_store_root(scratch.path());
            ket_lang::derived::verify(
                &project.graph,
                registry.resource_registry().map(AsRef::as_ref),
            )?;
            let policy =
                SandboxPolicy::default().with_unsafe_allow_unsandboxed(allow_unsandboxed);
            let result =
                registry.verify_polyglot_graph_with_sandbox(&project.graph, &[], &policy)?;
            if as_json {
                let mut val = json!({
                    "ok": result.ok,
                    "dryRun": true,
                    "checkedAgainstFrontier": false,
                    "verification": result,
                });
                if !result.ok {
                    let next_steps = vec![
                        "Fix the reported type or witness failures, then re-run `ket check`.".into(),
                    ];
                    cli_contract::enrich_negative_json_report(
                        &mut val,
                        ErrorCode::VerificationFailed,
                        &next_steps,
                    );
                    cli_contract::emit_json_value(&val)?;
                    return Err(CliError::verification_failed("ket check failed")
                        .mark_stdout_emitted()
                        .into_tagged_string());
                }
                cli_contract::emit_json_value(&val)?;
                return Ok(());
            }
            if !cli_contract::is_quiet() {
                for witness in &result.witness_results {
                    println!(
                        "{} {}",
                        if witness.passed { "PASS" } else { "FAIL" },
                        witness.witness_id
                    );
                }
            }
            if !result.ok {
                let mut errors = result.type_errors;
                errors.extend(result.witness_results.into_iter().filter_map(|w| w.error));
                return Err(CliError::verification_failed(errors.join("\n"))
                    .with_next_step(
                        "Fix the reported type or witness failures, then re-run `ket check`.",
                    )
                    .into_tagged_string());
            }
            if !cli_contract::is_quiet() {
                println!("Checked {}", dir.display());
            }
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
        Commands::GitExport(args) => {
            let GitExportArgs {
                src_dir,
                git_dir,
                body_only_policy,
                max_blob_bytes,
                oversized_blob_mode,
            } = *args;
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
        Commands::Runner(r) => return r.run(),
        Commands::Provenance { action } => return provenance::run(*action),
        Commands::Secret { action } => return secret::run(*action),
        Commands::Serve(args) => {
            ket_core::startup_profile_mark_epoch();
            let ServeArgs {
                src_dir,
                profile,
                cache_budget_bytes,
                unsafe_unsandboxed_witnesses,
            } = *args;
            let mut ws = KetWorkspaceServer::new(&src_dir, None, parse_profile(&profile))?
                .with_unsafe_unsandboxed_witnesses(
                    unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled(),
                );
            if let Some(raw_budget) = cache_budget_bytes {
                let bytes = ket_core::parse_byte_size_str(&raw_budget)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("Invalid --cache-budget-bytes value '{raw_budget}'"))?;
                ws.set_cache_budgets(ket_core::WorkspaceCacheBudgets::from_total_memory_bytes(
                    bytes,
                ));
            }
            serve_stdio(&mut ws)?;
        }
        Commands::Daemon(options) => return options.run(),
        Commands::Lease(options) => return options.run(),
        Commands::Remote(options) => return options.run(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_schema() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn cli_types_stay_compact_and_init_fits_under_1mib_stack() {
        assert!(
            std::mem::size_of::<Cli>() <= 512,
            "Cli stack size regressed to {} bytes",
            std::mem::size_of::<Cli>()
        );
        assert!(
            std::mem::size_of::<daily::Command>() <= 128,
            "daily::Command stack size regressed to {} bytes",
            std::mem::size_of::<daily::Command>()
        );

        let handle = std::thread::Builder::new()
            .name("ket-1mib-stack-test".into())
            .stack_size(1024 * 1024)
            .spawn(|| -> Result<(), String> {
                let parsed = Cli::try_parse_from(["ket", "init", "--tracks", "main"])
                    .map_err(|e| e.to_string())?;
                assert!(matches!(parsed.command, Commands::Init(_)));

                let tmp = std::env::temp_dir().join(format!(
                    "ket_1mib_stack_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                ));
                let _ = std::fs::remove_dir_all(&tmp);
                std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;

                let key_home = tmp.join("key_home");
                std::fs::create_dir_all(&key_home).map_err(|e| e.to_string())?;
                let store_root = tmp.join(".ket");
                let tracks_cfg = TracksConfig::from_track_names(&["main".to_string()], true)?;
                init_ket_workspace_with_options(
                    &store_root,
                    Some("stack-tester"),
                    Some(&key_home),
                    &InitKeyMode::NewIdentity,
                    Some(tracks_cfg),
                )?;
                let mut ws = KetWorkspaceServer::new_with_key_home(
                    &tmp,
                    None,
                    McpProfile::Full,
                    Some(key_home),
                )?;
                ws.with_snapshot(daily::initialize)?;
                let _ = std::fs::remove_dir_all(&tmp);
                Ok(())
            })
            .expect("spawn 1 MiB stack thread");

        handle
            .join()
            .expect("1 MiB stack thread panicked")
            .expect("1 MiB stack init failed");
    }
}
