mod access;
mod agent_proxy;
mod bench;
mod bridge;
mod cli_contract;
mod config;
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
mod readiness;
mod release;
mod remote_signer;
mod remotes;
mod runner;
mod secret;
mod server;
mod service;
mod witness;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use cli_contract::{CliError, ErrorCode, OutputMode};
use ket_daemon::server::{
    DaemonClient, DaemonRemoteAuth, DaemonRemoteSyncRequest, DaemonSyncWorktreeRequest,
    DaemonWorkspaceContext,
};
use ket_daemon::workspace::land_human_lens_with_options;
use ket_workspace::workspace::{
    prepare_dry_check_human_lens,
    CandidateScopeMode,
    LensCheckOptions,
    LensLandOptions,
    PreparedLensDryCheck,
};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{
    capture_lens_projection_snapshot,
    clear_pending_lens_submission,
    enrich_causal_conflicts_from_symbols,
    export_with_options_typed,
    init_ket_workspace_with_options,
    open_human_lens,
    register_lens,
    release_upload_lease,
    verify_and_sign_clean_resolution,
    CommitRetryPolicy,
    DaemonCleanResolutionRequest,
    DaemonLandPatchRequest,
    DaemonLandPrepareRequest,
    DaemonLandReconcileRequest,
    GitExportOptions,
    InitKeyMode,
    KetWorkspaceServer,
    LensLandReport,
    LensLandStatus,
    LensLock,
    LensPatchOutcome,
    LensPatchSubmission,
    LensRegistryEntry,
    LocalLensManifest,
    McpProfile,
    SuperpositionDetail,
    TracksConfig,
    VerificationFailureDetail,
    OPERATION_ID_METADATA_KEY,
};
use ket_lang::{create_default_language_registry, SandboxPolicy};
use serde_json::json;
use std::path::{Path, PathBuf};

mod watch;

pub(crate) fn load_canonical_projection_config(
    path: &Path,
) -> Result<ket_core::CanonicalProjectionConfig, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "Failed to read canonical projection config '{}': {e}",
            path.display()
        )
    })?;
    ket_core::CanonicalProjectionConfig::from_json_str(&raw)
}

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
    #[arg(short = 'q', long, global = true, conflicts_with_all = ["json", "jsonl", "verbose"])]
    quiet: bool,
    /// Emit structured JSON output to stdout (and JSON error envelopes to stderr)
    #[arg(long, global = true, conflicts_with_all = ["quiet", "jsonl"])]
    json: bool,
    /// Stream newline-delimited JSON records on streaming commands (watch, log, daemon logs, doctor, lens list)
    #[arg(long, global = true, conflicts_with_all = ["quiet", "json"])]
    jsonl: bool,
    /// Increase diagnostic verbosity (-v: execution details & timings, -vv: deep operational diagnostics)
    #[arg(short = 'v', long = "verbose", global = true, action = clap::ArgAction::Count, conflicts_with = "quiet")]
    verbose: u8,
    /// Explain semantic decision provenance (changed/affected nodes, test selection paths, reuse/invalidation, conflicts, resource constraints, uncertainties)
    #[arg(long, global = true)]
    explain: bool,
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
        #[arg(long)]
        offline: bool,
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
    /// Optional explicit idempotency key for uncertain-submission reconciliation
    #[arg(long)]
    operation_id: Option<String>,
    /// Optional bounded retry count when racing concurrent standalone commits
    #[arg(long)]
    max_retries: Option<usize>,
    /// Bypass cached verification results and rerun all required checks from scratch
    #[arg(long)]
    fresh: bool,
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
    #[arg(long, default_value_t = ket_workspace::remote::DEFAULT_SYNC_MAX_RETRIES)]
    max_retries: usize,
    /// Explicitly reconcile diverged mixed v1/v2 history while preserving original signatures, dependencies, and atomic groups
    #[arg(long)]
    reconcile: bool,
}

#[derive(clap::Args)]
struct CheckArgs {
    #[arg(default_value = ".")]
    dir: PathBuf,
    #[arg(long)]
    src: Option<PathBuf>,
    #[arg(long)]
    store: Option<PathBuf>,
    /// Verify the reconciled candidate against the live Frontier (default inside an initialized lens; compatibility flag)
    #[arg(long, conflicts_with_all = ["local", "no_against_frontier"])]
    against_frontier: bool,
    /// Skip live-Frontier reconciliation and verify local working files only
    #[arg(long, conflicts_with = "against_frontier")]
    local: bool,
    /// Compatibility alias for `--local`: skip live-Frontier reconciliation and verify local files only
    #[arg(long, conflicts_with = "against_frontier")]
    no_against_frontier: bool,
    /// Bypass cached verification results and rerun all required checks from scratch
    #[arg(long)]
    fresh: bool,
    /// Actor ID to evaluate authority and policy preflight under (defaults to lens/key actor)
    #[arg(long)]
    actor: Option<String>,
    #[command(flatten)]
    correlation: CorrelationArgs,
    /// Optional explicit ML-DSA-87 key file used only to identify the actor for preflight (never signs)
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Optional explicit short-lived certificate file for authority and policy preflight
    #[arg(long)]
    cert_file: Option<PathBuf>,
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
    /// Projection mode (`preserved` default for minimal Git diffs, or `canonical`)
    #[arg(long)]
    projection: Option<String>,
    /// Optional explicit versioned canonical projection config JSON file
    #[arg(long)]
    projection_config: Option<PathBuf>,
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
    /// Leave binary `BlobRef` assets dehydrated until hydrated on demand (source files remain materialized)
    #[arg(long)]
    lazy_assets: bool,
    /// Comma-separated binary `BlobRef` asset paths to hydrate eagerly while leaving other binary assets lazy
    #[arg(long, value_delimiter = ',')]
    hydrate_assets: Vec<String>,
    /// Projection mode (`preserved` default, or `canonical`)
    #[arg(long)]
    projection: Option<String>,
    /// Optional explicit versioned canonical projection config JSON file
    #[arg(long)]
    projection_config: Option<PathBuf>,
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
    #[command(hide = true)]
    GenesisWorker { source: PathBuf, store: PathBuf },
    /// Dry-run candidate verification: check reconciled edits, conflicts, and policy against the live Frontier
    Check(Box<CheckArgs>),
    /// Export unified `SemanticGraph` to disk
    Export {
        src_dir: PathBuf,
        out_dir: PathBuf,
        /// Projection mode (`preserved` or `canonical`; defaults to repository default or `preserved`)
        #[arg(long)]
        projection: Option<String>,
        /// Optional explicit versioned canonical projection config JSON file
        #[arg(long)]
        projection_config: Option<PathBuf>,
    },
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
    /// Run foreground JSON-RPC 2.0 MCP server over stdio (optional local signing or backend delegation)
    Serve(Box<agent_proxy::ServeOptions>),
    /// Run a locally signed stdio MCP session (in-process by default, or delegated to an active daemon)
    AgentProxy(Box<agent_proxy::Options>),
    /// Sign a base64-encoded canonical payload locally with an ML-DSA-87 private key
    Sign(Box<SignArgs>),
    /// Inspect or edit layered configuration settings and policy constraints
    Config(Box<config::Options>),
    /// Run bounded, non-mutating workspace readiness and environment preflight checks
    #[command(visible_alias = "preflight")]
    Readiness(Box<readiness::ReadinessArgs>),
    /// Start, stop, or inspect the optional shared local workspace daemon
    ///
    /// Ordinary CLI commands run standalone by default without starting a
    /// daemon, and automatically respect an active daemon when one is already
    /// running. Start a daemon explicitly for shared HTTP/MCP access, origin
    /// `/events` advisories, or the local Web Review UI.
    Daemon(Box<daemon::Options>),
    /// Enable, disable, start, stop, restart, or inspect the optional per-user local service
    Service(Box<service::Options>),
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
                "daemon" | "service" | "lens" | "watch" | "agent-proxy" | "runner" | "serve"
                | "open" => 1,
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
        Commands::Watch(_) | Commands::Readiness(_) => true,
        Commands::Daily(daily) => matches!(**daily, daily::Command::Log),
        Commands::Daemon(opts) => opts.is_logs(),
        Commands::Service(opts) => opts.is_logs(),
        Commands::Maintenance(maint) => matches!(**maint, maintenance::Commands::Doctor(_)),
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
        Commands::GenesisWorker { .. } => "genesis-worker",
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
        Commands::Config(_) => "config",
        Commands::Readiness(_) => "readiness",
        Commands::Daemon(_) => "daemon",
        Commands::Service(_) => "service",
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
            daily::Command::Revert(_) => "revert",
            daily::Command::Checkout(_) => "checkout",
            daily::Command::Track { .. } => "track",
            daily::Command::Integrate(_) => "integrate",
            daily::Command::Proposal { .. } => "proposal",
            daily::Command::Security(_) => "security",
            daily::Command::Excise(_) => "excise",
        },
    }
}

fn apply_configured_output_preferences(cli: &Cli) -> (OutputMode, bool) {
    let explicit_flag = cli.jsonl || cli.json || cli.quiet;
    let diag_opts = ket_core::DiagnosticOptions::new(cli.verbose.min(2), cli.explain);
    cli_contract::set_diagnostic_options(diag_opts);
    let is_protocol_cmd = matches!(
        cli.command,
        Commands::Serve(_)
            | Commands::AgentProxy(_)
            | Commands::ProbeWorker { .. }
            | Commands::Scan { .. }
            | Commands::Runner(_)
    );
    let mut mode = if cli.jsonl {
        OutputMode::Jsonl
    } else if cli.json {
        OutputMode::Json
    } else if cli.quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };

    let lens = daily::discover_lens_cwd().ok().flatten();
    let repo_root = lens
        .as_ref()
        .and_then(|l| {
            l.manifest
                .store_root
                .clone()
                .or_else(|| l.manifest.source_dir.clone())
        })
        .or_else(|| find_ket_workspace_root(Path::new(".")));
    let paths = ket_core::ConfigPaths::discover(
        repo_root.as_deref(),
        lens.as_ref().map(|l| l.lens_root.as_path()),
        |k| std::env::var(k).ok(),
    );
    if let Ok(report) = ket_core::resolve_config(&paths, &[]) {
        if let Some(color) = report
            .value("output.color")
            .and_then(ket_core::ConfigValue::as_str)
        {
            cli_contract::set_color_preference(cli_contract::ColorPreference::from_config_str(
                color,
            ));
        }
        if let Some(verbosity) = report
            .value("output.verbosity")
            .and_then(ket_core::ConfigValue::as_str)
        {
            cli_contract::set_output_verbosity(cli_contract::OutputVerbosity::from_config_str(
                verbosity,
            ));
        }
        if !explicit_flag && !is_protocol_cmd {
            let quiet_pref = report
                .value("output.quiet")
                .and_then(ket_core::ConfigValue::as_bool)
                .unwrap_or(false);
            let format_pref = report
                .value("output.format")
                .and_then(ket_core::ConfigValue::as_str)
                .unwrap_or("human");
            mode = match format_pref {
                "json" => OutputMode::Json,
                "jsonl" => {
                    if supports_jsonl(&cli.command) {
                        OutputMode::Jsonl
                    } else {
                        OutputMode::Json
                    }
                }
                _ if quiet_pref && cli.verbose == 0 => OutputMode::Quiet,
                _ => OutputMode::Human,
            };
        }
    }
    cli_contract::set_output_mode(mode);
    cli_contract::set_explicit_json_flag(cli.json);
    (mode, cli.jsonl)
}

fn main() {
    ket_core::startup_profile_mark_epoch();
    let startup_start = std::time::Instant::now();
    cli_contract::install_cancel_handler();
    let is_daemon_cmd = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let is_daemon_cmd_flag = std::sync::Arc::clone(&is_daemon_cmd);
    let result = std::thread::Builder::new()
        .name("ket-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || match parse_cli() {
            Ok(cli) => {
                if matches!(cli.command, Commands::Daemon(_)) {
                    is_daemon_cmd_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let (mode, explicit_jsonl) = apply_configured_output_preferences(&cli);
                let cmd_label = command_label(&cli.command);
                if explicit_jsonl && mode == OutputMode::Jsonl && !supports_jsonl(&cli.command) {
                    let mut err = cli_contract::unsupported_jsonl(cmd_label);
                    cli_contract::attach_fallback_error_diagnostics(
                        &mut err,
                        cmd_label,
                        startup_start.elapsed().as_secs_f64() * 1000.0,
                    );
                    return Err(Some(err));
                }
                match run(cli, startup_start) {
                    Ok(()) => {
                        if !cli_contract::diagnostic_options().is_disabled() {
                            cli_contract::emit_fallback_success_diagnostics(
                                cmd_label,
                                startup_start.elapsed().as_secs_f64() * 1000.0,
                            );
                        }
                        Ok(())
                    }
                    Err(err) => {
                        let mut cli_err = CliError::from_message(err);
                        if !cli_contract::diagnostic_options().is_disabled() {
                            cli_contract::attach_fallback_error_diagnostics(
                                &mut cli_err,
                                cmd_label,
                                startup_start.elapsed().as_secs_f64() * 1000.0,
                            );
                        }
                        Err(Some(cli_err))
                    }
                }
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
    let _ = ket_lang::official::retire_idle_workers();
    if cli_contract::is_cancelled()
        && !is_daemon_cmd.load(std::sync::atomic::Ordering::SeqCst)
    {
        let err = match result {
            Err(Some(e)) if e.code == ErrorCode::Cancelled => e,
            _ => CliError::cancelled("Command cancelled by signal")
                .with_next_step(
                    "Run `ket status` or `ket fsck` to confirm workspace state before retrying.",
                ),
        };
        err.emit_stderr();
        std::process::exit(err.exit_code());
    }
    match result {
        Ok(()) => {}
        Err(None) => std::process::exit(cli_contract::ExitCategory::Success.exit_code()),
        Err(Some(cli_err)) => {
            cli_err.emit_stderr();
            std::process::exit(cli_err.exit_code());
        }
    }
}

struct RemoteUploadLeaseDrop {
    store_root: PathBuf,
    lease_id: Option<String>,
}

impl Drop for RemoteUploadLeaseDrop {
    fn drop(&mut self) {
        if let Some(ref lease_id) = self.lease_id {
            let _ = release_upload_lease(&self.store_root, lease_id);
        }
    }
}

fn enrich_remote_land_report(
    report: &mut LensLandReport,
    diag_opts: ket_core::DiagnosticOptions,
    execution_mode: &str,
    elapsed_ms: f64,
    svc_diag: Option<serde_json::Value>,
) {
    if diag_opts.is_disabled() {
        return;
    }
    let reg = cli_contract::build_cli_redaction_registry();
    if diag_opts.wants_explain() && report.explanation.is_none() {
        let outcome = match report.status {
            LensLandStatus::Landed if report.landed_patches.is_empty() && !report.reconciled => {
                ket_core::DecisionOutcome::NoOp
            }
            LensLandStatus::Landed => ket_core::DecisionOutcome::Landed,
            LensLandStatus::Superposition
            | LensLandStatus::CausalConflict
            | LensLandStatus::StructuralConflict => ket_core::DecisionOutcome::BlockedConflict,
            LensLandStatus::VerificationFailed => ket_core::DecisionOutcome::BlockedVerification,
            LensLandStatus::DepsChanged => ket_core::DecisionOutcome::BlockedMissingDependency,
            LensLandStatus::Contention => ket_core::DecisionOutcome::BlockedStaleState,
        };
        let mut exp = ket_core::DecisionExplanation::new(
            "land",
            outcome,
            if report.ok {
                format!(
                    "Landed {} patch(es) from {} file(s) to Frontier {} via {execution_mode}.",
                    report.landed_patches.len(),
                    report.files.len(),
                    report.frontier
                )
            } else {
                format!(
                    "Landing blocked by {:?} at Frontier {} via {execution_mode}.",
                    report.status, report.frontier
                )
            },
        );
        for sup in &report.superpositions {
            exp.conflict_scope.push(ket_core::ConflictScopeItem {
                kind: "superposition".to_owned(),
                node_id: Some(sup.node_id.clone()),
                symbol: Some(sup.symbol.clone()),
                file_path: sup.file_path.clone(),
                reason: sup
                    .merge_reason
                    .clone()
                    .unwrap_or_else(|| "Concurrent edits formed competing variants".to_owned()),
                caused_by_patches: sup.variants.iter().map(|v| v.patch_id.clone()).collect(),
                variant_count: Some(sup.variants.len()),
                resolution_owner: sup.resolution.as_ref().map(|r| r.owner_actor_id.clone()),
                escalated: sup.resolution.as_ref().map(|r| r.escalated),
                assumption_source: None,
            });
        }
        for cc in &report.causal_conflicts {
            exp.conflict_scope.push(ket_core::ConflictScopeItem {
                kind: "causal_conflict".to_owned(),
                node_id: cc.node_id.clone(),
                symbol: cc.symbol.clone(),
                file_path: None,
                reason: cc.reason.clone(),
                caused_by_patches: cc.caused_by_patch_ids.clone(),
                variant_count: None,
                resolution_owner: None,
                escalated: None,
                assumption_source: cc.source.clone(),
            });
        }
        if let Some(ref svc) = svc_diag {
            let rc = ket_core::ResourceConstraintsExplanation {
                service_pressure_level: svc
                    .pointer("/workspace/pressureLevel")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                active_workers: svc
                    .pointer("/workers/activeWorkers")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize),
                worker_limit: svc
                    .pointer("/workers/workerLimit")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize),
                queued_jobs: svc
                    .pointer("/verificationJobs/queuedJobs")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as usize),
                ..ket_core::ResourceConstraintsExplanation::default()
            };
            if !rc.is_empty() {
                exp.resource_constraints = Some(rc);
            }
        }
        exp.redact(&reg);
        report.explanation = Some(exp);
    }
    if diag_opts.wants_verbose() && report.diagnostics.is_none() {
        let mut diag = ket_core::VerboseDiagnostics::new("land", diag_opts, execution_mode);
        diag.timings.total_ms = elapsed_ms;
        diag.backend_notes.push(format!(
            "status={:?} patches={} reconciled={}",
            report.status,
            report.landed_patches.len(),
            report.reconciled
        ));
        if let Some(ref mut deep) = diag.deep {
            deep.workspace_state = Some(ket_core::WorkspaceDiagnosticsState {
                frontier: Some(report.frontier.clone()),
                working_base: report.candidate.as_ref().map(|c| c.base_frontier.clone()),
                clean: Some(report.files.is_empty()),
                candidate_merkle_root: report
                    .candidate
                    .as_ref()
                    .map(|c| c.candidate_merkle_root.clone()),
                target_track: None,
                actor_scope: None,
                restricted_scope_applied: false,
            });
            deep.service_diagnostics = svc_diag;
            deep.redaction_applied = true;
        }
        diag.redact(&reg);
        report.diagnostics = Some(diag);
    }
}

#[allow(clippy::too_many_arguments)]
fn land_via_user_service(
    client: &ket_daemon::user_service::UserServiceClient,
    store: &ket_daemon::service_ipc::CanonicalStoreIdentity,
    caller_signer: &ket_daemon::user_service::CallerSigner,
    effective_work_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    message: &str,
    actor: Option<String>,
    correlation: &ket_core::PatchCorrelation,
    key_file: Option<&Path>,
    cert_file: Option<&Path>,
    operation_id: Option<&str>,
    max_retries: Option<usize>,
    fresh: bool,
    unsafe_unsandboxed_witnesses: bool,
) -> Result<LensLandReport, String> {
    let diag_opts = cli_contract::diagnostic_options();
    let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
    let clock = ket_daemon::SystemClock::new();
    let retry_policy = max_retries.map_or_else(CommitRetryPolicy::default, |m| CommitRetryPolicy {
        max_retries: m,
        ..CommitRetryPolicy::default()
    });
    let ctx = client
        .workspace_context(store, caller_signer, &clock)
        .map_err(cli_contract::map_workspace_err)?;
    if unsafe_unsandboxed_witnesses && !ctx.unsafe_unsandboxed_witnesses {
        return Err(
            "Active per-user service enforces sandboxed witnesses; restart it with `ket service restart --unsafe-unsandboxed-witnesses` instead of bypassing sandbox policy."
                .into(),
        );
    }
    let _lens_lock =
        LensLock::acquire_with_timeout(effective_work_dir, retry_policy.lock_timeout())?;
    let _submission = ket_crypto::persistence::WorkspaceLock::acquire_file(
        &store.canonical_store_root.join(".ket/daemon.land.lock"),
        retry_policy.lock_timeout(),
    )?;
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

    let local_trust = ket_workspace::LocalLensLandTrust::load(
        &store.canonical_store_root,
        Some(&store.workspace_id),
        effective_work_dir,
        &effective_actor,
        message,
        correlation,
        operation_id,
        None,
        cert.as_ref(),
    )?;
    if ctx.workspace_id != local_trust.expected_repository.workspace_id {
        return Err(format!(
            "Per-user service workspaceId '{}' disagrees with locally trusted store '{}'",
            ctx.workspace_id, local_trust.expected_repository.workspace_id
        ));
    }
    if ctx.default_landing_track != local_trust.default_landing_track {
        return Err(format!(
            "Per-user service defaultLandingTrack '{}' disagrees with local store '{}'",
            ctx.default_landing_track, local_trust.default_landing_track
        ));
    }
    if let Ok(ctx_store) = std::fs::canonicalize(&ctx.store_root) {
        if ctx_store != local_trust.store_root {
            return Err(format!(
                "Per-user service storeRoot '{}' disagrees with locally trusted store '{}'",
                ctx_store.display(),
                local_trust.store_root.display()
            ));
        }
    }

    let prepared = client
        .prepare_lens_land(
            store,
            caller_signer,
            &DaemonLandPrepareRequest {
                work_dir: effective_work_dir.to_path_buf(),
                actor_id: effective_actor.clone(),
                intent: message.to_owned(),
                correlation: correlation.clone(),
                operation_id: Some(local_trust.expected_operation_id.clone()),
                target_track: None,
                fresh,
                cert: cert.clone(),
            },
            &clock,
        )
        .map_err(cli_contract::map_workspace_err)?;
    let _upload_lease = RemoteUploadLeaseDrop {
        store_root: local_trust.store_root.clone(),
        lease_id: prepared.upload_lease_id.clone(),
    };

    if let Some(ref pre_cs) = prepared.pre_reconciled_change_set {
        ket_workspace::verify_pre_reconciled_lens_change_set(
            pre_cs,
            &prepared,
            &local_trust,
            effective_work_dir,
            &signer_key,
        )?;
        let all_landed_nodes: std::collections::BTreeSet<String> = prepared
            .batches
            .iter()
            .flat_map(|b| b.batch_node_ids.iter().cloned())
            .collect();
        let rec = client
            .reconcile_lens_land(
                store,
                caller_signer,
                &DaemonLandReconcileRequest {
                    work_dir: effective_work_dir.to_path_buf(),
                    processed: prepared.processed.clone(),
                    accepted: prepared.accepted,
                    landed_nodes: all_landed_nodes,
                    clear_reads: !pre_cs.member_patch_ids.is_empty(),
                },
                &clock,
            )
            .map_err(cli_contract::map_workspace_err)?;
        clear_pending_lens_submission(effective_work_dir)?;
        let outcomes = pre_cs
            .member_patch_ids
            .iter()
            .map(|pid| LensPatchOutcome::Landed {
                patch_id: pid.clone(),
                frontier: rec.frontier.clone(),
            })
            .collect();
        return Ok(LensLandReport {
            correlation: local_trust.expected_correlation,
            ok: true,
            status: LensLandStatus::Landed,
            partial: false,
            frontier: rec.frontier,
            change_set_id: Some(pre_cs.change_set_id.clone()),
            member_patch_ids: pre_cs.member_patch_ids.clone(),
            finality: std::collections::BTreeMap::new(),
            landed_patches: pre_cs.member_patch_ids.clone(),
            files: prepared.processed,
            outcomes,
            operation_id: Some(local_trust.expected_operation_id),
            reconciled: true,
            attempts: 1,
            contention: None,
            superpositions: Vec::new(),
            causal_conflicts: Vec::new(),
            structural_conflicts: Vec::new(),
            verification_failures: Vec::new(),
            candidate: prepared.candidate,
            evidence: None,
            explanation: None,
            diagnostics: None,
        });
    }

    if let Some(ref cs_cand) = prepared.unsigned_change_set {
        let (signed_cs, binding) = ket_workspace::verify_and_sign_prepared_lens_change_set(
            cs_cand,
            &prepared,
            &local_trust,
            effective_work_dir,
            &signer_key,
        )?;
        let req_op_id = local_trust.expected_operation_id.clone();
        let submit_req = ket_daemon::user_service::LandChangeSetSubmitRequest {
            signed_change_set: signed_cs,
            candidate_binding: Some(binding),
            cert: cert.clone(),
            cosigner_certs: std::collections::BTreeMap::new(),
            fresh,
            diagnostic_options: cli_contract::diagnostic_options(),
        };
        let (mut resp, was_reconciled) = service::submit_change_set_land_with_recovery(
            client,
            store,
            caller_signer,
            &req_op_id,
            &submit_req,
        )?;
        let mut accepted = prepared.accepted;
        let mut submitted = prepared.submitted;
        let all_landed_nodes: std::collections::BTreeSet<String> = prepared
            .batches
            .iter()
            .flat_map(|b| b.batch_node_ids.iter().cloned())
            .collect();

        if resp.status == LensLandStatus::Superposition && resp.member_patch_ids.len() == 1 {
            if let Some(first_outcome) = resp.outcomes.first().cloned() {
                let clean_resp = client
                    .prepare_clean_resolution(
                        store,
                        caller_signer,
                        &DaemonCleanResolutionRequest {
                            outcome: first_outcome,
                            actor_id: effective_actor,
                            correlation: local_trust.expected_correlation.clone(),
                            cert,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                if let Some(candidate) = clean_resp.candidate {
                    if let Some((signed_req, resolved_patch_id)) =
                        ket_workspace::verify_and_sign_clean_resolution_with_trust(
                            &candidate,
                            &signer_key,
                            &local_trust,
                        )?
                    {
                        let resolve_result = client
                            .call_tool(
                                store,
                                caller_signer,
                                None,
                                "ket_resolve",
                                signed_req,
                                &clock,
                            )
                            .map_err(cli_contract::map_workspace_err)?;
                        if resolve_result["ok"] == true {
                            if let Some(path) = candidate.merged_path {
                                if let Some(hash) = submitted.remove(&path) {
                                    accepted.insert(path, hash);
                                }
                            }
                            let next_frontier = resolve_result["frontier"]
                                .as_str()
                                .map_or_else(|| resp.frontier.clone(), str::to_owned);
                            resp.ok = true;
                            resp.status = LensLandStatus::Landed;
                            resp.frontier.clone_from(&next_frontier);
                            if let Some(cs_id) = resolve_result["changeSetId"].as_str() {
                                cs_id.clone_into(&mut resp.change_set_id);
                            }
                            resp.member_patch_ids = vec![resolved_patch_id.clone()];
                            resp.superpositions.clear();
                            resp.outcomes = vec![LensPatchOutcome::Landed {
                                patch_id: resolved_patch_id,
                                frontier: next_frontier,
                            }];
                        }
                    }
                }
            }
        }

        if resp.ok {
            if !resp.member_patch_ids.is_empty()
                || !prepared.current
                || prepared.has_preserved_bases
            {
                let rec = client
                    .reconcile_lens_land(
                        store,
                        caller_signer,
                        &DaemonLandReconcileRequest {
                            work_dir: effective_work_dir.to_path_buf(),
                            processed: prepared.processed.clone(),
                            accepted,
                            landed_nodes: all_landed_nodes,
                            clear_reads: !resp.member_patch_ids.is_empty(),
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                resp.frontier = rec.frontier;
            }
            clear_pending_lens_submission(effective_work_dir)?;
        }

        let landed_patches = if resp.ok {
            resp.member_patch_ids.clone()
        } else {
            Vec::new()
        };
        return Ok(LensLandReport {
            correlation: local_trust.expected_correlation,
            ok: resp.ok,
            status: resp.status,
            partial: false,
            frontier: resp.frontier,
            change_set_id: Some(resp.change_set_id),
            member_patch_ids: resp.member_patch_ids,
            finality: resp.finality,
            landed_patches,
            files: prepared.processed,
            outcomes: resp.outcomes,
            operation_id: Some(local_trust.expected_operation_id),
            reconciled: resp.reconciled || was_reconciled,
            attempts: resp.attempts.max(1),
            contention: resp.contention,
            superpositions: resp.superpositions,
            causal_conflicts: resp.causal_conflicts,
            structural_conflicts: resp.structural_conflicts,
            verification_failures: resp.verification_failures,
            candidate: prepared.candidate,
            evidence: resp.evidence,
            explanation: resp.explanation,
            diagnostics: resp.diagnostics,
        });
    }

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
    let mut reconciled_any = false;
    let mut frontier = prepared.live_frontier;
    let mut combined_evidence = ket_core::VerificationEvidenceSummary::default();

    for (idx, batch) in prepared.batches.into_iter().enumerate() {
        let mut expected_correlation = prepared.correlation.clone();
        if let Some(ref op_id) = batch.operation_id {
            expected_correlation
                .metadata
                .insert(OPERATION_ID_METADATA_KEY.to_owned(), op_id.clone());
        }
        let submission_result = if let Some(pre_outcome) = batch.pre_reconciled {
            reconciled_any = true;
            Ok(LensPatchSubmission::without_evidence(pre_outcome))
        } else {
            let mut patch = match (idx, batch.unsigned_patch) {
                (0, Some(p)) => p,
                _ => client
                    .build_next_lens_patch(
                        store,
                        caller_signer,
                        &DaemonLandPatchRequest {
                            actor_id: effective_actor.clone(),
                            intent: message.to_owned(),
                            correlation: expected_correlation.clone(),
                            base_frontier: batch.base_frontier.clone(),
                            assumes: batch.assumes.clone(),
                            ops: batch.ops.clone(),
                            read_deps: batch.read_deps.clone(),
                            target_track: None,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?,
            };
            if patch.author != effective_actor
                || patch.intent != message
                || patch.correlation() != expected_correlation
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
            let batch_request_id = batch
                .operation_id
                .clone()
                .or_else(|| patch.metadata.get(OPERATION_ID_METADATA_KEY).cloned())
                .unwrap_or_else(|| {
                    ket_workspace::generate_operation_id("land").unwrap_or_else(|_| "land-op".into())
                });
            match service::submit_land_with_evidence_recovery(
                client,
                store,
                caller_signer,
                &batch_request_id,
                &patch,
                cert.as_ref(),
                fresh,
            ) {
                Ok((submission, was_reconciled)) => {
                    reconciled_any |= was_reconciled;
                    Ok(submission)
                }
                Err(err) => Err(err),
            }
        };

        match submission_result {
            Ok(submission) => {
                if let Some(ev) = submission.evidence {
                    combined_evidence.merge(ev);
                }
                let mut outcome = submission.outcome;
                if matches!(outcome, LensPatchOutcome::Superposition { .. }) {
                    let clean_resp = client
                        .prepare_clean_resolution(
                            store,
                            caller_signer,
                            &DaemonCleanResolutionRequest {
                                outcome,
                                actor_id: effective_actor.clone(),
                                correlation: prepared.correlation.clone(),
                                cert: cert.clone(),
                            },
                            &clock,
                        )
                        .map_err(cli_contract::map_workspace_err)?;
                    outcome = clean_resp.outcome;
                    if let Some(candidate) = clean_resp.candidate {
                        if let Some((signed_req, resolved_patch_id)) =
                            verify_and_sign_clean_resolution(&candidate, &signer_key)?
                        {
                            let resolve_result = client
                                .call_tool(
                                    store,
                                    caller_signer,
                                    None,
                                    "ket_resolve",
                                    signed_req,
                                    &clock,
                                )
                                .map_err(cli_contract::map_workspace_err)?;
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
                        if !matches!(
                            unresolved_status,
                            Some(
                                LensLandStatus::StructuralConflict
                                    | LensLandStatus::CausalConflict
                                    | LensLandStatus::Superposition
                            )
                        ) {
                            unresolved_status = Some(LensLandStatus::StructuralConflict);
                        }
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
                    let _ = client.reconcile_lens_land(
                        store,
                        caller_signer,
                        &DaemonLandReconcileRequest {
                            work_dir: effective_work_dir.to_path_buf(),
                            processed: prepared.processed,
                            accepted: std::collections::BTreeMap::new(),
                            landed_nodes,
                            clear_reads: false,
                        },
                        &clock,
                    );
                }
                return Err(err);
            }
        }
    }

    let ok = unresolved_status.is_none();
    if ok {
        if !landed.is_empty() || !prepared.current || prepared.has_preserved_bases {
            let rec = client
                .reconcile_lens_land(
                    store,
                    caller_signer,
                    &DaemonLandReconcileRequest {
                        work_dir: effective_work_dir.to_path_buf(),
                        processed: prepared.processed.clone(),
                        accepted,
                        landed_nodes,
                        clear_reads: !landed.is_empty(),
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            frontier = rec.frontier;
        }
        clear_pending_lens_submission(effective_work_dir)?;
    } else if !landed.is_empty() {
        let rec = client
            .reconcile_lens_land(
                store,
                caller_signer,
                &DaemonLandReconcileRequest {
                    work_dir: effective_work_dir.to_path_buf(),
                    processed: prepared.processed.clone(),
                    accepted: std::collections::BTreeMap::new(),
                    landed_nodes,
                    clear_reads: false,
                },
                &clock,
            )
            .map_err(cli_contract::map_workspace_err)?;
        frontier = rec.frontier;
    }

    let mut report = LensLandReport {
        correlation: prepared.correlation,
        ok,
        status: unresolved_status.unwrap_or(LensLandStatus::Landed),
        partial: !ok && !landed.is_empty(),
        frontier,
        change_set_id: None,
        member_patch_ids: Vec::new(),
        finality: std::collections::BTreeMap::new(),
        landed_patches: landed,
        files: prepared.processed,
        outcomes,
        operation_id: prepared.operation_id,
        reconciled: reconciled_any,
        attempts: 1,
        contention: None,
        superpositions: superpositions_by_node.into_values().collect(),
        causal_conflicts,
        structural_conflicts,
        verification_failures,
        candidate: prepared.candidate,
        evidence: (!combined_evidence.is_empty()).then_some(combined_evidence),
        explanation: None,
        diagnostics: None,
    };
    if let Some(start) = diag_start {
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let svc_diag = if diag_opts.wants_deep_diagnostics() || diag_opts.wants_explain() {
            client
                .workspace_diagnostics(store, caller_signer, &clock)
                .ok()
                .and_then(|d| serde_json::to_value(d).ok())
        } else {
            None
        };
        enrich_remote_land_report(&mut report, diag_opts, "per_user_service", elapsed_ms, svc_diag);
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn land_via_active_daemon(
    client: &DaemonClient,
    local_store_root: &Path,
    effective_work_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    message: &str,
    actor: Option<String>,
    correlation: &ket_core::PatchCorrelation,
    key_file: Option<&Path>,
    cert_file: Option<&Path>,
    operation_id: Option<&str>,
    max_retries: Option<usize>,
    fresh: bool,
    unsafe_unsandboxed_witnesses: bool,
) -> Result<LensLandReport, String> {
    let diag_opts = cli_contract::diagnostic_options();
    let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
    let retry_policy = max_retries.map_or_else(CommitRetryPolicy::default, |m| CommitRetryPolicy {
        max_retries: m,
        ..CommitRetryPolicy::default()
    });
    let ctx = client.workspace_context_typed().map_err(cli_contract::map_workspace_err)?;
    if unsafe_unsandboxed_witnesses && !ctx.unsafe_unsandboxed_witnesses {
        return Err(
            "Active workspace daemon enforces sandboxed witnesses; stop the daemon or restart it with `ket daemon start --unsafe-unsandboxed-witnesses` instead of bypassing sandbox policy."
                .into(),
        );
    }
    let _lens_lock = LensLock::acquire_with_timeout(effective_work_dir, retry_policy.lock_timeout())?;
    let _submission = ket_crypto::persistence::WorkspaceLock::acquire_file(
        &local_store_root.join(".ket/daemon.land.lock"),
        retry_policy.lock_timeout(),
    )?;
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

    let local_trust = ket_workspace::LocalLensLandTrust::load(
        local_store_root,
        None,
        effective_work_dir,
        &effective_actor,
        message,
        correlation,
        operation_id,
        None,
        cert.as_ref(),
    )?;
    if ctx.workspace_id != local_trust.expected_repository.workspace_id {
        return Err(format!(
            "Active daemon workspaceId '{}' disagrees with locally trusted store '{}'",
            ctx.workspace_id, local_trust.expected_repository.workspace_id
        ));
    }
    if ctx.default_landing_track != local_trust.default_landing_track {
        return Err(format!(
            "Active daemon defaultLandingTrack '{}' disagrees with local store '{}'",
            ctx.default_landing_track, local_trust.default_landing_track
        ));
    }
    if let Ok(ctx_store) = std::fs::canonicalize(&ctx.store_root) {
        if ctx_store != local_trust.store_root {
            return Err(format!(
                "Active daemon storeRoot '{}' disagrees with locally trusted store '{}'",
                ctx_store.display(),
                local_trust.store_root.display()
            ));
        }
    }

    let prepared = client.prepare_lens_land_typed(&DaemonLandPrepareRequest {
        work_dir: effective_work_dir.to_path_buf(),
        actor_id: effective_actor.clone(),
        intent: message.to_owned(),
        correlation: correlation.clone(),
        operation_id: Some(local_trust.expected_operation_id.clone()),
        target_track: None,
        fresh,
        cert: cert.clone(),
    }).map_err(cli_contract::map_workspace_err)?;
    let _upload_lease = RemoteUploadLeaseDrop {
        store_root: local_trust.store_root.clone(),
        lease_id: prepared.upload_lease_id.clone(),
    };

    if let Some(ref pre_cs) = prepared.pre_reconciled_change_set {
        ket_workspace::verify_pre_reconciled_lens_change_set(
            pre_cs,
            &prepared,
            &local_trust,
            effective_work_dir,
            &signer_key,
        )?;
        let all_landed_nodes: std::collections::BTreeSet<String> = prepared
            .batches
            .iter()
            .flat_map(|b| b.batch_node_ids.iter().cloned())
            .collect();
        let rec = client
            .reconcile_lens_land_typed(&DaemonLandReconcileRequest {
                work_dir: effective_work_dir.to_path_buf(),
                processed: prepared.processed.clone(),
                accepted: prepared.accepted,
                landed_nodes: all_landed_nodes,
                clear_reads: !pre_cs.member_patch_ids.is_empty(),
            })
            .map_err(cli_contract::map_workspace_err)?;
        clear_pending_lens_submission(effective_work_dir)?;
        let outcomes = pre_cs
            .member_patch_ids
            .iter()
            .map(|pid| LensPatchOutcome::Landed {
                patch_id: pid.clone(),
                frontier: rec.frontier.clone(),
            })
            .collect();
        return Ok(LensLandReport {
            correlation: local_trust.expected_correlation,
            ok: true,
            status: LensLandStatus::Landed,
            partial: false,
            frontier: rec.frontier,
            change_set_id: Some(pre_cs.change_set_id.clone()),
            member_patch_ids: pre_cs.member_patch_ids.clone(),
            finality: std::collections::BTreeMap::new(),
            landed_patches: pre_cs.member_patch_ids.clone(),
            files: prepared.processed,
            outcomes,
            operation_id: Some(local_trust.expected_operation_id),
            reconciled: true,
            attempts: 1,
            contention: None,
            superpositions: Vec::new(),
            causal_conflicts: Vec::new(),
            structural_conflicts: Vec::new(),
            verification_failures: Vec::new(),
            candidate: prepared.candidate,
            evidence: None,
            explanation: None,
            diagnostics: None,
        });
    }

    if let Some(ref cs_cand) = prepared.unsigned_change_set {
        let (signed_cs, binding) = ket_workspace::verify_and_sign_prepared_lens_change_set(
            cs_cand,
            &prepared,
            &local_trust,
            effective_work_dir,
            &signer_key,
        )?;
        let submit_req = ket_daemon::user_service::LandChangeSetSubmitRequest {
            signed_change_set: signed_cs,
            candidate_binding: Some(binding),
            cert: cert.clone(),
            cosigner_certs: std::collections::BTreeMap::new(),
            fresh,
            diagnostic_options: cli_contract::diagnostic_options(),
        };
        let mut resp = client.land_change_set_with_options(&submit_req)?;
        let mut accepted = prepared.accepted;
        let mut submitted = prepared.submitted;
        let all_landed_nodes: std::collections::BTreeSet<String> = prepared
            .batches
            .iter()
            .flat_map(|b| b.batch_node_ids.iter().cloned())
            .collect();

        if resp.status == LensLandStatus::Superposition && resp.member_patch_ids.len() == 1 {
            if let Some(first_outcome) = resp.outcomes.first().cloned() {
                let clean_resp = client
                    .prepare_clean_resolution_typed(&DaemonCleanResolutionRequest {
                        outcome: first_outcome,
                        actor_id: effective_actor,
                        correlation: local_trust.expected_correlation.clone(),
                        cert,
                    })
                    .map_err(cli_contract::map_workspace_err)?;
                if let Some(candidate) = clean_resp.candidate {
                    if let Some((signed_req, resolved_patch_id)) =
                        ket_workspace::verify_and_sign_clean_resolution_with_trust(
                            &candidate,
                            &signer_key,
                            &local_trust,
                        )?
                    {
                        let resolve_result = client.call_tool("ket_resolve", &signed_req)?;
                        if resolve_result["ok"] == true {
                            if let Some(path) = candidate.merged_path {
                                if let Some(hash) = submitted.remove(&path) {
                                    accepted.insert(path, hash);
                                }
                            }
                            let next_frontier = resolve_result["frontier"]
                                .as_str()
                                .map_or_else(|| resp.frontier.clone(), str::to_owned);
                            resp.ok = true;
                            resp.status = LensLandStatus::Landed;
                            resp.frontier.clone_from(&next_frontier);
                            if let Some(cs_id) = resolve_result["changeSetId"].as_str() {
                                cs_id.clone_into(&mut resp.change_set_id);
                            }
                            resp.member_patch_ids = vec![resolved_patch_id.clone()];
                            resp.superpositions.clear();
                            resp.outcomes = vec![LensPatchOutcome::Landed {
                                patch_id: resolved_patch_id,
                                frontier: next_frontier,
                            }];
                        }
                    }
                }
            }
        }

        if resp.ok {
            if !resp.member_patch_ids.is_empty()
                || !prepared.current
                || prepared.has_preserved_bases
            {
                let rec = client
                    .reconcile_lens_land_typed(&DaemonLandReconcileRequest {
                        work_dir: effective_work_dir.to_path_buf(),
                        processed: prepared.processed.clone(),
                        accepted,
                        landed_nodes: all_landed_nodes,
                        clear_reads: !resp.member_patch_ids.is_empty(),
                    })
                    .map_err(cli_contract::map_workspace_err)?;
                resp.frontier = rec.frontier;
            }
            clear_pending_lens_submission(effective_work_dir)?;
        }
        let landed_patches = if resp.ok {
            resp.member_patch_ids.clone()
        } else {
            Vec::new()
        };
        return Ok(LensLandReport {
            correlation: local_trust.expected_correlation,
            ok: resp.ok,
            status: resp.status,
            partial: false,
            frontier: resp.frontier,
            change_set_id: Some(resp.change_set_id),
            member_patch_ids: resp.member_patch_ids,
            finality: resp.finality,
            landed_patches,
            files: prepared.processed,
            outcomes: resp.outcomes,
            operation_id: Some(local_trust.expected_operation_id),
            reconciled: resp.reconciled,
            attempts: resp.attempts.max(1),
            contention: resp.contention,
            superpositions: resp.superpositions,
            causal_conflicts: resp.causal_conflicts,
            structural_conflicts: resp.structural_conflicts,
            verification_failures: resp.verification_failures,
            candidate: prepared.candidate,
            evidence: resp.evidence,
            explanation: resp.explanation,
            diagnostics: resp.diagnostics,
        });
    }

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
    let mut reconciled_any = false;
    let mut frontier = prepared.live_frontier;
    let mut combined_evidence = ket_core::VerificationEvidenceSummary::default();

    for (idx, batch) in prepared.batches.into_iter().enumerate() {
        let mut expected_correlation = prepared.correlation.clone();
        if let Some(ref op_id) = batch.operation_id {
            expected_correlation
                .metadata
                .insert(OPERATION_ID_METADATA_KEY.to_owned(), op_id.clone());
        }
        let submission_result = if let Some(pre_outcome) = batch.pre_reconciled {
            reconciled_any = true;
            Ok(LensPatchSubmission::without_evidence(pre_outcome))
        } else {
            let mut patch = match (idx, batch.unsigned_patch) {
                (0, Some(p)) => p,
                _ => client.build_next_lens_patch_typed(&DaemonLandPatchRequest {
                    actor_id: effective_actor.clone(),
                    intent: message.to_owned(),
                    correlation: expected_correlation.clone(),
                    base_frontier: batch.base_frontier.clone(),
                    assumes: batch.assumes.clone(),
                    ops: batch.ops.clone(),
                    read_deps: batch.read_deps.clone(),
                    target_track: None,
                }).map_err(cli_contract::map_workspace_err)?,
            };
            if patch.author != effective_actor
                || patch.intent != message
                || patch.correlation() != expected_correlation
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
            client.land_with_evidence(&patch, cert.as_ref(), fresh)
        };

        match submission_result {
            Ok(submission) => {
                if let Some(ev) = submission.evidence {
                    combined_evidence.merge(ev);
                }
                let mut outcome = submission.outcome;
                if matches!(outcome, LensPatchOutcome::Superposition { .. }) {
                    let clean_resp =
                        client.prepare_clean_resolution_typed(&DaemonCleanResolutionRequest {
                            outcome,
                            actor_id: effective_actor.clone(),
                            correlation: prepared.correlation.clone(),
                            cert: cert.clone(),
                        }).map_err(cli_contract::map_workspace_err)?;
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
                        if !matches!(
                            unresolved_status,
                            Some(
                                LensLandStatus::StructuralConflict
                                    | LensLandStatus::CausalConflict
                                    | LensLandStatus::Superposition
                            )
                        ) {
                            unresolved_status = Some(LensLandStatus::StructuralConflict);
                        }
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
            let rec = client.reconcile_lens_land_typed(&DaemonLandReconcileRequest {
                work_dir: effective_work_dir.to_path_buf(),
                processed: prepared.processed.clone(),
                accepted,
                landed_nodes,
                clear_reads: !landed.is_empty(),
            }).map_err(cli_contract::map_workspace_err)?;
            frontier = rec.frontier;
        }
        clear_pending_lens_submission(effective_work_dir)?;
    } else if !landed.is_empty() {
        let rec = client.reconcile_lens_land_typed(&DaemonLandReconcileRequest {
            work_dir: effective_work_dir.to_path_buf(),
            processed: prepared.processed.clone(),
            accepted: std::collections::BTreeMap::new(),
            landed_nodes,
            clear_reads: false,
        }).map_err(cli_contract::map_workspace_err)?;
        frontier = rec.frontier;
    }

    let mut report = LensLandReport {
        correlation: prepared.correlation,
        ok,
        status: unresolved_status.unwrap_or(LensLandStatus::Landed),
        partial: !ok && !landed.is_empty(),
        frontier,
        change_set_id: None,
        member_patch_ids: Vec::new(),
        finality: std::collections::BTreeMap::new(),
        landed_patches: landed,
        files: prepared.processed,
        outcomes,
        operation_id: prepared.operation_id,
        reconciled: reconciled_any,
        attempts: 1,
        contention: None,
        superpositions: superpositions_by_node.into_values().collect(),
        causal_conflicts,
        structural_conflicts,
        verification_failures,
        candidate: prepared.candidate,
        evidence: (!combined_evidence.is_empty()).then_some(combined_evidence),
        explanation: None,
        diagnostics: None,
    };
    if let Some(start) = diag_start {
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        enrich_remote_land_report(&mut report, diag_opts, "active_daemon", elapsed_ms, None);
    }
    Ok(report)
}

fn prepare_warm_remote_sync_credentials(
    trust_ctx: &ket_workspace::remote::RemoteSyncTrustContext,
    resolved_remote: &str,
    raw_auth: Option<ket_workspace::remote::RemoteAuth>,
) -> Result<(Option<DaemonRemoteAuth>, Option<ket_crypto::ActorKeyPair>), String> {
    let Some(raw) = raw_auth else {
        let signer = if std::env::var_os("KET_SIGNING_KEY").is_some() {
            Some(trust_ctx.local_signer()?)
        } else {
            trust_ctx.local_signer().ok()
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
        } else if ket_workspace::remote::is_http_remote(resolved_remote) {
            match trust_ctx.local_signer() {
                Ok(local) if local.public_key_b64 == cert.subject_public_key_b64 => Some(local),
                _ => {
                    return Err(
                        "X-Ket-Cert authentication requires the subject's ML-DSA-87 private key for proof-of-possession"
                            .into(),
                    );
                }
            }
        } else {
            Some(trust_ctx.local_signer()?)
        }
    } else if std::env::var_os("KET_SIGNING_KEY").is_some() {
        Some(trust_ctx.local_signer()?)
    } else {
        trust_ctx.local_signer().ok()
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
        reconcile,
    } = args;
    let positional_remote = if remote.is_none() {
        src_dir
            .as_ref()
            .and_then(|p| p.to_str())
            .filter(|s| {
                ket_workspace::remote::is_http_remote(s)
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
    let mut bare_origin_daemon_url: Option<String> = None;

    if bare_sync {
        let (src, st, _, _) = {
            let _disc_guard = ket_core::startup_profile_guard("cli.discovery", || {
                "cmd=sync phase=origin_check".to_owned()
            });
            daily::resolve_workspace_context(None, store.clone())?
        };
        let store_root = st.as_deref().unwrap_or(&src).to_path_buf();
        match service::select_backend_for_store(&store_root, None, None, None, None)? {
            service::SelectedStoreBackend::PerUserService {
                client: svc_client,
                store: canonical_store,
                signer: caller_signer,
            } => {
                let ctx = svc_client
                    .workspace_context(&canonical_store, &caller_signer, &ket_daemon::SystemClock::new())
                    .map_err(cli_contract::map_workspace_err)?;
                if let Some(origin_url) = ctx.remotes.get("origin") {
                    bare_origin_daemon_url = Some(origin_url.clone());
                    effective_remote = Some("origin".to_string());
                }
                prechecked_revision = Some(ctx.revision.clone());
                prechecked_ctx = Some(ctx);
            }
            service::SelectedStoreBackend::Embedded => {
                let client = daemon::active_owner(&store_root)?;
                if let Some(ref c) = client {
                    let ctx = c
                        .workspace_context_typed()
                        .map_err(cli_contract::map_workspace_err)?;
                    if let Some(origin_url) = ctx.remotes.get("origin") {
                        bare_origin_daemon_url = Some(origin_url.clone());
                        effective_remote = Some("origin".to_string());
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
        }
    }

    if let Some(remote_target) = effective_remote {
        let disc_guard =
            ket_core::startup_profile_guard("cli.discovery", || "cmd=sync mode=remote".to_owned());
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
        drop(disc_guard);
        let store_root = resolved_store.as_deref().unwrap_or(&resolved_src);
        let service_backend = service::select_backend_for_store(
            store_root,
            resolved_lens.as_deref(),
            None,
            None,
            None,
        )?;
        let work_guard =
            ket_core::startup_profile_guard("cli.command_work", || "cmd=sync mode=remote".to_owned());
        let (stats, lens_sync) = if let service::SelectedStoreBackend::PerUserService {
            client: svc_client,
            store: canonical_store,
            signer: caller_signer,
        } = service_backend
        {
            let clock = ket_daemon::SystemClock::new();
            let (parsed_keys, parsed_cas) =
                bridge::parse_trusted_keys_and_cas(&trusted_keys, &trusted_cas)?;
            let trust_ctx = ket_workspace::remote::RemoteSyncTrustContext::load_readonly(
                store_root,
                &parsed_keys,
                &parsed_cas,
            )?;
            let ctx = match prechecked_ctx {
                Some(ctx) => ctx,
                None => svc_client
                    .workspace_context(&canonical_store, &caller_signer, &clock)
                    .map_err(cli_contract::map_workspace_err)?,
            };
            if ctx.workspace_id != trust_ctx.workspace_id {
                return Err(format!(
                    "Active service workspaceId '{}' does not match local workspace '{}'",
                    ctx.workspace_id, trust_ctx.workspace_id
                ));
            }
            let resolved_remote = trust_ctx.resolve_remote(&remote_target);
            if let Some(ref daemon_origin) = bare_origin_daemon_url {
                if trust_ctx.remotes.get("origin") != Some(daemon_origin) {
                    return Err(
                        "Active service origin remote disagrees with authenticated local workspace config"
                            .into(),
                    );
                }
            }
            let raw_auth = auth.resolve_for(&resolved_remote)?;
            let (daemon_auth, client_signer_key) =
                prepare_warm_remote_sync_credentials(&trust_ctx, &resolved_remote, raw_auth)?;
            let (signer_public_key, signer_callback, _callback_guard) =
                if let Some(signer_key) = client_signer_key {
                    let pub_key = signer_key.public_only();
                    let server = remote_signer::RemoteSyncCallbackServer::start_with_reconcile(
                        signer_key,
                        daemon_auth.as_ref().and_then(|a| a.cert.as_ref()),
                        daemon_auth
                            .as_ref()
                            .map_or(&[][..], |a| a.cert_chain.as_slice()),
                        &resolved_remote,
                        trust_ctx,
                        reconcile,
                    )?;
                    let desc = server.descriptor();
                    (Some(pub_key), Some(desc), Some(server))
                } else {
                    (None, None, None)
                };
            let resp = svc_client
                .remote_sync(
                    &canonical_store,
                    &caller_signer,
                    None,
                    &DaemonRemoteSyncRequest {
                        remote: resolved_remote,
                        max_retries,
                        work_dir: resolved_lens,
                        trusted_keys: parsed_keys,
                        trusted_cas: parsed_cas,
                        auth: daemon_auth,
                        signer_public_key,
                        signer_callback,
                        reconcile_mixed: reconcile,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            (resp.stats, resp.updated_files.zip(resp.preserved_files))
        } else {
        let (client, cached_ctx) = match prechecked_client {
            Some((ref prev_root, client)) if prev_root == store_root => (client, prechecked_ctx),
            _ => (daemon::active_owner(store_root)?, None),
        };
        if let Some(ref client) = client {
            let (parsed_keys, parsed_cas) =
                bridge::parse_trusted_keys_and_cas(&trusted_keys, &trusted_cas)?;
            let trust_ctx = ket_workspace::remote::RemoteSyncTrustContext::load_readonly(
                store_root,
                &parsed_keys,
                &parsed_cas,
            )?;
            let ctx = match cached_ctx {
                Some(ctx) => ctx,
                None => client.workspace_context_typed().map_err(cli_contract::map_workspace_err)?,
            };
            if ctx.workspace_id != trust_ctx.workspace_id {
                return Err(format!(
                    "Active daemon workspaceId '{}' does not match local workspace '{}'",
                    ctx.workspace_id, trust_ctx.workspace_id
                ));
            }
            let resolved_remote = trust_ctx.resolve_remote(&remote_target);
            if let Some(ref daemon_origin) = bare_origin_daemon_url {
                if trust_ctx.remotes.get("origin") != Some(daemon_origin) {
                    return Err(
                        "Active daemon origin remote disagrees with authenticated local workspace config"
                            .into(),
                    );
                }
            }
            let raw_auth = auth.resolve_for(&resolved_remote)?;
            let (daemon_auth, client_signer_key) =
                prepare_warm_remote_sync_credentials(&trust_ctx, &resolved_remote, raw_auth)?;
            let (signer_public_key, signer_callback, _callback_guard) =
                if let Some(signer_key) = client_signer_key {
                    let pub_key = signer_key.public_only();
                    let server = remote_signer::RemoteSyncCallbackServer::start_with_reconcile(
                        signer_key,
                        daemon_auth.as_ref().and_then(|a| a.cert.as_ref()),
                        daemon_auth
                            .as_ref()
                            .map_or(&[][..], |a| a.cert_chain.as_slice()),
                        &resolved_remote,
                        trust_ctx,
                        reconcile,
                    )?;
                    let desc = server.descriptor();
                    (Some(pub_key), Some(desc), Some(server))
                } else {
                    (None, None, None)
                };
            let resp = client.remote_sync_typed(&DaemonRemoteSyncRequest {
                remote: resolved_remote,
                max_retries,
                work_dir: resolved_lens,
                trusted_keys: parsed_keys,
                trusted_cas: parsed_cas,
                auth: daemon_auth,
                signer_public_key,
                signer_callback,
                reconcile_mixed: reconcile,
            }).map_err(cli_contract::map_workspace_err)?;
            (resp.stats, resp.updated_files.zip(resp.preserved_files))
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
            let reconcile_mode = if reconcile {
                ket_workspace::remote::MixedReconcileMode::Explicit
            } else {
                ket_workspace::remote::MixedReconcileMode::FailClosed
            };
            let stats = ket_workspace::remote::sync_target_with_reconcile(
                &mut ws,
                &remote_target,
                auth.as_ref(),
                max_retries,
                reconcile_mode,
            )?;
            let lens_sync = if let Some(ref lens_dir) = resolved_lens {
                let snapshot = capture_lens_projection_snapshot(
                    &mut ws,
                    None,
                    "Workspace advanced during sync. Retry ket sync.",
                )?;
                snapshot.ensure_in_place_lens(lens_dir)?;
                Some(snapshot.sync_human_lens(lens_dir)?)
            } else {
                None
            };
            (stats, lens_sync)
        }
        };
        drop(work_guard);
        if cli_contract::is_json() {
            let mut val = serde_json::to_value(&stats).map_err(|e| e.to_string())?;
            if let Some((updated, preserved)) = lens_sync {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("updatedCount".into(), json!(updated.len()));
                    obj.insert("preservedLocalCount".into(), json!(preserved.len()));
                    obj.insert("updatedFiles".into(), json!(updated));
                    obj.insert("preservedLocalFiles".into(), json!(preserved));
                }
            }
            cli_contract::emit_json_value(&val)?;
        } else if !cli_contract::is_quiet() {
            if stats.reconciled_entries > 0 {
                println!(
                    "Synced remote -> {} (pulled={}, pushed={}, rebased={}, reconciled={}, superpositions={}, conflicts={})",
                    stats.frontier,
                    stats.new_entries,
                    stats.pushed_entries,
                    stats.rebased_patches,
                    stats.reconciled_entries,
                    stats.superpositions,
                    stats.conflicts
                );
            } else {
                println!(
                    "Synced remote -> {} (pulled={}, pushed={}, rebased={}, superpositions={}, conflicts={})",
                    stats.frontier,
                    stats.new_entries,
                    stats.pushed_entries,
                    stats.rebased_patches,
                    stats.superpositions,
                    stats.conflicts
                );
            }
            if let Some((updated, preserved)) = lens_sync {
                println!(
                    "Updated local lens (updated={}, preservedLocal={})",
                    updated.len(),
                    preserved.len()
                );
            }
            if stats.superpositions > 0 || stats.conflicts > 0 {
                println!(
                    "Next: inspect conflicts with `ket status` and `ket diff`, then resolve with `ket resolve <target> --from-lens`."
                );
            }
        }
    } else {
        let disc_guard =
            ket_core::startup_profile_guard("cli.discovery", || "cmd=sync mode=local".to_owned());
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
        drop(disc_guard);
        let store_root = resolved_store.as_deref().unwrap_or(&resolved_src);
        let service_backend = service::select_backend_for_store(
            store_root,
            Some(&resolved_work),
            None,
            None,
            None,
        )?;
        let work_guard =
            ket_core::startup_profile_guard("cli.command_work", || "cmd=sync mode=local".to_owned());
        let filesystem_policy = ket_lang::MaterializerConfig::from_env().policy;
        let (frontier, updated, preserved, materialization) = if let service::SelectedStoreBackend::PerUserService {
            client: svc_client,
            store: canonical_store,
            signer: caller_signer,
        } = service_backend
        {
            let resp = svc_client
                .sync_worktree(
                    &canonical_store,
                    &caller_signer,
                    &DaemonSyncWorktreeRequest {
                        work_dir: resolved_work.clone(),
                        expected_revision: prechecked_revision,
                        only_if_behind: false,
                        refresh_conflicts: false,
                        ensure_in_place: true,
                        filesystem_policy,
                    },
                    &ket_daemon::SystemClock::new(),
                )
                .map_err(cli_contract::map_workspace_err)?;
            (resp.frontier, resp.updated, resp.preserved, resp.materialization)
        } else {
        let client = match prechecked_client {
            Some((ref prev_root, client)) if prev_root == store_root => client,
            _ => daemon::active_owner(store_root)?,
        };
        if let Some(ref client) = client {
            let resp = client.sync_worktree_typed(&DaemonSyncWorktreeRequest {
                work_dir: resolved_work.clone(),
                expected_revision: prechecked_revision,
                only_if_behind: false,
                refresh_conflicts: false,
                ensure_in_place: true,
                filesystem_policy,
            }).map_err(cli_contract::map_workspace_err)?;
            (resp.frontier, resp.updated, resp.preserved, resp.materialization)
        } else {
            let mut ws = match standalone_ws {
                Some(ws) => ws,
                None => Box::new(KetWorkspaceServer::new(
                    &resolved_src,
                    resolved_store,
                    McpProfile::Full,
                )?),
            };
            let snapshot = capture_lens_projection_snapshot(
                &mut ws,
                prechecked_revision.as_deref(),
                "Workspace advanced during sync. Retry ket sync.",
            )?;
            snapshot.ensure_in_place_lens(&resolved_work)?;
            let mat_opts =
                ket_workspace::LensMaterializeOptions::from_env().with_policy(filesystem_policy);
            let (updated, preserved, summary) =
                snapshot.sync_human_lens_with_options(&resolved_work, &mat_opts)?;
            (snapshot.frontier, updated, preserved, Some(summary))
        }
        };
        drop(work_guard);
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
                "materialization": materialization,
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

fn run(cli: Cli, startup_start: std::time::Instant) -> Result<(), String> {
    if !matches!(
        cli.command,
        Commands::Serve(_)
            | Commands::AgentProxy(_)
            | Commands::Daemon(_)
            | Commands::Config(_)
            | Commands::ProbeWorker { .. }
            | Commands::GenesisWorker { .. }
            | Commands::Scan { .. }
    ) {
        ket_workspace::workspace::use_probe_process()?;
    }
    ket_core::startup_profile_span("cli.startup", startup_start, "");
    let _total_guard = ket_core::startup_profile_guard("cli.total", String::new);
    match cli.command {
        Commands::Scan { directory, rev } => {
            let report = ket_workspace::range::inventory::scan::scan(&directory, rev.as_deref());
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            if report.is_fatal() {
                return Err(CliError::new(ErrorCode::VerificationFailed, "offline scan failed").into_tagged_string());
            }
        }
        Commands::SuperpositionPolicy(args) => {
            service::fail_closed_if_service_enabled(
                "superposition-policy",
                Some(args.store.as_deref().unwrap_or(&args.src)),
                None,
            )?;
            let bytes = std::fs::read(&args.file).map_err(|e| e.to_string())?;
            let policy = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            return KetWorkspaceServer::new(args.src, args.store, McpProfile::Full)?
                .set_superposition_policy(policy);
        }
        Commands::ProbeWorker { source, store } => {
            return ket_workspace::workspace::run_probe_worker(&source, &store)
        }
        Commands::GenesisWorker { source, store } => {
            return ket_workspace::workspace::run_genesis_worker_for_exit(&source, &store)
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
                if service::effective_service_mode(Some(&root), None)?
                    == ket_daemon::service_ipc::ServiceModePolicy::Enabled
                {
                    let (_, caller_signer) = service::resolve_caller_signer_for_store(
                        &root, None, None, None, None,
                    )?;
                    service::caller_key_and_cert_json(&caller_signer)?.0
                } else {
                    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)?;
                    daily::signer(&ws)?
                }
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
            let (cfg, key, kp) = ket_workspace::workspace::init_with_plugins(
                store_root,
                actor.as_deref(),
                None,
                &mode,
                tracks_cfg,
                pins,
            )?;
            if store.is_none() {
                let mut ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
                let _lens_lock = ket_workspace::LensLock::acquire(&src_dir)?;
                ws.with_snapshot(|_| Ok(()))?;
                daily::initialize(&ws)?;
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
                lazy_assets,
                hydrate_assets,
                projection,
                projection_config,
            } = *args;
            let explicit_mode = projection
                .as_deref()
                .map(ket_core::ProjectionMode::parse_mode)
                .transpose()?;
            let explicit_canonical_cfg = projection_config
                .as_deref()
                .map(load_canonical_projection_config)
                .transpose()?;
            let materialization_mode = if !hydrate_assets.is_empty() {
                ket_workspace::LensMaterializationMode::Selective {
                    hydrate_node_ids: std::collections::BTreeSet::new(),
                    hydrate_paths: hydrate_assets.into_iter().collect(),
                }
            } else if lazy_assets {
                ket_workspace::LensMaterializationMode::Lazy
            } else {
                ket_workspace::LensMaterializationMode::Eager
            };
            let filesystem_policy = ket_lang::MaterializerConfig::from_env().policy;
            let open_store_root = store.as_deref().unwrap_or(&src_dir);
            if explicit_mode.is_none() && explicit_canonical_cfg.is_none() {
                if let service::SelectedStoreBackend::PerUserService {
                    client: svc_client,
                    store: canonical_store,
                    signer: caller_signer,
                } = service::select_backend_for_store(
                    open_store_root,
                    Some(&work_dir),
                    None,
                    None,
                    None,
                )? {
                    let abs_work = if work_dir.is_absolute() {
                        work_dir.clone()
                    } else {
                        std::env::current_dir()
                            .map_err(|e| e.to_string())?
                            .join(&work_dir)
                    };
                    let resp = svc_client
                        .open_lens(
                            &canonical_store,
                            &caller_signer,
                            &ket_daemon::user_service::LensOpenRequest {
                                work_dir: abs_work,
                                materialization_mode,
                                filesystem_policy,
                            },
                            &ket_daemon::SystemClock::new(),
                        )
                        .map_err(cli_contract::map_workspace_err)?;
                    if cli_contract::is_json() {
                        cli_contract::emit_json_value(&resp)?;
                    } else if !cli_contract::is_quiet() {
                        println!(
                            "Opened local Lens at {} ({} files @ {})",
                            work_dir.display(),
                            resp["files"].as_u64().unwrap_or(0),
                            resp["baseFrontier"].as_str().unwrap_or("F0")
                        );
                        println!(
                            "Next: edit files in {} and run `ket check` or `ket land`.",
                            work_dir.display()
                        );
                    }
                    return Ok(());
                }
            }
            let mut ws = KetWorkspaceServer::new(&src_dir, store, McpProfile::Full)?;
            let snapshot = capture_lens_projection_snapshot(&mut ws, None, "")?;
            let mut mat_opts =
                ket_workspace::LensMaterializeOptions::from_env().with_policy(filesystem_policy);
            if explicit_mode == Some(ket_core::ProjectionMode::Canonical) {
                mat_opts.projection_mode = ket_workspace::LensProjectionMode::Canonical;
            }
            if let Some(cfg) = explicit_canonical_cfg {
                mat_opts.canonical_projection = Some(cfg);
            }
            let binding = ket_workspace::LensBinding {
                store_root: Some(snapshot.store_root.clone()),
                source_dir: Some(snapshot.source_dir.clone()),
                ..ket_workspace::LensBinding::default()
            };
            let (manifest, summary) = snapshot.materialize_lens_with_options(
                &work_dir,
                Some(binding),
                &materialization_mode,
                &mat_opts,
            )?;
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
                    "materialization": summary,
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
                operation_id,
                max_retries,
                fresh,
                unsafe_unsandboxed_witnesses,
            } = *args;
            let as_json = cli_contract::is_json();
            let land_result = (|| -> Result<ket_workspace::LensLandReport, String> {
                let (
                    effective_work_dir,
                    effective_src,
                    effective_store,
                    manifest,
                    effective_unsandboxed,
                ) = {
                    let _disc_guard = ket_core::startup_profile_guard("cli.discovery", || {
                        "cmd=land".to_owned()
                    });
                    let discovered = match work_dir.as_deref() {
                        Some(dir) => daily::discover_lens_from(dir)?,
                        None => daily::discover_lens_cwd()?,
                    };
                    let (effective_work_dir, effective_src, effective_store, manifest) =
                        if let Some(lens) = discovered {
                            let resolved_store =
                                store.or_else(|| lens.manifest.store_root.clone());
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
                            let resolved_work =
                                daily::work_dir(work_dir.or_else(|| src.clone()))?;
                            let resolved_src = src.unwrap_or_else(|| resolved_work.clone());
                            (resolved_work, resolved_src, store, None)
                        };
                    let mut land_flags = Vec::new();
                    if unsafe_unsandboxed_witnesses {
                        land_flags.push((
                            "sandbox.allowUnsandboxed".to_string(),
                            "--unsafe-unsandboxed-witnesses".to_string(),
                            ket_core::ConfigValue::Bool(true),
                        ));
                    }
                    let land_cfg_paths = ket_core::ConfigPaths::discover(
                        Some(effective_store.as_deref().unwrap_or(&effective_src)),
                        Some(&effective_work_dir),
                        |k| std::env::var(k).ok(),
                    );
                    let resolved_land_cfg =
                        ket_core::resolve_config_strict(&land_cfg_paths, &land_flags)?;
                    let effective_unsandboxed = resolved_land_cfg
                        .value("sandbox.allowUnsandboxed")
                        .and_then(ket_core::ConfigValue::as_bool)
                        .unwrap_or(false);
                    (
                        effective_work_dir,
                        effective_src,
                        effective_store,
                        manifest,
                        effective_unsandboxed,
                    )
                };
                let land_store_root = effective_store.as_deref().unwrap_or(&effective_src);
                let service_backend = service::select_backend_for_store(
                    land_store_root,
                    Some(&effective_work_dir),
                    manifest.as_ref(),
                    key_file.as_deref(),
                    cert_file.as_deref(),
                )?;
                let _work_guard =
                    ket_core::startup_profile_guard("cli.command_work", || "cmd=land".to_owned());
                let parsed_correlation = correlation.parse()?;
                let report = if let service::SelectedStoreBackend::PerUserService {
                    client: svc_client,
                    store: canonical_store,
                    signer: caller_signer,
                } = service_backend
                {
                    land_via_user_service(
                        &svc_client,
                        &canonical_store,
                        &caller_signer,
                        &effective_work_dir,
                        manifest.as_ref(),
                        &message,
                        actor,
                        &parsed_correlation,
                        key_file.as_deref(),
                        cert_file.as_deref(),
                        operation_id.as_deref(),
                        max_retries,
                        fresh,
                        effective_unsandboxed,
                    )?
                } else {
                let client = daemon::active_owner(land_store_root)?;
                if let Some(ref client) = client {
                    land_via_active_daemon(
                        client,
                        land_store_root,
                        &effective_work_dir,
                        manifest.as_ref(),
                        &message,
                        actor,
                        &parsed_correlation,
                        key_file.as_deref(),
                        cert_file.as_deref(),
                        operation_id.as_deref(),
                        max_retries,
                        fresh,
                        effective_unsandboxed,
                    )?
                } else {
                    let cancel_flag = ket_lang::CancelFlag::new();
                    let mut ws =
                        KetWorkspaceServer::new(&effective_src, effective_store, McpProfile::Full)?
                            .with_unsafe_unsandboxed_witnesses(effective_unsandboxed)
                            .with_verification_cancel_flag(cancel_flag);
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
                    let retry_policy = max_retries.map(|m| CommitRetryPolicy {
                        max_retries: m,
                        ..CommitRetryPolicy::default()
                    });
                    let options = LensLandOptions {
                        goal_id: parsed_correlation.goal_id,
                        session_id: parsed_correlation.session_id,
                        metadata: parsed_correlation.metadata,
                        signer: Some(signer_key),
                        cert,
                        operation_id,
                        retry_policy,
                        target_track: None,
                        fresh,
                        diagnostic_options: cli_contract::diagnostic_options(),
                    };
                    land_human_lens_with_options(
                        &effective_work_dir,
                        &mut ws,
                        &effective_actor,
                        &message,
                        None,
                        &options,
                    )?
                }
                };
                if report.ok || !report.landed_patches.is_empty() {
                    daily::after_land(&effective_work_dir, &report.files)?;
                }
                Ok(report)
            })();
            match land_result {
                Ok(report) => {
                    let failure_code = match report.error_code().map(ErrorCode::from) {
                        Some(ErrorCode::VerificationFailed) => {
                            let msgs = report.verification_failures.iter().flat_map(|vf| {
                                vf.type_errors
                                    .iter()
                                    .map(String::as_str)
                                    .chain(
                                        vf.witness_results
                                            .iter()
                                            .filter(|w| !w.passed)
                                            .filter_map(|w| w.error.as_deref()),
                                    )
                                    .chain(vf.detail.as_deref())
                            });
                            Some(cli_contract::classify_verification_messages(msgs))
                        }
                        other => other,
                    };
                    let next_steps = match failure_code {
                        None => Vec::new(),
                        Some(ErrorCode::Conflict)
                            if report.status == LensLandStatus::Superposition =>
                        {
                            vec![
                                "Inspect competing variants with `ket diff` and resolve with `ket resolve <target> --from-lens` or `--take <N>`.".into(),
                            ]
                        }
                        Some(ErrorCode::Conflict) => vec![
                            "Run `ket diff` and `ket sync` to inspect and reconcile concurrent changes, then retry `ket land`.".into(),
                        ],
                        Some(ErrorCode::StaleState) => vec![
                            "Concurrent writers advanced the frontier during verification; retry `ket land` (or raise `--max-retries`).".into(),
                        ],
                        Some(ErrorCode::MissingDependency)
                            if report.status == LensLandStatus::DepsChanged =>
                        {
                            vec![
                                "Run `ket deps sync` to synchronize local dependencies, then retry `ket land`.".into(),
                            ]
                        }
                        Some(ErrorCode::MissingDependency) => vec![
                            "Run `ket doctor` to diagnose missing external tools or sandbox prerequisites, then retry `ket land`.".into(),
                        ],
                        Some(ErrorCode::ResourceLimit) => vec![
                            "Reduce asset size or update configured limits, then retry `ket land`.".into(),
                        ],
                        Some(ErrorCode::Cancelled) => vec![
                            "Command was cancelled by signal; run `ket status` or `ket fsck` before retrying.".into(),
                        ],
                        Some(_) => vec![
                            "Fix the verification errors and re-run `ket check` before `ket land`.".into(),
                        ],
                    };
                    if failure_code == Some(ErrorCode::Cancelled) || cli_contract::is_cancelled() {
                        return Err(CliError::cancelled("Command cancelled by signal")
                            .with_next_step(
                                "Run `ket status` or `ket fsck` to confirm workspace state before retrying.",
                            )
                            .into_tagged_string());
                    }
                    if as_json {
                        let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                        cli_contract::attach_json_diagnostics_and_explanation(
                            &mut val,
                            report.explanation.as_ref(),
                            report.diagnostics.as_ref(),
                        );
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
                        if let Some(exp) = report.explanation {
                            err = err.with_explanation(exp);
                        }
                        if let Some(diag) = report.diagnostics {
                            err = err.with_diagnostics(diag);
                        }
                        return Err(err.into_tagged_string());
                    } else {
                        if !cli_contract::is_quiet() {
                            if let Some(ref cs_id) = report.change_set_id {
                                println!(
                                    "Landed {} patch(es) in change set {cs_id} from {} file(s) -> {}",
                                    report.landed_patches.len(),
                                    report.files.len(),
                                    report.frontier
                                );
                            } else {
                                println!(
                                    "Landed {} patch(es) from {} file(s) -> {}",
                                    report.landed_patches.len(),
                                    report.files.len(),
                                    report.frontier
                                );
                            }
                            for id in report.landed_patches {
                                println!("  {id}");
                            }
                        }
                        if let Some(ref exp) = report.explanation {
                            cli_contract::emit_human_explanation(exp, false);
                        }
                        if let Some(ref diag) = report.diagnostics {
                            cli_contract::emit_human_diagnostics(diag);
                        }
                    }
                }
                Err(err) => {
                    return Err(err);
                }
            }
        }
        Commands::Sync(args) => return run_sync(*args),
        Commands::Deps(args) => return args.run(),
        Commands::Derive(args) => ket_lang::derived::regenerate(Path::new("."), &args.sidecar)?,
        Commands::Check(args) => {
            let CheckArgs {
                dir,
                src,
                store,
                against_frontier,
                local,
                no_against_frontier,
                fresh,
                actor,
                correlation,
                key_file,
                cert_file,
                unsafe_unsandboxed_witnesses,
            } = *args;
            let as_json = cli_contract::is_json();
            let local_only = local || no_against_frontier;
            let parsed_correlation = correlation.parse()?;
            let (discovered_lens, effective_store, ws_root, resolved_check_cfg, allow_unsandboxed) = {
                let _disc_guard =
                    ket_core::startup_profile_guard("cli.discovery", || "cmd=check".to_owned());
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
                let mut check_flags = Vec::new();
                if unsafe_unsandboxed_witnesses {
                    check_flags.push((
                        "sandbox.allowUnsandboxed".to_string(),
                        "--unsafe-unsandboxed-witnesses".to_string(),
                        ket_core::ConfigValue::Bool(true),
                    ));
                }
                if against_frontier {
                    check_flags.push((
                        "check.againstFrontier".to_string(),
                        "--against-frontier".to_string(),
                        ket_core::ConfigValue::Bool(true),
                    ));
                } else if local_only {
                    check_flags.push((
                        "check.againstFrontier".to_string(),
                        "--no-against-frontier".to_string(),
                        ket_core::ConfigValue::Bool(false),
                    ));
                }
                let check_cfg_paths = ket_core::ConfigPaths::discover(
                    effective_store.as_deref().or(ws_root.as_deref()),
                    discovered_lens.as_ref().map(|l| l.lens_root.as_path()),
                    |k| std::env::var(k).ok(),
                );
                let resolved_check_cfg =
                    ket_core::resolve_config_strict(&check_cfg_paths, &check_flags)?;
                let allow_unsandboxed = resolved_check_cfg
                    .value("sandbox.allowUnsandboxed")
                    .and_then(ket_core::ConfigValue::as_bool)
                    .unwrap_or(false);
                (
                    discovered_lens,
                    effective_store,
                    ws_root,
                    resolved_check_cfg,
                    allow_unsandboxed,
                )
            };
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
                let configured_against_frontier = resolved_check_cfg
                    .value("check.againstFrontier")
                    .and_then(ket_core::ConfigValue::as_bool)
                    .unwrap_or(true);
                let run_against_frontier = if local_only {
                    false
                } else if against_frontier {
                    true
                } else {
                    has_lens && configured_against_frontier
                };
                let check_store_root = effective_store.as_deref().unwrap_or(&root);
                let service_backend = service::select_backend_for_store(
                    check_store_root,
                    has_lens.then_some(lens_dir),
                    discovered_lens.as_ref().map(|l| &l.manifest),
                    key_file.as_deref(),
                    cert_file.as_deref(),
                )?;
                let report = if let service::SelectedStoreBackend::PerUserService {
                    client: svc_client,
                    store: canonical_store,
                    signer: caller_signer,
                } = service_backend
                {
                    let effective_cert = service::caller_cert(&caller_signer);
                    let effective_actor = actor
                        .or_else(|| Some(caller_signer.actor_id().to_owned()));
                    let dry_req = ket_daemon::user_service::DryCheckRequest {
                        lens_dir: lens_dir.to_path_buf(),
                        against_frontier: run_against_frontier,
                        fresh,
                        actor_id: effective_actor,
                        cert: effective_cert,
                        goal_id: parsed_correlation.goal_id,
                        session_id: parsed_correlation.session_id,
                        metadata: parsed_correlation.metadata,
                        target_track: None,
                        priority: None,
                        diagnostic_options: cli_contract::diagnostic_options(),
                    };
                    svc_client
                        .dry_check(
                            &canonical_store,
                            &caller_signer,
                            &dry_req,
                            &ket_daemon::SystemClock::new(),
                        )
                        .map_err(cli_contract::map_workspace_err)?
                } else {
                let _active_daemon = daemon::active_owner(check_store_root)?;
                let mut ws =
                    KetWorkspaceServer::open_for_inspection(root.clone(), effective_store)?
                        .with_unsafe_unsandboxed_witnesses(allow_unsandboxed);
                let report = {
                    let _work_guard = ket_core::startup_profile_guard("cli.command_work", || {
                        "cmd=check".to_owned()
                    });
                    let loaded_manifest = discovered_lens
                        .as_ref()
                        .map(|l| l.manifest.clone())
                        .or_else(|| {
                            has_lens
                                .then(|| ket_workspace::LocalLensManifest::load(lens_dir).ok())
                                .flatten()
                        });
                    let (effective_actor, effective_cert) = daily::resolve_check_identity(
                        &ws,
                        has_lens.then_some(lens_dir),
                        loaded_manifest.as_ref(),
                        actor.as_deref(),
                        key_file.as_deref(),
                        cert_file.as_deref(),
                    )?;
                    let check_options = LensCheckOptions {
                        scope: if run_against_frontier {
                            CandidateScopeMode::Frontier
                        } else {
                            CandidateScopeMode::LocalOnly
                        },
                        fresh,
                        actor_id: effective_actor,
                        cert: effective_cert,
                        goal_id: parsed_correlation.goal_id,
                        session_id: parsed_correlation.session_id,
                        metadata: parsed_correlation.metadata,
                        target_track: None,
                        diagnostic_options: cli_contract::diagnostic_options(),
                    };
                    match prepare_dry_check_human_lens(lens_dir, &mut ws, &check_options)? {
                        PreparedLensDryCheck::Immediate(report) => *report,
                        PreparedLensDryCheck::NeedsVerification(job) => job.execute()?,
                    }
                };
                report
                };
                let typed_code = report.error_code().map(ErrorCode::from);
                let failure_code = if typed_code == Some(ErrorCode::VerificationFailed) {
                    let msgs = report
                        .verification
                        .type_errors
                        .iter()
                        .map(String::as_str)
                        .chain(
                            report
                                .verification
                                .witness_results
                                .iter()
                                .filter(|w| !w.passed)
                                .filter_map(|w| w.error.as_deref()),
                        )
                        .chain(
                            report
                                .verification
                                .sandbox
                                .as_ref()
                                .and_then(|s| s.detail.as_deref()),
                        );
                    Some(cli_contract::classify_verification_messages(msgs))
                } else {
                    typed_code
                };
                let next_steps: Vec<String> = match failure_code {
                    None => Vec::new(),
                    Some(ErrorCode::PermissionDenied) => vec![
                        "Verify actor credentials, certificate scope, and workspace capability policy, then re-run `ket check`.".into(),
                    ],
                    Some(ErrorCode::MissingDependency)
                        if report.status.as_deref() == Some("deps_changed") =>
                    {
                        vec![
                            "Run `ket deps sync` to update local dependencies, then re-run `ket check`.".into(),
                        ]
                    }
                    Some(ErrorCode::MissingDependency) => vec![
                        "Run `ket doctor` to diagnose missing external tools or sandbox prerequisites, then re-run `ket check`.".into(),
                    ],
                    Some(ErrorCode::Conflict) => vec![
                        "Inspect conflicts with `ket diff` and sync with `ket sync`, then re-run `ket check`.".into(),
                    ],
                    Some(ErrorCode::ResourceLimit) => vec![
                        "Reduce asset size or update `ket.assets` size budgets, then re-run `ket check`.".into(),
                    ],
                    Some(ErrorCode::Cancelled) => vec![
                        "Command was cancelled by signal; run `ket status` or `ket fsck` before retrying.".into(),
                    ],
                    Some(_) => vec![
                        "Fix the reported type or witness failures, then re-run `ket check` before `ket land`.".into(),
                    ],
                };
                if failure_code == Some(ErrorCode::Cancelled) || cli_contract::is_cancelled() {
                    return Err(CliError::cancelled("Command cancelled by signal")
                        .with_next_step(
                            "Run `ket status` or `ket fsck` to confirm workspace state before retrying.",
                        )
                        .into_tagged_string());
                }
                if as_json {
                    let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                    cli_contract::attach_json_diagnostics_and_explanation(
                        &mut val,
                        report.explanation.as_ref(),
                        report.diagnostics.as_ref(),
                    );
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
                    let mut errors = Vec::new();
                    if let Some(ref denial) = report.policy_denial {
                        errors.push(denial.clone());
                    }
                    errors.extend(report.verification.type_errors.iter().cloned());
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
                    if let Some(exp) = report.explanation {
                        err = err.with_explanation(exp);
                    }
                    if let Some(diag) = report.diagnostics {
                        err = err.with_diagnostics(diag);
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
                if let Some(ref exp) = report.explanation {
                    cli_contract::emit_human_explanation(exp, false);
                }
                if let Some(ref diag) = report.diagnostics {
                    cli_contract::emit_human_diagnostics(diag);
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
            let diag_opts = cli_contract::diagnostic_options();
            let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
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
            let policy = ket_workspace::apply_sandbox_config(
                SandboxPolicy::default().with_unsafe_allow_unsandboxed(allow_unsandboxed),
                &resolved_check_cfg,
            ).with_bypass_verification_cache(fresh);
            let result =
                registry.verify_polyglot_graph_with_sandbox(&project.graph, &[], &policy)?;
            if cli_contract::is_cancelled() {
                return Err(CliError::cancelled("Command cancelled by signal")
                    .with_next_step("Re-run `ket check` when ready.")
                    .into_tagged_string());
            }
            let (fallback_exp, fallback_diag) = if let Some(start) = diag_start {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                let reg = cli_contract::build_cli_redaction_registry();
                let exp = diag_opts.wants_explain().then(|| {
                    let outcome = if result.ok {
                        ket_core::DecisionOutcome::Verified
                    } else {
                        ket_core::DecisionOutcome::BlockedVerification
                    };
                    let mut exp = ket_core::DecisionExplanation::new(
                        "check",
                        outcome,
                        if result.ok {
                            "Local non-workspace directory check passed."
                        } else {
                            "Local non-workspace directory check failed."
                        },
                    );
                    exp.reuse_and_invalidation = Some(ket_core::EvidenceExplanation::from_summary(
                        &result.timings.evidence,
                        result.timings.cache_hits,
                        result.timings.cache_misses,
                        fresh,
                    ));
                    if let Some(ref sb) = result.sandbox {
                        exp.resource_constraints =
                            Some(ket_core::ResourceConstraintsExplanation::from_sandbox(sb));
                    }
                    exp.push_uncertainty(ket_core::DecisionUncertainty {
                        code: "no_semantic_workspace".to_owned(),
                        scope: "check".to_owned(),
                        reason: "Directory is not inside an initialized .ket workspace.".to_owned(),
                        impact: "Frontier reconciliation, causal conflict checks, and registered witness provenance were not evaluated.".to_owned(),
                    });
                    if !result.ok {
                        exp.push_remediation("Fix the reported type or witness failures, then re-run `ket check`.");
                    }
                    exp.redact(&reg);
                    exp
                });
                let diag = diag_opts.wants_verbose().then(|| {
                    let mut d = ket_core::VerboseDiagnostics::new("check", diag_opts, "standalone");
                    d.timings.total_ms = elapsed_ms;
                    d.timings.projection_ms = Some(result.timings.projection_ms);
                    d.timings.typecheck_ms = Some(result.timings.typecheck_ms);
                    d.timings.witnesses_ms = Some(result.timings.witnesses_ms);
                    d.timings.verification_total_ms = Some(result.timings.total_ms);
                    d.timings.runner_breakdown.clone_from(&result.timings.runner_breakdown);
                    d.cache_summary = Some(ket_core::CacheDiagnosticsSummary {
                        hits: result.timings.cache_hits,
                        misses: result.timings.cache_misses,
                        checks_executed: result.timings.evidence.checks_executed,
                        checks_reused: result.timings.evidence.checks_reused,
                        checks_bypassed: result.timings.evidence.checks_bypassed,
                        tampered_or_corrupt_rejected: result.timings.evidence.tampered_or_corrupt_rejected,
                        fresh_bypass: fresh,
                    });
                    d.backend_notes.push("mode=standalone_no_workspace".to_owned());
                    if let Some(ref mut deep) = d.deep {
                        deep.sandbox.clone_from(&result.sandbox);
                        deep.evidence_decisions = result
                            .timings
                            .evidence
                            .decisions
                            .iter()
                            .take(ket_core::MAX_EXPLAIN_EVIDENCE_DECISIONS)
                            .cloned()
                            .collect();
                        deep.redaction_applied = true;
                    }
                    d.redact(&reg);
                    d
                });
                (exp, diag)
            } else {
                (None, None)
            };
            if as_json {
                let mut val = json!({
                    "ok": result.ok,
                    "dryRun": true,
                    "checkedAgainstFrontier": false,
                    "fresh": fresh,
                    "verification": result,
                });
                cli_contract::attach_json_diagnostics_and_explanation(
                    &mut val,
                    fallback_exp.as_ref(),
                    fallback_diag.as_ref(),
                );
                if !result.ok {
                    let msgs = result
                        .type_errors
                        .iter()
                        .map(String::as_str)
                        .chain(
                            result
                                .witness_results
                                .iter()
                                .filter(|w| !w.passed)
                                .filter_map(|w| w.error.as_deref()),
                        )
                        .chain(result.sandbox.as_ref().and_then(|s| s.detail.as_deref()));
                    let code = cli_contract::classify_verification_messages(msgs);
                    let next_steps = match code {
                        ErrorCode::MissingDependency => vec![
                            "Run `ket doctor` to diagnose missing external tools or sandbox prerequisites, then re-run `ket check`.".into(),
                        ],
                        ErrorCode::Cancelled => vec![
                            "Command was cancelled by signal; re-run `ket check` when ready.".into(),
                        ],
                        _ => vec![
                            "Fix the reported type or witness failures, then re-run `ket check`.".into(),
                        ],
                    };
                    cli_contract::enrich_negative_json_report(&mut val, code, &next_steps);
                    cli_contract::emit_json_value(&val)?;
                    return Err(CliError::new(code, "ket check failed")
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
                let code = {
                    let msgs = result
                        .type_errors
                        .iter()
                        .map(String::as_str)
                        .chain(
                            result
                                .witness_results
                                .iter()
                                .filter(|w| !w.passed)
                                .filter_map(|w| w.error.as_deref()),
                        )
                        .chain(result.sandbox.as_ref().and_then(|s| s.detail.as_deref()));
                    cli_contract::classify_verification_messages(msgs)
                };
                let mut errors = result.type_errors;
                errors.extend(result.witness_results.into_iter().filter_map(|w| w.error));
                let next = match code {
                    ErrorCode::MissingDependency => {
                        "Run `ket doctor` to diagnose missing external tools or sandbox prerequisites, then re-run `ket check`."
                    }
                    ErrorCode::Cancelled => {
                        "Command was cancelled by signal; re-run `ket check` when ready."
                    }
                    _ => "Fix the reported type or witness failures, then re-run `ket check`.",
                };
                let mut err = CliError::new(code, errors.join("\n")).with_next_step(next);
                if let Some(exp) = fallback_exp {
                    err = err.with_explanation(exp);
                }
                if let Some(diag) = fallback_diag {
                    err = err.with_diagnostics(diag);
                }
                return Err(err.into_tagged_string());
            }
            if !cli_contract::is_quiet() {
                println!("Checked {}", dir.display());
            }
            if let Some(ref exp) = fallback_exp {
                cli_contract::emit_human_explanation(exp, false);
            }
            if let Some(ref diag) = fallback_diag {
                cli_contract::emit_human_diagnostics(diag);
            }
        }
        Commands::Daily(command) => return daily::run(*command),
        Commands::Ingest { dir } => {
            let reg = create_default_language_registry();
            let budget = ket_core::IngestBudgetConfig::from_env();
            let res = reg.ingest_polyglot_streaming_summary(&dir, &budget, None)?;
            let _ = reg.retire_idle_workers();
            println!("ket ingest summary (Rust engine):");
            println!("  sourceDir:         {}", dir.display());
            println!("  languagesDetected: {}", res.languages_detected.join(", "));
            println!("  filesIngested:     {}", res.files_ingested);
            println!("  assetsIngested:    {}", res.assets_ingested);
            println!("  nodesExtracted:    {}", res.nodes_extracted);
            println!("  edgesResolved:     {}", res.edges_resolved);
            println!("  polyglotResources: {}", res.polyglot_resources_linked);
        }
        Commands::Export {
            src_dir,
            out_dir,
            projection,
            projection_config,
        } => {
            let explicit_mode = projection
                .as_deref()
                .map(ket_core::ProjectionMode::parse_mode)
                .transpose()?;
            let explicit_cfg = projection_config
                .as_deref()
                .map(load_canonical_projection_config)
                .transpose()?;
            let reg = create_default_language_registry();
            let res = reg.ingest_polyglot_repo(&src_dir)?;
            let canonical_cfg = if let Some(cfg) = explicit_cfg {
                cfg
            } else {
                ket_core::CanonicalProjectionConfig::from_graph(&res.graph)?.unwrap_or_default()
            };
            let effective_mode = explicit_mode.unwrap_or(canonical_cfg.default_mode);
            let proj_opts = if effective_mode.is_canonical() {
                ket_core::CanonicalProjectionOptions::canonical(
                    canonical_cfg,
                    ket_core::CanonicalVisibilityContext::checkout_standard(),
                )?
            } else {
                ket_core::CanonicalProjectionOptions::preserved()
            };
            let written =
                reg.export_polyglot_graph_with_options(&res.graph, &out_dir, &proj_opts)?;
            println!(
                "Exported {} file(s) to {} (mode: {})",
                written.len(),
                out_dir.display(),
                effective_mode.as_str()
            );
        }
        Commands::GitExport(args) => {
            let GitExportArgs {
                src_dir,
                git_dir,
                body_only_policy,
                max_blob_bytes,
                oversized_blob_mode,
                projection,
                projection_config,
            } = *args;
            let projection_mode = projection
                .as_deref()
                .map(ket_core::ProjectionMode::parse_mode)
                .transpose()?
                .unwrap_or(ket_core::ProjectionMode::Preserved);
            let canonical_cfg = projection_config
                .as_deref()
                .map(load_canonical_projection_config)
                .transpose()?;
            let mut export_flags = Vec::new();
            if let Some(ref raw) = body_only_policy {
                let parsed = ket_core::BodyOnlyExportPolicy::parse_policy(raw)?;
                export_flags.push((
                    "gitExport.bodyOnlyPolicy".to_string(),
                    "--body-only-policy".to_string(),
                    ket_core::ConfigValue::String(
                        match parsed {
                            ket_core::BodyOnlyExportPolicy::ContractStubs => "contract-stubs",
                            ket_core::BodyOnlyExportPolicy::Omit => "omit",
                        }
                        .to_string(),
                    ),
                ));
            }
            if let Some(bytes) = max_blob_bytes {
                export_flags.push((
                    "gitExport.maxBlobBytes".to_string(),
                    "--max-blob-bytes".to_string(),
                    ket_core::ConfigValue::U64(bytes),
                ));
            }
            if let Some(ref raw) = oversized_blob_mode {
                let parsed = ket_core::OversizedBlobMode::parse_mode(raw)?;
                export_flags.push((
                    "gitExport.oversizedBlobMode".to_string(),
                    "--oversized-blob-mode".to_string(),
                    ket_core::ConfigValue::String(
                        match parsed {
                            ket_core::OversizedBlobMode::FailClosed => "fail-closed",
                            ket_core::OversizedBlobMode::SkipWithManifest => "skip-with-manifest",
                            ket_core::OversizedBlobMode::GitLfsPointer => "git-lfs-pointer",
                        }
                        .to_string(),
                    ),
                ));
            }
            let cfg_paths = ket_core::ConfigPaths::discover(Some(&src_dir), None, |k| {
                std::env::var(k).ok()
            });
            let resolved_export = ket_core::resolve_config_strict(&cfg_paths, &export_flags)?;
            service::fail_closed_if_service_enabled("git-export", Some(&src_dir), None)?;
            let ws = KetWorkspaceServer::new(&src_dir, None, McpProfile::Full)?;
            let mut policy = ws.git_export_policy.clone();
            if let Some(raw) = resolved_export
                .value("gitExport.bodyOnlyPolicy")
                .and_then(ket_core::ConfigValue::as_str)
            {
                policy.body_only_policy = ket_core::BodyOnlyExportPolicy::parse_policy(raw)?;
            }
            if let Some(bytes) = resolved_export
                .value("gitExport.maxBlobBytes")
                .and_then(ket_core::ConfigValue::as_u64)
            {
                policy.blob_policy.max_blob_bytes = bytes;
            }
            if let Some(raw) = resolved_export
                .value("gitExport.oversizedBlobMode")
                .and_then(ket_core::ConfigValue::as_str)
            {
                policy.blob_policy.oversized_mode = ket_core::OversizedBlobMode::parse_mode(raw)?;
            }
            let mut options =
                GitExportOptions::from_policy(policy).with_projection_mode(projection_mode);
            if let Some(cfg) = canonical_cfg {
                options = options.with_canonical_projection(cfg);
            }
            let (sha, files, ok) = export_with_options_typed(&ws, &git_dir, &options)
                .map_err(cli_contract::map_workspace_err)?;
            println!(
                "Exported Frontier {} -> Git commit {} ({files} files, logVerified={ok})",
                ws.repo.frontier_id(),
                &sha[..8.min(sha.len())]
            );
        }
        Commands::Metrics { store_dir } => {
            if let service::SelectedStoreBackend::PerUserService {
                client: svc_client,
                store: canonical_store,
                signer: caller_signer,
            } = service::select_backend_for_store(&store_dir, None, None, None, None)?
            {
                let summary = svc_client
                    .workspace_metrics(
                        &canonical_store,
                        &caller_signer,
                        &ket_daemon::SystemClock::new(),
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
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
        Commands::Serve(options) => return options.run(),
        Commands::Config(options) => return options.run(),
        Commands::Readiness(args) => return readiness::run(*args),
        Commands::Daemon(options) => return options.run(),
        Commands::Service(options) => return options.run(),
        Commands::Lease(options) => return options.run(),
        Commands::Remote(options) => return options.run(),
    }
    Ok(())
}

impl DepsArgs {
    fn run(self) -> Result<(), String> {
        let Self {
            command,
            src,
            store,
        } = self;
        let lens = daily::discover_lens_cwd()?;
        let store = store.or_else(|| lens.as_ref()?.manifest.store_root.clone());
        let root = src
            .or_else(|| lens.as_ref()?.manifest.source_dir.clone())
            .or_else(|| store.clone())
            .or_else(|| find_ket_workspace_root(Path::new(".")))
            .ok_or("No Ket workspace found. Run ket init first.")?;
        let dir = lens.map_or_else(|| root.clone(), |l| l.lens_root);
        let deps_store_root = store.as_deref().unwrap_or(&root);
        let sync = matches!(command, DepsCommand::Sync { .. });
        let frontier = matches!(command, DepsCommand::Sync { frontier: true, .. });
        let offline = matches!(command, DepsCommand::Sync { offline: true, .. });
        if let service::SelectedStoreBackend::PerUserService {
            client: svc_client,
            store: canonical_store,
            signer: caller_signer,
        } = service::select_backend_for_store(deps_store_root, Some(&dir), None, None, None)?
        {
            let status = svc_client
                .workspace_deps(
                    &canonical_store,
                    &caller_signer,
                    &ket_daemon::user_service::WorkspaceDepsRequest {
                        dir,
                        sync,
                        frontier,
                        offline,
                    },
                    &ket_daemon::SystemClock::new(),
                )
                .map_err(cli_contract::map_workspace_err)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
            );
            return Ok(());
        }
        let mut ws = KetWorkspaceServer::new(root, store, McpProfile::Full)?;
        let status = ws
            .prepare_dependencies_snapshot()?
            .execute_with_offline(&dir, sync, frontier, offline)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
        );
        Ok(())
    }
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
                ws.with_snapshot(|_| Ok(()))?;
                daily::initialize(&ws)?;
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
