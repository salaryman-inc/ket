use crate::cli_contract::{self, CliError, ErrorCode, OutputMode};
use crate::daily;
use clap::{Args, Subcommand, ValueEnum};
use ket_crypto::{
    persistence::{ensure_directory, write_private},
    sign_cert, ActorKeyPair, CertDecision, CertScope, ShortLivedCert,
};
use ket_daemon::server::{DaemonClient, DaemonLensSpawnRequest};
use ket_workspace::{
    capture_lens_projection_snapshot_for_actor_id, check_lens_edit_offline, load_lens_registry,
    record_lens_file_read, register_lens, unregister_lens, update_lens_conflicts_sidecar,
    validate_external_key_path, write_atomic, KetWorkspaceServer, LensBinding, LensCheckEditReport,
    LensCheckEditRequest, LensRecordReadReport, LensRegistryEntry, LocalLensManifest, McpProfile,
    DEFAULT_MAX_LENS_READ_ENTRIES,
};
use ket_lang::ProjectIgnores;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WATCH_PID_FILE: &str = ".ket-lens/watch.pid";
const WATCH_LOG_FILE: &str = ".ket-lens/watch.log";
const CHECK_EDIT_HOOK_COMMAND: &str = "ket lens check-edit --stdin";
const RECORD_READ_HOOK_COMMAND: &str = "ket lens record-read --stdin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum HookHarness {
    Claude,
    Codex,
    Cursor,
}

impl HookHarness {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
        }
    }

    const fn rel_config_path(self) -> &'static str {
        match self {
            Self::Claude => ".claude/settings.local.json",
            Self::Codex => ".codex/hooks.json",
            Self::Cursor => ".cursor/hooks.json",
        }
    }
}

#[derive(Args)]
pub(super) struct LensCommand {
    #[command(subcommand)]
    action: Box<LensAction>,
}

impl LensCommand {
    pub(super) const fn is_list(&self) -> bool {
        matches!(*self.action, LensAction::List(_))
    }
}

#[derive(Subcommand)]
pub(super) enum LensAction {
    /// Provision an ephemeral keypair, scoped certificate, and self-contained agent lens
    Spawn(Box<SpawnArgs>),
    /// List active lenses registered against the backing workspace
    List(Box<ListArgs>),
    /// Safely close a lens directory, stopping watchers and optionally revoking credentials
    Close(Box<CloseArgs>),
    /// Fast, read-only conflict and contract-drift check on a single edited lens file
    CheckEdit(Box<CheckEditArgs>),
    /// Fast, lock-free tracking of observed lens file or symbol reads for causal `read_deps`
    RecordRead(Box<RecordReadArgs>),
    /// Generate local agent harness hook configs for real-time conflict warnings
    InitHooks(Box<InitHooksArgs>),
}

#[derive(Args)]
pub(super) struct SpawnArgs {
    /// Principal / agent actor ID for this ephemeral lens
    actor: String,
    /// Target directory where the lens workspace will be materialized
    dir: PathBuf,
    /// Comma-separated allowed modules for this agent certificate (default: *)
    #[arg(long, value_delimiter = ',')]
    modules: Vec<String>,
    /// Comma-separated allowed target tracks (default: workspace defaultLanding track)
    #[arg(long, value_delimiter = ',')]
    tracks: Vec<String>,
    #[command(flatten)]
    correlation: crate::CorrelationArgs,
    /// Certificate lifetime in seconds (1..=86400, default: 3600)
    #[arg(long, default_value_t = 3600)]
    ttl: u64,
    /// Spawn a background `ket watch --sync` helper tied to this lens (uses daemon SSE when active, polling otherwise)
    #[arg(long)]
    watch: bool,
    /// Generate local agent harness hook config(s) inside the spawned lens (claude, codex, cursor)
    #[arg(long, value_enum, value_delimiter = ',')]
    hooks: Vec<HookHarness>,
    /// Also wire `ket lens record-read --stdin` file-read hooks when generating `--hooks` configs
    #[arg(long)]
    record_reads: bool,
    /// Backing workspace source directory (auto-discovered when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional explicit backing store root
    #[arg(long)]
    store: Option<PathBuf>,
    /// Optional explicit issuer private key for delegated certificate issuance
    #[arg(long)]
    issuer_key: Option<PathBuf>,
    /// Optional issuer certificate when sub-delegating from a cert-authenticated orchestrator
    #[arg(long)]
    issuer_cert: Option<PathBuf>,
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

#[derive(Args)]
pub(super) struct CheckEditArgs {
    /// Path to the edited file inside a lens workspace (omit when using --stdin)
    #[arg(required_unless_present = "stdin")]
    file: Option<PathBuf>,
    /// Read an agent harness JSON hook payload (Claude Code, Cursor, Codex) from stdin
    #[arg(long)]
    stdin: bool,
    /// Backing workspace source directory (auto-discovered from lens manifest when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional explicit backing store root
    #[arg(long)]
    store: Option<PathBuf>,
    /// Exit with a non-zero status code when conflicts, contract drift, or active superpositions are detected
    #[arg(long)]
    fail_on_conflict: bool,
}

#[derive(Args)]
pub(super) struct RecordReadArgs {
    /// Path to the read file inside a lens workspace (omit when using --stdin)
    #[arg(required_unless_present = "stdin")]
    file: Option<PathBuf>,
    /// Optional symbol name (or node ID) within the file to record instead of all symbols in the file
    #[arg(long)]
    symbol: Option<String>,
    /// Read an agent harness JSON hook payload (Claude Code, Cursor, Codex) from stdin
    #[arg(long)]
    stdin: bool,
    /// Backing workspace source directory (optional; auto-discovered from lens manifest when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional explicit backing store root
    #[arg(long)]
    store: Option<PathBuf>,
}

#[derive(Args)]
pub(super) struct InitHooksArgs {
    /// Agent harness to configure (claude, codex, or cursor)
    #[arg(long, value_enum)]
    harness: HookHarness,
    /// Target lens directory (defaults to enclosing lens directory or current working directory)
    dir: Option<PathBuf>,
    /// Also wire `ket lens record-read --stdin` file-read hooks alongside `ket lens check-edit`
    #[arg(long)]
    record_reads: bool,
}

#[derive(Args)]
pub(super) struct ListArgs {
    /// Backing workspace source directory (auto-discovered when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional explicit backing store root
    #[arg(long)]
    store: Option<PathBuf>,
}

#[derive(Args)]
pub(super) struct CloseArgs {
    /// Path to the lens directory to close
    dir: PathBuf,
    /// Preview closure impact (dirty files, watcher, revocation) and emit a plan ID without deleting
    #[arg(long)]
    dry_run: bool,
    /// Authorize closure bound to the exact reviewed plan ID from `--dry-run` (allows closing dirty lenses safely)
    #[arg(long, conflicts_with = "dry_run")]
    plan: Option<String>,
    /// Delete the lens directory even if it contains unlanded edits
    #[arg(long)]
    force: bool,
    /// Revoke the ephemeral agent's certificate and actor credentials in the backing workspace
    #[arg(long)]
    revoke: bool,
    /// Backing workspace source directory (auto-discovered from lens manifest when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional explicit backing store root
    #[arg(long)]
    store: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WatchPidRecord {
    pid: u32,
    started_at: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn validate_actor_name(actor: &str) -> Result<(), String> {
    if actor.is_empty()
        || actor.len() > 128
        || actor.starts_with('.')
        || actor.contains("..")
        || !actor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
    {
        return Err(format!(
            "Invalid actor ID '{actor}': use non-empty ASCII characters [A-Za-z0-9._@-] without leading '.' or '..'"
        ));
    }
    Ok(())
}

fn resolve_ket_home() -> Result<PathBuf, String> {
    env::var_os("KET_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|dir| dir.join(".ket")))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "Set KET_HOME to an absolute directory outside the workspace".to_string())
}

fn absolutize(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir().map_err(|e| e.to_string())?.join(path))
    }
}

fn provision_agent_key_paths_inner(
    source_dir: &Path,
    store_root: &Path,
    actor_revoked: bool,
    registered_public_key: Option<&str>,
    actor: &str,
    lens_dir: &Path,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    let ket_home = resolve_ket_home()?;
    let agents_root = ket_home.join("agents");
    ensure_directory(&agents_root)?;
    let canonical_agents = agents_root.canonicalize().map_err(|e| e.to_string())?;
    let canonical_source = source_dir
        .canonicalize()
        .unwrap_or_else(|_| source_dir.to_path_buf());
    let canonical_store = store_root
        .canonicalize()
        .unwrap_or_else(|_| store_root.to_path_buf());
    let canonical_lens = lens_dir
        .canonicalize()
        .unwrap_or_else(|_| lens_dir.to_path_buf());

    for (label, forbidden) in [
        ("source workspace", &canonical_source),
        ("backing store", &canonical_store),
        ("lens directory", &canonical_lens),
    ] {
        if canonical_agents.starts_with(forbidden) {
            return Err(format!(
                "Agent key storage '{}' must be strictly outside {label} '{}'. Set KET_HOME.",
                canonical_agents.display(),
                forbidden.display()
            ));
        }
    }

    let actor_dir = canonical_agents.join(actor);
    ensure_directory(&actor_dir)?;
    let canonical_actor_dir = actor_dir.canonicalize().map_err(|e| e.to_string())?;
    if canonical_actor_dir.parent() != Some(canonical_agents.as_path()) {
        return Err("Unsafe agent key directory link".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&canonical_actor_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }

    if actor_revoked {
        return Err(format!(
            "Actor '{actor}' is revoked in this workspace; choose a new actor name"
        ));
    }

    let default_key_path = canonical_actor_dir.join("key.json");
    let default_cert_path = canonical_actor_dir.join("cert.json");
    let (key_path, cert_path, keypair) =
        if default_key_path.try_exists().map_err(|e| e.to_string())? {
            let existing = daily::load_key_pair_from_file(&default_key_path)?;
            let matches_workspace = existing.actor_id == actor
                && registered_public_key
                    .is_some_and(|registered| registered == existing.public_key_b64);
            if matches_workspace {
                (default_key_path, default_cert_path, existing)
            } else {
                let bucket = hex::encode(Sha256::digest(
                    canonical_store.as_os_str().as_encoded_bytes(),
                ));
                let scoped_dir = canonical_actor_dir.join(&bucket[..16]);
                ensure_directory(&scoped_dir)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&scoped_dir, fs::Permissions::from_mode(0o700))
                        .map_err(|e| e.to_string())?;
                }
                let scoped_key = scoped_dir.join("key.json");
                let scoped_cert = scoped_dir.join("cert.json");
                let kp = if scoped_key.try_exists().map_err(|e| e.to_string())? {
                    let k = daily::load_key_pair_from_file(&scoped_key)?;
                    if k.actor_id == actor
                        && registered_public_key.is_none_or(|reg| reg == k.public_key_b64)
                    {
                        k
                    } else {
                        return Err(format!(
                            "Conflicting key already exists at {}; choose a distinct actor name",
                            scoped_key.display()
                        ));
                    }
                } else {
                    let kp = ActorKeyPair::generate(actor)?;
                    kp.validate_public()?;
                    write_private(
                        &scoped_key,
                        ket_crypto::schema::encode(&kp)?.as_bytes(),
                        false,
                    )?;
                    kp
                };
                (scoped_key, scoped_cert, kp)
            }
        } else {
            let kp = ActorKeyPair::generate(actor)?;
            kp.validate_public()?;
            write_private(
                &default_key_path,
                ket_crypto::schema::encode(&kp)?.as_bytes(),
                false,
            )?;
            (default_key_path, default_cert_path, kp)
        };

    let validated_key = validate_external_key_path(
        &key_path,
        &canonical_lens,
        &[&canonical_source, &canonical_store],
    )?;
    Ok((validated_key, cert_path, keypair))
}

fn provision_agent_key_paths(
    ws: &KetWorkspaceServer,
    actor: &str,
    lens_dir: &Path,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    provision_agent_key_paths_inner(
        &ws.source_dir,
        &ws.store_root,
        ws.access.revoked_actors.contains_key(actor),
        ws.keys.get(actor).map(|k| k.public_key_b64.as_str()),
        actor,
        lens_dir,
    )
}

fn read_watch_pid(lens_dir: &Path) -> Option<u32> {
    let bytes = fs::read(lens_dir.join(WATCH_PID_FILE)).ok()?;
    serde_json::from_slice::<WatchPidRecord>(&bytes)
        .ok()
        .map(|rec| rec.pid)
}

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(windows)]
    {
        let pid_str = pid.to_string();
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid_str}"), "/NH"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout)
                        .split_whitespace()
                        .any(|tok| tok == pid_str)
            })
    }
}

fn stop_watch_helper(lens_dir: &Path) -> bool {
    let Some(pid) = read_watch_pid(lens_dir) else {
        return false;
    };
    let pid_str = pid.to_string();
    let was_alive = is_process_alive(pid);
    if was_alive {
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &pid_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid_str, "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        for _ in 0..20 {
            if !is_process_alive(pid) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        #[cfg(unix)]
        if is_process_alive(pid) {
            let _ = Command::new("kill")
                .args(["-KILL", &pid_str])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = fs::remove_file(lens_dir.join(WATCH_PID_FILE));
    was_alive
}

fn spawn_watch_helper(src_dir: &Path, store_root: &Path, lens_dir: &Path) -> Result<u32, String> {
    let exe = env::current_exe().map_err(|e| format!("Locate ket executable: {e}"))?;
    let log_path = lens_dir.join(WATCH_LOG_FILE);
    let stdout_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("Open {}: {e}", log_path.display()))?;
    let stderr_file = stdout_file
        .try_clone()
        .map_err(|e| format!("Clone watch log handle: {e}"))?;

    let mut cmd = Command::new(exe);
    cmd.arg("watch")
        .arg(src_dir)
        .arg(lens_dir)
        .arg("--sync")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    if store_root != src_dir {
        cmd.arg("--store").arg(store_root);
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn background ket watch helper: {e}"))?;
    let pid = child.id();
    let rec = WatchPidRecord {
        pid,
        started_at: now_secs(),
    };
    let encoded = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
    write_atomic(&lens_dir.join(WATCH_PID_FILE), &encoded)?;
    Ok(pid)
}

fn validate_spawn_target_dir(
    abs_dir: &Path,
    canon_source: &Path,
    canon_store: &Path,
) -> Result<(PathBuf, bool), String> {
    if abs_dir == canon_source
        || abs_dir == canon_store
        || canon_source.starts_with(abs_dir)
        || canon_store.starts_with(abs_dir)
    {
        return Err(format!(
            "Refusing to spawn lens at '{}': target overlaps backing workspace",
            abs_dir.display()
        ));
    }
    let created_dir = !abs_dir.exists();
    fs::create_dir_all(abs_dir)
        .map_err(|e| format!("Create lens directory {}: {e}", abs_dir.display()))?;
    let canon_lens = abs_dir.canonicalize().map_err(|e| e.to_string())?;
    if canon_lens == canon_source
        || canon_lens == canon_store
        || canon_source.starts_with(&canon_lens)
        || canon_store.starts_with(&canon_lens)
    {
        if created_dir {
            let _ = fs::remove_dir(&canon_lens);
        }
        return Err(format!(
            "Refusing to spawn lens at '{}': target overlaps backing workspace",
            canon_lens.display()
        ));
    }
    if canon_lens.join(".ket-lens/manifest.json").is_file() {
        return Err(format!(
            "Directory '{}' already contains an active ket lens. Close it first or choose a new path",
            abs_dir.display()
        ));
    }
    Ok((canon_lens, created_dir))
}

fn resolve_spawn_issuer(
    issuer_key: Option<&PathBuf>,
    issuer_cert: Option<&PathBuf>,
    cwd_lens: Option<&daily::DiscoveredLens>,
    canon_source: &Path,
    canon_store: &Path,
) -> Result<(Option<ActorKeyPair>, Option<ShortLivedCert>), String> {
    match (issuer_key, issuer_cert) {
        (Some(kp), Some(cp)) => Ok((
            Some(daily::load_key_pair_from_file(kp)?),
            Some(daily::load_cert_from_file(cp)?),
        )),
        (Some(kp), None) => Ok((Some(daily::load_key_pair_from_file(kp)?), None)),
        (None, Some(_)) => Err("Supply --issuer-key alongside --issuer-cert".into()),
        (None, None) => {
            if let Some(parent_lens) = cwd_lens {
                if let (Some(ref kf), Some(ref cf)) = (
                    &parent_lens.manifest.key_file,
                    &parent_lens.manifest.cert_file,
                ) {
                    parent_lens.manifest.validate_bindings(
                        &parent_lens.lens_root,
                        &[canon_source, canon_store],
                    )?;
                    return Ok((
                        Some(daily::load_key_pair_from_file(kf)?),
                        Some(daily::load_cert_from_file(cf)?),
                    ));
                }
            }
            Ok((None, None))
        }
    }
}

fn spawn(args: SpawnArgs) -> Result<(), String> {
    let correlation = args.correlation.parse()?;
    validate_actor_name(&args.actor)?;
    let (cwd_lens, src_dir, store_opt) = {
        let _disc_guard =
            ket_core::startup_profile_guard("cli.discovery", || "cmd=lens_spawn".to_owned());
        let cwd_lens = daily::discover_lens_cwd()?;
        let (src_dir, store_opt, _, _) =
            daily::resolve_workspace_context(args.src.clone(), args.store.clone())?;
        (cwd_lens, src_dir, store_opt)
    };
    let store_root = store_opt.as_deref().unwrap_or(&src_dir);
    if !store_root.join(".ket/config.json").is_file() {
        return Err("Workspace is not initialized. Run 'ket init' first".into());
    }

    let service_backend = if args.projection.is_some() || args.projection_config.is_some() {
        crate::service::SelectedStoreBackend::Embedded
    } else {
        crate::service::select_backend_for_store(
            store_root,
            cwd_lens.as_ref().map(|l| l.lens_root.as_path()),
            cwd_lens.as_ref().map(|l| &l.manifest),
            args.issuer_key.as_deref(),
            args.issuer_cert.as_deref(),
        )?
    };
    let _work_guard =
        ket_core::startup_profile_guard("cli.command_work", || "cmd=lens_spawn".to_owned());
    let abs_dir = absolutize(&args.dir)?;

    let materialization_mode = if !args.hydrate_assets.is_empty() {
        ket_workspace::LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths: args.hydrate_assets.into_iter().collect(),
        }
    } else if args.lazy_assets {
        ket_workspace::LensMaterializationMode::Lazy
    } else {
        ket_workspace::LensMaterializationMode::Eager
    };
    let filesystem_policy = ket_lang::MaterializerConfig::from_env().policy;

    let (
        canon_source,
        canon_store,
        canon_lens,
        key_path,
        cert_path,
        cert,
        allowed_modules,
        allowed_tracks,
        base_frontier,
        files_count,
        materialization_summary,
    ) = if let crate::service::SelectedStoreBackend::PerUserService {
        client: svc_client,
        store: canonical_store,
        signer: caller_signer,
    } = service_backend
    {
        let clock = ket_daemon::SystemClock::new();
        let ctx = svc_client
            .workspace_context(&canonical_store, &caller_signer, &clock)
            .map_err(cli_contract::map_workspace_err)?;
        let canon_source = ctx
            .source_dir
            .canonicalize()
            .unwrap_or_else(|_| ctx.source_dir.clone());
        let canon_store = ctx
            .store_root
            .canonicalize()
            .unwrap_or_else(|_| ctx.store_root.clone());
        let (canon_lens, created_dir) =
            validate_spawn_target_dir(&abs_dir, &canon_source, &canon_store)?;
        let (key_path, cert_path, keypair) = match provision_agent_key_paths_inner(
            &ctx.source_dir,
            &ctx.store_root,
            ctx.revoked_actors.contains(&args.actor),
            ctx.public_keys.get(&args.actor).map(String::as_str),
            &args.actor,
            &canon_lens,
        ) {
            Ok(v) => v,
            Err(err) => {
                if created_dir {
                    let _ = fs::remove_dir(&canon_lens);
                }
                return Err(err);
            }
        };
        let allowed_modules = if args.modules.is_empty() {
            vec!["*".to_string()]
        } else {
            args.modules
        };
        let allowed_tracks = if args.tracks.is_empty() {
            vec![ctx.default_landing_track.clone()]
        } else {
            args.tracks
        };
        let (explicit_issuer_key, explicit_issuer_cert) = match resolve_spawn_issuer(
            args.issuer_key.as_ref(),
            args.issuer_cert.as_ref(),
            cwd_lens.as_ref(),
            &canon_source,
            &canon_store,
        ) {
            Ok(v) => v,
            Err(err) => {
                if created_dir {
                    let _ = fs::remove_dir(&canon_lens);
                }
                return Err(err);
            }
        };
        let issuer_key = match explicit_issuer_key {
            Some(key) => key,
            None => match daily::local_signer_from_context(&ctx) {
                Ok(key) => key,
                Err(err) => {
                    if created_dir {
                        let _ = fs::remove_dir(&canon_lens);
                    }
                    return Err(err);
                }
            },
        };
        if !(1..=86400).contains(&args.ttl) {
            if created_dir {
                let _ = fs::remove_dir(&canon_lens);
            }
            return Err("TTL must be 1 to 86400 seconds".into());
        }
        let allowed_read_modules = explicit_issuer_cert
            .as_ref()
            .and_then(|c| c.scope.as_ref())
            .map_or_else(|| vec!["*".to_string()], |s| s.allowed_read_modules.clone());
        let scope = CertScope {
            allowed_modules: allowed_modules.clone(),
            allowed_read_modules,
            allowed_tracks: allowed_tracks.clone(),
            can_land_lens: true,
            ..CertScope::default()
        };
        let now = now_secs();
        let unsigned = ShortLivedCert {
            cert_id: issuer_key.new_cert_id()?,
            actor_id: keypair.actor_id.clone(),
            issuer_id: issuer_key.actor_id.clone(),
            not_before: now,
            not_after: now + args.ttl,
            subject_public_key_b64: keypair.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(scope),
            issuer_cert_id: explicit_issuer_cert.as_ref().map(|c| c.cert_id.clone()),
            issuer_signature: None,
        };
        let cert = sign_cert(&issuer_key, unsigned)?;
        let binding = LensBinding {
            store_root: Some(canon_store.clone()),
            source_dir: Some(canon_source.clone()),
            actor_id: Some(args.actor.clone()),
            goal_id: correlation.goal_id.clone(),
            session_id: correlation.session_id.clone(),
            metadata: correlation.metadata.clone(),
            key_file: Some(key_path.clone()),
            cert_file: Some(cert_path.clone()),
        };
        let spawned = match svc_client.spawn_lens(
            &canonical_store,
            &caller_signer,
            None,
            &DaemonLensSpawnRequest {
                work_dir: canon_lens.clone(),
                cert: cert.clone(),
                issuer_public_key: issuer_key.public_only(),
                issuer_cert: explicit_issuer_cert,
                subject_public_key: keypair.public_only(),
                ttl: args.ttl,
                binding,
                materialization_mode,
                filesystem_policy,
            },
            &clock,
        ) {
            Ok(resp) => resp,
            Err(err) => {
                if created_dir {
                    let _ = fs::remove_dir(&canon_lens);
                }
                return Err(cli_contract::map_workspace_err(err));
            }
        };
        let cert_bytes = serde_json::to_vec_pretty(&cert).map_err(|e| e.to_string())?;
        write_atomic(&cert_path, &cert_bytes)?;
        (
            canon_source,
            canon_store,
            canon_lens,
            key_path,
            cert_path,
            cert,
            allowed_modules,
            allowed_tracks,
            spawned.base_frontier,
            spawned.files,
            spawned.materialization,
        )
    } else if let Some(ref client) = crate::daemon::active_owner(store_root)? {
        let ctx = client.workspace_context()?;
        let canon_source = ctx
            .source_dir
            .canonicalize()
            .unwrap_or_else(|_| ctx.source_dir.clone());
        let canon_store = ctx
            .store_root
            .canonicalize()
            .unwrap_or_else(|_| ctx.store_root.clone());
        let (canon_lens, created_dir) =
            validate_spawn_target_dir(&abs_dir, &canon_source, &canon_store)?;
        let (key_path, cert_path, keypair) = match provision_agent_key_paths_inner(
            &ctx.source_dir,
            &ctx.store_root,
            ctx.revoked_actors.contains(&args.actor),
            ctx.public_keys.get(&args.actor).map(String::as_str),
            &args.actor,
            &canon_lens,
        ) {
            Ok(v) => v,
            Err(err) => {
                if created_dir {
                    let _ = fs::remove_dir(&canon_lens);
                }
                return Err(err);
            }
        };
        let allowed_modules = if args.modules.is_empty() {
            vec!["*".to_string()]
        } else {
            args.modules
        };
        let allowed_tracks = if args.tracks.is_empty() {
            vec![ctx.default_landing_track.clone()]
        } else {
            args.tracks
        };
        let (explicit_issuer_key, explicit_issuer_cert) = match resolve_spawn_issuer(
            args.issuer_key.as_ref(),
            args.issuer_cert.as_ref(),
            cwd_lens.as_ref(),
            &canon_source,
            &canon_store,
        ) {
            Ok(v) => v,
            Err(err) => {
                if created_dir {
                    let _ = fs::remove_dir(&canon_lens);
                }
                return Err(err);
            }
        };
        let issuer_key = match explicit_issuer_key {
            Some(key) => key,
            None => match daily::local_signer_from_context(&ctx) {
                Ok(key) => key,
                Err(err) => {
                    if created_dir {
                        let _ = fs::remove_dir(&canon_lens);
                    }
                    return Err(err);
                }
            },
        };
        if !(1..=86400).contains(&args.ttl) {
            if created_dir {
                let _ = fs::remove_dir(&canon_lens);
            }
            return Err("TTL must be 1 to 86400 seconds".into());
        }
        let allowed_read_modules = explicit_issuer_cert
            .as_ref()
            .and_then(|c| c.scope.as_ref())
            .map_or_else(|| vec!["*".to_string()], |s| s.allowed_read_modules.clone());
        let scope = CertScope {
            allowed_modules: allowed_modules.clone(),
            allowed_read_modules,
            allowed_tracks: allowed_tracks.clone(),
            can_land_lens: true,
            ..CertScope::default()
        };
        let now = now_secs();
        let unsigned = ShortLivedCert {
            cert_id: issuer_key.new_cert_id()?,
            actor_id: keypair.actor_id.clone(),
            issuer_id: issuer_key.actor_id.clone(),
            not_before: now,
            not_after: now + args.ttl,
            subject_public_key_b64: keypair.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(scope),
            issuer_cert_id: explicit_issuer_cert.as_ref().map(|c| c.cert_id.clone()),
            issuer_signature: None,
        };
        let cert = sign_cert(&issuer_key, unsigned)?;
        let binding = LensBinding {
            store_root: Some(canon_store.clone()),
            source_dir: Some(canon_source.clone()),
            actor_id: Some(args.actor.clone()),
            goal_id: correlation.goal_id.clone(),
            session_id: correlation.session_id.clone(),
            metadata: correlation.metadata.clone(),
            key_file: Some(key_path.clone()),
            cert_file: Some(cert_path.clone()),
        };
        let spawned = match client.spawn_lens(&DaemonLensSpawnRequest {
            work_dir: canon_lens.clone(),
            cert: cert.clone(),
            issuer_public_key: issuer_key.public_only(),
            issuer_cert: explicit_issuer_cert,
            subject_public_key: keypair.public_only(),
            ttl: args.ttl,
            binding,
            materialization_mode,
            filesystem_policy,
        }) {
            Ok(resp) => resp,
            Err(err) => {
                if created_dir {
                    let _ = fs::remove_dir(&canon_lens);
                }
                return Err(err);
            }
        };
        let cert_bytes = serde_json::to_vec_pretty(&cert).map_err(|e| e.to_string())?;
        write_atomic(&cert_path, &cert_bytes)?;
        (
            canon_source,
            canon_store,
            canon_lens,
            key_path,
            cert_path,
            cert,
            allowed_modules,
            allowed_tracks,
            spawned.base_frontier,
            spawned.files,
            spawned.materialization,
        )
    } else {
        let mut ws = KetWorkspaceServer::new(&src_dir, store_opt, McpProfile::Full)?;
        let canon_source = ws
            .source_dir
            .canonicalize()
            .unwrap_or_else(|_| ws.source_dir.clone());
        let canon_store = ws
            .store_root
            .canonicalize()
            .unwrap_or_else(|_| ws.store_root.clone());
        let (canon_lens, _) = validate_spawn_target_dir(&abs_dir, &canon_source, &canon_store)?;
        let (key_path, cert_path, keypair) = provision_agent_key_paths(&ws, &args.actor, &canon_lens)?;
        let allowed_modules = if args.modules.is_empty() {
            vec!["*".to_string()]
        } else {
            args.modules
        };
        let allowed_tracks = if args.tracks.is_empty() {
            vec![ws.default_landing_track()]
        } else {
            args.tracks
        };
        let (explicit_issuer_key, explicit_issuer_cert) = resolve_spawn_issuer(
            args.issuer_key.as_ref(),
            args.issuer_cert.as_ref(),
            cwd_lens.as_ref(),
            &canon_source,
            &canon_store,
        )?;
        let allowed_read_modules = explicit_issuer_cert
            .as_ref()
            .and_then(|c| c.scope.as_ref())
            .map_or_else(|| vec!["*".to_string()], |s| s.allowed_read_modules.clone());
        let scope = CertScope {
            allowed_modules: allowed_modules.clone(),
            allowed_read_modules,
            allowed_tracks: allowed_tracks.clone(),
            can_land_lens: true,
            ..CertScope::default()
        };
        let cert = if let Some(ref issuer_key) = explicit_issuer_key {
            ws.issue_cert_by(
                issuer_key,
                explicit_issuer_cert.as_ref(),
                &keypair.public_only(),
                args.ttl,
                vec!["*".to_string()],
                scope,
            )?
        } else {
            ws.issue_agent_cert(
                &keypair.public_only(),
                args.ttl,
                vec!["*".to_string()],
                scope,
            )?
        };
        let cert_bytes = serde_json::to_vec_pretty(&cert).map_err(|e| e.to_string())?;
        write_atomic(&cert_path, &cert_bytes)?;
        let binding = LensBinding {
            store_root: Some(canon_store.clone()),
            source_dir: Some(canon_source.clone()),
            actor_id: Some(args.actor.clone()),
            goal_id: correlation.goal_id.clone(),
            session_id: correlation.session_id.clone(),
            metadata: correlation.metadata.clone(),
            key_file: Some(key_path.clone()),
            cert_file: Some(cert_path.clone()),
        };
        let snapshot = capture_lens_projection_snapshot_for_actor_id(&mut ws, &args.actor, None)?;
        let mut mat_opts =
            ket_workspace::LensMaterializeOptions::from_env().with_policy(filesystem_policy);
        if let Some(ref raw_mode) = args.projection {
            if ket_core::ProjectionMode::parse_mode(raw_mode)?.is_canonical() {
                mat_opts.projection_mode = ket_workspace::LensProjectionMode::Canonical;
            }
        }
        if let Some(ref cfg_path) = args.projection_config {
            mat_opts.canonical_projection =
                Some(crate::load_canonical_projection_config(cfg_path)?);
        }
        let (manifest, summary) = snapshot.materialize_lens_with_options(
            &canon_lens,
            Some(binding),
            &materialization_mode,
            &mat_opts,
        )?;
        (
            canon_source,
            canon_store,
            canon_lens,
            key_path,
            cert_path,
            cert,
            allowed_modules,
            allowed_tracks,
            manifest.base_frontier,
            manifest.file_hashes.len(),
            Some(summary),
        )
    };

    register_lens(
        &canon_store,
        LensRegistryEntry {
            path: canon_lens.clone(),
            actor_id: Some(args.actor.clone()),
            goal_id: correlation.goal_id.clone(),
            cert_id: Some(cert.cert_id.clone()),
            cert_file: Some(cert_path.clone()),
            key_file: Some(key_path.clone()),
            allowed_modules: allowed_modules.clone(),
            allowed_tracks: allowed_tracks.clone(),
            created_at: now_secs(),
        },
    )?;

    let watch_pid = if args.watch {
        Some(spawn_watch_helper(
            &canon_source,
            &canon_store,
            &canon_lens,
        )?)
    } else {
        None
    };

    let mut hook_files = Vec::new();
    for harness in &args.hooks {
        let path = install_harness_hook(&canon_lens, *harness, args.record_reads)?;
        if !hook_files.contains(&path) {
            hook_files.push(path);
        }
    }

    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "path": canon_lens,
                "storeRoot": canon_store,
                "sourceDir": canon_source,
                "actorId": args.actor,
                "goalId": correlation.goal_id,
                "sessionId": correlation.session_id,
                "metadata": correlation.metadata,
                "baseFrontier": base_frontier,
                "files": files_count,
                "certId": cert.cert_id,
                "certExpiresAt": cert.not_after,
                "allowedModules": allowed_modules,
                "allowedTracks": allowed_tracks,
                "keyFile": key_path,
                "certFile": cert_path,
                "watchPid": watch_pid,
                "hookFiles": hook_files,
                "materialization": materialization_summary,
            }))
            .map_err(|e| e.to_string())?
        );
    } else if !cli_contract::is_quiet() {
        println!(
            "Spawned agent lens at {} (actor={}, frontier={}, files={})",
            canon_lens.display(),
            args.actor,
            base_frontier,
            files_count
        );
        println!("  cert:    {} (expires {})", cert.cert_id, cert.not_after);
        println!(
            "  scope:   modules=[{}] tracks=[{}]",
            allowed_modules.join(","),
            allowed_tracks.join(",")
        );
        if let Some(ref g) = correlation.goal_id {
            println!("  goalId:  {g}");
        }
        println!("  keyFile: {}", key_path.display());
        if let Some(pid) = watch_pid {
            println!("  watch:   pid={pid} (SSE --sync)");
        }
        for hf in &hook_files {
            println!("  hook:    {}", hf.display());
        }
    }
    Ok(())
}

fn count_dirty_symbols(
    ws: &KetWorkspaceServer,
    lens_dir: &Path,
    manifest: &LocalLensManifest,
    changed: &std::collections::BTreeMap<String, Option<String>>,
) -> usize {
    if changed.is_empty() {
        return 0;
    }
    let base = ws
        .load_frontier_snapshot_readonly(&manifest.base_frontier)
        .ok()
        .flatten()
        .unwrap_or_else(|| ws.repo.graph.clone());
    let mut touched_nodes = BTreeSet::new();
    let mut fallback_files = 0usize;
    for (rel, hash) in changed {
        let bytes = if hash.is_some() {
            fs::read(lens_dir.join(rel)).ok()
        } else {
            None
        };
        match manifest.file_ops(&ws.registry, &base, rel, bytes.as_deref()) {
            Ok(ops) if !ops.is_empty() => {
                for op in ops {
                    touched_nodes.insert(op.target_node_id().to_owned());
                }
            }
            _ => {
                fallback_files += 1;
            }
        }
    }
    touched_nodes.len() + fallback_files
}

fn inspect_cert_status(
    ws: &KetWorkspaceServer,
    cert_file: Option<&Path>,
    cert_id: Option<&str>,
    now: u64,
) -> (String, Option<String>, Option<u64>, Option<u64>) {
    let cert: Option<ShortLivedCert> = cert_file
        .and_then(|p| daily::load_cert_from_file(p).ok())
        .or_else(|| cert_id.and_then(|id| ws.access.issued_certs.get(id).cloned()));
    let Some(cert) = cert else {
        return ("none".to_string(), cert_id.map(str::to_owned), None, None);
    };
    let cid = Some(cert.cert_id.clone());
    let exp = Some(cert.not_after);
    match ws.verify_agent_cert(&cert) {
        Ok(()) => (
            "valid".to_string(),
            cid,
            exp,
            Some(cert.not_after.saturating_sub(now)),
        ),
        Err(CertDecision::DeniedExpired { .. }) => ("expired".to_string(), cid, exp, Some(0)),
        Err(CertDecision::DeniedRevoked { .. }) => ("revoked".to_string(), cid, exp, None),
        Err(_) => ("invalid".to_string(), cid, exp, None),
    }
}

fn list(args: &ListArgs) -> Result<(), String> {
    let (src_dir, store_opt, _, _) =
        daily::resolve_workspace_context(args.src.clone(), args.store.clone())?;
    let store_root = store_opt.as_deref().unwrap_or(&src_dir);
    let (frontier, resolved_store_root, rows) =
        if let crate::service::SelectedStoreBackend::PerUserService {
            client: svc_client,
            store: canonical_store,
            signer: caller_signer,
        } = crate::service::select_backend_for_store(store_root, None, None, None, None)?
        {
            let mut resp = svc_client
                .list_lenses(&canonical_store, &caller_signer, &ket_daemon::SystemClock::new())
                .map_err(cli_contract::map_workspace_err)?;
            let frontier = resp["frontier"].as_str().unwrap_or("F0").to_owned();
            let sr = resp["storeRoot"]
                .as_str()
                .map_or_else(|| store_root.to_path_buf(), PathBuf::from);
            let mut rows = resp["lenses"]
                .as_array_mut()
                .map_or_default(std::mem::take);
            for row in &mut rows {
                if row["status"].as_str() == Some("active") {
                    if let Some(p) = row["path"].as_str() {
                        let watch_pid =
                            read_watch_pid(Path::new(p)).filter(|&pid| is_process_alive(pid));
                        row["watching"] = json!(watch_pid.is_some());
                        row["watchPid"] = json!(watch_pid);
                    }
                }
            }
            (frontier, sr, rows)
        } else {
            let ws = KetWorkspaceServer::open_for_inspection(src_dir, store_opt)?;
            let registry = load_lens_registry(&ws.store_root)?;
            let now = now_secs();
            let mut rows = Vec::new();

            for entry in &registry.lenses {
                let manifest_path = entry.path.join(".ket-lens/manifest.json");
                if !manifest_path.is_file() {
                    let (cert_status, cert_id, cert_expires_at, cert_expires_in_secs) =
                        inspect_cert_status(
                            &ws,
                            entry.cert_file.as_deref(),
                            entry.cert_id.as_deref(),
                            now,
                        );
                    rows.push(json!({
                        "path": entry.path,
                        "status": "missing",
                        "baseFrontier": null,
                        "dirtyFiles": 0,
                        "dirtySymbols": 0,
                        "actorId": entry.actor_id,
                        "goalId": entry.goal_id,
                        "certId": cert_id,
                        "certStatus": cert_status,
                        "certExpiresAt": cert_expires_at,
                        "certExpiresInSecs": cert_expires_in_secs,
                        "allowedModules": entry.allowed_modules,
                        "allowedTracks": entry.allowed_tracks,
                        "watching": false,
                        "watchPid": null,
                    }));
                    continue;
                }
                let manifest = LocalLensManifest::load(&entry.path)?;
                let changed = manifest.changed_paths(&entry.path)?;
                let dirty_files = changed.len();
                let dirty_symbols = count_dirty_symbols(&ws, &entry.path, &manifest, &changed);
                let actor_id = manifest.actor_id.clone().or_else(|| entry.actor_id.clone());
                let goal_id = manifest.goal_id.clone().or_else(|| entry.goal_id.clone());
                let cert_file = manifest.cert_file.as_deref().or(entry.cert_file.as_deref());
                let (cert_status, cert_id, cert_expires_at, cert_expires_in_secs) =
                    inspect_cert_status(&ws, cert_file, entry.cert_id.as_deref(), now);
                let watch_pid = read_watch_pid(&entry.path).filter(|&pid| is_process_alive(pid));

                rows.push(json!({
                    "path": entry.path,
                    "status": "active",
                    "baseFrontier": manifest.base_frontier,
                    "dirtyFiles": dirty_files,
                    "dirtySymbols": dirty_symbols,
                    "actorId": actor_id,
                    "goalId": goal_id,
                    "sessionId": manifest.session_id,
                    "metadata": manifest.metadata,
                    "certId": cert_id,
                    "certStatus": cert_status,
                    "certExpiresAt": cert_expires_at,
                    "certExpiresInSecs": cert_expires_in_secs,
                    "allowedModules": entry.allowed_modules,
                    "allowedTracks": entry.allowed_tracks,
                    "watching": watch_pid.is_some(),
                    "watchPid": watch_pid,
                }));
            }
            (ws.repo.frontier_id(), ws.store_root, rows)
        };

    match cli_contract::output_mode() {
        OutputMode::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "frontier": frontier,
                    "storeRoot": resolved_store_root,
                    "lenses": rows,
                }))
                .map_err(|e| e.to_string())?
            );
            return Ok(());
        }
        OutputMode::Jsonl => {
            for row in &rows {
                let mut item = row.clone();
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("type".into(), json!("lens"));
                }
                cli_contract::emit_jsonl_value(&item)?;
            }
            cli_contract::emit_jsonl_value(&json!({
                "type": "summary",
                "frontier": frontier,
                "storeRoot": resolved_store_root,
                "count": rows.len(),
            }))?;
            return Ok(());
        }
        OutputMode::Quiet => {
            for row in &rows {
                if let Some(path) = row["path"].as_str() {
                    println!("{path}");
                }
            }
            return Ok(());
        }
        OutputMode::Human => {}
    }

    if rows.is_empty() {
        println!("No active lenses registered.");
        return Ok(());
    }
    println!(
        "Active lenses ({}, workspace Frontier {}):",
        rows.len(),
        frontier
    );
    for row in &rows {
        let path = row["path"].as_str().unwrap_or("");
        let status = row["status"].as_str().unwrap_or("active");
        let base = row["baseFrontier"].as_str().unwrap_or("-");
        let df = row["dirtyFiles"].as_u64().unwrap_or(0);
        let ds = row["dirtySymbols"].as_u64().unwrap_or(0);
        let actor = row["actorId"].as_str().unwrap_or("-");
        let goal = row["goalId"].as_str().unwrap_or("-");
        let cert_status = row["certStatus"].as_str().unwrap_or("none");
        let cert_detail = match row["certExpiresInSecs"].as_u64() {
            Some(secs) if cert_status == "valid" => format!("{cert_status} ({secs}s remaining)"),
            _ => cert_status.to_string(),
        };
        let watch_tag = match row["watchPid"].as_u64() {
            Some(pid) => format!("  watch=pid:{pid}"),
            None => String::new(),
        };
        println!(
            "  [{status}] {path}  base={base}  dirty={df} files/{ds} symbols  actor={actor}  goal={goal}  cert={cert_detail}{watch_tag}"
        );
    }
    Ok(())
}

fn close(args: &CloseArgs) -> Result<(), String> {
    let abs_dir = absolutize(&args.dir)?;
    let exists = abs_dir.try_exists().map_err(|e| e.to_string())?;
    let has_manifest = abs_dir.join(".ket-lens/manifest.json").is_file();

    if exists && !has_manifest {
        return Err(format!(
            "Refusing to remove '{}': not a ket lens directory (missing .ket-lens/manifest.json)",
            abs_dir.display()
        ));
    }

    let manifest = if has_manifest {
        Some(LocalLensManifest::load(&abs_dir)?)
    } else {
        None
    };

    let resolved_store = args
        .store
        .clone()
        .or_else(|| manifest.as_ref().and_then(|m| m.store_root.clone()));
    let resolved_src = args
        .src
        .clone()
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.source_dir.clone().or_else(|| m.store_root.clone()))
        })
        .or_else(|| resolved_store.clone());

    let (src_dir, store_opt) = if let Some(s) = resolved_src {
        (s, resolved_store)
    } else {
        let (s, st, _, _) = daily::resolve_workspace_context(None, resolved_store)?;
        (s, st)
    };
    let close_store_root = store_opt.as_deref().unwrap_or(&src_dir);
    if let crate::service::SelectedStoreBackend::PerUserService {
        client: svc_client,
        store: canonical_store,
        signer: caller_signer,
    } = crate::service::select_backend_for_store(close_store_root, None, None, None, None)?
    {
        let watch_pid = exists
            .then(|| read_watch_pid(&abs_dir).filter(|&pid| is_process_alive(pid)))
            .flatten();
        let stopped_watcher = !args.dry_run && exists && stop_watch_helper(&abs_dir);
        let mut resp = svc_client
            .close_lens(
                &canonical_store,
                &caller_signer,
                &ket_daemon::user_service::LensCloseRequest {
                    dir: abs_dir,
                    dry_run: args.dry_run,
                    plan: args.plan.clone(),
                    force: args.force,
                    revoke: args.revoke,
                },
                &ket_daemon::SystemClock::new(),
            )
            .map_err(cli_contract::map_workspace_err)?;
        if args.dry_run {
            let revoke_flag = if args.revoke { " --revoke" } else { "" };
            let plan_id = resp["planId"].as_str().unwrap_or("").to_owned();
            let path_str = resp["path"].as_str().unwrap_or("").to_owned();
            let apply_cmd = format!("ket lens close {path_str}{revoke_flag} --plan {plan_id}");
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("watchPid".into(), json!(watch_pid));
                obj.insert("nextSteps".into(), json!([apply_cmd]));
            }
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&resp)?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Lens close preview (dry-run): {path_str} (base={}, unlanded={})",
                    resp["baseFrontier"].as_str().unwrap_or(""),
                    resp["dirtyCount"].as_u64().unwrap_or(0)
                );
                let files: Vec<&str> = resp["dirtyFiles"]
                    .as_array()
                    .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
                if !files.is_empty() {
                    println!("  unlanded: [{}]", files.join(", "));
                }
                if let Some(pid) = watch_pid {
                    println!("  watcher:  pid={pid} (will stop)");
                }
                if args.revoke {
                    println!(
                        "  revoke:   {}",
                        resp["willRevokeActor"].as_str().unwrap_or("<none>")
                    );
                }
                println!("  planId:   {plan_id}");
                println!("Next: run `{apply_cmd}` to close this lens.");
            }
            return Ok(());
        }
        let was_removed = resp["removed"].as_bool() == Some(true);
        if was_removed {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("stoppedWatcher".into(), json!(stopped_watcher));
            }
        }
        if cli_contract::is_json() {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
        } else if !cli_contract::is_quiet() {
            let path_str = resp["path"].as_str().unwrap_or("");
            if resp["removed"].as_bool() == Some(true) {
                println!("Closed lens {path_str}");
                if stopped_watcher {
                    println!("  stopped background watcher");
                }
            } else {
                println!("Pruned missing lens registry entry {path_str}");
            }
            if let Some(actor) = resp["revokedActor"].as_str() {
                println!("  revoked credentials for {actor}");
            }
        }
        return Ok(());
    }
    let mut ws = KetWorkspaceServer::new(&src_dir, store_opt, McpProfile::Full)?;
    let canon_source = ws
        .source_dir
        .canonicalize()
        .unwrap_or_else(|_| ws.source_dir.clone());
    let canon_store = ws
        .store_root
        .canonicalize()
        .unwrap_or_else(|_| ws.store_root.clone());

    if exists {
        let canon_lens = abs_dir.canonicalize().map_err(|e| e.to_string())?;
        if canon_lens == canon_source
            || canon_lens == canon_store
            || canon_source.starts_with(&canon_lens)
            || canon_store.starts_with(&canon_lens)
        {
            return Err(format!(
                "Refusing to close '{}': cannot remove backing workspace directory",
                canon_lens.display()
            ));
        }

        let m = manifest.as_ref().unwrap();
        let dirty = m.changed_paths(&canon_lens)?;
        let files: Vec<&str> = dirty.keys().map(String::as_str).collect();
        let watch_pid = read_watch_pid(&canon_lens).filter(|&pid| is_process_alive(pid));
        let registry = load_lens_registry(&canon_store)?;
        let reg_actor = registry
            .lenses
            .iter()
            .find(|entry| entry.path == canon_lens)
            .and_then(|entry| entry.actor_id.clone());
        let preview_actor = m.actor_id.clone().or(reg_actor);
        let plan_state = json!({
            "path": canon_lens,
            "baseFrontier": m.base_frontier,
            "dirty": dirty,
            "revoke": args.revoke,
            "actorId": preview_actor,
        });
        let plan_id = cli_contract::compute_plan_digest("lens-close", &plan_state);
        let revoke_flag = if args.revoke { " --revoke" } else { "" };
        let preview_cmd = format!(
            "ket lens close {}{revoke_flag} --dry-run",
            canon_lens.display()
        );
        let apply_cmd = format!(
            "ket lens close {}{revoke_flag} --plan {plan_id}",
            canon_lens.display()
        );

        if args.dry_run {
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "dryRun": true,
                    "planId": plan_id,
                    "path": canon_lens,
                    "baseFrontier": m.base_frontier,
                    "dirtyFiles": files,
                    "dirtyCount": dirty.len(),
                    "watchPid": watch_pid,
                    "willRevokeActor": args.revoke.then_some(preview_actor),
                    "nextSteps": [apply_cmd],
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Lens close preview (dry-run): {} (base={}, unlanded={})",
                    canon_lens.display(),
                    m.base_frontier,
                    dirty.len()
                );
                if !files.is_empty() {
                    println!("  unlanded: [{}]", files.join(", "));
                }
                if let Some(pid) = watch_pid {
                    println!("  watcher:  pid={pid} (will stop)");
                }
                if args.revoke {
                    println!(
                        "  revoke:   {}",
                        preview_actor.as_deref().unwrap_or("<none>")
                    );
                }
                println!("  planId:   {plan_id}");
                println!("Next: run `{apply_cmd}` to close this lens.");
            }
            return Ok(());
        }

        let plan_authorized = if let Some(ref supplied) = args.plan {
            cli_contract::verify_plan_digest("lens close", supplied, &plan_id, &preview_cmd)?;
            true
        } else {
            false
        };

        if !dirty.is_empty() && !args.force && !plan_authorized {
            return Err(CliError::conflict(format!(
                "Refusing to close lens '{}': {} unlanded edit(s) in [{}]. Run 'ket land' first, authorize with --plan {plan_id}, or pass --force.",
                canon_lens.display(),
                dirty.len(),
                files.join(", ")
            ))
            .with_next_step(format!("Preview impact: `{preview_cmd}`"))
            .with_next_step(format!("Authorize reviewed closure: `{apply_cmd}`"))
            .with_details(json!({
                "planId": plan_id,
                "dirtyFiles": files,
                "dirtyCount": dirty.len(),
            }))
            .into_tagged_string());
        }

        let stopped_watcher = stop_watch_helper(&canon_lens);
        let removed_entry = unregister_lens(&canon_store, &canon_lens)?;
        let actor_id = m
            .actor_id
            .clone()
            .or_else(|| removed_entry.as_ref().and_then(|e| e.actor_id.clone()));

        let revoked_actor = if args.revoke {
            let actor =
                actor_id.ok_or_else(|| "Cannot --revoke: lens has no bound actorId".to_string())?;
            ws.revoke_actor(&actor)?;
            Some(actor)
        } else {
            None
        };

        fs::remove_dir_all(&canon_lens)
            .map_err(|e| format!("Remove lens directory {}: {e}", canon_lens.display()))?;

        if cli_contract::is_json() {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "path": canon_lens,
                    "removed": true,
                    "planId": plan_id,
                    "stoppedWatcher": stopped_watcher,
                    "revokedActor": revoked_actor,
                }))
                .map_err(|e| e.to_string())?
            );
        } else if !cli_contract::is_quiet() {
            println!("Closed lens {}", canon_lens.display());
            if stopped_watcher {
                println!("  stopped background watcher");
            }
            if let Some(ref actor) = revoked_actor {
                println!("  revoked credentials for {actor}");
            }
        }
        return Ok(());
    }

    let removed_entry = unregister_lens(&canon_store, &abs_dir)?;
    let Some(entry) = removed_entry else {
        return Err(format!(
            "Lens directory '{}' does not exist and is not registered in .ket/lenses.json",
            abs_dir.display()
        ));
    };
    let revoked_actor = if args.revoke {
        let actor = entry
            .actor_id
            .ok_or_else(|| "Cannot --revoke: registry entry has no bound actorId".to_string())?;
        ws.revoke_actor(&actor)?;
        Some(actor)
    } else {
        None
    };
    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "path": entry.path,
                "removed": false,
                "prunedRegistryEntry": true,
                "revokedActor": revoked_actor,
            }))
            .map_err(|e| e.to_string())?
        );
    } else if !cli_contract::is_quiet() {
        println!(
            "Pruned missing lens registry entry {}",
            entry.path.display()
        );
        if let Some(ref actor) = revoked_actor {
            println!("  revoked credentials for {actor}");
        }
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    let normalized = normalize_lexical(path);
    let mut suffix = Vec::new();
    let mut cur = normalized.as_path();
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(canon_parent) = parent.canonicalize() {
            let mut result = canon_parent;
            for part in suffix.into_iter().rev() {
                result.push(part);
            }
            return result;
        }
        cur = parent;
    }
    normalized
}

fn relative_lens_path(lens_root: &Path, target: &Path) -> Result<Option<String>, String> {
    let canon_root = canonicalize_best_effort(lens_root);
    let canon_target = canonicalize_best_effort(target);
    let Ok(rel) = canon_target.strip_prefix(&canon_root) else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| format!("Non-UTF-8 path: {}", target.display()))?;
                parts.push(s);
            }
            Component::CurDir => {}
            _ => return Ok(None),
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(parts.join("/")))
}

fn extract_patch_file_paths(patch: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Update File:",
            "*** Add File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let file_rel = rest.trim();
                if !file_rel.is_empty() && !out.iter().any(|p| p == file_rel) {
                    out.push(file_rel.to_owned());
                }
            }
        }
    }
    out
}

fn push_resolved_path(out: &mut Vec<PathBuf>, raw: &str, base_cwd: &Path) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let p = Path::new(trimmed);
    let resolved = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_cwd.join(p)
    };
    if !out.contains(&resolved) {
        out.push(resolved);
    }
}

fn extract_paths_from_hook_payload(raw: &str, fallback_cwd: &Path) -> Vec<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(payload) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let base_cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| fallback_cwd.to_path_buf(), PathBuf::from);

    let mut paths = Vec::new();
    for key in ["file_path", "filePath", "path", "file"] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            push_resolved_path(&mut paths, s, &base_cwd);
        }
    }
    if let Some(tool_input) = payload.get("tool_input").or_else(|| payload.get("toolInput")) {
        for key in ["file_path", "filePath", "path", "file", "target_file"] {
            if let Some(s) = tool_input.get(key).and_then(Value::as_str) {
                push_resolved_path(&mut paths, s, &base_cwd);
            }
        }
        if let Some(edits) = tool_input.get("edits").and_then(Value::as_array) {
            for item in edits {
                for key in ["file_path", "filePath", "path", "file"] {
                    if let Some(s) = item.get(key).and_then(Value::as_str) {
                        push_resolved_path(&mut paths, s, &base_cwd);
                    }
                }
            }
        }
        for key in ["paths", "files"] {
            if let Some(arr) = tool_input.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_resolved_path(&mut paths, s, &base_cwd);
                    }
                }
            }
        }
        for key in ["patch", "input"] {
            if let Some(patch) = tool_input.get(key).and_then(Value::as_str) {
                for rel in extract_patch_file_paths(patch) {
                    push_resolved_path(&mut paths, &rel, &base_cwd);
                }
            }
        }
    }
    paths
}

fn check_single_file(
    target_path: &Path,
    explicit_src: Option<&Path>,
    explicit_store: Option<&Path>,
    ignore_missing_lens: bool,
) -> Result<Option<LensCheckEditReport>, String> {
    let abs_path = absolutize(target_path)?;
    let discovered = daily::discover_lens_from(&abs_path)?
        .or(daily::discover_lens_cwd()?);
    let Some(lens) = discovered else {
        if ignore_missing_lens {
            return Ok(None);
        }
        return Err(format!(
            "No .ket-lens workspace found for '{}'. Open or spawn a lens first.",
            abs_path.display()
        ));
    };
    let Some(rel_path) = relative_lens_path(&lens.lens_root, &abs_path)? else {
        if ignore_missing_lens {
            return Ok(None);
        }
        return Err(format!(
            "File '{}' is outside lens root '{}'",
            abs_path.display(),
            lens.lens_root.display()
        ));
    };
    let mut ignores = ProjectIgnores::new(&lens.lens_root);
    if ignores.ignored(Path::new(&rel_path), false)? {
        return Ok(None);
    }

    let store_root = explicit_store
        .map(Path::to_path_buf)
        .or_else(|| lens.manifest.store_root.clone())
        .or_else(|| explicit_src.map(Path::to_path_buf))
        .or_else(|| lens.manifest.source_dir.clone())
        .or_else(|| daily::find_ket_store_root(&lens.lens_root))
        .ok_or_else(|| {
            format!(
                "Lens at {} has no bound storeRoot/sourceDir. Pass --src <workspace> or --store <dir>.",
                lens.lens_root.display()
            )
        })?;

    let req = LensCheckEditRequest::from_lens_file(&lens.lens_root, &lens.manifest, &rel_path)?;
    let report = match crate::service::select_backend_for_store(
        &store_root,
        Some(&lens.lens_root),
        Some(&lens.manifest),
        None,
        None,
    )? {
        crate::service::SelectedStoreBackend::PerUserService {
            client: svc_client,
            store: canonical_store,
            signer: caller_signer,
        } => svc_client
            .check_edit(
                &canonical_store,
                &caller_signer,
                &req,
                &ket_daemon::SystemClock::new(),
            )
            .map_err(cli_contract::map_workspace_err)?,
        crate::service::SelectedStoreBackend::Embedded => match DaemonClient::discover(&store_root)
        {
            Ok(Some(client)) => match client.check_edit(&req) {
                Ok(report) => report,
                Err(_) => check_lens_edit_offline(&store_root, &req)?,
            },
            Ok(None) | Err(_) => check_lens_edit_offline(&store_root, &req)?,
        },
    };
    update_lens_conflicts_sidecar(&lens.lens_root, &report)?;
    Ok(Some(report))
}

fn check_edit(args: &CheckEditArgs) -> Result<(), String> {
    let mut targets = Vec::new();
    if args.stdin {
        let cwd = env::current_dir().map_err(|e| e.to_string())?;
        let mut raw = String::new();
        io::stdin()
            .read_to_string(&mut raw)
            .map_err(|e| format!("Read hook payload from stdin: {e}"))?;
        targets.extend(extract_paths_from_hook_payload(&raw, &cwd));
    }
    if let Some(ref file) = args.file {
        let abs = absolutize(file)?;
        if !targets.contains(&abs) {
            targets.push(abs);
        }
    }

    if targets.is_empty() {
        if cli_contract::is_json() {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "clean": true,
                    "file": null,
                    "concurrentModifications": [],
                    "contractDrifts": [],
                    "activeSuperpositions": [],
                }))
                .map_err(|e| e.to_string())?
            );
        }
        return Ok(());
    }

    let ignore_missing_lens = args.stdin && args.file.is_none();
    let mut reports = Vec::new();
    for target in &targets {
        if let Some(report) = check_single_file(
            target,
            args.src.as_deref(),
            args.store.as_deref(),
            ignore_missing_lens,
        )? {
            reports.push(report);
        }
    }

    let any_warnings = reports.iter().any(LensCheckEditReport::has_warnings);
    let as_json = cli_contract::is_json();
    let next_steps = vec![
        "Run `ket diff` and `ket sync` to inspect and reconcile concurrent changes.".into(),
    ];
    if as_json {
        let mut payload = if reports.len() == 1 {
            serde_json::to_value(&reports[0]).map_err(|e| e.to_string())?
        } else if reports.is_empty() {
            json!({
                "ok": true,
                "clean": true,
                "file": null,
                "concurrentModifications": [],
                "contractDrifts": [],
                "activeSuperpositions": [],
            })
        } else {
            json!({
                "ok": !any_warnings,
                "clean": !any_warnings,
                "reports": reports,
            })
        };
        if any_warnings && args.fail_on_conflict {
            cli_contract::enrich_negative_json_report(&mut payload, ErrorCode::Conflict, &next_steps);
        }
        cli_contract::emit_json_value(&payload)?;
    } else if !cli_contract::is_quiet() {
        for report in &reports {
            let formatted = report.format_human();
            if !formatted.is_empty() {
                println!("{formatted}");
            }
        }
    }

    if any_warnings && args.fail_on_conflict {
        let mut err = CliError::conflict("Concurrent modifications or conflicts detected");
        for step in next_steps {
            err = err.with_next_step(step);
        }
        if as_json {
            err = err.mark_stdout_emitted();
        }
        return Err(err.into_tagged_string());
    }
    Ok(())
}

fn record_single_file_read(
    target_path: &Path,
    symbol_filter: Option<&str>,
    ignore_missing_lens: bool,
) -> Result<Option<LensRecordReadReport>, String> {
    let abs_path = absolutize(target_path)?;
    let discovered = daily::discover_lens_from(&abs_path)?.or(daily::discover_lens_cwd()?);
    let Some(lens) = discovered else {
        if ignore_missing_lens {
            return Ok(None);
        }
        return Err(format!(
            "No .ket-lens workspace found for '{}'. Open or spawn a lens first.",
            abs_path.display()
        ));
    };
    let Some(rel_path) = relative_lens_path(&lens.lens_root, &abs_path)? else {
        if ignore_missing_lens {
            return Ok(None);
        }
        return Err(format!(
            "File '{}' is outside lens root '{}'",
            abs_path.display(),
            lens.lens_root.display()
        ));
    };
    let report = record_lens_file_read(
        &lens.lens_root,
        &lens.manifest,
        &rel_path,
        symbol_filter,
        DEFAULT_MAX_LENS_READ_ENTRIES,
    )?;
    Ok(Some(report))
}

fn record_read(args: &RecordReadArgs) -> Result<(), String> {
    let _ = (&args.src, &args.store);
    let mut targets = Vec::new();
    if args.stdin {
        let cwd = env::current_dir().map_err(|e| e.to_string())?;
        let mut raw = String::new();
        io::stdin()
            .read_to_string(&mut raw)
            .map_err(|e| format!("Read hook payload from stdin: {e}"))?;
        targets.extend(extract_paths_from_hook_payload(&raw, &cwd));
    }
    if let Some(ref file) = args.file {
        let abs = absolutize(file)?;
        if !targets.contains(&abs) {
            targets.push(abs);
        }
    }

    if targets.is_empty() {
        if cli_contract::is_json() {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "file": null,
                    "recorded": [],
                    "totalTracked": 0,
                    "truncated": false,
                    "ignored": false,
                }))
                .map_err(|e| e.to_string())?
            );
        }
        return Ok(());
    }

    let ignore_missing_lens = args.stdin && args.file.is_none();
    let mut reports = Vec::new();
    for target in &targets {
        if let Some(report) =
            record_single_file_read(target, args.symbol.as_deref(), ignore_missing_lens)?
        {
            reports.push(report);
        }
    }

    if cli_contract::is_json() {
        if reports.len() == 1 {
            println!(
                "{}",
                serde_json::to_string_pretty(&reports[0]).map_err(|e| e.to_string())?
            );
        } else if reports.is_empty() {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "file": null,
                    "recorded": [],
                    "totalTracked": 0,
                    "truncated": false,
                    "ignored": false,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "reports": reports,
                }))
                .map_err(|e| e.to_string())?
            );
        }
    }
    Ok(())
}

fn hook_entry_contains_command(entry: &Value, needle: &str) -> bool {
    if entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| cmd.contains(needle))
    {
        return true;
    }
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hooks| {
            hooks.iter().any(|h| {
                h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|cmd| cmd.contains(needle))
            })
        })
}

fn is_ket_check_edit_hook_entry(entry: &Value) -> bool {
    hook_entry_contains_command(entry, "ket lens check-edit")
}

fn is_ket_record_read_hook_entry(entry: &Value) -> bool {
    hook_entry_contains_command(entry, "ket lens record-read")
}

fn ensure_git_local_exclude(root: &Path, patterns: &[&str]) -> Result<(), String> {
    let git_dir = root.join(".git");
    if !git_dir.is_dir() || git_dir.is_symlink() {
        return Ok(());
    }
    let info_dir = git_dir.join("info");
    if info_dir.is_symlink() {
        return Ok(());
    }
    fs::create_dir_all(&info_dir).map_err(|e| format!("Create {}: {e}", info_dir.display()))?;
    let exclude_path = info_dir.join("exclude");
    if exclude_path.is_symlink() {
        return Ok(());
    }
    let mut content = if exclude_path.try_exists().map_err(|e| e.to_string())? {
        fs::read_to_string(&exclude_path)
            .map_err(|e| format!("Read {}: {e}", exclude_path.display()))?
    } else {
        String::new()
    };
    let existing_lines: BTreeSet<String> = content
        .lines()
        .map(|line| line.trim().to_owned())
        .collect();
    let mut added = false;
    for pattern in patterns {
        if !existing_lines.contains(*pattern) {
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(pattern);
            content.push('\n');
            added = true;
        }
    }
    if added {
        write_atomic(&exclude_path, content.as_bytes())?;
    }
    Ok(())
}

fn install_harness_hook(
    lens_dir: &Path,
    harness: HookHarness,
    include_record_reads: bool,
) -> Result<PathBuf, String> {
    if !lens_dir.is_dir() {
        return Err(format!(
            "Target directory '{}' does not exist or is not a directory",
            lens_dir.display()
        ));
    }
    let rel = harness.rel_config_path();
    let target_path = lens_dir.join(rel);
    let parent_dir = target_path
        .parent()
        .ok_or_else(|| format!("Invalid hook path {rel}"))?;
    if parent_dir.is_symlink() {
        return Err(format!(
            "Refusing to write hook config through symlink directory '{}'",
            parent_dir.display()
        ));
    }
    if target_path.is_symlink() {
        return Err(format!(
            "Refusing to overwrite symlinked hook config '{}'",
            target_path.display()
        ));
    }
    fs::create_dir_all(parent_dir)
        .map_err(|e| format!("Create {}: {e}", parent_dir.display()))?;

    let mut root_obj = if target_path.try_exists().map_err(|e| e.to_string())? {
        let existing_bytes = fs::read(&target_path)
            .map_err(|e| format!("Read {}: {e}", target_path.display()))?;
        let parsed: Value = serde_json::from_slice(&existing_bytes)
            .map_err(|e| format!("Invalid existing JSON in {}: {e}", target_path.display()))?;
        parsed
            .as_object()
            .cloned()
            .ok_or_else(|| format!("Expected JSON object in {}", target_path.display()))?
    } else {
        serde_json::Map::new()
    };

    match harness {
        HookHarness::Claude => {
            let hooks_obj = root_obj
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| format!("Expected 'hooks' object in {}", target_path.display()))?;
            let entries = hooks_obj
                .entry("PostToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| {
                    format!("Expected 'hooks.PostToolUse' array in {}", target_path.display())
                })?;
            entries.retain(|entry| !is_ket_check_edit_hook_entry(entry));
            entries.push(json!({
                "matcher": "Edit|Write|MultiEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": CHECK_EDIT_HOOK_COMMAND
                    }
                ]
            }));
            if include_record_reads {
                entries.retain(|entry| !is_ket_record_read_hook_entry(entry));
                entries.push(json!({
                    "matcher": "Read",
                    "hooks": [
                        {
                            "type": "command",
                            "command": RECORD_READ_HOOK_COMMAND
                        }
                    ]
                }));
            }
        }
        HookHarness::Codex => {
            let hooks_obj = root_obj
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| format!("Expected 'hooks' object in {}", target_path.display()))?;
            let entries = hooks_obj
                .entry("PostToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| {
                    format!("Expected 'hooks.PostToolUse' array in {}", target_path.display())
                })?;
            entries.retain(|entry| !is_ket_check_edit_hook_entry(entry));
            entries.push(json!({
                "matcher": "apply_patch|edit_file|write_file|Edit|Write",
                "hooks": [
                    {
                        "type": "command",
                        "command": CHECK_EDIT_HOOK_COMMAND
                    }
                ]
            }));
            if include_record_reads {
                entries.retain(|entry| !is_ket_record_read_hook_entry(entry));
                entries.push(json!({
                    "matcher": "read_file|Read|view_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": RECORD_READ_HOOK_COMMAND
                        }
                    ]
                }));
            }
        }
        HookHarness::Cursor => {
            root_obj.entry("version").or_insert_with(|| json!(1));
            let hooks_obj = root_obj
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| format!("Expected 'hooks' object in {}", target_path.display()))?;
            let entries = hooks_obj
                .entry("afterFileEdit")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| {
                    format!(
                        "Expected 'hooks.afterFileEdit' array in {}",
                        target_path.display()
                    )
                })?;
            entries.retain(|entry| !is_ket_check_edit_hook_entry(entry));
            entries.push(json!({
                "command": CHECK_EDIT_HOOK_COMMAND
            }));
            if include_record_reads {
                let read_entries = hooks_obj
                    .entry("beforeReadFile")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or_else(|| {
                        format!(
                            "Expected 'hooks.beforeReadFile' array in {}",
                            target_path.display()
                        )
                    })?;
                read_entries.retain(|entry| !is_ket_record_read_hook_entry(entry));
                read_entries.push(json!({
                    "command": RECORD_READ_HOOK_COMMAND
                }));
            }
        }
    }

    let mut encoded =
        serde_json::to_string_pretty(&Value::Object(root_obj)).map_err(|e| e.to_string())?;
    encoded.push('\n');
    write_atomic(&target_path, encoded.as_bytes())?;
    ensure_git_local_exclude(lens_dir, &[".ket-lens/", rel])?;
    Ok(target_path)
}

fn init_hooks(args: &InitHooksArgs) -> Result<(), String> {
    let target_dir = if let Some(ref dir) = args.dir {
        absolutize(dir)?
    } else if let Some(lens) = daily::discover_lens_cwd()? {
        lens.lens_root
    } else {
        env::current_dir().map_err(|e| e.to_string())?
    };
    let written = install_harness_hook(&target_dir, args.harness, args.record_reads)?;
    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "harness": args.harness.as_str(),
                "dir": target_dir,
                "hookFile": written,
                "command": CHECK_EDIT_HOOK_COMMAND,
                "recordReads": args.record_reads,
                "recordReadCommand": args.record_reads.then_some(RECORD_READ_HOOK_COMMAND),
            }))
            .map_err(|e| e.to_string())?
        );
    } else if !cli_contract::is_quiet() {
        if args.record_reads {
            println!(
                "Initialized {} hook config at {} (commands: `{}` and `{}`)",
                args.harness.as_str(),
                written.display(),
                CHECK_EDIT_HOOK_COMMAND,
                RECORD_READ_HOOK_COMMAND
            );
        } else {
            println!(
                "Initialized {} hook config at {} (command: `{}`)",
                args.harness.as_str(),
                written.display(),
                CHECK_EDIT_HOOK_COMMAND
            );
        }
    }
    Ok(())
}

pub(super) fn run(cmd: LensCommand) -> Result<(), String> {
    match *cmd.action {
        LensAction::Spawn(args) => spawn(*args),
        LensAction::List(args) => list(&args),
        LensAction::Close(args) => close(&args),
        LensAction::CheckEdit(args) => check_edit(&args),
        LensAction::RecordRead(args) => record_read(&args),
        LensAction::InitHooks(args) => init_hooks(&args),
    }
}
