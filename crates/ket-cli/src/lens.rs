use crate::daily;
use clap::{Args, Subcommand};
use ket_crypto::{
    persistence::{ensure_directory, write_private},
    ActorKeyPair, CertDecision, CertScope, ShortLivedCert,
};
use ket_daemon::{
    load_lens_registry, open_lens_for_actor, register_lens, unregister_lens,
    validate_external_key_path, write_atomic, KetWorkspaceServer, LensBinding, LensRegistryEntry,
    LocalLensManifest, McpProfile,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WATCH_PID_FILE: &str = ".ket-lens/watch.pid";
const WATCH_LOG_FILE: &str = ".ket-lens/watch.log";

#[derive(Args)]
pub(super) struct LensCommand {
    #[command(subcommand)]
    action: Box<LensAction>,
}

#[derive(Subcommand)]
pub(super) enum LensAction {
    /// Provision an ephemeral keypair, scoped certificate, and self-contained agent lens
    Spawn(Box<SpawnArgs>),
    /// List active lenses registered against the backing workspace
    List(Box<ListArgs>),
    /// Safely close a lens directory, stopping watchers and optionally revoking credentials
    Close(Box<CloseArgs>),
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
    /// Comma-separated allowed target environments (default: dev)
    #[arg(long, value_delimiter = ',')]
    envs: Vec<String>,
    /// Optional default narrative/story goalId attached to patches landed from this lens
    #[arg(long)]
    goal: Option<String>,
    /// Certificate lifetime in seconds (1..=86400, default: 3600)
    #[arg(long, default_value_t = 3600)]
    ttl: u64,
    /// Spawn a background SSE-backed `ket watch --sync` helper tied to this lens
    #[arg(long)]
    watch: bool,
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
    /// Emit structured JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(super) struct ListArgs {
    /// Backing workspace source directory (auto-discovered when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional explicit backing store root
    #[arg(long)]
    store: Option<PathBuf>,
    /// Emit structured JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(super) struct CloseArgs {
    /// Path to the lens directory to close
    dir: PathBuf,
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
    /// Emit structured JSON output
    #[arg(long)]
    json: bool,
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

fn provision_agent_key_paths(
    ws: &KetWorkspaceServer,
    actor: &str,
    lens_dir: &Path,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    let ket_home = resolve_ket_home()?;
    let agents_root = ket_home.join("agents");
    ensure_directory(&agents_root)?;
    let canonical_agents = agents_root.canonicalize().map_err(|e| e.to_string())?;
    let canonical_source = ws
        .source_dir
        .canonicalize()
        .unwrap_or_else(|_| ws.source_dir.clone());
    let canonical_store = ws
        .store_root
        .canonicalize()
        .unwrap_or_else(|_| ws.store_root.clone());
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

    if ws.access.revoked_actors.contains_key(actor) {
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
                && ws
                    .keys
                    .get(actor)
                    .is_some_and(|registered| registered.public_key_b64 == existing.public_key_b64);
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
                        && ws
                            .keys
                            .get(actor)
                            .is_none_or(|reg| reg.public_key_b64 == k.public_key_b64)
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

fn spawn(args: SpawnArgs) -> Result<(), String> {
    validate_actor_name(&args.actor)?;
    let cwd_lens = daily::discover_lens_cwd()?;
    let (src_dir, store_opt, _, _) =
        daily::resolve_workspace_context(args.src.clone(), args.store.clone())?;
    let mut ws = KetWorkspaceServer::new(&src_dir, store_opt, McpProfile::Full)?;
    if !ws.store_root.join(".ket/config.json").is_file() {
        return Err("Workspace is not initialized. Run 'ket init' first".into());
    }

    let abs_dir = absolutize(&args.dir)?;
    let canon_source = ws
        .source_dir
        .canonicalize()
        .unwrap_or_else(|_| ws.source_dir.clone());
    let canon_store = ws
        .store_root
        .canonicalize()
        .unwrap_or_else(|_| ws.store_root.clone());
    if abs_dir == canon_source
        || abs_dir == canon_store
        || canon_source.starts_with(&abs_dir)
        || canon_store.starts_with(&abs_dir)
    {
        return Err(format!(
            "Refusing to spawn lens at '{}': target overlaps backing workspace",
            abs_dir.display()
        ));
    }
    if abs_dir.join(".ket-lens/manifest.json").is_file() {
        return Err(format!(
            "Directory '{}' already contains an active ket lens. Close it first or choose a new path",
            abs_dir.display()
        ));
    }
    fs::create_dir_all(&abs_dir)
        .map_err(|e| format!("Create lens directory {}: {e}", abs_dir.display()))?;
    let canon_lens = abs_dir.canonicalize().map_err(|e| e.to_string())?;
    if canon_lens == canon_source
        || canon_lens == canon_store
        || canon_source.starts_with(&canon_lens)
        || canon_store.starts_with(&canon_lens)
    {
        return Err(format!(
            "Refusing to spawn lens at '{}': target overlaps backing workspace",
            canon_lens.display()
        ));
    }

    let (key_path, cert_path, keypair) = provision_agent_key_paths(&ws, &args.actor, &canon_lens)?;
    let allowed_modules = if args.modules.is_empty() {
        vec!["*".to_string()]
    } else {
        args.modules
    };
    let allowed_envs = if args.envs.is_empty() {
        vec!["dev".to_string()]
    } else {
        args.envs
    };

    let (explicit_issuer_key, explicit_issuer_cert) = match (&args.issuer_key, &args.issuer_cert) {
        (Some(kp), Some(cp)) => (
            Some(daily::load_key_pair_from_file(kp)?),
            Some(daily::load_cert_from_file(cp)?),
        ),
        (Some(kp), None) => (Some(daily::load_key_pair_from_file(kp)?), None),
        (None, Some(_)) => {
            return Err("Supply --issuer-key alongside --issuer-cert".into());
        }
        (None, None) => {
            if let Some(ref parent_lens) = cwd_lens {
                if let (Some(ref kf), Some(ref cf)) = (
                    &parent_lens.manifest.key_file,
                    &parent_lens.manifest.cert_file,
                ) {
                    parent_lens.manifest.validate_bindings(
                        &parent_lens.lens_root,
                        &[&canon_source, &canon_store],
                    )?;
                    (
                        Some(daily::load_key_pair_from_file(kf)?),
                        Some(daily::load_cert_from_file(cf)?),
                    )
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        }
    };

    let allowed_read_modules = explicit_issuer_cert
        .as_ref()
        .and_then(|c| c.scope.as_ref())
        .map_or_else(|| vec!["*".to_string()], |s| s.allowed_read_modules.clone());
    let scope = CertScope {
        allowed_modules: allowed_modules.clone(),
        allowed_read_modules,
        allowed_envs: allowed_envs.clone(),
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

    let effective_policy = ws
        .effective_actor_policy(&args.actor)
        .ok_or_else(|| format!("Failed to resolve effective policy for '{}'", args.actor))?;
    let binding = LensBinding {
        store_root: Some(canon_store.clone()),
        source_dir: Some(canon_source.clone()),
        actor_id: Some(args.actor.clone()),
        goal_id: args.goal.clone(),
        key_file: Some(key_path.clone()),
        cert_file: Some(cert_path.clone()),
    };

    let manifest = ws.with_snapshot(|ws| {
        let mut manifest = open_lens_for_actor(ws, &canon_lens, &effective_policy, None)?;
        manifest.apply_binding(binding);
        manifest.save(&canon_lens)?;
        Ok(manifest)
    })?;

    register_lens(
        &canon_store,
        LensRegistryEntry {
            path: canon_lens.clone(),
            actor_id: Some(args.actor.clone()),
            goal_id: args.goal.clone(),
            cert_id: Some(cert.cert_id.clone()),
            cert_file: Some(cert_path.clone()),
            key_file: Some(key_path.clone()),
            allowed_modules: allowed_modules.clone(),
            allowed_envs: allowed_envs.clone(),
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

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "path": canon_lens,
                "storeRoot": canon_store,
                "sourceDir": canon_source,
                "actorId": args.actor,
                "goalId": args.goal,
                "baseFrontier": manifest.base_frontier,
                "files": manifest.file_hashes.len(),
                "certId": cert.cert_id,
                "certExpiresAt": cert.not_after,
                "allowedModules": allowed_modules,
                "allowedEnvs": allowed_envs,
                "keyFile": key_path,
                "certFile": cert_path,
                "watchPid": watch_pid,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Spawned agent lens at {} (actor={}, frontier={}, files={})",
            canon_lens.display(),
            args.actor,
            manifest.base_frontier,
            manifest.file_hashes.len()
        );
        println!("  cert:    {} (expires {})", cert.cert_id, cert.not_after);
        println!(
            "  scope:   modules=[{}] envs=[{}]",
            allowed_modules.join(","),
            allowed_envs.join(",")
        );
        if let Some(ref g) = args.goal {
            println!("  goalId:  {g}");
        }
        println!("  keyFile: {}", key_path.display());
        if let Some(pid) = watch_pid {
            println!("  watch:   pid={pid} (SSE --sync)");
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
    let ws = KetWorkspaceServer::new(&src_dir, store_opt, McpProfile::Full)?;
    let registry = load_lens_registry(&ws.store_root)?;
    let now = now_secs();
    let mut rows = Vec::new();

    for entry in &registry.lenses {
        let manifest_path = entry.path.join(".ket-lens/manifest.json");
        if !manifest_path.is_file() {
            let (cert_status, cert_id, cert_expires_at, cert_expires_in_secs) = inspect_cert_status(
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
                "allowedEnvs": entry.allowed_envs,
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
            "certId": cert_id,
            "certStatus": cert_status,
            "certExpiresAt": cert_expires_at,
            "certExpiresInSecs": cert_expires_in_secs,
            "allowedModules": entry.allowed_modules,
            "allowedEnvs": entry.allowed_envs,
            "watching": watch_pid.is_some(),
            "watchPid": watch_pid,
        }));
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "frontier": ws.repo.frontier_id(),
                "storeRoot": ws.store_root,
                "lenses": rows,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    if rows.is_empty() {
        println!("No active lenses registered.");
        return Ok(());
    }
    println!(
        "Active lenses ({}, workspace Frontier {}):",
        rows.len(),
        ws.repo.frontier_id()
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
        if !dirty.is_empty() && !args.force {
            let files: Vec<&str> = dirty.keys().map(String::as_str).collect();
            return Err(format!(
                "Refusing to close lens '{}': {} unlanded edit(s) in [{}]. Run 'ket land' first or pass --force.",
                canon_lens.display(),
                dirty.len(),
                files.join(", ")
            ));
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

        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "path": canon_lens,
                    "removed": true,
                    "stoppedWatcher": stopped_watcher,
                    "revokedActor": revoked_actor,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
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
    if args.json {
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
    } else {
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

pub(super) fn run(cmd: LensCommand) -> Result<(), String> {
    match *cmd.action {
        LensAction::Spawn(args) => spawn(*args),
        LensAction::List(args) => list(&args),
        LensAction::Close(args) => close(&args),
    }
}
