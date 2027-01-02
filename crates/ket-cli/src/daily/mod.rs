mod goals;
mod history;
mod range;
mod resolve;
mod service_client;
mod track;
mod tree;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::Subcommand;
use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, ShortLivedCert};
use ket_daemon::DaemonWorkspaceContext;
use ket_workspace::{
    resolve_local_signer,
    validate_external_key_path,
    KetWorkspaceServer,
    LocalLensManifest,
    McpProfile,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(super) use tree::{after_land, ensure_lens, initialize, prepare_land};

#[derive(clap::Args)]
pub(super) struct CheckoutArgs {
    /// Frontier, release or track:NAME
    frontier: String,
    /// Export only matching path prefixes
    #[arg(long, requires = "out")]
    path: Vec<String>,
    /// Use a reviewed historical package lock from this directory
    #[arg(long, requires = "out")]
    plugin_root: Option<PathBuf>,
    #[arg(long)]
    offline: bool,
    #[arg(long, visible_alias = "out-dir")]
    out: Option<PathBuf>,
    /// Projection mode (`preserved` or `canonical`; defaults to repository default or `preserved`)
    #[arg(long, requires = "out")]
    projection: Option<String>,
    /// Optional explicit versioned canonical projection config JSON file
    #[arg(long, requires = "out")]
    projection_config: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Manage atomic Goals and bind the current lens
    Goal {
        #[command(subcommand)]
        action: Box<goals::Action>,
    },
    /// Inspect local edits, pending patches and conflicts
    Status,
    /// Show local edits or compare two exact refs (e.g. F1..F3 or prod..dev)
    Diff(Box<range::Args>),
    /// Export one page of the dependency inventory as JSON
    Inventory {
        /// F<number>, track:<name> or release:<label>
        #[arg(long)]
        at: String,
        /// Previous snapshot reference for a delta
        #[arg(long, requires = "base_pin")]
        from: Option<String>,
        /// Base pin for delta inventory
        #[arg(long, requires = "from")]
        base_pin: Option<String>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// List signed audit entries and causal parents
    Log,
    /// Inspect one patch or frontier (e.g. F2)
    Show { revision: String },
    /// Compare competing variants and sign a resolution
    Resolve(Box<resolve::Args>),
    /// Land a signed inverse change set or patch without changing working files
    Revert(Box<RevertArgs>),
    /// Inspect a frontier or export it into a new directory
    Checkout(Box<CheckoutArgs>),
    /// Inspect, configure, and integrate tracks or manage proposals
    Track {
        #[command(subcommand)]
        action: Option<Box<track::Action>>,
    },
    /// Integrate a source track or proposal:<slug> into a destination track
    Integrate(Box<track::Integrate>),
    /// Create, combine, approve, or list proposals
    Proposal {
        #[command(subcommand)]
        action: Box<track::Proposal>,
    },
    /// Sign a quarantine, release, or step-up action.
    Security(Box<SecurityArgs>),
    /// Excise a compromised actor and causally tainted changes
    Excise(Box<ExciseArgs>),
}

#[derive(Debug, Clone, clap::Args)]
pub(crate) struct RevertArgs {
    /// Patch ID(s) or a changeSetId (`cs1_...`) to revert
    #[arg(value_name = "TARGET", required_unless_present = "change_set")]
    pub(crate) targets: Vec<String>,
    /// Revert all members of a specific change set (`cs1_...`)
    #[arg(long, conflicts_with = "targets")]
    pub(crate) change_set: Option<String>,
    /// Preview affected nodes, siblings, dependents, overlaps, persistent invariants, and verification scope without mutating history
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Pin execution to an exact preview plan digest from `--dry-run` (rejects stale frontiers or changed scope)
    #[arg(long, conflicts_with = "dry_run")]
    pub(crate) plan: Option<String>,
    /// Optional custom intent message for the signed inverse change set or patch
    #[arg(short = 'm', long)]
    pub(crate) message: Option<String>,
    /// Destination landing track override (defaults to workspace default landing track)
    #[arg(long)]
    pub(crate) track: Option<String>,
    /// Use a specific ML-DSA-87 signing key file for the reverting actor
    #[arg(long)]
    pub(crate) key_file: Option<PathBuf>,
    /// Optional short-lived ML-DSA-87 certificate for the reverting actor
    #[arg(long)]
    pub(crate) cert_file: Option<PathBuf>,
    /// Optional independent co-signer ML-DSA-87 key file (when track or policy requires independent approval)
    #[arg(long)]
    pub(crate) cosign_key_file: Option<PathBuf>,
    /// Optional short-lived ML-DSA-87 certificate for the independent co-signer
    #[arg(long)]
    pub(crate) cosign_cert_file: Option<PathBuf>,
}

pub(crate) fn parse_revert_selection(
    args: &RevertArgs,
) -> Result<ket_workspace::RevertSelection, String> {
    if let Some(ref cs) = args.change_set {
        let trimmed = cs.trim();
        if trimmed.is_empty() {
            return Err("--change-set must not be empty".into());
        }
        return Ok(ket_workspace::RevertSelection::ChangeSet {
            change_set_id: trimmed.to_owned(),
        });
    }
    if args.targets.is_empty() {
        return Err("Provide at least one patch ID or --change-set <changeSetId>".into());
    }
    if args.targets.len() == 1 && args.targets[0].trim().starts_with("cs1_") {
        return Ok(ket_workspace::RevertSelection::ChangeSet {
            change_set_id: args.targets[0].trim().to_owned(),
        });
    }
    if args.targets.iter().any(|t| t.trim().starts_with("cs1_")) {
        return Err(
            "Cannot mix a changeSetId with individual patch IDs; use --change-set <changeSetId> or explicit patch IDs"
                .into(),
        );
    }
    Ok(ket_workspace::RevertSelection::Patches {
        patch_ids: args.targets.iter().map(|t| t.trim().to_owned()).collect(),
    })
}

#[derive(Debug, Default, clap::Args)]
pub(crate) struct ExciseArgs {
    #[arg(
        required_unless_present_any = ["goal", "patches", "change_sets"],
        conflicts_with_all = ["goal", "patches", "change_sets"]
    )]
    pub(crate) actor: Option<String>,
    #[arg(long, conflicts_with_all = ["whole_goals", "patches", "change_sets"])]
    pub(crate) goal: Option<String>,
    #[arg(long)]
    pub(crate) whole_goals: bool,
    /// Excise one or more selected patch IDs surgically (repeatable)
    #[arg(long = "patch", value_name = "PATCH_ID")]
    pub(crate) patches: Vec<String>,
    /// Excise one or more selected change-set IDs surgically (repeatable)
    #[arg(long = "change-set", value_name = "CHANGE_SET_ID")]
    pub(crate) change_sets: Vec<String>,
    /// Authorize additional unsafe-dependent patch IDs for removal (repeatable)
    #[arg(long = "additional-patch", value_name = "PATCH_ID")]
    pub(crate) additional_patches: Vec<String>,
    /// Explicit reason bound into the signed excision record (required for --patch/--change-set)
    #[arg(long)]
    pub(crate) reason: Option<String>,
    /// Handling for unsafe surviving dependents: block (default) or quarantine
    #[arg(long = "unsafe-dependents", value_parser = ["block", "quarantine"])]
    pub(crate) unsafe_dependents: Option<String>,
    /// Preview affected patches and emit a plan ID without modifying the workspace
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Authorize excision bound to the exact plan ID from `--dry-run`
    #[arg(long, conflicts_with = "dry_run")]
    pub(crate) plan: Option<String>,
    /// Prompt for interactive plan confirmation in a TTY (automation should use `--dry-run` + `--plan`)
    #[arg(long, conflicts_with_all = ["dry_run", "plan"])]
    pub(crate) interactive: bool,
    /// Use the signing key of an authorized principal (required when excising the default local actor)
    #[arg(long)]
    pub(crate) key_file: Option<PathBuf>,
    /// Optional short-lived certificate for a cert-authenticated requester
    #[arg(long)]
    pub(crate) cert_file: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct SecurityArgs {
    #[arg(value_parser=["quarantine","release","step-up","step-up-cert"])]
    action: String,
    target: String,
    #[arg(long)]
    expires_at: Option<u64>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    cert_file: Option<PathBuf>,
}

/// Discovered lens root and its validated `.ket-lens/manifest.json`.
#[derive(Debug, Clone)]
pub(crate) struct DiscoveredLens {
    pub(crate) lens_root: PathBuf,
    pub(crate) manifest: LocalLensManifest,
}

pub(crate) fn is_ket_store_dir(path: &Path) -> bool {
    let store = path.join(".ket");
    ["config.json", "state.json", "transaction.json"]
        .iter()
        .any(|marker| store.join(marker).is_file())
}

pub(crate) fn find_ket_store_root(start: &Path) -> Option<PathBuf> {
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
        .find(|p| is_ket_store_dir(p))
        .map(PathBuf::from)
}

/// Walk upward from `start` to find the nearest enclosing `.ket-lens/manifest.json`.
pub(crate) fn discover_lens_from(start: &Path) -> Result<Option<DiscoveredLens>, String> {
    let resolved = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(start)
    };
    let anchor = if resolved.is_file() {
        resolved
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(resolved)
    } else {
        resolved
    };
    for ancestor in anchor.ancestors() {
        if ancestor.join(".ket-lens/manifest.json").is_file() {
            let manifest = LocalLensManifest::load(ancestor)?;
            return Ok(Some(DiscoveredLens {
                lens_root: ancestor.to_path_buf(),
                manifest,
            }));
        }
    }
    Ok(None)
}

/// Walk upward from the current working directory to find an enclosing lens manifest.
pub(crate) fn discover_lens_cwd() -> Result<Option<DiscoveredLens>, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    discover_lens_from(&cwd)
}

fn ensure_bound_store_available(path: &Path) -> Result<(), String> {
    if !path.is_dir() || !is_ket_store_dir(path) {
        return Err(format!(
            "Backing .ket store at {} is unavailable (moved directory or disconnected drive). Reconnect the volume or pass --src/--store <path>.",
            path.display()
        ));
    }
    Ok(())
}

/// Resolve the backing workspace `(source_dir, store_opt)` and active lens directory from
/// explicit overrides, an enclosing `.ket-lens/manifest.json`, or an enclosing `.ket/` store.
pub(crate) fn resolve_workspace_context(
    explicit_src: Option<PathBuf>,
    explicit_store: Option<PathBuf>,
) -> Result<(PathBuf, Option<PathBuf>, PathBuf, Option<LocalLensManifest>), String> {
    if let Some(src) = explicit_src {
        let lens = discover_lens_from(&src)?;
        let (lens_dir, manifest) = match lens {
            Some(d) => (d.lens_root, Some(d.manifest)),
            None => (src.clone(), None),
        };
        return Ok((src, explicit_store, lens_dir, manifest));
    }
    if let Some(lens) = discover_lens_cwd()? {
        let store = explicit_store.or_else(|| lens.manifest.store_root.clone());
        let src = lens
            .manifest
            .source_dir
            .clone()
            .or_else(|| store.clone())
            .or_else(|| find_ket_store_root(&lens.lens_root))
            .ok_or_else(|| {
                format!(
                    "Lens at {} has no bound storeRoot/sourceDir and no enclosing .ket workspace. Pass --src <workspace>",
                    lens.lens_root.display()
                )
            })?;
        ensure_bound_store_available(store.as_deref().unwrap_or(&src))?;
        return Ok((src, store, lens.lens_root, Some(lens.manifest)));
    }
    if let Some(store) = explicit_store {
        return Ok((store.clone(), Some(store.clone()), store, None));
    }
    let root = work_dir(None)?;
    Ok((root.clone(), None, root, None))
}

pub(crate) fn load_key_pair_from_file(path: &Path) -> Result<ActorKeyPair, String> {
    let raw = std::fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
    if key.private_key_b64.is_none() {
        return Err(format!(
            "Key file {} does not contain a private ML-DSA-87 signing key",
            path.display()
        ));
    }
    Ok(key)
}

pub(crate) fn load_actor_id_from_key_file(path: &Path) -> Result<String, String> {
    let raw = std::fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
    Ok(key.actor_id)
}

pub(crate) fn load_cert_from_file(path: &Path) -> Result<ShortLivedCert, String> {
    let raw = std::fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("Invalid {}: {e}", path.display()))
}

/// Resolve actor identity and optional certificate for non-signing `ket check` preflight
/// using the same override priority as [`resolve_lens_credentials`], without ever requiring
/// private signing key material.
pub(crate) fn resolve_check_identity(
    ws: &KetWorkspaceServer,
    lens_root: Option<&Path>,
    manifest: Option<&LocalLensManifest>,
    explicit_actor: Option<&str>,
    explicit_key_file: Option<&Path>,
    explicit_cert_file: Option<&Path>,
) -> Result<(Option<String>, Option<ShortLivedCert>), String> {
    let mut key_actor: Option<String> = None;
    let mut key_overridden = false;
    if let Some(kp_path) = explicit_key_file {
        if let Some(lr) = lens_root {
            validate_external_key_path(kp_path, lr, &[&ws.source_dir, &ws.store_root])?;
        }
        key_actor = Some(load_actor_id_from_key_file(kp_path)?);
        key_overridden = true;
    } else if let Some(env_key) = std::env::var_os("KET_SIGNING_KEY") {
        let kp_path = PathBuf::from(env_key);
        key_actor = Some(load_actor_id_from_key_file(&kp_path)?);
        key_overridden = true;
    } else if let (Some(lr), Some(m)) = (lens_root, manifest) {
        if let Some(ref kp_path) = m.key_file {
            m.validate_bindings(lr, &[&ws.source_dir, &ws.store_root])?;
            let id = load_actor_id_from_key_file(kp_path)?;
            if let Some(ref bound_actor) = m.actor_id {
                if bound_actor != &id {
                    return Err(format!(
                        "Lens manifest actorId '{bound_actor}' does not match keyFile actor '{id}'"
                    ));
                }
            }
            key_actor = Some(id);
        }
    }

    let cert = if let Some(cp) = explicit_cert_file {
        Some(load_cert_from_file(cp)?)
    } else if !key_overridden {
        manifest
            .and_then(|m| m.cert_file.as_deref())
            .map(load_cert_from_file)
            .transpose()?
    } else {
        None
    };

    let actor_id = if let Some(actor) = explicit_actor {
        Some(actor.to_owned())
    } else if key_overridden {
        key_actor
    } else {
        manifest
            .and_then(|m| m.actor_id.clone())
            .or(key_actor)
            .or_else(|| cert.as_ref().map(|c| c.actor_id.clone()))
            .or_else(|| signer(ws).ok().map(|kp| kp.actor_id))
    };

    Ok((actor_id, cert))
}

/// Resolve client signing key and optional certificate with override priority:
/// explicit CLI `--key-file`/`--cert-file` > `KET_SIGNING_KEY` env var > lens manifest
/// external `keyFile`/`certFile` > workspace default `local_signer()`.
pub(crate) fn resolve_lens_credentials(
    ws: &KetWorkspaceServer,
    lens_root: Option<&Path>,
    manifest: Option<&LocalLensManifest>,
    explicit_key_file: Option<&Path>,
    explicit_cert_file: Option<&Path>,
) -> Result<(ActorKeyPair, Option<ShortLivedCert>, bool), String> {
    if let Some(kp_path) = explicit_key_file {
        if let Some(lr) = lens_root {
            validate_external_key_path(kp_path, lr, &[&ws.source_dir, &ws.store_root])?;
        }
        let key = load_key_pair_from_file(kp_path)?;
        let cert = match explicit_cert_file {
            Some(cp) => Some(load_cert_from_file(cp)?),
            None => None,
        };
        return Ok((key, cert, true));
    }
    if let Some(env_key) = std::env::var_os("KET_SIGNING_KEY") {
        let kp_path = PathBuf::from(env_key);
        let key = load_key_pair_from_file(&kp_path)?;
        let cert = match explicit_cert_file {
            Some(cp) => Some(load_cert_from_file(cp)?),
            None => None,
        };
        return Ok((key, cert, true));
    }
    if let (Some(lr), Some(m)) = (lens_root, manifest) {
        if let Some(ref kp_path) = m.key_file {
            m.validate_bindings(lr, &[&ws.source_dir, &ws.store_root])?;
            let key = load_key_pair_from_file(kp_path)?;
            if let Some(ref bound_actor) = m.actor_id {
                if bound_actor != &key.actor_id {
                    return Err(format!(
                        "Lens manifest actorId '{bound_actor}' does not match keyFile actor '{}'",
                        key.actor_id
                    ));
                }
            }
            let cert_path = explicit_cert_file.or(m.cert_file.as_deref());
            let cert = cert_path.map(load_cert_from_file).transpose()?;
            return Ok((key, cert, false));
        }
    }
    let key = signer(ws)?;
    let cert = explicit_cert_file.map(load_cert_from_file).transpose()?;
    Ok((key, cert, false))
}

/// Resolve the default local ML-DSA-87 signer from lightweight daemon context
/// without opening a second [`KetWorkspaceServer`] in the CLI process.
pub(crate) fn local_signer_from_context(
    ctx: &DaemonWorkspaceContext,
) -> Result<ActorKeyPair, String> {
    resolve_local_signer(
        &ctx.store_root,
        ctx.key_id.as_deref(),
        None,
        &ctx.revoked_actors,
        &ctx.enrolled_actors,
        &ctx.public_keys,
    )
}

/// Resolve client signing key and optional certificate from lightweight daemon context
/// without opening a second [`KetWorkspaceServer`] in the CLI process.
pub(crate) fn resolve_lens_credentials_from_context(
    ctx: &DaemonWorkspaceContext,
    lens_root: Option<&Path>,
    manifest: Option<&LocalLensManifest>,
    explicit_key_file: Option<&Path>,
    explicit_cert_file: Option<&Path>,
) -> Result<(ActorKeyPair, Option<ShortLivedCert>, bool), String> {
    if let Some(kp_path) = explicit_key_file {
        if let Some(lr) = lens_root {
            validate_external_key_path(kp_path, lr, &[&ctx.source_dir, &ctx.store_root])?;
        }
        let key = load_key_pair_from_file(kp_path)?;
        let cert = match explicit_cert_file {
            Some(cp) => Some(load_cert_from_file(cp)?),
            None => None,
        };
        return Ok((key, cert, true));
    }
    if let Some(env_key) = std::env::var_os("KET_SIGNING_KEY") {
        let kp_path = PathBuf::from(env_key);
        let key = load_key_pair_from_file(&kp_path)?;
        let cert = match explicit_cert_file {
            Some(cp) => Some(load_cert_from_file(cp)?),
            None => None,
        };
        return Ok((key, cert, true));
    }
    if let (Some(lr), Some(m)) = (lens_root, manifest) {
        if let Some(ref kp_path) = m.key_file {
            m.validate_bindings(lr, &[&ctx.source_dir, &ctx.store_root])?;
            let key = load_key_pair_from_file(kp_path)?;
            if let Some(ref bound_actor) = m.actor_id {
                if bound_actor != &key.actor_id {
                    return Err(format!(
                        "Lens manifest actorId '{bound_actor}' does not match keyFile actor '{}'",
                        key.actor_id
                    ));
                }
            }
            let cert_path = explicit_cert_file.or(m.cert_file.as_deref());
            let cert = cert_path.map(load_cert_from_file).transpose()?;
            return Ok((key, cert, false));
        }
    }
    let key = local_signer_from_context(ctx)?;
    let cert = explicit_cert_file.map(load_cert_from_file).transpose()?;
    Ok((key, cert, false))
}

pub(super) fn work_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    if let Some(found) = find_ket_store_root(&cwd) {
        return Ok(found);
    }
    if let Some(lens) = discover_lens_from(&cwd)? {
        if let Some(root) = lens.manifest.source_dir.or(lens.manifest.store_root) {
            ensure_bound_store_available(&root)?;
            return Ok(root);
        }
    }
    Err("No .ket workspace here or above. Run 'ket init' at the project root".into())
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

fn extract_command_creds(command: &Command) -> (Option<&Path>, Option<&Path>) {
    match command {
        Command::Revert(args) => (args.key_file.as_deref(), args.cert_file.as_deref()),
        Command::Security(args) => (args.key_file.as_deref(), args.cert_file.as_deref()),
        Command::Excise(args) => (args.key_file.as_deref(), args.cert_file.as_deref()),
        Command::Integrate(args) => (args.key_file.as_deref(), args.cert_file.as_deref()),
        Command::Track {
            action: Some(action),
        } => match action.as_ref() {
            track::Action::Create(a) => (a.key_file.as_deref(), a.cert_file.as_deref()),
            track::Action::Update(a) => (a.key_file.as_deref(), a.cert_file.as_deref()),
            track::Action::SetDefault(a) => (a.key_file.as_deref(), a.cert_file.as_deref()),
            track::Action::Delete {
                key_file,
                cert_file,
                ..
            }
            | track::Action::SetApproval {
                key_file,
                cert_file,
                ..
            } => (key_file.as_deref(), cert_file.as_deref()),
            track::Action::Integrate(a) => (a.key_file.as_deref(), a.cert_file.as_deref()),
            track::Action::Proposal { action } => extract_proposal_creds(action),
            track::Action::List | track::Action::Show { .. } => (None, None),
        },
        Command::Proposal { action } => extract_proposal_creds(action),
        _ => (None, None),
    }
}

fn extract_proposal_creds(action: &track::Proposal) -> (Option<&Path>, Option<&Path>) {
    match action {
        track::Proposal::Approve {
            key_file,
            cert_file,
            ..
        } => (key_file.as_deref(), cert_file.as_deref()),
        track::Proposal::Revise(a) => (a.target.key_file.as_deref(), a.target.cert_file.as_deref()),
        track::Proposal::Verify(a) | track::Proposal::Withdraw(a) => {
            (a.key_file.as_deref(), a.cert_file.as_deref())
        }
        track::Proposal::Reject(a) | track::Proposal::RequestChanges(a) => {
            (a.target.key_file.as_deref(), a.target.cert_file.as_deref())
        }
        _ => (None, None),
    }
}

pub(super) fn run(command: Command) -> Result<(), String> {
    if let Command::Resolve(args) = command {
        let lens_hint = args
            .from_lens
            .as_deref()
            .filter(|p| *p != Path::new("."))
            .map(discover_lens_from)
            .transpose()?
            .flatten()
            .or(discover_lens_cwd()?);
        let store = args
            .store
            .clone()
            .or_else(|| lens_hint.as_ref().and_then(|l| l.manifest.store_root.clone()));
        let src = args
            .src
            .clone()
            .or_else(|| {
                lens_hint
                    .as_ref()
                    .and_then(|l| l.manifest.source_dir.clone().or_else(|| l.manifest.store_root.clone()))
            })
            .or_else(|| {
                lens_hint
                    .as_ref()
                    .and_then(|l| find_ket_store_root(&l.lens_root))
            });
        let root = match src {
            Some(path) => path,
            None => work_dir(None)?,
        };
        let resolve_store_root = store.as_deref().unwrap_or(&root);
        if let crate::service::SelectedStoreBackend::PerUserService {
            client,
            store: canonical_store,
            signer,
        } = crate::service::select_backend_for_store(
            resolve_store_root,
            lens_hint.as_ref().map(|l| l.lens_root.as_path()),
            lens_hint.as_ref().map(|l| &l.manifest),
            None,
            None,
        )? {
            return service_client::run_resolve(
                &client,
                &canonical_store,
                &signer,
                &args,
                lens_hint.as_ref(),
            );
        }
        let mut ws = KetWorkspaceServer::new(root, store, McpProfile::Full)?;
        return resolve::run(&mut ws, &args, lens_hint.as_ref());
    }
    let (src, store, lens_dir, manifest) = {
        let _disc_guard = ket_core::startup_profile_guard("cli.discovery", || {
            let cmd = if matches!(command, Command::Status) {
                "status"
            } else {
                "daily"
            };
            format!("cmd={cmd}")
        });
        resolve_workspace_context(None, None)?
    };
    let effective_store_root = store.as_deref().unwrap_or(&src);
    let (explicit_key, explicit_cert) = extract_command_creds(&command);
    if let crate::service::SelectedStoreBackend::PerUserService {
        client,
        store: canonical_store,
        signer,
    } = crate::service::select_backend_for_store(
        effective_store_root,
        Some(&lens_dir),
        manifest.as_ref(),
        explicit_key,
        explicit_cert,
    )? {
        return service_client::run_daily_command(
            effective_store_root,
            &lens_dir,
            manifest.as_ref(),
            &client,
            &canonical_store,
            &signer,
            command,
        );
    }
    let inspection = match &command {
        Command::Diff(_)
        | Command::Inventory { .. }
        | Command::Log
        | Command::Show { .. }
        | Command::Checkout(_) => true,
        Command::Proposal { action } => action.inert(),
        Command::Track { action } => {
            matches!(action.as_deref(),Some(track::Action::Proposal{action}) if action.inert())
        }
        _ => false,
    };
    let mut ws = if matches!(command, Command::Status) {
        KetWorkspaceServer::open_or_readonly(src, store, McpProfile::Full)?
    } else if inspection {
        KetWorkspaceServer::open_for_inspection(src, store)?
    } else {
        KetWorkspaceServer::new(src, store, McpProfile::Full)?
    };
    match command {
        Command::Goal { action } => goals::run(&mut ws, &lens_dir, *action),
        Command::Status => {
            let _work_guard =
                ket_core::startup_profile_guard("cli.command_work", || "cmd=status".to_owned());
            ws.refresh_superpositions()?;
            tree::inspect(&ws, &lens_dir, false, None, crate::cli_contract::is_json(), None)
        }
        Command::Inventory {
            at,
            from,
            base_pin,
            cursor,
            limit,
        } => {
            let page = ws.dependency_inventory(&ket_workspace::range::inventory::Query {
                at,
                from,
                base_pin,
                cursor,
                limit,
            })?;
            println!(
                "{}",
                serde_json::to_string(&page).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Diff(args) => range::run(&ws, &lens_dir, &args),
        Command::Log => history::print(&ws, None, crate::cli_contract::is_json()),
        Command::Show { revision } => {
            history::print(&ws, Some(&revision), crate::cli_contract::is_json())
        }
        Command::Checkout(args) => {
            let projection_mode = args
                .projection
                .as_deref()
                .map(ket_core::ProjectionMode::parse_mode)
                .transpose()?;
            let projection_config = args
                .projection_config
                .as_deref()
                .map(crate::load_canonical_projection_config)
                .transpose()?;
            history::checkout(
                &ws,
                &args.frontier,
                args.out.as_deref(),
                &args.path,
                args.plugin_root.as_deref(),
                args.offline,
                projection_mode,
                projection_config.as_ref(),
            )
        }
        Command::Revert(args) => history::revert(&mut ws, &lens_dir, manifest.as_ref(), &args),
        Command::Resolve(_) => unreachable!(),
        Command::Track { action } => {
            track::run(&mut ws, action.map_or(track::Action::List, |a| *a))
        }
        Command::Integrate(args) => track::run(&mut ws, track::Action::Integrate(args)),
        Command::Proposal { action } => track::run(&mut ws, track::Action::Proposal { action }),
        Command::Security(args) => {
            let (key, cert) = track::load_key_and_cert(&ws, args.key_file, args.cert_file)?;
            let result = call_signed_tool(
                &mut ws,
                "ket_security_response",
                json!({"requesterId":key.actor_id,"action":args.action,"target":args.target,"expiresAt":args.expires_at}),
                &key,
                cert.as_ref(),
            )?;
            if result["ok"] != true {
                return Err(result.to_string());
            }
            println!("{result}");
            Ok(())
        }
        Command::Excise(args) => track::excise(&mut ws, &args),
    }
}
