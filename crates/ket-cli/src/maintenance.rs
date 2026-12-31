use crate::cli_contract::{self, CliError};
use crate::daily;
use clap::{Args, Subcommand};
use ket_daemon::gc::{
    run_local_gc, GcOptions, GcReport, DEFAULT_GC_GRACE_SECS,
    DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS,
};
use ket_daemon::workspace::maintenance::{
    self, TrustInspectionReport, TrustReapprovalPlan, TrustReapprovalReport,
    TrustReapprovalSelection,
};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

mod doctor;

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Upgrade legacy workspace metadata after verification and backup
    Migrate { root: Option<PathBuf> },
    /// Verify all objects, checkpoints, signatures and saved workspace state
    Fsck {
        root: Option<PathBuf>,
        /// Rebuild missing or damaged packs from verified objects
        #[arg(long)]
        repair: bool,
        /// Also require a detached signed log tip from this file
        #[arg(long)]
        tip: Option<PathBuf>,
    },
    /// Reclaim unreachable chunks/blobs via safe two-phase mark-and-sweep GC and optional DEK crypto-shredding
    Gc {
        root: Option<PathBuf>,
        /// Report reclaimable objects and bytes by category without deleting or updating marks
        #[arg(long)]
        dry_run: bool,
        /// Two-phase grace window in seconds before marked objects are physically swept (0 sweeps immediately)
        #[arg(long, default_value_t = DEFAULT_GC_GRACE_SECS)]
        grace_secs: u64,
        /// Seal committed audit log entries into .ket/log.klog, pack live loose public objects, and prune unpinned intermediate checkpoints and stale cache entries
        #[arg(long)]
        compact: bool,
        /// Immediately crypto-shred one or more confidentiality scope DEKs before sweeping
        #[arg(long = "shred-scope")]
        shred_scopes: Vec<String>,
        /// Optional audit reason recorded on crypto-shredded scope tombstones
        #[arg(long)]
        reason: Option<String>,
        /// Retention window in seconds for retired proposals before expiration
        #[arg(long, default_value_t = DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS)]
        retired_proposal_retention_secs: u64,
        /// Authorize destructive GC (required for `--shred-scope`) bound to the exact plan ID from `--dry-run`
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
        /// Prompt for interactive plan confirmation in a TTY for `--shred-scope`
        #[arg(long, conflicts_with_all = ["dry_run", "plan"])]
        interactive: bool,
    },
    /// Diagnose tools, isolation, private keys, workspace lock and daemon
    Doctor { root: Option<PathBuf> },
    /// Inspect and recover pre-#66 legacy request-signed history without mutating the original log
    RecoverLegacy {
        #[command(subcommand)]
        action: RecoverLegacy,
    },
    /// Create, verify, or classify consistent portable repository backups (excludes signing secrets by default)
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Validate a portable backup snapshot and atomically restore it into a new directory
    Restore {
        /// Path to the portable backup directory created by `ket backup create`
        backup_dir: PathBuf,
        /// Target directory to atomically activate after validation
        #[arg(long)]
        out: PathBuf,
        /// Optional detached signed log tip attestation required to match the restored tip
        #[arg(long)]
        tip: Option<PathBuf>,
        /// Restore only `.ket/` without materializing the working tree checkout
        #[arg(long)]
        no_checkout: bool,
        /// Output structured JSON restore report
        #[arg(long)]
        json: bool,
    },
    /// Inspect or explicitly re-approve trust-anchored remotes and external plugins on this host
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
}

#[derive(Subcommand)]
pub(super) enum TrustAction {
    /// Inspect local trust-anchor status, configured remotes, and external plugin pins read-only
    Inspect { root: Option<PathBuf> },
    /// Explicitly review, approve or drop configured remotes and external plugins, and re-seal trust anchors
    Reanchor {
        root: Option<PathBuf>,
        /// Optional enrolled local signing key file (outside workspace) to reconnect atomically
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        args: TrustReanchorArgs,
    },
}

#[derive(Args, Clone, Default)]
pub(crate) struct TrustReanchorArgs {
    /// Explicitly approve keeping a configured remote by name (repeatable)
    #[arg(long = "approve-remote")]
    pub(crate) approve_remotes: Vec<String>,
    /// Explicitly drop a configured remote by name (repeatable)
    #[arg(long = "drop-remote")]
    pub(crate) drop_remotes: Vec<String>,
    /// Explicitly approve keeping all configured remotes
    #[arg(long, conflicts_with = "drop_all_remotes")]
    pub(crate) approve_all_remotes: bool,
    /// Explicitly drop all configured remotes
    #[arg(long, conflicts_with = "approve_all_remotes")]
    pub(crate) drop_all_remotes: bool,
    /// Explicitly approve keeping a configured external plugin pin by ID (repeatable)
    #[arg(long = "approve-plugin")]
    pub(crate) approve_plugins: Vec<String>,
    /// Explicitly drop a configured external plugin pin by ID (repeatable)
    #[arg(long = "drop-plugin")]
    pub(crate) drop_plugins: Vec<String>,
    /// Explicitly approve keeping all configured external plugin pins
    #[arg(long, conflicts_with = "drop_all_plugins")]
    pub(crate) approve_all_plugins: bool,
    /// Explicitly drop all configured external plugin pins
    #[arg(long, conflicts_with = "approve_all_plugins")]
    pub(crate) drop_all_plugins: bool,
    /// Preview the exact post-reanchor configuration and emit a plan ID without mutating state
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Authorize re-anchoring only if live workspace config, state, and selections match the reviewed plan ID
    #[arg(long, conflicts_with = "dry_run")]
    pub(crate) plan: Option<String>,
    /// Prompt on a verified TTY to review configured remotes and plugins and confirm the exact plan ID
    #[arg(long, conflicts_with_all = ["dry_run", "plan"])]
    pub(crate) interactive: bool,
}

impl TrustReanchorArgs {
    pub(crate) const fn has_any_trust_flag(&self) -> bool {
        !self.approve_remotes.is_empty()
            || !self.drop_remotes.is_empty()
            || self.approve_all_remotes
            || self.drop_all_remotes
            || !self.approve_plugins.is_empty()
            || !self.drop_plugins.is_empty()
            || self.approve_all_plugins
            || self.drop_all_plugins
            || self.dry_run
            || self.plan.is_some()
            || self.interactive
    }

    fn to_selection(
        &self,
        key_path: Option<&Path>,
        reconnect_from_ket_home: bool,
    ) -> TrustReapprovalSelection {
        TrustReapprovalSelection {
            approve_remotes: self.approve_remotes.iter().cloned().collect::<BTreeSet<_>>(),
            drop_remotes: self.drop_remotes.iter().cloned().collect::<BTreeSet<_>>(),
            approve_all_remotes: self.approve_all_remotes,
            drop_all_remotes: self.drop_all_remotes,
            approve_plugins: self.approve_plugins.iter().cloned().collect::<BTreeSet<_>>(),
            drop_plugins: self.drop_plugins.iter().cloned().collect::<BTreeSet<_>>(),
            approve_all_plugins: self.approve_all_plugins,
            drop_all_plugins: self.drop_all_plugins,
            key_path: key_path.map(Path::to_path_buf),
            reconnect_from_ket_home,
            key_home_override: None,
        }
    }
}

#[derive(Subcommand)]
pub(super) enum BackupAction {
    /// Create a lock-consistent, offline-verified portable backup excluding secrets, caches, and runtime files
    Create {
        root: Option<PathBuf>,
        /// New or empty output directory outside the workspace
        #[arg(long)]
        out: PathBuf,
        /// Optional detached signed log tip attestation verified before backup
        #[arg(long)]
        tip: Option<PathBuf>,
        /// Complete a pending `.ket/transaction.json` recovery before capturing the snapshot
        #[arg(long)]
        recover: bool,
        /// Output structured JSON backup report
        #[arg(long)]
        json: bool,
    },
    /// Verify a portable backup manifest, file checksums, absence of secrets, and full cryptographic history read-only
    Verify {
        /// Path to the portable backup directory
        backup_dir: PathBuf,
        /// Optional detached signed log tip attestation verified against the backup
        #[arg(long)]
        tip: Option<PathBuf>,
        /// Output structured JSON verification report
        #[arg(long)]
        json: bool,
    },
    /// Classify `.ket/` entries into portable authoritative state, derived caches, runtime files, and secrets
    Inventory {
        root: Option<PathBuf>,
        /// Output structured JSON inventory report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(super) enum RecoverLegacy {
    /// Read-only diagnostic identifying legacy request-signed and dependent entries
    Inspect { root: Option<PathBuf> },
    /// Back up the immutable original store and create a clean workspace at the last verified prefix
    Prepare {
        root: Option<PathBuf>,
        /// Empty or new directory for the clean verified workspace
        #[arg(long)]
        out: PathBuf,
        /// Empty or new directory for the immutable audit backup of .ket/
        #[arg(long)]
        backup: PathBuf,
    },
    /// Explicitly re-sign one reviewed candidate entry onto the recovered workspace
    Apply {
        /// Path to the recovered workspace created by `ket recover-legacy prepare`
        recovery_dir: PathBuf,
        /// Original patch ID from .ket-recovery/review.json to re-sign
        #[arg(long)]
        entry: String,
        /// Optional explicit enrolled signing key file
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
}

fn compute_gc_plan(root: &Path, options: &GcOptions) -> Result<(String, GcReport), String> {
    let mut preview_opts = options.clone();
    preview_opts.dry_run = true;
    let preview = run_local_gc(root, &preview_opts)?;
    let log_digest = std::fs::read(root.join(".ket/log.jsonl")).ok().map(|bytes| {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&bytes))
    });
    let state_digest = std::fs::read(root.join(".ket/state.json")).ok().map(|bytes| {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&bytes))
    });
    let keyring_digest = std::fs::read(root.join(".ket/keyring.json")).ok().map(|bytes| {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&bytes))
    });
    let mut sorted_scopes = options.shred_scopes.clone();
    sorted_scopes.sort();
    let canonical = json!({
        "logDigest": log_digest,
        "stateDigest": state_digest,
        "keyringDigest": keyring_digest,
        "graceSecs": options.grace_secs,
        "compact": options.compact,
        "shredScopes": sorted_scopes,
        "retiredProposalRetentionSecs": options.retired_proposal_retention_secs,
        "liveObjects": preview.live_objects,
        "liveBytes": preview.live_bytes,
        "reclaimableObjects": preview.reclaimable.total_objects(),
        "reclaimableBytes": preview.reclaimable.total_bytes(),
    });
    let plan_id = cli_contract::compute_plan_digest("gc", &canonical);
    Ok((plan_id, preview))
}

fn gc_command_hint(options: &GcOptions, mode_flag: &str) -> String {
    let mut parts = vec!["ket".to_owned(), "gc".to_owned()];
    if options.grace_secs != DEFAULT_GC_GRACE_SECS {
        parts.push("--grace-secs".to_owned());
        parts.push(options.grace_secs.to_string());
    }
    if options.compact {
        parts.push("--compact".to_owned());
    }
    for scope in &options.shred_scopes {
        parts.push("--shred-scope".to_owned());
        parts.push(scope.clone());
    }
    parts.push(mode_flag.to_owned());
    parts.join(" ")
}

pub(super) fn run(command: Commands) -> Result<(), String> {
    let as_json = cli_contract::is_json();
    let quiet = cli_contract::is_quiet();
    let report = match command {
        Commands::Migrate { root } => {
            let text = maintenance::migrate_typed(&daily::work_dir(root)?)
                .map_err(cli_contract::map_workspace_err)?;
            if as_json {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "summary": text,
                }))?;
                return Ok(());
            }
            text
        }
        Commands::Fsck { root, repair, tip } => {
            let text = maintenance::fsck_typed(&daily::work_dir(root)?, repair, tip.as_deref())
                .map_err(cli_contract::map_workspace_err)?;
            if as_json {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "repaired": repair,
                    "summary": text,
                }))?;
                return Ok(());
            }
            text
        }
        Commands::Gc {
            root,
            dry_run,
            grace_secs,
            compact,
            shred_scopes,
            reason,
            retired_proposal_retention_secs,
            plan,
            interactive,
        } => {
            let root = daily::work_dir(root)?;
            let options = GcOptions {
                dry_run,
                grace_secs,
                compact,
                shred_scopes,
                shred_reason: reason,
                retired_proposal_retention_secs,
                now_unix: None,
            };
            let (plan_id, preview) = compute_gc_plan(&root, &options)?;
            let preview_cmd = gc_command_hint(&options, "--dry-run");
            let apply_cmd = gc_command_hint(&options, &format!("--plan {plan_id}"));

            if dry_run {
                if as_json {
                    let mut val = serde_json::to_value(&preview).map_err(|e| e.to_string())?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(plan_id));
                        obj.insert("nextSteps".into(), json!([apply_cmd]));
                    }
                    cli_contract::emit_json_value(&val)?;
                    return Ok(());
                }
                if quiet {
                    return Ok(());
                }
                let mut text = format_gc_report(&preview);
                let _ = write!(text, "\n  planId: {plan_id}\nNext: run `{apply_cmd}` to execute this reviewed GC plan.");
                text
            } else {
                if let Some(ref supplied) = plan {
                    cli_contract::verify_plan_digest("gc", supplied, &plan_id, &preview_cmd)?;
                } else if !options.shred_scopes.is_empty() {
                    if interactive {
                        cli_contract::require_interactive_tty("gc --shred-scope", &apply_cmd)?;
                        eprintln!(
                            "Crypto-shred impact: scopes=[{}], reclaimable={} object(s) ({} bytes)",
                            options.shred_scopes.join(", "),
                            preview.reclaimable.total_objects(),
                            preview.reclaimable.total_bytes()
                        );
                        cli_contract::confirm_destructive_plan_tty(
                            "gc --shred-scope",
                            &plan_id,
                            &apply_cmd,
                        )?;
                        let (fresh_plan, _) = compute_gc_plan(&root, &options)?;
                        cli_contract::verify_plan_digest(
                            "gc --shred-scope",
                            &plan_id,
                            &fresh_plan,
                            &preview_cmd,
                        )?;
                    } else {
                        return Err(CliError::confirmation_required(format!(
                            "Refusing irreversible crypto-shredding of scope(s) [{}] without explicit plan authorization",
                            options.shred_scopes.join(", ")
                        ))
                        .with_next_step(format!("Preview impact: `{preview_cmd}`"))
                        .with_next_step(format!("Authorize reviewed plan: `{apply_cmd}`"))
                        .with_details(json!({
                            "planId": plan_id,
                            "shredScopes": options.shred_scopes,
                            "reclaimableObjects": preview.reclaimable.total_objects(),
                            "reclaimableBytes": preview.reclaimable.total_bytes(),
                        }))
                        .into_tagged_string());
                    }
                }
                let report = if options.shred_scopes.is_empty() {
                    run_local_gc(&root, &options)?
                } else {
                    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)?;
                    ws.run_gc(&options, None)?
                };
                if as_json {
                    let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("planId".into(), json!(plan_id));
                    }
                    cli_contract::emit_json_value(&val)?;
                    return Ok(());
                }
                format_gc_report(&report)
            }
        }
        Commands::Doctor { root } => {
            let root = daily::work_dir(root)
                .or_else(|_| std::env::current_dir().map_err(|e| e.to_string()))?;
            return doctor::run(&root);
        }
        Commands::RecoverLegacy { action } => match action {
            RecoverLegacy::Inspect { root } => {
                let root = daily::work_dir(root)?;
                let report = maintenance::inspect_legacy_history(&root)?;
                if as_json {
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                } else {
                    format_legacy_report(&report)
                }
            }
            RecoverLegacy::Prepare { root, out, backup } => {
                let root = daily::work_dir(root)?;
                let bundle = maintenance::prepare_legacy_recovery(&root, &out, &backup, None)?;
                format!(
                    "Prepared verified workspace at {} ({}) from prefix {}.\nAudit backup saved at {}.\nReview {} candidate(s) in {}/.ket-recovery/review.json and re-sign approved changes with:\n  ket recover-legacy apply {} --entry <patch-id>",
                    out.display(),
                    bundle.verified_frontier,
                    bundle.last_verified_prefix,
                    bundle.backup_dir,
                    bundle.candidates.len(),
                    out.display(),
                    out.display(),
                )
            }
            RecoverLegacy::Apply {
                recovery_dir,
                entry,
                key_file,
            } => {
                let (new_id, frontier) = maintenance::apply_legacy_recovery_entry(
                    &recovery_dir,
                    &entry,
                    key_file.as_deref(),
                    None,
                )?;
                format!("Re-signed {entry} as {new_id} -> {frontier}")
            }
        },
        Commands::Backup { action } => match action {
            BackupAction::Create {
                root,
                out,
                tip,
                recover,
                json,
            } => {
                let root = daily::work_dir(root)?;
                let options = maintenance::BackupOptions {
                    tip,
                    recover_pending: recover,
                };
                let report = maintenance::backup_workspace(&root, &out, &options)?;
                if json {
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                } else {
                    format_backup_report(&report)
                }
            }
            BackupAction::Verify {
                backup_dir,
                tip,
                json,
            } => {
                let report = maintenance::verify_backup(&backup_dir, tip.as_deref())?;
                if json {
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                } else {
                    format_backup_verify_report(&report)
                }
            }
            BackupAction::Inventory { root, json } => {
                let root = daily::work_dir(root)?;
                let report = maintenance::storage_inventory(&root)?;
                if json {
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                } else {
                    format_inventory_report(&report)
                }
            }
        },
        Commands::Restore {
            backup_dir,
            out,
            tip,
            no_checkout,
            json,
        } => {
            let options = maintenance::RestoreOptions {
                tip,
                checkout: !no_checkout,
            };
            let report = maintenance::restore_workspace(&backup_dir, &out, &options)?;
            if json {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            } else {
                format_restore_report(&report)
            }
        }
        Commands::Trust { action } => match action {
            TrustAction::Inspect { root } => {
                let root = daily::work_dir(root)?;
                let report = maintenance::inspect_workspace_trust(&root, None)?;
                if as_json {
                    let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("ok".into(), json!(true));
                    }
                    cli_contract::emit_json_value(&val)?;
                    return Ok(());
                }
                format_trust_inspection(&report)
            }
            TrustAction::Reanchor { root, key, args } => {
                let root = daily::work_dir(root)?;
                return run_trust_reanchor_flow(
                    &root,
                    key.as_deref(),
                    false,
                    &args,
                    "trust reanchor",
                );
            }
        },
    };
    if !quiet {
        println!("{report}");
    }
    Ok(())
}

fn trust_command_hint(
    command_label: &str,
    key_path: Option<&Path>,
    args: &TrustReanchorArgs,
    mode_flag: &str,
) -> String {
    let mut parts = vec!["ket".to_owned()];
    for token in command_label.split_whitespace() {
        parts.push(token.to_owned());
    }
    if let Some(path) = key_path {
        parts.push("--key".to_owned());
        parts.push(path.display().to_string());
    }
    if args.approve_all_remotes {
        parts.push("--approve-all-remotes".to_owned());
    } else if args.drop_all_remotes {
        parts.push("--drop-all-remotes".to_owned());
    } else {
        for name in &args.approve_remotes {
            parts.push("--approve-remote".to_owned());
            parts.push(name.clone());
        }
        for name in &args.drop_remotes {
            parts.push("--drop-remote".to_owned());
            parts.push(name.clone());
        }
    }
    if args.approve_all_plugins {
        parts.push("--approve-all-plugins".to_owned());
    } else if args.drop_all_plugins {
        parts.push("--drop-all-plugins".to_owned());
    } else {
        for id in &args.approve_plugins {
            parts.push("--approve-plugin".to_owned());
            parts.push(id.clone());
        }
        for id in &args.drop_plugins {
            parts.push("--drop-plugin".to_owned());
            parts.push(id.clone());
        }
    }
    parts.push(mode_flag.to_owned());
    cli_contract::redact_cli_text(&parts.join(" "))
}

pub(crate) fn run_trust_reanchor_flow(
    root: &Path,
    key_path: Option<&Path>,
    reconnect_from_ket_home: bool,
    args: &TrustReanchorArgs,
    command_label: &str,
) -> Result<(), String> {
    let as_json = cli_contract::is_json();
    let quiet = cli_contract::is_quiet();
    let selection = args.to_selection(key_path, reconnect_from_ket_home);

    let plan = match maintenance::plan_trust_reapproval(root, &selection) {
        Ok(plan) => plan,
        Err(err) => {
            if err.starts_with("Refusing to re-anchor trust with undecided") {
                let inspection = maintenance::inspect_workspace_trust(root, None)?;
                let mut cli_err = CliError::confirmation_required(err)
                    .with_next_step("Inspect configured remotes and external plugins: `ket trust inspect`")
                    .with_next_step(format!(
                        "Preview an explicit keep/drop plan: `ket {command_label} --approve-remote <name>|--drop-remote <name> --approve-plugin <id>|--drop-plugin <id> --dry-run`"
                    ))
                    .with_details(json!({
                        "trustAnchorStatus": inspection.trust_anchor_status,
                        "requiresReapproval": inspection.requires_reapproval,
                        "remotes": inspection.remotes,
                        "externalPlugins": inspection.external_plugins,
                    }));
                if !inspection.remotes.is_empty() || !inspection.external_plugins.is_empty() {
                    let mut drop_flags = Vec::new();
                    if !inspection.remotes.is_empty() {
                        drop_flags.push("--drop-all-remotes");
                    }
                    if !inspection.external_plugins.is_empty() {
                        drop_flags.push("--drop-all-plugins");
                    }
                    cli_err = cli_err.with_next_step(format!(
                        "Or preview dropping all unauthenticated entries: `ket {command_label} {} --dry-run`",
                        drop_flags.join(" ")
                    ));
                }
                return Err(cli_err.into_tagged_string());
            }
            if err.starts_with("Conflicting selection")
                || err.starts_with("Unknown ")
                || err.starts_with("Cannot combine")
            {
                return Err(CliError::invalid_invocation(err).into_tagged_string());
            }
            return Err(err);
        }
    };

    let preview_cmd = trust_command_hint(command_label, key_path, args, "--dry-run");
    let apply_cmd = trust_command_hint(
        command_label,
        key_path,
        args,
        &format!("--plan {}", plan.plan_id),
    );

    if args.dry_run {
        if as_json {
            let mut val = serde_json::to_value(&plan).map_err(|e| e.to_string())?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("ok".into(), json!(true));
                obj.insert("dryRun".into(), json!(true));
                obj.insert("nextSteps".into(), json!([apply_cmd]));
            }
            cli_contract::emit_json_value(&val)?;
            return Ok(());
        }
        if !quiet {
            println!("{}", format_trust_plan(&plan, &apply_cmd));
        }
        return Ok(());
    }

    let authorized_plan_id = if let Some(ref supplied) = args.plan {
        cli_contract::verify_plan_digest(command_label, supplied, &plan.plan_id, &preview_cmd)?;
        supplied.clone()
    } else if args.interactive {
        cli_contract::require_interactive_tty(command_label, &apply_cmd)?;
        eprintln!("{}", format_trust_plan(&plan, &apply_cmd));
        cli_contract::confirm_destructive_plan_tty(command_label, &plan.plan_id, &apply_cmd)?;
        let fresh = maintenance::plan_trust_reapproval(root, &selection)?;
        cli_contract::verify_plan_digest(command_label, &plan.plan_id, &fresh.plan_id, &preview_cmd)?;
        plan.plan_id
    } else {
        return Err(CliError::confirmation_required(format!(
            "Refusing to re-anchor workspace trust without explicit plan authorization (planId={})",
            plan.plan_id
        ))
        .with_next_step(format!("Preview reviewed configuration: `{preview_cmd}`"))
        .with_next_step(format!("Authorize exact reviewed plan: `{apply_cmd}`"))
        .with_details(json!({
            "planId": plan.plan_id,
            "trustAnchorStatus": plan.inspection.trust_anchor_status,
            "keptRemotes": plan.kept_remotes,
            "droppedRemotes": plan.dropped_remotes,
            "keptPlugins": plan.kept_plugins,
            "droppedPlugins": plan.dropped_plugins,
            "reconnectedActor": plan.reconnected_actor,
        }))
        .into_tagged_string());
    };

    let report = maintenance::apply_trust_reapproval(root, &selection, &authorized_plan_id)
        .map_err(|err| {
            if err.starts_with("Stale trust re-approval plan") {
                CliError::stale_plan(err)
                    .with_next_step(format!(
                        "Re-run `{preview_cmd}` to review the updated configuration and obtain a fresh --plan digest."
                    ))
                    .into_tagged_string()
            } else {
                err
            }
        })?;

    if as_json {
        let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ok".into(), json!(true));
        }
        cli_contract::emit_json_value(&val)?;
        return Ok(());
    }
    if !quiet {
        println!("{}", format_trust_reapproval_report(&report));
    }
    Ok(())
}

fn format_legacy_report(report: &maintenance::LegacyInspectionReport) -> String {
    let mut out = format!(
        "Legacy signature inspection (read-only)\n  total entries: {}\n  verified prefix: {}\n  legacy request-signed: {}\n  other unverified: {}\n  dependent after unverified: {}\n",
        report.total_entries,
        report.last_verified_prefix,
        report.legacy_request_signed_count,
        report.other_unverified_count,
        report.dependent_entries_count,
    );
    for entry in &report.entries {
        let _ = writeln!(
            out,
            "  #{} {} author={} status={:?} dependsOnUnverified={} modules=[{}]",
            entry.index,
            entry.patch_id,
            entry.author,
            entry.status,
            entry.depends_on_unverified,
            entry.modules.join(", "),
        );
    }
    if report.last_verified_prefix < report.total_entries {
        out.push_str(
            "Next step: preserve an audit backup and prepare a clean workspace with:\n  ket recover-legacy prepare --out <new-workspace> --backup <audit-backup>\n",
        );
    } else {
        out.push_str("All entries pass full-patch signature verification.\n");
    }
    out
}

fn format_gc_report(report: &GcReport) -> String {
    let mode = if report.dry_run { "dry-run" } else { "sweep" };
    let mut out = format!(
        "ket gc ({mode}, grace={}s)\n  live: {} object(s), {} bytes\n  reclaimable: {} object(s), {} bytes\n    abandoned_uploads: {} object(s), {} bytes\n    orphaned_chunks: {} object(s), {} bytes\n    expired_proposals: {} object(s), {} bytes\n    excised_patches: {} object(s), {} bytes\n  swept: {} object(s), {} bytes\n  marked_pending_grace: {} object(s), {} bytes\n  active_leases: {}, expired_leases_cleaned: {}",
        report.grace_secs,
        report.live_objects,
        report.live_bytes,
        report.reclaimable.total_objects(),
        report.reclaimable.total_bytes(),
        report.reclaimable.abandoned_uploads.objects,
        report.reclaimable.abandoned_uploads.bytes,
        report.reclaimable.orphaned_chunks.objects,
        report.reclaimable.orphaned_chunks.bytes,
        report.reclaimable.expired_proposals.objects,
        report.reclaimable.expired_proposals.bytes,
        report.reclaimable.excised_patches.objects,
        report.reclaimable.excised_patches.bytes,
        report.swept_objects,
        report.swept_bytes,
        report.pending_grace_objects,
        report.pending_grace_bytes,
        report.active_leases,
        report.expired_leases_cleaned,
    );
    if !report.shredded_scopes.is_empty() {
        let names: Vec<&str> = report
            .shredded_scopes
            .iter()
            .map(|s| s.scope_id.as_str())
            .collect();
        let _ = write!(out, "\n  shredded_scopes: [{}]", names.join(", "));
    }
    if report.sealed_log_entries > 0
        || report.packed_loose_objects > 0
        || report.pruned_cache_entries > 0
    {
        let _ = write!(
            out,
            "\n  compacted: sealed_log_entries={}, packed_loose_objects={}, pruned_cache_entries={} ({} bytes)",
            report.sealed_log_entries,
            report.packed_loose_objects,
            report.pruned_cache_entries,
            report.pruned_cache_bytes,
        );
    }
    out
}

fn format_backup_report(report: &maintenance::BackupReport) -> String {
    format!(
        "Portable backup created at {}\n  workspace: {}\n  frontier: {} (merkle {})\n  signed entries: {} (tip {})\n  portable files: {} ({} bytes)\n  contains secrets: {} (excluded: {} derived, {} runtime, {} secret)",
        report.backup_dir,
        report.manifest.workspace_id,
        report.manifest.frontier_id,
        report.manifest.merkle_root_hex,
        report.manifest.log_entry_count,
        report.manifest.log_tip_hash,
        report.manifest.files.len(),
        report.total_bytes,
        report.manifest.contains_secrets,
        report.manifest.excluded_counts.derived_rebuildable,
        report.manifest.excluded_counts.machine_local_runtime,
        report.manifest.excluded_counts.credential_secret,
    )
}

fn format_backup_verify_report(report: &maintenance::BackupVerifyReport) -> String {
    let tip = if report.tip_attested {
        "verified"
    } else {
        "not supplied"
    };
    format!(
        "Backup verified: {}\n  workspace: {}\n  frontier: {} (merkle {})\n  signed entries: {} (tip {})\n  files verified: {} ({} bytes)\n  tip attestation: {tip}\n  contains secrets: {}",
        report.backup_dir,
        report.workspace_id,
        report.frontier_id,
        report.merkle_root_hex,
        report.log_entry_count,
        report.log_tip_hash,
        report.files_verified,
        report.total_bytes,
        report.contains_secrets,
    )
}

fn format_restore_report(report: &maintenance::RestoreReport) -> String {
    let mut out = format!(
        "Restored and verified workspace at {}\n  workspace: {}\n  frontier: {} (merkle {})\n  signed entries: {} (tip {})\n  portable files restored: {}, checked out files: {}\n  contains secrets: {}\n  credentials: {}",
        report.target_dir,
        report.workspace_id,
        report.frontier_id,
        report.merkle_root_hex,
        report.log_entry_count,
        report.log_tip_hash,
        report.files_restored,
        report.checked_out_files,
        report.contains_secrets,
        report.credential_recovery_hint,
    );
    if report.requires_trust_reapproval {
        out.push_str(
            "\n  trust re-approval required: yes (run `ket trust inspect` then `ket trust reanchor`)",
        );
    }
    out
}

fn format_trust_inspection(report: &TrustInspectionReport) -> String {
    let mut out = format!(
        "Workspace trust inspection (read-only)\n  store: {}\n  trust anchor status: {}\n  re-approval required: {}\n  config digest: {}\n",
        report.store_root,
        report.trust_anchor_status.as_str(),
        report.requires_reapproval,
        report.config_digest,
    );
    if let Some(ref err) = report.trust_anchor_error {
        let _ = writeln!(out, "  trust anchor error: {err}");
    }
    let _ = writeln!(out, "  remotes ({}):", report.remotes.len());
    for remote in &report.remotes {
        let validity = if remote.url_valid { "valid" } else { "INVALID" };
        let _ = writeln!(
            out,
            "    - {} -> {} [{}] (url_sha256={})",
            remote.name, remote.url, validity, remote.url_sha256
        );
    }
    let _ = writeln!(
        out,
        "  externalPlugins ({}):",
        report.external_plugins.len()
    );
    for plugin in &report.external_plugins {
        let status = match (plugin.entry_exists, plugin.digest_matches) {
            (true, Some(true)) => "digest_ok",
            (true, Some(false)) => "DIGEST_MISMATCH",
            _ => "MISSING_OR_UNREADABLE",
        };
        let _ = writeln!(
            out,
            "    - {} [{}] exts=[{}] entry={} expected_sha512={}",
            plugin.id,
            status,
            plugin.extensions.join(","),
            plugin.entry_path,
            plugin.expected_sha512
        );
    }
    if report.requires_reapproval {
        out.push_str(
            "Next: run `ket trust reanchor --approve-remote <name>|--drop-remote <name> --approve-plugin <id>|--drop-plugin <id> --dry-run` to review and obtain a plan ID.\n",
        );
    }
    out
}

fn format_trust_plan(plan: &TrustReapprovalPlan, apply_cmd: &str) -> String {
    let mut out = format!(
        "Trust re-anchor preview (dry-run)\n  store: {}\n  trust anchor status: {}\n  planId: {}\n",
        plan.inspection.store_root,
        plan.inspection.trust_anchor_status.as_str(),
        plan.plan_id,
    );
    if let Some(ref actor) = plan.reconnected_actor {
        let _ = writeln!(
            out,
            "  reconnect signing key: actor={actor} publicFingerprint={}",
            plan.reconnected_key_public_fingerprint
                .as_deref()
                .unwrap_or("unknown")
        );
    }
    let _ = writeln!(out, "  kept remotes ({}):", plan.kept_remotes.len());
    for remote in &plan.kept_remotes {
        let _ = writeln!(out, "    + {} -> {}", remote.name, remote.url);
    }
    let _ = writeln!(out, "  dropped remotes ({}):", plan.dropped_remotes.len());
    for remote in &plan.dropped_remotes {
        let _ = writeln!(out, "    - {} -> {}", remote.name, remote.url);
    }
    let _ = writeln!(out, "  kept externalPlugins ({}):", plan.kept_plugins.len());
    for plugin in &plan.kept_plugins {
        let _ = writeln!(
            out,
            "    + {} exts=[{}] entry={} sha512={}",
            plugin.id,
            plugin.extensions.join(","),
            plugin.entry_path,
            plugin.expected_sha512
        );
    }
    let _ = writeln!(
        out,
        "  dropped externalPlugins ({}):",
        plan.dropped_plugins.len()
    );
    for plugin in &plan.dropped_plugins {
        let _ = writeln!(
            out,
            "    - {} exts=[{}] entry={} sha512={}",
            plugin.id,
            plugin.extensions.join(","),
            plugin.entry_path,
            plugin.expected_sha512
        );
    }
    let _ = write!(
        out,
        "Next: run `{apply_cmd}` to authorize this exact configuration and re-seal .ket/config.json and .ket/state.json."
    );
    out
}

fn format_trust_reapproval_report(report: &TrustReapprovalReport) -> String {
    let mut out = format!(
        "Re-anchored workspace trust at {}\n  planId: {}\n  kept remotes: {}, dropped remotes: {}\n  kept externalPlugins: {}, dropped externalPlugins: {}\n  sealed config.json: {}, sealed state.json: {}, verified: {}",
        report.store_root,
        report.plan_id,
        report.kept_remotes.len(),
        report.dropped_remotes.len(),
        report.kept_plugins.len(),
        report.dropped_plugins.len(),
        report.sealed_config,
        report.sealed_state,
        report.trust_anchor_verified,
    );
    if let (Some(ref actor), Some(ref path)) = (&report.reconnected_actor, &report.reconnected_key_path) {
        let _ = write!(
            out,
            "\n  reconnected signing key: {actor} at {path}"
        );
    }
    out
}

fn format_inventory_report(report: &maintenance::StorageInventoryReport) -> String {
    let mut out = format!(
        "Storage inventory for {}\n  portable_authoritative: {} bytes\n  derived_rebuildable: {} bytes\n  machine_local_runtime: {} bytes\n  credential_secret: {} bytes\n",
        report.store_root,
        report.portable_authoritative_bytes,
        report.derived_rebuildable_bytes,
        report.machine_local_runtime_bytes,
        report.credential_secret_bytes,
    );
    for entry in &report.entries {
        let kind = if entry.is_dir { "dir" } else { "file" };
        let _ = writeln!(
            out,
            "  [{:<22}] {:<4} {:>10} B  .ket/{}",
            entry.class.as_str(),
            kind,
            entry.bytes,
            entry.path,
        );
    }
    out
}
