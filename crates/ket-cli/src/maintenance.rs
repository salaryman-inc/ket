use crate::daily;
use clap::Subcommand;
use ket_daemon::gc::{
    run_local_gc, GcOptions, GcReport, DEFAULT_GC_GRACE_SECS,
    DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS,
};
use ket_daemon::workspace::maintenance;
use ket_daemon::{KetWorkspaceServer, McpProfile};
use std::fmt::Write as _;
use std::path::PathBuf;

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
        /// Output full JSON GC report
        #[arg(long)]
        json: bool,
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
    Inspect {
        root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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

pub(super) fn run(command: Commands) -> Result<(), String> {
    let report = match command {
        Commands::Migrate { root } => maintenance::migrate(&daily::work_dir(root)?)?,
        Commands::Fsck { root, repair, tip } => {
            maintenance::fsck(&daily::work_dir(root)?, repair, tip.as_deref())?
        }
        Commands::Gc {
            root,
            dry_run,
            grace_secs,
            compact,
            shred_scopes,
            reason,
            retired_proposal_retention_secs,
            json,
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
            let report = if !options.dry_run && !options.shred_scopes.is_empty() {
                let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)?;
                ws.run_gc(&options, None)?
            } else {
                run_local_gc(&root, &options)?
            };
            if json {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            } else {
                format_gc_report(&report)
            }
        }
        Commands::Doctor { root } => {
            let root = daily::work_dir(root)
                .or_else(|_| std::env::current_dir().map_err(|e| e.to_string()))?;
            doctor::run(&root);
            return Ok(());
        }
        Commands::RecoverLegacy { action } => match action {
            RecoverLegacy::Inspect { root, json } => {
                let root = daily::work_dir(root)?;
                let report = maintenance::inspect_legacy_history(&root)?;
                if json {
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
    };
    println!("{report}");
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
    format!(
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
    )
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
