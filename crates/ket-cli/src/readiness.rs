//! `ket readiness` (alias `ket preflight`): bounded, non-mutating workspace readiness and
//! environment preflight diagnostics across standalone (`#399`) and enabled per-user service
//! (`#411`) execution modes (`#417`).

use crate::cli_contract::{self, CliError, ErrorCode, OutputMode};
use crate::service::{
    effective_service_mode, inspect_service_diagnostics, select_backend_for_store,
    SelectedStoreBackend,
};
use crate::{daily, find_ket_workspace_root};
use clap::Args;
use ket_crypto::ShortLivedCert;
use ket_daemon::service_ipc::ServiceModePolicy;
use ket_daemon::{
    inspect_workspace_readiness_with_env, FilesystemReadinessInput, PrerequisiteStatus,
    ReadinessEnvironment, SystemClock, WorkspaceError, WorkspaceReadinessReport,
    WorkspaceReadinessRequest,
};
use ket_lang::filesystem::{is_meta_link_or_reparse, open_regular_file_nonblocking_nofollow};
use ket_lang::{MaterializationErrorKind, MaterializerPolicy};
use serde_json::{json, Value};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

const MAX_CLI_CERT_BYTES: u64 = 256 * 1024;

#[derive(Args)]
pub(super) struct ReadinessArgs {
    /// Workspace or lens root directory (auto-discovered from current directory when omitted)
    pub(super) root: Option<PathBuf>,
    /// Explicit local lens directory to inspect for frontier drift
    #[arg(long)]
    pub(super) lens: Option<PathBuf>,
    /// Actor ID to evaluate scoped rights for (bound to authenticated caller in service mode)
    #[arg(long)]
    pub(super) actor: Option<String>,
    /// Explicit signing key file used for service authentication or local key hygiene checks
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    /// Explicit short-lived ML-DSA-87 certificate file used for scoped rights or service auth
    #[arg(long)]
    pub(super) cert_file: Option<PathBuf>,
    /// Optional target track to include in behavioral probe readiness evaluation
    #[arg(long)]
    pub(super) target_track: Option<String>,
    /// Evaluate explicitly in offline mode (no network I/O is ever performed by readiness)
    #[arg(long)]
    pub(super) offline: bool,
    /// Treat unverified remote freshness as a blocking prerequisite
    #[arg(long)]
    pub(super) require_fresh_remote: bool,
    /// Optional cache directory for the reusable #354 filesystem capability hook
    #[arg(long)]
    pub(super) cache_dir: Option<PathBuf>,
    /// Optional projection destination directory for the reusable #354 filesystem capability hook
    #[arg(long)]
    pub(super) projection_dir: Option<PathBuf>,
    /// Explicitly opt in to a disposable-file #353 filesystem copy-on-write probe (off by default)
    #[arg(long)]
    pub(super) probe_filesystem: bool,
    /// Exit non-zero with a deterministic CLI contract exit code when the workspace is not ready
    #[arg(long)]
    pub(super) fail_if_not_ready: bool,
}

pub(crate) fn load_cert_file(path: &Path) -> Result<ShortLivedCert, String> {
    let (file, meta) = open_regular_file_nonblocking_nofollow(path).map_err(|err| {
        let ws_err = match err.kind {
            MaterializationErrorKind::NotFound => {
                WorkspaceError::missing_dependency(format!("Certificate file not found: {err}"))
            }
            MaterializationErrorKind::ContainmentViolation
            | MaterializationErrorKind::PermissionDenied => WorkspaceError::permission_denied(
                format!("Refusing unsafe or inaccessible certificate file: {err}"),
            ),
            _ => WorkspaceError::invalid_invocation(format!(
                "Failed to open certificate file: {err}"
            )),
        };
        cli_contract::map_workspace_err(ws_err)
    })?;
    if meta.len() > MAX_CLI_CERT_BYTES {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::invalid_invocation(format!(
                "Certificate file exceeds maximum allowed size ({MAX_CLI_CERT_BYTES} B)"
            )),
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_CLI_CERT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            cli_contract::map_workspace_err(WorkspaceError::invalid_invocation(format!(
                "Failed to read certificate file: {e}"
            )))
        })?;
    if raw.len() as u64 > MAX_CLI_CERT_BYTES {
        return Err(cli_contract::map_workspace_err(
            WorkspaceError::invalid_invocation(format!(
                "Certificate file exceeds maximum allowed size ({MAX_CLI_CERT_BYTES} B)"
            )),
        ));
    }
    serde_json::from_slice::<ShortLivedCert>(&raw).map_err(|e| {
        cli_contract::map_workspace_err(WorkspaceError::invalid_invocation(format!(
            "Invalid certificate JSON: {e}"
        )))
    })
}

const fn map_status_to_error_code(status: PrerequisiteStatus) -> ErrorCode {
    match status {
        PrerequisiteStatus::Denied => ErrorCode::PermissionDenied,
        PrerequisiteStatus::Missing => ErrorCode::MissingDependency,
        PrerequisiteStatus::Stale => ErrorCode::StaleState,
        PrerequisiteStatus::Unsupported
        | PrerequisiteStatus::Unknown
        | PrerequisiteStatus::Degraded
        | PrerequisiteStatus::Ready => ErrorCode::General,
    }
}

fn build_readiness_diagnostics(
    report: &WorkspaceReadinessReport,
) -> (
    Option<ket_core::DecisionExplanation>,
    Option<ket_core::VerboseDiagnostics>,
) {
    let opts = cli_contract::diagnostic_options();
    if opts.is_disabled() {
        return (None, None);
    }
    let reg = ket_core::RedactionRegistry::default();
    let explanation = opts.wants_explain().then(|| {
        let outcome = if report.ready {
            ket_core::DecisionOutcome::Verified
        } else {
            match report.status {
                PrerequisiteStatus::Denied => ket_core::DecisionOutcome::BlockedPolicy,
                PrerequisiteStatus::Missing => ket_core::DecisionOutcome::BlockedMissingDependency,
                PrerequisiteStatus::Stale => ket_core::DecisionOutcome::BlockedStaleState,
                _ => ket_core::DecisionOutcome::Failed,
            }
        };
        let mut exp = ket_core::DecisionExplanation::new(
            "readiness",
            outcome,
            format!(
                "Workspace readiness evaluated in {} mode (non_mutating={}): status={} blocking={} warnings={} uncertainties={}.",
                report.execution_mode,
                report.non_mutating,
                report.status,
                report.blocking_reasons.len(),
                report.warnings.len(),
                report.uncertainties.len(),
            ),
        );
        for u in &report.uncertainties {
            exp.push_uncertainty(ket_core::DecisionUncertainty {
                code: "readiness_uncertainty".to_owned(),
                scope: "readiness".to_owned(),
                reason: u.clone(),
                impact: "Prerequisite was not established without mutation, network I/O, or unavailable telemetry.".to_owned(),
            });
        }
        for step in &report.next_steps {
            exp.push_remediation(step.clone());
        }
        exp.redact(&reg);
        exp
    });
    let diagnostics = opts.wants_verbose().then(|| {
        let mut diag =
            ket_core::VerboseDiagnostics::new("readiness", opts, &report.execution_mode);
        diag.timings.total_ms = report.elapsed_ms;
        diag.backend_notes.push(format!(
            "status={} ready={} nonMutating={} blocking={} warnings={} uncertainties={}",
            report.status,
            report.ready,
            report.non_mutating,
            report.blocking_reasons.len(),
            report.warnings.len(),
            report.uncertainties.len(),
        ));
        diag.redact(&reg);
        diag
    });
    (explanation, diagnostics)
}

fn format_bytes_human(bytes: Option<u64>) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let Some(b) = bytes else {
        return "unknown".to_owned();
    };
    if (b as f64) >= GIB {
        format!("{:.1} GiB", (b as f64) / GIB)
    } else {
        format!("{:.1} MiB", (b as f64) / MIB)
    }
}

fn render_human(report: &WorkspaceReadinessReport) {
    let headline = if report.ready {
        format!(
            "Workspace readiness: READY ({}, {})",
            report.execution_mode,
            if report.non_mutating {
                "non-mutating"
            } else {
                "explicit-probe"
            }
        )
    } else {
        format!(
            "Workspace readiness: NOT READY [{}] ({}, {})",
            report.status,
            report.execution_mode,
            if report.non_mutating {
                "non-mutating"
            } else {
                "explicit-probe"
            }
        )
    };
    println!("{headline}");
    println!(
        "  Workspace:       {} (state={}, lock={})",
        report.workspace.status.as_str().to_ascii_uppercase(),
        report.workspace.provisioning_state,
        report.workspace.lock_status
    );
    println!(
        "  Trust:           {} (anchor={}, project_runners_trusted={}, plugins={})",
        report.trust.status.as_str().to_ascii_uppercase(),
        report.trust.trust_anchor_status,
        report.trust.project_runners_trusted,
        report.trust.external_plugin_count
    );
    let langs = if report.toolchains.detected_languages.is_empty() {
        "none".to_owned()
    } else {
        report.toolchains.detected_languages.join(",")
    };
    println!(
        "  Toolchains:      {} (languages={langs})",
        report.toolchains.status.as_str().to_ascii_uppercase()
    );
    println!(
        "  Dependencies:    {} (state={}, source_only={}, offline={})",
        report.dependencies.status.as_str().to_ascii_uppercase(),
        report.dependencies.provisioning_state,
        report.dependencies.source_only_available,
        report.dependencies.offline
    );
    println!(
        "  Runners:         {} (sandbox={} [{}], configured={}, trusted={})",
        report.runners.status.as_str().to_ascii_uppercase(),
        report.runners.sandbox_status,
        report.runners.sandbox_backend,
        report.runners.project_runners_configured,
        report.runners.project_runners_trusted
    );
    println!(
        "  Scoped rights:   {} (actor={}, kind={}, state={}, key={})",
        report.scoped_rights.status.as_str().to_ascii_uppercase(),
        report.scoped_rights.actor_id.as_deref().unwrap_or("none"),
        report.scoped_rights.principal_kind,
        report.scoped_rights.identity_state,
        report.scoped_rights.signing_key_status
    );
    println!(
        "  Synchronization: {} (frontier={}, lens={}, remote={}, offline={})",
        report.synchronization.status.as_str().to_ascii_uppercase(),
        report
            .synchronization
            .local_frontier
            .as_deref()
            .unwrap_or("unknown"),
        report.synchronization.lens_status,
        report.synchronization.remote_status,
        report.synchronization.offline
    );
    println!(
        "  Resources:       {} (disk={} [{}], memory={} [{}])",
        report.resources.status.as_str().to_ascii_uppercase(),
        report.resources.disk.status,
        format_bytes_human(report.resources.disk.available_bytes),
        report.resources.memory.status,
        format_bytes_human(report.resources.memory.available_bytes)
    );
    println!(
        "  Filesystem:      {} (probed={}, capability={}, volume={})",
        report.filesystem.status.as_str().to_ascii_uppercase(),
        report.filesystem.probed,
        report.filesystem.capability_status,
        report.filesystem.volume_relationship
    );

    if !report.blocking_reasons.is_empty() {
        println!("\nBlocking prerequisites:");
        for b in &report.blocking_reasons {
            println!("  - [{}] ({}) {}", b.status, b.category, b.message);
        }
    }
    if !report.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &report.warnings {
            println!("  - [{}] ({}) {}", w.status, w.category, w.message);
        }
    }
    if !report.uncertainties.is_empty() {
        println!("\nUncertainties:");
        for u in &report.uncertainties {
            println!("  - {u}");
        }
    }
    if !report.next_steps.is_empty() {
        println!("\nNext:");
        for step in &report.next_steps {
            println!("  {step}");
        }
    }
}

fn emit_jsonl(
    report: &WorkspaceReadinessReport,
    exp: Option<&ket_core::DecisionExplanation>,
    diag: Option<&ket_core::VerboseDiagnostics>,
) -> Result<(), String> {
    let sections: [(&str, PrerequisiteStatus, Value); 9] = [
        (
            "workspace",
            report.workspace.status,
            serde_json::to_value(&report.workspace).map_err(|e| e.to_string())?,
        ),
        (
            "trust",
            report.trust.status,
            serde_json::to_value(&report.trust).map_err(|e| e.to_string())?,
        ),
        (
            "toolchains",
            report.toolchains.status,
            serde_json::to_value(&report.toolchains).map_err(|e| e.to_string())?,
        ),
        (
            "dependencies",
            report.dependencies.status,
            serde_json::to_value(&report.dependencies).map_err(|e| e.to_string())?,
        ),
        (
            "runners",
            report.runners.status,
            serde_json::to_value(&report.runners).map_err(|e| e.to_string())?,
        ),
        (
            "scopedRights",
            report.scoped_rights.status,
            serde_json::to_value(&report.scoped_rights).map_err(|e| e.to_string())?,
        ),
        (
            "synchronization",
            report.synchronization.status,
            serde_json::to_value(&report.synchronization).map_err(|e| e.to_string())?,
        ),
        (
            "resources",
            report.resources.status,
            serde_json::to_value(&report.resources).map_err(|e| e.to_string())?,
        ),
        (
            "filesystem",
            report.filesystem.status,
            serde_json::to_value(&report.filesystem).map_err(|e| e.to_string())?,
        ),
    ];

    for (category, status, section) in sections {
        cli_contract::emit_jsonl_value(&json!({
            "type": "check",
            "category": category,
            "status": status,
            "section": section,
        }))?;
    }
    cli_contract::emit_jsonl_value(&json!({
        "type": "summary",
        "schemaVersion": report.schema_version,
        "ready": report.ready,
        "status": report.status,
        "executionMode": report.execution_mode,
        "nonMutating": report.non_mutating,
        "blockingCount": report.blocking_reasons.len(),
        "warningCount": report.warnings.len(),
        "uncertaintyCount": report.uncertainties.len(),
        "nextSteps": report.next_steps,
    }))?;
    if let Some(e) = exp {
        cli_contract::emit_jsonl_explanation(e)?;
    }
    if let Some(d) = diag {
        cli_contract::emit_jsonl_diagnostics(d)?;
    }
    Ok(())
}

pub(super) fn run(args: ReadinessArgs) -> Result<(), String> {
    let discovered_lens = if let Some(ref explicit_lens) = args.lens {
        daily::discover_lens_from(explicit_lens)?
    } else if args.root.is_none() {
        daily::discover_lens_cwd()?
    } else {
        None
    };

    let lens_dir = args
        .lens
        .clone()
        .or_else(|| discovered_lens.as_ref().map(|d| d.lens_root.clone()));

    let root = if let Some(explicit) = args.root {
        explicit
    } else if let Some(ref d) = discovered_lens {
        d.manifest
            .store_root
            .clone()
            .or_else(|| d.manifest.source_dir.clone())
            .unwrap_or_else(|| d.lens_root.clone())
    } else if let Some(found) = find_ket_workspace_root(Path::new(".")) {
        found
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?
    };

    let cert = args
        .cert_file
        .as_deref()
        .map(load_cert_file)
        .transpose()?;

    let req = WorkspaceReadinessRequest {
        actor_id: args.actor.clone(),
        cert,
        lens_dir: lens_dir.clone(),
        target_track: args.target_track.clone(),
        offline: args.offline,
        require_fresh_remote: args.require_fresh_remote,
        filesystem: FilesystemReadinessInput {
            cache_dir: args.cache_dir.clone(),
            projection_dir: args.projection_dir.clone(),
            probe_explicitly: args.probe_filesystem,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            probe_symlinks: false,
        },
        resource_thresholds: None,
    };

    let standalone_env = ReadinessEnvironment {
        local_key_path_override: args.key_file.clone(),
        ..ReadinessEnvironment::default()
    };
    let service_mode = effective_service_mode(Some(&root), lens_dir.as_deref())?;
    let report = match service_mode {
        ServiceModePolicy::Disabled => {
            inspect_workspace_readiness_with_env(&root, None, &req, &standalone_env, "standalone")
        }
        ServiceModePolicy::Enabled => {
            let config_is_regular = fs::symlink_metadata(root.join(".ket/config.json"))
                .is_ok_and(|meta| !is_meta_link_or_reparse(&meta) && meta.is_file());
            if config_is_regular {
                let manifest_ref = discovered_lens.as_ref().map(|d| &d.manifest);
                match select_backend_for_store(
                    &root,
                    lens_dir.as_deref(),
                    manifest_ref,
                    args.key_file.as_deref(),
                    args.cert_file.as_deref(),
                )? {
                    SelectedStoreBackend::PerUserService {
                        client,
                        store,
                        signer,
                    } => {
                        let clock = SystemClock::new();
                        client
                            .workspace_readiness(&store, &signer, &req, &clock)
                            .map_err(cli_contract::map_workspace_err)?
                    }
                    SelectedStoreBackend::Embedded => {
                        return Err(cli_contract::map_workspace_err(
                            WorkspaceError::service_unavailable(
                                "Invariant violation: embedded backend selected while per-user service is enabled",
                            ),
                        ));
                    }
                }
            } else {
                let diag = inspect_service_diagnostics(None)?;
                if !diag.running || diag.intentionally_stopped || diag.crash_detected {
                    return Err(cli_contract::map_workspace_err(
                        WorkspaceError::service_unavailable(
                            "Per-user service mode is enabled, but ket-daemon is not running. Start it with `ket service start` or restore standalone mode with `ket service disable`.",
                        ),
                    ));
                }
                inspect_workspace_readiness_with_env(
                    &root,
                    None,
                    &req,
                    &standalone_env,
                    "per_user_service",
                )
            }
        }
    };

    let mode = cli_contract::output_mode();
    let (exp, diag) = build_readiness_diagnostics(&report);
    if exp.is_some() || diag.is_some() {
        cli_contract::mark_diagnostic_emitted();
    }

    match mode {
        OutputMode::Json => {
            let mut doc = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            if !report.ready && args.fail_if_not_ready {
                let code = map_status_to_error_code(report.status);
                cli_contract::enrich_negative_json_report(&mut doc, code, &report.next_steps);
            }
            cli_contract::attach_json_diagnostics_and_explanation(
                &mut doc,
                exp.as_ref(),
                diag.as_ref(),
            );
            cli_contract::emit_json_value(&doc)?;
        }
        OutputMode::Jsonl => {
            emit_jsonl(&report, exp.as_ref(), diag.as_ref())?;
        }
        OutputMode::Quiet => {
            if !report.ready {
                for b in &report.blocking_reasons {
                    println!("NOT READY [{}] ({}): {}", b.status, b.category, b.message);
                }
            }
            if let Some(ref e) = exp {
                cli_contract::emit_human_explanation(e, false);
            }
            if let Some(ref d) = diag {
                cli_contract::emit_human_diagnostics(d);
            }
        }
        OutputMode::Human => {
            render_human(&report);
            if let Some(ref e) = exp {
                cli_contract::emit_human_explanation(e, false);
            }
            if let Some(ref d) = diag {
                cli_contract::emit_human_diagnostics(d);
            }
        }
    }

    if !report.ready && args.fail_if_not_ready {
        let code = map_status_to_error_code(report.status);
        let summary = report.blocking_reasons.first().map_or_else(
            || format!("Workspace is not ready (status={})", report.status),
            |b| format!("Workspace is not ready [{}] ({}): {}", b.status, b.category, b.message),
        );
        let mut err = CliError::new(code, summary);
        for step in &report.next_steps {
            err = err.with_next_step(step.clone());
        }
        if matches!(mode, OutputMode::Json | OutputMode::Jsonl) {
            err = err.mark_stdout_emitted();
        }
        return Err(err.into_tagged_string());
    }

    Ok(())
}
