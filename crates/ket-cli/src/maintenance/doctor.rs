use super::DoctorArgs;
use crate::cli_contract::{self, OutputMode};
use crate::service::{
    effective_service_mode, inspect_service_diagnostics, select_backend_for_store,
    SelectedStoreBackend,
};
use crate::{daily, find_ket_workspace_root};
use ket_crypto::schema;
use ket_daemon::service_ipc::ServiceModePolicy;
use ket_daemon::user_service::RegistrationHealth;
use ket_daemon::SystemClock;
use ket_lang::filesystem::is_meta_link_or_reparse;
use ket_lang::{
    force_copy_env_enabled, CapabilityAssessment, CapabilityStatus, FilesystemCapabilityReport,
    MaterializerPolicy, StrategyDecision, FILESYSTEM_REPORT_SCHEMA_VERSION,
};
use ket_workspace::{
    inspect_filesystem_diagnostics, FilesystemReadinessInput, FilesystemReadinessSection,
    PrerequisiteStatus, WorkspaceError, WorkspaceReadinessRequest,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File, TryLockError};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn resolve_input_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path))
    }
}

fn native_cow_verified(section: &FilesystemReadinessSection) -> bool {
    section.probed
        && section.capability_status == CapabilityStatus::Verified
        && section
            .report
            .as_ref()
            .is_some_and(|r| r.clone_capability.status == CapabilityStatus::Verified)
}

fn format_capability_human(assessment: &CapabilityAssessment) -> String {
    let mut parts = Vec::new();
    if let Some(ref backend) = assessment.backend_id {
        parts.push(format!("backend={backend}"));
    }
    if let Some(reason) = assessment.reason {
        parts.push(format!("reason={reason}"));
    }
    if let Some(ref detail) = assessment.detail {
        if !detail.is_empty() {
            parts.push(format!("detail={detail}"));
        }
    }
    if parts.is_empty() {
        assessment.status.to_string()
    } else {
        format!("{} ({})", assessment.status, parts.join(", "))
    }
}

fn format_strategy_human(decision: &StrategyDecision) -> String {
    let mut meta = Vec::new();
    if let Some(ref backend) = decision.backend_id {
        meta.push(format!("backend={backend}"));
    }
    if !decision.fallback_reasons.is_empty() {
        let joined = decision
            .fallback_reasons
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        meta.push(format!("reasons={joined}"));
    }
    if meta.is_empty() {
        decision.strategy.to_string()
    } else {
        format!("{} ({})", decision.strategy, meta.join(", "))
    }
}

fn build_filesystem_doctor_diagnostics(
    section: &FilesystemReadinessSection,
    execution_mode: &str,
    ok: bool,
    verified_native: bool,
    elapsed_ms: f64,
) -> (
    Option<ket_core::DecisionExplanation>,
    Option<ket_core::VerboseDiagnostics>,
) {
    let opts = cli_contract::diagnostic_options();
    if opts.is_disabled() {
        return (None, None);
    }
    let reg = cli_contract::build_cli_redaction_registry();
    let explanation = opts.wants_explain().then(|| {
        let outcome = if verified_native {
            ket_core::DecisionOutcome::Verified
        } else if !ok {
            match section.status {
                PrerequisiteStatus::Denied => ket_core::DecisionOutcome::BlockedPolicy,
                PrerequisiteStatus::Missing => ket_core::DecisionOutcome::BlockedMissingDependency,
                _ => ket_core::DecisionOutcome::Failed,
            }
        } else {
            ket_core::DecisionOutcome::Verified
        };
        let mut exp = ket_core::DecisionExplanation::new(
            "doctor --filesystem",
            outcome,
            format!(
                "Evaluated lens filesystem capabilities in {execution_mode} mode (probed={}, status={}, capability={}, volume={}, native_cow_verified={verified_native}).",
                section.probed,
                section.status,
                section.capability_status,
                section.volume_relationship,
            ),
        );
        if section.capability_status == CapabilityStatus::Untested {
            exp.push_uncertainty(ket_core::DecisionUncertainty {
                code: "filesystem_capability_untested".to_owned(),
                scope: "filesystem".to_owned(),
                reason: section.detail.clone().unwrap_or_else(|| {
                    "Disposable copy-on-write probe did not execute on the target paths."
                        .to_owned()
                }),
                impact: "Native copy-on-write support was not verified; Ket never assumes support from an OS name."
                    .to_owned(),
            });
        }
        if let Some(ref remediation) = section.remediation {
            exp.push_remediation(remediation.clone());
        }
        exp.redact(&reg);
        exp
    });
    let diagnostics = opts.wants_verbose().then(|| {
        let mut diag =
            ket_core::VerboseDiagnostics::new("doctor --filesystem", opts, execution_mode);
        diag.timings.total_ms = elapsed_ms;
        diag.backend_notes.push(format!(
            "probed={} status={} capability={} volume={} nativeCowVerified={verified_native}",
            section.probed,
            section.status,
            section.capability_status,
            section.volume_relationship,
        ));
        if let Some(ref rep) = section.report {
            diag.backend_notes.push(format!(
                "os={} policy={:?} cacheAccess={} destinationAccess={} sourceStrategy={} dependencyStrategy={} buildOutputStrategy={}",
                rep.os,
                rep.policy,
                rep.cache_access,
                rep.destination_access,
                rep.strategies.source.strategy,
                rep.strategies.dependency.strategy,
                rep.strategies.build_output.strategy,
            ));
        }
        diag.redact(&reg);
        diag
    });
    (explanation, diagnostics)
}

fn render_filesystem_human(
    section: &FilesystemReadinessSection,
    execution_mode: &str,
    verified_native: bool,
) {
    println!(
        "Filesystem diagnostics ({execution_mode}, probed={}):",
        section.probed
    );
    println!(
        "  Status:              {} (capability={}, native_cow_verified={verified_native})",
        section.status, section.capability_status
    );
    println!("  Volume relationship: {}", section.volume_relationship);

    if let Some(ref report) = section.report {
        println!(
            "  OS:                  {} (verified on actual paths; never assumed from OS name)",
            report.os
        );
        let policy_label = match report.policy {
            MaterializerPolicy::PreferCopyOnWrite => "prefer_copy_on_write",
            MaterializerPolicy::ForceCopy => "force_copy",
        };
        println!("  Policy:              {policy_label}");
        println!(
            "  Cache path:          {} (access={})",
            report.cache_dir, report.cache_access
        );
        println!(
            "  Projection path:     {} (access={})",
            report.destination_dir, report.destination_access
        );
        println!(
            "  Clone capability:    {}",
            format_capability_human(&report.clone_capability)
        );
        println!(
            "  Hardlink capability: {}",
            format_capability_human(&report.hardlink_capability)
        );
        println!(
            "  Symlink capability:  {}",
            format_capability_human(&report.symlink_capability)
        );
        println!("  Effective strategies:");
        println!(
            "    source:            {}",
            format_strategy_human(&report.strategies.source)
        );
        println!(
            "    dependency:        {}",
            format_strategy_human(&report.strategies.dependency)
        );
        println!(
            "    build_output:      {}",
            format_strategy_human(&report.strategies.build_output)
        );
        if report.fallback_reasons.is_empty() {
            println!("  Fallback reasons:    none");
        } else {
            let reasons = report
                .fallback_reasons
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            println!("  Fallback reasons:    {reasons}");
        }
    } else if let Some(ref detail) = section.detail {
        println!("  Detail:              {detail}");
    }

    if let Some(ref remediation) = section.remediation {
        println!("  Next:                {remediation}");
    }
}

const fn check_status_for_capability(cap: CapabilityStatus) -> &'static str {
    match cap {
        CapabilityStatus::Verified => "ok",
        CapabilityStatus::Unsupported
        | CapabilityStatus::Restricted
        | CapabilityStatus::Untested => "warn",
    }
}

fn emit_filesystem_jsonl(
    section: &FilesystemReadinessSection,
    execution_mode: &str,
    ok: bool,
    verified_native: bool,
    exp: Option<&ket_core::DecisionExplanation>,
    diag: Option<&ket_core::VerboseDiagnostics>,
) -> Result<(), String> {
    if let Some(ref report) = section.report {
        let vol_status = match report.volume_relationship {
            ket_lang::VolumeRelationship::SameVolume => "ok",
            ket_lang::VolumeRelationship::CrossVolume
            | ket_lang::VolumeRelationship::Indeterminate => "warn",
        };
        cli_contract::emit_jsonl_value(&json!({
            "type": "check",
            "name": "volume_relationship",
            "status": vol_status,
            "detail": report.volume_relationship.as_str(),
            "details": {
                "volumeRelationship": report.volume_relationship,
                "os": report.os,
                "policy": report.policy,
            },
        }))?;
        let access_status = if report.cache_access == ket_lang::PathAccessStatus::Writable
            && report.destination_access == ket_lang::PathAccessStatus::Writable
        {
            "ok"
        } else {
            "warn"
        };
        cli_contract::emit_jsonl_value(&json!({
            "type": "check",
            "name": "path_access",
            "status": access_status,
            "detail": format!("cache={} destination={}", report.cache_access, report.destination_access),
            "details": {
                "cacheDir": report.cache_dir,
                "destinationDir": report.destination_dir,
                "cacheAccess": report.cache_access,
                "destinationAccess": report.destination_access,
            },
        }))?;
        emit_capability_jsonl("clone_capability", &report.clone_capability)?;
        emit_capability_jsonl("hardlink_capability", &report.hardlink_capability)?;
        emit_capability_jsonl("symlink_capability", &report.symlink_capability)?;
        cli_contract::emit_jsonl_value(&json!({
            "type": "check",
            "name": "effective_strategies",
            "status": if verified_native { "ok" } else { "warn" },
            "detail": format!(
                "source={} dependency={} build_output={}",
                report.strategies.source.strategy,
                report.strategies.dependency.strategy,
                report.strategies.build_output.strategy,
            ),
            "details": {
                "strategies": report.strategies,
                "fallbackReasons": report.fallback_reasons,
            },
        }))?;
    } else {
        cli_contract::emit_jsonl_value(&json!({
            "type": "check",
            "name": "filesystem_probe",
            "status": if ok { "ok" } else { "warn" },
            "detail": section.detail.as_deref().unwrap_or("filesystem probe did not execute"),
            "details": {
                "probed": section.probed,
                "status": section.status,
                "capabilityStatus": section.capability_status,
                "volumeRelationship": section.volume_relationship,
            },
        }))?;
    }

    let fallback_reasons = section
        .report
        .as_ref()
        .map_or_else(Vec::new, |r| r.fallback_reasons.clone());
    cli_contract::emit_jsonl_value(&json!({
        "type": "summary",
        "schemaVersion": FILESYSTEM_REPORT_SCHEMA_VERSION,
        "ok": ok,
        "executionMode": execution_mode,
        "probed": section.probed,
        "status": section.status,
        "capabilityStatus": section.capability_status,
        "nativeCopyOnWriteVerified": verified_native,
        "volumeRelationship": section.volume_relationship,
        "fallbackReasons": fallback_reasons,
        "detail": section.detail,
        "remediation": section.remediation,
    }))?;
    if let Some(e) = exp {
        cli_contract::emit_jsonl_explanation(e)?;
    }
    if let Some(d) = diag {
        cli_contract::emit_jsonl_diagnostics(d)?;
    }
    Ok(())
}

fn emit_capability_jsonl(name: &str, assessment: &CapabilityAssessment) -> Result<(), String> {
    cli_contract::emit_jsonl_value(&json!({
        "type": "check",
        "name": name,
        "status": check_status_for_capability(assessment.status),
        "detail": format_capability_human(assessment),
        "details": assessment,
    }))
}

fn build_filesystem_json_document(
    section: &FilesystemReadinessSection,
    execution_mode: &str,
    ok: bool,
    verified_native: bool,
) -> Value {
    let report_json: Option<&FilesystemCapabilityReport> = section.report.as_ref();
    json!({
        "schemaVersion": FILESYSTEM_REPORT_SCHEMA_VERSION,
        "ok": ok,
        "executionMode": execution_mode,
        "probed": section.probed,
        "status": section.status,
        "capabilityStatus": section.capability_status,
        "nativeCopyOnWriteVerified": verified_native,
        "volumeRelationship": section.volume_relationship,
        "detail": section.detail,
        "remediation": section.remediation,
        "report": report_json,
    })
}

pub(super) fn run_filesystem(args: &DoctorArgs) -> Result<(), String> {
    let started = Instant::now();
    let discovered_lens = if let Some(ref explicit_lens) = args.lens {
        daily::discover_lens_from(explicit_lens)?
    } else if args.root.is_none() {
        daily::discover_lens_cwd()?
    } else {
        None
    };

    let lens_dir = match (&args.lens, &discovered_lens) {
        (Some(explicit), _) => Some(resolve_input_path(explicit)?),
        (None, Some(discovered)) => Some(discovered.lens_root.clone()),
        (None, None) => None,
    };

    let root = if let Some(ref explicit) = args.root {
        resolve_input_path(explicit)?
    } else if let Some(ref discovered) = discovered_lens {
        discovered
            .manifest
            .store_root
            .clone()
            .or_else(|| discovered.manifest.source_dir.clone())
            .unwrap_or_else(|| discovered.lens_root.clone())
    } else if let Some(found) = find_ket_workspace_root(Path::new(".")) {
        found
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?
    };

    let cache_dir = args
        .cache_dir
        .as_deref()
        .map(resolve_input_path)
        .transpose()?;
    let projection_dir = match args.projection_dir.as_deref() {
        Some(path) => Some(resolve_input_path(path)?),
        None => lens_dir.clone(),
    };
    let cert = args
        .cert_file
        .as_deref()
        .map(crate::readiness::load_cert_file)
        .transpose()?;

    let policy = if args.force_copy || force_copy_env_enabled() {
        MaterializerPolicy::ForceCopy
    } else {
        MaterializerPolicy::PreferCopyOnWrite
    };
    let fs_input = FilesystemReadinessInput {
        cache_dir,
        projection_dir,
        probe_explicitly: true,
        policy,
        probe_symlinks: true,
    };

    let service_mode = effective_service_mode(Some(&root), lens_dir.as_deref())?;
    let (execution_mode, section) = match service_mode {
        ServiceModePolicy::Disabled => (
            "standalone",
            inspect_filesystem_diagnostics(&root, &root, &fs_input),
        ),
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
                        let req = WorkspaceReadinessRequest {
                            cert,
                            lens_dir,
                            offline: true,
                            filesystem: fs_input,
                            ..WorkspaceReadinessRequest::default()
                        };
                        let clock = SystemClock::new();
                        let report = client
                            .workspace_readiness(&store, &signer, &req, &clock)
                            .map_err(cli_contract::map_workspace_err)?;
                        ("per_user_service", report.filesystem)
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
                (
                    "per_user_service",
                    inspect_filesystem_diagnostics(&root, &root, &fs_input),
                )
            }
        }
    };

    let verified_native = native_cow_verified(&section);
    let ok = !matches!(
        section.status,
        PrerequisiteStatus::Denied | PrerequisiteStatus::Missing
    );
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let (exp, diag) = build_filesystem_doctor_diagnostics(
        &section,
        execution_mode,
        ok,
        verified_native,
        elapsed_ms,
    );
    if exp.is_some() || diag.is_some() {
        cli_contract::mark_diagnostic_emitted();
    }

    match cli_contract::output_mode() {
        OutputMode::Json => {
            let mut doc =
                build_filesystem_json_document(&section, execution_mode, ok, verified_native);
            cli_contract::attach_json_diagnostics_and_explanation(
                &mut doc,
                exp.as_ref(),
                diag.as_ref(),
            );
            cli_contract::emit_json_value(&doc)?;
        }
        OutputMode::Jsonl => {
            emit_filesystem_jsonl(
                &section,
                execution_mode,
                ok,
                verified_native,
                exp.as_ref(),
                diag.as_ref(),
            )?;
        }
        OutputMode::Quiet => {
            if !ok || !verified_native {
                println!(
                    "WARN filesystem: status={} capability={} volume={} native_cow_verified={verified_native}",
                    section.status, section.capability_status, section.volume_relationship
                );
            }
            if let Some(ref e) = exp {
                cli_contract::emit_human_explanation(e, false);
            }
            if let Some(ref d) = diag {
                cli_contract::emit_human_diagnostics(d);
            }
        }
        OutputMode::Human => {
            render_filesystem_human(&section, execution_mode, verified_native);
            if let Some(ref e) = exp {
                cli_contract::emit_human_explanation(e, false);
            }
            if let Some(ref d) = diag {
                cli_contract::emit_human_diagnostics(d);
            }
        }
    }

    Ok(())
}

pub(super) fn run(root: &Path) -> Result<(), String> {
    let mode = cli_contract::output_mode();
    let mut checks: Vec<Value> = Vec::new();

    for (name, package) in [
        ("tsc", "TypeScript"),
        ("cargo", "Rust via rustup"),
        ("python3", "Python 3"),
        ("git", "Git"),
    ] {
        if let Some(path) = tool(root, name) {
            if mode == OutputMode::Human {
                println!("OK {name} found at {}", path.display());
            }
            push_check(mode, &mut checks, name, "ok", &format!("found at {}", path.display()), None)?;
        } else {
            if mode == OutputMode::Human {
                println!("WARN {name} missing. Install {package} and add it to PATH.");
            }
            push_check(
                mode,
                &mut checks,
                name,
                "warn",
                &format!("missing. Install {package} and add it to PATH."),
                None,
            )?;
        }
    }
    let caps = ket_lang::probe_sandbox_capabilities_uncached();
    if mode == OutputMode::Human {
        isolation(&caps);
    }
    push_check(
        mode,
        &mut checks,
        "sandbox",
        if caps.full_isolation() { "ok" } else { "warn" },
        &format!(
            "backend={} os={} full_isolation={}",
            caps.backend,
            caps.os,
            caps.full_isolation()
        ),
        None,
    )?;
    let dir = root.join(".ket");
    emit_service_and_execution_checks(mode, &dir, &caps, &mut checks)?;
    if !dir.is_dir() {
        if mode == OutputMode::Human {
            println!("No .ket store. Run ket init at the project root.");
        }
        push_check(
            mode,
            &mut checks,
            "workspace",
            "warn",
            "No .ket store. Run ket init at the project root.",
            None,
        )?;
        return finalize_doctor(mode, &checks);
    }
    let lock_msg = lock_status(&dir.join("lock"));
    if mode == OutputMode::Human {
        println!("Workspace lock: {lock_msg}");
    }
    push_check(
        mode,
        &mut checks,
        "workspace_lock",
        if lock_msg.starts_with("WARN") { "warn" } else { "ok" },
        &lock_msg,
        None,
    )?;
    if dir.join("keyring.json").is_file() {
        match super::maintenance::fsck(root, false, None) {
            Ok(_) => {
                if mode == OutputMode::Human {
                    println!("OK offline store and keyring verification");
                }
                push_check(
                    mode,
                    &mut checks,
                    "store_integrity",
                    "ok",
                    "offline store and keyring verification passed",
                    None,
                )?;
            }
            Err(err) => {
                if mode == OutputMode::Human {
                    println!("WARN offline store or keyring verification failed: {err}");
                }
                push_check(mode, &mut checks, "store_integrity", "warn", &err, None)?;
            }
        }
    }
    for name in ["signer-key.json", "lms-release-key.json"] {
        let path = key_path(root, name);
        let (st, msg) = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let perms = key_permissions(&path, &meta);
                (if perms.starts_with("WARN") { "warn" } else { "ok" }, perms)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                "info",
                "no local key. Check your signing key configuration before signing.".into(),
            ),
            _ => (
                "warn",
                "WARN cannot inspect regular file. Check access and remove any symlink.".into(),
            ),
        };
        if mode == OutputMode::Human {
            if msg.starts_with("WARN") {
                println!("WARN {name}: {}", msg.trim_start_matches("WARN "));
            } else {
                println!("{name}: {msg}");
            }
        }
        push_check(mode, &mut checks, name, st, &msg, None)?;
    }
    if dir.join("config.json").is_file() {
        match super::maintenance::inspect_workspace_trust(root, None) {
            Ok(report) if report.requires_reapproval => {
                let msg = format!(
                    "status={} remotes={} externalPlugins={}; run `ket trust inspect` then `ket trust reanchor` before opening the live workspace.",
                    report.trust_anchor_status.as_str(),
                    report.remotes.len(),
                    report.external_plugins.len(),
                );
                if mode == OutputMode::Human {
                    println!("WARN trust_anchor: {msg}");
                }
                push_check(mode, &mut checks, "trust_anchor", "warn", &msg, None)?;
            }
            Ok(report) => {
                let msg = format!(
                    "status={} remotes={} externalPlugins={}",
                    report.trust_anchor_status.as_str(),
                    report.remotes.len(),
                    report.external_plugins.len(),
                );
                if mode == OutputMode::Human {
                    println!("OK trust_anchor: {msg}");
                }
                push_check(mode, &mut checks, "trust_anchor", "ok", &msg, None)?;
            }
            Err(err) => {
                if mode == OutputMode::Human {
                    println!("WARN trust_anchor: {err}");
                }
                push_check(mode, &mut checks, "trust_anchor", "warn", &err, None)?;
            }
        }
    }
    match daemon(&dir.join("daemon.json")) {
        Ok(message) => {
            if mode == OutputMode::Human {
                println!("Daemon: {message}");
            }
            push_check(mode, &mut checks, "daemon", "ok", &message, None)?;
        }
        Err(e) => {
            let msg = format!(
                "{e}. Check ket daemon status and refresh stale daemon metadata."
            );
            if mode == OutputMode::Human {
                println!("WARN daemon: {msg}");
            }
            push_check(mode, &mut checks, "daemon", "warn", &msg, None)?;
        }
    }
    finalize_doctor(mode, &checks)
}

fn push_check(
    mode: OutputMode,
    checks: &mut Vec<Value>,
    name: &str,
    status: &str,
    detail: &str,
    extra: Option<Value>,
) -> Result<(), String> {
    let mut entry = json!({
        "type": "check",
        "name": name,
        "status": status,
        "detail": detail,
    });
    if let (Some(obj), Some(extra_val)) = (entry.as_object_mut(), extra) {
        obj.insert("details".to_owned(), extra_val);
    }
    match mode {
        OutputMode::Jsonl => cli_contract::emit_jsonl_value(&entry)?,
        OutputMode::Json => checks.push(entry),
        OutputMode::Quiet => {
            if status == "warn" {
                println!("WARN {name}: {detail}");
            }
        }
        OutputMode::Human => {}
    }
    Ok(())
}

fn emit_service_and_execution_checks(
    mode: OutputMode,
    ket_dir: &Path,
    caps: &ket_lang::SandboxCapabilities,
    checks: &mut Vec<Value>,
) -> Result<(), String> {
    let mut push = |name: &str, status: &str, detail: &str, extra: Option<Value>| -> Result<(), String> {
        push_check(mode, checks, name, status, detail, extra)
    };

    let service_diag = inspect_service_diagnostics(None);
    match service_diag {
        Ok(diag) => {
            let mode_detail = format!(
                "mode={} (required landing verification is synchronous)",
                diag.execution_mode
            );
            if mode == OutputMode::Human {
                println!("Execution mode: {mode_detail}");
            }
            push(
                "execution_mode",
                "ok",
                &mode_detail,
                Some(json!({
                    "executionMode": diag.execution_mode,
                    "serviceEnabled": diag.mode == ServiceModePolicy::Enabled,
                })),
            )?;

            let service_warn = !diag.version_compatible
                || matches!(diag.registration_health, RegistrationHealth::Partial { .. })
                || (diag.mode == ServiceModePolicy::Enabled
                    && (!diag.running || diag.crash_detected || diag.intentionally_stopped));
            let service_status = if service_warn { "warn" } else { "ok" };
            let mut service_detail = format!(
                "registered={} enabled_at_login={} running={} health={} platform={} ket={} ket-daemon={}",
                diag.registered,
                diag.enabled_at_login,
                diag.running,
                diag.health,
                diag.platform,
                diag.client_version,
                diag.daemon_version.as_deref().unwrap_or("none")
            );
            if let Some(ref compat_err) = diag.compatibility_error {
                let _ = write!(service_detail, " ({compat_err})");
            }
            if mode == OutputMode::Human {
                if service_warn {
                    println!("WARN service_state: {service_detail}");
                    for step in &diag.next_steps {
                        println!("  next: {step}");
                    }
                } else {
                    println!("Service state: {service_detail}");
                }
            }
            push(
                "service_state",
                service_status,
                &service_detail,
                Some(json!({
                    "registered": diag.registered,
                    "registrationHealth": diag.registration_health,
                    "enabledAtLogin": diag.enabled_at_login,
                    "running": diag.running,
                    "health": diag.health,
                    "intentionallyStopped": diag.intentionally_stopped,
                    "crashDetected": diag.crash_detected,
                    "platform": diag.platform,
                    "serviceName": diag.service_name,
                    "clientVersion": diag.client_version,
                    "daemonVersion": diag.daemon_version,
                    "versionCompatible": diag.version_compatible,
                    "nextSteps": diag.next_steps,
                })),
            )?;

            if let Some(ref res) = diag.resource_use {
                let cache_state = match res.aggregate_cache_limit_bytes {
                    Some(limit) => format!(
                        "shared_cache={}/{}B",
                        res.scoped_cache_bytes, limit
                    ),
                    None => format!("shared_cache={}B (unbounded)", res.scoped_cache_bytes),
                };
                let mem_detail = res.process_rss_bytes.map_or_else(
                    || format!("attributed_live_bytes={}", res.attributed_live_bytes),
                    |rss| {
                        format!(
                            "attributed_live_bytes={} process_rss_bytes={rss}",
                            res.attributed_live_bytes
                        )
                    },
                );
                let res_detail = format!(
                    "{cache_state} active_workspaces={} (registered={}, cold={}) connected_agents={} {mem_detail}",
                    res.resident_workspaces,
                    res.registered_workspaces,
                    res.cold_workspaces,
                    res.connected_agents,
                );
                if mode == OutputMode::Human {
                    println!("Service resources: {res_detail}");
                }
                push(
                    "service_resources",
                    "ok",
                    &res_detail,
                    Some(json!({
                        "sharedCacheState": {
                            "scopedCacheBytes": res.scoped_cache_bytes,
                            "aggregateCacheLimitBytes": res.aggregate_cache_limit_bytes,
                        },
                        "activeWorkspaceCount": res.resident_workspaces,
                        "registeredWorkspaceCount": res.registered_workspaces,
                        "coldWorkspaceCount": res.cold_workspaces,
                        "connectedAgents": res.connected_agents,
                        "activeSessions": res.active_sessions,
                        "memoryUse": {
                            "attributedLiveBytes": res.attributed_live_bytes,
                            "processRssBytes": res.process_rss_bytes,
                        },
                    })),
                )?;
            }
        }
        Err(err) => {
            if mode == OutputMode::Human {
                println!("WARN service_state: {err}");
            }
            push("service_state", "warn", &err, None)?;
        }
    }

    let verif_detail = format!(
        "synchronous (required landing verification is synchronous in standalone and service modes; sandbox_full_isolation={})",
        caps.full_isolation()
    );
    if mode == OutputMode::Human {
        println!("Verification mode: {verif_detail}");
    }
    push(
        "verification_mode",
        "ok",
        &verif_detail,
        Some(json!({
            "landingVerification": "synchronous",
            "sandboxFullIsolation": caps.full_isolation(),
        })),
    )?;

    let configured_remotes = count_configured_remotes(ket_dir);
    let (bg_offline, enrolled_for_repo) = load_repo_background_sync_enrollments(ket_dir);
    let enabled_enrollments: Vec<_> = enrolled_for_repo
        .iter()
        .filter(|e| e.enabled)
        .collect();
    let bg_enabled = !enabled_enrollments.is_empty();
    let sync_detail = if bg_enabled {
        let remotes_summary: Vec<String> = enabled_enrollments
            .iter()
            .map(|e| format!("{}({:?})", e.remote_name, e.state))
            .collect();
        format!(
            "enabled (opt-in enrolled_remotes=[{}]; offline={bg_offline}; configured_remotes={configured_remotes})",
            remotes_summary.join(", ")
        )
    } else {
        format!(
            "disabled (explicit opt-in per repository; service installation does not opt repositories into remote sync; configured_remotes={configured_remotes})"
        )
    };
    if mode == OutputMode::Human {
        println!("Background sync: {sync_detail}");
    }
    push(
        "background_sync",
        "ok",
        &sync_detail,
        Some(json!({
            "backgroundSyncEnabled": bg_enabled,
            "optInPerRepository": true,
            "offline": bg_offline,
            "configuredRemotes": configured_remotes,
            "enrolledCount": enabled_enrollments.len(),
            "enrollments": enrolled_for_repo,
        })),
    )?;

    let (warmup_paused, warmup_entry) = load_repo_speculative_warmup_entry(ket_dir);
    let warmup_enabled = warmup_entry.as_ref().is_some_and(|e| e.enabled);
    let warmup_detail = if let Some(entry) = warmup_entry.as_ref().filter(|e| e.enabled) {
        format!(
            "enabled (state={:?}; paused={warmup_paused}; warm_caches={}; speculative_verify={}; allow_project_runners={})",
            entry.state,
            entry.policy.warm_caches,
            entry.policy.speculative_verify,
            entry.policy.allow_project_runners
        )
    } else {
        "disabled (explicit opt-in per workspace; lazy discovery never enables warmup)".to_string()
    };
    if mode == OutputMode::Human {
        println!("Speculative warmup: {warmup_detail}");
    }
    push(
        "speculative_warmup",
        "ok",
        &warmup_detail,
        Some(json!({
            "speculativeWarmupEnabled": warmup_enabled,
            "optInPerWorkspace": true,
            "paused": warmup_paused,
            "workspace": warmup_entry,
        })),
    )?;
    Ok(())
}

fn load_repo_speculative_warmup_entry(
    ket_dir: &Path,
) -> (
    bool,
    Option<ket_daemon::user_service::WarmupWorkspaceStatusEntry>,
) {
    let Ok(state_dir) = ket_daemon::user_service::default_user_service_state_dir() else {
        return (false, None);
    };
    let Ok(persisted) = ket_daemon::user_service::load_speculative_warmup_state(&state_dir) else {
        return (false, None);
    };
    let repo_root = ket_dir
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .or_else(|| ket_dir.parent().map(Path::to_path_buf));
    let Some(repo_root) = repo_root else {
        return (persisted.limits.paused, None);
    };
    let entry = persisted
        .enrollments
        .values()
        .find(|rec| rec.store_root == repo_root)
        .map(ket_daemon::user_service::WarmupWorkspaceStatusEntry::from_record);
    (persisted.limits.paused, entry)
}

fn load_repo_background_sync_enrollments(
    ket_dir: &Path,
) -> (bool, Vec<ket_daemon::user_service::BackgroundSyncStatusEntry>) {
    let Ok(state_dir) = ket_daemon::user_service::default_user_service_state_dir() else {
        return (false, Vec::new());
    };
    let Ok(persisted) = ket_daemon::user_service::load_background_sync_state(&state_dir) else {
        return (false, Vec::new());
    };
    let repo_root = ket_dir
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .or_else(|| ket_dir.parent().map(Path::to_path_buf));
    let Some(repo_root) = repo_root else {
        return (persisted.offline, Vec::new());
    };
    let entries = persisted
        .enrollments
        .values()
        .filter(|rec| rec.store_root == repo_root)
        .map(ket_daemon::user_service::BackgroundSyncStatusEntry::from_record)
        .collect();
    (persisted.offline, entries)
}

fn count_configured_remotes(ket_dir: &Path) -> usize {
    let config_path = ket_dir.join("config.json");
    let Ok(raw) = fs::read(&config_path) else {
        return 0;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return 0;
    };
    val.get("remotes")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len)
}

fn finalize_doctor(mode: OutputMode, checks: &[Value]) -> Result<(), String> {
    let warnings = checks
        .iter()
        .filter(|c| c["status"].as_str() == Some("warn"))
        .count();
    let diag_opts = cli_contract::diagnostic_options();
    let (exp, diag) = if diag_opts.is_disabled() {
        (None, None)
    } else {
        cli_contract::build_doctor_explanation_and_diagnostics(warnings, checks.len(), 0.0)
    };
    match mode {
        OutputMode::Json => {
            let mut doc = json!({
                "ok": warnings == 0,
                "warnings": warnings,
                "checks": checks,
            });
            cli_contract::attach_json_diagnostics_and_explanation(
                &mut doc,
                exp.as_ref(),
                diag.as_ref(),
            );
            cli_contract::emit_json_value(&doc)
        }
        OutputMode::Jsonl => {
            cli_contract::emit_jsonl_value(&json!({
                "type": "summary",
                "ok": warnings == 0,
                "warnings": warnings,
            }))?;
            if let Some(ref e) = exp {
                cli_contract::emit_jsonl_explanation(e)?;
            }
            if let Some(ref d) = diag {
                cli_contract::emit_jsonl_diagnostics(d)?;
            }
            Ok(())
        }
        OutputMode::Human | OutputMode::Quiet => {
            if let Some(ref e) = exp {
                cli_contract::emit_human_explanation(e, false);
            }
            if let Some(ref d) = diag {
                cli_contract::emit_human_diagnostics(d);
            }
            Ok(())
        }
    }
}

fn configured_key_id(root: &Path) -> Option<String> {
    let raw = fs::read(root.join(".ket/config.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let id = value.get("keyId")?.as_str()?;
    ((16..=64).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| id.to_string())
}

fn key_path(root: &Path, name: &str) -> PathBuf {
    if name == "signer-key.json" {
        if let Some(path) = std::env::var_os("KET_SIGNING_KEY") {
            return path.into();
        }
    }
    let candidates: &[&str] = if name == "signer-key.json" {
        &["signer-key.json", "human-key.json"]
    } else {
        &[name]
    };
    let home = std::env::var_os("KET_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|p| p.join(".ket")));
    if let (Some(home), Ok(path)) = (home, root.canonicalize()) {
        let id = configured_key_id(root)
            .unwrap_or_else(|| hex::encode(Sha256::digest(path.as_os_str().as_encoded_bytes())));
        for cand in candidates {
            let key = home.join("keys").join(&id).join(cand);
            if key.exists() {
                return key;
            }
        }
    }
    for cand in candidates {
        let key = root.join(".ket").join(cand);
        if key.exists() {
            return key;
        }
    }
    root.join(".ket").join(name)
}

fn tool(root: &Path, name: &str) -> Option<PathBuf> {
    let setting = match name {
        "tsc" => "KET_TSC_CMD",
        "python3" => "KET_PYTHON_CMD",
        _ => return executable(name),
    };
    if let Ok(command) = std::env::var(setting) {
        let command = command.trim();
        if !command.is_empty() {
            let path = Path::new(command);
            return if path.components().count() > 1 {
                path.is_file().then(|| path.to_owned())
            } else {
                executable(command)
            };
        }
    }
    if name == "tsc" {
        let compiler = root.join("node_modules/typescript/bin/tsc");
        if compiler.is_file() && executable("node").is_some() {
            return Some(compiler);
        }
    } else {
        for rel in [
            ".venv/Scripts/python.exe",
            ".venv/bin/python",
            ".venv/bin/python3",
        ] {
            let interpreter = root.join(rel);
            if interpreter.is_file() {
                return Some(interpreter);
            }
        }
    }
    #[cfg(windows)]
    if name == "python3" {
        return executable(name).or_else(|| executable("python"));
    }
    executable(name)
}

fn executable(name: &str) -> Option<PathBuf> {
    let extensions: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&std::env::var_os("PATH")?) {
        for ext in extensions {
            let path = dir.join(format!("{name}{ext}"));
            if let Ok(metadata) = path.metadata() {
                #[cfg(windows)]
                if metadata.len() == 0 && dir.ends_with("Microsoft/WindowsApps") {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
                if metadata.is_file() {
                    return Some(path);
                }
            }
        }
    }
    None
}

fn isolation(caps: &ket_lang::SandboxCapabilities) {
    let status = |ok: bool| if ok { "available" } else { "unavailable" };
    println!(
        "Witness sandbox backend: {} (os={}, full_isolation={})",
        caps.backend,
        caps.os,
        caps.full_isolation()
    );
    println!(
        "  sandbox primitives: network={}, filesystem={}, resource_limits={}, kill_on_close={}",
        status(caps.network_isolation),
        status(caps.filesystem_isolation),
        status(caps.resource_limits),
        status(caps.kill_on_close),
    );
    for detail in &caps.details {
        println!("  sandbox detail: {detail}");
    }
    if !caps.full_isolation() {
        println!(
            "WARN OS witness sandbox is incomplete and will fail closed by default. \
             Enable OS isolation primitives or explicitly pass --unsafe-unsandboxed-witnesses \
             (or {}=1).",
            ket_lang::UNSAFE_UNSANDBOXED_ENV
        );
    }
}

fn lock_status(path: &Path) -> String {
    if path.is_symlink() {
        return "WARN symlink. Check the workspace path.".into();
    }
    let file = match File::options().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) && File::open(path).is_ok() =>
        {
            return "read-only (inspection mode)".into();
        }
        Err(e) => return format!("WARN {e}. Check .ket/lock and workspace permissions."),
    };
    match file.try_lock() {
        Ok(()) => "available (the persistent lock file is normal)".into(),
        Err(TryLockError::WouldBlock) => {
            "busy. Wait for the active writer. Do not delete .ket/lock.".into()
        }
        Err(TryLockError::Error(e)) => format!("WARN {e}. Check filesystem lock support."),
    }
}

#[cfg(unix)]
fn key_permissions(path: &Path, meta: &fs::Metadata) -> String {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        format!(
            "WARN mode {mode:o} allows group/other access. Run chmod 600 on {}",
            path.display()
        )
    } else {
        format!("owner only (mode {mode:o})")
    }
}

#[cfg(windows)]
fn key_permissions(path: &Path, _meta: &fs::Metadata) -> String {
    let Some(system) = std::env::var_os("SystemRoot") else {
        return "WARN inspect ACL manually".into();
    };
    let ps = Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = r"
        $ErrorActionPreference='Stop'
        $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl=Get-Acl -LiteralPath $env:KET_DOCTOR_KEY_PATH
        $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
        foreach ($r in $rules) {
            if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin @($me,'S-1-5-18','S-1-5-32-544')) {exit 2}
        }
        exit 0";
    match std::process::Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("KET_DOCTOR_KEY_PATH", path)
        .output()
        .ok()
        .and_then(|o| o.status.code())
    {
        Some(0) => "ACL restricted to current user, administrators and SYSTEM".into(),
        Some(2) => "WARN broad ACL. Restrict key access in Properties > Security.".into(),
        _ => "WARN unable to inspect ACL. Check Properties > Security.".into(),
    }
}

fn daemon(path: &Path) -> Result<String, String> {
    let advertised = path.try_exists().map_err(|e| e.to_string())?;
    let lock = path.with_file_name("daemon.lock");
    if lock.try_exists().map_err(|e| e.to_string())? {
        let file = File::options()
            .read(true)
            .write(true)
            .open(lock)
            .map_err(|e| e.to_string())?;
        match file.try_lock() {
            Ok(()) if advertised => {
                return Err("stale daemon registration, daemon.lock is free".into())
            }
            Ok(()) => return Ok("no active registration. Run ket daemon start if needed.".into()),
            Err(TryLockError::WouldBlock) if !advertised => {
                return Err("daemon.lock is busy but daemon.json is missing".into())
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(e.to_string()),
        }
    }
    let addr = if advertised {
        let info: serde_json::Value = schema::read(path)?;
        let url = ["addr", "url", "address", "baseUrl"]
            .iter()
            .find_map(|k| info[*k].as_str());
        if let Some(url) = url {
            url.trim_start_matches("http://")
                .trim_end_matches('/')
                .parse::<SocketAddr>()
                .map_err(|_| "invalid daemon address")?
        } else {
            let port = info["port"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("missing daemon address")?;
            SocketAddr::from(([127, 0, 0, 1], port))
        }
    } else {
        return Ok("no active registration. Run ket daemon start if needed.".into());
    };
    if !addr.ip().is_loopback() {
        return Err("refusing non-loopback address".into());
    }
    let limit = Duration::from_millis(500);
    let mut stream =
        match TcpStream::connect_timeout(&addr, limit) {
            Ok(stream) => stream,
            Err(e) => {
                return Err(format!(
                    "stale registration or unreachable listener at {addr}: {e}"
                ))
            }
        };
    stream
        .set_read_timeout(Some(limit))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(limit))
        .map_err(|e| e.to_string())?;
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    write!(stream,"POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).map_err(|e|e.to_string())?;
    let mut response = String::new();
    stream
        .take(16384)
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    if response.contains("\"ket-rust\"") {
        Ok(format!("Ket responding at {addr}"))
    } else if response.starts_with("HTTP/1.1 401") || response.starts_with("HTTP/1.1 403") {
        Ok(format!(
            "listener at {addr} requires authentication. Check daemon credentials."
        ))
    } else {
        Err(format!("unrecognized response at {addr}"))
    }
}
