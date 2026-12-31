//! `ket config` subcommands: `list`, `get`, `set`, `unset`, and `explain`.

use crate::{cli_contract, daily, find_ket_workspace_root};
use clap::{Args, Subcommand};
use ket_core::{
    find_config_descriptor, resolve_config, set_scoped_config_with, unknown_key_diagnostic,
    unset_scoped_config_with, ConfigPaths, ConfigScope, EffectiveConfigReport, LayerStatus,
    SettingExplanation,
};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub(super) struct Options {
    #[command(subcommand)]
    action: Action,
}

#[derive(Args, Clone)]
struct ContextArgs {
    /// Workspace source directory (auto-discovered from current directory when omitted)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Explicit `.ket/` store root directory
    #[arg(long)]
    store: Option<PathBuf>,
    /// Explicit lens directory (auto-discovered from current directory when omitted)
    #[arg(long)]
    lens: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Action {
    /// List effective configuration settings with sources, defaults, and constraints
    List {
        /// Restrict output to settings contributed by one scope (default, machine, user, repository, lens, env, flag)
        #[arg(long)]
        scope: Option<String>,
        #[command(flatten)]
        ctx: ContextArgs,
    },
    /// Print the effective value of one configuration setting (fails closed on policy violations)
    Get {
        /// Canonical setting key (e.g. output.format, cache.totalBudgetBytes)
        key: String,
        #[command(flatten)]
        ctx: ContextArgs,
    },
    /// Validate and save a configuration setting in a writable scope
    Set {
        /// Canonical setting key
        key: String,
        /// Setting value
        value: String,
        /// Target scope: user (default), repository, lens, or machine
        #[arg(long, default_value = "user")]
        scope: String,
        #[command(flatten)]
        ctx: ContextArgs,
    },
    /// Remove a configuration setting from a writable scope
    Unset {
        /// Canonical setting key
        key: String,
        /// Target scope: user (default), repository, lens, or machine
        #[arg(long, default_value = "user")]
        scope: String,
        #[command(flatten)]
        ctx: ContextArgs,
    },
    /// Explain effective value, precedence, source layers, constraints, and any rejected overrides
    Explain {
        /// Optional canonical setting key (explains all settings when omitted)
        key: Option<String>,
        #[command(flatten)]
        ctx: ContextArgs,
    },
}

impl Options {
    pub(super) fn run(self) -> Result<(), String> {
        match self.action {
            Action::List { scope, ctx } => run_list(scope.as_deref(), &ctx),
            Action::Get { key, ctx } => run_get(&key, &ctx),
            Action::Set {
                key,
                value,
                scope,
                ctx,
            } => run_set(&key, &value, &scope, &ctx),
            Action::Unset { key, scope, ctx } => run_unset(&key, &scope, &ctx),
            Action::Explain { key, ctx } => run_explain(key.as_deref(), &ctx),
        }
    }
}

fn discover_paths(ctx: &ContextArgs) -> Result<ConfigPaths, String> {
    let discovered_lens = if let Some(ref explicit_lens) = ctx.lens {
        Some((explicit_lens.clone(), daily::discover_lens_from(explicit_lens)?))
    } else {
        daily::discover_lens_cwd()?.map(|d| (d.lens_root.clone(), Some(d)))
    };

    let lens_root = discovered_lens
        .as_ref()
        .map(|(root, found)| found.as_ref().map_or_else(|| root.clone(), |d| d.lens_root.clone()));

    let repo_root = ctx
        .store
        .clone()
        .or_else(|| ctx.src.clone())
        .or_else(|| {
            discovered_lens
                .as_ref()
                .and_then(|(_, found)| found.as_ref())
                .and_then(|d| {
                    d.manifest
                        .store_root
                        .clone()
                        .or_else(|| d.manifest.source_dir.clone())
                })
        })
        .or_else(|| find_ket_workspace_root(Path::new(".")));

    Ok(ConfigPaths::discover(
        repo_root.as_deref(),
        lens_root.as_deref(),
        |k| std::env::var(k).ok(),
    ))
}

fn run_list(scope_filter: Option<&str>, ctx: &ContextArgs) -> Result<(), String> {
    let paths = discover_paths(ctx)?;
    let full = resolve_config(&paths, &[])?;
    let report = if let Some(raw_scope) = scope_filter {
        let parsed = ConfigScope::parse(raw_scope)?;
        full.filtered_by_scope(parsed)
    } else {
        full
    };

    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print_list_human(&report);
    }
    Ok(())
}

fn run_get(key: &str, ctx: &ContextArgs) -> Result<(), String> {
    let desc = find_config_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;
    let paths = discover_paths(ctx)?;
    let report = resolve_config(&paths, &[])?;
    let setting = report
        .get(key)
        .ok_or_else(|| unknown_key_diagnostic(key))?;

    if !setting.violations.is_empty() {
        let details = setting
            .violations
            .iter()
            .map(|v| {
                format!(
                    "[{}] {} ({}): {} Remediation: {}",
                    v.code, v.key, v.source, v.message, v.remediation
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(details);
    }

    if cli_contract::is_explicit_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(setting).map_err(|e| e.to_string())?
        );
    } else {
        println!("{}", setting.effective_value.format_human(desc.kind));
    }
    Ok(())
}

fn run_set(key: &str, value: &str, raw_scope: &str, ctx: &ContextArgs) -> Result<(), String> {
    let scope = ConfigScope::parse(raw_scope)?;
    let paths = discover_paths(ctx)?;
    let explanation = set_scoped_config_with(&paths, scope, key, value, |k| std::env::var(k).ok())?;
    let desc = find_config_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;

    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "scope": scope,
                "setting": explanation,
            }))
            .map_err(|e| e.to_string())?
        );
    } else if !cli_contract::is_quiet() && !is_quiet(&paths) {
        println!(
            "Set {} in {} scope -> effective: {} (source: {})",
            explanation.key,
            scope,
            explanation.effective_value.format_human(desc.kind),
            explanation.effective_source
        );
        if explanation.effective_scope != scope {
            println!(
                "  note: currently shadowed by higher-precedence source '{}'",
                explanation.effective_source
            );
        }
    }
    Ok(())
}

fn run_unset(key: &str, raw_scope: &str, ctx: &ContextArgs) -> Result<(), String> {
    let scope = ConfigScope::parse(raw_scope)?;
    let paths = discover_paths(ctx)?;
    let (changed, explanation) =
        unset_scoped_config_with(&paths, scope, key, |k| std::env::var(k).ok())?;
    let desc = find_config_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;

    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "scope": scope,
                "changed": changed,
                "setting": explanation,
            }))
            .map_err(|e| e.to_string())?
        );
    } else if cli_contract::is_quiet() || is_quiet(&paths) {
        return Ok(());
    } else if changed {
        println!(
            "Unset {} in {} scope -> effective: {} (source: {})",
            explanation.key,
            scope,
            explanation.effective_value.format_human(desc.kind),
            explanation.effective_source
        );
    } else {
        println!(
            "{} was not set in {} scope (effective: {}, source: {})",
            explanation.key,
            scope,
            explanation.effective_value.format_human(desc.kind),
            explanation.effective_source
        );
    }
    Ok(())
}

fn run_explain(key: Option<&str>, ctx: &ContextArgs) -> Result<(), String> {
    let paths = discover_paths(ctx)?;
    let report = resolve_config(&paths, &[])?;

    if let Some(k) = key {
        let setting = report.get(k).ok_or_else(|| unknown_key_diagnostic(k))?;
        if cli_contract::is_json() {
            println!(
                "{}",
                serde_json::to_string_pretty(setting).map_err(|e| e.to_string())?
            );
        } else {
            print_explain_one_human(setting);
        }
    } else if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        for (idx, setting) in report.settings.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            print_explain_one_human(setting);
        }
    }
    Ok(())
}

fn is_quiet(paths: &ConfigPaths) -> bool {
    resolve_config(paths, &[]).is_ok_and(|report| {
        report
            .value("output.quiet")
            .and_then(ket_core::ConfigValue::as_bool)
            .unwrap_or(false)
    })
}

fn print_list_human(report: &EffectiveConfigReport) {
    for setting in &report.settings {
        let Some(desc) = find_config_descriptor(&setting.key) else {
            continue;
        };
        let val = setting.effective_value.format_human(desc.kind);
        let def = setting.default_value.format_human(desc.kind);
        let constraint_note = if setting.constraints.is_empty() {
            String::new()
        } else {
            format!(" [{} constraint(s)]", setting.constraints.len())
        };
        let violation_note = if setting.violations.is_empty() {
            String::new()
        } else {
            format!(" [{} REJECTED]", setting.violations.len())
        };
        println!(
            "{} = {}  (source: {}, default: {}){constraint_note}{violation_note}",
            setting.key, val, setting.effective_source, def
        );
    }
    if !report.violations.is_empty() {
        println!("\nRejected overrides ({}):", report.violations.len());
        for v in &report.violations {
            println!(
                "  - [{}] {} ({}): {}",
                v.code, v.key, v.source, v.message
            );
            println!("    remediation: {}", v.remediation);
        }
    }
}

fn print_explain_one_human(setting: &SettingExplanation) {
    let kind = find_config_descriptor(&setting.key).map(|d| d.kind);
    let fmt = |v: &ket_core::ConfigValue| {
        kind.map_or_else(|| v.to_json_value().to_string(), |k| v.format_human(k))
    };

    println!("{}", setting.key);
    println!("  description: {}", setting.description);
    println!("  effective:   {}", fmt(&setting.effective_value));
    println!(
        "  source:      {} ({})",
        setting.effective_source, setting.effective_scope
    );
    println!("  default:     {}", fmt(&setting.default_value));
    println!("  authority:   {}", setting.authority.as_str());
    println!("  precedence:  {}", setting.precedence);
    if let Some(ref env) = setting.env_var {
        println!("  env:         {env}");
    }
    if let Some(ref flag) = setting.cli_flag {
        println!("  flag:        {flag}");
    }
    if setting.constraints.is_empty() {
        println!("  constraints: none");
    } else {
        println!("  constraints:");
        for c in &setting.constraints {
            println!("    - [{}] {}: {}", c.scope, c.source, c.description);
        }
    }
    if !setting.layers.is_empty() {
        println!("  layers:");
        for l in &setting.layers {
            let status = match l.status {
                LayerStatus::Effective => "effective",
                LayerStatus::Overridden => "overridden",
                LayerStatus::Rejected => "rejected",
            };
            match &l.reason {
                Some(reason) => println!(
                    "    - {} ({}) = {} [{status}: {reason}]",
                    l.source,
                    l.scope,
                    fmt(&l.value)
                ),
                None => println!("    - {} ({}) = {} [{status}]", l.source, l.scope, fmt(&l.value)),
            }
        }
    }
    if !setting.violations.is_empty() {
        println!("  violations:");
        for v in &setting.violations {
            println!("    - [{}] ({}): {}", v.code, v.source, v.message);
            println!("      remediation: {}", v.remediation);
        }
    }
}
