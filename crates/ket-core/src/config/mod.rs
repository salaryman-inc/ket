//! Layered configuration precedence, policy authority, and effective settings inspection.
//!
//! Provides a single transport-independent configuration engine shared across standalone CLI,
//! foreground MCP (`ket serve`), local HTTP daemon (`ket daemon`), and future workspace/service
//! adapters (`#398`, `#410`, `#423`).
//!
//! Ordinary usage requires zero configuration files: compiled defaults govern every setting until
//! overridden within an authorized scope (`machine`, `user`, `repository`, `lens`, `env`, `flag`).

mod catalog;
mod loader;
mod resolve;

pub use catalog::{
    default_value, find_descriptor, format_byte_size, is_forbidden_secret_key,
    looks_like_restricted_path, parse_json_value, parse_str_value, parse_strict_bool,
    sanitize_config_value, sanitize_diagnostic_message, sanitize_display_string, ConfigScope,
    ConfigValue, ConstraintRule, PolicyAuthority, SettingDescriptor, ValueKind, CATALOG,
    DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, DEFAULT_DAEMON_PRESSURE_IDLE_SECS,
    DEFAULT_DAEMON_PRESSURE_UTILIZATION, DEFAULT_DAEMON_WORKSPACE_UNLOAD_SECS,
    DEFAULT_MCP_MAX_CONCURRENT_PER_SESSION, DEFAULT_SANDBOX_MAX_CPU_SECS,
    DEFAULT_SANDBOX_MAX_MEMORY_BYTES, DEFAULT_SANDBOX_MAX_OUTPUT_BYTES,
    DEFAULT_SANDBOX_MAX_PROCESSES, DEFAULT_SANDBOX_TIMEOUT_SECS,
    DEFAULT_SUPERPOSITION_ESCALATION_TIMEOUT_SECS, DEFAULT_SUPERPOSITION_MAX_FAILED_ATTEMPTS,
    REDACTED_RESTRICTED_PATH_MARKER,
};
pub use loader::{
    default_machine_config_path, default_user_settings_path, load_all_layers, load_settings_file,
    save_settings_file, unknown_key_diagnostic, ConfigPaths, LoadedLayers, ScopeEntry,
    CONFIG_FILE_SCHEMA_VERSION,
};
pub use resolve::{
    effective_values_map, resolve_layers, resolve_layers_strict, ActiveConstraint, ConfigViolation,
    EffectiveConfigReport, LayerStatus, LayerTrace, SettingExplanation,
};

use std::collections::BTreeMap;

/// Resolve effective configuration from discovered paths, environment lookup, and optional flags.
///
/// Returns the full diagnostic report including any policy violations while enforcing safe
/// effective values. Malformed JSON, invalid types, or unknown keys fail closed immediately.
pub fn resolve_config_with(
    paths: &ConfigPaths,
    env_get: impl Fn(&str) -> Option<String>,
    flags: &[(String, String, ConfigValue)],
) -> Result<EffectiveConfigReport, String> {
    let mut layers = load_all_layers(paths, env_get)?;
    for (key, flag_label, val) in flags {
        layers.push_flag_value(key, flag_label, val)?;
    }
    Ok(resolve_layers(&layers))
}

/// Resolve effective configuration and fail closed if any authority or policy constraint is violated.
pub fn resolve_config_strict_with(
    paths: &ConfigPaths,
    env_get: impl Fn(&str) -> Option<String>,
    flags: &[(String, String, ConfigValue)],
) -> Result<EffectiveConfigReport, String> {
    let mut layers = load_all_layers(paths, env_get)?;
    for (key, flag_label, val) in flags {
        layers.push_flag_value(key, flag_label, val)?;
    }
    resolve_layers_strict(&layers)
}

/// Resolve effective configuration using the current process environment.
pub fn resolve_config(
    paths: &ConfigPaths,
    flags: &[(String, String, ConfigValue)],
) -> Result<EffectiveConfigReport, String> {
    resolve_config_with(paths, |k| std::env::var(k).ok(), flags)
}

/// Resolve effective configuration strictly using the current process environment.
pub fn resolve_config_strict(
    paths: &ConfigPaths,
    flags: &[(String, String, ConfigValue)],
) -> Result<EffectiveConfigReport, String> {
    resolve_config_strict_with(paths, |k| std::env::var(k).ok(), flags)
}

/// Validate and persist a setting in `scope`, failing closed on schema, authority, or policy errors.
pub fn set_scoped_config_with(
    paths: &ConfigPaths,
    scope: ConfigScope,
    key: &str,
    raw_value: &str,
    env_get: impl Fn(&str) -> Option<String>,
) -> Result<SettingExplanation, String> {
    if !scope.is_writable() {
        return Err(format!(
            "Scope '{scope}' is read-only. Choose one of: machine, user, repository, lens."
        ));
    }
    let desc = find_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;
    if !desc.allowed_scopes.contains(&scope) {
        let allowed: Vec<&str> = desc.allowed_scopes.iter().map(|s| s.as_str()).collect();
        return Err(format!(
            "Scope '{scope}' is not authorized to set '{key}' (authority: {}). Allowed scopes: {}.",
            desc.authority.as_str(),
            allowed.join(", ")
        ));
    }
    if scope == ConfigScope::Repository {
        if let Some(managed_by) = desc.trust_anchor_managed {
            return Err(format!(
                "Setting '{key}' in repository scope is governed by {managed_by} and cannot be edited directly via 'ket config set'."
            ));
        }
    }

    let parsed = parse_str_value(desc, raw_value)?;
    let target_path = paths.writable_path_for_scope(scope)?;

    let mut current_map = if target_path.exists() {
        load_settings_file(&target_path, scope)?
    } else {
        BTreeMap::new()
    };
    current_map.insert(key.to_string(), parsed.clone());

    let mut candidate_layers = load_all_layers(paths, &env_get)?;
    let expected_source = match scope {
        ConfigScope::Machine => "machine",
        ConfigScope::User => "user",
        ConfigScope::Repository => "repository:.ket/settings.json",
        ConfigScope::Lens => "lens:.ket-lens/settings.json",
        _ => scope.as_str(),
    };
    if let Some(existing) = candidate_layers.entries.get_mut(key) {
        existing.retain(|e| !(e.scope == scope && e.source_label == expected_source));
    }
    candidate_layers.push(
        key,
        ScopeEntry {
            scope,
            source_label: expected_source.to_string(),
            value: parsed,
        },
    );

    let report = resolve_layers(&candidate_layers);
    let setting_report = report
        .get(key)
        .ok_or_else(|| format!("Internal error: setting '{key}' missing from catalog"))?;

    let scope_violations: Vec<&ConfigViolation> = setting_report
        .violations
        .iter()
        .filter(|v| v.scope == scope || v.source == expected_source)
        .collect();
    if !scope_violations.is_empty() {
        let joined = scope_violations
            .iter()
            .map(|v| {
                format!(
                    "[{}] {}: {} Remediation: {}",
                    v.code, v.key, v.message, v.remediation
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(joined);
    }

    save_settings_file(&target_path, scope, &current_map)?;

    let final_report = resolve_config_with(paths, env_get, &[])?;
    final_report
        .get(key)
        .cloned()
        .ok_or_else(|| format!("Internal error: setting '{key}' missing after save"))
}

/// Remove `key` from the writable configuration file for `scope`.
///
/// Returns `(changed, explanation)` so callers know whether the key was present in `scope`.
pub fn unset_scoped_config_with(
    paths: &ConfigPaths,
    scope: ConfigScope,
    key: &str,
    env_get: impl Fn(&str) -> Option<String>,
) -> Result<(bool, SettingExplanation), String> {
    if !scope.is_writable() {
        return Err(format!(
            "Scope '{scope}' is read-only. Choose one of: machine, user, repository, lens."
        ));
    }
    let desc = find_descriptor(key).ok_or_else(|| unknown_key_diagnostic(key))?;
    if scope == ConfigScope::Repository {
        if let Some(managed_by) = desc.trust_anchor_managed {
            return Err(format!(
                "Setting '{key}' in repository scope is governed by {managed_by} and cannot be unset via 'ket config unset'."
            ));
        }
    }

    let target_path = paths.writable_path_for_scope(scope)?;
    let changed = if target_path.exists() {
        let mut current_map = load_settings_file(&target_path, scope)?;
        let removed = current_map.remove(key).is_some();
        if removed {
            save_settings_file(&target_path, scope, &current_map)?;
        }
        removed
    } else {
        false
    };

    let report = resolve_config_with(paths, env_get, &[])?;
    let explanation = report
        .get(key)
        .cloned()
        .ok_or_else(|| format!("Internal error: setting '{key}' missing after unset"))?;
    Ok((changed, explanation))
}
