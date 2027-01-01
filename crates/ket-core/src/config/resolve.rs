//! Policy authority and precedence resolution engine.
//!
//! Resolves every canonical setting across `default`, `machine`, `user`, `repository`, `lens`,
//! `env`, and `flag` layers while strictly enforcing machine resource caps, sandbox restrictions,
//! repository requirements, untrusted repository protections, and governing approval policies.

use super::catalog::{
    default_value, find_descriptor, monotonic_enum_rank, sanitize_config_value,
    sanitize_diagnostic_message, ConfigScope, ConfigValue, ConstraintRule, PolicyAuthority,
    SettingDescriptor, CATALOG,
};
use super::loader::{LoadedLayers, ScopeEntry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Resolution outcome for one candidate layer entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerStatus {
    /// Selected as the active effective value.
    Effective,
    /// Valid value superseded by a higher-precedence valid layer.
    Overridden,
    /// Rejected because it violates scope authority, trust boundary, or a governing constraint.
    Rejected,
}

/// Trace record for one scope layer that supplied a value for a setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LayerTrace {
    pub scope: ConfigScope,
    pub source: String,
    pub value: ConfigValue,
    pub status: LayerStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Active policy constraint governing a resolved setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveConstraint {
    pub authority: PolicyAuthority,
    pub scope: ConfigScope,
    pub source: String,
    pub description: String,
}

/// Actionable violation emitted when a scope attempts an unauthorized or policy-breaking override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigViolation {
    pub key: String,
    pub scope: ConfigScope,
    pub source: String,
    pub code: String,
    pub message: String,
    pub remediation: String,
}

/// Complete redacted explanation for one resolved configuration setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingExplanation {
    pub key: String,
    pub description: String,
    pub value_type: String,
    pub authority: PolicyAuthority,
    pub precedence: String,
    pub effective_value: ConfigValue,
    pub effective_scope: ConfigScope,
    pub effective_source: String,
    pub default_value: ConfigValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_flag: Option<String>,
    pub constraints: Vec<ActiveConstraint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<LayerTrace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<ConfigViolation>,
}

/// Complete redacted effective configuration report across all canonical settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveConfigReport {
    pub schema_version: u32,
    pub repository_detected: bool,
    pub repository_trusted: bool,
    pub lens_detected: bool,
    pub settings: Vec<SettingExplanation>,
    #[serde(default)]
    pub violations: Vec<ConfigViolation>,
}

impl EffectiveConfigReport {
    /// Look up the resolved explanation for a canonical key.
    pub fn get(&self, key: &str) -> Option<&SettingExplanation> {
        self.settings.iter().find(|s| s.key == key)
    }

    /// Return the effective [`ConfigValue`] for `key`, if present.
    pub fn value(&self, key: &str) -> Option<&ConfigValue> {
        self.get(key).map(|s| &s.effective_value)
    }

    /// Return `true` when zero policy violations were encountered.
    pub const fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    /// Format all violations into an actionable multi-line diagnostic error string.
    pub fn format_violations(&self) -> String {
        self.violations
            .iter()
            .map(|v| {
                format!(
                    "[{}] {} ({}): {} Remediation: {}",
                    v.code, v.key, v.source, v.message, v.remediation
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Filter the report to settings that have an entry from `scope` (or effective scope for `Default`).
    pub fn filtered_by_scope(&self, scope: ConfigScope) -> Self {
        let settings = self
            .settings
            .iter()
            .filter(|s| {
                if scope == ConfigScope::Default {
                    s.effective_scope == ConfigScope::Default
                } else {
                    s.layers.iter().any(|l| l.scope == scope)
                }
            })
            .cloned()
            .collect();
        Self {
            schema_version: self.schema_version,
            repository_detected: self.repository_detected,
            repository_trusted: self.repository_trusted,
            lens_detected: self.lens_detected,
            settings,
            violations: self.violations.clone(),
        }
    }
}

/// Resolve all canonical settings from `layers` without failing on policy violations.
///
/// Violations are collected in [`EffectiveConfigReport::violations`] while the safe,
/// policy-compliant effective value is always computed and returned.
pub fn resolve_layers(layers: &LoadedLayers) -> EffectiveConfigReport {
    let trust_desc = find_descriptor("trust.projectRunners")
        .expect("trust.projectRunners must exist in catalog");
    let trust_entries = layers
        .entries
        .get("trust.projectRunners")
        .map_or(&[][..], Vec::as_slice);
    let trust_eval = resolve_single_setting(trust_desc, trust_entries, false, false);
    let repository_trusted = trust_eval.effective_value.as_bool().unwrap_or(false);

    let iso_entries = layers
        .entries
        .get("sandbox.requireIsolation")
        .map_or(&[][..], Vec::as_slice);
    let machine_requires_isolation = iso_entries
        .iter()
        .any(|e| e.scope == ConfigScope::Machine && e.value.as_bool() == Some(true));

    let mut settings = Vec::with_capacity(CATALOG.len());
    let mut all_violations = Vec::new();

    for desc in CATALOG {
        let entries = layers
            .entries
            .get(desc.key)
            .map_or(&[][..], Vec::as_slice);
        let explanation = if desc.key == "trust.projectRunners" {
            trust_eval.clone()
        } else {
            resolve_single_setting(
                desc,
                entries,
                repository_trusted,
                machine_requires_isolation,
            )
        };
        all_violations.extend(explanation.violations.clone());
        settings.push(explanation);
    }

    EffectiveConfigReport {
        schema_version: super::loader::CONFIG_FILE_SCHEMA_VERSION,
        repository_detected: layers.repository_detected,
        repository_trusted,
        lens_detected: layers.lens_detected,
        settings,
        violations: all_violations,
    }
}

/// Resolve all settings and fail closed if any policy, authority, or trust violation occurred.
pub fn resolve_layers_strict(layers: &LoadedLayers) -> Result<EffectiveConfigReport, String> {
    let report = resolve_layers(layers);
    if report.is_valid() {
        Ok(report)
    } else {
        Err(report.format_violations())
    }
}

fn resolve_single_setting(
    desc: &SettingDescriptor,
    raw_entries: &[ScopeEntry],
    repository_trusted: bool,
    machine_requires_isolation: bool,
) -> SettingExplanation {
    let default_val = default_value(desc.key);

    let mut ordered: Vec<&ScopeEntry> = raw_entries.iter().collect();
    ordered.sort_by_key(|e| e.scope);

    let mut constraints: Vec<ActiveConstraint> = Vec::new();
    let mut violations: Vec<ConfigViolation> = Vec::new();
    let mut traces: Vec<LayerTrace> = Vec::new();

    if let ConstraintRule::MonotonicBoolTrueStricter {
        immutable_floor_true: true,
        ..
    } = desc.rule
    {
        constraints.push(ActiveConstraint {
            authority: desc.authority,
            scope: ConfigScope::Default,
            source: "default".to_string(),
            description: "Immutable security floor: value must remain true across all scopes."
                .to_string(),
        });
    }

    if desc.key == "sandbox.allowUnsandboxed" && machine_requires_isolation {
        constraints.push(ActiveConstraint {
            authority: PolicyAuthority::SandboxRestricted,
            scope: ConfigScope::Machine,
            source: "machine".to_string(),
            description: "Machine policy sets sandbox.requireIsolation = true; unsandboxed fallback is forbidden."
                .to_string(),
        });
    }

    let mut effective_val = default_val.clone();
    let mut effective_scope = ConfigScope::Default;
    let mut effective_source = "default".to_string();
    let mut winning_trace_idx: Option<usize> = None;

    let mut machine_int_cap: Option<(u64, String)> = None;
    let mut machine_float_cap: Option<(f64, String)> = None;
    let mut repo_cap_u64: Option<(u64, String)> = None;
    let mut machine_locked_value: Option<(ConfigValue, String)> = None;
    let mut repo_authoritative_value: Option<(ConfigValue, String)> = None;
    let mut bool_floor_true: Option<(ConfigScope, String)> = None;
    let mut bool_lock_false: Option<(ConfigScope, String)> = None;
    let mut enum_floor_rank: Option<(usize, String, ConfigScope, String)> = None;

    if let ConstraintRule::UpperBounded {
        cap_at_default: true,
        ..
    } = desc.rule
    {
        if let Some(def_u64) = default_val.as_u64() {
            constraints.push(ActiveConstraint {
                authority: desc.authority,
                scope: ConfigScope::Default,
                source: "default".to_string(),
                description: format!(
                    "Default sandbox ceiling <= {} (lower scopes may only tighten unless raised by machine).",
                    default_val.format_human(desc.kind)
                ),
            });
            machine_int_cap = Some((def_u64, "default".to_string()));
        }
    }

    if desc.key == "sandbox.allowUnsandboxed" && machine_requires_isolation {
        bool_lock_false = Some((ConfigScope::Machine, "machine".to_string()));
    }

    for entry in ordered {
        let sanitized_val = sanitize_config_value(&entry.value);
        let source = entry.source_label.clone();

        if !desc.allowed_scopes.contains(&entry.scope) {
            let reason = disallowed_scope_reason(desc, entry.scope);
            let remediation = disallowed_scope_remediation(desc, entry.scope);
            violations.push(ConfigViolation {
                key: desc.key.to_string(),
                scope: entry.scope,
                source: source.clone(),
                code: "scope_not_authorized".to_string(),
                message: sanitize_diagnostic_message(&reason),
                remediation: sanitize_diagnostic_message(&remediation),
            });
            traces.push(LayerTrace {
                scope: entry.scope,
                source,
                value: sanitized_val,
                status: LayerStatus::Rejected,
                reason: Some(sanitize_diagnostic_message(&reason)),
            });
            continue;
        }

        if entry.scope == ConfigScope::Repository
            && !repository_trusted
            && is_blocked_in_untrusted_repo(desc, &entry.value, &default_val)
        {
            let reason = format!(
                "Untrusted repository cannot set '{}' to {}. Repository settings may not raise resource limits or relax sandbox/trust controls without explicit trust.",
                desc.key,
                sanitized_val.format_human(desc.kind)
            );
            let remediation = format!(
                "Review the repository and .ket/settings.json before removing '{}' or explicitly opting into trust at user/machine scope (trust.projectRunners = true / KET_TRUST_PROJECT_RUNNERS=1).",
                desc.key
            );
            violations.push(ConfigViolation {
                key: desc.key.to_string(),
                scope: entry.scope,
                source: source.clone(),
                code: "untrusted_repository_override".to_string(),
                message: sanitize_diagnostic_message(&reason),
                remediation: sanitize_diagnostic_message(&remediation),
            });
            traces.push(LayerTrace {
                scope: entry.scope,
                source,
                value: sanitized_val,
                status: LayerStatus::Rejected,
                reason: Some(sanitize_diagnostic_message(&reason)),
            });
            continue;
        }

        let rejection = check_constraint_violation(
            desc,
            entry,
            &sanitized_val,
            machine_int_cap.as_ref(),
            machine_float_cap.as_ref(),
            repo_cap_u64.as_ref(),
            machine_locked_value.as_ref(),
            repo_authoritative_value.as_ref(),
            bool_floor_true.as_ref(),
            bool_lock_false.as_ref(),
            enum_floor_rank.as_ref(),
        );

        if let Some((code, message, remediation)) = rejection {
            violations.push(ConfigViolation {
                key: desc.key.to_string(),
                scope: entry.scope,
                source: source.clone(),
                code: code.to_string(),
                message: sanitize_diagnostic_message(&message),
                remediation: sanitize_diagnostic_message(&remediation),
            });
            traces.push(LayerTrace {
                scope: entry.scope,
                source,
                value: sanitized_val,
                status: LayerStatus::Rejected,
                reason: Some(sanitize_diagnostic_message(&message)),
            });
            continue;
        }

        record_constraints_from_accepted_entry(
            desc,
            entry,
            &sanitized_val,
            &mut constraints,
            &mut machine_int_cap,
            &mut machine_float_cap,
            &mut repo_cap_u64,
            &mut machine_locked_value,
            &mut repo_authoritative_value,
            &mut bool_floor_true,
            &mut bool_lock_false,
            &mut enum_floor_rank,
        );

        if let Some(prev_idx) = winning_trace_idx {
            traces[prev_idx].status = LayerStatus::Overridden;
        }
        effective_val = sanitized_val.clone();
        effective_scope = entry.scope;
        effective_source.clone_from(&source);
        winning_trace_idx = Some(traces.len());
        traces.push(LayerTrace {
            scope: entry.scope,
            source,
            value: sanitized_val,
            status: LayerStatus::Effective,
            reason: None,
        });
    }

    SettingExplanation {
        key: desc.key.to_string(),
        description: desc.description.to_string(),
        value_type: desc.kind.label().to_string(),
        authority: desc.authority,
        precedence: desc.authority.precedence_summary().to_string(),
        effective_value: effective_val,
        effective_scope,
        effective_source,
        default_value: default_val,
        env_var: desc.env_var.map(str::to_string),
        cli_flag: desc.cli_flag.map(str::to_string),
        constraints,
        layers: traces,
        violations,
    }
}

fn disallowed_scope_reason(desc: &SettingDescriptor, scope: ConfigScope) -> String {
    match desc.authority {
        PolicyAuthority::PersonalPreference if scope == ConfigScope::Repository => format!(
            "Repository scope cannot override personal preference '{}'. Output and ergonomics preferences belong to the user or invocation.",
            desc.key
        ),
        PolicyAuthority::SandboxRestricted => format!(
            "Scope '{scope}' is not permitted to configure sandbox/trust setting '{}'.",
            desc.key
        ),
        PolicyAuthority::MachineCapped => format!(
            "Scope '{scope}' cannot configure machine/service setting '{}'.",
            desc.key
        ),
        _ => format!(
            "Scope '{scope}' is not authorized to set '{}'.",
            desc.key
        ),
    }
}

fn disallowed_scope_remediation(desc: &SettingDescriptor, scope: ConfigScope) -> String {
    let allowed: Vec<&str> = desc
        .allowed_scopes
        .iter()
        .map(|s| s.as_str())
        .collect();
    format!(
        "Remove '{}' from {scope} configuration. Allowed scopes: {}.",
        desc.key,
        allowed.join(", ")
    )
}

fn is_blocked_in_untrusted_repo(
    desc: &SettingDescriptor,
    value: &ConfigValue,
    default_val: &ConfigValue,
) -> bool {
    match desc.authority {
        PolicyAuthority::PersonalPreference => true,
        PolicyAuthority::MachineCapped => match (value.as_u64(), default_val.as_u64()) {
            (Some(v), Some(d)) => v > d,
            _ => true,
        },
        PolicyAuthority::SandboxRestricted => match desc.rule {
            ConstraintRule::UpperBounded { .. } => match (value.as_u64(), default_val.as_u64()) {
                (Some(v), Some(d)) => v > d,
                _ => true,
            },
            ConstraintRule::MonotonicBoolTrueStricter { .. } => value.as_bool() != Some(true),
            ConstraintRule::MonotonicBoolFalseStricter { .. } => value.as_bool() != Some(false),
            _ => true,
        },
        PolicyAuthority::RepositoryRequired | PolicyAuthority::ApprovalGoverned => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_constraint_violation(
    desc: &SettingDescriptor,
    entry: &ScopeEntry,
    sanitized: &ConfigValue,
    machine_int_cap: Option<&(u64, String)>,
    machine_float_cap: Option<&(f64, String)>,
    repo_cap_u64: Option<&(u64, String)>,
    machine_locked_value: Option<&(ConfigValue, String)>,
    repo_authoritative_value: Option<&(ConfigValue, String)>,
    bool_floor_true: Option<&(ConfigScope, String)>,
    bool_lock_false: Option<&(ConfigScope, String)>,
    enum_floor_rank: Option<&(usize, String, ConfigScope, String)>,
) -> Option<(&'static str, String, String)> {
    match desc.rule {
        ConstraintRule::Free => None,
        ConstraintRule::UpperBounded {
            zero_means_unlimited,
            ..
        } => {
            if entry.scope == ConfigScope::Machine {
                return None;
            }
            if let Some((cap, cap_src)) = machine_int_cap {
                let exceeds = match entry.value {
                    ConfigValue::Null => zero_means_unlimited && *cap > 0,
                    ConfigValue::U64(0) if zero_means_unlimited && *cap > 0 => true,
                    ConfigValue::U64(v) => *cap > 0 && v > *cap,
                    _ => false,
                };
                if exceeds {
                    let cap_fmt = ConfigValue::U64(*cap).format_human(desc.kind);
                    return Some((
                        "machine_cap_exceeded",
                        format!(
                            "Override {} for '{}' exceeds {} ceiling of {}.",
                            sanitized.format_human(desc.kind),
                            desc.key,
                            cap_src,
                            cap_fmt
                        ),
                        format!(
                            "Lower '{}' to <= {cap_fmt} or ask a machine administrator to adjust the machine ceiling.",
                            desc.key
                        ),
                    ));
                }
            }
            if let Some((cap, cap_src)) = machine_float_cap {
                if let Some(v) = entry.value.as_f64() {
                    if v > *cap {
                        return Some((
                            "machine_cap_exceeded",
                            format!(
                                "Override {v:.2} for '{}' exceeds {cap_src} ceiling of {cap:.2}.",
                                desc.key
                            ),
                            format!(
                                "Lower '{}' to <= {cap:.2} or adjust the machine ceiling.",
                                desc.key
                            ),
                        ));
                    }
                }
            }
            None
        }
        ConstraintRule::RepoAndMachineUpperBounded => {
            let mut strictest: Option<(u64, &str)> = None;
            if entry.scope != ConfigScope::Machine {
                if let Some((cap, src)) = machine_int_cap {
                    strictest = Some((*cap, src.as_str()));
                }
            }
            if entry.scope > ConfigScope::Repository {
                if let Some((cap, src)) = repo_cap_u64 {
                    match strictest {
                        Some((existing, _)) if *cap >= existing => {}
                        _ => strictest = Some((*cap, src.as_str())),
                    }
                }
            }
            if let (Some((cap, cap_src)), Some(v)) = (strictest, entry.value.as_u64()) {
                if v > cap {
                    let cap_fmt = ConfigValue::U64(cap).format_human(desc.kind);
                    return Some((
                        "policy_ceiling_exceeded",
                        format!(
                            "Override {} for '{}' exceeds governing {cap_src} ceiling of {cap_fmt}.",
                            sanitized.format_human(desc.kind),
                            desc.key
                        ),
                        format!(
                            "Use a value <= {cap_fmt}, or update the governing repository/machine policy through its authorized workflow."
                        ),
                    ));
                }
            }
            None
        }
        ConstraintRule::MonotonicBoolTrueStricter {
            immutable_floor_true,
            forbid_repo_loosen,
        } => {
            if entry.value.as_bool() == Some(false) {
                if immutable_floor_true {
                    return Some((
                        "immutable_policy_violation",
                        format!(
                            "'{}' is an immutable security requirement and cannot be disabled.",
                            desc.key
                        ),
                        format!("Remove the '{}' = false override.", desc.key),
                    ));
                }
                if let Some((floor_scope, floor_src)) = bool_floor_true {
                    if *floor_scope == ConfigScope::Machine
                        || (forbid_repo_loosen && *floor_scope == ConfigScope::Repository)
                    {
                        return Some((
                            "policy_weakening_rejected",
                            format!(
                                "Scope '{}' cannot disable '{}' because {} enforces it as true.",
                                entry.scope, desc.key, floor_src
                            ),
                            format!(
                                "Remove the override from {} or update the governing {} policy.",
                                entry.source_label, floor_src
                            ),
                        ));
                    }
                }
            }
            None
        }
        ConstraintRule::MonotonicBoolFalseStricter {
            forbid_repo_and_lens_true,
            require_machine_unlock_if_locked,
        } => {
            if entry.value.as_bool() == Some(true) {
                if forbid_repo_and_lens_true
                    && matches!(entry.scope, ConfigScope::Repository | ConfigScope::Lens)
                {
                    return Some((
                        "sandbox_restriction_violation",
                        format!(
                            "Scope '{}' cannot enable '{}'. Security opt-ins cannot be granted by a repository or lens.",
                            entry.scope, desc.key
                        ),
                        format!(
                            "Remove '{}' from {} configuration.",
                            desc.key, entry.scope
                        ),
                    ));
                }
                if require_machine_unlock_if_locked {
                    if let Some((_, lock_src)) = bool_lock_false {
                        return Some((
                            "sandbox_restriction_violation",
                            format!(
                                "Scope '{}' cannot enable '{}' because {} locks it off.",
                                entry.scope, desc.key, lock_src
                            ),
                            format!(
                                "Remove the '{}' override from {} or update the machine sandbox policy.",
                                desc.key, entry.source_label
                            ),
                        ));
                    }
                }
            }
            None
        }
        ConstraintRule::MonotonicEnumRank => {
            if let (Some((floor_rank, floor_val, floor_scope, floor_src)), Some(cand_str)) =
                (enum_floor_rank, entry.value.as_str())
            {
                if let Some(cand_rank) = monotonic_enum_rank(desc, cand_str) {
                    if cand_rank < *floor_rank
                        && matches!(*floor_scope, ConfigScope::Machine | ConfigScope::Repository)
                    {
                        return Some((
                            "policy_weakening_rejected",
                            format!(
                                "Scope '{}' cannot weaken '{}' from '{}' (enforced by {}) to '{}'.",
                                entry.scope, desc.key, floor_val, floor_src, cand_str
                            ),
                            format!(
                                "Choose a policy at least as strict as '{floor_val}', or update the governing {floor_src} policy."
                            ),
                        ));
                    }
                }
            }
            None
        }
        ConstraintRule::MachineLockedWhenSet => {
            if entry.scope != ConfigScope::Machine {
                if let Some((locked_val, lock_src)) = machine_locked_value {
                    if &entry.value != locked_val {
                        return Some((
                            "machine_policy_locked",
                            format!(
                                "Scope '{}' cannot change '{}' to {} because {} locks it to {}.",
                                entry.scope,
                                desc.key,
                                sanitized.format_human(desc.kind),
                                lock_src,
                                locked_val.format_human(desc.kind)
                            ),
                            format!(
                                "Remove '{}' from {} or update the machine configuration.",
                                desc.key, entry.source_label
                            ),
                        ));
                    }
                }
            }
            None
        }
        ConstraintRule::RepositoryAuthoritative => {
            if entry.scope > ConfigScope::Repository {
                if let Some((repo_val, repo_src)) = repo_authoritative_value {
                    if &entry.value != repo_val {
                        return Some((
                            "repository_policy_conflict",
                            format!(
                                "Scope '{}' cannot override repository-governed '{}' (set to {} by {}).",
                                entry.scope,
                                desc.key,
                                repo_val.format_human(desc.kind),
                                repo_src
                            ),
                            format!(
                                "Remove '{}' from {} or update track defaults with 'ket track'.",
                                desc.key, entry.source_label
                            ),
                        ));
                    }
                }
            }
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_constraints_from_accepted_entry(
    desc: &SettingDescriptor,
    entry: &ScopeEntry,
    sanitized: &ConfigValue,
    constraints: &mut Vec<ActiveConstraint>,
    machine_int_cap: &mut Option<(u64, String)>,
    machine_float_cap: &mut Option<(f64, String)>,
    repo_cap_u64: &mut Option<(u64, String)>,
    machine_locked_value: &mut Option<(ConfigValue, String)>,
    repo_authoritative_value: &mut Option<(ConfigValue, String)>,
    bool_floor_true: &mut Option<(ConfigScope, String)>,
    bool_lock_false: &mut Option<(ConfigScope, String)>,
    enum_floor_rank: &mut Option<(usize, String, ConfigScope, String)>,
) {
    match desc.rule {
        ConstraintRule::UpperBounded {
            zero_means_unlimited,
            ..
        } => {
            if entry.scope == ConfigScope::Machine {
                if let Some(v) = entry.value.as_u64() {
                    if v > 0 || !zero_means_unlimited {
                        *machine_int_cap = Some((v, entry.source_label.clone()));
                        constraints.push(ActiveConstraint {
                            authority: desc.authority,
                            scope: ConfigScope::Machine,
                            source: entry.source_label.clone(),
                            description: format!(
                                "Machine cap: value must be <= {}.",
                                sanitized.format_human(desc.kind)
                            ),
                        });
                    }
                } else if let Some(v) = entry.value.as_f64() {
                    *machine_float_cap = Some((v, entry.source_label.clone()));
                    constraints.push(ActiveConstraint {
                        authority: desc.authority,
                        scope: ConfigScope::Machine,
                        source: entry.source_label.clone(),
                        description: format!("Machine cap: value must be <= {v:.2}."),
                    });
                }
            }
        }
        ConstraintRule::RepoAndMachineUpperBounded => {
            if let Some(v) = entry.value.as_u64() {
                if entry.scope == ConfigScope::Machine {
                    *machine_int_cap = Some((v, entry.source_label.clone()));
                    constraints.push(ActiveConstraint {
                        authority: desc.authority,
                        scope: ConfigScope::Machine,
                        source: entry.source_label.clone(),
                        description: format!(
                            "Machine ceiling: value must be <= {}.",
                            sanitized.format_human(desc.kind)
                        ),
                    });
                } else if entry.scope == ConfigScope::Repository {
                    *repo_cap_u64 = Some((v, entry.source_label.clone()));
                    constraints.push(ActiveConstraint {
                        authority: desc.authority,
                        scope: ConfigScope::Repository,
                        source: entry.source_label.clone(),
                        description: format!(
                            "Repository ceiling: value must be <= {}.",
                            sanitized.format_human(desc.kind)
                        ),
                    });
                }
            }
        }
        ConstraintRule::MonotonicBoolTrueStricter { .. } => {
            if entry.value.as_bool() == Some(true)
                && matches!(entry.scope, ConfigScope::Machine | ConfigScope::Repository)
            {
                *bool_floor_true = Some((entry.scope, entry.source_label.clone()));
                constraints.push(ActiveConstraint {
                    authority: desc.authority,
                    scope: entry.scope,
                    source: entry.source_label.clone(),
                    description: format!(
                        "Enforced true by {} (lower scopes cannot disable).",
                        entry.source_label
                    ),
                });
            }
        }
        ConstraintRule::MonotonicBoolFalseStricter { .. } => {
            if entry.scope == ConfigScope::Machine && entry.value.as_bool() == Some(false) {
                *bool_lock_false = Some((ConfigScope::Machine, entry.source_label.clone()));
                constraints.push(ActiveConstraint {
                    authority: desc.authority,
                    scope: ConfigScope::Machine,
                    source: entry.source_label.clone(),
                    description: format!(
                        "Locked to false by {} (lower scopes cannot enable).",
                        entry.source_label
                    ),
                });
            }
        }
        ConstraintRule::MonotonicEnumRank => {
            if matches!(entry.scope, ConfigScope::Machine | ConfigScope::Repository) {
                if let Some(val_str) = entry.value.as_str() {
                    if let Some(rank) = monotonic_enum_rank(desc, val_str) {
                        let should_update = enum_floor_rank
                            .as_ref()
                            .is_none_or(|(prev_rank, _, _, _)| rank > *prev_rank);
                        if should_update {
                            *enum_floor_rank = Some((
                                rank,
                                val_str.to_string(),
                                entry.scope,
                                entry.source_label.clone(),
                            ));
                            constraints.push(ActiveConstraint {
                                authority: desc.authority,
                                scope: entry.scope,
                                source: entry.source_label.clone(),
                                description: format!(
                                    "Minimum policy floor '{}' enforced by {} (lower scopes cannot weaken).",
                                    val_str, entry.source_label
                                ),
                            });
                        }
                    }
                }
            }
        }
        ConstraintRule::MachineLockedWhenSet => {
            if entry.scope == ConfigScope::Machine {
                *machine_locked_value = Some((entry.value.clone(), entry.source_label.clone()));
                constraints.push(ActiveConstraint {
                    authority: desc.authority,
                    scope: ConfigScope::Machine,
                    source: entry.source_label.clone(),
                    description: format!(
                        "Locked to {} by machine policy.",
                        sanitized.format_human(desc.kind)
                    ),
                });
            }
        }
        ConstraintRule::RepositoryAuthoritative => {
            if entry.scope == ConfigScope::Repository {
                *repo_authoritative_value = Some((entry.value.clone(), entry.source_label.clone()));
                constraints.push(ActiveConstraint {
                    authority: desc.authority,
                    scope: ConfigScope::Repository,
                    source: entry.source_label.clone(),
                    description: format!(
                        "Repository-authoritative value {} set by {}.",
                        sanitized.format_human(desc.kind),
                        entry.source_label
                    ),
                });
            }
        }
        ConstraintRule::Free => {}
    }
}

/// Convert a resolved [`EffectiveConfigReport`] into a map of `key -> ConfigValue`.
pub fn effective_values_map(report: &EffectiveConfigReport) -> BTreeMap<String, ConfigValue> {
    report
        .settings
        .iter()
        .map(|s| (s.key.clone(), s.effective_value.clone()))
        .collect()
}
