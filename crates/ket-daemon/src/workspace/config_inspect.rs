//! Isolated workspace configuration inspection and runtime policy adapter.
//!
//! Keeps configuration resolution, redaction, and backend parity decoupled from core workspace
//! storage and transaction logic (`#398`).

use ket_core::config::{
    DEFAULT_SANDBOX_MAX_CPU_SECS, DEFAULT_SANDBOX_MAX_MEMORY_BYTES,
    DEFAULT_SANDBOX_MAX_OUTPUT_BYTES, DEFAULT_SANDBOX_MAX_PROCESSES, DEFAULT_SANDBOX_TIMEOUT_SECS,
};
use ket_core::{
    resolve_config, resolve_config_strict, unknown_key_diagnostic, ConfigPaths, ConfigScope,
    ConfigValue, EffectiveConfigReport, WorkspaceCacheBudgets,
};
use ket_lang::{sandbox_policy_fingerprint, SandboxPolicy};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

/// Resolved sandbox numeric ceilings and isolation invariants propagated into workspace verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveSandboxCaps {
    pub max_memory_bytes: u64,
    pub max_processes: u32,
    pub max_cpu_secs: u64,
    pub max_output_bytes: usize,
    pub timeout_secs: u64,
    pub require_isolation: bool,
}

impl Default for EffectiveSandboxCaps {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_SANDBOX_MAX_MEMORY_BYTES,
            max_processes: DEFAULT_SANDBOX_MAX_PROCESSES as u32,
            max_cpu_secs: DEFAULT_SANDBOX_MAX_CPU_SECS,
            max_output_bytes: DEFAULT_SANDBOX_MAX_OUTPUT_BYTES as usize,
            timeout_secs: DEFAULT_SANDBOX_TIMEOUT_SECS,
            require_isolation: true,
        }
    }
}

impl EffectiveSandboxCaps {
    /// Extract effective sandbox numeric ceilings and isolation requirement from `report`.
    pub fn from_report(report: &EffectiveConfigReport) -> Self {
        let mut caps = Self::default();
        if let Some(mem) = report
            .value("sandbox.maxMemoryBytes")
            .and_then(ConfigValue::as_u64)
        {
            caps.max_memory_bytes = mem;
        }
        if let Some(procs) = report
            .value("sandbox.maxProcesses")
            .and_then(ConfigValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            caps.max_processes = procs;
        }
        if let Some(timeout) = report
            .value("sandbox.timeoutSecs")
            .and_then(ConfigValue::as_u64)
        {
            caps.timeout_secs = timeout;
        }
        if let Some(cpu) = report
            .value("sandbox.maxCpuSecs")
            .and_then(ConfigValue::as_u64)
        {
            caps.max_cpu_secs = cpu;
        }
        if let Some(output) = report
            .value("sandbox.maxOutputBytes")
            .and_then(ConfigValue::as_u64)
            .and_then(|v| usize::try_from(v).ok())
        {
            caps.max_output_bytes = output;
        }
        if let Some(require_iso) = report
            .value("sandbox.requireIsolation")
            .and_then(ConfigValue::as_bool)
        {
            caps.require_isolation = require_iso;
        }
        caps
    }

    /// Apply resolved sandbox ceilings and isolation flags onto `policy`.
    pub fn apply_to_policy(self, mut policy: SandboxPolicy) -> SandboxPolicy {
        policy = policy
            .with_max_memory_bytes(self.max_memory_bytes)
            .with_max_processes(self.max_processes)
            .with_timeout(Duration::from_secs(self.timeout_secs))
            .with_max_cpu_secs(self.max_cpu_secs)
            .with_max_output_bytes(self.max_output_bytes);
        policy.require_network_isolation = self.require_isolation;
        policy.require_filesystem_isolation = self.require_isolation;
        policy.require_resource_limits = self.require_isolation;
        policy
    }

    /// Apply strict external-bundle isolation: enforces full OS isolation, no network, no cache,
    /// scrubbed env, and clamps every numeric ceiling to the tighter of default or configured caps.
    pub fn apply_external_strict(self, mut policy: SandboxPolicy) -> SandboxPolicy {
        let clamped_mem = policy.max_memory_bytes.min(self.max_memory_bytes);
        let clamped_procs = policy.max_processes.min(self.max_processes);
        let clamped_timeout = policy
            .timeout
            .min(Duration::from_secs(self.timeout_secs));
        let clamped_cpu = policy.max_cpu_secs.min(self.max_cpu_secs);
        let clamped_output = policy.max_output_bytes.min(self.max_output_bytes);
        policy = policy
            .with_allow_network(false)
            .with_unsafe_allow_unsandboxed(false)
            .with_bypass_verification_cache(true)
            .with_max_memory_bytes(clamped_mem)
            .with_max_processes(clamped_procs)
            .with_timeout(clamped_timeout)
            .with_max_cpu_secs(clamped_cpu)
            .with_max_output_bytes(clamped_output);
        policy.require_network_isolation = true;
        policy.require_filesystem_isolation = true;
        policy.require_resource_limits = true;
        policy.extra_env.clear();
        policy
    }

    /// Compute the canonical verification-cache policy fingerprint for these sandbox ceilings.
    pub fn policy_fingerprint(self) -> String {
        sandbox_policy_fingerprint(&self.apply_to_policy(SandboxPolicy::default()))
    }
}

/// Resolve the redacted effective configuration report for `store_root`.
pub(crate) fn resolve_workspace_config(
    store_root: &Path,
    lens_dir: Option<&Path>,
    flag_overrides: &[(String, String, ConfigValue)],
) -> Result<EffectiveConfigReport, String> {
    let paths = ConfigPaths::discover(Some(store_root), lens_dir, |k| std::env::var(k).ok());
    resolve_config(&paths, flag_overrides)
}

/// Resolve effective configuration for `store_root`, failing closed on policy violations.
pub(crate) fn resolve_workspace_config_strict(
    store_root: &Path,
    lens_dir: Option<&Path>,
    flag_overrides: &[(String, String, ConfigValue)],
) -> Result<EffectiveConfigReport, String> {
    let paths = ConfigPaths::discover(Some(store_root), lens_dir, |k| std::env::var(k).ok());
    resolve_config_strict(&paths, flag_overrides)
}

/// Execute a read-only `list`, `get`, or `explain` configuration inspection for MCP or HTTP.
pub(crate) fn inspect_config_json(
    store_root: &Path,
    lens_dir: Option<&Path>,
    flag_overrides: &[(String, String, ConfigValue)],
    action: &str,
    key: Option<&str>,
    scope_filter: Option<&str>,
) -> Result<Value, String> {
    let full = resolve_workspace_config(store_root, lens_dir, flag_overrides)?;
    match action {
        "list" => {
            let report = if let Some(raw_scope) = scope_filter {
                let parsed = ConfigScope::parse(raw_scope)?;
                full.filtered_by_scope(parsed)
            } else {
                full
            };
            let mut val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("ok".to_string(), json!(true));
            }
            Ok(val)
        }
        "get" => {
            let key = key.ok_or_else(|| "ket_config action 'get' requires 'key'".to_string())?;
            let setting = full.get(key).ok_or_else(|| unknown_key_diagnostic(key))?;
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
            Ok(json!({
                "ok": true,
                "setting": setting,
            }))
        }
        "explain" => {
            if let Some(key) = key {
                let setting = full.get(key).ok_or_else(|| unknown_key_diagnostic(key))?;
                Ok(json!({
                    "ok": true,
                    "setting": setting,
                }))
            } else {
                let mut val = serde_json::to_value(&full).map_err(|e| e.to_string())?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("ok".to_string(), json!(true));
                }
                Ok(val)
            }
        }
        other => Err(format!(
            "Invalid config inspection action '{other}'. Expected one of: list, get, explain."
        )),
    }
}

/// Apply effective sandbox resource caps and restrictions from `report` onto `policy`.
pub fn apply_sandbox_config(
    policy: SandboxPolicy,
    report: &EffectiveConfigReport,
) -> SandboxPolicy {
    let mut policy = EffectiveSandboxCaps::from_report(report).apply_to_policy(policy);
    if let Some(allow_unsandboxed) = report
        .value("sandbox.allowUnsandboxed")
        .and_then(ConfigValue::as_bool)
    {
        policy = policy.with_unsafe_allow_unsandboxed(allow_unsandboxed);
    }
    policy
}

/// Derive effective [`WorkspaceCacheBudgets`] honoring both `report` ceilings and per-cache env vars.
pub(crate) fn cache_budgets_from_report(report: &EffectiveConfigReport) -> WorkspaceCacheBudgets {
    let mut budgets = WorkspaceCacheBudgets::from_env();
    if let Some(setting) = report.get("cache.totalBudgetBytes") {
        if setting.effective_scope != ConfigScope::Default {
            if let Some(total) = setting
                .effective_value
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
            {
                let mut scaled = WorkspaceCacheBudgets::from_total_memory_bytes(total);
                scaled.verification_cache_bytes = budgets.verification_cache_bytes;
                budgets = scaled;
            }
        }
    }
    if let Some(setting) = report.get("cache.verificationBytes") {
        if setting.effective_scope != ConfigScope::Default {
            if let Some(ver) = setting.effective_value.as_u64() {
                budgets.verification_cache_bytes = ver;
            }
        }
    }
    budgets
}

/// Derive a managed [`crate::WorkspaceLifecyclePolicy`] from a strictly validated config report.
pub fn lifecycle_policy_from_report(
    report: &EffectiveConfigReport,
    foreground: bool,
) -> Result<crate::WorkspaceLifecyclePolicy, String> {
    if foreground {
        return Ok(crate::WorkspaceLifecyclePolicy::foreground_default());
    }
    let mut policy = crate::WorkspaceLifecyclePolicy::from_env_managed()?;
    if let Some(secs) = report
        .value("daemon.idleTimeoutSecs")
        .and_then(ConfigValue::as_u64)
    {
        policy.idle_exit_after = Duration::from_secs(secs);
    }
    if let Some(secs) = report
        .value("daemon.workspaceUnloadSecs")
        .and_then(ConfigValue::as_u64)
    {
        policy.idle_unload_after = Duration::from_secs(secs);
    }
    if let Some(secs) = report
        .value("daemon.pressureIdleSecs")
        .and_then(ConfigValue::as_u64)
    {
        policy.pressure_unload_after = Duration::from_secs(secs);
    }
    if let Some(util) = report
        .value("daemon.pressureUtilization")
        .and_then(ConfigValue::as_f64)
    {
        policy.pressure_utilization_threshold = util;
    }
    if let Some(val) = report.value("daemon.pressureLiveBytes") {
        policy.pressure_live_bytes_threshold = val.as_u64();
    }
    Ok(policy)
}
