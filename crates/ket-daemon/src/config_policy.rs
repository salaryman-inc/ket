use ket_core::{ConfigValue, EffectiveConfigReport};
use std::time::Duration;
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
