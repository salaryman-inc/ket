//! Managed workspace residency lifecycle re-exported from [`ket_workspace_host::lifecycle`]
//! alongside the daemon-specific [`WorkspaceWakeHook`].

use crate::workspace::{KetWorkspaceServer, McpProfile};
use std::path::Path;
use std::sync::Arc;

pub use ket_workspace_host::lifecycle::{
    LifecycleClock, LifecycleEvaluation, ManualClock, MemoryPressureSignal, SystemClock,
    WorkspaceLifecyclePolicy, WorkspaceLifecycleReport, WorkspaceResidencyState,
    DEFAULT_MANAGED_IDLE_EXIT_SECS, DEFAULT_MANAGED_PRESSURE_IDLE_SECS,
    DEFAULT_MANAGED_WORKSPACE_UNLOAD_SECS, DEFAULT_MAX_UNLOAD_BACKOFF_SECS,
    DEFAULT_MCP_SESSION_GRACE_SECS, DEFAULT_MIN_RESIDENCY_SECS,
    DEFAULT_PRESSURE_UTILIZATION_THRESHOLD, DEFAULT_THRASH_WINDOW_SECS,
};

/// Optional test hook overriding how a dormant workspace is reopened on wake.
pub type WorkspaceWakeHook =
    Arc<dyn Fn(&Path, &Path, McpProfile) -> Result<KetWorkspaceServer, String> + Send + Sync>;
