//! Concrete local `.ket/` repository runtime backed by [`KetWorkspaceServer`] in
//! strict hosted mode (zero caller private signing keys).

use crate::error::HostError;
use crate::host::{HostedRuntime, LeasedStore, WorkspaceHost};
use crate::identity::{
    probe_local_store_fingerprint, CanonicalStoreId, DiscoveryResolution, DiscoveryTrigger,
    StoreFingerprint,
};
use crate::lease::LeaseKind;
use crate::scope::{
    ScopedKeySet, ScopedPolicySet, ScopedStoreState, DEFAULT_SCOPED_CACHE_BUDGET_BYTES,
    DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY,
};
use ket_core::{WorkspaceCacheBudgets, WorkspaceCacheMode, WorkspaceCachePool, WorkspaceMemoryReport};
use ket_workspace::workspace::WorkspaceOpenSpec;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Optional hook allowing tests or service wrappers to customize how a local
/// [`KetWorkspaceServer`] is opened during single-flight activation.
pub type LocalOpenHook = Arc<
    dyn Fn(&Path, &LocalOpenOptions) -> Result<KetWorkspaceServer, HostError> + Send + Sync,
>;

/// Activation options for [`LocalWorkspaceRuntime`].
#[derive(Clone)]
pub struct LocalOpenOptions {
    /// MCP tool profile enforced for this workspace.
    pub profile: McpProfile,
    /// When `true`, open strictly read-only for review without starting workers.
    pub read_only_review: bool,
    /// Optional trust-anchor `KET_HOME` override (public keys/trust roots only).
    pub key_home_override: Option<PathBuf>,
    /// Optional `#349` cache budget overrides applied immediately on open.
    pub cache_budgets: Option<WorkspaceCacheBudgets>,
    /// Optional `#381` cache sharing mode override (`adaptive` vs `static`) applied on open.
    pub cache_mode: Option<WorkspaceCacheMode>,
    /// Explicit unsafe witness flag (defaults to `false`; sandboxed).
    pub unsafe_unsandboxed_witnesses: bool,
    /// Per-repository scoped cache budget in bytes.
    pub scoped_cache_budget_bytes: usize,
    /// Per-repository scoped event ring buffer capacity.
    pub scoped_event_capacity: usize,
    /// Optional custom opener hook for fault injection and concurrency testing.
    pub open_hook: Option<LocalOpenHook>,
}

impl fmt::Debug for LocalOpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalOpenOptions")
            .field("profile", &self.profile)
            .field("read_only_review", &self.read_only_review)
            .field("key_home_override", &self.key_home_override)
            .field("cache_budgets", &self.cache_budgets)
            .field("cache_mode", &self.cache_mode)
            .field(
                "unsafe_unsandboxed_witnesses",
                &self.unsafe_unsandboxed_witnesses,
            )
            .field("scoped_cache_budget_bytes", &self.scoped_cache_budget_bytes)
            .field("scoped_event_capacity", &self.scoped_event_capacity)
            .field("has_open_hook", &self.open_hook.is_some())
            .finish()
    }
}

impl Default for LocalOpenOptions {
    fn default() -> Self {
        Self {
            profile: McpProfile::Agent,
            read_only_review: false,
            key_home_override: None,
            cache_budgets: None,
            cache_mode: None,
            unsafe_unsandboxed_witnesses: false,
            scoped_cache_budget_bytes: DEFAULT_SCOPED_CACHE_BUDGET_BYTES,
            scoped_event_capacity: DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY,
            open_hook: None,
        }
    }
}

impl LocalOpenOptions {
    /// Default options for read-only review activation without starting background workers.
    pub fn review_default() -> Self {
        Self {
            read_only_review: true,
            ..Self::default()
        }
    }

    /// Attach a custom opener hook (for testing single-flight concurrency or failures).
    pub fn with_open_hook(mut self, hook: LocalOpenHook) -> Self {
        self.open_hook = Some(hook);
        self
    }

    /// Apply explicit `#349` cache budgets on open.
    pub const fn with_cache_budgets(mut self, budgets: WorkspaceCacheBudgets) -> Self {
        self.cache_budgets = Some(budgets);
        self
    }

    /// Apply explicit `#381` cache sharing mode (`adaptive` vs `static`) on open.
    pub const fn with_cache_mode(mut self, mode: WorkspaceCacheMode) -> Self {
        self.cache_mode = Some(mode);
        self
    }

    /// Set the MCP profile applied when opening this workspace.
    pub const fn with_profile(mut self, profile: McpProfile) -> Self {
        self.profile = profile;
        self
    }
}

/// Hosted local repository runtime wrapping [`KetWorkspaceServer`] in hosted mode
/// (strictly zero caller signing keys).
pub struct LocalWorkspaceRuntime {
    workspace: Mutex<KetWorkspaceServer>,
    cache_pool: Arc<WorkspaceCachePool>,
    store_key: String,
    store_root: PathBuf,
    source_dir: PathBuf,
    workspace_id: String,
    initial_fingerprint: StoreFingerprint,
    open_spec: WorkspaceOpenSpec,
}

impl fmt::Debug for LocalWorkspaceRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalWorkspaceRuntime")
            .field("store_root", &self.store_root)
            .field("workspace_id", &self.workspace_id)
            .finish_non_exhaustive()
    }
}

impl LocalWorkspaceRuntime {
    /// Canonical `.ket/` store root directory.
    pub fn store_root(&self) -> &Path {
        &self.store_root
    }

    /// Per-workspace isolated [`WorkspaceCachePool`] owned by this runtime.
    pub fn cache_pool(&self) -> Arc<WorkspaceCachePool> {
        Arc::clone(&self.cache_pool)
    }

    /// Source directory associated with this workspace.
    pub fn source_dir(&self) -> &Path {
        &self.source_dir
    }

    /// Deterministic genesis workspace identifier (`ket-ws-v1:<merkle_root>`).
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Captured lightweight [`WorkspaceOpenSpec`] used to preserve runtime configuration.
    pub const fn open_spec(&self) -> &WorkspaceOpenSpec {
        &self.open_spec
    }

    /// Execute an operation against the hosted [`KetWorkspaceServer`] with automatic
    /// poisoned-mutex recovery from disk.
    pub fn with_workspace<T>(
        &self,
        op: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut guard = match self.workspace.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.invalidate_disk_revision();
                self.workspace.clear_poison();
                let _lock = guard.lock_current()?;
                guard.enter_hosted_mode();
                guard
            }
        };
        op(&mut guard)
    }

    /// Return `true` if any private signing key material is held in memory (always `false`
    /// under hosted mode invariants).
    pub fn has_caller_signing_keys(&self) -> bool {
        self.workspace
            .lock()
            .is_ok_and(|ws| ws.has_caller_signing_keys())
    }

    /// Refresh the repository's isolated [`ScopedStoreState`] from the live workspace's
    /// current public keys, trust anchors, revocations, and capability policies.
    pub fn refresh_scope(&self, scope: &ScopedStoreState) {
        let Ok(ws) = self.workspace.lock() else {
            return;
        };
        sync_scope_from_workspace(scope, &ws);
    }
}

fn sync_scope_from_workspace(scope: &ScopedStoreState, ws: &KetWorkspaceServer) {
    let mut keys = ScopedKeySet::new(scope.store_id());
    for (actor_id, keypair) in &ws.keys.keys {
        keys.insert_public_key(actor_id.clone(), keypair.public_key_b64.clone());
    }
    for ca_id in ws.trusted_cas.keys() {
        keys.trusted_ca_ids.insert(ca_id.clone());
    }
    for cert_id in &ws.revoked_cert_ids {
        keys.revoked_cert_ids.insert(cert_id.clone());
    }
    scope.replace_keys(keys);

    let mut policies = ScopedPolicySet::new(scope.store_id());
    for (actor_id, policy) in &ws.policies {
        policies
            .actor_policies
            .insert(actor_id.clone(), policy.clone());
    }
    policies.policy_fingerprint = format!(
        "actors={}:policies={}:revoked={}",
        ws.keys.keys.len(),
        ws.policies.len(),
        ws.revoked_cert_ids.len()
    );
    scope.replace_policies(policies);
}

fn count_active_upload_leases(store_root: &Path, now_unix: u64) -> usize {
    ket_workspace::gc::list_upload_leases(store_root)
        .unwrap_or_default()
        .into_iter()
        .filter(|lease| lease.expires_at_unix > now_unix)
        .count()
}

impl HostedRuntime for LocalWorkspaceRuntime {
    type OpenContext = LocalOpenOptions;

    fn open(store_id: &CanonicalStoreId, ctx: &Self::OpenContext) -> Result<Self, HostError> {
        let Some(store_root) = store_id.local_root() else {
            return Err(HostError::InvalidStoreIdentity(format!(
                "LocalWorkspaceRuntime requires a local CanonicalStoreId, got {store_id}"
            )));
        };
        let initial_fingerprint = probe_local_store_fingerprint(store_root);
        if !initial_fingerprint.is_available() {
            return Err(HostError::StoreUnavailable {
                target: store_root.display().to_string(),
                reason: "store directory or .ket/ metadata is missing (moved, deleted, or disconnected volume)".to_owned(),
            });
        }

        let mut ws = if let Some(ref hook) = ctx.open_hook {
            hook(store_root, ctx)?
        } else if ctx.read_only_review {
            KetWorkspaceServer::open_hosted_for_review(store_root, None, ctx.profile).map_err(
                |message| HostError::ActivationFailed {
                    store_key: store_id.as_key(),
                    message,
                },
            )?
        } else {
            KetWorkspaceServer::open_hosted_with_key_home(
                store_root,
                None,
                ctx.profile,
                ctx.key_home_override.clone(),
            )
            .map_err(|message| HostError::ActivationFailed {
                store_key: store_id.as_key(),
                message,
            })?
        };

        ws.enter_hosted_mode();
        if let Some(budgets) = ctx.cache_budgets {
            ws.set_cache_budgets(budgets);
        }
        if let Some(mode) = ctx.cache_mode {
            ws.set_cache_mode(mode);
        }
        ws.unsafe_unsandboxed_witnesses = ctx.unsafe_unsandboxed_witnesses;
        if ws.has_caller_signing_keys() {
            return Err(HostError::ActivationFailed {
                store_key: store_id.as_key(),
                message: "hosted workspace unexpectedly retained private caller signing keys"
                    .to_owned(),
            });
        }

        let workspace_id = ws.workspace_id();
        let source_dir = ws.source_dir.clone();
        let open_spec = ws.capture_open_spec();
        let mut fingerprint = initial_fingerprint;
        if fingerprint.workspace_id.is_none() {
            fingerprint.workspace_id = Some(workspace_id.clone());
        }

        let cache_pool = ws.cache_pool();
        Ok(Self {
            workspace: Mutex::new(ws),
            cache_pool,
            store_key: store_id.as_key(),
            store_root: store_root.to_path_buf(),
            source_dir,
            workspace_id,
            initial_fingerprint: fingerprint,
            open_spec,
        })
    }

    fn populate_scope(&self, scope: &ScopedStoreState) {
        self.refresh_scope(scope);
    }

    fn workspace_id(&self) -> Option<String> {
        Some(self.workspace_id.clone())
    }

    fn protection_reasons(&self, _now_monotonic: Duration, now_unix: u64) -> Vec<String> {
        let mut reasons = Vec::new();
        if let Ok(ws) = self.workspace.try_lock() {
            for reason in ws.pending_persistence_reasons() {
                reasons.push(reason.to_owned());
            }
        } else {
            reasons.push("workspace_locked".to_owned());
        }
        if !ket_workspace::advisory::cached_at(&self.store_root, now_unix).is_empty() {
            reasons.push("active_advisory_leases".to_owned());
        }
        if count_active_upload_leases(&self.store_root, now_unix) > 0 {
            reasons.push("active_upload_leases".to_owned());
        }
        if ket_workspace::active_dependency_environment_lease_count(&self.store_root, now_unix) > 0 {
            reasons.push("active_dependency_leases".to_owned());
        }
        reasons
    }

    fn memory_report(&self) -> Option<WorkspaceMemoryReport> {
        self.workspace
            .try_lock()
            .ok()
            .map(|ws| ws.memory_attribution())
    }

    fn scoped_cache_budget_bytes(ctx: &Self::OpenContext) -> usize {
        ctx.scoped_cache_budget_bytes
    }

    fn scoped_event_capacity(ctx: &Self::OpenContext) -> usize {
        ctx.scoped_event_capacity
    }

    fn prepare_unload(&self) -> usize {
        self.workspace.try_lock().map_or_else(
            |_| ket_workspace::worker_pool::retire_store_workers(&self.store_key),
            |ws| ws.release_store_idle_resources(&self.store_key),
        )
    }

    fn retire_pressure_workers(target_count: usize) -> usize {
        ket_workspace::worker_pool::retire_pressure_idle_workers(target_count)
    }

    fn worker_pool_bytes() -> u64 {
        ket_workspace::worker_pool::worker_pool_telemetry().estimated_worker_bytes
    }

    fn retire_standalone_idle_workers() -> usize {
        ket_workspace::worker_pool::retire_store_workers("standalone")
    }

    fn apply_aggregate_cache_cap(&self, cap_bytes: Option<usize>) -> u64 {
        self.cache_pool.set_external_cap_bytes(cap_bytes)
    }

    fn reclaim_evictable_cache_bytes(&self, target_bytes: usize) -> u64 {
        self.cache_pool.reclaim_bytes(target_bytes)
    }

    fn non_evictable_baseline_bytes(&self) -> u64 {
        self.attributed_live_bytes()
            .saturating_sub(self.cache_pool.summary().total_resident_bytes)
    }

    fn revoke_actor_runtime(&self, actor_id: &str) -> usize {
        let warm_cleared = self
            .workspace
            .try_lock()
            .map_or(0, |ws| ws.release_actor_warm_verifiers(actor_id));
        let workers_retired =
            ket_workspace::worker_pool::retire_actor_workers(&self.store_key, actor_id);
        warm_cleared.saturating_add(workers_retired)
    }

    fn validate_store_available(&self, store_id: &CanonicalStoreId) -> Result<(), HostError> {
        let observed = probe_local_store_fingerprint(&self.store_root);
        if !observed.is_available() {
            return Err(HostError::StoreUnavailable {
                target: self.store_root.display().to_string(),
                reason: "backing .ket/ store became unavailable (moved, deleted, or disconnected volume)".to_owned(),
            });
        }
        if self.initial_fingerprint.indicates_replacement(&observed) {
            return Err(HostError::IdentityReplaced {
                store_key: store_id.as_key(),
                expected_workspace_id: self.initial_fingerprint.workspace_id.clone(),
                observed_workspace_id: observed.workspace_id,
            });
        }
        Ok(())
    }
}

/// Ergonomic alias for a local multi-repository host backed by [`LocalWorkspaceRuntime`].
pub type LocalWorkspaceHost = WorkspaceHost<LocalWorkspaceRuntime>;

/// Ergonomic helper opening any local path/alias/lens through a [`LocalWorkspaceHost`]
/// with [`DiscoveryTrigger::FirstAccess`].
pub fn access_local_workspace(
    host: &LocalWorkspaceHost,
    path: &Path,
    options: &LocalOpenOptions,
    lease_kind: LeaseKind,
    owner_tag: impl Into<String>,
) -> Result<(DiscoveryResolution, LeasedStore<LocalWorkspaceRuntime>), HostError> {
    host.open_local_with_lease(
        path,
        DiscoveryTrigger::FirstAccess,
        options,
        lease_kind,
        owner_tag,
    )
}
