//! Hosted multi-tenant adapter connecting [`TenantManager`] to
//! [`ket_workspace_host::WorkspaceHost`] without coupling `ket-server` to local
//! filesystem `.ket/` stores, local daemons, or local sandboxed execution.

use crate::storage::RepoRecord;
use crate::tenant::{hosted_workspace_id, TenantManager};
use ket_core::{
    parse_byte_size_str, BaselineMemoryBreakdown, CacheMetricsSnapshot, WorkspaceCacheBudgets,
    WorkspaceMemoryReport,
};
use ket_crypto::CapabilityPolicy;
use ket_workspace_host::{
    CanonicalStoreId, DiscoveryTrigger, DisposableRegistry, HostError, HostEvictionPolicy,
    HostTelemetryReport, HostedRuntime, LeaseKind, LeasedStore, LifecycleClock,
    RevocationCleanupReport, ScopedKeySet, ScopedPolicySet, ScopedStoreState, SweepReport,
    SystemClock, WorkspaceHost, WorkspaceLifecyclePolicy,
};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::time::Duration;

/// Default periodic interval (seconds) for hosted idle workspace residency sweeps.
pub const DEFAULT_HOSTED_SWEEP_INTERVAL_SECS: u64 = 5;

/// Aggregate, source-free, tenant-redacted telemetry snapshot for the hosted workspace host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedWorkspaceMetricsSnapshot {
    pub registered_repos: usize,
    pub resident_repos: usize,
    pub cold_repos: usize,
    pub active_leases: usize,
    pub attributed_live_bytes: u64,
    pub scoped_cache_bytes: u64,
    pub leased_resident_bytes: u64,
    pub evictable_resident_bytes: u64,
    pub opens_total: u64,
    pub unloads_total: u64,
    pub failed_opens_total: u64,
}

impl HostedWorkspaceMetricsSnapshot {
    /// Build an aggregate hosted workspace snapshot from a [`HostTelemetryReport`]
    /// without exposing tenant, repository, or actor identifiers.
    pub fn from_report(report: &HostTelemetryReport) -> Self {
        let mut opens_total = 0u64;
        let mut unloads_total = 0u64;
        let mut failed_opens_total = 0u64;
        for slot in &report.slots {
            opens_total = opens_total.saturating_add(slot.open_count);
            unloads_total = unloads_total.saturating_add(slot.unload_count);
            failed_opens_total = failed_opens_total.saturating_add(slot.failed_open_count);
        }
        Self {
            registered_repos: report.registered_count,
            resident_repos: report.resident_count,
            cold_repos: report.cold_count,
            active_leases: report.total_active_leases,
            attributed_live_bytes: report.total_attributed_live_bytes,
            scoped_cache_bytes: report.total_scoped_cache_bytes,
            leased_resident_bytes: report.total_leased_resident_bytes,
            evictable_resident_bytes: report.total_evictable_resident_bytes,
            opens_total,
            unloads_total,
            failed_opens_total,
        }
    }

    /// Render aggregate hosted workspace metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_registered_repos Total repositories registered with the hosted workspace host."
        );
        let _ = writeln!(out, "# TYPE ket_server_workspace_host_registered_repos gauge");
        let _ = writeln!(
            out,
            "ket_server_workspace_host_registered_repos {}",
            self.registered_repos
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_resident_repos Currently resident hosted repositories."
        );
        let _ = writeln!(out, "# TYPE ket_server_workspace_host_resident_repos gauge");
        let _ = writeln!(
            out,
            "ket_server_workspace_host_resident_repos {}",
            self.resident_repos
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_cold_repos Registered hosted repositories currently cold or dormant."
        );
        let _ = writeln!(out, "# TYPE ket_server_workspace_host_cold_repos gauge");
        let _ = writeln!(
            out,
            "ket_server_workspace_host_cold_repos {}",
            self.cold_repos
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_active_leases Active RAII operation leases across hosted repositories."
        );
        let _ = writeln!(out, "# TYPE ket_server_workspace_host_active_leases gauge");
        let _ = writeln!(
            out,
            "ket_server_workspace_host_active_leases {}",
            self.active_leases
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_attributed_live_bytes Attributed live memory bytes across resident hosted repositories."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_server_workspace_host_attributed_live_bytes gauge"
        );
        let _ = writeln!(
            out,
            "ket_server_workspace_host_attributed_live_bytes {}",
            self.attributed_live_bytes
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_scoped_cache_bytes Scoped per-repository cache bytes across resident hosted repositories."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_server_workspace_host_scoped_cache_bytes gauge"
        );
        let _ = writeln!(
            out,
            "ket_server_workspace_host_scoped_cache_bytes {}",
            self.scoped_cache_bytes
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_leased_resident_bytes Resident hosted bytes currently protected by active leases or streams."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_server_workspace_host_leased_resident_bytes gauge"
        );
        let _ = writeln!(
            out,
            "ket_server_workspace_host_leased_resident_bytes {}",
            self.leased_resident_bytes
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_evictable_resident_bytes Resident hosted bytes currently eligible for idle or capacity eviction."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_server_workspace_host_evictable_resident_bytes gauge"
        );
        let _ = writeln!(
            out,
            "ket_server_workspace_host_evictable_resident_bytes {}",
            self.evictable_resident_bytes
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_opens_total Total hosted repository activations."
        );
        let _ = writeln!(out, "# TYPE ket_server_workspace_host_opens_total counter");
        let _ = writeln!(
            out,
            "ket_server_workspace_host_opens_total {}",
            self.opens_total
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_unloads_total Total hosted repository unloads."
        );
        let _ = writeln!(out, "# TYPE ket_server_workspace_host_unloads_total counter");
        let _ = writeln!(
            out,
            "ket_server_workspace_host_unloads_total {}",
            self.unloads_total
        );
        let _ = writeln!(
            out,
            "# HELP ket_server_workspace_host_failed_opens_total Total failed hosted repository activations."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_server_workspace_host_failed_opens_total counter"
        );
        let _ = writeln!(
            out,
            "ket_server_workspace_host_failed_opens_total {}",
            self.failed_opens_total
        );
        out
    }
}

fn populate_hosted_scope_from_records(
    scope: &ScopedStoreState,
    org: &str,
    repo: &str,
    default_policy: &CapabilityPolicy,
    repo_record: &RepoRecord,
) {
    let mut keys = ScopedKeySet::new(scope.store_id());
    for (actor_id, pubkey) in &repo_record.enrolled_keys {
        keys.insert_public_key(actor_id.clone(), pubkey.clone());
    }
    scope.replace_keys(keys);

    let mut policies = ScopedPolicySet::new(scope.store_id());
    policies.default_policy = Some(default_policy.clone());
    for (actor_id, policy) in &repo_record.enrolled_policies {
        policies
            .actor_policies
            .insert(actor_id.clone(), policy.clone());
    }
    policies.policy_fingerprint = format!(
        "hosted:{org}/{repo}:v={}:enrolled={}",
        repo_record.version,
        repo_record.enrolled_keys.len()
    );
    scope.replace_policies(policies);
}

/// Activation context passed to [`HostedTenantRuntime`] when opening a hosted `<org>/<repo>`.
#[derive(Clone)]
pub struct HostedTenantOpenContext {
    pub tenants: Arc<TenantManager>,
    pub scoped_cache_budget_bytes: usize,
    pub scoped_event_capacity: usize,
}

impl fmt::Debug for HostedTenantOpenContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedTenantOpenContext")
            .field("scoped_cache_budget_bytes", &self.scoped_cache_budget_bytes)
            .field("scoped_event_capacity", &self.scoped_event_capacity)
            .finish_non_exhaustive()
    }
}

impl HostedTenantOpenContext {
    /// Construct a hosted activation context bound to `tenants`.
    pub const fn new(tenants: Arc<TenantManager>) -> Self {
        Self {
            tenants,
            scoped_cache_budget_bytes: ket_workspace_host::DEFAULT_SCOPED_CACHE_BUDGET_BYTES,
            scoped_event_capacity: ket_workspace_host::DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY,
        }
    }
}

/// Hosted multi-tenant runtime managed inside [`ket_workspace_host::WorkspaceHost`].
///
/// Retains strictly tenant-scoped public keys, merged org/repo policies, active SSE/lease
/// protection checks, and zero local filesystem dependencies or private caller keys.
pub struct HostedTenantRuntime {
    org: String,
    repo: String,
    workspace_id: String,
    tenants: Arc<TenantManager>,
    default_policy: CapabilityPolicy,
    initial_repo: RepoRecord,
}

impl fmt::Debug for HostedTenantRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedTenantRuntime")
            .field("org", &self.org)
            .field("repo", &self.repo)
            .field("workspace_id", &self.workspace_id)
            .finish_non_exhaustive()
    }
}

impl HostedTenantRuntime {
    /// Organization identifier for this hosted repository.
    pub fn org(&self) -> &str {
        &self.org
    }

    /// Repository name for this hosted repository.
    pub fn repo(&self) -> &str {
        &self.repo
    }

    /// Canonical hosted workspace identifier (`ket-tenant-v1:<org>/<repo>`).
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Effective org-inherited + repo-overridden baseline [`CapabilityPolicy`].
    pub const fn default_policy(&self) -> &CapabilityPolicy {
        &self.default_policy
    }

    /// Borrow the underlying [`TenantManager`].
    pub const fn tenants(&self) -> &Arc<TenantManager> {
        &self.tenants
    }

    /// Fetch the latest durable [`RepoRecord`] from [`crate::MetadataStore`].
    pub fn current_repo_record(&self) -> Result<Option<RepoRecord>, HostError> {
        self.tenants
            .metadata
            .get_repo(&self.org, &self.repo)
            .map_err(|err| HostError::Internal(err.to_string()))
    }
}

impl HostedRuntime for HostedTenantRuntime {
    type OpenContext = HostedTenantOpenContext;

    fn open(store_id: &CanonicalStoreId, ctx: &Self::OpenContext) -> Result<Self, HostError> {
        let Some((org, repo)) = store_id.hosted_coords() else {
            return Err(HostError::InvalidStoreIdentity(format!(
                "HostedTenantRuntime requires a hosted CanonicalStoreId, got {store_id}"
            )));
        };
        let org_record = ctx
            .tenants
            .metadata
            .get_org(org)
            .map_err(|err| HostError::ActivationFailed {
                store_key: store_id.as_key(),
                message: err.to_string(),
            })?
            .ok_or_else(|| HostError::StoreUnavailable {
                target: store_id.as_key(),
                reason: format!("organization '{org}' does not exist"),
            })?;
        let repo_record = ctx
            .tenants
            .metadata
            .get_repo(org, repo)
            .map_err(|err| HostError::ActivationFailed {
                store_key: store_id.as_key(),
                message: err.to_string(),
            })?
            .ok_or_else(|| HostError::StoreUnavailable {
                target: store_id.as_key(),
                reason: format!("repository '{org}/{repo}' does not exist"),
            })?;
        let (default_policy, _) = org_record
            .policy
            .merge_repo_override(repo, &repo_record.repo_override)
            .map_err(|message| HostError::ActivationFailed {
                store_key: store_id.as_key(),
                message,
            })?;
        Ok(Self {
            org: org.to_owned(),
            repo: repo.to_owned(),
            workspace_id: hosted_workspace_id(org, repo),
            tenants: Arc::clone(&ctx.tenants),
            default_policy,
            initial_repo: repo_record,
        })
    }

    fn populate_scope(&self, scope: &ScopedStoreState) {
        populate_hosted_scope_from_records(
            scope,
            &self.org,
            &self.repo,
            &self.default_policy,
            &self.initial_repo,
        );
    }

    fn workspace_id(&self) -> Option<String> {
        Some(self.workspace_id.clone())
    }

    fn protection_reasons(&self, _now_monotonic: Duration, _now_unix: u64) -> Vec<String> {
        let mut reasons = Vec::new();
        if self
            .tenants
            .repo_active_subscriber_count(&self.org, &self.repo)
            > 0
        {
            reasons.push("active_sse_subscribers".to_owned());
        }
        if self
            .tenants
            .repo_active_intake_stream_count(&self.org, &self.repo)
            > 0
        {
            reasons.push("active_intake_streams".to_owned());
        }
        reasons
    }

    fn memory_report(&self) -> Option<WorkspaceMemoryReport> {
        let live = self.tenants.tenant_tip_cache_bytes(&self.org, &self.repo) as u64;
        let budget = self.tenants.cache_budgets().tip_cache_per_tenant_bytes as u64;
        let mut snap = CacheMetricsSnapshot {
            name: "hosted_tenant_tip".to_owned(),
            budget_bytes: budget,
            baseline_budget_bytes: budget,
            resident_bytes: live,
            effective_live_bytes: live,
            entry_count: usize::from(live > 0),
            is_over_budget: budget > 0 && live > budget,
            ..CacheMetricsSnapshot::default()
        };
        snap.recompute_pressure();
        Some(WorkspaceMemoryReport::build(
            WorkspaceCacheBudgets::default(),
            BaselineMemoryBreakdown::default(),
            vec![snap],
        ))
    }

    fn attributed_live_bytes(&self) -> u64 {
        self.tenants.tenant_tip_cache_bytes(&self.org, &self.repo) as u64
    }

    fn scoped_cache_budget_bytes(ctx: &Self::OpenContext) -> usize {
        ctx.scoped_cache_budget_bytes
    }

    fn scoped_event_capacity(ctx: &Self::OpenContext) -> usize {
        ctx.scoped_event_capacity
    }

    fn prepare_unload(&self) -> usize {
        let _ = self
            .tenants
            .invalidate_tenant_tip_cache(&self.org, &self.repo);
        0
    }

    fn revoke_actor_runtime(&self, _actor_id: &str) -> usize {
        let _ = self
            .tenants
            .invalidate_tenant_tip_cache(&self.org, &self.repo);
        0
    }

    fn reclaim_evictable_cache_bytes(&self, target_bytes: usize) -> u64 {
        if target_bytes == 0 {
            return 0;
        }
        let before = self.tenants.tenant_tip_cache_bytes(&self.org, &self.repo) as u64;
        if before > 0
            && self
                .tenants
                .invalidate_tenant_tip_cache(&self.org, &self.repo)
        {
            before
        } else {
            0
        }
    }

    fn validate_store_available(&self, store_id: &CanonicalStoreId) -> Result<(), HostError> {
        match self.tenants.metadata.get_repo(&self.org, &self.repo) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(HostError::StoreUnavailable {
                target: store_id.as_key(),
                reason: format!("repository '{}/{}' was removed", self.org, self.repo),
            }),
            Err(err) => Err(HostError::Internal(err.to_string())),
        }
    }
}

/// Multi-tenant hosted workspace registry built on [`ket_workspace_host::WorkspaceHost`].
///
/// Shares canonical identity, single-flight activation, RAII lease protection, scoped
/// isolation, and eviction primitives with the local service without sharing trust models
/// or local filesystem assumptions.
#[derive(Debug)]
pub struct HostedWorkspaceRegistry {
    host: WorkspaceHost<HostedTenantRuntime>,
    open_ctx: HostedTenantOpenContext,
}

impl HostedWorkspaceRegistry {
    /// Default multi-tenant hosted eviction policy with managed idle residency release
    /// and disabled process auto-exit (`ket-server` remains running for incoming requests).
    pub const fn default_hosted_policy() -> HostEvictionPolicy {
        let mut workspace = WorkspaceLifecyclePolicy::managed_default();
        workspace.idle_exit_after = Duration::ZERO;
        HostEvictionPolicy {
            workspace,
            max_resident_workspaces: None,
            max_total_attributed_bytes: None,
            strict_resident_cap: false,
        }
    }

    /// Resolve hosted residency policy from `KET_SERVER_WORKSPACE_*` environment variables
    /// without reading local `KET_DAEMON_*` settings.
    pub fn policy_from_env() -> Result<HostEvictionPolicy, String> {
        Self::policy_from_env_with(|key| std::env::var(key).ok())
    }

    /// Resolve hosted residency policy from an injected environment lookup closure.
    pub fn policy_from_env_with(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<HostEvictionPolicy, String> {
        let mut policy = Self::default_hosted_policy();
        if let Some(raw) = get("KET_SERVER_WORKSPACE_UNLOAD_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_SERVER_WORKSPACE_UNLOAD_SECS")?;
            policy.workspace.idle_unload_after = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_SERVER_WORKSPACE_PRESSURE_IDLE_SECS") {
            let secs = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid KET_SERVER_WORKSPACE_PRESSURE_IDLE_SECS")?;
            policy.workspace.pressure_unload_after = Duration::from_secs(secs);
        }
        if let Some(raw) = get("KET_SERVER_MAX_RESIDENT_REPOS") {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "0" {
                policy.max_resident_workspaces = None;
            } else {
                let cap = trimmed
                    .parse::<usize>()
                    .map_err(|_| "Invalid KET_SERVER_MAX_RESIDENT_REPOS")?;
                policy.max_resident_workspaces = Some(cap);
            }
        }
        if let Some(raw) = get("KET_SERVER_WORKSPACE_MAX_LIVE_BYTES") {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "0" {
                policy.max_total_attributed_bytes = None;
            } else {
                let bytes = parse_byte_size_str(trimmed).ok_or_else(|| {
                    format!("Invalid KET_SERVER_WORKSPACE_MAX_LIVE_BYTES '{trimmed}'")
                })?;
                policy.max_total_attributed_bytes = Some(bytes);
            }
        }
        if let Some(raw) = get("KET_SERVER_WORKSPACE_STRICT_RESIDENT_CAP") {
            policy.strict_resident_cap = matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            );
        }
        Ok(policy)
    }

    /// Resolve the periodic idle-sweep interval from `KET_SERVER_WORKSPACE_SWEEP_INTERVAL_SECS`.
    pub fn sweep_interval_from_env() -> Duration {
        std::env::var("KET_SERVER_WORKSPACE_SWEEP_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(
                Duration::from_secs(DEFAULT_HOSTED_SWEEP_INTERVAL_SECS),
                |secs| Duration::from_secs(secs.clamp(1, 300)),
            )
    }

    /// Construct a hosted workspace registry backed by `tenants` and `policy`.
    pub fn new(tenants: Arc<TenantManager>, policy: HostEvictionPolicy) -> Self {
        Self::with_clock(tenants, policy, Arc::new(SystemClock::new()))
    }

    /// Construct a hosted workspace registry with a deterministic [`LifecycleClock`].
    pub fn with_clock(
        tenants: Arc<TenantManager>,
        policy: HostEvictionPolicy,
        clock: Arc<dyn LifecycleClock>,
    ) -> Self {
        let open_ctx = HostedTenantOpenContext::new(tenants);
        let host = WorkspaceHost::with_clock(policy, clock, DisposableRegistry::in_memory());
        Self { host, open_ctx }
    }

    /// Lazily register `<org>/<repo>` in Cold state without warming or loading tip graphs.
    pub fn register_repo(&self, org: &str, repo: &str) -> Result<CanonicalStoreId, HostError> {
        let store_id = CanonicalStoreId::hosted(org, repo)?;
        let ws_id = store_id.as_key();
        self.host
            .register_store(store_id.clone(), Some(ws_id), DiscoveryTrigger::HostedRequest)?;
        Ok(store_id)
    }

    /// Single-flight activate `<org>/<repo>` and acquire a lease protecting active hosted
    /// work (sync push, verification, proposal review, or SSE stream) from eviction.
    pub fn acquire_repo_lease(
        &self,
        org: &str,
        repo: &str,
        lease_kind: LeaseKind,
        owner_tag: impl Into<String>,
    ) -> Result<LeasedStore<HostedTenantRuntime>, HostError> {
        let store_id = CanonicalStoreId::hosted(org, repo)?;
        self.host
            .acquire_lease(&store_id, &self.open_ctx, lease_kind, owner_tag)
    }

    /// Refresh isolated scoped keys and policies for `<org>/<repo>` ONLY when already resident,
    /// without waking cold repositories.
    pub fn refresh_repo_scope(&self, org: &str, repo: &str) -> Result<bool, HostError> {
        let store_id = CanonicalStoreId::hosted(org, repo)?;
        if !self.host.is_resident(&store_id) {
            return Ok(false);
        }
        let leased = self.host.acquire_lease(
            &store_id,
            &self.open_ctx,
            LeaseKind::Custom("scope-refresh".to_owned()),
            "scope-refresh",
        )?;
        let org_record = self
            .open_ctx
            .tenants
            .metadata
            .get_org(org)
            .map_err(|err| HostError::Internal(err.to_string()))?;
        let repo_record = self
            .open_ctx
            .tenants
            .metadata
            .get_repo(org, repo)
            .map_err(|err| HostError::Internal(err.to_string()))?;
        let (Some(org_record), Some(repo_record)) = (org_record, repo_record) else {
            return Ok(false);
        };
        let (default_policy, _) = org_record
            .policy
            .merge_repo_override(repo, &repo_record.repo_override)
            .map_err(HostError::Internal)?;
        populate_hosted_scope_from_records(
            leased.scope(),
            org,
            repo,
            &default_policy,
            &repo_record,
        );
        Ok(true)
    }

    /// Refresh scoped policies for all currently resident repositories in `org`
    /// without waking cold repositories.
    pub fn refresh_org_scopes(&self, org: &str) -> usize {
        let mut refreshed = 0usize;
        for entry in self.host.list_registered() {
            if let Some((entry_org, entry_repo)) = entry.store_id.hosted_coords() {
                if entry_org == org
                    && self.host.is_resident(&entry.store_id)
                    && self.refresh_repo_scope(entry_org, entry_repo).unwrap_or(false)
                {
                    refreshed = refreshed.saturating_add(1);
                }
            }
        }
        refreshed
    }

    /// Purge cached state for a revoked actor in `<org>/<repo>` and refresh scoped keys
    /// when resident without waking cold repositories.
    pub fn revoke_repo_actor(
        &self,
        org: &str,
        repo: &str,
        actor_id: &str,
    ) -> Result<RevocationCleanupReport, HostError> {
        let store_id = CanonicalStoreId::hosted(org, repo)?;
        let report = self.host.revoke_actor(&store_id, actor_id, None);
        let _ = self.refresh_repo_scope(org, repo);
        Ok(report)
    }

    /// Safely unload `<org>/<repo>` and reclaim its cached tip state when unprotected.
    pub fn try_unload_repo(&self, org: &str, repo: &str) -> Result<usize, HostError> {
        let store_id = CanonicalStoreId::hosted(org, repo)?;
        self.host.try_unload(&store_id)
    }

    /// Sweep idle and over-budget hosted repositories while protecting active leases.
    pub fn sweep_idle(&self) -> SweepReport {
        self.host.sweep_idle()
    }

    /// Unload all resident hosted repositories cleanly on server shutdown without waking cold ones.
    pub fn shutdown(&self) -> usize {
        self.host.shutdown()
    }

    /// Return structural telemetry across all hosted repositories without waking cold ones.
    pub fn telemetry_report(&self) -> HostTelemetryReport {
        self.host.telemetry_report()
    }

    /// Return aggregate, source-free, tenant-redacted hosted workspace metrics without waking cold ones.
    pub fn aggregate_metrics(&self) -> HostedWorkspaceMetricsSnapshot {
        HostedWorkspaceMetricsSnapshot::from_report(&self.host.telemetry_report())
    }

    /// Borrow the underlying [`WorkspaceHost`].
    pub const fn host(&self) -> &WorkspaceHost<HostedTenantRuntime> {
        &self.host
    }
}
