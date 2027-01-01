//! Hosted multi-tenant adapter connecting [`TenantManager`] to
//! [`ket_workspace_host::WorkspaceHost`] without coupling `ket-server` to local
//! filesystem `.ket/` stores, local daemons, or local sandboxed execution.

use crate::storage::RepoRecord;
use crate::tenant::{hosted_workspace_id, TenantManager};
use ket_crypto::CapabilityPolicy;
use ket_workspace_host::{
    CanonicalStoreId, DiscoveryTrigger, DisposableRegistry, HostError, HostEvictionPolicy,
    HostTelemetryReport, HostedRuntime, LeaseKind, LeasedStore, LifecycleClock, ScopedKeySet,
    ScopedPolicySet, ScopedStoreState, SweepReport, SystemClock, WorkspaceHost,
};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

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
        let mut keys = ScopedKeySet::new(scope.store_id());
        for (actor_id, pubkey) in &self.initial_repo.enrolled_keys {
            keys.insert_public_key(actor_id.clone(), pubkey.clone());
        }
        scope.replace_keys(keys);

        let mut policies = ScopedPolicySet::new(scope.store_id());
        policies.default_policy = Some(self.default_policy.clone());
        for (actor_id, policy) in &self.initial_repo.enrolled_policies {
            policies
                .actor_policies
                .insert(actor_id.clone(), policy.clone());
        }
        policies.policy_fingerprint = format!(
            "hosted:{}/{}:v={}:enrolled={}",
            self.org,
            self.repo,
            self.initial_repo.version,
            self.initial_repo.enrolled_keys.len()
        );
        scope.replace_policies(policies);
    }

    fn workspace_id(&self) -> Option<String> {
        Some(self.workspace_id.clone())
    }

    fn protection_reasons(&self, _now_monotonic: Duration, now_unix: u64) -> Vec<String> {
        let mut reasons = Vec::new();
        if self
            .tenants
            .repo_active_subscriber_count(&self.org, &self.repo)
            > 0
        {
            reasons.push("active_sse_subscribers".to_owned());
        }
        let ns = format!("{}/{}", self.org, self.repo);
        let auto_leases = self.tenants.snapshot_auto_upload_leases(&ns);
        if auto_leases.values().any(|&exp| exp > now_unix) {
            reasons.push("active_auto_upload_leases".to_owned());
        }
        if let Ok(Some(record)) = self.tenants.metadata.get_repo(&self.org, &self.repo) {
            if record
                .advisory_leases
                .values()
                .any(|lease| lease.expires_at > now_unix)
            {
                reasons.push("active_advisory_leases".to_owned());
            }
            if record
                .gc_state
                .upload_leases
                .values()
                .any(|lease| lease.expires_at_unix > now_unix)
            {
                reasons.push("active_upload_leases".to_owned());
            }
        }
        reasons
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

    /// Safely unload `<org>/<repo>` and reclaim its cached tip state when unprotected.
    pub fn try_unload_repo(&self, org: &str, repo: &str) -> Result<usize, HostError> {
        let store_id = CanonicalStoreId::hosted(org, repo)?;
        self.host.try_unload(&store_id)
    }

    /// Sweep idle and over-budget hosted repositories while protecting active leases.
    pub fn sweep_idle(&self) -> SweepReport {
        self.host.sweep_idle()
    }

    /// Return structural telemetry across all hosted repositories without waking cold ones.
    pub fn telemetry_report(&self) -> HostTelemetryReport {
        self.host.telemetry_report()
    }

    /// Borrow the underlying [`WorkspaceHost`].
    pub const fn host(&self) -> &WorkspaceHost<HostedTenantRuntime> {
        &self.host
    }
}
