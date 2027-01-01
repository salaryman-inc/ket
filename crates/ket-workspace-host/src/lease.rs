//! Active lease tracking and RAII eviction-protection guards for hosted repositories.

use crate::identity::CanonicalStoreId;
use crate::lifecycle::LifecycleClock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Category of ongoing work protected from workspace eviction and unload.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseKind {
    /// Active interactive or MCP/SSE read session.
    ReadSession,
    /// Active write, land, sync, commit, or GC transaction.
    WriteOperation,
    /// Active Loop-1/Loop-2 verification job or sandboxed witness execution.
    VerificationJob,
    /// Active live event or resource subscription stream.
    Subscription,
    /// Active chunk or object upload lease.
    UploadLease,
    /// Caller-defined custom protected activity.
    Custom(String),
}

impl LeaseKind {
    /// Canonical structural reason label reported when eviction is blocked.
    pub fn blocked_reason(&self) -> String {
        match self {
            Self::ReadSession => "active_read_sessions".to_owned(),
            Self::WriteOperation => "active_writes".to_owned(),
            Self::VerificationJob => "active_verification_jobs".to_owned(),
            Self::Subscription => "active_subscriptions".to_owned(),
            Self::UploadLease => "active_upload_leases".to_owned(),
            Self::Custom(name) => format!("active_lease:{name}"),
        }
    }
}

/// Structural, source-free summary of currently active leases on a single repository slot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseSummary {
    pub read_sessions: usize,
    pub writes: usize,
    pub verification_jobs: usize,
    pub subscriptions: usize,
    pub upload_leases: usize,
    pub custom_leases: usize,
    pub total: usize,
}

impl LeaseSummary {
    /// Return `true` when at least one active lease protects the repository from eviction.
    pub const fn is_protected(&self) -> bool {
        self.total > 0
    }
}

#[derive(Debug, Clone)]
struct ActiveLeaseRecord {
    kind: LeaseKind,
    _owner_tag: String,
    _acquired_at: Duration,
}

#[derive(Debug)]
struct LeaseTrackerInner {
    next_id: u64,
    active: BTreeMap<u64, ActiveLeaseRecord>,
    last_activity: Duration,
}

/// Callback invoked whenever a lease releases (used to wake event-driven idle timers
/// and aggregate schedulers waiting on leased memory).
pub(crate) type LeaseReleaseHook = Arc<dyn Fn() + Send + Sync>;

/// Per-store active lease tracker serialized alongside slot residency transitions.
pub(crate) struct LeaseTracker {
    clock: Arc<dyn LifecycleClock>,
    inner: Mutex<LeaseTrackerInner>,
    on_release: Option<LeaseReleaseHook>,
}

impl std::fmt::Debug for LeaseTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseTracker")
            .field("active_count", &self.active_count())
            .finish()
    }
}

impl LeaseTracker {
    pub(crate) fn new(
        clock: Arc<dyn LifecycleClock>,
        on_release: Option<LeaseReleaseHook>,
    ) -> Self {
        let now = clock.now_monotonic();
        Self {
            clock,
            inner: Mutex::new(LeaseTrackerInner {
                next_id: 1,
                active: BTreeMap::new(),
                last_activity: now,
            }),
            on_release,
        }
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        store_id: CanonicalStoreId,
        kind: LeaseKind,
        owner_tag: impl Into<String>,
    ) -> LeaseGuard {
        let now = self.clock.now_monotonic();
        let lease_id = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = guard.next_id;
            guard.next_id = guard.next_id.saturating_add(1);
            guard.last_activity = now;
            guard.active.insert(
                id,
                ActiveLeaseRecord {
                    kind: kind.clone(),
                    _owner_tag: owner_tag.into(),
                    _acquired_at: now,
                },
            );
            id
        };
        LeaseGuard {
            store_id,
            lease_id,
            kind,
            tracker: Arc::clone(self),
            released: false,
        }
    }

    pub(crate) fn release_by_id(&self, lease_id: u64) {
        let now = self.clock.now_monotonic();
        let removed = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.active.remove(&lease_id).is_some() {
                guard.last_activity = now;
                true
            } else {
                false
            }
        };
        if removed {
            if let Some(ref hook) = self.on_release {
                hook();
            }
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .len()
    }

    pub(crate) fn last_activity(&self) -> Duration {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_activity
    }

    pub(crate) fn summary(&self) -> LeaseSummary {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut summary = LeaseSummary::default();
        for rec in guard.active.values() {
            match rec.kind {
                LeaseKind::ReadSession => summary.read_sessions += 1,
                LeaseKind::WriteOperation => summary.writes += 1,
                LeaseKind::VerificationJob => summary.verification_jobs += 1,
                LeaseKind::Subscription => summary.subscriptions += 1,
                LeaseKind::UploadLease => summary.upload_leases += 1,
                LeaseKind::Custom(_) => summary.custom_leases += 1,
            }
            summary.total += 1;
        }
        summary
    }

    pub(crate) fn blocked_reasons(&self) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut reasons = Vec::new();
        for rec in guard.active.values() {
            let label = rec.kind.blocked_reason();
            if !reasons.contains(&label) {
                reasons.push(label);
            }
        }
        reasons
    }
}

/// RAII lease guard protecting an active session, write, verification job, or subscription
/// from repository eviction. Automatically releases on drop (including unwind).
#[derive(Debug)]
pub struct LeaseGuard {
    store_id: CanonicalStoreId,
    lease_id: u64,
    kind: LeaseKind,
    tracker: Arc<LeaseTracker>,
    released: bool,
}

impl LeaseGuard {
    /// Canonical store identifier protected by this lease.
    pub const fn store_id(&self) -> &CanonicalStoreId {
        &self.store_id
    }

    /// Monotonic lease identifier within its store slot.
    pub const fn lease_id(&self) -> u64 {
        self.lease_id
    }

    /// Kind of protected activity held by this lease.
    pub const fn kind(&self) -> &LeaseKind {
        &self.kind
    }

    /// Explicitly release this lease before dropping.
    pub fn release(mut self) {
        if !self.released {
            self.released = true;
            self.tracker.release_by_id(self.lease_id);
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.tracker.release_by_id(self.lease_id);
        }
    }
}
