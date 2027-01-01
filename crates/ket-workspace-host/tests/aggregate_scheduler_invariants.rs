//! Deterministic PR CI tests for Issue #412 in `ket-workspace-host`:
//!
//! - `#423` proposed host tier profiles (8/16/32+ GiB) kept strictly unfrozen (`proposed`).
//! - Leased vs. evictable vs. in-flight memory accounting and LRU eviction under tight budgets.
//! - Fair bounded queueing across workspaces and actors without starvation of interactive reads.
//! - Event-driven cancellation waking queued operations immediately with zero leaked permits.
//! - Revocation cancelling queued work and purging trust-boundary-scoped caches without affecting
//!   sibling actors or sibling repositories.

use ket_workspace_host::{
    AggregateBudgetConfig, AggregatePressureLevel, AggregateWorkScheduler, CanonicalStoreId,
    CancellationToken, DisposableRegistry, HostError, HostEvictionPolicy, HostMemorySnapshot,
    HostedRuntime, LeaseKind, ManualClock, PressureReclaimReport, ScopedCacheStore,
    ServiceBudgetTier, WorkClass, WorkRequest, WorkspaceHost, WorkspaceResidencyState,
    SERVICE_BUDGET_CONTRACT_ID, SERVICE_BUDGET_CONTRACT_STATUS,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct SyntheticRuntime {
    store_key: String,
    bytes: u64,
    revoked_actors: Mutex<Vec<String>>,
    unload_counter: Arc<AtomicUsize>,
}

#[derive(Debug, Clone)]
struct SyntheticOpenCtx {
    bytes_by_store: Arc<Mutex<BTreeMap<String, u64>>>,
    open_counter: Arc<AtomicUsize>,
    unload_counter: Arc<AtomicUsize>,
}

impl HostedRuntime for SyntheticRuntime {
    type OpenContext = SyntheticOpenCtx;

    fn open(store_id: &CanonicalStoreId, ctx: &Self::OpenContext) -> Result<Self, HostError> {
        ctx.open_counter.fetch_add(1, Ordering::SeqCst);
        let key = store_id.as_key();
        let bytes = ctx
            .bytes_by_store
            .lock()
            .unwrap()
            .get(&key)
            .copied()
            .unwrap_or(2 * 1024 * 1024);
        Ok(Self {
            store_key: key,
            bytes,
            revoked_actors: Mutex::new(Vec::new()),
            unload_counter: Arc::clone(&ctx.unload_counter),
        })
    }

    fn workspace_id(&self) -> Option<String> {
        Some(format!("ket-ws-v1:{}", self.store_key))
    }

    fn attributed_live_bytes(&self) -> u64 {
        self.bytes
    }

    fn prepare_unload(&self) -> usize {
        self.unload_counter.fetch_add(1, Ordering::SeqCst);
        1
    }

    fn revoke_actor_runtime(&self, actor_id: &str) -> usize {
        self.revoked_actors
            .lock()
            .unwrap()
            .push(actor_id.to_owned());
        1
    }
}

#[test]
fn proposed_service_budget_tiers_match_423_without_freezing_limits() {
    const MIB: u64 = 1024 * 1024;
    let t8 = AggregateBudgetConfig::for_tier(ServiceBudgetTier::Budget8Gib);
    let t16 = AggregateBudgetConfig::for_tier(ServiceBudgetTier::Standard16Gib);
    let t32 = AggregateBudgetConfig::for_tier(ServiceBudgetTier::Workstation32PlusGib);
    assert_eq!(t8.aggregate_cache_bytes, 128 * MIB);
    assert_eq!(t8.normal_resident_target_bytes, 512 * MIB);
    assert_eq!(t8.aggregate_ingestion_ceiling_bytes, 1536 * MIB);

    assert_eq!(t16.aggregate_cache_bytes, 512 * MIB);
    assert_eq!(t16.normal_resident_target_bytes, 1024 * MIB);
    assert_eq!(t16.aggregate_ingestion_ceiling_bytes, 3072 * MIB);

    assert_eq!(t32.aggregate_cache_bytes, 1024 * MIB);
    assert_eq!(t32.normal_resident_target_bytes, 2048 * MIB);
    assert_eq!(t32.aggregate_ingestion_ceiling_bytes, 6144 * MIB);

    let scheduler = AggregateWorkScheduler::new(t16);
    let report = scheduler.evaluate_aggregate_memory(HostMemorySnapshot::default());
    assert_eq!(report.contract_id, SERVICE_BUDGET_CONTRACT_ID);
    assert_eq!(report.contract_status, SERVICE_BUDGET_CONTRACT_STATUS);
    assert!(!report.limits_frozen);
    assert_eq!(report.host_tier, "standard_16gib");
    assert_eq!(report.pressure_level, AggregatePressureLevel::Normal);
}

#[test]
fn leased_vs_evictable_accounting_evicts_only_cold_unprotected_stores_under_low_memory() {
    const MIB: u64 = 1024 * 1024;
    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let budget = AggregateBudgetConfig::custom(4 * MIB, 8 * MIB, 10 * MIB)
        .with_concurrency(2, 1)
        .with_queue_bounds(8, 4, 4, Duration::from_secs(2));
    let host = WorkspaceHost::<SyntheticRuntime>::with_clock_and_budget(
        HostEvictionPolicy::default(),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
        budget,
    );

    let s1 = CanonicalStoreId::hosted("org", "repo-1").unwrap();
    let s2 = CanonicalStoreId::hosted("org", "repo-2").unwrap();
    let s3 = CanonicalStoreId::hosted("org", "repo-3").unwrap();

    let mut sizes = BTreeMap::new();
    sizes.insert(s1.as_key(), 3 * MIB);
    sizes.insert(s2.as_key(), 3 * MIB);
    sizes.insert(s3.as_key(), 3 * MIB);
    let open_counter = Arc::new(AtomicUsize::new(0));
    let unload_counter = Arc::new(AtomicUsize::new(0));
    let ctx = SyntheticOpenCtx {
        bytes_by_store: Arc::new(Mutex::new(sizes)),
        open_counter: Arc::clone(&open_counter),
        unload_counter: Arc::clone(&unload_counter),
    };

    let lease1 = host
        .acquire_lease(&s1, &ctx, LeaseKind::WriteOperation, "active-write")
        .unwrap();
    clock.advance(Duration::from_secs(2));
    let lease2 = host
        .acquire_lease(&s2, &ctx, LeaseKind::ReadSession, "brief-read")
        .unwrap();
    lease2.release();

    let snap_before = host.host_memory_snapshot();
    assert_eq!(snap_before.leased_resident_bytes, 3 * MIB);
    assert_eq!(snap_before.evictable_resident_bytes, 3 * MIB);
    assert_eq!(snap_before.active_leases, 1);

    clock.advance(Duration::from_secs(2));
    let lease3 = host
        .acquire_lease(&s3, &ctx, LeaseKind::ReadSession, "repo3-read")
        .unwrap();

    assert!(
        host.is_resident(&s1),
        "leased repository s1 must never be evicted under aggregate pressure"
    );
    assert!(
        !host.is_resident(&s2),
        "unprotected cold repository s2 must be evicted to stay within aggregate cache budget"
    );
    assert!(host.is_resident(&s3));
    assert!(unload_counter.load(Ordering::SeqCst) >= 1);

    let telemetry = host.telemetry_report();
    assert_eq!(telemetry.total_leased_resident_bytes, 6 * MIB);
    assert_eq!(telemetry.total_evictable_resident_bytes, 0);

    lease3.release();
    lease1.release();

    let s2_reopened = host
        .acquire_lease(&s2, &ctx, LeaseKind::ReadSession, "durable-wake")
        .unwrap();
    assert_eq!(
        s2_reopened.runtime().workspace_id().as_deref(),
        Some(format!("ket-ws-v1:{}", s2.as_key()).as_str())
    );
    s2_reopened.release();
}

#[test]
fn fair_bounded_queue_prevents_starvation_and_enforces_backpressure() {
    const MIB: u64 = 1024 * 1024;
    let cfg = AggregateBudgetConfig::custom(16 * MIB, 32 * MIB, 64 * MIB)
        .with_concurrency(2, 1)
        .with_queue_bounds(4, 2, 2, Duration::from_secs(5));
    let scheduler = Arc::new(AggregateWorkScheduler::new(cfg));

    let mem = || HostMemorySnapshot::default();
    let reclaim = |_| PressureReclaimReport::default();

    let p1 = scheduler
        .acquire(
            WorkRequest {
                store_key: "repo-a".to_owned(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-a".to_owned(),
                work_class: WorkClass::ExpensiveImport,
                estimated_bytes: 4 * MIB,
                operation_label: "import-1".to_owned(),
            },
            None,
            mem,
            reclaim,
        )
        .unwrap();
    let p2 = scheduler
        .acquire(
            WorkRequest {
                store_key: "repo-a".to_owned(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-a".to_owned(),
                work_class: WorkClass::ExpensiveImport,
                estimated_bytes: 4 * MIB,
                operation_label: "import-2".to_owned(),
            },
            None,
            mem,
            reclaim,
        )
        .unwrap();

    let interactive = scheduler
        .acquire(
            WorkRequest {
                store_key: "repo-b".to_owned(),
                actor_id: "bob".to_owned(),
                trust_boundary_id: "tb-b".to_owned(),
                work_class: WorkClass::InteractiveRead,
                estimated_bytes: 64 * 1024,
                operation_label: "status".to_owned(),
            },
            None,
            mem,
            reclaim,
        )
        .expect("interactive read must not starve behind saturated expensive slots");
    drop(interactive);

    let admission_order = Arc::new(Mutex::new(Vec::<String>::new()));
    let enqueued_barrier = Arc::new(Barrier::new(4));

    let mut handles = Vec::new();
    for (idx, (repo, actor, tb)) in [
        ("repo-a", "alice", "tb-a"),
        ("repo-a", "alice", "tb-a"),
        ("repo-b", "bob", "tb-b"),
    ]
    .into_iter()
    .enumerate()
    {
        let sched = Arc::clone(&scheduler);
        let order = Arc::clone(&admission_order);
        let barrier = Arc::clone(&enqueued_barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let permit = sched
                .acquire(
                    WorkRequest {
                        store_key: repo.to_owned(),
                        actor_id: actor.to_owned(),
                        trust_boundary_id: tb.to_owned(),
                        work_class: WorkClass::ExpensiveImport,
                        estimated_bytes: 4 * MIB,
                        operation_label: format!("queued-{idx}"),
                    },
                    None,
                    HostMemorySnapshot::default,
                    |_| PressureReclaimReport::default(),
                )
                .unwrap();
            assert!(permit.waited_in_queue());
            order.lock().unwrap().push(format!("{repo}:{idx}"));
            drop(permit);
        }));
    }

    enqueued_barrier.wait();
    let deadline = Instant::now() + Duration::from_secs(2);
    while scheduler.telemetry_report().queued_ops < 3 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(scheduler.telemetry_report().queued_ops, 3);

    let overflow = scheduler.acquire(
        WorkRequest {
            store_key: "repo-a".to_owned(),
            actor_id: "alice".to_owned(),
            trust_boundary_id: "tb-a".to_owned(),
            work_class: WorkClass::ExpensiveImport,
            estimated_bytes: 4 * MIB,
            operation_label: "overflow".to_owned(),
        },
        None,
        mem,
        reclaim,
    );
    assert!(
        matches!(overflow, Err(HostError::QueueFull { ref scope, .. }) if scope == "workspace"),
        "expected per-workspace queue backpressure, got {overflow:?}"
    );

    let oversized = scheduler.acquire(
        WorkRequest {
            store_key: "repo-c".to_owned(),
            actor_id: "carol".to_owned(),
            trust_boundary_id: "tb-c".to_owned(),
            work_class: WorkClass::ExpensiveImport,
            estimated_bytes: 128 * MIB,
            operation_label: "oversized".to_owned(),
        },
        None,
        mem,
        reclaim,
    );
    assert!(matches!(oversized, Err(HostError::MemoryLimitExceeded { .. })));

    drop(p1);
    let first_deadline = Instant::now() + Duration::from_secs(2);
    while admission_order.lock().unwrap().is_empty() && Instant::now() < first_deadline {
        thread::yield_now();
    }
    assert_eq!(
        admission_order.lock().unwrap().first().map(String::as_str),
        Some("repo-b:2"),
        "fair scheduler must admit waiting sibling repo-b before giving repo-a another expensive slot"
    );

    drop(p2);
    for h in handles {
        h.join().unwrap();
    }

    let order = admission_order.lock().unwrap();
    assert_eq!(order.len(), 3);
    assert_eq!(order[0], "repo-b:2");

    let report = scheduler.telemetry_report();
    assert_eq!(report.active_ops, 0);
    assert_eq!(report.queued_ops, 0);
    assert_eq!(report.in_flight_reserved_bytes, 0);
    assert!(report.rejected_queue_full_total >= 1);
    assert!(report.rejected_memory_limit_total >= 1);
}

#[test]
fn cancellation_wakes_queued_waiter_immediately_and_releases_accounting() {
    const MIB: u64 = 1024 * 1024;
    let cfg = AggregateBudgetConfig::custom(16 * MIB, 32 * MIB, 64 * MIB)
        .with_concurrency(1, 1)
        .with_queue_bounds(8, 4, 4, Duration::from_secs(30));
    let scheduler = Arc::new(AggregateWorkScheduler::new(cfg));

    let blocker = scheduler
        .acquire(
            WorkRequest {
                store_key: "repo-a".to_owned(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-a".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 4 * MIB,
                operation_label: "verify-1".to_owned(),
            },
            None,
            HostMemorySnapshot::default,
            |_| PressureReclaimReport::default(),
        )
        .unwrap();

    let token = CancellationToken::new();
    let token_worker = token.clone();
    let sched_worker = Arc::clone(&scheduler);
    let handle = thread::spawn(move || {
        sched_worker.acquire(
            WorkRequest {
                store_key: "repo-b".to_owned(),
                actor_id: "bob".to_owned(),
                trust_boundary_id: "tb-b".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 4 * MIB,
                operation_label: "verify-cancelled".to_owned(),
            },
            Some(&token_worker),
            HostMemorySnapshot::default,
            |_| PressureReclaimReport::default(),
        )
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    while scheduler.telemetry_report().queued_ops < 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(scheduler.telemetry_report().queued_ops, 1);

    let t_cancel = Instant::now();
    token.cancel();
    let res = handle.join().unwrap();
    let cancel_latency = t_cancel.elapsed();
    assert!(
        matches!(res, Err(HostError::Cancelled { .. })),
        "expected Cancelled error, got {res:?}"
    );
    assert!(
        cancel_latency < Duration::from_millis(500),
        "cancellation must wake queued waiter immediately via condvar (took {cancel_latency:?})"
    );

    drop(blocker);
    let report = scheduler.telemetry_report();
    assert_eq!(report.active_ops, 0);
    assert_eq!(report.queued_ops, 0);
    assert_eq!(report.in_flight_reserved_bytes, 0);
    assert_eq!(report.queued_requested_bytes, 0);
    assert_eq!(report.cancelled_queued_total, 1);
}

#[test]
fn revocation_cancels_queued_reservations_and_purges_trust_boundary_cache_without_cross_leakage() {
    const MIB: u64 = 1024 * 1024;
    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let budget = AggregateBudgetConfig::custom(16 * MIB, 32 * MIB, 64 * MIB)
        .with_concurrency(1, 1)
        .with_queue_bounds(8, 4, 4, Duration::from_secs(30));
    let host = Arc::new(WorkspaceHost::<SyntheticRuntime>::with_clock_and_budget(
        HostEvictionPolicy::default(),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
        budget,
    ));

    let s1 = CanonicalStoreId::hosted("org", "repo-sec").unwrap();
    let ctx = SyntheticOpenCtx {
        bytes_by_store: Arc::new(Mutex::new(BTreeMap::new())),
        open_counter: Arc::new(AtomicUsize::new(0)),
        unload_counter: Arc::new(AtomicUsize::new(0)),
    };
    let leased = host
        .acquire_lease(&s1, &ctx, LeaseKind::ReadSession, "setup")
        .unwrap();

    let cache: &ScopedCacheStore = leased.scope().cache();
    let _ = cache.insert_scoped("tb-agent-a", "k1", b"secret-for-a".to_vec());
    let _ = cache.insert_scoped("tb-agent-b", "k1", b"secret-for-b".to_vec());
    assert_eq!(
        cache.get_scoped("tb-agent-a", "k1").as_deref().map(Vec::as_slice),
        Some(b"secret-for-a".as_slice())
    );
    assert_eq!(
        cache.get_scoped("tb-agent-b", "k1").as_deref().map(Vec::as_slice),
        Some(b"secret-for-b".as_slice())
    );
    assert!(cache.get_scoped("tb-agent-c", "k1").is_none());

    let blocker = host
        .acquire_work_permit(
            WorkRequest {
                store_key: s1.as_key(),
                actor_id: "bob".to_owned(),
                trust_boundary_id: "tb-agent-b".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 2 * MIB,
                operation_label: "bob-verify".to_owned(),
            },
            None,
            Some(&s1),
        )
        .unwrap();

    let host_q = Arc::clone(&host);
    let s1_q = s1.clone();
    let queued_handle = thread::spawn(move || {
        host_q.acquire_work_permit(
            WorkRequest {
                store_key: s1_q.as_key(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-agent-a".to_owned(),
                work_class: WorkClass::ExpensiveVerify,
                estimated_bytes: 2 * MIB,
                operation_label: "alice-verify".to_owned(),
            },
            None,
            Some(&s1_q),
        )
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    while host.scheduler().telemetry_report().queued_ops < 1 && Instant::now() < deadline {
        thread::yield_now();
    }

    let cleanup = host.revoke_actor(&s1, "alice", Some("tb-agent-a"));
    assert_eq!(cleanup.cancelled_queued_ops, 1);
    assert_eq!(cleanup.purged_cache_entries, 1);
    assert_eq!(cleanup.retired_workers, 1);

    let queued_res = queued_handle.join().unwrap();
    assert!(
        matches!(queued_res, Err(HostError::Revoked { ref actor_id, .. }) if actor_id == "alice"),
        "revoked actor must be rejected immediately while queued, got {queued_res:?}"
    );
    assert!(cache.get_scoped("tb-agent-a", "k1").is_none());
    assert_eq!(
        cache.get_scoped("tb-agent-b", "k1").as_deref().map(Vec::as_slice),
        Some(b"secret-for-b".as_slice()),
        "revoking agent-a must preserve agent-b's scoped cache entries"
    );

    let diag_b = host.scoped_diagnostics(&s1, "tb-agent-b").unwrap();
    assert_eq!(diag_b.state, WorkspaceResidencyState::Active);
    assert_eq!(diag_b.queue.caller_active_ops, 1);
    assert_eq!(diag_b.queue.caller_queued_ops, 0);

    let diag_a = host.scoped_diagnostics(&s1, "tb-agent-a").unwrap();
    assert_eq!(diag_a.queue.caller_active_ops, 0);
    assert_eq!(diag_a.queue.caller_queued_ops, 0);

    drop(blocker);
    leased.release();
}

#[test]
fn pressure_reclaim_frees_evictable_memory_before_admitting_in_flight_work() {
    const MIB: u64 = 1024 * 1024;
    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let budget = AggregateBudgetConfig::custom(12 * MIB, 12 * MIB, 8 * MIB)
        .with_concurrency(2, 1)
        .with_queue_bounds(4, 2, 2, Duration::from_secs(2));
    let host = WorkspaceHost::<SyntheticRuntime>::with_clock_and_budget(
        HostEvictionPolicy::default(),
        Arc::clone(&clock) as Arc<dyn ket_workspace_host::LifecycleClock>,
        DisposableRegistry::in_memory(),
        budget,
    );

    let cold_repo = CanonicalStoreId::hosted("org", "cold-repo").unwrap();
    let import_repo = CanonicalStoreId::hosted("org", "import-repo").unwrap();
    let mut sizes = BTreeMap::new();
    sizes.insert(cold_repo.as_key(), 5 * MIB);
    sizes.insert(import_repo.as_key(), MIB);
    let ctx = SyntheticOpenCtx {
        bytes_by_store: Arc::new(Mutex::new(sizes)),
        open_counter: Arc::new(AtomicUsize::new(0)),
        unload_counter: Arc::new(AtomicUsize::new(0)),
    };

    let l_cold = host
        .acquire_lease(&cold_repo, &ctx, LeaseKind::ReadSession, "warm")
        .unwrap();
    l_cold.release();
    assert!(host.is_resident(&cold_repo));

    let permit = host
        .acquire_work_permit(
            WorkRequest {
                store_key: import_repo.as_key(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-alice".to_owned(),
                work_class: WorkClass::ExpensiveImport,
                estimated_bytes: 5 * MIB,
                operation_label: "import".to_owned(),
            },
            None,
            Some(&import_repo),
        )
        .expect("reclaiming cold repo must allow import within 8 MiB ceiling");

    assert!(
        !host.is_resident(&cold_repo),
        "cold unprotected repository must be evicted to make headroom for incoming import"
    );
    assert!(host.scheduler().telemetry_report().evictions_for_admission_total >= 1);
    drop(permit);
    assert_eq!(host.scheduler().telemetry_report().in_flight_reserved_bytes, 0);
}

#[test]
fn host_tiers_bound_concurrent_fresh_imports_across_stores_without_starving_reads() {
    let t8 = AggregateBudgetConfig::for_tier(ServiceBudgetTier::Budget8Gib);
    let t16 = AggregateBudgetConfig::for_tier(ServiceBudgetTier::Standard16Gib);
    let t32 = AggregateBudgetConfig::for_tier(ServiceBudgetTier::Workstation32PlusGib);
    assert_eq!(t8.max_concurrent_imports, 1);
    assert_eq!(t16.max_concurrent_imports, 1);
    assert_eq!(t32.max_concurrent_imports, 2);

    let cfg = t16.with_queue_bounds(8, 4, 4, Duration::from_secs(5));
    let scheduler = Arc::new(AggregateWorkScheduler::new(cfg));
    let mem = || HostMemorySnapshot::default();
    let reclaim = |_| PressureReclaimReport::default();

    let first = scheduler
        .acquire(
            WorkRequest {
                store_key: "repo-fresh-1".to_owned(),
                actor_id: "alice".to_owned(),
                trust_boundary_id: "tb-a".to_owned(),
                work_class: WorkClass::ExpensiveImport,
                estimated_bytes: 128 * 1024 * 1024,
                operation_label: "fresh_import".to_owned(),
            },
            None,
            mem,
            reclaim,
        )
        .unwrap();

    let read_permit = scheduler
        .acquire(
            WorkRequest {
                store_key: "repo-warm".to_owned(),
                actor_id: "bob".to_owned(),
                trust_boundary_id: "tb-b".to_owned(),
                work_class: WorkClass::InteractiveRead,
                estimated_bytes: 64 * 1024,
                operation_label: "workspace.status".to_owned(),
            },
            None,
            mem,
            reclaim,
        )
        .expect("interactive reads must not be blocked by active fresh import");
    drop(read_permit);

    let sched_clone = Arc::clone(&scheduler);
    let admitted_second = Arc::new(AtomicUsize::new(0));
    let admitted_second_bg = Arc::clone(&admitted_second);
    let handle = thread::spawn(move || {
        let p = sched_clone
            .acquire(
                WorkRequest {
                    store_key: "repo-fresh-2".to_owned(),
                    actor_id: "bob".to_owned(),
                    trust_boundary_id: "tb-b".to_owned(),
                    work_class: WorkClass::ExpensiveImport,
                    estimated_bytes: 128 * 1024 * 1024,
                    operation_label: "fresh_import".to_owned(),
                },
                None,
                HostMemorySnapshot::default,
                |_| PressureReclaimReport::default(),
            )
            .unwrap();
        admitted_second_bg.store(1, Ordering::SeqCst);
        drop(p);
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    while scheduler.telemetry_report().queued_ops < 1 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(scheduler.telemetry_report().queued_ops, 1);
    assert_eq!(
        admitted_second.load(Ordering::SeqCst),
        0,
        "16 GiB host tier must serialize second concurrent fresh import"
    );

    drop(first);
    handle.join().unwrap();
    assert_eq!(admitted_second.load(Ordering::SeqCst), 1);
    assert_eq!(scheduler.telemetry_report().active_expensive_ops, 0);
}
