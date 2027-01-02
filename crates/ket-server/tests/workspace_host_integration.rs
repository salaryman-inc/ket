//! Integration tests verifying `ket-server` consumes `ket-workspace-host` cleanly
//! for hosted multi-tenant lifecycle management without coupling to local `.ket/`
//! stores or local daemons.

use ket_core::TelemetryCollector;
use ket_crypto::{ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_server::{
    hosted_workspace_id, CaService, HostedWorkspaceRegistry, InMemoryObjectStore,
    LocalJsonMetadataStore, TenantManager,
};
use ket_workspace_host::{
    CanonicalStoreId, HostError, HostEvictionPolicy, LeaseKind, LifecycleClock, ManualClock,
    WorkspaceLifecyclePolicy, WorkspaceResidencyState,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

fn build_test_tenant_manager(dir: &std::path::Path) -> Arc<TenantManager> {
    let objects = Arc::new(InMemoryObjectStore::default());
    let metadata = Arc::new(LocalJsonMetadataStore::open(dir).expect("open metadata"));
    let ca_key = ActorKeyPair::generate("ket-test-ca").expect("ca key");
    let ca = Arc::new(CaService::new(ca_key, vec![], metadata.clone()).expect("ca service"));
    let telemetry = TelemetryCollector::new("ket-server-host-test");
    Arc::new(TenantManager::new(
        objects,
        metadata,
        ca,
        telemetry,
        "test-admin-token",
    ))
}

#[test]
fn hosted_workspace_registry_enforces_identity_isolation_leases_and_cold_eviction() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tenants = build_test_tenant_manager(tmp.path());

    let alpha_org_policy = OrgCapabilityPolicy::new(
        "org-a",
        CapabilityPolicy {
            allowed_read_modules: vec!["src/a/**".to_owned()],
            ..CapabilityPolicy::default()
        },
    );
    let beta_org_policy = OrgCapabilityPolicy::new(
        "org-b",
        CapabilityPolicy {
            allowed_read_modules: vec!["src/b/**".to_owned()],
            ..CapabilityPolicy::default()
        },
    );
    tenants
        .create_or_update_org("org-a", "Org A", alpha_org_policy)
        .expect("create org-a");
    tenants
        .create_or_update_org("org-b", "Org B", beta_org_policy)
        .expect("create org-b");
    tenants
        .create_repo("org-a", "repo-1", RepoCapabilityOverride::default())
        .expect("create org-a/repo-1");
    tenants
        .create_repo("org-b", "repo-2", RepoCapabilityOverride::default())
        .expect("create org-b/repo-2");

    let actor_a = ActorKeyPair::generate("alice-a").expect("alice key");
    let actor_b = ActorKeyPair::generate("bob-b").expect("bob key");
    tenants
        .enroll_repo_actor("org-a", "repo-1", "alice-a", &actor_a.public_key_b64, None)
        .expect("enroll alice in org-a/repo-1");
    tenants
        .enroll_repo_actor("org-b", "repo-2", "bob-b", &actor_b.public_key_b64, None)
        .expect("enroll bob in org-b/repo-2");

    let clock = Arc::new(ManualClock::new(1_700_000_000));
    let policy = HostEvictionPolicy {
        workspace: WorkspaceLifecyclePolicy {
            foreground: false,
            idle_unload_after: Duration::from_secs(30),
            idle_exit_after: Duration::from_secs(300),
            pressure_unload_after: Duration::from_secs(10),
            ..WorkspaceLifecyclePolicy::managed_default()
        },
        max_resident_workspaces: None,
        max_total_attributed_bytes: None,
        strict_resident_cap: false,
    };
    let registry = HostedWorkspaceRegistry::with_clock(
        Arc::clone(&tenants),
        policy,
        Arc::clone(&clock) as Arc<dyn LifecycleClock>,
    );

    let missing_err = registry
        .acquire_repo_lease("org-a", "does-not-exist", LeaseKind::ReadSession, "probe")
        .expect_err("nonexistent hosted repo must fail activation cleanly");
    assert!(matches!(missing_err, HostError::StoreUnavailable { .. }));

    let cold_id = registry
        .register_repo("org-a", "repo-1")
        .expect("register cold hosted repo");
    assert_eq!(cold_id.as_key(), hosted_workspace_id("org-a", "repo-1"));
    assert_eq!(
        registry.host().residency_state(&cold_id),
        Some(WorkspaceResidencyState::Dormant)
    );
    assert_eq!(registry.host().resident_count(), 0);

    let lease_a = registry
        .acquire_repo_lease("org-a", "repo-1", LeaseKind::WriteOperation, "sync-push")
        .expect("activate org-a/repo-1");
    let lease_b = registry
        .acquire_repo_lease("org-b", "repo-2", LeaseKind::ReadSession, "mcp-read")
        .expect("activate org-b/repo-2");

    assert_eq!(
        lease_a.runtime().workspace_id(),
        hosted_workspace_id("org-a", "repo-1")
    );
    assert_eq!(
        lease_b.runtime().workspace_id(),
        hosted_workspace_id("org-b", "repo-2")
    );

    assert_eq!(
        lease_a.scope().keys_snapshot().get_public_key("alice-a"),
        Some(actor_a.public_key_b64.as_str())
    );
    assert!(lease_a.scope().keys_snapshot().get_public_key("bob-b").is_none());
    assert_eq!(
        lease_b.scope().keys_snapshot().get_public_key("bob-b"),
        Some(actor_b.public_key_b64.as_str())
    );
    assert!(lease_b.scope().keys_snapshot().get_public_key("alice-a").is_none());

    let sub_a = lease_a
        .scope()
        .subscriptions()
        .subscribe("sse-a", vec!["sync.pushed".to_owned()]);
    let sub_b = lease_b
        .scope()
        .subscriptions()
        .subscribe("sse-b", vec!["sync.pushed".to_owned()]);
    lease_a
        .scope()
        .subscriptions()
        .publish("sync.pushed", json!({"tenant": "org-a/repo-1"}));
    assert_eq!(
        lease_a
            .scope()
            .subscriptions()
            .poll(sub_a.subscription_id)
            .expect("poll a")
            .len(),
        1
    );
    assert!(lease_b
        .scope()
        .subscriptions()
        .poll(sub_b.subscription_id)
        .expect("poll b")
        .is_empty());
    assert!(lease_a.scope().subscriptions().unsubscribe(sub_a.subscription_id));
    assert!(lease_b.scope().subscriptions().unsubscribe(sub_b.subscription_id));

    lease_a.scope().cache().insert("tip", vec![1u8; 2048]);
    assert!(lease_b.scope().cache().get("tip").is_none());

    let blocked = registry
        .try_unload_repo("org-a", "repo-1")
        .expect_err("active write lease must block hosted unload");
    assert!(matches!(
        blocked,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_writes")
    ));

    let sse_sub = tenants.subscribe_repo_events("org-a", "repo-1");
    lease_a.release();
    let sse_blocked = registry
        .try_unload_repo("org-a", "repo-1")
        .expect_err("live TenantManager SSE subscriber must block hosted unload");
    assert!(matches!(
        sse_blocked,
        HostError::EvictionBlocked { ref reasons, .. }
            if reasons.iter().any(|r| r == "active_sse_subscribers")
    ));
    drop(sse_sub);

    lease_b.release();
    clock.advance(Duration::from_secs(40));
    let sweep = registry.sweep_idle();
    assert_eq!(sweep.unloaded_stores.len(), 2);
    assert_eq!(registry.host().resident_count(), 0);
    assert_eq!(tenants.tenant_tip_cache_bytes("org-a", "repo-1"), 0);
    assert_eq!(tenants.tenant_tip_cache_bytes("org-b", "repo-2"), 0);

    let report = registry.telemetry_report();
    assert_eq!(report.resident_count, 0);
    assert_eq!(report.total_scoped_cache_bytes, 0);

    assert!(CanonicalStoreId::hosted("../bad", "repo").is_err());
}
