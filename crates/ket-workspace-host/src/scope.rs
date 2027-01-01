//! Strictly per-repository scoped keys, policies, subscriptions, and bounded caches.
//!
//! Every resident repository owns its own [`ScopedStoreState`] keyed to its
//! [`CanonicalStoreId`]. Unloading a repository drops its entire scope so no keys,
//! policies, subscriptions, or cache entries ever leak across repositories or survive
//! cold eviction.

use crate::identity::CanonicalStoreId;
use ket_core::{BoundedArcLru, CacheMetricsSnapshot};
use ket_crypto::CapabilityPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

/// Default per-repository scoped cache budget in bytes (2 MiB).
pub const DEFAULT_SCOPED_CACHE_BUDGET_BYTES: usize = 2 * 1024 * 1024;
/// Default per-repository scoped subscription event ring capacity.
pub const DEFAULT_SCOPED_EVENT_BUFFER_CAPACITY: usize = 256;

/// Strictly public key / trust-anchor view scoped to a single repository.
///
/// Never stores private caller ML-DSA-87 signing keys or scope decryption DEKs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedKeySet {
    pub store_key: String,
    pub actor_public_keys: BTreeMap<String, String>,
    pub trusted_ca_ids: BTreeSet<String>,
    pub revoked_cert_ids: BTreeSet<String>,
}

impl ScopedKeySet {
    /// Create an empty public key scope bound to `store_id`.
    pub fn new(store_id: &CanonicalStoreId) -> Self {
        Self {
            store_key: store_id.as_key(),
            actor_public_keys: BTreeMap::new(),
            trusted_ca_ids: BTreeSet::new(),
            revoked_cert_ids: BTreeSet::new(),
        }
    }

    /// Register a public key digest or encoded public key for `actor_id` in this store only.
    pub fn insert_public_key(&mut self, actor_id: impl Into<String>, pubkey: impl Into<String>) {
        self.actor_public_keys
            .insert(actor_id.into(), pubkey.into());
    }

    /// Look up a public key strictly inside this repository scope.
    pub fn get_public_key(&self, actor_id: &str) -> Option<&str> {
        self.actor_public_keys.get(actor_id).map(String::as_str)
    }
}

/// Strictly repository-scoped capability policy snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedPolicySet {
    pub store_key: String,
    pub default_policy: Option<CapabilityPolicy>,
    pub actor_policies: BTreeMap<String, CapabilityPolicy>,
    pub policy_fingerprint: String,
}

impl ScopedPolicySet {
    /// Create an empty policy scope bound to `store_id`.
    pub fn new(store_id: &CanonicalStoreId) -> Self {
        Self {
            store_key: store_id.as_key(),
            default_policy: None,
            actor_policies: BTreeMap::new(),
            policy_fingerprint: String::new(),
        }
    }

    /// Resolve an actor's effective policy strictly within this repository scope.
    pub fn policy_for_actor(&self, actor_id: &str) -> Option<&CapabilityPolicy> {
        self.actor_policies
            .get(actor_id)
            .or(self.default_policy.as_ref())
    }
}

/// Single event published inside a repository's isolated subscription hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedEvent {
    pub store_key: String,
    pub seq: u64,
    pub topic: String,
    pub payload: Value,
}

/// Active subscription handle registered strictly on one repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedSubscription {
    pub subscription_id: u64,
    pub store_key: String,
    pub subscriber: String,
    pub topics: BTreeSet<String>,
    pub cursor_seq: u64,
}

#[derive(Debug)]
struct SubscriptionInner {
    store_key: String,
    next_subscription_id: u64,
    next_seq: u64,
    capacity: usize,
    subscriptions: BTreeMap<u64, ScopedSubscription>,
    events: VecDeque<ScopedEvent>,
}

/// Per-repository subscription hub isolated from all other repositories in the host.
#[derive(Debug)]
pub struct ScopedSubscriptionHub {
    inner: Mutex<SubscriptionInner>,
}

impl ScopedSubscriptionHub {
    /// Create a new subscription hub scoped exclusively to `store_id`.
    pub fn new(store_id: &CanonicalStoreId, capacity: usize) -> Self {
        Self {
            inner: Mutex::new(SubscriptionInner {
                store_key: store_id.as_key(),
                next_subscription_id: 1,
                next_seq: 1,
                capacity: capacity.max(1),
                subscriptions: BTreeMap::new(),
                events: VecDeque::new(),
            }),
        }
    }

    /// Register a new subscription for `topics` (empty set matches all topics in this store).
    pub fn subscribe(
        &self,
        subscriber: impl Into<String>,
        topics: impl IntoIterator<Item = String>,
    ) -> ScopedSubscription {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = guard.next_subscription_id;
        guard.next_subscription_id = guard.next_subscription_id.saturating_add(1);
        let cursor_seq = guard.next_seq.saturating_sub(1);
        let sub = ScopedSubscription {
            subscription_id: id,
            store_key: guard.store_key.clone(),
            subscriber: subscriber.into(),
            topics: topics.into_iter().collect(),
            cursor_seq,
        };
        guard.subscriptions.insert(id, sub.clone());
        sub
    }

    /// Remove a subscription by ID, returning `true` if it existed in this store.
    pub fn unsubscribe(&self, subscription_id: u64) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .subscriptions
            .remove(&subscription_id)
            .is_some()
    }

    /// Number of currently active subscriptions on this repository.
    pub fn active_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .subscriptions
            .len()
    }

    /// Publish an event strictly within this repository's isolated event stream.
    pub fn publish(&self, topic: impl Into<String>, payload: Value) -> ScopedEvent {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        let event = ScopedEvent {
            store_key: guard.store_key.clone(),
            seq,
            topic: topic.into(),
            payload,
        };
        if guard.events.len() == guard.capacity {
            guard.events.pop_front();
        }
        guard.events.push_back(event.clone());
        event
    }

    /// Poll buffered events matching `subscription_id` since its cursor, advancing the cursor.
    pub fn poll(&self, subscription_id: u64) -> Option<Vec<ScopedEvent>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (topics, cursor_seq) = {
            let sub = guard.subscriptions.get(&subscription_id)?;
            (sub.topics.clone(), sub.cursor_seq)
        };
        let mut delivered = Vec::new();
        let mut highest_seen = cursor_seq;
        for event in &guard.events {
            if event.seq > cursor_seq
                && (topics.is_empty() || topics.contains(event.topic.as_str()))
            {
                highest_seen = highest_seen.max(event.seq);
                delivered.push(event.clone());
            }
        }
        if let Some(sub) = guard.subscriptions.get_mut(&subscription_id) {
            sub.cursor_seq = highest_seen;
        }
        Some(delivered)
    }
}

/// Per-repository bounded in-memory cache isolated from all other repositories.
///
/// Supports per-trust-boundary partitioning so cached data never crosses authorization
/// boundaries and purges immediately on revocation.
#[derive(Debug)]
pub struct ScopedCacheStore {
    store_key: String,
    cache: Mutex<BoundedArcLru<String, Vec<u8>>>,
    boundary_keys: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

impl ScopedCacheStore {
    /// Construct a bounded cache scoped exclusively to `store_id`.
    pub fn new(store_id: &CanonicalStoreId, budget_bytes: usize) -> Self {
        Self {
            store_key: store_id.as_key(),
            cache: Mutex::new(BoundedArcLru::new(budget_bytes.max(1))),
            boundary_keys: Mutex::new(BTreeMap::new()),
        }
    }

    fn scoped_cache_key(trust_boundary_id: &str, key: &str) -> String {
        format!("tb:{trust_boundary_id}\0{key}")
    }

    /// Insert an entry strictly within this repository's bounded cache.
    pub fn insert(&self, key: impl Into<String>, value: Vec<u8>) -> Arc<Vec<u8>> {
        let bytes = value.len().saturating_add(64);
        let shared = Arc::new(value);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.into(), Arc::clone(&shared), bytes);
        shared
    }

    /// Fetch an entry strictly from this repository's bounded cache.
    pub fn get(&self, key: &str) -> Option<Arc<Vec<u8>>> {
        let owned = key.to_owned();
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&owned)
    }

    /// Insert a cached entry partitioned strictly under `trust_boundary_id` within this store.
    pub fn insert_scoped(
        &self,
        trust_boundary_id: &str,
        key: &str,
        value: Vec<u8>,
    ) -> Arc<Vec<u8>> {
        let composite = Self::scoped_cache_key(trust_boundary_id, key);
        let bytes = value.len().saturating_add(64);
        let shared = Arc::new(value);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(composite.clone(), Arc::clone(&shared), bytes);
        self.boundary_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(trust_boundary_id.to_owned())
            .or_default()
            .insert(composite);
        shared
    }

    /// Fetch a cached entry strictly matching `trust_boundary_id` (entries belonging to any
    /// other trust boundary are invisible).
    pub fn get_scoped(&self, trust_boundary_id: &str, key: &str) -> Option<Arc<Vec<u8>>> {
        let composite = Self::scoped_cache_key(trust_boundary_id, key);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&composite)
    }

    /// Purge all cached entries belonging to `trust_boundary_id` immediately (used on
    /// revocation or policy narrowing). Returns the number of tracked keys purged.
    pub fn invalidate_trust_boundary(&self, trust_boundary_id: &str) -> usize {
        let keys = self
            .boundary_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(trust_boundary_id);
        let Some(keys) = keys else {
            return 0;
        };
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = 0usize;
        for key in keys {
            if cache.remove(&key) {
                removed += 1;
            }
        }
        removed
    }

    /// Return the number of tracked trust boundaries holding scoped entries in this cache.
    pub fn tracked_trust_boundaries(&self) -> usize {
        self.boundary_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Clear all cached entries for this repository immediately.
    pub fn clear(&self) {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate_all();
        self.boundary_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Return structural cache metrics without exposing cached keys or values.
    pub fn metrics(&self) -> CacheMetricsSnapshot {
        let name = format!("scoped_cache:{}", self.store_key);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(&name, 1)
    }

    /// Return currently attributed resident bytes in this repository's scoped cache.
    pub fn resident_bytes(&self) -> u64 {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resident_bytes() as u64
    }
}

/// Complete isolated per-repository scope bundle owned by a resident slot.
#[derive(Debug)]
pub struct ScopedStoreState {
    store_id: CanonicalStoreId,
    keys: Mutex<ScopedKeySet>,
    policies: Mutex<ScopedPolicySet>,
    subscriptions: ScopedSubscriptionHub,
    cache: ScopedCacheStore,
}

impl ScopedStoreState {
    /// Construct a fresh isolated scope bound to `store_id`.
    pub fn new(store_id: CanonicalStoreId, cache_budget_bytes: usize, event_capacity: usize) -> Self {
        let keys = ScopedKeySet::new(&store_id);
        let policies = ScopedPolicySet::new(&store_id);
        let subscriptions = ScopedSubscriptionHub::new(&store_id, event_capacity);
        let cache = ScopedCacheStore::new(&store_id, cache_budget_bytes);
        Self {
            store_id,
            keys: Mutex::new(keys),
            policies: Mutex::new(policies),
            subscriptions,
            cache,
        }
    }

    /// Return the canonical store identifier that owns this scope.
    pub const fn store_id(&self) -> &CanonicalStoreId {
        &self.store_id
    }

    /// Snapshot this repository's scoped public keys and trust anchors.
    pub fn keys_snapshot(&self) -> ScopedKeySet {
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace this repository's scoped public keys and trust anchors.
    pub fn replace_keys(&self, mut keys: ScopedKeySet) {
        keys.store_key = self.store_id.as_key();
        *self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = keys;
    }

    /// Snapshot this repository's scoped capability policies.
    pub fn policies_snapshot(&self) -> ScopedPolicySet {
        self.policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace this repository's scoped capability policies.
    pub fn replace_policies(&self, mut policies: ScopedPolicySet) {
        policies.store_key = self.store_id.as_key();
        *self
            .policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policies;
    }

    /// Borrow this repository's isolated subscription hub.
    pub const fn subscriptions(&self) -> &ScopedSubscriptionHub {
        &self.subscriptions
    }

    /// Borrow this repository's isolated bounded cache store.
    pub const fn cache(&self) -> &ScopedCacheStore {
        &self.cache
    }

    /// Clear transient scoped cache entries prior to unloading this repository.
    pub fn clear_caches(&self) {
        self.cache.clear();
    }
}
