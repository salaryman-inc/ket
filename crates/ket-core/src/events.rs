//! Canonical versioned [`KetEvent`] envelope, event family taxonomy, and bounded monotonic
//! replay buffer shared across `ket-daemon`, `ket-server`, outbound webhooks, and SSE clients.

use crate::finality::FinalityState;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current wire schema version for [`KetEvent`].
pub const KET_EVENT_SCHEMA_VERSION: u32 = 1;

/// Default bounded capacity for per-workspace / per-repository SSE replay ring buffers.
pub const DEFAULT_EVENT_REPLAY_CAPACITY: usize = 1024;

/// Canonical dot-separated event type names emitted across SSE and outbound webhooks.
pub mod event_types {
    pub const STREAM_CONNECTED: &str = "stream.connected";
    pub const STREAM_RESET: &str = "stream.reset";

    pub const FRONTIER_ADVANCED: &str = "frontier.advanced";
    pub const FRONTIER_PENDING: &str = "frontier.pending";

    pub const SYMBOL_CHANGED: &str = "symbol.changed";
    pub const DEPENDENCY_CHANGED: &str = "dependency.changed";

    pub const VERIFICATION_RECORDED: &str = "verification.recorded";
    pub const VERIFICATION_QUARANTINED: &str = "verification.quarantined";

    pub const LENS_DRIFT: &str = "lens.drift";
    pub const GOAL_UPDATED: &str = "goal.updated";
    pub const TRACK_UPDATED: &str = "track.updated";

    pub const SUPERPOSITION_ESCALATED: &str = "superposition_escalated";
    pub const SUPERPOSITION_OPENED: &str = "superposition.opened";
    pub const SUPERPOSITION_UPDATED: &str = "superposition.updated";
    pub const SUPERPOSITION_RESOLVED: &str = "superposition.resolved";

    pub const FINALITY_TENTATIVE: &str = "finality.tentative";
    pub const FINALITY_SETTLED: &str = "finality.settled";
    pub const FINALITY_EXCISED: &str = "finality.excised";
    pub const FINALITY_ROLLED_BACK: &str = "finality.rolled_back";

    pub const RELEASE_CREATED: &str = "release.created";
    pub const RELEASE_WITHDRAWN: &str = "release.withdrawn";
    pub const PROPOSAL_CREATED: &str = "proposal.created";
    pub const PROPOSAL_REVISED: &str = "proposal.revised";
    pub const PROPOSAL_REFRESHED: &str = "proposal.refreshed";
    pub const PROPOSAL_VERIFICATION: &str = "proposal.verification";
    pub const PROPOSAL_APPROVED: &str = "proposal.approved";
    pub const PROPOSAL_INTEGRATED: &str = "proposal.integrated";
    pub const PROPOSAL_DELETED: &str = "proposal.deleted";
    pub const PROPOSAL_UPDATED: &str = "proposal.updated";

    pub const ATTESTATION_RECORDED: &str = "attestation.recorded";
    pub const ATTESTATION_POLICY_UPDATED: &str = "attestation.policy_updated";

    pub const SECURITY_ACCESS_CHANGED: &str = "security.access_changed";
    pub const SECURITY_EXCISION: &str = "security.excision";
    pub const SECURITY_DENIAL: &str = "security.denial";

    pub const CRL_EXCISION: &str = "crl.excision";
    pub const CRL_UPDATED: &str = "crl.updated";

    pub const SYNC_DRIFT: &str = "sync.drift";
    pub const SYNC_CONFLICT: &str = "sync.conflict";
    pub const SYNC_UPDATED: &str = "sync.updated";
    pub const SYNC_STATUS: &str = "sync.status";
}

/// Top-level event family derived from the prefix before `.` in [`KetEvent::event_type`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KetEventFamily {
    Stream,
    Frontier,
    Symbol,
    Dependency,
    Verification,
    Lens,
    Goal,
    Track,
    Superposition,
    Finality,
    Release,
    Proposal,
    Attestation,
    Security,
    Crl,
    Sync,
}

impl KetEventFamily {
    /// Canonical lowercase family prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Frontier => "frontier",
            Self::Symbol => "symbol",
            Self::Dependency => "dependency",
            Self::Verification => "verification",
            Self::Lens => "lens",
            Self::Goal => "goal",
            Self::Track => "track",
            Self::Superposition => "superposition",
            Self::Finality => "finality",
            Self::Release => "release",
            Self::Proposal => "proposal",
            Self::Attestation => "attestation",
            Self::Security => "security",
            Self::Crl => "crl",
            Self::Sync => "sync",
        }
    }

    /// Resolve the canonical [`KetEventFamily`] from a dot-separated event type name.
    pub fn from_event_type(event_type: &str) -> Option<Self> {
        let prefix = event_type.split('.').next()?;
        match prefix {
            "stream" => Some(Self::Stream),
            "frontier" => Some(Self::Frontier),
            "symbol" => Some(Self::Symbol),
            "dependency" => Some(Self::Dependency),
            "verification" => Some(Self::Verification),
            "lens" => Some(Self::Lens),
            "goal" => Some(Self::Goal),
            "track" | "tracks" => Some(Self::Track),
            "superposition" | event_types::SUPERPOSITION_ESCALATED => Some(Self::Superposition),
            "finality" => Some(Self::Finality),
            "release" => Some(Self::Release),
            "proposal" => Some(Self::Proposal),
            "attestation" => Some(Self::Attestation),
            "security" => Some(Self::Security),
            "crl" => Some(Self::Crl),
            "sync" => Some(Self::Sync),
            _ => None,
        }
    }
}

/// Map a [`FinalityState`] transition to its canonical `finality.*` event type name.
pub const fn finality_event_type(state: &FinalityState) -> &'static str {
    match state {
        FinalityState::Tentative => event_types::FINALITY_TENTATIVE,
        FinalityState::Settled => event_types::FINALITY_SETTLED,
        FinalityState::Excised => event_types::FINALITY_EXCISED,
        FinalityState::RolledBack => event_types::FINALITY_ROLLED_BACK,
    }
}

/// Payload carried by `stream.connected` events when opening a fresh SSE stream without a cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamConnectedPayload {
    pub frontier: String,
    pub latest_seq: u64,
    pub earliest_available_seq: u64,
}

/// Payload carried by `stream.reset` events when a requested cursor is outside the retained replay
/// window or a live subscriber lags behind evicted events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamResetPayload {
    pub earliest_available_seq: u64,
    pub latest_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Canonical versioned event envelope emitted across `ket-daemon` SSE, `ket-server` SSE,
/// and outbound webhooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KetEvent {
    pub schema_version: u32,
    pub seq: u64,
    pub event_id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub timestamp_unix_secs: u64,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub payload: Value,
}

static EVENT_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Generate a collision-resistant `evt_<hex>` identifier for a [`KetEvent`].
pub fn generate_event_id(
    tenant: &str,
    seq: u64,
    event_type: &str,
    timestamp_unix_secs: u64,
) -> String {
    let counter = EVENT_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = Sha256::new();
    hasher.update(b"ket-event-v1:");
    hasher.update(tenant.as_bytes());
    hasher.update(b":");
    hasher.update(seq.to_le_bytes());
    hasher.update(event_type.as_bytes());
    hasher.update(timestamp_unix_secs.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(counter.to_le_bytes());
    let digest = hasher.finalize();
    format!("evt_{}", hex::encode(&digest[..12]))
}

impl KetEvent {
    /// Construct a versioned [`KetEvent`] with an auto-generated `eventId` and current UTC timestamp.
    pub fn new(
        seq: u64,
        event_type: impl Into<String>,
        tenant: impl Into<String>,
        payload: Value,
    ) -> Self {
        let event_type = event_type.into();
        let tenant = tenant.into();
        let timestamp_unix_secs = unix_now_secs();
        let event_id = generate_event_id(&tenant, seq, &event_type, timestamp_unix_secs);
        Self {
            schema_version: KET_EVENT_SCHEMA_VERSION,
            seq,
            event_id,
            event_type,
            timestamp_unix_secs,
            tenant,
            actor_id: None,
            goal_id: None,
            session_id: None,
            metadata: BTreeMap::new(),
            payload,
        }
    }

    /// Construct a `stream.connected` envelope pinned at `payload.latest_seq`.
    pub fn stream_connected(tenant: impl Into<String>, payload: StreamConnectedPayload) -> Self {
        let seq = payload.latest_seq;
        let value = serde_json::to_value(payload).unwrap_or(Value::Null);
        Self::new(seq, event_types::STREAM_CONNECTED, tenant, value)
    }

    /// Construct a `stream.reset` envelope pinned at `payload.latest_seq`.
    pub fn stream_reset(tenant: impl Into<String>, payload: StreamResetPayload) -> Self {
        let seq = payload.latest_seq;
        let value = serde_json::to_value(payload).unwrap_or(Value::Null);
        Self::new(seq, event_types::STREAM_RESET, tenant, value)
    }

    /// Override the event timestamp (in Unix seconds).
    #[must_use]
    pub const fn with_timestamp(mut self, timestamp_unix_secs: u64) -> Self {
        self.timestamp_unix_secs = timestamp_unix_secs;
        self
    }

    /// Attach an optional `actorId` to this event envelope.
    #[must_use]
    pub fn with_actor_id(mut self, actor_id: Option<String>) -> Self {
        self.actor_id = actor_id.filter(|s| !s.trim().is_empty());
        self
    }

    #[must_use]
    pub fn with_correlation(mut self, correlation: Option<crate::PatchCorrelation>) -> Self {
        if let Some(tags) = correlation {
            self = self.with_goal_id(tags.goal_id);
            self.session_id = tags.session_id;
            self.metadata = tags.metadata;
        }
        self
    }

    /// Attach an optional `goalId` to this event envelope.
    #[must_use]
    pub fn with_goal_id(mut self, goal_id: Option<String>) -> Self {
        self.goal_id = goal_id.filter(|s| !s.trim().is_empty());
        self
    }

    /// Resolve the canonical [`KetEventFamily`] for this event's `type`.
    pub fn family(&self) -> Option<KetEventFamily> {
        KetEventFamily::from_event_type(&self.event_type)
    }
}

/// Parsed SSE cursor extracted from `Last-Event-ID` header or `?since=<seq>` query parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseCursor {
    /// No cursor supplied; open a fresh stream starting with `stream.connected`.
    None,
    /// Valid sequence number supplied; replay `(seq, latest]` or emit `stream.reset`.
    Seq(u64),
    /// Non-numeric or malformed cursor supplied; emit `stream.reset`.
    Invalid,
}

/// Parse an SSE resume cursor giving `Last-Event-ID` precedence over `?since=<seq>`.
pub fn parse_sse_cursor(last_event_id: Option<&str>, since_query: Option<&str>) -> SseCursor {
    let raw = last_event_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| since_query.map(str::trim).filter(|s| !s.is_empty()));
    match raw {
        None => SseCursor::None,
        Some(value) => value
            .parse::<u64>()
            .map_or(SseCursor::Invalid, SseCursor::Seq),
    }
}

/// Extract the `since` query parameter value from a raw URI query string (e.g. `"since=42&foo=bar"`).
pub fn extract_since_query_param(query: Option<&str>) -> Option<&str> {
    let query = query?;
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "since" {
                return Some(value);
            }
        }
    }
    None
}

/// Result of resolving a client's replay cursor against [`EventReplayBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayPlan<T> {
    /// Deliver missed events `(requested_seq, latest_seq]` in order, then stream live events
    /// strictly greater than `resume_after_seq`.
    Replay {
        events: Vec<T>,
        resume_after_seq: u64,
    },
    /// Cursor is evicted or ahead of the stream; emit `stream.reset` and resume live events
    /// strictly greater than `payload.latest_seq`.
    Reset(StreamResetPayload),
}

/// Bounded in-memory monotonic replay ring buffer for ordered SSE streams.
#[derive(Debug, Clone)]
pub struct EventReplayBuffer<T> {
    capacity: usize,
    latest_seq: u64,
    entries: VecDeque<(u64, T)>,
}

impl<T> EventReplayBuffer<T> {
    /// Create a replay ring buffer retaining up to `capacity.max(1)` most-recent events.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            latest_seq: 0,
            entries: VecDeque::with_capacity(capacity.min(DEFAULT_EVENT_REPLAY_CAPACITY)),
        }
    }

    /// Resume an externally sequenced stream after an eviction gap.
    pub fn resume_after(&mut self, seq: u64) {
        self.entries.clear();
        self.latest_seq = seq;
    }

    /// Reconstruct a bounded replay buffer from durably persisted monotonic entries.
    pub fn from_persisted(capacity: usize, latest_seq: u64, persisted: Vec<(u64, T)>) -> Self {
        let capacity = capacity.max(1);
        let mut entries = VecDeque::with_capacity(capacity.min(DEFAULT_EVENT_REPLAY_CAPACITY));
        let mut max_seq = latest_seq;
        for (seq, item) in persisted {
            if seq == 0 {
                continue;
            }
            if entries.back().is_some_and(|(prev, _)| seq <= *prev) {
                continue;
            }
            if seq > max_seq {
                max_seq = seq;
            }
            if entries.len() >= capacity {
                entries.pop_front();
            }
            entries.push_back((seq, item));
        }
        Self {
            capacity,
            latest_seq: max_seq,
            entries,
        }
    }

    /// Append an externally sequenced item strictly after `latest_seq`, evicting oldest if full.
    pub fn push_with_seq(&mut self, seq: u64, item: T) -> bool {
        if seq == 0 || seq <= self.latest_seq {
            return false;
        }
        self.latest_seq = seq;
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((seq, item));
        true
    }

    /// Configured maximum number of retained events.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Resize the replay buffer capacity, evicting oldest entries if the new capacity is smaller.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        while self.entries.len() > self.capacity {
            self.entries.pop_front();
        }
    }

    /// Most recently assigned sequence number (`0` when no events have been published yet).
    pub const fn latest_seq(&self) -> u64 {
        self.latest_seq
    }

    /// Earliest sequence number currently retained in the ring buffer (`0` when empty).
    pub fn earliest_available_seq(&self) -> u64 {
        self.entries.front().map_or(0, |(seq, _)| *seq)
    }

    /// Number of events currently retained in memory.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no events have been retained yet.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<T: Clone> EventReplayBuffer<T> {
    /// Return a cloned snapshot of all currently retained `(seq, item)` entries in ascending order.
    pub fn entries_snapshot(&self) -> Vec<(u64, T)> {
        self.entries.iter().cloned().collect()
    }

    /// Assign the next monotonic sequence number (`1, 2, ...`), construct the event via `build`,
    /// append it to the bounded replay ring buffer, and return `(seq, event)`.
    pub fn push_with<F>(&mut self, build: F) -> (u64, T)
    where
        F: FnOnce(u64) -> T,
    {
        self.latest_seq = self.latest_seq.saturating_add(1);
        let seq = self.latest_seq;
        let item = build(seq);
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((seq, item.clone()));
        (seq, item)
    }

    /// Resolve `requested_seq` into either an exact ordered replay slice `(requested_seq, latest]`
    /// or a [`StreamResetPayload`] when the cursor is evicted or ahead of `latest_seq`.
    pub fn plan_replay(&self, requested_seq: u64) -> ReplayPlan<T> {
        let earliest = self.earliest_available_seq();
        let latest = self.latest_seq;
        if requested_seq > latest {
            return ReplayPlan::Reset(StreamResetPayload {
                earliest_available_seq: earliest,
                latest_seq: latest,
                reason: Some("cursor_ahead_of_stream".to_string()),
            });
        }
        if latest == 0 {
            return ReplayPlan::Replay {
                events: Vec::new(),
                resume_after_seq: 0,
            };
        }
        if requested_seq < earliest.saturating_sub(1) {
            return ReplayPlan::Reset(StreamResetPayload {
                earliest_available_seq: earliest,
                latest_seq: latest,
                reason: Some("cursor_evicted".to_string()),
            });
        }
        let events = self
            .entries
            .iter()
            .filter(|(seq, _)| *seq > requested_seq)
            .map(|(_, item)| item.clone())
            .collect();
        ReplayPlan::Replay {
            events,
            resume_after_seq: latest,
        }
    }

    /// Build a [`StreamResetPayload`] describing the current retained window and reason.
    pub fn reset_payload(&self, reason: impl Into<String>) -> StreamResetPayload {
        StreamResetPayload {
            earliest_available_seq: self.earliest_available_seq(),
            latest_seq: self.latest_seq,
            reason: Some(reason.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ket_event_serializes_canonical_camel_case_schema_and_omits_absent_optionals() {
        let ev = KetEvent::new(
            42,
            event_types::FRONTIER_ADVANCED,
            "local",
            json!({ "frontier": "F42" }),
        )
        .with_timestamp(1_766_900_000)
        .with_actor_id(Some("alice".to_string()))
        .with_goal_id(Some("goal_checkout_tax".to_string()));

        let v = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["schemaVersion"], 1);
        assert_eq!(v["seq"], 42);
        assert!(v["eventId"].as_str().unwrap().starts_with("evt_"));
        assert_eq!(v["type"], "frontier.advanced");
        assert_eq!(v["timestampUnixSecs"], 1_766_900_000);
        assert_eq!(v["tenant"], "local");
        assert_eq!(v["actorId"], "alice");
        assert_eq!(v["goalId"], "goal_checkout_tax");
        assert_eq!(v["payload"]["frontier"], "F42");
        assert_eq!(ev.family(), Some(KetEventFamily::Frontier));

        let minimal = KetEvent::new(1, event_types::PROPOSAL_CREATED, "acme/app", json!({}));
        let mv = serde_json::to_value(&minimal).unwrap();
        assert!(mv.get("actorId").is_none());
        assert!(mv.get("goalId").is_none());
        assert_eq!(minimal.family(), Some(KetEventFamily::Proposal));
    }

    #[test]
    fn replay_buffer_replays_exact_range_and_resets_when_evicted_or_ahead() {
        let mut buf: EventReplayBuffer<u64> = EventReplayBuffer::new(3);
        assert_eq!(
            buf.plan_replay(0),
            ReplayPlan::Replay {
                events: vec![],
                resume_after_seq: 0
            }
        );
        assert_eq!(
            buf.plan_replay(1),
            ReplayPlan::Reset(StreamResetPayload {
                earliest_available_seq: 0,
                latest_seq: 0,
                reason: Some("cursor_ahead_of_stream".to_string()),
            })
        );

        for _ in 0..2 {
            buf.push_with(|seq| seq);
        }
        assert_eq!(
            buf.plan_replay(0),
            ReplayPlan::Replay {
                events: vec![1, 2],
                resume_after_seq: 2
            }
        );
        assert_eq!(
            buf.plan_replay(1),
            ReplayPlan::Replay {
                events: vec![2],
                resume_after_seq: 2
            }
        );
        assert_eq!(
            buf.plan_replay(2),
            ReplayPlan::Replay {
                events: vec![],
                resume_after_seq: 2
            }
        );

        for _ in 0..3 {
            buf.push_with(|seq| seq);
        }
        assert_eq!(buf.earliest_available_seq(), 3);
        assert_eq!(buf.latest_seq(), 5);

        assert_eq!(
            buf.plan_replay(2),
            ReplayPlan::Replay {
                events: vec![3, 4, 5],
                resume_after_seq: 5
            }
        );
        assert_eq!(
            buf.plan_replay(1),
            ReplayPlan::Reset(StreamResetPayload {
                earliest_available_seq: 3,
                latest_seq: 5,
                reason: Some("cursor_evicted".to_string()),
            })
        );
        assert_eq!(
            buf.plan_replay(0),
            ReplayPlan::Reset(StreamResetPayload {
                earliest_available_seq: 3,
                latest_seq: 5,
                reason: Some("cursor_evicted".to_string()),
            })
        );
        assert_eq!(
            buf.plan_replay(6),
            ReplayPlan::Reset(StreamResetPayload {
                earliest_available_seq: 3,
                latest_seq: 5,
                reason: Some("cursor_ahead_of_stream".to_string()),
            })
        );
    }

    #[test]
    fn parse_sse_cursor_prefers_last_event_id_over_since_query() {
        assert_eq!(parse_sse_cursor(None, None), SseCursor::None);
        assert_eq!(parse_sse_cursor(Some("12"), Some("3")), SseCursor::Seq(12));
        assert_eq!(parse_sse_cursor(None, Some("7")), SseCursor::Seq(7));
        assert_eq!(parse_sse_cursor(Some("  "), Some("9")), SseCursor::Seq(9));
        assert_eq!(
            parse_sse_cursor(Some("not-a-num"), Some("9")),
            SseCursor::Invalid
        );
        assert_eq!(
            extract_since_query_param(Some("foo=bar&since=42&baz=1")),
            Some("42")
        );
        assert_eq!(extract_since_query_param(Some("foo=bar")), None);
    }

    #[test]
    fn semantic_event_families_and_persisted_replay_buffer_roundtrip() {
        assert_eq!(
            KetEventFamily::from_event_type(event_types::SYMBOL_CHANGED),
            Some(KetEventFamily::Symbol)
        );
        assert_eq!(
            KetEventFamily::from_event_type(event_types::DEPENDENCY_CHANGED),
            Some(KetEventFamily::Dependency)
        );
        assert_eq!(
            KetEventFamily::from_event_type(event_types::VERIFICATION_QUARANTINED),
            Some(KetEventFamily::Verification)
        );
        assert_eq!(
            KetEventFamily::from_event_type(event_types::LENS_DRIFT),
            Some(KetEventFamily::Lens)
        );
        assert_eq!(
            KetEventFamily::from_event_type(event_types::PROPOSAL_VERIFICATION),
            Some(KetEventFamily::Proposal)
        );

        let mut buf: EventReplayBuffer<String> =
            EventReplayBuffer::from_persisted(3, 5, vec![(3, "e3".into()), (4, "e4".into()), (5, "e5".into())]);
        assert_eq!(buf.earliest_available_seq(), 3);
        assert_eq!(buf.latest_seq(), 5);
        assert!(!buf.push_with_seq(5, "dup".into()));
        assert!(buf.push_with_seq(6, "e6".into()));
        assert_eq!(buf.earliest_available_seq(), 4);
        assert_eq!(buf.latest_seq(), 6);
        assert_eq!(
            buf.entries_snapshot(),
            vec![(4, "e4".into()), (5, "e5".into()), (6, "e6".into())]
        );
    }
}
