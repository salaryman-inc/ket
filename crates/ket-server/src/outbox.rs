//! Durable repository event outbox types, retention rules, replay planning, and backlog metrics.

use ket_core::events::generate_event_id;
use ket_core::{
    event_types, KetEvent, PatchCorrelation, StreamResetPayload, DEFAULT_EVENT_REPLAY_CAPACITY,
};
use ket_crypto::{allows_pattern, CapabilityPolicy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default maximum events fetched per bounded replay page from the durable outbox.
pub const DEFAULT_OUTBOX_REPLAY_BATCH_SIZE: usize = 128;

/// Maximum per-repository intake wake entries retained in the SQL intake wake table.
pub const MAX_INTAKE_WAKE_ENTRIES_PER_REPO: usize = 1024;

/// Scoped intake wake batch read from durable storage strictly after a replica's cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntakeWakeBatch {
    pub latest_seq: u64,
    pub slugs: Vec<String>,
    pub overflowed: bool,
}

/// Aggregate live intake SSE stream telemetry without private tenant, slug, or actor identifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntakeStreamMetricsSnapshot {
    pub active_streams: u64,
    pub stream_reads_total: u64,
}

impl IntakeStreamMetricsSnapshot {
    /// Render intake stream gauges and counters in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP ket_intake_active_streams Current number of active live intake SSE streams attached to this replica."
        );
        let _ = writeln!(out, "# TYPE ket_intake_active_streams gauge");
        let _ = writeln!(out, "ket_intake_active_streams {}", self.active_streams);

        let _ = writeln!(
            out,
            "# HELP ket_intake_stream_reads_total Total read-only intake snapshots performed by live intake SSE streams."
        );
        let _ = writeln!(out, "# TYPE ket_intake_stream_reads_total counter");
        let _ = writeln!(
            out,
            "ket_intake_stream_reads_total {}",
            self.stream_reads_total
        );
        out
    }
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn policy_is_unrestricted_for_reads(policy: &CapabilityPolicy) -> bool {
    allows_pattern(&policy.allowed_read_modules, "*")
        && allows_pattern(&policy.allowed_secret_scopes, "*")
}

/// Scope metadata carried alongside a repository event for read-policy filtering on both
/// live delivery and durable replay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoEventScope {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub touched_secret_scopes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub opaque_scopes: BTreeSet<String>,
}

/// Structured per-repository SSE event carrying a canonical [`KetEvent`] and scope metadata
/// for defense-in-depth read filtering across both replayed and live streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSseEvent {
    pub event: KetEvent,
    #[serde(default)]
    pub touched_modules: BTreeSet<String>,
    #[serde(default)]
    pub touched_secret_scopes: BTreeSet<String>,
    #[serde(default)]
    pub opaque_scopes: BTreeSet<String>,
}

impl RepoSseEvent {
    /// Create a public repository event with no restricted scope metadata.
    pub const fn public(event: KetEvent) -> Self {
        Self {
            event,
            touched_modules: BTreeSet::new(),
            touched_secret_scopes: BTreeSet::new(),
            opaque_scopes: BTreeSet::new(),
        }
    }

    /// Return whether `policy` is permitted to receive this SSE event without leaking
    /// restricted `OpaqueScope`, secret-scope, or disallowed-module activity.
    pub fn is_permitted_for(&self, policy: &CapabilityPolicy) -> bool {
        if self.event.event_type.starts_with("proposal.")
            && self.event.payload["slug"]
                .as_str()
                .is_some_and(|slug| slug.starts_with("external-"))
        {
            return false;
        }
        if (self.event.event_type == event_types::FINALITY_EXCISED
            || self.event.event_type == "goal.updated"
            || self.event.event_type == "proposal.verification"
            || self.event.event_type == event_types::ATTESTATION_POLICY_UPDATED
            || self.event.event_type.starts_with("release."))
            && !policy_is_unrestricted_for_reads(policy)
        {
            return false;
        }
        if self.event.event_type.starts_with("security.")
            && (!policy.can_manage_policy || !policy_is_unrestricted_for_reads(policy))
        {
            return false;
        }
        if !self.opaque_scopes.is_empty()
            && !self
                .opaque_scopes
                .iter()
                .all(|s| policy.allows_secret_scope(s))
        {
            return false;
        }
        if !self.touched_secret_scopes.is_empty()
            && !self
                .touched_secret_scopes
                .iter()
                .all(|s| policy.allows_secret_scope(s))
        {
            return false;
        }
        if !self.touched_modules.is_empty()
            && !self
                .touched_modules
                .iter()
                .any(|m| policy.allows_read_module(m))
        {
            return false;
        }
        true
    }
}

/// Unsequenced repository event staged to commit atomically inside the same metadata
/// transaction as its authoritative state change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRepoEvent {
    pub tenant: String,
    pub event_id: String,
    pub event_type: String,
    pub timestamp_unix_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    pub payload: Value,
    #[serde(default)]
    pub scope: RepoEventScope,
}

impl PendingRepoEvent {
    /// Stage a repository event with explicit scope metadata and a stable `eventId`.
    pub fn scoped(
        tenant: impl Into<String>,
        event_type: impl Into<String>,
        actor_id: Option<String>,
        correlation: Option<PatchCorrelation>,
        payload: Value,
        scope: RepoEventScope,
    ) -> Self {
        let tenant = tenant.into();
        let event_type = event_type.into();
        let timestamp_unix_secs = unix_now_secs();
        let event_id = generate_event_id(&tenant, 0, &event_type, timestamp_unix_secs);
        let (goal_id, session_id, metadata) = if let Some(tags) = correlation {
            (
                tags.goal_id.filter(|s| !s.trim().is_empty()),
                tags.session_id,
                tags.metadata,
            )
        } else {
            (None, None, BTreeMap::new())
        };
        Self {
            tenant,
            event_id,
            event_type,
            timestamp_unix_secs,
            actor_id: actor_id.filter(|s| !s.trim().is_empty()),
            goal_id,
            session_id,
            metadata,
            payload,
            scope,
        }
    }

    /// Stage a repository event with default (public/unscoped) scope metadata.
    pub fn public(
        tenant: impl Into<String>,
        event_type: impl Into<String>,
        actor_id: Option<String>,
        goal_id: Option<String>,
        payload: Value,
    ) -> Self {
        let correlation = goal_id.map(|id| PatchCorrelation {
            goal_id: Some(id),
            ..Default::default()
        });
        Self::scoped(
            tenant,
            event_type,
            actor_id,
            correlation,
            payload,
            RepoEventScope::default(),
        )
    }

    /// Override the event timestamp (primarily useful for deterministic retention tests).
    #[must_use]
    pub const fn with_timestamp(mut self, timestamp_unix_secs: u64) -> Self {
        self.timestamp_unix_secs = timestamp_unix_secs;
        self
    }

    /// Finalize this staged event with its transaction-assigned monotonic `seq`.
    pub fn into_sse_event(self, seq: u64) -> RepoSseEvent {
        let event = KetEvent {
            schema_version: ket_core::KET_EVENT_SCHEMA_VERSION,
            seq,
            event_id: self.event_id,
            event_type: self.event_type,
            timestamp_unix_secs: self.timestamp_unix_secs,
            tenant: self.tenant,
            actor_id: self.actor_id,
            goal_id: self.goal_id,
            session_id: self.session_id,
            metadata: self.metadata,
            payload: self.payload,
        };
        RepoSseEvent {
            event,
            touched_modules: self.scope.touched_modules,
            touched_secret_scopes: self.scope.touched_secret_scopes,
            opaque_scopes: self.scope.opaque_scopes,
        }
    }
}

/// Bounded retention configuration for per-repository outbox history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxRetention {
    pub max_events: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,
}

impl Default for OutboxRetention {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_EVENT_REPLAY_CAPACITY,
            max_age_secs: None,
        }
    }
}

impl OutboxRetention {
    /// Construct a retention policy bounded by count and optional age in seconds.
    pub fn new(max_events: usize, max_age_secs: Option<u64>) -> Self {
        Self {
            max_events: max_events.max(1),
            max_age_secs: max_age_secs.filter(|&s| s > 0),
        }
    }

    /// Return the inclusive expiration timestamp threshold (`created_at <= cutoff`) when age-based
    /// retention is configured.
    pub fn age_cutoff_unix(self, now_unix: u64) -> Option<u64> {
        self.max_age_secs.map(|age| now_unix.saturating_sub(age))
    }
}

/// Consistent cursor window for a repository's durable outbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoEventWindow {
    pub latest_seq: u64,
    pub earliest_available_seq: u64,
    pub retained_count: usize,
}

/// Result of resolving a client's cursor against a durable [`RepoEventWindow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableReplayPlan {
    Replay {
        events: Vec<RepoSseEvent>,
        window: RepoEventWindow,
        resume_after_seq: u64,
        has_more: bool,
    },
    Reset {
        payload: StreamResetPayload,
        window: RepoEventWindow,
    },
}

impl RepoEventWindow {
    /// Resolve `requested_seq` using a bounded batch of retained events strictly greater than
    /// `requested_seq`.
    pub fn plan_replay(&self, requested_seq: u64, events: Vec<RepoSseEvent>) -> DurableReplayPlan {
        if requested_seq > self.latest_seq {
            return DurableReplayPlan::Reset {
                payload: StreamResetPayload {
                    earliest_available_seq: self.earliest_available_seq,
                    latest_seq: self.latest_seq,
                    reason: Some("cursor_ahead_of_stream".to_string()),
                },
                window: *self,
            };
        }
        if self.latest_seq == 0 {
            return DurableReplayPlan::Replay {
                events: Vec::new(),
                window: *self,
                resume_after_seq: 0,
                has_more: false,
            };
        }
        if self.retained_count == 0 {
            if requested_seq == self.latest_seq {
                return DurableReplayPlan::Replay {
                    events: Vec::new(),
                    window: *self,
                    resume_after_seq: self.latest_seq,
                    has_more: false,
                };
            }
            return DurableReplayPlan::Reset {
                payload: StreamResetPayload {
                    earliest_available_seq: 0,
                    latest_seq: self.latest_seq,
                    reason: Some("cursor_evicted".to_string()),
                },
                window: *self,
            };
        }
        if requested_seq < self.earliest_available_seq.saturating_sub(1) {
            return DurableReplayPlan::Reset {
                payload: StreamResetPayload {
                    earliest_available_seq: self.earliest_available_seq,
                    latest_seq: self.latest_seq,
                    reason: Some("cursor_evicted".to_string()),
                },
                window: *self,
            };
        }
        let resume_after_seq = events
            .last()
            .map_or_else(|| self.latest_seq.min(requested_seq), |e| e.event.seq);
        let has_more = resume_after_seq < self.latest_seq;
        DurableReplayPlan::Replay {
            events,
            window: *self,
            resume_after_seq,
            has_more,
        }
    }

    /// Build a [`StreamResetPayload`] describing this window and reset reason.
    pub fn reset_payload(&self, reason: impl Into<String>) -> StreamResetPayload {
        StreamResetPayload {
            earliest_available_seq: self.earliest_available_seq,
            latest_seq: self.latest_seq,
            reason: Some(reason.into()),
        }
    }
}

/// Storage-level outbox inventory reported by [`crate::MetadataStore::event_outbox_stats`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxStoreStats {
    pub retained_events: u64,
    pub repositories_with_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_event_timestamp_unix: Option<u64>,
    #[serde(default)]
    pub latest_seq_by_repo: BTreeMap<String, u64>,
}

/// Snapshot of durable outbox retention, relay backlog, and SSE delivery metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventOutboxMetricsSnapshot {
    pub retained_events: u64,
    pub repositories_with_events: u64,
    pub pending_relay_events: u64,
    pub committed_total: u64,
    pub relayed_total: u64,
    pub replayed_total: u64,
    pub stream_resets_total: u64,
    pub subscriber_lags_total: u64,
    pub active_subscribers: u64,
    pub oldest_event_age_secs: u64,
    pub retention_max_events: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_max_age_secs: Option<u64>,
}

impl EventOutboxMetricsSnapshot {
    /// Render outbox and replay backlog metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_retained_events Current number of events retained in the durable repository outbox."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_retained_events gauge");
        let _ = writeln!(
            out,
            "ket_event_outbox_retained_events {}",
            self.retained_events
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_repositories Number of repositories with recorded outbox history."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_repositories gauge");
        let _ = writeln!(
            out,
            "ket_event_outbox_repositories {}",
            self.repositories_with_events
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_pending_relay_events Committed outbox events not yet relayed to local live subscribers."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_pending_relay_events gauge");
        let _ = writeln!(
            out,
            "ket_event_outbox_pending_relay_events {}",
            self.pending_relay_events
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_committed_total Total repository events committed atomically to the durable outbox."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_committed_total counter");
        let _ = writeln!(
            out,
            "ket_event_outbox_committed_total {}",
            self.committed_total
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_relayed_total Total committed outbox events relayed to local live broadcast channels."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_relayed_total counter");
        let _ = writeln!(out, "ket_event_outbox_relayed_total {}", self.relayed_total);

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_replayed_total Total outbox events replayed to reconnecting or recovering SSE clients."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_replayed_total counter");
        let _ = writeln!(
            out,
            "ket_event_outbox_replayed_total {}",
            self.replayed_total
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_stream_resets_total Total stream.reset events issued when cursors are evicted, invalid, or ahead."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_stream_resets_total counter");
        let _ = writeln!(
            out,
            "ket_event_outbox_stream_resets_total {}",
            self.stream_resets_total
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_subscriber_lags_total Total live subscriber broadcast lags recovered via outbox replay."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_subscriber_lags_total counter");
        let _ = writeln!(
            out,
            "ket_event_outbox_subscriber_lags_total {}",
            self.subscriber_lags_total
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_active_subscribers Active live SSE subscribers attached to this replica."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_active_subscribers gauge");
        let _ = writeln!(
            out,
            "ket_event_outbox_active_subscribers {}",
            self.active_subscribers
        );

        let _ = writeln!(
            out,
            "# HELP ket_event_outbox_oldest_event_age_secs Age in seconds of the oldest retained outbox event."
        );
        let _ = writeln!(out, "# TYPE ket_event_outbox_oldest_event_age_secs gauge");
        let _ = writeln!(
            out,
            "ket_event_outbox_oldest_event_age_secs {}",
            self.oldest_event_age_secs
        );
        out
    }
}

/// Apply count-based and age-based retention rules to an in-memory event vector sorted by `seq`.
pub(crate) fn trim_event_vec(
    events: &mut Vec<RepoSseEvent>,
    latest_seq: u64,
    retention: OutboxRetention,
    now_unix: u64,
) -> usize {
    let before = events.len();
    let max_events = retention.max_events.max(1) as u64;
    let seq_cutoff = latest_seq.saturating_sub(max_events);
    let age_cutoff = retention.age_cutoff_unix(now_unix);
    events.retain(|ev| {
        ev.event.seq > seq_cutoff
            && age_cutoff.is_none_or(|cutoff| ev.event.timestamp_unix_secs > cutoff)
    });
    before.saturating_sub(events.len())
}

/// Compute a [`RepoEventWindow`] from a `latest_seq` and retained events sorted by `seq`.
pub(crate) fn window_from_slice(latest_seq: u64, events: &[RepoSseEvent]) -> RepoEventWindow {
    RepoEventWindow {
        latest_seq,
        earliest_available_seq: events.first().map_or(0, |ev| ev.event.seq),
        retained_count: events.len(),
    }
}
