//! Structured `tracing` and OpenTelemetry-compatible telemetry collection.
//!
//! Captures Frontier solve latency, witness verification timings and cache hit/miss rates,
//! superposition and causal conflict counts, and categorized security denials into an
//! in-memory collector that exports OTLP/JSON (`ExportTraceServiceRequest`) and
//! Prometheus text metrics with zero `unsafe` code.

use crate::redaction::RedactionRegistry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

/// Single recorded OpenTelemetry span exported in OTLP/JSON format.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpSpanRecord {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub name: String,
    pub target: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub duration_ms: f64,
    pub attributes: BTreeMap<String, String>,
}

/// Recorded structured security denial event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityDenialEvent {
    pub timestamp_unix_secs: u64,
    pub category: String,
    pub actor: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

/// Per-tenant object storage usage snapshot exposed via telemetry and Prometheus metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantStorageMetrics {
    pub used_bytes: u64,
    pub object_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
}

/// Per-tenant garbage collection sweep and crypto-shredding telemetry counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantGcMetrics {
    pub sweeps_total: u64,
    pub dry_runs_total: u64,
    pub reclaimed_objects_total: u64,
    pub reclaimed_bytes_total: u64,
    pub marked_objects: u64,
    pub marked_bytes: u64,
    pub shredded_scopes_total: u64,
}

/// Optional HTTP response header emitted only when `KET_BENCH_TIMINGS=1`.
pub const PHASE_TIMINGS_HEADER: &str = "x-ket-phase-timings";

/// Per-operation microsecond phase breakdown shared across MCP transports,
/// signing clients, and benchmark instrumentation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseTimings {
    #[serde(default)]
    pub queue_us: f64,
    #[serde(default)]
    pub transport_us: f64,
    #[serde(default)]
    pub serialization_us: f64,
    #[serde(default)]
    pub access_check_us: f64,
    #[serde(default)]
    pub credential_us: f64,
    #[serde(default)]
    pub signing_us: f64,
    #[serde(default)]
    pub preparation_us: f64,
    #[serde(default)]
    pub local_rebind_us: f64,
    #[serde(default)]
    pub prepare_call_us: f64,
    #[serde(default)]
    pub submit_call_us: f64,
    #[serde(default)]
    pub verification_us: f64,
    #[serde(default)]
    pub retry_us: f64,
    #[serde(default)]
    pub storage_us: f64,
    #[serde(default)]
    pub snapshot_publish_us: f64,
    #[serde(default)]
    pub model_us: f64,
    #[serde(default)]
    pub retries: u64,
    #[serde(default)]
    pub reconciliations: u64,
    #[serde(default)]
    pub cache_hits: u64,
    #[serde(default)]
    pub cache_misses: u64,
    #[serde(default)]
    pub round_trips: u64,
    #[serde(default)]
    pub request_bytes: u64,
    #[serde(default)]
    pub response_bytes: u64,
    #[serde(default)]
    pub prepare_request_bytes: u64,
    #[serde(default)]
    pub prepare_response_bytes: u64,
    #[serde(default)]
    pub submit_request_bytes: u64,
    #[serde(default)]
    pub submit_response_bytes: u64,
    #[serde(default, skip_serializing_if = "crate::merkle::GraphReadTelemetry::is_empty")]
    pub node_io: crate::merkle::GraphReadTelemetry,
}

impl PhaseTimings {
    /// Convert elapsed duration since `start` to microseconds.
    pub fn elapsed_us(start: Instant) -> f64 {
        start.elapsed().as_secs_f64() * 1e6
    }

    /// Accumulate another timing sample into this aggregate.
    pub fn add_assign(&mut self, other: &Self) {
        self.queue_us += other.queue_us;
        self.transport_us += other.transport_us;
        self.serialization_us += other.serialization_us;
        self.access_check_us += other.access_check_us;
        self.credential_us += other.credential_us;
        self.signing_us += other.signing_us;
        self.preparation_us += other.preparation_us;
        self.local_rebind_us += other.local_rebind_us;
        self.prepare_call_us += other.prepare_call_us;
        self.submit_call_us += other.submit_call_us;
        self.verification_us += other.verification_us;
        self.retry_us += other.retry_us;
        self.storage_us += other.storage_us;
        self.snapshot_publish_us += other.snapshot_publish_us;
        self.model_us += other.model_us;
        self.retries = self.retries.saturating_add(other.retries);
        self.reconciliations = self.reconciliations.saturating_add(other.reconciliations);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.cache_misses = self.cache_misses.saturating_add(other.cache_misses);
        self.round_trips = self.round_trips.saturating_add(other.round_trips);
        self.request_bytes = self.request_bytes.saturating_add(other.request_bytes);
        self.response_bytes = self.response_bytes.saturating_add(other.response_bytes);
        self.prepare_request_bytes = self
            .prepare_request_bytes
            .saturating_add(other.prepare_request_bytes);
        self.prepare_response_bytes = self
            .prepare_response_bytes
            .saturating_add(other.prepare_response_bytes);
        self.submit_request_bytes = self
            .submit_request_bytes
            .saturating_add(other.submit_request_bytes);
        self.submit_response_bytes = self
            .submit_response_bytes
            .saturating_add(other.submit_response_bytes);
        self.node_io.add_assign(&other.node_io);
    }

    /// Server-side compute duration accounted for by this record.
    pub fn server_compute_us(&self) -> f64 {
        self.queue_us
            + self.access_check_us
            + self.preparation_us
            + self.verification_us
            + self.storage_us
            + self.serialization_us
    }
}

/// Aggregated observability snapshot across solving, verification, conflicts, and security.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySnapshot {
    pub service_name: String,
    pub solve_count: u64,
    pub solve_latency_ms_sum: f64,
    pub solve_latency_ms_max: f64,
    pub solve_latency_ms_avg: f64,
    pub patches_advanced: u64,
    pub superpositions_created: u64,
    pub causal_conflicts_created: u64,
    pub structural_conflicts_created: u64,
    pub superposition_rate: f64,
    pub conflict_rate: f64,
    pub witness_verification_count: u64,
    pub witness_failures: u64,
    pub witness_total_ms_sum: f64,
    pub witness_total_ms_avg: f64,
    pub witness_typecheck_ms_sum: f64,
    pub witness_exec_ms_sum: f64,
    pub witness_projection_ms_sum: f64,
    pub witness_cache_hits: u64,
    pub witness_cache_misses: u64,
    pub witness_cache_hit_rate: f64,
    pub security_denials_total: u64,
    pub security_denials_by_category: BTreeMap<String, u64>,
    pub recent_security_denials: Vec<SecurityDenialEvent>,
    pub recorded_span_count: usize,
    #[serde(default)]
    pub storage_usage_by_tenant: BTreeMap<String, TenantStorageMetrics>,
    #[serde(default)]
    pub gc_metrics_by_tenant: BTreeMap<String, TenantGcMetrics>,
}

#[derive(Debug, Default)]
struct TelemetryInner {
    solve_count: u64,
    solve_latency_ms_sum: f64,
    solve_latency_ms_max: f64,
    patches_advanced: u64,
    superpositions_created: u64,
    causal_conflicts_created: u64,
    structural_conflicts_created: u64,
    witness_verification_count: u64,
    witness_failures: u64,
    witness_total_ms_sum: f64,
    witness_typecheck_ms_sum: f64,
    witness_exec_ms_sum: f64,
    witness_projection_ms_sum: f64,
    witness_cache_hits: u64,
    witness_cache_misses: u64,
    security_denials_by_category: BTreeMap<String, u64>,
    recent_security_denials: Vec<SecurityDenialEvent>,
    spans: Vec<OtlpSpanRecord>,
    storage_usage_by_tenant: BTreeMap<String, TenantStorageMetrics>,
    gc_metrics_by_tenant: BTreeMap<String, TenantGcMetrics>,
    redaction: RedactionRegistry,
}

const MAX_RETAINED_SPANS: usize = 2048;
const MAX_RETAINED_SECURITY_EVENTS: usize = 512;

/// Thread-safe OpenTelemetry-compatible telemetry collector shared by `tracing` layers and HTTP metrics endpoints.
#[derive(Debug)]
pub struct TelemetryCollector {
    service_name: String,
    next_id: AtomicU64,
    inner: Mutex<TelemetryInner>,
}

impl TelemetryCollector {
    /// Create a new collector tagged with `service_name`.
    pub fn new(service_name: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            service_name: service_name.into(),
            next_id: AtomicU64::new(1),
            inner: Mutex::new(TelemetryInner::default()),
        })
    }

    /// Return the configured OpenTelemetry `service.name` resource attribute.
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Register a decrypted secret byte sequence to redact across all spans, metrics, and events.
    pub fn register_redaction_secret(&self, value: &[u8]) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.redaction.register_secret_bytes(value);
    }

    /// Register an `OpaqueScope` or private-lens identifier (node ID, symbol, module, or path)
    /// to redact across all spans, Prometheus metrics, and security events.
    pub fn register_opaque_identifier(&self, ident: impl Into<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.redaction.register_opaque_identifier(ident);
    }

    /// Merge all entries from `registry` into this collector's active redaction boundary.
    pub fn apply_redaction_registry(&self, registry: &RedactionRegistry) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.redaction.merge(registry);
    }

    /// Capture a point-in-time clone of this collector's active [`RedactionRegistry`].
    pub fn redaction_snapshot(&self) -> RedactionRegistry {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .redaction
            .clone()
    }

    /// Record a completed Frontier solve operation.
    pub fn record_solve(
        &self,
        duration_ms: f64,
        advanced_patches: u64,
        superpositions: u64,
        causal_conflicts: u64,
        structural_conflicts: u64,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.solve_count += 1;
        guard.solve_latency_ms_sum += duration_ms;
        if duration_ms > guard.solve_latency_ms_max {
            guard.solve_latency_ms_max = duration_ms;
        }
        guard.patches_advanced += advanced_patches;
        guard.superpositions_created += superpositions;
        guard.causal_conflicts_created += causal_conflicts;
        guard.structural_conflicts_created += structural_conflicts;
    }

    /// Record a completed witness / typecheck verification batch.
    #[allow(clippy::too_many_arguments)]
    pub fn record_verification(
        &self,
        total_ms: f64,
        typecheck_ms: f64,
        witnesses_ms: f64,
        projection_ms: f64,
        cache_hits: u64,
        cache_misses: u64,
        ok: bool,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.witness_verification_count += 1;
        if !ok {
            guard.witness_failures += 1;
        }
        guard.witness_total_ms_sum += total_ms;
        guard.witness_typecheck_ms_sum += typecheck_ms;
        guard.witness_exec_ms_sum += witnesses_ms;
        guard.witness_projection_ms_sum += projection_ms;
        guard.witness_cache_hits += cache_hits;
        guard.witness_cache_misses += cache_misses;
    }

    /// Record a categorized security denial (e.g. `invalid_signature`, `revoked_crl`, `capability_escalation`, `sandbox_violation`).
    pub fn record_security_denial(
        &self,
        category: impl Into<String>,
        actor: impl Into<String>,
        reason: impl Into<String>,
        tenant: Option<String>,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let category = guard.redaction.redact_text(&category.into());
        let actor = guard.redaction.redact_text(&actor.into());
        let reason = guard.redaction.redact_text(&reason.into());
        let tenant = tenant.map(|t| guard.redaction.redact_text(&t));
        *guard
            .security_denials_by_category
            .entry(category.clone())
            .or_insert(0) += 1;
        if guard.recent_security_denials.len() >= MAX_RETAINED_SECURITY_EVENTS {
            guard.recent_security_denials.remove(0);
        }
        guard.recent_security_denials.push(SecurityDenialEvent {
            timestamp_unix_secs: unix_now_secs(),
            category,
            actor,
            reason,
            tenant,
        });
    }

    /// Record point-in-time object storage usage and optional quota for a `<org>/<repo>` tenant.
    pub fn record_storage_usage(
        &self,
        tenant: impl Into<String>,
        used_bytes: u64,
        object_count: u64,
        quota_bytes: Option<u64>,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tenant = guard.redaction.redact_text(&tenant.into());
        guard.storage_usage_by_tenant.insert(
            tenant,
            TenantStorageMetrics {
                used_bytes,
                object_count,
                quota_bytes,
            },
        );
    }

    /// Record a completed GC pass (dry-run or sweep) and any crypto-shredded scopes for a tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn record_gc_sweep(
        &self,
        tenant: impl Into<String>,
        dry_run: bool,
        reclaimed_objects: u64,
        reclaimed_bytes: u64,
        marked_objects: u64,
        marked_bytes: u64,
        shredded_scopes: u64,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tenant = guard.redaction.redact_text(&tenant.into());
        let entry = guard.gc_metrics_by_tenant.entry(tenant).or_default();
        if dry_run {
            entry.dry_runs_total = entry.dry_runs_total.saturating_add(1);
        } else {
            entry.sweeps_total = entry.sweeps_total.saturating_add(1);
            entry.reclaimed_objects_total = entry
                .reclaimed_objects_total
                .saturating_add(reclaimed_objects);
            entry.reclaimed_bytes_total =
                entry.reclaimed_bytes_total.saturating_add(reclaimed_bytes);
        }
        entry.marked_objects = marked_objects;
        entry.marked_bytes = marked_bytes;
        entry.shredded_scopes_total = entry.shredded_scopes_total.saturating_add(shredded_scopes);
    }

    /// Record a finished OpenTelemetry span after applying the central redaction boundary.
    pub fn record_span(&self, mut span: OtlpSpanRecord) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        span.name = guard.redaction.redact_text(&span.name);
        span.target = guard.redaction.redact_text(&span.target);
        let sanitized_attrs = span
            .attributes
            .into_iter()
            .map(|(k, v)| {
                (
                    guard.redaction.redact_text(&k),
                    guard.redaction.redact_text(&v),
                )
            })
            .collect();
        span.attributes = sanitized_attrs;
        if guard.spans.len() >= MAX_RETAINED_SPANS {
            guard.spans.remove(0);
        }
        guard.spans.push(span);
    }

    /// Return a copy of all retained OTLP span records, sanitized with the active redaction boundary.
    pub fn spans(&self) -> Vec<OtlpSpanRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .spans
            .iter()
            .map(|s| OtlpSpanRecord {
                trace_id: s.trace_id.clone(),
                span_id: s.span_id.clone(),
                parent_span_id: s.parent_span_id.clone(),
                name: guard.redaction.redact_text(&s.name),
                target: guard.redaction.redact_text(&s.target),
                start_time_unix_nano: s.start_time_unix_nano,
                end_time_unix_nano: s.end_time_unix_nano,
                duration_ms: s.duration_ms,
                attributes: s
                    .attributes
                    .iter()
                    .map(|(k, v)| {
                        (
                            guard.redaction.redact_text(k),
                            guard.redaction.redact_text(v),
                        )
                    })
                    .collect(),
            })
            .collect()
    }

    /// Capture a point-in-time metrics summary snapshot.
    pub fn snapshot(&self) -> TelemetrySnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let solve_avg = if guard.solve_count > 0 {
            guard.solve_latency_ms_sum / guard.solve_count as f64
        } else {
            0.0
        };
        let witness_avg = if guard.witness_verification_count > 0 {
            guard.witness_total_ms_sum / guard.witness_verification_count as f64
        } else {
            0.0
        };
        let cache_total = guard.witness_cache_hits + guard.witness_cache_misses;
        let cache_hit_rate = if cache_total > 0 {
            guard.witness_cache_hits as f64 / cache_total as f64
        } else {
            0.0
        };
        let superposition_rate = if guard.solve_count > 0 {
            guard.superpositions_created as f64 / guard.solve_count as f64
        } else {
            0.0
        };
        let conflict_total = guard.causal_conflicts_created + guard.structural_conflicts_created;
        let conflict_rate = if guard.solve_count > 0 {
            conflict_total as f64 / guard.solve_count as f64
        } else {
            0.0
        };
        let security_denials_total: u64 = guard.security_denials_by_category.values().sum();

        let security_denials_by_category = guard.security_denials_by_category.iter().fold(
            BTreeMap::new(),
            |mut acc, (cat, count)| {
                *acc.entry(guard.redaction.redact_text(cat)).or_insert(0) += *count;
                acc
            },
        );
        let recent_security_denials = guard
            .recent_security_denials
            .iter()
            .map(|ev| SecurityDenialEvent {
                timestamp_unix_secs: ev.timestamp_unix_secs,
                category: guard.redaction.redact_text(&ev.category),
                actor: guard.redaction.redact_text(&ev.actor),
                reason: guard.redaction.redact_text(&ev.reason),
                tenant: ev.tenant.as_deref().map(|t| guard.redaction.redact_text(t)),
            })
            .collect();
        let storage_usage_by_tenant = guard
            .storage_usage_by_tenant
            .iter()
            .map(|(k, v)| (guard.redaction.redact_text(k), v.clone()))
            .collect();
        let gc_metrics_by_tenant = guard
            .gc_metrics_by_tenant
            .iter()
            .map(|(k, v)| (guard.redaction.redact_text(k), v.clone()))
            .collect();

        TelemetrySnapshot {
            service_name: guard.redaction.redact_text(&self.service_name),
            solve_count: guard.solve_count,
            solve_latency_ms_sum: guard.solve_latency_ms_sum,
            solve_latency_ms_max: guard.solve_latency_ms_max,
            solve_latency_ms_avg: solve_avg,
            patches_advanced: guard.patches_advanced,
            superpositions_created: guard.superpositions_created,
            causal_conflicts_created: guard.causal_conflicts_created,
            structural_conflicts_created: guard.structural_conflicts_created,
            superposition_rate,
            conflict_rate,
            witness_verification_count: guard.witness_verification_count,
            witness_failures: guard.witness_failures,
            witness_total_ms_sum: guard.witness_total_ms_sum,
            witness_total_ms_avg: witness_avg,
            witness_typecheck_ms_sum: guard.witness_typecheck_ms_sum,
            witness_exec_ms_sum: guard.witness_exec_ms_sum,
            witness_projection_ms_sum: guard.witness_projection_ms_sum,
            witness_cache_hits: guard.witness_cache_hits,
            witness_cache_misses: guard.witness_cache_misses,
            witness_cache_hit_rate: cache_hit_rate,
            security_denials_total,
            security_denials_by_category,
            recent_security_denials,
            recorded_span_count: guard.spans.len(),
            storage_usage_by_tenant,
            gc_metrics_by_tenant,
        }
    }

    /// Build a standards-compliant OTLP/JSON `ExportTraceServiceRequest` payload from collected spans.
    pub fn to_otlp_trace_json(&self) -> Value {
        let redaction = self.redaction_snapshot();
        let spans = self.spans();
        let otlp_spans: Vec<Value> = spans
            .into_iter()
            .map(|s| {
                let attrs: Vec<Value> = s
                    .attributes
                    .into_iter()
                    .map(|(k, v)| {
                        json!({
                            "key": redaction.redact_text(&k),
                            "value": { "stringValue": redaction.redact_text(&v) }
                        })
                    })
                    .collect();
                let mut obj = json!({
                    "traceId": s.trace_id,
                    "spanId": s.span_id,
                    "name": redaction.redact_text(&s.name),
                    "kind": 1,
                    "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                    "endTimeUnixNano": s.end_time_unix_nano.to_string(),
                    "attributes": attrs,
                    "status": { "code": 1 }
                });
                if let Some(parent) = s.parent_span_id {
                    obj["parentSpanId"] = Value::String(parent);
                }
                obj
            })
            .collect();

        let mut payload = json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": { "stringValue": redaction.redact_text(&self.service_name) }
                        },
                        {
                            "key": "telemetry.sdk.name",
                            "value": { "stringValue": "ket-telemetry" }
                        }
                    ]
                },
                "scopeSpans": [{
                    "scope": {
                        "name": "ket",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "spans": otlp_spans
                }]
            }]
        });
        redaction.redact_json_value(&mut payload);
        payload
    }

    /// Render metrics in Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let snap = self.snapshot();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP ket_frontier_solve_total Total Frontier solves executed."
        );
        let _ = writeln!(out, "# TYPE ket_frontier_solve_total counter");
        let _ = writeln!(out, "ket_frontier_solve_total {}", snap.solve_count);

        let _ = writeln!(
            out,
            "# HELP ket_frontier_solve_duration_ms_sum Cumulative Frontier solve duration in milliseconds."
        );
        let _ = writeln!(out, "# TYPE ket_frontier_solve_duration_ms_sum counter");
        let _ = writeln!(
            out,
            "ket_frontier_solve_duration_ms_sum {:.3}",
            snap.solve_latency_ms_sum
        );

        let _ = writeln!(
            out,
            "# HELP ket_frontier_solve_duration_ms_max Maximum Frontier solve duration in milliseconds."
        );
        let _ = writeln!(out, "# TYPE ket_frontier_solve_duration_ms_max gauge");
        let _ = writeln!(
            out,
            "ket_frontier_solve_duration_ms_max {:.3}",
            snap.solve_latency_ms_max
        );

        let _ = writeln!(
            out,
            "# HELP ket_superpositions_total Total superpositions formed during solves."
        );
        let _ = writeln!(out, "# TYPE ket_superpositions_total counter");
        let _ = writeln!(
            out,
            "ket_superpositions_total {}",
            snap.superpositions_created
        );

        let _ = writeln!(
            out,
            "# HELP ket_causal_conflicts_total Total causal conflicts detected during solves."
        );
        let _ = writeln!(out, "# TYPE ket_causal_conflicts_total counter");
        let _ = writeln!(
            out,
            "ket_causal_conflicts_total {}",
            snap.causal_conflicts_created
        );

        let _ = writeln!(
            out,
            "# HELP ket_witness_verifications_total Total witness verification runs."
        );
        let _ = writeln!(out, "# TYPE ket_witness_verifications_total counter");
        let _ = writeln!(
            out,
            "ket_witness_verifications_total {}",
            snap.witness_verification_count
        );

        let _ = writeln!(
            out,
            "# HELP ket_witness_verification_duration_ms_sum Cumulative witness verification duration in milliseconds."
        );
        let _ = writeln!(
            out,
            "# TYPE ket_witness_verification_duration_ms_sum counter"
        );
        let _ = writeln!(
            out,
            "ket_witness_verification_duration_ms_sum {:.3}",
            snap.witness_total_ms_sum
        );

        let _ = writeln!(
            out,
            "# HELP ket_witness_cache_hits_total Total verification cache hits."
        );
        let _ = writeln!(out, "# TYPE ket_witness_cache_hits_total counter");
        let _ = writeln!(
            out,
            "ket_witness_cache_hits_total {}",
            snap.witness_cache_hits
        );

        let _ = writeln!(
            out,
            "# HELP ket_witness_cache_misses_total Total verification cache misses."
        );
        let _ = writeln!(out, "# TYPE ket_witness_cache_misses_total counter");
        let _ = writeln!(
            out,
            "ket_witness_cache_misses_total {}",
            snap.witness_cache_misses
        );

        let _ = writeln!(
            out,
            "# HELP ket_security_denials_total Total security denials partitioned by category."
        );
        let _ = writeln!(out, "# TYPE ket_security_denials_total counter");
        for (cat, count) in &snap.security_denials_by_category {
            let escaped = cat.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_security_denials_total{{category=\"{escaped}\"}} {count}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_storage_used_bytes Current object storage bytes used per repository tenant."
        );
        let _ = writeln!(out, "# TYPE ket_storage_used_bytes gauge");
        for (tenant, usage) in &snap.storage_usage_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_storage_used_bytes{{tenant=\"{escaped}\"}} {}",
                usage.used_bytes
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_storage_objects_total Current stored object count per repository tenant."
        );
        let _ = writeln!(out, "# TYPE ket_storage_objects_total gauge");
        for (tenant, usage) in &snap.storage_usage_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_storage_objects_total{{tenant=\"{escaped}\"}} {}",
                usage.object_count
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_storage_quota_bytes Configured maximum object storage bytes per repository tenant."
        );
        let _ = writeln!(out, "# TYPE ket_storage_quota_bytes gauge");
        for (tenant, usage) in &snap.storage_usage_by_tenant {
            if let Some(quota) = usage.quota_bytes {
                let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
                let _ = writeln!(
                    out,
                    "ket_storage_quota_bytes{{tenant=\"{escaped}\"}} {quota}"
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP ket_gc_sweeps_total Total non-dry-run garbage collection sweeps per tenant."
        );
        let _ = writeln!(out, "# TYPE ket_gc_sweeps_total counter");
        for (tenant, gc) in &snap.gc_metrics_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_gc_sweeps_total{{tenant=\"{escaped}\"}} {}",
                gc.sweeps_total
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_gc_reclaimed_objects_total Total objects physically purged by GC per tenant."
        );
        let _ = writeln!(out, "# TYPE ket_gc_reclaimed_objects_total counter");
        for (tenant, gc) in &snap.gc_metrics_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_gc_reclaimed_objects_total{{tenant=\"{escaped}\"}} {}",
                gc.reclaimed_objects_total
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_gc_reclaimed_bytes_total Total bytes physically reclaimed by GC per tenant."
        );
        let _ = writeln!(out, "# TYPE ket_gc_reclaimed_bytes_total counter");
        for (tenant, gc) in &snap.gc_metrics_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_gc_reclaimed_bytes_total{{tenant=\"{escaped}\"}} {}",
                gc.reclaimed_bytes_total
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_gc_marked_objects Objects currently marked awaiting grace-window sweep per tenant."
        );
        let _ = writeln!(out, "# TYPE ket_gc_marked_objects gauge");
        for (tenant, gc) in &snap.gc_metrics_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_gc_marked_objects{{tenant=\"{escaped}\"}} {}",
                gc.marked_objects
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_gc_marked_bytes Bytes currently marked awaiting grace-window sweep per tenant."
        );
        let _ = writeln!(out, "# TYPE ket_gc_marked_bytes gauge");
        for (tenant, gc) in &snap.gc_metrics_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_gc_marked_bytes{{tenant=\"{escaped}\"}} {}",
                gc.marked_bytes
            );
        }

        let _ = writeln!(
            out,
            "# HELP ket_gc_shredded_scopes_total Total confidentiality scopes crypto-shredded per tenant."
        );
        let _ = writeln!(out, "# TYPE ket_gc_shredded_scopes_total counter");
        for (tenant, gc) in &snap.gc_metrics_by_tenant {
            let escaped = tenant.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "ket_gc_shredded_scopes_total{{tenant=\"{escaped}\"}} {}",
                gc.shredded_scopes_total
            );
        }
        self.redaction_snapshot().redact_text(&out)
    }

    fn next_hex_id(&self, width: usize) -> String {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ts = unix_now_nanos();
        let mixed = ts ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        if width == 32 {
            format!("{mixed:016x}{seq:016x}")
        } else {
            format!("{mixed:016x}")
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

#[derive(Debug, Default)]
struct FieldCollector {
    fields: BTreeMap<String, String>,
    u64_fields: BTreeMap<String, u64>,
    f64_fields: BTreeMap<String, f64>,
    bool_fields: BTreeMap<String, bool>,
}

impl Visit for FieldCollector {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.f64_fields.insert(field.name().to_string(), value);
        self.fields
            .insert(field.name().to_string(), format!("{value:.3}"));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_string(), value);
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if let Ok(u) = u64::try_from(value) {
            self.u64_fields.insert(field.name().to_string(), u);
        }
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bool_fields.insert(field.name().to_string(), value);
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

struct ActiveSpanData {
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    name: String,
    target: String,
    started_at: Instant,
    start_time_unix_nano: u64,
    attributes: BTreeMap<String, String>,
}

/// `tracing_subscriber::Layer` feeding spans and structured Ket telemetry events into a [`TelemetryCollector`].
#[derive(Debug, Clone)]
pub struct KetTelemetryLayer {
    collector: Arc<TelemetryCollector>,
}

impl KetTelemetryLayer {
    /// Construct a tracing layer backed by `collector`.
    pub const fn new(collector: Arc<TelemetryCollector>) -> Self {
        Self { collector }
    }
}

impl<S> Layer<S> for KetTelemetryLayer
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut visitor = FieldCollector::default();
        attrs.record(&mut visitor);

        let (trace_id, parent_span_id) = ctx
            .span(id)
            .and_then(|s| s.parent())
            .and_then(|parent| {
                parent
                    .extensions()
                    .get::<ActiveSpanData>()
                    .map(|d| (d.trace_id.clone(), Some(d.span_id.clone())))
            })
            .unwrap_or_else(|| (self.collector.next_hex_id(32), None));

        let data = ActiveSpanData {
            trace_id,
            span_id: self.collector.next_hex_id(16),
            parent_span_id,
            name: attrs.metadata().name().to_string(),
            target: attrs.metadata().target().to_string(),
            started_at: Instant::now(),
            start_time_unix_nano: unix_now_nanos(),
            attributes: visitor.fields,
        };
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(data);
        }
    }

    fn on_record(&self, id: &Id, values: &tracing::span::Record<'_>, ctx: Context<'_, S>) {
        let mut visitor = FieldCollector::default();
        values.record(&mut visitor);
        if let Some(span) = ctx.span(id) {
            if let Some(data) = span.extensions_mut().get_mut::<ActiveSpanData>() {
                data.attributes.extend(visitor.fields);
            }
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(&id) {
            let mut exts = span.extensions_mut();
            if let Some(data) = exts.remove::<ActiveSpanData>() {
                let elapsed = data.started_at.elapsed();
                let duration_ms = elapsed.as_secs_f64() * 1000.0;
                let end_time_unix_nano = data
                    .start_time_unix_nano
                    .saturating_add(elapsed.as_nanos() as u64);
                self.collector.record_span(OtlpSpanRecord {
                    trace_id: data.trace_id,
                    span_id: data.span_id,
                    parent_span_id: data.parent_span_id,
                    name: data.name,
                    target: data.target,
                    start_time_unix_nano: data.start_time_unix_nano,
                    end_time_unix_nano,
                    duration_ms,
                    attributes: data.attributes,
                });
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "ket.telemetry" {
            return;
        }
        let mut visitor = FieldCollector::default();
        event.record(&mut visitor);
        let Some(kind) = visitor.fields.get("event").map(String::as_str) else {
            return;
        };
        match kind {
            "frontier_solve" => {
                let duration_ms = visitor
                    .f64_fields
                    .get("duration_ms")
                    .copied()
                    .unwrap_or(0.0);
                let advanced = visitor
                    .u64_fields
                    .get("advanced_patches")
                    .copied()
                    .unwrap_or(0);
                let superpositions = visitor
                    .u64_fields
                    .get("superpositions")
                    .copied()
                    .unwrap_or(0);
                let causal = visitor
                    .u64_fields
                    .get("causal_conflicts")
                    .copied()
                    .unwrap_or(0);
                let structural = visitor
                    .u64_fields
                    .get("structural_conflicts")
                    .copied()
                    .unwrap_or(0);
                self.collector.record_solve(
                    duration_ms,
                    advanced,
                    superpositions,
                    causal,
                    structural,
                );
            }
            "witness_verify" => {
                let total_ms = visitor.f64_fields.get("total_ms").copied().unwrap_or(0.0);
                let typecheck_ms = visitor
                    .f64_fields
                    .get("typecheck_ms")
                    .copied()
                    .unwrap_or(0.0);
                let witnesses_ms = visitor
                    .f64_fields
                    .get("witnesses_ms")
                    .copied()
                    .unwrap_or(0.0);
                let projection_ms = visitor
                    .f64_fields
                    .get("projection_ms")
                    .copied()
                    .unwrap_or(0.0);
                let cache_hits = visitor.u64_fields.get("cache_hits").copied().unwrap_or(0);
                let cache_misses = visitor.u64_fields.get("cache_misses").copied().unwrap_or(0);
                let ok = visitor.bool_fields.get("ok").copied().unwrap_or(true);
                self.collector.record_verification(
                    total_ms,
                    typecheck_ms,
                    witnesses_ms,
                    projection_ms,
                    cache_hits,
                    cache_misses,
                    ok,
                );
            }
            "security_denial" => {
                let category = visitor
                    .fields
                    .get("category")
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                let actor = visitor
                    .fields
                    .get("actor")
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                let reason = visitor
                    .fields
                    .get("reason")
                    .cloned()
                    .unwrap_or_else(|| "denied".to_string());
                let tenant = visitor.fields.get("tenant").cloned();
                self.collector
                    .record_security_denial(category, actor, reason, tenant);
            }
            _ => {}
        }
    }
}

static STARTUP_PROFILE_STDERR: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static STARTUP_PROFILE_FILE: std::sync::OnceLock<Option<std::path::PathBuf>> =
    std::sync::OnceLock::new();
static STARTUP_PROFILE_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn startup_profile_stderr_enabled() -> bool {
    *STARTUP_PROFILE_STDERR.get_or_init(|| {
        std::env::var_os("KET_PROFILE_STARTUP")
            .is_some_and(|v| !v.is_empty() && v != "0" && v != "false")
    })
}

fn startup_profile_file() -> Option<&'static std::path::Path> {
    STARTUP_PROFILE_FILE
        .get_or_init(|| {
            std::env::var_os("KET_PROFILE_STARTUP_FILE")
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from)
        })
        .as_deref()
}

/// Returns `true` when `KET_PROFILE_STARTUP` or `KET_PROFILE_STARTUP_FILE` is active.
pub fn startup_profile_enabled() -> bool {
    startup_profile_stderr_enabled() || startup_profile_file().is_some()
}

/// Anchor the monotonic epoch used for `KET_PROFILE_STARTUP` phase timestamps.
pub fn startup_profile_mark_epoch() {
    if startup_profile_enabled() {
        let _ = STARTUP_PROFILE_EPOCH.get_or_init(Instant::now);
    }
}

/// Emit a structured JSON phase record when startup profiling is active.
pub fn startup_profile_span(phase: &str, start: Instant, detail: &str) {
    if !startup_profile_enabled() {
        return;
    }
    let epoch = *STARTUP_PROFILE_EPOCH.get_or_init(|| start);
    let end = Instant::now();
    let start_ms = start.saturating_duration_since(epoch).as_secs_f64() * 1000.0;
    let end_ms = end.saturating_duration_since(epoch).as_secs_f64() * 1000.0;
    let dur_ms = end.saturating_duration_since(start).as_secs_f64() * 1000.0;
    let record = json!({
        "pid": std::process::id(),
        "phase": phase,
        "start_ms": (start_ms * 100.0).round() / 100.0,
        "end_ms": (end_ms * 100.0).round() / 100.0,
        "dur_ms": (dur_ms * 100.0).round() / 100.0,
        "detail": detail,
    });
    if startup_profile_stderr_enabled() {
        eprintln!("KET_PROFILE {record}");
    }
    if let Some(path) = startup_profile_file() {
        use std::io::Write as _;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let mut line = record.to_string();
            line.push('\n');
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// RAII guard emitting a startup profile phase span on drop when profiling is enabled.
#[derive(Debug)]
pub struct StartupProfileSpan {
    phase: &'static str,
    start: Instant,
    detail: String,
}

impl Drop for StartupProfileSpan {
    fn drop(&mut self) {
        startup_profile_span(self.phase, self.start, &self.detail);
    }
}

/// Create a zero-overhead RAII startup profile span guard; `detail` is only evaluated when enabled.
pub fn startup_profile_guard(
    phase: &'static str,
    detail: impl FnOnce() -> String,
) -> Option<StartupProfileSpan> {
    if !startup_profile_enabled() {
        return None;
    }
    let start = Instant::now();
    let _ = STARTUP_PROFILE_EPOCH.get_or_init(|| start);
    Some(StartupProfileSpan {
        phase,
        start,
        detail: detail(),
    })
}
