//! OpenTelemetry OTLP/HTTP JSON trace exporter for [`TelemetryCollector`] with central
//! secret and `OpaqueScope` redaction.

use ket_core::{RedactionRegistry, TelemetryCollector};
use serde_json::Value;

/// Build a redacted OTLP/JSON `ExportTraceServiceRequest` payload from `collector`, optionally
/// applying an additional [`RedactionRegistry`] before serialization/export.
pub fn build_redacted_otlp_payload(
    collector: &TelemetryCollector,
    extra_redaction: Option<&RedactionRegistry>,
) -> Value {
    let mut payload = collector.to_otlp_trace_json();
    if let Some(reg) = extra_redaction {
        reg.redact_json_value(&mut payload);
    }
    payload
}

/// Export collected OpenTelemetry spans to an OTLP/HTTP JSON endpoint
/// (e.g. `http://127.0.0.1:4318/v1/traces`) after applying the central redaction boundary.
pub fn export_otlp_traces_http(
    collector: &TelemetryCollector,
    endpoint: &str,
) -> Result<(), String> {
    export_otlp_traces_http_with_redaction(collector, endpoint, None)
}

/// Export collected OpenTelemetry spans to an OTLP/HTTP JSON endpoint after applying both the
/// collector's redaction boundary and any caller-supplied `extra_redaction` registry.
pub fn export_otlp_traces_http_with_redaction(
    collector: &TelemetryCollector,
    endpoint: &str,
    extra_redaction: Option<&RedactionRegistry>,
) -> Result<(), String> {
    let mut combined = collector.redaction_snapshot();
    if let Some(extra) = extra_redaction {
        combined.merge(extra);
    }
    let payload = build_redacted_otlp_payload(collector, Some(&combined));
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = config.into();
    let mut resp = agent
        .post(endpoint)
        .header("Content-Type", "application/json")
        .send_json(&payload)
        .map_err(|e| combined.redact_text(&format!("OTLP export to {endpoint} failed: {e}")))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let body = resp
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| String::new());
        return Err(combined.redact_text(&format!(
            "OTLP collector at {endpoint} returned HTTP {status}: {body}"
        )));
    }
    Ok(())
}
