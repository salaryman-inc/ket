//! OpenTelemetry OTLP/HTTP JSON trace exporter for [`TelemetryCollector`].

use ket_core::TelemetryCollector;

/// Export collected OpenTelemetry spans to an OTLP/HTTP JSON endpoint
/// (e.g. `http://127.0.0.1:4318/v1/traces`).
pub fn export_otlp_traces_http(
    collector: &TelemetryCollector,
    endpoint: &str,
) -> Result<(), String> {
    let payload = collector.to_otlp_trace_json();
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = config.into();
    let mut resp = agent
        .post(endpoint)
        .header("Content-Type", "application/json")
        .send_json(&payload)
        .map_err(|e| format!("OTLP export to {endpoint} failed: {e}"))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let body = resp
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| String::new());
        return Err(format!(
            "OTLP collector at {endpoint} returned HTTP {status}: {body}"
        ));
    }
    Ok(())
}
