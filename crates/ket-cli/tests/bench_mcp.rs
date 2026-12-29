use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn mcp_ci_fixture_exercises_transports_phases_latency_and_faults() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "mcp",
            "--ci-fixture",
            "--samples",
            "2",
            "--out",
            "results",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ket bench --suite mcp --ci-fixture failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json_text = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let md_text = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert!(md_text.contains("## Suite MCP"), "{md_text}");

    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["options"]["suite"], "mcp");
    assert_eq!(report["options"]["ci_fixture"], true);
    let rows = report["rows"].as_array().unwrap();
    assert!(!rows.is_empty());

    let workloads: BTreeSet<&str> = rows.iter().filter_map(|r| r["workload"].as_str()).collect();
    for expected in [
        "Startup",
        "Ping",
        "Search",
        "Read",
        "Check",
        "Signed land",
        "Atomic batch",
        "Subscription catch-up",
        "Concurrent agents",
        "Errors and timeouts",
    ] {
        assert!(
            workloads.contains(expected),
            "missing workload {expected}; saw {workloads:?}"
        );
    }

    let systems: BTreeSet<&str> = rows.iter().filter_map(|r| r["system"].as_str()).collect();
    for expected in [
        "stdio-unauth-control",
        "stdio-signed",
        "http-direct-unauth-control",
        "http-direct-signed",
        "agent-proxy",
        "sdk-rust",
    ] {
        assert!(
            systems.contains(expected),
            "missing system {expected}; saw {systems:?}"
        );
    }

    for row in rows {
        let m = &row["metrics"];
        assert!(m["auth_label"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(m["cache_state"].as_str().is_some_and(|s| !s.is_empty()));
        if m["ok_count"].as_u64().unwrap_or(0) > 0 {
            let p50 = m["p50_us"].as_f64().unwrap();
            let p95 = m["p95_us"].as_f64().unwrap();
            let p99 = m["p99_us"].as_f64().unwrap();
            assert!(
                p50 >= 0.0 && p50 <= p95 && p95 <= p99,
                "invalid percentile ordering in {row}"
            );
            assert!(m["throughput_ops_s"].as_f64().unwrap() > 0.0);
        }
    }

    let find_row = |workload: &str, system: &str, rtt: u64, cache: &str| {
        rows.iter()
            .find(|r| {
                r["workload"] == workload
                    && r["system"] == system
                    && r["metrics"]["injected_rtt_ms"] == rtt
                    && r["metrics"]["cache_state"] == cache
            })
            .unwrap_or_else(|| {
                panic!("missing row ({workload}, {system}, rtt={rtt}, cache={cache})")
            })
    };

    let ping_baseline = find_row("Ping", "sdk-rust", 0, "warm");
    let ping_delayed = find_row("Ping", "sdk-rust", 10, "warm");
    assert_eq!(ping_baseline["metrics"]["ok_count"], 2);
    assert_eq!(ping_delayed["metrics"]["ok_count"], 2);
    assert!(
        ping_delayed["metrics"]["p50_us"].as_f64().unwrap()
            > ping_baseline["metrics"]["p50_us"].as_f64().unwrap() + 5_000.0,
        "expected controlled 10ms RTT injection to raise latency: 0ms={} 10ms={}",
        ping_baseline["metrics"]["p50_us"],
        ping_delayed["metrics"]["p50_us"]
    );

    let land_sdk = find_row("Signed land", "sdk-rust", 0, "warm");
    assert_eq!(land_sdk["metrics"]["ok_count"], 2);
    assert!(
        land_sdk["metrics"]["round_trips"].as_f64().unwrap() >= 2.0,
        "signed land must require at least 2 round trips: {land_sdk}"
    );
    assert!(
        land_sdk["metrics"]["signing_us"].as_f64().unwrap() > 0.0,
        "signed land must measure ML-DSA-87 signing time: {land_sdk}"
    );
    assert!(
        land_sdk["metrics"]["storage_us"].as_f64().unwrap() > 0.0,
        "signed land must measure storage/snapshot time: {land_sdk}"
    );

    let batch_sdk = find_row("Atomic batch", "sdk-rust", 0, "warm");
    assert_eq!(batch_sdk["metrics"]["ok_count"], 2);
    assert_eq!(batch_sdk["metrics"]["batch_symbols"], 3);

    let sub_sdk = find_row("Subscription catch-up", "sdk-rust", 0, "warm");
    assert!(sub_sdk["metrics"]["ok_count"].as_u64().unwrap() >= 1);

    let conc_sdk = find_row("Concurrent agents", "sdk-rust", 0, "warm");
    assert_eq!(conc_sdk["metrics"]["agents"], 2);
    assert_eq!(conc_sdk["metrics"]["ok_count"], 2);

    let denied = find_row("Errors and timeouts", "sdk-rust-access-denied", 0, "warm");
    assert!(denied["metrics"]["error_count"].as_u64().unwrap() >= 1);
    assert_eq!(denied["metrics"]["ok_count"], 0);

    let timed_out = find_row("Errors and timeouts", "sdk-rust-timeout", 300, "warm");
    assert!(timed_out["metrics"]["timeout_count"].as_u64().unwrap() >= 1);
    assert_eq!(timed_out["metrics"]["ok_count"], 0);

    let details = &report["mcp_details"];
    assert!(!details["redacted_raw_samples"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(!json_text.contains("privateKeyB64"));
    assert!(!json_text.contains("Bearer "));
}
