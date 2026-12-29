use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn proxy_concurrency_ci_fixture_measures_serialized_and_parallel_reads() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "proxy-concurrency",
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
        "ket bench --suite proxy-concurrency --ci-fixture failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json_text = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let md_text = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert!(md_text.contains("## Suite Proxy Concurrency"), "{md_text}");
    assert!(!json_text.contains("privateKeyB64"));
    assert!(!json_text.contains("Bearer "));

    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["options"]["suite"], "proxy-concurrency");
    let rows = report["rows"].as_array().unwrap();
    assert!(!rows.is_empty());

    let workloads: BTreeSet<&str> = rows.iter().filter_map(|r| r["workload"].as_str()).collect();
    for expected in [
        "Proxy concurrent single reads",
        "Proxy concurrent grouped reads (#300)",
        "Proxy HoL isolation (search + fast read)",
    ] {
        assert!(
            workloads.contains(expected),
            "missing workload {expected}; saw {workloads:?}"
        );
    }

    let find_burst = |workload: &str, c: u64, rtt: u64| {
        rows.iter()
            .find(|r| {
                r["workload"] == workload
                    && r["metrics"]["concurrency"] == c
                    && r["metrics"]["injected_rtt_ms"] == rtt
            })
            .unwrap_or_else(|| panic!("missing row ({workload}, c={c}, rtt={rtt})"))
    };

    let c1_10ms = find_burst("Proxy concurrent single reads", 1, 10);
    let c4_10ms = find_burst("Proxy concurrent single reads", 4, 10);
    assert_eq!(c1_10ms["metrics"]["error_count"], 0);
    assert_eq!(c4_10ms["metrics"]["error_count"], 0);
    assert_eq!(c1_10ms["metrics"]["mode"], "serialized");
    assert_eq!(c4_10ms["metrics"]["mode"], "concurrent");
    assert!(
        c4_10ms["metrics"]["throughput_ops_s"].as_f64().unwrap()
            > c1_10ms["metrics"]["throughput_ops_s"].as_f64().unwrap() * 1.5,
        "expected concurrent c=4 at 10ms RTT to significantly beat serialized c=1: c1={c1_10ms}, c4={c4_10ms}"
    );

    let g1_10ms = find_burst("Proxy concurrent grouped reads (#300)", 1, 10);
    let g4_10ms = find_burst("Proxy concurrent grouped reads (#300)", 4, 10);
    assert_eq!(g1_10ms["metrics"]["error_count"], 0);
    assert_eq!(g4_10ms["metrics"]["error_count"], 0);
    assert!(
        g4_10ms["metrics"]["throughput_ops_s"].as_f64().unwrap()
            > g1_10ms["metrics"]["throughput_ops_s"].as_f64().unwrap() * 1.5,
        "expected concurrent grouped reads c=4 to beat serialized c=1: g1={g1_10ms}, g4={g4_10ms}"
    );
}
