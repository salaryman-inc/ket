use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn proposals_ci_fixture_exercises_tiers_strategies_cache_speculative_and_hosted() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "proposals",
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
        "ket bench --suite proposals --ci-fixture failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json_text = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let md_text = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert!(md_text.contains("## Suite Proposals"), "{md_text}");

    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["options"]["suite"], "proposals");
    let rows = report["rows"].as_array().unwrap();
    assert!(!rows.is_empty());

    let workloads: BTreeSet<&str> = rows.iter().filter_map(|r| r["workload"].as_str()).collect();
    for expected in [
        "Single-Track Disjoint",
        "Single-Track Overlapping",
        "Single-Track Mixed 10% Overlap",
        "Multi-Track (4) Disjoint",
        "Multi-Track (4) Overlapping",
        "Local Engine + Verification Cache",
        "Hosted Engine (Cold Hydrate + Refresh)",
    ] {
        assert!(
            workloads.contains(expected),
            "missing workload {expected}; saw {workloads:?}"
        );
    }

    let find = |workload: &str, size: usize, system: &str| {
        rows.iter()
            .find(|r| r["workload"] == workload && r["size"] == size && r["system"] == system)
            .unwrap_or_else(|| panic!("missing row ({workload}, {size}, {system})"))
    };

    let ref_100 = find("Single-Track Disjoint", 100, "reference");
    let opt_100 = find("Single-Track Disjoint", 100, "optimized");
    let spec_100 = find("Single-Track Disjoint", 100, "speculative-preview");

    assert_eq!(ref_100["metrics"]["base_materializations"], 100);
    assert!(
        opt_100["metrics"]["base_materializations"]
            .as_u64()
            .unwrap()
            <= 2,
        "optimized disjoint must reuse shared base: {opt_100}"
    );
    assert_eq!(opt_100["metrics"]["dependency_reused"], 100);
    assert_eq!(opt_100["metrics"]["proposal_evaluations"], 0);
    assert_eq!(opt_100["metrics"]["state_kind"], "confirmed");
    assert_eq!(spec_100["metrics"]["state_kind"], "speculative");
    assert_eq!(opt_100["metrics"]["parity_verified"], true);

    let cache_disjoint = find("Local Engine + Verification Cache", 100, "disjoint");
    assert!(
        cache_disjoint["metrics"]["verification_cache_hit_rate_pct"]
            .as_f64()
            .unwrap()
            > 90.0,
        "disjoint rebase must achieve high verification cache reuse: {cache_disjoint}"
    );

    let cache_overlap = find("Local Engine + Verification Cache", 100, "overlapping");
    assert_eq!(
        cache_overlap["metrics"]["verification_cache_hits"], 0,
        "overlapping contract change must invalidate verification cache: {cache_overlap}"
    );

    let hosted_100 = find("Hosted Engine (Cold Hydrate + Refresh)", 100, "disjoint");
    assert_eq!(hosted_100["metrics"]["dependency_reused"], 100);
    assert!(hosted_100["metrics"]["engine_p95_ms"].as_f64().unwrap() >= 0.0);
    assert!(
        hosted_100["metrics"]["network_loopback_10ms_p95_ms"]
            .as_f64()
            .unwrap()
            >= 5.0
    );
}
