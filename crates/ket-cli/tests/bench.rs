use serde_json::Value;
use std::fs;
use std::process::Command;

fn run(args: &[&str]) -> (Value, String) {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args(["bench", "--out", "results", "--json"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.path().join(".ket").exists());
    assert!(!dir.path().join(".git").exists());
    let json = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let markdown = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert_eq!(json, String::from_utf8(output.stdout).unwrap().trim_end());
    (serde_json::from_str(&json).unwrap(), markdown)
}

fn metrics<'a>(report: &'a Value, name: &str, system: &str, size: usize) -> &'a Value {
    let row = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["workload"] == name && r["system"] == system && r["size"] == size)
        .unwrap();
    &row["metrics"]
}

#[test]
fn scale_ceiling_projection_witnesses_and_checkpoint() {
    let (report, md) = run(&[
        "--suite",
        "b",
        "--max-nodes",
        "1001",
        "--samples",
        "3",
        "--max-patches",
        "9",
    ]);
    assert!(md.contains("## Suite B") && !md.contains("## Suite A"));
    assert!(!md.contains("## Track A") && !md.contains("## Track B"));
    assert_eq!(report["options"]["suite"], "b");
    assert!(report["options"].get("track").is_none());
    for row in report["rows"].as_array().unwrap() {
        assert_eq!(row["suite"], "b");
        assert!(row.get("track").is_none());
    }
    assert_eq!(md.matches("### Nodes\n").count(), 1);
    assert_eq!(report["schema_version"], 1);
    assert!(report["rows"].as_array().unwrap().len() >= 16);
    for n in [1000, 1001] {
        let solve = metrics(&report, "Nodes", "ket", n);
        for key in ["clone", "single_solve", "multi_solve", "apply"] {
            let p50 = solve[format!("{key}_p50_us")].as_f64().unwrap();
            assert!(p50 >= 0.0 && p50 <= solve[format!("{key}_p99_us")].as_f64().unwrap());
        }
        let diff = metrics(&report, "Merkle diff and projection", "ket", n);
        assert_eq!(diff["changed"], 5);
        assert_eq!(diff["projected_files"], 5);
        assert!((5..1000).contains(&diff["visited"].as_u64().unwrap()));
        let cone = metrics(&report, "Dirty cone", "ket", n);
        assert_eq!(cone["executed"], 5);
        assert_eq!(cone["examined_candidates"], 5);
        assert_eq!(cone["available"], n.div_ceil(50));
        let prep = metrics(&report, "Signer preparation", "ket", n);
        let full = prep["full_graph_bytes"].as_u64().unwrap();
        let cold = prep["cold_bytes"].as_u64().unwrap();
        let cached = prep["cached_bytes"].as_u64().unwrap();
        assert!(full > cold * 50, "expected >50x reduction: {prep}");
        assert!(cached < cold, "expected cached < cold: {prep}");
        let cp = metrics(&report, "Checkpoint storage", "ket", n);
        let full_bytes = cp["full_bytes"].as_u64().unwrap();
        let delta_bytes = cp["delta_bytes"].as_u64().unwrap();
        assert!(
            full_bytes > delta_bytes * 10,
            "expected >10x checkpoint write byte reduction: {cp}"
        );
        assert!(cp["delta_hydrate_us"].as_f64().unwrap() >= 0.0);
        for sys in ["ket-py", "ket-rs"] {
            let ver = metrics(&report, "Incremental verification", sys, n);
            let cold_ms = ver["cold_ms"].as_f64().unwrap();
            let warm_p50_ms = ver["warm_p50_ms"].as_f64().unwrap();
            let cache_hit_p50_ms = ver["cache_hit_p50_ms"].as_f64().unwrap();
            let cache_hit_p99_ms = ver["cache_hit_p99_ms"].as_f64().unwrap();
            let cache_hit_speedup = ver["cache_hit_speedup"].as_f64().unwrap();
            assert!(cold_ms > 0.0 && warm_p50_ms > 0.0, "{sys}: {ver}");
            assert!(
                warm_p50_ms <= ver["warm_p99_ms"].as_f64().unwrap(),
                "{sys}: {ver}"
            );
            assert!(
                cache_hit_p50_ms >= 0.0 && cache_hit_p50_ms <= cache_hit_p99_ms,
                "{sys}: {ver}"
            );
            assert!(
                cache_hit_p50_ms < cold_ms && cache_hit_speedup > 1.0,
                "{sys}: expected cache hit faster than cold: {ver}"
            );
        }
    }
    assert_eq!(
        metrics(&report, "History", "ket", 9)["checkpoint_entries"],
        9
    );
    assert!(
        metrics(&report, "History", "Git", 9)["pack_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[test]
fn zero_workloads_are_invalid() {
    let home = tempfile::tempdir().unwrap();
    for arg in ["--samples", "--max-nodes", "--max-patches"] {
        let out = Command::new(env!("CARGO_BIN_EXE_ket"))
            .env("KET_HOME", home.path())
            .env_remove("KET_SIGNING_KEY")
            .args(["bench", arg, "0"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
    }
}

#[test]
fn legacy_bench_track_flag_is_rejected_and_help_uses_suite() {
    let home = tempfile::tempdir().unwrap();
    let legacy = Command::new(env!("CARGO_BIN_EXE_ket"))
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args(["bench", "--track", "b"])
        .output()
        .unwrap();
    assert_eq!(legacy.status.code(), Some(2));
    let help = Command::new(env!("CARGO_BIN_EXE_ket"))
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args(["bench", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("--suite"), "{stdout}");
    assert!(stdout.contains("Suite A"), "{stdout}");
    assert!(!stdout.contains("--track"), "{stdout}");
    assert!(!stdout.contains("Track A"), "{stdout}");
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "run the full comparison with cargo test --release"
)]
fn two_suite_comparison() {
    let (report, md) = run(&[]);
    assert!(md.contains("## Suite A") && md.contains("## Suite B"));
    assert!(!md.contains("## Track A") && !md.contains("## Track B"));
    assert_eq!(report["options"]["suite"], "all");
    assert!(md.contains("skipped (enable with --jj)"));
    for size in [5, 20, 50] {
        assert_eq!(
            metrics(&report, "Concurrent agents", "ket", size)["blocked_batches"],
            0
        );
        assert!(
            metrics(&report, "Concurrent agents", "Git", size)["manual_interventions"]
                .as_u64()
                .unwrap()
                > 0
        );
    }
    assert_eq!(
        metrics(&report, "Stale caller", "ket", 2)["causal_catch_pct"],
        100
    );
    assert_eq!(
        metrics(&report, "Stale caller", "Git", 2)["escape_pct"],
        100
    );
    for system in ["ket", "Git"] {
        assert_eq!(
            metrics(&report, "Actor excision", system, 56)["preserved"],
            50
        );
        assert_eq!(
            metrics(&report, "Proposal drift", system, 10)["refreshes"],
            200
        );
    }
    println!("{md}\n{}", serde_json::to_string_pretty(&report).unwrap());
}
