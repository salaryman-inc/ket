use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn history_suite_ci_fixture_verifies_storage_parity_compaction_and_fsck() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "history",
            "--ci-fixture",
            "--out",
            "results",
            "--json",
            "--check-regressions",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ket bench --suite history --ci-fixture failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json_text = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let md_text = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert!(md_text.contains("## Suite History"), "{md_text}");

    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["options"]["suite"], "history");

    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 6);

    let workloads: BTreeSet<&str> = rows.iter().filter_map(|r| r["workload"].as_str()).collect();
    for expected in [
        "History growth (Rust single-file)",
        "History growth (Rust multi-file)",
        "History growth (Representative real history)",
    ] {
        assert!(
            workloads.contains(expected),
            "missing workload {expected}; saw {workloads:?}"
        );
    }

    for row in rows {
        let m = &row["metrics"];
        assert_eq!(m["edits_requested"], 5, "{row}");
        assert_eq!(m["accepted_edits"], 5, "{row}");
        assert_eq!(m["verification_failures"], 0, "{row}");
        assert_eq!(m["source_parity_ok"], true, "{row}");
        if row["system"] == "ket" {
            assert_eq!(m["fsck_ok"], true, "{row}");
            assert_eq!(m["historical_checkout_ok"], true, "{row}");
            assert!(
                m["sealed_log_entries"].as_u64().unwrap() >= 5,
                "expected at least 5 sealed log entries in {row}"
            );
            let pre = m["pre_delta_bytes"].as_u64().unwrap();
            let post = m["post_delta_bytes"].as_u64().unwrap();
            assert!(
                post < pre,
                "expected post-maintenance delta ({post}) < pre-maintenance delta ({pre}) in {row}"
            );
        }
    }
}
