use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn projection_ci_fixture_exercises_all_workloads_parity_and_baseline_regression_detection() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "projection",
            "--ci-fixture",
            "--samples",
            "2",
            "--out",
            "results",
            "--json",
            "--check-regressions",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ket bench --suite projection --ci-fixture failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json_text = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let md_text = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert!(md_text.contains("## Suite Projection"), "{md_text}");
    assert!(
        md_text.contains("### Projection Regression Checks"),
        "{md_text}"
    );

    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["options"]["suite"], "projection");
    assert_eq!(report["projection_checks"]["passed"], true);

    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 16);

    let workloads: BTreeSet<&str> = rows.iter().filter_map(|r| r["workload"].as_str()).collect();
    for expected in [
        "Single-module addition & removal",
        "Cross-file symbol rename",
        "Cross-file dependency edit",
        "Cross-file symbol move",
    ] {
        assert!(
            workloads.contains(expected),
            "missing workload {expected}; saw {workloads:?}"
        );
    }

    for row in rows {
        let m = &row["metrics"];
        assert_eq!(m["all_checks_passed"], true, "failed checks in {row}");
        assert_eq!(m["byte_parity_failures"], 0, "parity failure in {row}");
        assert_eq!(m["untouched_module_diffs"], 0, "untouched diff in {row}");
        assert_eq!(m["restoration_failures"], 0, "restoration failure in {row}");
        let p50 = m["targeted_p50_us"].as_f64().unwrap();
        let p95 = m["targeted_p95_us"].as_f64().unwrap();
        let p99 = m["targeted_p99_us"].as_f64().unwrap();
        let max = m["targeted_max_us"].as_f64().unwrap();
        assert!(
            p50 >= 0.0 && p50 <= p95 && p95 <= p99 && p99 <= max,
            "invalid percentile ordering in {row}"
        );
    }

    let mut fake_baseline = report.clone();
    for row in fake_baseline["rows"].as_array_mut().unwrap() {
        if row["workload"] == "Single-module addition & removal" {
            row["metrics"]["targeted_pct_of_full"] = serde_json::json!(0.01);
        }
    }
    let baseline_path = dir.path().join("fake-baseline.json");
    fs::write(
        &baseline_path,
        serde_json::to_string_pretty(&fake_baseline).unwrap(),
    )
    .unwrap();

    let regressed = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "projection",
            "--ci-fixture",
            "--samples",
            "1",
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--max-regression-factor",
            "1.5",
            "--out",
            "regressed",
            "--check-regressions",
        ])
        .output()
        .unwrap();
    assert!(
        !regressed.status.success(),
        "expected artificial baseline regression to fail --check-regressions"
    );
    let regressed_json: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("regressed/bench.json")).unwrap())
            .unwrap();
    assert_eq!(regressed_json["projection_checks"]["passed"], false);
    assert!(
        !regressed_json["projection_checks"]["failures"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn projection_external_corpus_mode_never_modifies_original_files() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let rs_dir = dir.path().join("rs_sample");
    let ts_dir = dir.path().join("ts_sample");
    fs::create_dir_all(&rs_dir).unwrap();
    fs::create_dir_all(&ts_dir).unwrap();

    let mut original_rust = Vec::new();
    let mut original_typescript = Vec::new();
    for idx in 0..4usize {
        let rs_path = rs_dir.join(format!("mod_{idx}.rs"));
        let rs_body = format!(
            "// sample {idx}\npub fn rs_fn_{idx}(x: i64) -> i64 {{\n    x + {}\n}}\n",
            idx + 1
        );
        fs::write(&rs_path, &rs_body).unwrap();
        original_rust.push((rs_path, rs_body));

        let ts_path = ts_dir.join(format!("mod_{idx}.ts"));
        let ts_body = format!(
            "/* sample {idx} */\nexport function tsFn{idx}(x: number): number {{\n  return x + {};\n}}\n",
            idx + 1
        );
        fs::write(&ts_path, &ts_body).unwrap();
        original_typescript.push((ts_path, ts_body));
    }

    let corpus_arg = format!("rs={},ts={}", rs_dir.display(), ts_dir.display());
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args([
            "bench",
            "--suite",
            "projection",
            "--corpus",
            &corpus_arg,
            "--samples",
            "1",
            "--out",
            "corpus-out",
            "--json",
            "--check-regressions",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "external corpus benchmark failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("corpus-out/bench.json")).unwrap())
            .unwrap();
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["workload"], "Corpus single-module addition & removal");
        assert_eq!(row["metrics"]["all_checks_passed"], true);
        assert_eq!(row["metrics"]["byte_parity_failures"], 0);
        assert_eq!(row["metrics"]["untouched_module_diffs"], 0);
        assert_eq!(row["metrics"]["restoration_failures"], 0);
    }

    for (path, expected) in original_rust.into_iter().chain(original_typescript) {
        assert_eq!(fs::read_to_string(&path).unwrap(), expected);
    }
    assert_eq!(fs::read_dir(&rs_dir).unwrap().count(), 4);
    assert_eq!(fs::read_dir(&ts_dir).unwrap().count(), 4);
}
