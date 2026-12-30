import test from "node:test";
import assert from "node:assert/strict";
import { evaluateProjectionReport } from "./verify.mjs";

function makeHealthyReport() {
  const digestA = "a".repeat(128);
  const digestB = "b".repeat(128);
  const makeRow = (workload, size, system, targetedUs, fullUs, affected = 1) => ({
    suite: "projection",
    workload,
    size,
    system,
    metrics: {
      corpus_kind: "synthetic",
      corpus_label: `synthetic-${size}`,
      graph_nodes: size * 10,
      modules: size,
      affected_modules: affected,
      trials: 9,
      bind_p50_us: 130,
      patch_p50_us: 15,
      targeted_p50_us: targetedUs,
      targeted_p95_us: targetedUs * 1.4,
      targeted_p99_us: targetedUs * 1.6,
      targeted_max_us: targetedUs * 1.8,
      full_p50_us: fullUs,
      remove_targeted_p50_us: targetedUs * 0.9,
      remove_full_p50_us: fullUs,
      targeted_vs_full_speedup: fullUs / targetedUs,
      targeted_pct_of_full: (targetedUs / fullUs) * 100,
      targeted_p99_pct_of_full: ((targetedUs * 1.6) / fullUs) * 100,
      remove_vs_full_speedup: fullUs / (targetedUs * 0.9),
      remove_pct_of_full: ((targetedUs * 0.9) / fullUs) * 100,
      bind_pct_of_full: (130 / fullUs) * 100,
      patch_pct_of_full: (15 / fullUs) * 100,
      byte_parity_failures: 0,
      exact_addition_failures: 0,
      untouched_module_diffs: 0,
      restoration_failures: 0,
      all_checks_passed: true,
    },
  });

  return {
    schema_version: 1,
    environment: {
      "build profile": "release",
      "debug assertions": "false",
      "workers pinned": "true",
      "pinned rust worker sha512": digestA,
      "pinned ts worker sha512": digestB,
    },
    rows: [
      makeRow("Single-module addition & removal", 40, "rust", 260, 12000, 1),
      makeRow("Single-module addition & removal", 120, "rust", 270, 36000, 1),
      makeRow("Single-module addition & removal", 400, "rust", 275, 115000, 1),
      makeRow("Single-module addition & removal", 40, "ts", 170, 15000, 1),
      makeRow("Single-module addition & removal", 120, "ts", 180, 45000, 1),
      makeRow("Single-module addition & removal", 400, "ts", 185, 146000, 1),
      makeRow("Cross-file symbol rename", 40, "rust", 520, 12000, 3),
      makeRow("Cross-file symbol rename", 400, "rust", 540, 115000, 3),
    ],
  };
}

test("healthy release pinned multi-tier report passes all relative checks", () => {
  const report = makeHealthyReport();
  const res = evaluateProjectionReport(report, { requireReleasePinned: true });
  assert.equal(res.passed, true, `unexpected failures: ${res.failures.join("; ")}`);
  assert(res.checks.some((c) => c.kind === "cross-tier-scaling" && c.passed));
  assert(res.checks.some((c) => c.kind === "relative-speedup" && c.passed));
});

test("detects correctness regressions (byte parity, untouched modules, restoration)", () => {
  for (const field of ["byte_parity_failures", "untouched_module_diffs", "restoration_failures"]) {
    const report = makeHealthyReport();
    report.rows[0].metrics[field] = 1;
    const res = evaluateProjectionReport(report);
    assert.equal(res.passed, false, `expected failure for ${field}`);
    assert(res.failures.some((f) => f.includes("correctness:")));
  }
});

test("detects O(N) targeted projection regression via relative speedup and scaling slope", () => {
  const report = makeHealthyReport();
  const row400 = report.rows.find(
    (r) => r.workload === "Single-module addition & removal" && r.system === "rust" && r.size === 400,
  );
  row400.metrics.targeted_p50_us = 18000;
  row400.metrics.targeted_p95_us = 19000;
  row400.metrics.targeted_p99_us = 20000;
  row400.metrics.targeted_max_us = 21000;
  row400.metrics.targeted_pct_of_full = (18000 / 115000) * 100;
  row400.metrics.targeted_p99_pct_of_full = (20000 / 115000) * 100;
  row400.metrics.targeted_vs_full_speedup = 115000 / 18000;

  const res = evaluateProjectionReport(report);
  assert.equal(res.passed, false);
  assert(res.failures.some((f) => f.includes("relative speedup:")));
  assert(res.failures.some((f) => f.includes("scaling slope:")));
});

test("detects material baseline relative regression while ignoring tiny sub-floor jitter", () => {
  const baseline = makeHealthyReport();
  const current = makeHealthyReport();
  const row = current.rows.find(
    (r) => r.workload === "Single-module addition & removal" && r.system === "ts" && r.size === 40,
  );
  row.metrics.targeted_pct_of_full = baseline.rows[3].metrics.targeted_pct_of_full * 3.0;

  const res = evaluateProjectionReport(current, {
    baseline,
    maxRegressionFactor: 2.0,
  });
  assert.equal(res.passed, false);
  assert(res.failures.some((f) => f.includes("baseline targeted_pct_of_full:")));

  const noisyCurrent = makeHealthyReport();
  const tinyRow = noisyCurrent.rows.find(
    (r) => r.workload === "Single-module addition & removal" && r.system === "ts" && r.size === 400,
  );
  tinyRow.metrics.targeted_pct_of_full = 0.35;
  const noisyRes = evaluateProjectionReport(noisyCurrent, {
    baseline,
    maxRegressionFactor: 2.0,
  });
  assert.equal(noisyRes.passed, true, `sub-floor jitter should not fail: ${noisyRes.failures.join("; ")}`);
});

test("rejects unpinned or debug builds when requireReleasePinned is enabled", () => {
  const report = makeHealthyReport();
  report.environment["build profile"] = "debug";
  report.environment["debug assertions"] = "true";
  report.environment["workers pinned"] = "false";
  const res = evaluateProjectionReport(report, { requireReleasePinned: true });
  assert.equal(res.passed, false);
  assert(res.failures.some((f) => f.includes("release-build-profile")));
  assert(res.failures.some((f) => f.includes("workers-pinned")));
});
