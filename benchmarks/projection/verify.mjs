import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const SHA512_HEX_RE = /^[0-9a-f]{128}$/i;
const BASELINE_RATIO_FLOOR_PCT = 0.5;

export function evaluateProjectionReport(
  report,
  {
    baseline = null,
    requireReleasePinned = false,
    maxRegressionFactor = 2.0,
  } = {},
) {
  const failures = [];
  const checks = [];

  const record = (name, kind, passed, observed, threshold, detail) => {
    if (!passed) {
      failures.push(`${name}: observed ${observed}, threshold ${threshold} (${detail})`);
    }
    checks.push({ name, kind, passed, observed, threshold, detail });
  };

  if (!report || typeof report !== "object") {
    record("report-schema", "schema", false, "non-object", "JSON object", "top-level report");
    return { passed: false, checks, failures };
  }

  record(
    "schema-version",
    "schema",
    report.schema_version === 1,
    String(report.schema_version),
    "1",
    "ket bench JSON schema version",
  );

  const env = report.environment ?? {};
  if (requireReleasePinned) {
    record(
      "release-build-profile",
      "environment",
      env["build profile"] === "release" && env["debug assertions"] === "false",
      `profile=${env["build profile"]}, debug=${env["debug assertions"]}`,
      "profile=release, debug=false",
      "nightly/manual benchmark must use release build",
    );
    record(
      "workers-pinned",
      "environment",
      env["workers pinned"] === "true" &&
        SHA512_HEX_RE.test(env["pinned rust worker sha512"] ?? "") &&
        SHA512_HEX_RE.test(env["pinned ts worker sha512"] ?? ""),
      `pinned=${env["workers pinned"]}, rs=${Boolean(env["pinned rust worker sha512"])}, ts=${Boolean(env["pinned ts worker sha512"])}`,
      "workers pinned with 128-hex SHA-512 digests",
      "standalone Rust and TypeScript workers must be SHA-512 pinned",
    );
  }

  const rows = Array.isArray(report.rows)
    ? report.rows.filter((r) => r.suite === "projection")
    : [];
  record(
    "projection-rows-present",
    "schema",
    rows.length > 0,
    String(rows.length),
    "> 0",
    "projection suite rows",
  );

  for (const row of rows) {
    const m = row.metrics ?? {};
    const label = m.corpus_label ?? "unknown";
    const id = `${row.workload} [${row.system} ${label} n=${row.size}]`;

    const bp = Number(m.byte_parity_failures ?? 1);
    const untouched = Number(m.untouched_module_diffs ?? 1);
    const restore = Number(m.restoration_failures ?? 1);
    const exact = Number(m.exact_addition_failures ?? 0);
    const allOk = m.all_checks_passed === true;

    record(
      `correctness: ${id}`,
      "correctness",
      allOk && bp === 0 && untouched === 0 && restore === 0 && exact === 0,
      `parity_err=${bp}, untouched_diff=${untouched}, restore_err=${restore}, exact_err=${exact}`,
      "all zero",
      "byte parity, untouched modules, and restoration invariants",
    );

    const p50 = Number(m.targeted_p50_us ?? NaN);
    const p95 = Number(m.targeted_p95_us ?? NaN);
    const p99 = Number(m.targeted_p99_us ?? NaN);
    const max = Number(m.targeted_max_us ?? NaN);
    record(
      `percentiles: ${id}`,
      "schema",
      Number.isFinite(p50) &&
        Number.isFinite(p95) &&
        Number.isFinite(p99) &&
        Number.isFinite(max) &&
        p50 >= 0 &&
        p50 <= p95 &&
        p95 <= p99 &&
        p99 <= max,
      `p50=${p50}, p95=${p95}, p99=${p99}, max=${max}`,
      "0 <= p50 <= p95 <= p99 <= max",
      "median and tail timing monotonicity",
    );

    const affected = Math.max(1, Number(m.affected_modules ?? 1));
    if (Number(row.size) >= 40) {
      const targetedPct = Number(m.targeted_pct_of_full ?? 100);
      const maxPct = Math.min(45.0, Math.max(2.5, (12.0 * affected / Number(row.size)) * 100.0));
      record(
        `relative speedup: ${id}`,
        "relative-speedup",
        targetedPct <= maxPct,
        `${targetedPct.toFixed(3)}% of full`,
        `<= ${maxPct.toFixed(3)}% of full`,
        `speedup=${Number(m.targeted_vs_full_speedup ?? 0).toFixed(1)}x`,
      );

      const p99Pct = Number(m.targeted_p99_pct_of_full ?? 100);
      const maxP99Pct = Math.min(60.0, maxPct * 4.0);
      record(
        `tail bound: ${id}`,
        "tail-bound",
        p99Pct <= maxP99Pct,
        `p99 ${p99Pct.toFixed(3)}% of full p50`,
        `<= ${maxP99Pct.toFixed(3)}% of full p50`,
        "targeted tail remains well below full projection",
      );

      if (m.remove_pct_of_full !== undefined && m.remove_pct_of_full !== null) {
        const rmPct = Number(m.remove_pct_of_full);
        record(
          `removal speedup: ${id}`,
          "relative-speedup",
          rmPct <= maxPct,
          `${rmPct.toFixed(3)}% of full`,
          `<= ${maxPct.toFixed(3)}% of full`,
          `remove speedup=${Number(m.remove_vs_full_speedup ?? 0).toFixed(1)}x`,
        );
      }
    }
  }

  const syntheticGroups = new Map();
  for (const row of rows) {
    if (row.metrics?.corpus_kind !== "synthetic") {
      continue;
    }
    const key = `${row.workload}\0${row.system}`;
    if (!syntheticGroups.has(key)) {
      syntheticGroups.set(key, []);
    }
    syntheticGroups.get(key).push(row);
  }

  for (const [key, group] of syntheticGroups.entries()) {
    const [workload, system] = key.split("\0");
    group.sort((a, b) => Number(a.size) - Number(b.size));
    if (group.length < 2) {
      continue;
    }
    const small = group[0];
    const large = group[group.length - 1];
    if (Number(large.size) < Number(small.size) * 4) {
      continue;
    }

    const smallPct = Number(small.metrics.targeted_pct_of_full ?? 0);
    const largePct = Number(large.metrics.targeted_pct_of_full ?? 100);
    if (smallPct > 0) {
      const slope = largePct / smallPct;
      record(
        `scaling slope: ${workload} [${system} ${small.size}->${large.size}]`,
        "cross-tier-scaling",
        slope <= 0.45,
        `${slope.toFixed(3)} (${smallPct.toFixed(3)}% -> ${largePct.toFixed(3)}%)`,
        "<= 0.450",
        "targeted/full fraction must shrink sublinearly across size tiers",
      );
    }

    for (const [metric, label, threshold] of [
      ["bind_pct_of_full", "bind scaling", 0.55],
      ["patch_pct_of_full", "patch scaling", 0.55],
    ]) {
      const sVal = small.metrics[metric];
      const lVal = large.metrics[metric];
      if (typeof sVal === "number" && typeof lVal === "number" && sVal > 0) {
        const slope = lVal / sVal;
        record(
          `${label}: ${workload} [${system} ${small.size}->${large.size}]`,
          "cross-tier-scaling",
          slope <= threshold,
          `${slope.toFixed(3)} (${sVal.toFixed(3)}% -> ${lVal.toFixed(3)}%)`,
          `<= ${threshold.toFixed(3)}`,
          `${metric} must shrink sublinearly across size tiers`,
        );
      }
    }
  }

  if (baseline && Array.isArray(baseline.rows)) {
    for (const row of rows) {
      const curLabel = row.metrics?.corpus_label ?? "";
      const baseRow = baseline.rows.find(
        (br) =>
          br.workload === row.workload &&
          br.system === row.system &&
          Number(br.size) === Number(row.size) &&
          (br.metrics?.corpus_label ?? "") === curLabel,
      );
      if (!baseRow) {
        continue;
      }
      for (const metric of [
        "targeted_pct_of_full",
        "remove_pct_of_full",
        "bind_pct_of_full",
        "patch_pct_of_full",
      ]) {
        const cur = row.metrics?.[metric];
        const prev = baseRow.metrics?.[metric];
        if (typeof cur !== "number" || typeof prev !== "number") {
          continue;
        }
        const factor = cur / Math.max(prev, 0.05);
        const regressed = cur > BASELINE_RATIO_FLOOR_PCT && factor > maxRegressionFactor;
        record(
          `baseline ${metric}: ${row.workload} [${row.system} ${curLabel} n=${row.size}]`,
          "baseline-relative",
          !regressed,
          `${cur.toFixed(3)}% vs base ${prev.toFixed(3)}% (${factor.toFixed(2)}x)`,
          `<= ${maxRegressionFactor.toFixed(2)}x (or <= ${BASELINE_RATIO_FLOOR_PCT.toFixed(2)}%)`,
          "normalized ratio compared against baseline report",
        );
      }
    }
  }

  return {
    passed: failures.length === 0,
    checks,
    failures,
  };
}

function runCli() {
  const args = process.argv.slice(2);
  let reportPath = null;
  let baselinePath = null;
  let requireReleasePinned = false;
  let maxRegressionFactor = 2.0;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--require-release-pinned") {
      requireReleasePinned = true;
    } else if (arg === "--baseline") {
      baselinePath = args[++i];
    } else if (arg === "--max-regression-factor") {
      maxRegressionFactor = Number(args[++i]);
    } else if (!reportPath) {
      reportPath = arg;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }

  if (!reportPath) {
    throw new Error(
      "Usage: node benchmarks/projection/verify.mjs <bench.json> [--baseline <base.json>] [--require-release-pinned] [--max-regression-factor <n>]",
    );
  }

  const report = JSON.parse(readFileSync(reportPath, "utf8"));
  const baseline = baselinePath ? JSON.parse(readFileSync(baselinePath, "utf8")) : null;
  const result = evaluateProjectionReport(report, {
    baseline,
    requireReleasePinned,
    maxRegressionFactor,
  });

  if (!result.passed) {
    console.error(
      `Projection verification failed (${result.failures.length} failure(s)):\n- ${result.failures.join("\n- ")}`,
    );
    process.exit(1);
  }
  console.log(
    `Verified projection benchmark report (${result.checks.length} checks passed, baseline=${Boolean(baseline)}, requireReleasePinned=${requireReleasePinned})`,
  );
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  runCli();
}
