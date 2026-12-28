import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { json } from "./host.mjs";
import { report } from "./report.mjs";
import { workloads } from "./workloads.mjs";
import { arms } from "./arms.mjs";

const dir = process.argv[2] ?? "target/live-swarm";
const data = json(join(dir, "bench-live.json"));
const { options, trials, proposals } = data;
assert(options.mock);
const regenerated = report(options, trials, proposals);
assert.deepEqual(regenerated.json, data);
assert.equal(readFileSync(join(dir, "bench-live.md"), "utf8"), regenerated.markdown);
for (const n of options.agents)
  for (let run = 1; run <= options.runs; run++) {
    const matches = (row) => row.agents === n && row.run === run;
    const rows = trials.filter(matches);
    assert.equal(rows.length, workloads.length * arms.length);
    for (const arm of arms)
      for (const workload of workloads) {
        const r = rows.find((t) => t.arm === arm && t.workload === workload);
        assert(r.pass && r.wallMs > 0 && r.diskKiB > 0 && r.peakRssKiB > 0);
        assert.equal(r.tokens + r.usd, 0);
        if (workload === "control")
          assert.equal(r.mergeConflicts + r.superpositions + r.causalConflicts + r.escapes, 0);
        if (workload === "collision") {
          assert((arm === "git" ? r.mergeConflicts : r.superpositions) > 0);
          assert(r.firstFeedbackSeconds > 0);
        }
        if (workload === "contract") assert((arm === "git" ? r.escapes : r.causalConflicts) > 0);
      }
    const gate = proposals.find(matches);
    assert(gate.independentPerSecond > 0);
    assert.equal(gate.rows.filter((r) => r.slug.startsWith("independent") && r.integrated).length, n);
    assert(gate.rows.some((r) => r.failureFeedbackMs !== null && r.failureFeedbackMs >= 0));
    assert(gate.rows.some((r) => r.revision === 2 && r.integrated));
    assert(gate.rows.some((r) => r.contention && r.compatible === n && r.refreshes && r.integrated));
    const stream = gate.rows.find((r) => r.slug === "stream");
    assert(stream.integrated && stream.compatibleBeforeIntegration === n && stream.refreshes === n);
    for (const order of ["review-first", "verification-first", "automatic"]) {
      const row = gate.rows.find((r) => r.order === order && r.integrated);
      assert(row.submissionMs >= row.lastGateMs && row.verificationMs >= 0 && Number.isInteger(row.cacheHits));
      const t = row.timings;
      if (order === "automatic") assert.equal(t.reviewedAtMs, null);
      else assert.equal(t.reviewedAtMs < t.verifiedAtMs, order === "review-first");
    }
  }
console.log("Verified mock matrix and proposal reports");
