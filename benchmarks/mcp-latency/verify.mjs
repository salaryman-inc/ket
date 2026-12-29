import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { buildReport } from "./run.mjs";

const dir = process.argv[2] ?? "target/mcp-latency";
const rawJson = readFileSync(join(dir, "bench-mcp-task.json"), "utf8");
const rawMd = readFileSync(join(dir, "bench-mcp-task.md"), "utf8");
const data = JSON.parse(rawJson);

assert.equal(data.schemaVersion, 1);
assert(!rawJson.includes("privateKeyB64"), "Leaked private key in JSON output");
assert(!rawJson.includes("Bearer "), "Leaked bearer token in JSON output");
assert(!rawMd.includes("privateKeyB64"), "Leaked private key in Markdown output");
assert(!rawMd.includes("Bearer "), "Leaked bearer token in Markdown output");

assert.equal(data.outcomeEquivalence.allPassed, true, "Expected all trials to pass acceptance oracle");
assert.equal(
  data.outcomeEquivalence.identicalAuthorizedOutcome,
  true,
  "Expected identical authorized outcome hash across granularities and transports",
);
assert.equal(
  data.outcomeEquivalence.identicalMerkleRoot,
  true,
  "Expected identical Frontier Merkle root across granularities and transports",
);

const config = {
  mock: data.pinned.mode === "scripted-ci",
  provider: data.pinned.provider,
  model: data.pinned.model,
  runs: data.pinned.runs,
  samples: data.pinned.samples,
  latencyMs: data.pinned.latencyMs,
  modelTurnMs: data.pinned.modelTurnMs,
  maxUsd: data.pinned.maxUsd,
  maxTokens: data.pinned.maxTokens,
  input: 0,
  output: 0,
};
const regenerated = buildReport(config, data.tsSdkMicrobenchmarks, data.fixedTaskTrials, data.pinned);
assert.deepEqual(regenerated.json.fixedTaskSummary, data.fixedTaskSummary);
assert.equal(regenerated.markdown, rawMd);

const byKey = new Map(
  data.fixedTaskSummary.map((row) => [`${row.transport}:${row.granularity}:${row.injectedRttMs}`, row]),
);
for (const transport of ["sdk-ts", "agent-proxy"]) {
  for (const rtt of data.pinned.latencyMs) {
    const fine = byKey.get(`${transport}:fine-grained:${rtt}`);
    const grouped = byKey.get(`${transport}:grouped:${rtt}`);
    assert(fine && grouped, `Missing fine-grained or grouped summary for ${transport} rtt=${rtt}`);
    assert.equal(fine.passRate, 1);
    assert.equal(grouped.passRate, 1);
    assert(grouped.modelTurns < fine.modelTurns, "Expected grouped tools to require fewer model turns");
    assert(grouped.toolCalls < fine.toolCalls, "Expected grouped tools to require fewer tool calls");
    assert(
      grouped.underlyingRoundTrips < fine.underlyingRoundTrips,
      "Expected grouped tools to require fewer underlying round trips",
    );
    assert(fine.firstUsefulFeedbackMs.p50 > 0);
    assert(grouped.firstUsefulFeedbackMs.p50 > 0);
    assert(fine.objectiveToVerifiedChangeMs.p50 > fine.firstUsefulFeedbackMs.p50);
    assert(grouped.objectiveToVerifiedChangeMs.p50 > grouped.firstUsefulFeedbackMs.p50);
    assert(fine.phases.signingUs > 0 && grouped.phases.signingUs > 0);
    assert(fine.phases.verificationUs > 0 && grouped.phases.verificationUs > 0);
    if (config.mock) {
      assert.equal(fine.billedTokens, 0);
      assert.equal(grouped.billedTokens, 0);
      assert.equal(fine.usdCost, 0);
      assert.equal(grouped.usdCost, 0);
      assert(grouped.scriptedTokenEstimate < fine.scriptedTokenEstimate);
    }
  }
}

const microWorkloads = new Set(data.tsSdkMicrobenchmarks.map((r) => r.workload));
for (const expected of ["Startup", "Ping", "Search", "Read", "Check", "Signed land", "Atomic batch", "Subscription catch-up"]) {
  assert(microWorkloads.has(expected), `Missing TS SDK microbenchmark workload: ${expected}`);
}

console.log("Verified MCP latency fixed-task replay and TypeScript SDK report");
