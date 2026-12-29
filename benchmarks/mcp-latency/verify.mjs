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
const regenerated = buildReport(
  config,
  data.tsSdkMicrobenchmarks,
  data.fixedTaskTrials,
  data.pinned,
  data.crossModuleTrials ?? [],
);
assert.deepEqual(regenerated.json.fixedTaskSummary, data.fixedTaskSummary);
assert.deepEqual(regenerated.json.crossModuleSummary, data.crossModuleSummary ?? []);
assert.equal(regenerated.markdown, rawMd);

const byKey = new Map(
  data.fixedTaskSummary.map((row) => [`${row.transport}:${row.granularity}:${row.injectedRttMs}`, row]),
);
for (const transport of ["sdk-ts", "agent-proxy"]) {
  for (const rtt of data.pinned.latencyMs) {
    const fine = byKey.get(`${transport}:fine-grained:${rtt}`);
    const grouped = byKey.get(`${transport}:grouped:${rtt}`);
    const groupedCtx = byKey.get(`${transport}:grouped-context:${rtt}`);
    assert(fine && grouped && groupedCtx, `Missing fine-grained, grouped, or grouped-context summary for ${transport} rtt=${rtt}`);
    assert.equal(fine.passRate, 1);
    assert.equal(grouped.passRate, 1);
    assert.equal(groupedCtx.passRate, 1);
    assert(grouped.modelTurns < fine.modelTurns, "Expected grouped tools to require fewer model turns");
    assert(grouped.toolCalls < fine.toolCalls, "Expected grouped tools to require fewer tool calls");
    assert(
      grouped.underlyingRoundTrips < fine.underlyingRoundTrips,
      "Expected grouped tools to require fewer underlying round trips",
    );
    assert(groupedCtx.modelTurns < fine.modelTurns, "Expected grouped-context to require fewer model turns");
    assert(groupedCtx.toolCalls < fine.toolCalls, "Expected grouped-context to require fewer tool calls");
    assert(
      groupedCtx.underlyingRoundTrips < fine.underlyingRoundTrips,
      "Expected grouped-context to require fewer underlying round trips",
    );
    assert(
      groupedCtx.phases.responseBytes < fine.phases.responseBytes,
      "Expected grouped-context to reduce total response bytes vs fine-grained",
    );
    assert(fine.firstUsefulFeedbackMs.p50 > 0);
    assert(grouped.firstUsefulFeedbackMs.p50 > 0);
    assert(groupedCtx.firstUsefulFeedbackMs.p50 > 0);
    assert(fine.objectiveToVerifiedChangeMs.p50 > fine.firstUsefulFeedbackMs.p50);
    assert(grouped.objectiveToVerifiedChangeMs.p50 > grouped.firstUsefulFeedbackMs.p50);
    assert(groupedCtx.objectiveToVerifiedChangeMs.p50 > groupedCtx.firstUsefulFeedbackMs.p50);
    assert(fine.phases.signingUs > 0 && grouped.phases.signingUs > 0 && groupedCtx.phases.signingUs > 0);
    assert(fine.phases.verificationUs > 0 && grouped.phases.verificationUs > 0 && groupedCtx.phases.verificationUs > 0);
    if (config.mock) {
      assert.equal(fine.billedTokens, 0);
      assert.equal(grouped.billedTokens, 0);
      assert.equal(groupedCtx.billedTokens, 0);
      assert.equal(fine.usdCost, 0);
      assert.equal(grouped.usdCost, 0);
      assert.equal(groupedCtx.usdCost, 0);
      assert(grouped.scriptedTokenEstimate < fine.scriptedTokenEstimate);
      assert(groupedCtx.scriptedTokenEstimate < fine.scriptedTokenEstimate);
    }
  }
}

assert.equal(data.crossModuleEquivalence.allPassed, true, "Expected all cross-module trials to pass oracle");
assert.equal(
  data.crossModuleEquivalence.identicalAuthorizedOutcome,
  true,
  "Expected identical authorized cross-module outcome hash",
);
assert.equal(
  data.crossModuleEquivalence.identicalMerkleRoot,
  true,
  "Expected identical cross-module Frontier Merkle root",
);
const crossByKey = new Map(
  data.crossModuleSummary.map((row) => [`${row.granularity}:${row.injectedRttMs}`, row]),
);
for (const rtt of data.pinned.latencyMs) {
  const single = crossByKey.get(`single-item:${rtt}`);
  const groupedCtx = crossByKey.get(`grouped-context:${rtt}`);
  assert(single && groupedCtx, `Missing cross-module summary for rtt=${rtt}`);
  assert.equal(single.passRate, 1);
  assert.equal(groupedCtx.passRate, 1);
  assert(groupedCtx.modelTurns < single.modelTurns);
  assert(groupedCtx.toolCalls < single.toolCalls);
  assert(groupedCtx.underlyingRoundTrips < single.underlyingRoundTrips);
  assert(groupedCtx.phases.responseBytes < single.phases.responseBytes);
  if (config.mock) {
    assert(groupedCtx.scriptedTokenEstimate < single.scriptedTokenEstimate);
  }
}

const microWorkloads = new Set(data.tsSdkMicrobenchmarks.map((r) => r.workload));
for (const expected of [
  "Startup",
  "Ping",
  "Search",
  "Read",
  "Read (grouped 3 syms)",
  "Read (bounded depth=1)",
  "Check",
  "Signed land",
  "Atomic batch",
  "Subscription catch-up",
]) {
  assert(microWorkloads.has(expected), `Missing TS SDK microbenchmark workload: ${expected}`);
}
for (const rtt of data.pinned.latencyMs) {
  const singleRead = data.tsSdkMicrobenchmarks.find(
    (r) => r.workload === "Read" && r.injectedRttMs === rtt,
  );
  const groupedRead = data.tsSdkMicrobenchmarks.find(
    (r) => r.workload === "Read (grouped 3 syms)" && r.injectedRttMs === rtt,
  );
  assert(singleRead && groupedRead);
  assert(
    singleRead.phases.responseBytes < groupedRead.phases.responseBytes,
    "Simple single-item Read must stay smaller than grouped 3-symbol Read",
  );
}

console.log("Verified MCP latency fixed-task replay and TypeScript SDK report");
