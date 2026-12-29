import assert from "node:assert/strict";
import test from "node:test";
import { parseResumableOptions, summarizeResumableReport } from "./resumable.mjs";

test("parseResumableOptions validates runs and latency flags", () => {
  const cfg = parseResumableOptions(["--mock", "--runs", "2", "--latency", "0,10,50"]);
  assert.equal(cfg.mock, true);
  assert.equal(cfg.runs, 2);
  assert.deepEqual(cfg.latencyMs, [0, 10, 50]);
  assert.throws(() => parseResumableOptions(["--runs", "0"]));
  assert.throws(() => parseResumableOptions(["--latency", "-1"]));
});

test("summarizeResumableReport computes bytes, delay, and model call savings", () => {
  const cfg = parseResumableOptions(["--mock", "--runs", "1", "--latency", "0"]);
  const report = summarizeResumableReport(
    cfg,
    [
      {
        injectedRttMs: 0,
        runIndex: 0,
        outcomeHash: "a".repeat(64),
        identicalAuthorizedOutcome: true,
        frontier: "F6",
        merkleRoot: "b".repeat(64),
        baselineReload: {
          strategy: "full-reload-on-event",
          modelCalls: 6,
          toolCalls: 12,
          roundTrips: 12,
          requestBytes: 120000,
          responseBytes: 80000,
          totalBytes: 200000,
          scriptedTokens: 20000,
          billedTokens: 0,
          usdCost: 0,
          deliveryToActionableMs: [20, 22],
          meanDeliveryToActionableMs: 21,
        },
        resumableScoped: {
          strategy: "resumable-scoped-delta",
          polls: 0,
          pushNotifications: 2,
          modelCalls: 2,
          toolCalls: 2,
          roundTrips: 2,
          requestBytes: 20000,
          responseBytes: 4000,
          totalBytes: 24000,
          scriptedTokens: 1000,
          billedTokens: 0,
          usdCost: 0,
          deliveryToActionableMs: [4, 5],
          meanDeliveryToActionableMs: 4.5,
          recoveryMs: 3.1,
          recoveryBytes: 11000,
        },
      },
    ],
    {
      mode: "scripted-ci",
      provider: "mock",
      model: "script",
      billedTokens: 0,
      usdCost: 0,
      runs: 1,
      latencyMs: [0],
      gitCommit: "0123456789ab",
      node: "v22.0.0",
      platform: "test-arm64",
    },
  );
  assert.equal(report.json.outcomeEquivalence.allIdentical, true);
  assert.equal(report.json.summary[0].bytesSavedPct, 88.0);
  assert.equal(report.json.summary[0].responseBytesSavedPct, 95.0);
  assert.equal(report.json.summary[0].modelCallsSavedPct, 66.7);
  assert.equal(report.json.summary[0].polls, 0);
  assert(report.markdown.includes("88.0%"));
  assert(report.markdown.includes("66.7%"));
});
