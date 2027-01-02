import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { buildReport, parseOptions, percentile } from "./run.mjs";
import { startLoopbackRelay } from "./relay.mjs";
import {
  CROSS_MODULE_TARGETS,
  TARGET_IMPLEMENTATIONS,
  createTaskModel,
  verifyCrossModuleOracle,
  verifyOutcomeOracle,
} from "./task.mjs";

test("CLI validation enforces explicit mock or budgeted live pricing", () => {
  assert.throws(() => parseOptions([]));
  assert.throws(() => parseOptions(["--mock", "--provider", "openai"]));
  assert.throws(() => parseOptions(["--mock", "--runs", "0"]));
  assert.throws(() => parseOptions(["--mock", "--latency", "-5"]));
  const cfg = parseOptions(["--dry-run", "--latency", "0,10,50", "--runs", "2", "--samples", "3"]);
  assert.equal(cfg.mock, true);
  assert.deepEqual(cfg.latencyMs, [0, 10, 50]);
  assert.equal(cfg.runs, 2);
  assert.equal(cfg.samples, 3);

  const liveCfg = parseOptions([
    "--provider",
    "openai",
    "--model",
    "test-model",
    "--input",
    "2",
    "--output",
    "8",
    "--max-usd",
    "0.05",
    "--max-tokens",
    "5000",
  ]);
  assert.equal(liveCfg.mock, false);
  assert.equal(liveCfg.maxUsd, 0.05);
  assert.equal(liveCfg.maxTokens, 5000);
});

test("live model enforces hard USD and token budgets without leaking secrets", async () => {
  const cfg = parseOptions([
    "--provider",
    "openai",
    "--model",
    "fixture",
    "--input",
    "10",
    "--output",
    "20",
    "--max-usd",
    "0.0005",
  ]);
  const model = createTaskModel(
    cfg,
    async () =>
      Response.json({
        usage: { prompt_tokens: 100, completion_tokens: 100, total_tokens: 200 },
        choices: [{ message: { tool_calls: [{ function: { name: "emit_step", arguments: '{"plan":"ok"}' } }] } }],
      }),
    { OPENAI_API_KEY: "test-secret-only" },
  );
  await assert.rejects(() => model.step({ turn: 1 }, { ok: true }), /Live budget exceeded/);
});

test("acceptance oracle validates exact authorized outcomes and rejects regressions", () => {
  const good = verifyOutcomeOracle({
    subtotal: TARGET_IMPLEMENTATIONS.subtotal,
    discount: TARGET_IMPLEMENTATIONS.discount,
    invoiceTotal: TARGET_IMPLEMENTATIONS.invoiceTotalFixed,
  });
  assert.equal(good.pass, true);
  assert.equal(good.outcomeHash.length, 64);

  const bad = verifyOutcomeOracle({
    subtotal: TARGET_IMPLEMENTATIONS.subtotal,
    discount: "export function discount(amount: number, pct: number): number { return (amount * pct) / 100; }",
    invoiceTotal: TARGET_IMPLEMENTATIONS.invoiceTotalFixed,
  });
  assert.equal(bad.pass, false);
});

test("loopback latency relay binds strictly to 127.0.0.1 and injects symmetric delay", async () => {
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, host: req.headers.host, receivedAt: performance.now() }));
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;
  const relay = await startLoopbackRelay(`http://127.0.0.1:${upPort}`, 0);
  try {
    assert(relay.origin.startsWith("http://127.0.0.1:"));
    const r0 = await fetch(relay.origin).then((r) => r.json());
    assert.equal(r0.ok, true);
    assert.equal(r0.host, `127.0.0.1:${upPort}`);

    relay.setRttMs(40);
    const t1 = performance.now();
    const r1 = await fetch(relay.origin).then((r) => r.json());
    const inbound = r1.receivedAt - t1;
    const outbound = performance.now() - r1.receivedAt;
    assert.equal(r1.ok, true);
    assert(inbound >= 15, `Expected ~20ms request delay, observed ${inbound}ms`);
    assert(outbound >= 15, `Expected ~20ms response delay, observed ${outbound}ms`);
    assert.equal(relay.counters().httpRequests, 2);
  } finally {
    await relay.close();
    await new Promise((r) => upstream.close(r));
  }
});

test("percentile computes nearest-rank p50/p95/p99 cleanly", () => {
  const vals = Array.from({ length: 100 }, (_, i) => i + 1);
  assert.equal(percentile(vals, 50), 50);
  assert.equal(percentile(vals, 95), 95);
  assert.equal(percentile(vals, 99), 99);
  assert.equal(percentile([], 50), null);
});

test("replaying a report preserves the original build environment", () => {
  const recorded = { gitCommit: "0123456789ab", node: "v22.1.0", platform: "linux-arm64" };
  const report = buildReport(parseOptions(["--mock"]), [], [], recorded);
  assert(report.markdown.includes("linux-arm64, Node v22.1.0, Commit 0123456789ab"));
  assert(report.markdown.includes("Response Bytes"));
});

test("cross-module acceptance oracle validates exact authorized outcomes and rejects regressions", () => {
  const good = verifyCrossModuleOracle({
    subtotal: TARGET_IMPLEMENTATIONS.subtotal,
    discount: CROSS_MODULE_TARGETS.discount,
    invoiceTotal: CROSS_MODULE_TARGETS.invoiceTotalFixed,
    formatReceipt: CROSS_MODULE_TARGETS.formatReceipt,
  });
  assert.equal(good.pass, true);
  assert.equal(good.outcomeHash.length, 64);

  const bad = verifyCrossModuleOracle({
    subtotal: TARGET_IMPLEMENTATIONS.subtotal,
    discount: "export function discount(amount: number, pct: number): number { return (amount * pct) / 100; }",
    invoiceTotal: CROSS_MODULE_TARGETS.invoiceTotalFixed,
    formatReceipt: CROSS_MODULE_TARGETS.formatReceipt,
  });
  assert.equal(bad.pass, false);
});
