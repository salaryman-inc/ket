import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";
import { connectAgent } from "../../sdk/typescript/index.ts";
import { createResumableWatcher } from "../../examples/resumable-scoped-watcher/watcher.mjs";
import { startLoopbackRelay } from "./relay.mjs";
import { addPhases, defaultKetBin, readTimingsDelta, zeroPhases } from "./task.mjs";

const root = resolve(import.meta.dirname, "../..");

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

function estimateTokens(text) {
  return Math.max(1, Math.ceil(String(text).length / 4));
}

export function percentile(values, p) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b);
  if (!sorted.length) return null;
  const idx = Math.ceil((sorted.length * p) / 100) - 1;
  return sorted[Math.max(0, Math.min(idx, sorted.length - 1))];
}

function mean(values) {
  const valid = values.filter(Number.isFinite);
  return valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : null;
}

function gitHead() {
  try {
    return execFileSync("git", ["rev-parse", "--short=12", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

function buildFixtureFiles() {
  const catalogFns = [];
  for (let i = 1; i <= 18; i++) {
    catalogFns.push(
      `export function catalogItem${i}(sku: string): string {\n  return sku + "-v${i}-" + "${"x".repeat(40)}";\n}\n`,
    );
  }
  return {
    "src/pricing.ts": [
      "export function taxRate(): number {",
      "  return 0.08;",
      "}",
      "export function calcSubtotal(qty: number, unit: number): number {",
      "  return qty * unit;",
      "}",
      "export function calcTotal(qty: number, unit: number): number {",
      "  const sub = calcSubtotal(qty, unit);",
      "  return Math.round(sub * (1 + taxRate()));",
      "}",
      "",
    ].join("\n"),
    "src/orders.ts": [
      "import { calcTotal } from './pricing';",
      "export function formatOrder(id: string, qty: number, unit: number): string {",
      "  return `${id}:${calcTotal(qty, unit)}`;",
      "}",
      "",
    ].join("\n"),
    "src/catalog.ts": catalogFns.join("\n"),
    "src/internal_audit.ts": [
      "export function auditSecretCheck(code: string): boolean {",
      "  return code === 'INTERNAL_AUDIT_ONLY_TOKEN';",
      "}",
      "",
    ].join("\n"),
  };
}

export function parseResumableOptions(args) {
  const { values: v } = parseArgs({
    args,
    options: {
      mock: { type: "boolean" },
      runs: { type: "string" },
      latency: { type: "string" },
      out: { type: "string" },
      ket: { type: "string" },
    },
  });
  const runs = Number(v.runs ?? 3);
  const latencyMs = (v.latency ?? "0,10,50").split(",").map(Number);
  assert(Number.isSafeInteger(runs) && runs > 0, "Expected positive --runs");
  assert(
    latencyMs.length > 0 && latencyMs.every((n) => Number.isSafeInteger(n) && n >= 0),
    "Expected non-negative integer --latency values",
  );
  return {
    mock: true,
    runs,
    latencyMs,
    out: v.out ?? "target/mcp-resumable",
    ket: v.ket ?? defaultKetBin(),
  };
}

async function withResumableWorkspace(ket, fn) {
  const dir = mkdtempSync(join(tmpdir(), "ket-resumable-bench-"));
  const repo = join(dir, "repo");
  const cleanEnv = {
    HOME: dir,
    KET_HOME: join(dir, "home"),
    PATH: process.env.PATH ?? "",
    KET_TSC_CMD: join(root, "sdk/typescript/node_modules/.bin/tsc"),
    KET_TRUST_PROJECT_RUNNERS: "1",
    KET_BENCH_TIMINGS: "1",
  };
  const cli = (...args) =>
    execFileSync(ket, args, { cwd: repo, env: cleanEnv, timeout: 60000, encoding: "utf8" }).trim();

  let daemon;
  let relay;
  const savedEnv = process.env;
  try {
    mkdirSync(join(repo, "src"), { recursive: true });
    for (const [relPath, content] of Object.entries(buildFixtureFiles())) {
      writeFileSync(join(repo, relPath), content);
    }
    cli("init", "--tracks", "dev");
    cli("daemon", "start", ".", "--profile", "agent");
    daemon = JSON.parse(readFileSync(join(repo, ".ket/daemon.json"), "utf8"));
    relay = await startLoopbackRelay(daemon.addr, 0);

    const provision = (actor, modules, readModules) => {
      const key = join(dir, `${actor}.key`);
      const cert = join(dir, `${actor}.cert`);
      cli("actor", "keygen", actor, "--key", key, "--public-out", `${key}.pub`);
      cli(
        "cert",
        "issue",
        actor,
        "--public-key",
        `${key}.pub`,
        "--out",
        cert,
        "--allowed-modules",
        modules,
        "--allowed-read-modules",
        readModules,
        "--allowed-tracks",
        "dev",
        "--ttl",
        "3600",
      );
      return { key, cert };
    };

    process.env = { ...cleanEnv };
    return await fn({ dir, repo, daemon, relay, provision, ket });
  } finally {
    process.env = savedEnv;
    if (relay) await relay.close();
    try {
      if (daemon) cli("daemon", "stop");
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    }
  }
}

async function runSingleTrial(ket, rttMs, runIndex) {
  return withResumableWorkspace(ket, async ({ dir, daemon, relay, provision }) => {
    relay.setRttMs(rttMs);
    const allModules = "src__pricing,src__orders,src__catalog,src__internal_audit";
    const allowedModules = "src__pricing,src__orders,src__catalog";
    const pubCreds = provision("publisher", allModules, allModules);
    const fullReloadCreds = provision("reloader", allowedModules, allowedModules);
    const scopedCreds = provision("scoped", allowedModules, allowedModules);

    const reloadLog = join(dir, `reload-${rttMs}-${runIndex}.jsonl`);
    const scopedLog = join(dir, `scoped-${rttMs}-${runIndex}.jsonl`);
    const pubLog = join(dir, `pub-${rttMs}-${runIndex}.jsonl`);

    process.env.KET_BENCH_PROXY_TIMINGS_LOG = pubLog;
    const publisher = await connectAgent({
      ket,
      daemon: daemon.addr,
      token: daemon.token,
      key: pubCreds.key,
      cert: pubCreds.cert,
    });

    let reloadWakeResolve = null;
    process.env.KET_BENCH_PROXY_TIMINGS_LOG = reloadLog;
    const reloader = await connectAgent({
      ket,
      daemon: relay.origin,
      token: daemon.token,
      key: fullReloadCreds.key,
      cert: fullReloadCreds.cert,
      onUpdate: (uri) => {
        if (uri === "ket://frontier" && reloadWakeResolve) {
          const fn = reloadWakeResolve;
          reloadWakeResolve = null;
          fn();
        }
      },
    });
    await reloader.request("resources/subscribe", { uri: "ket://frontier" });

    let scopedActionResolve = null;
    const scopedDelaysMs = [];
    let scopedModelCalls = 0;
    let scopedScriptedTokens = 0;

    process.env.KET_BENCH_PROXY_TIMINGS_LOG = scopedLog;
    const watcher = createResumableWatcher({
      scope: { symbol: "src__pricing::taxRate" },
      onActionable: async (delta) => {
        const actionableAt = performance.now();
        scopedModelCalls += 1;
        scopedScriptedTokens += estimateTokens(JSON.stringify(delta.changedNodes));
        if (scopedActionResolve) {
          const fn = scopedActionResolve;
          scopedActionResolve = null;
          fn({ delta, actionableAt });
        }
      },
    });
    const scopedHandle = await watcher.start({
      ket,
      daemon: relay.origin,
      token: daemon.token,
      key: scopedCreds.key,
      cert: scopedCreds.cert,
    });

    let reloadCursor = readTimingsDelta(reloadLog, 0).cursor;
    let scopedCursor = readTimingsDelta(scopedLog, 0).cursor;
    const reloadPhases = zeroPhases();
    const scopedPhases = zeroPhases();

    let reloadModelCalls = 0;
    let reloadToolCalls = 0;
    let reloadScriptedTokens = 0;
    const reloadDelaysMs = [];
    let reloadLatestTaxCode = "";
    let reloadLatestFrontier = "F0";

    const events = [
      {
        relevant: false,
        symbol: "src__catalog::catalogItem1",
        old: "-v1-",
        next: "-v1a-",
        intent: "Irrelevant catalog update 1",
      },
      {
        relevant: false,
        symbol: "src__catalog::catalogItem2",
        old: "-v2-",
        next: "-v2a-",
        intent: "Irrelevant catalog update 2",
      },
      {
        relevant: false,
        symbol: "src__catalog::catalogItem3",
        old: "-v3-",
        next: "-v3a-",
        intent: "Irrelevant catalog update 3",
      },
      {
        relevant: false,
        symbol: "src__internal_audit::auditSecretCheck",
        old: "INTERNAL_AUDIT_ONLY_TOKEN",
        next: "INTERNAL_AUDIT_ONLY_TOKEN_V2",
        intent: "Restricted module edit hidden from agents",
      },
      {
        relevant: true,
        symbol: "src__pricing::taxRate",
        old: "0.08",
        next: "0.10",
        intent: "Relevant taxRate update 1",
      },
      {
        relevant: true,
        symbol: "src__pricing::taxRate",
        old: "0.10",
        next: "0.12",
        intent: "Relevant taxRate update 2",
      },
    ];

    for (const ev of events) {
      await publisher.call("ket_read", { symbol: ev.symbol });
      let wakeAt = 0;
      const reloadWake = new Promise((res) => {
        reloadWakeResolve = () => {
          wakeAt = performance.now();
          res();
        };
      });
      const scopedAction = ev.relevant
        ? new Promise((res) => {
            scopedActionResolve = res;
          })
        : null;

      const landed = await publisher.call("ket_land", {
        symbol: ev.symbol,
        edits: [{ old: ev.old, new: ev.next }],
        intent: ev.intent,
      });
      const commitDoneAt = performance.now();
      assert.equal(landed.ok, true, `Publisher land failed: ${JSON.stringify(landed)}`);

      await Promise.race([
        reloadWake,
        new Promise((_, rej) => setTimeout(() => rej(new Error("Reloader timed out")), 10000)),
      ]);
      const explored = await reloader.call("ket_explore", {});
      const readTax = await reloader.call("ket_read", { symbol: "src__pricing::taxRate" });
      const reloadDoneAt = performance.now();
      assert.equal(explored.ok, true);
      assert.equal(readTax.ok, true);
      assert(!JSON.stringify(explored).includes("INTERNAL_AUDIT_ONLY_TOKEN"));
      const reloadDelayMs = Math.max(reloadDoneAt - commitDoneAt, reloadDoneAt - wakeAt);
      reloadToolCalls += 2;
      reloadModelCalls += 1;
      reloadScriptedTokens += estimateTokens(JSON.stringify(explored) + JSON.stringify(readTax));
      reloadLatestTaxCode = readTax.code;
      reloadLatestFrontier = readTax.frontier;
      if (ev.relevant) {
        reloadDelaysMs.push(reloadDelayMs);
      }

      if (scopedAction) {
        const { delta, actionableAt } = await Promise.race([
          scopedAction,
          new Promise((_, rej) => setTimeout(() => rej(new Error("Scoped watcher timed out")), 10000)),
        ]);
        const scopedDelayMs = Math.max(actionableAt - commitDoneAt, delta.deltaReadyMs);
        scopedDelaysMs.push(scopedDelayMs);
      } else {
        await new Promise((r) => setTimeout(r, 25));
      }
    }

    await scopedHandle.flush();
    const reloadDelta = readTimingsDelta(reloadLog, reloadCursor);
    reloadCursor = reloadDelta.cursor;
    addPhases(reloadPhases, reloadDelta.phases);

    const scopedDelta = readTimingsDelta(scopedLog, scopedCursor);
    scopedCursor = scopedDelta.cursor;
    addPhases(scopedPhases, scopedDelta.phases);

    const scopedSnap = scopedHandle.snapshot();
    assert.equal(scopedSnap.stats.polls, 0);
    assert.equal(scopedSnap.stats.pushCount, 2);
    assert.equal(scopedSnap.stats.actionableCount, 2);
    const scopedTaxNode = Object.values(scopedSnap.nodes).find(
      (n) => n.symbol === "src__pricing::taxRate",
    );
    assert(scopedTaxNode, "Missing taxRate node in scoped snapshot");
    assert.equal(scopedTaxNode.code, reloadLatestTaxCode);
    assert.equal(scopedSnap.frontier, reloadLatestFrontier);

    const outcomeHash = sha256(
      JSON.stringify({ frontier: scopedSnap.frontier, code: scopedTaxNode.code }),
    );
    const reloadOutcomeHash = sha256(
      JSON.stringify({ frontier: reloadLatestFrontier, code: reloadLatestTaxCode }),
    );
    assert.equal(outcomeHash, reloadOutcomeHash);

    const recStart = performance.now();
    await scopedHandle.reconcile("benchmark_recovery");
    const recoveryMs = performance.now() - recStart;
    const recDelta = readTimingsDelta(scopedLog, scopedCursor);
    const recoveryBytes = recDelta.phases.requestBytes + recDelta.phases.responseBytes;

    publisher.close();
    reloader.close();
    scopedHandle.close();

    return {
      injectedRttMs: rttMs,
      runIndex,
      outcomeHash,
      identicalAuthorizedOutcome: outcomeHash === reloadOutcomeHash,
      frontier: scopedSnap.frontier,
      merkleRoot: scopedSnap.merkleRoot,
      baselineReload: {
        strategy: "full-reload-on-event",
        modelCalls: reloadModelCalls,
        toolCalls: reloadToolCalls,
        roundTrips: reloadPhases.roundTrips,
        requestBytes: reloadPhases.requestBytes,
        responseBytes: reloadPhases.responseBytes,
        totalBytes: reloadPhases.requestBytes + reloadPhases.responseBytes,
        scriptedTokens: reloadScriptedTokens,
        billedTokens: 0,
        usdCost: 0,
        deliveryToActionableMs: reloadDelaysMs,
        meanDeliveryToActionableMs: mean(reloadDelaysMs),
      },
      resumableScoped: {
        strategy: "resumable-scoped-delta",
        polls: 0,
        pushNotifications: scopedSnap.stats.pushCount,
        modelCalls: scopedModelCalls,
        toolCalls: scopedSnap.stats.deltaCount,
        roundTrips: scopedPhases.roundTrips,
        requestBytes: scopedPhases.requestBytes,
        responseBytes: scopedPhases.responseBytes,
        totalBytes: scopedPhases.requestBytes + scopedPhases.responseBytes,
        scriptedTokens: scopedScriptedTokens,
        billedTokens: 0,
        usdCost: 0,
        deliveryToActionableMs: scopedDelaysMs,
        meanDeliveryToActionableMs: mean(scopedDelaysMs),
        recoveryMs,
        recoveryBytes,
      },
    };
  });
}

export function summarizeResumableReport(config, trials, recordedPinned = null) {
  const pinned = recordedPinned ?? {
    mode: "scripted-ci",
    provider: "mock",
    model: "script",
    billedTokens: 0,
    usdCost: 0,
    runs: config.runs,
    latencyMs: config.latencyMs,
    gitCommit: gitHead(),
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
  };
  const summary = [];
  for (const rttMs of config.latencyMs) {
    const group = trials.filter((t) => t.injectedRttMs === rttMs);
    if (!group.length) continue;
    const baseDelays = group.flatMap((t) => t.baselineReload.deliveryToActionableMs);
    const scopedDelays = group.flatMap((t) => t.resumableScoped.deliveryToActionableMs);
    const baseBytes = mean(group.map((t) => t.baselineReload.totalBytes));
    const scopedBytes = mean(group.map((t) => t.resumableScoped.totalBytes));
    const baseRespBytes = mean(group.map((t) => t.baselineReload.responseBytes));
    const scopedRespBytes = mean(group.map((t) => t.resumableScoped.responseBytes));
    const baseCalls = mean(group.map((t) => t.baselineReload.modelCalls));
    const scopedCalls = mean(group.map((t) => t.resumableScoped.modelCalls));
    const baseTokens = mean(group.map((t) => t.baselineReload.scriptedTokens));
    const scopedTokens = mean(group.map((t) => t.resumableScoped.scriptedTokens));
    const recoveryMs = mean(group.map((t) => t.resumableScoped.recoveryMs));
    const recoveryBytes = mean(group.map((t) => t.resumableScoped.recoveryBytes));

    const bytesSavedPct = ((baseBytes - scopedBytes) / Math.max(1, baseBytes)) * 100;
    const responseBytesSavedPct =
      ((baseRespBytes - scopedRespBytes) / Math.max(1, baseRespBytes)) * 100;
    const modelCallsSavedPct = ((baseCalls - scopedCalls) / Math.max(1, baseCalls)) * 100;
    const tokensSavedPct = ((baseTokens - scopedTokens) / Math.max(1, baseTokens)) * 100;

    summary.push({
      injectedRttMs: rttMs,
      runs: group.length,
      baselineDeliveryP50Ms: percentile(baseDelays, 50),
      baselineDeliveryP95Ms: percentile(baseDelays, 95),
      scopedDeliveryP50Ms: percentile(scopedDelays, 50),
      scopedDeliveryP95Ms: percentile(scopedDelays, 95),
      baselineTotalBytes: Math.round(baseBytes),
      scopedTotalBytes: Math.round(scopedBytes),
      bytesSavedPct: Number(bytesSavedPct.toFixed(1)),
      baselineResponseBytes: Math.round(baseRespBytes),
      scopedResponseBytes: Math.round(scopedRespBytes),
      responseBytesSavedPct: Number(responseBytesSavedPct.toFixed(1)),
      baselineModelCalls: baseCalls,
      scopedModelCalls: scopedCalls,
      modelCallsSavedPct: Number(modelCallsSavedPct.toFixed(1)),
      baselineScriptedTokens: Math.round(baseTokens),
      scopedScriptedTokens: Math.round(scopedTokens),
      tokensSavedPct: Number(tokensSavedPct.toFixed(1)),
      recoveryP50Ms: Number(recoveryMs.toFixed(2)),
      recoveryBytes: Math.round(recoveryBytes),
      polls: 0,
      billedTokens: 0,
      usdCost: 0,
    });
  }

  const uniqueHashes = new Set(trials.map((t) => t.outcomeHash));
  const json = {
    schemaVersion: 1,
    issue: 303,
    pinned,
    outcomeEquivalence: {
      allIdentical: trials.every((t) => t.identicalAuthorizedOutcome) && uniqueHashes.size <= 1,
      outcomeHash: [...uniqueHashes][0] ?? null,
    },
    summary,
    trials,
  };

  const lines = [
    "# Resumable Scoped Subscriptions vs Full-Reload Benchmark (Issue #303)",
    "",
    `Environment: ${pinned.platform}, Node ${pinned.node}, Commit ${pinned.gitCommit}, Mode ${pinned.mode} (0 billed tokens, $0.00 USD).`,
    "",
    "| RTT (ms) | Baseline Delay p50 (ms) | Scoped Delay p50 (ms) | Baseline Wire Bytes | Scoped Wire Bytes | Bytes Saved | Response Bytes Saved | Model Calls (Base -> Scoped) | Model Calls Saved | Tokens Saved | Recovery p50 (ms) |",
    "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |",
  ];
  for (const row of summary) {
    lines.push(
      `| ${row.injectedRttMs} | ${row.baselineDeliveryP50Ms.toFixed(2)} | ${row.scopedDeliveryP50Ms.toFixed(2)} | ${row.baselineTotalBytes} | ${row.scopedTotalBytes} | ${row.bytesSavedPct.toFixed(1)}% | ${row.responseBytesSavedPct.toFixed(1)}% | ${row.baselineModelCalls} -> ${row.scopedModelCalls} | ${row.modelCallsSavedPct.toFixed(1)}% | ${row.tokensSavedPct.toFixed(1)}% | ${row.recoveryP50Ms.toFixed(2)} |`,
    );
  }
  lines.push("");
  return { json, markdown: lines.join("\n") };
}

export async function runResumableBenchmark(config) {
  const trials = [];
  for (const rttMs of config.latencyMs) {
    for (let i = 0; i < config.runs; i++) {
      trials.push(await runSingleTrial(config.ket, rttMs, i));
    }
  }
  const report = summarizeResumableReport(config, trials);
  mkdirSync(config.out, { recursive: true });
  writeFileSync(
    join(config.out, "bench-mcp-resumable.json"),
    JSON.stringify(report.json, null, 2) + "\n",
  );
  writeFileSync(join(config.out, "bench-mcp-resumable.md"), report.markdown);
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = parseResumableOptions(process.argv.slice(2));
  const report = await runResumableBenchmark(config);
  console.log(report.markdown);
}
