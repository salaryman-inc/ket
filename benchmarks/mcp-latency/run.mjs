import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";
import { connectAgent } from "../../sdk/typescript/index.ts";
import { startLoopbackRelay } from "./relay.mjs";
import {
  CROSS_MODULE_INITIAL_FILES,
  INITIAL_PRICING_SOURCE,
  TARGET_IMPLEMENTATIONS,
  addPhases,
  connectRawProxy,
  createTaskModel,
  defaultKetBin,
  readTimingsDelta,
  replayCrossModuleTask,
  replayFixedTask,
  zeroPhases,
} from "./task.mjs";

const root = resolve(import.meta.dirname, "../..");

export function parseOptions(args) {
  const string = { type: "string" };
  const boolean = { type: "boolean" };
  const { values: v } = parseArgs({
    args,
    options: {
      mock: boolean,
      "dry-run": boolean,
      provider: string,
      model: string,
      input: string,
      output: string,
      "max-usd": string,
      "max-tokens": string,
      runs: string,
      samples: string,
      latency: string,
      "model-turn-ms": string,
      out: string,
    },
  });
  const mock = Boolean(v.mock || v["dry-run"]);
  const runs = Number(v.runs ?? 1);
  const samples = Number(v.samples ?? (mock ? 3 : 5));
  const latencyMs = (v.latency ?? (mock ? "0,10" : "0,10,50")).split(",").map(Number);
  const modelTurnMs = Number(v["model-turn-ms"] ?? 0);
  assert(Number.isSafeInteger(runs) && runs > 0, "Expected positive --runs");
  assert(Number.isSafeInteger(samples) && samples > 0, "Expected positive --samples");
  assert(
    latencyMs.length > 0 && latencyMs.every((n) => Number.isSafeInteger(n) && n >= 0),
    "Expected non-negative integer --latency values",
  );
  assert(Number.isFinite(modelTurnMs) && modelTurnMs >= 0, "Expected non-negative --model-turn-ms");

  const rates = [v.input, v.output];
  if (mock) {
    assert(
      !v.provider && !v.model && rates.every((r) => r == null),
      "Mock mode does not accept live provider or pricing options",
    );
  } else {
    assert(
      v.provider &&
        v.model &&
        rates.every((r) => r?.trim() && Number.isFinite(Number(r)) && Number(r) >= 0),
      "Specify --mock or --provider openai|anthropic|gemini --model MODEL --input USD_PER_M --output USD_PER_M",
    );
  }
  const maxUsd = v["max-usd"] != null ? Number(v["max-usd"]) : null;
  const maxTokens = v["max-tokens"] != null ? Number(v["max-tokens"]) : null;
  if (maxUsd != null) assert(Number.isFinite(maxUsd) && maxUsd >= 0, "Expected non-negative --max-usd");
  if (maxTokens != null) assert(Number.isSafeInteger(maxTokens) && maxTokens > 0, "Expected positive --max-tokens");

  return {
    mock,
    runs,
    samples,
    latencyMs,
    modelTurnMs,
    provider: v.provider ?? "mock",
    model: v.model ?? "script",
    input: Number(v.input ?? 0),
    output: Number(v.output ?? 0),
    maxUsd,
    maxTokens,
    out: v.out ?? "target/mcp-latency",
  };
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

async function withWorkspace(ket, fn, files = { "src/pricing.ts": INITIAL_PRICING_SOURCE }) {
  const dir = mkdtempSync(join(tmpdir(), "ket-mcp-bench-"));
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
    for (const [relPath, content] of Object.entries(files)) {
      writeFileSync(join(repo, relPath), content);
    }
    cli("init", "--tracks", "dev");
    cli("daemon", "start", ".", "--profile", "agent");
    daemon = JSON.parse(readFileSync(join(repo, ".ket/daemon.json"), "utf8"));
    relay = await startLoopbackRelay(daemon.addr, 0);

    const provision = (actor, modules = "src__pricing", readModules = null) => {
      const key = join(dir, `${actor}.key`);
      const cert = join(dir, `${actor}.cert`);
      cli("actor", "keygen", actor, "--key", key, "--public-out", `${key}.pub`);
      const issueArgs = [
        "cert",
        "issue",
        actor,
        "--public-key",
        `${key}.pub`,
        "--out",
        cert,
        "--allowed-modules",
        modules,
        "--allowed-tracks",
        "dev",
        "--ttl",
        "3600",
      ];
      if (readModules) {
        issueArgs.push("--allowed-read-modules", readModules);
      }
      cli(...issueArgs);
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

async function runTsSdkMicrobenchmarks(ket, config) {
  const rows = [];
  await withWorkspace(ket, async ({ dir, daemon, relay, provision }) => {
    const primary = provision("ts-agent");
    const publisher = provision("ts-publisher");

    for (const rttMs of config.latencyMs) {
      relay.setRttMs(rttMs);

      const startupMs = [];
      for (let i = 0; i < Math.min(config.samples, 3); i++) {
        const logPath = join(dir, `ts-startup-${rttMs}-${i}.jsonl`);
        process.env.KET_BENCH_PROXY_TIMINGS_LOG = logPath;
        const start = performance.now();
        const client = await connectAgent({
          ket,
          daemon: relay.origin,
          token: daemon.token,
          key: primary.key,
          cert: primary.cert,
        });
        await client.request("ping");
        startupMs.push(performance.now() - start);
        client.close();
      }
      rows.push({
        workload: "Startup",
        system: "sdk-ts",
        authLabel: "full-auth:ts-sdk->proxy-stdio->http-bearer+ml-dsa-87",
        injectedRttMs: rttMs,
        trials: startupMs.length,
        p50Us: percentile(startupMs, 50) * 1000,
        p95Us: percentile(startupMs, 95) * 1000,
        p99Us: percentile(startupMs, 99) * 1000,
        meanUs: mean(startupMs) * 1000,
        phases: zeroPhases(),
      });

      const logPath = join(dir, `ts-warm-${rttMs}.jsonl`);
      process.env.KET_BENCH_PROXY_TIMINGS_LOG = logPath;
      let updateResolve = null;
      const client = await connectAgent({
        ket,
        daemon: relay.origin,
        token: daemon.token,
        key: primary.key,
        cert: primary.cert,
        onUpdate: (uri) => {
          if (uri === "ket://frontier" && updateResolve) {
            const fn = updateResolve;
            updateResolve = null;
            fn();
          }
        },
      });
      let cursor = readTimingsDelta(logPath, 0).cursor;

      const measureOp = async (workload, fn) => {
        const timesUs = [];
        const agg = zeroPhases();
        let okCount = 0;
        let errorCount = 0;
        for (let i = 0; i < config.samples; i++) {
          const start = performance.now();
          try {
            await fn(i);
            okCount += 1;
          } catch {
            errorCount += 1;
          }
          timesUs.push((performance.now() - start) * 1000);
          const delta = readTimingsDelta(logPath, cursor);
          cursor = delta.cursor;
          addPhases(agg, delta.phases);
        }
        const n = Math.max(1, timesUs.length);
        const avgPhases = Object.fromEntries(Object.entries(agg).map(([k, v]) => [k, v / n]));
        rows.push({
          workload,
          system: "sdk-ts",
          authLabel: "full-auth:ts-sdk->proxy-stdio->http-bearer+ml-dsa-87",
          injectedRttMs: rttMs,
          trials: timesUs.length,
          okCount,
          errorCount,
          p50Us: percentile(timesUs, 50),
          p95Us: percentile(timesUs, 95),
          p99Us: percentile(timesUs, 99),
          meanUs: mean(timesUs),
          throughputOpsS: okCount / Math.max(1e-9, timesUs.reduce((a, b) => a + b, 0) / 1e6),
          phases: avgPhases,
        });
      };

      await measureOp("Ping", () => client.request("ping"));
      await measureOp("Search", async () => {
        const res = await client.call("ket_search", { query: "subtotal" });
        assert.equal(res.ok, true);
      });
      await measureOp("Read", async () => {
        const res = await client.call("ket_read", { symbol: "src__pricing::subtotal" });
        assert.equal(res.ok, true);
      });
      await measureOp("Read (grouped 3 syms)", async () => {
        const res = await client.call("ket_read", {
          symbols: [
            "src__pricing::subtotal",
            "src__pricing::discount",
            "src__pricing::invoiceTotal",
          ],
          limit: 8,
        });
        assert.equal(res.ok, true);
        assert.equal(res.view, "group");
      });
      await measureOp("Read (bounded depth=1)", async () => {
        const res = await client.call("ket_read", {
          symbol: "src__pricing::invoiceTotal",
          depth: 1,
          direction: "both",
          limit: 8,
        });
        assert.equal(res.ok, true);
        assert.equal(res.view, "group");
      });
      await measureOp("Check", async (i) => {
        const res = await client.call("ket_check", {
          symbol: "src__pricing::subtotal",
          code: `export function subtotal(qty: number, unitPrice: number): number { return qty * unitPrice + ${i}; }`,
        });
        assert.equal(res.ok, true);
      });
      const initFrontierResp = await client.request("resources/read", { uri: "ket://frontier" });
      let currentFrontier = JSON.parse(initFrontierResp.contents[0].text).frontier;
      cursor = readTimingsDelta(logPath, cursor).cursor;

      await measureOp("Signed land", async (i) => {
        const res = await client.call("ket_land", {
          symbol: "src__pricing::subtotal",
          code: `export function subtotal(qty: number, unitPrice: number): number { return qty * unitPrice + ${i + 1}; }`,
          baseFrontier: currentFrontier,
          intent: `ts sdk land ${rttMs}-${i}`,
        });
        assert.equal(res.ok, true);
        assert.equal(res.status, "collapsed");
        currentFrontier = res.frontier;
      });
      await measureOp("Atomic batch", async (i) => {
        const res = await client.call("ket_land", {
          changes: [
            {
              symbol: "src__pricing::subtotal",
              code: `export function subtotal(qty: number, unitPrice: number): number { return qty * unitPrice + ${i + 10}; }`,
            },
            {
              symbol: "src__pricing::discount",
              code: TARGET_IMPLEMENTATIONS.discount,
            },
          ],
          baseFrontier: currentFrontier,
          intent: `ts sdk batch ${rttMs}-${i}`,
        });
        assert.equal(res.ok, true);
        assert.equal(res.status, "collapsed");
        currentFrontier = res.frontier;
      });

      await client.request("resources/subscribe", { uri: "ket://frontier" });
      cursor = readTimingsDelta(logPath, cursor).cursor;
      delete process.env.KET_BENCH_PROXY_TIMINGS_LOG;
      const pubClient = await connectAgent({
        ket,
        daemon: relay.origin,
        token: daemon.token,
        key: publisher.key,
        cert: publisher.cert,
      });
      process.env.KET_BENCH_PROXY_TIMINGS_LOG = logPath;

      const subTimesUs = [];
      const subAgg = zeroPhases();
      let subOk = 0;
      let subErr = 0;
      for (let i = 0; i < config.samples; i++) {
        let timer;
        let receivedAt = null;
        const notified = new Promise((resolveNotif, rejectNotif) => {
          timer = setTimeout(() => rejectNotif(new Error("SSE catch-up timeout")), 15000);
          updateResolve = () => {
            receivedAt = performance.now();
            clearTimeout(timer);
            resolveNotif();
          };
        });
        notified.catch(() => {});
        try {
          const commit = await pubClient.call("ket_land", {
            symbol: "src__pricing::discount",
            code: `export function discount(amount: number, pct: number): number { return (amount * Math.min(50, Math.max(0, pct))) / 100 + ${i}; }`,
            baseFrontier: currentFrontier,
            intent: `ts sub catchup ${rttMs}-${i}`,
          });
          assert.equal(commit.ok, true, `pubClient ket_land failed: ${JSON.stringify(commit)}`);
          currentFrontier = commit.frontier;
          const commitDone = performance.now();
          await notified;
          const notifyLagUs = Math.max(0, ((receivedAt ?? performance.now()) - commitDone) * 1000);
          const fr = await client.request("resources/read", { uri: "ket://frontier" });
          const parsed = JSON.parse(fr.contents[0].text);
          assert.equal(parsed.frontier, commit.frontier);
          const elapsedUs = Math.max(0, (performance.now() - commitDone) * 1000);
          subTimesUs.push(elapsedUs);
          const delta = readTimingsDelta(logPath, cursor);
          cursor = delta.cursor;
          delta.phases.transportUs += notifyLagUs;
          addPhases(subAgg, delta.phases);
          subOk += 1;
        } catch {
          subErr += 1;
        } finally {
          clearTimeout(timer);
          updateResolve = null;
        }
      }
      const subN = Math.max(1, subTimesUs.length);
      rows.push({
        workload: "Subscription catch-up",
        system: "sdk-ts",
        authLabel: "full-auth:ts-sdk->proxy-stdio->http-bearer+ml-dsa-87",
        injectedRttMs: rttMs,
        trials: config.samples,
        okCount: subOk,
        errorCount: subErr,
        p50Us: percentile(subTimesUs, 50),
        p95Us: percentile(subTimesUs, 95),
        p99Us: percentile(subTimesUs, 99),
        meanUs: mean(subTimesUs),
        throughputOpsS: subOk / Math.max(1e-9, subTimesUs.reduce((a, b) => a + b, 0) / 1e6),
        phases: Object.fromEntries(Object.entries(subAgg).map(([k, v]) => [k, v / subN])),
      });

      pubClient.close();
      client.close();
      delete process.env.KET_BENCH_PROXY_TIMINGS_LOG;
    }
  });
  return rows;
}

function summarizeTrials(rows) {
  const summaryGroups = [];
  const grouped = new Map();
  for (const row of rows) {
    const key = `${row.transport} / ${row.granularity} / rtt=${row.injectedRttMs}ms`;
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(row);
  }
  for (const [group, items] of grouped) {
    const avgPhases = zeroPhases();
    for (const item of items) addPhases(avgPhases, item.phases);
    for (const k of Object.keys(avgPhases)) avgPhases[k] /= items.length;
    summaryGroups.push({
      group,
      transport: items[0].transport,
      authLabel: items[0].authLabel,
      granularity: items[0].granularity,
      injectedRttMs: items[0].injectedRttMs,
      runs: items.length,
      passRate: items.filter((i) => i.pass).length / items.length,
      modelTurns: mean(items.map((i) => i.modelTurns)),
      toolCalls: mean(items.map((i) => i.toolCalls)),
      underlyingRoundTrips: mean(items.map((i) => i.underlyingRoundTrips)),
      billedTokens: mean(items.map((i) => i.tokens.billed)),
      scriptedTokenEstimate: mean(items.map((i) => i.tokens.scriptedEstimate)),
      usdCost: mean(items.map((i) => i.usdCost)),
      firstUsefulFeedbackMs: {
        p50: percentile(items.map((i) => i.firstUsefulFeedbackMs), 50),
        p95: percentile(items.map((i) => i.firstUsefulFeedbackMs), 95),
        p99: percentile(items.map((i) => i.firstUsefulFeedbackMs), 99),
      },
      objectiveToVerifiedChangeMs: {
        p50: percentile(items.map((i) => i.objectiveToVerifiedChangeMs), 50),
        p95: percentile(items.map((i) => i.objectiveToVerifiedChangeMs), 95),
        p99: percentile(items.map((i) => i.objectiveToVerifiedChangeMs), 99),
      },
      identicalOutcomeHash:
        new Set(items.map((i) => i.outcomeHash)).size === 1 ? items[0].outcomeHash : "MISMATCH",
      phases: avgPhases,
    });
  }
  return summaryGroups;
}

export function buildReport(config, microRows, replayRows, recorded = {}, crossModuleRows = []) {
  const summaryGroups = summarizeTrials(replayRows);
  const crossModuleSummary = summarizeTrials(crossModuleRows);

  const allOutcomeHashes = [...new Set(replayRows.map((r) => r.outcomeHash))];
  const allMerkleRoots = [...new Set(replayRows.map((r) => r.merkleRoot))];
  const crossOutcomeHashes = [...new Set(crossModuleRows.map((r) => r.outcomeHash))];
  const crossMerkleRoots = [...new Set(crossModuleRows.map((r) => r.merkleRoot))];

  const data = {
    schemaVersion: 1,
    pinned: {
      gitCommit: recorded.gitCommit ?? gitHead(),
      node: recorded.node ?? process.version,
      platform: recorded.platform ?? `${process.platform}-${process.arch}`,
      mode: config.mock ? "scripted-ci" : "live-budgeted",
      provider: config.provider,
      model: config.model,
      runs: config.runs,
      samples: config.samples,
      latencyMs: config.latencyMs,
      modelTurnMs: config.modelTurnMs,
      maxUsd: config.maxUsd,
      maxTokens: config.maxTokens,
    },
    outcomeEquivalence: {
      allPassed: replayRows.every((r) => r.pass),
      identicalAuthorizedOutcome: allOutcomeHashes.length === 1,
      identicalMerkleRoot: allMerkleRoots.length === 1,
      outcomeHash: allOutcomeHashes[0] ?? null,
      merkleRoot: allMerkleRoots[0] ?? null,
    },
    crossModuleEquivalence: {
      allPassed: crossModuleRows.every((r) => r.pass),
      identicalAuthorizedOutcome: crossOutcomeHashes.length <= 1,
      identicalMerkleRoot: crossMerkleRoots.length <= 1,
      outcomeHash: crossOutcomeHashes[0] ?? null,
      merkleRoot: crossMerkleRoots[0] ?? null,
    },
    tsSdkMicrobenchmarks: microRows,
    fixedTaskSummary: summaryGroups,
    fixedTaskTrials: replayRows,
    crossModuleSummary,
    crossModuleTrials: crossModuleRows,
  };

  const fmt = (n) => (n == null ? "—" : Number(n).toFixed(2));
  const md = [
    "# Authenticated MCP Fixed-Task Replay & TypeScript SDK Benchmark",
    "",
    `- Mode: ${data.pinned.mode} (${data.pinned.provider} / ${data.pinned.model})`,
    `- Platform: ${data.pinned.platform}, Node ${data.pinned.node}, Commit ${data.pinned.gitCommit}`,
    `- Controlled loopback RTTs: ${data.pinned.latencyMs.join(", ")} ms`,
    `- Identical authorized outcome hash: ${data.outcomeEquivalence.identicalAuthorizedOutcome ? "YES" : "NO"} (\`${data.outcomeEquivalence.outcomeHash}\`)`,
    `- Identical Frontier Merkle root: ${data.outcomeEquivalence.identicalMerkleRoot ? "YES" : "NO"}`,
    "",
    "## Fixed-Task Replay: Fine-Grained vs Grouped vs Grouped-Context Tools",
    "",
    "| Transport | Granularity | RTT (ms) | Turns | Tool Calls | Round Trips | Scripted Tokens | Response Bytes | Billed USD | First Feedback p50 (ms) | Verified Change p50 (ms) | Signing (ms) | Verify (ms) | Storage (ms) | Transport (ms) |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...summaryGroups.map(
      (g) =>
        `| ${g.transport} | ${g.granularity} | ${g.injectedRttMs} | ${fmt(g.modelTurns)} | ${fmt(g.toolCalls)} | ${fmt(g.underlyingRoundTrips)} | ${fmt(g.scriptedTokenEstimate)} | ${fmt(g.phases.responseBytes)} | ${fmt(g.usdCost)} | ${fmt(g.firstUsefulFeedbackMs.p50)} | ${fmt(g.objectiveToVerifiedChangeMs.p50)} | ${fmt(g.phases.signingUs / 1000)} | ${fmt(g.phases.verificationUs / 1000)} | ${fmt(g.phases.storageUs / 1000)} | ${fmt(g.phases.transportUs / 1000)} |`,
    ),
    ...(crossModuleSummary.length
      ? [
          "",
          "## Cross-Module Dependency Context Replay: Single-Item vs Grouped-Context (`depth=1`)",
          "",
          `- Identical cross-module outcome hash: ${data.crossModuleEquivalence.identicalAuthorizedOutcome ? "YES" : "NO"} (\`${data.crossModuleEquivalence.outcomeHash}\`)`,
          `- Identical cross-module Merkle root: ${data.crossModuleEquivalence.identicalMerkleRoot ? "YES" : "NO"}`,
          "",
          "| Transport | Granularity | RTT (ms) | Turns | Tool Calls | Round Trips | Scripted Tokens | Response Bytes | Billed USD | First Feedback p50 (ms) | Verified Change p50 (ms) | Signing (ms) | Verify (ms) | Storage (ms) | Transport (ms) |",
          "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
          ...crossModuleSummary.map(
            (g) =>
              `| ${g.transport} | ${g.granularity} | ${g.injectedRttMs} | ${fmt(g.modelTurns)} | ${fmt(g.toolCalls)} | ${fmt(g.underlyingRoundTrips)} | ${fmt(g.scriptedTokenEstimate)} | ${fmt(g.phases.responseBytes)} | ${fmt(g.usdCost)} | ${fmt(g.firstUsefulFeedbackMs.p50)} | ${fmt(g.objectiveToVerifiedChangeMs.p50)} | ${fmt(g.phases.signingUs / 1000)} | ${fmt(g.phases.verificationUs / 1000)} | ${fmt(g.phases.storageUs / 1000)} | ${fmt(g.phases.transportUs / 1000)} |`,
          ),
        ]
      : []),
    "",
    "## TypeScript SDK (`@ket/agent`) Microbenchmarks",
    "",
    "| Workload | RTT (ms) | p50 (us) | p95 (us) | p99 (us) | Round Trips | Request Bytes | Response Bytes | Signing (us) | Prep (us) | Verify (us) | Storage (us) | Transport (us) |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...microRows.map(
      (r) =>
        `| ${r.workload} | ${r.injectedRttMs} | ${fmt(r.p50Us)} | ${fmt(r.p95Us)} | ${fmt(r.p99Us)} | ${fmt(r.phases.roundTrips)} | ${fmt(r.phases.requestBytes)} | ${fmt(r.phases.responseBytes)} | ${fmt(r.phases.signingUs)} | ${fmt(r.phases.preparationUs)} | ${fmt(r.phases.verificationUs)} | ${fmt(r.phases.storageUs)} | ${fmt(r.phases.transportUs)} |`,
    ),
    "",
  ].join("\n");

  return { json: data, markdown: md };
}

export async function runHarness(config, ket = defaultKetBin()) {
  const microRows = await runTsSdkMicrobenchmarks(ket, config);
  const replayRows = [];
  const crossModuleRows = [];

  for (let run = 1; run <= config.runs; run++) {
    for (const rttMs of config.latencyMs) {
      for (const transport of ["sdk-ts", "agent-proxy"]) {
        for (const granularity of ["fine-grained", "grouped", "grouped-context"]) {
          await withWorkspace(ket, async ({ dir, daemon, relay, provision }) => {
            relay.setRttMs(rttMs);
            const cred = provision("task-agent");
            const logPath = join(dir, `task-${run}-${transport}-${granularity}-${rttMs}.jsonl`);
            process.env.KET_BENCH_PROXY_TIMINGS_LOG = logPath;
            const client =
              transport === "sdk-ts"
                ? await connectAgent({
                    ket,
                    daemon: relay.origin,
                    token: daemon.token,
                    key: cred.key,
                    cert: cred.cert,
                  })
                : await connectRawProxy({
                    ket,
                    daemon: relay.origin,
                    token: daemon.token,
                    key: cred.key,
                    cert: cred.cert,
                    timingsLog: logPath,
                  });
            try {
              const model = createTaskModel(config);
              const result = await replayFixedTask({
                client,
                granularity,
                model,
                timingsLog: logPath,
              });
              replayRows.push({
                run,
                transport,
                authLabel:
                  transport === "sdk-ts"
                    ? "full-auth:ts-sdk->proxy-stdio->http-bearer+ml-dsa-87"
                    : "full-auth:proxy-stdio->http-bearer+ml-dsa-87",
                injectedRttMs: rttMs,
                ...result,
              });
            } finally {
              client.close();
              delete process.env.KET_BENCH_PROXY_TIMINGS_LOG;
            }
          });
        }
      }
      for (const granularity of ["single-item", "grouped-context"]) {
        await withWorkspace(
          ket,
          async ({ dir, daemon, relay, provision }) => {
            relay.setRttMs(rttMs);
            const cred = provision(
              "cross-agent",
              "src__pricing,src__orders,src__billing",
              "src__pricing,src__orders,src__billing",
            );
            const logPath = join(dir, `cross-${run}-sdk-ts-${granularity}-${rttMs}.jsonl`);
            process.env.KET_BENCH_PROXY_TIMINGS_LOG = logPath;
            const client = await connectAgent({
              ket,
              daemon: relay.origin,
              token: daemon.token,
              key: cred.key,
              cert: cred.cert,
            });
            try {
              const model = createTaskModel(config);
              const result = await replayCrossModuleTask({
                client,
                granularity,
                model,
                timingsLog: logPath,
              });
              crossModuleRows.push({
                run,
                transport: "sdk-ts",
                authLabel: "full-auth:ts-sdk->proxy-stdio->http-bearer+ml-dsa-87",
                injectedRttMs: rttMs,
                ...result,
              });
            } finally {
              client.close();
              delete process.env.KET_BENCH_PROXY_TIMINGS_LOG;
            }
          },
          CROSS_MODULE_INITIAL_FILES,
        );
      }
    }
  }

  const out = buildReport(config, microRows, replayRows, {}, crossModuleRows);
  mkdirSync(config.out, { recursive: true });
  writeFileSync(join(config.out, "bench-mcp-task.json"), JSON.stringify(out.json, null, 2) + "\n");
  writeFileSync(join(config.out, "bench-mcp-task.md"), out.markdown);
  return out;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = parseOptions(process.argv.slice(2));
  const { json } = await runHarness(config);
  assert(json.outcomeEquivalence.allPassed, "Fixed-task acceptance oracle failed");
  assert(json.outcomeEquivalence.identicalAuthorizedOutcome, "Fine-grained and grouped outcomes diverged");
  assert(json.crossModuleEquivalence.allPassed, "Cross-module acceptance oracle failed");
  assert(
    json.crossModuleEquivalence.identicalAuthorizedOutcome,
    "Cross-module single-item and grouped-context outcomes diverged",
  );
  console.log("Wrote bench-mcp-task.json and bench-mcp-task.md in", resolve(config.out));
}
