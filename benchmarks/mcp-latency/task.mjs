import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { resolve } from "node:path";
import ts from "../../sdk/typescript/node_modules/typescript/lib/typescript.js";
import { configure, tool } from "../../examples/pure-agent-swarm/model.mjs";

export const INITIAL_PRICING_SOURCE = [
  "export function subtotal(qty: number, unitPrice: number): number {",
  "  return 0;",
  "}",
  "",
  "export function discount(amount: number, pct: number): number {",
  "  return 0;",
  "}",
  "",
  "export function invoiceTotal(qty: number, unitPrice: number, pct: number): number {",
  "  return 0;",
  "}",
  "",
].join("\n");

export const TARGET_IMPLEMENTATIONS = {
  subtotal: "export function subtotal(qty: number, unitPrice: number): number { return qty * unitPrice; }",
  discount:
    "export function discount(amount: number, pct: number): number { const clamped = pct < 0 ? 0 : pct > 50 ? 50 : pct; return (amount * clamped) / 100; }",
  invoiceTotalBuggy:
    "export function invoiceTotal(qty: number, unitPrice: number, pct: number): number { const sub = subtotal(qty, unitPrice); return sub - discount(sub); }",
  invoiceTotalFixed:
    "export function invoiceTotal(qty: number, unitPrice: number, pct: number): number { const sub = subtotal(qty, unitPrice); return sub - discount(sub, pct); }",
};

export const TASK_OBJECTIVE =
  "Implement subtotal(qty, unitPrice), discount(amount, pct) clamped to [0, 50], and invoiceTotal(qty, unitPrice, pct) in src/pricing.ts, verifying with ket_check before landing.";

export function zeroPhases() {
  return {
    queueUs: 0,
    transportUs: 0,
    serializationUs: 0,
    accessCheckUs: 0,
    signingUs: 0,
    preparationUs: 0,
    verificationUs: 0,
    retryUs: 0,
    storageUs: 0,
    snapshotPublishUs: 0,
    modelUs: 0,
    retries: 0,
    roundTrips: 0,
    requestBytes: 0,
    responseBytes: 0,
  };
}

export function addPhases(acc, delta) {
  if (!delta) return;
  for (const key of Object.keys(acc)) {
    if (typeof delta[key] === "number") acc[key] += delta[key];
  }
}

export function readTimingsDelta(logPath, cursor) {
  let raw = "";
  try {
    raw = readFileSync(logPath, "utf8");
  } catch {
    return { cursor, phases: zeroPhases() };
  }
  const lines = raw.split("\n").filter((l) => l.trim().length > 0);
  const acc = zeroPhases();
  for (let i = cursor; i < lines.length; i++) {
    try {
      const parsed = JSON.parse(lines[i]);
      addPhases(acc, parsed.timings);
    } catch {
      continue;
    }
  }
  return { cursor: lines.length, phases: acc };
}

/**
 * Verify final TypeScript pricing module with real tsc transpilation and a private
 * sandboxed Node evaluation oracle. Never exposes expectations to agents.
 */
export function verifyOutcomeOracle(symbolsByName) {
  const ordered = ["subtotal", "discount", "invoiceTotal"];
  const source = ordered.map((name) => String(symbolsByName[name] ?? "").trim()).join("\n");
  const normalizedHash = createHash("sha256").update(source).digest("hex");

  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      strict: true,
    },
    reportDiagnostics: true,
  });
  if (transpiled.diagnostics?.length) {
    return { pass: false, outcomeHash: normalizedHash, reason: "transpile diagnostics" };
  }
  const probe = `
const exports = {};
const module = { exports };
(function(exports, module) {
${transpiled.outputText}
})(exports, module);
const { subtotal, discount, invoiceTotal } = module.exports;
const results = [
  subtotal(4, 250),
  discount(1000, 20),
  discount(1000, 90),
  discount(1000, -10),
  invoiceTotal(4, 250, 20),
  invoiceTotal(4, 250, 80),
];
process.stdout.write(JSON.stringify(results));
`;
  const stdout = execFileSync(process.execPath, ["--max-old-space-size=64", "-e", probe], {
    env: {},
    timeout: 5000,
    encoding: "utf8",
  });
  const actual = JSON.parse(stdout);
  const expected = [1000, 200, 500, 0, 800, 500];
  const pass =
    Array.isArray(actual) &&
    actual.length === expected.length &&
    actual.every((v, i) => v === expected[i]);
  return { pass, outcomeHash: normalizedHash, actual };
}

/**
 * Direct raw JSON-RPC client over stdio to `ket agent-proxy` (without `@ket/agent` wrapper).
 */
export async function connectRawProxy({ ket, daemon, token, key, cert, timingsLog }) {
  const child = spawn(ket, ["agent-proxy", "--daemon", daemon, "--key", key, "--cert", cert], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      KET_DAEMON_TOKEN: token,
      ...(timingsLog ? { KET_BENCH_PROXY_TIMINGS_LOG: timingsLog } : {}),
    },
    windowsHide: true,
  });
  let nextId = 0;
  let closed = false;
  const pending = new Map();
  const updateListeners = new Set();

  const close = (err = new Error("proxy closed")) => {
    if (closed) return;
    closed = true;
    child.stdin.end();
    for (const entry of pending.values()) entry.reject(err);
    pending.clear();
  };
  child.on("error", close);
  child.on("close", () => close());

  createInterface({ input: child.stdout }).on("line", (line) => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (msg.method === "notifications/resources/updated") {
      for (const fn of updateListeners) fn(msg.params?.uri);
      return;
    }
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (msg.error) entry.reject(new Error(msg.error.message));
    else entry.resolve(msg.result);
  });

  const request = (method, params = {}) =>
    new Promise((resolveReq, rejectReq) => {
      if (closed) return rejectReq(new Error("proxy closed"));
      const id = ++nextId;
      pending.set(id, { resolve: resolveReq, reject: rejectReq });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });

  await request("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "ket-bench-raw-proxy", version: "0.2.0" },
  });
  child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');

  return {
    request,
    async call(name, args = {}) {
      const res = await request("tools/call", { name, arguments: args });
      return JSON.parse(res.content[0].text);
    },
    onUpdate(fn) {
      updateListeners.add(fn);
      return () => updateListeners.delete(fn);
    },
    close: () => close(),
  };
}

/**
 * Budget-enforced model adapter for deterministic scripted CI (`mock=true`)
 * and optional budgeted live Suite C runs (`mock=false`).
 */
export function createTaskModel(config, send = fetch, env = process.env) {
  const usage = {
    billedTokens: 0,
    inputTokens: 0,
    outputTokens: 0,
    usd: 0,
    scriptedTokenEstimate: 0,
    turns: 0,
    modelMs: 0,
  };

  if (config.mock) {
    const transcript = [{ role: "system", objective: TASK_OBJECTIVE }];
    return {
      usage,
      async step(promptContext, scriptedAction) {
        const start = performance.now();
        usage.turns += 1;
        transcript.push({ role: "user", content: promptContext });
        const promptBytes = Buffer.byteLength(JSON.stringify(transcript), "utf8");
        const outputBytes = Buffer.byteLength(JSON.stringify(scriptedAction), "utf8");
        transcript.push({ role: "assistant", content: scriptedAction });
        usage.scriptedTokenEstimate += Math.ceil((promptBytes + outputBytes) / 4);
        if (config.modelTurnMs > 0) {
          await new Promise((r) => setTimeout(r, config.modelTurnMs));
        }
        usage.modelMs += performance.now() - start;
        return scriptedAction;
      },
    };
  }

  const keyName = `${config.provider.toUpperCase()}_API_KEY`;
  const auth = { [keyName]: env[keyName] };
  const args = ["--provider", config.provider, "--model", config.model];
  configure(args, send, auth);

  const checkBudget = () => {
    if (config.maxUsd != null && usage.usd > config.maxUsd) {
      throw new Error(`Live budget exceeded: USD ${usage.usd.toFixed(6)} > max ${config.maxUsd}`);
    }
    if (config.maxTokens != null && usage.billedTokens > config.maxTokens) {
      throw new Error(`Live token budget exceeded: ${usage.billedTokens} > max ${config.maxTokens}`);
    }
  };

  return {
    usage,
    async step(promptContext, scriptedAction) {
      checkBudget();
      const start = performance.now();
      usage.turns += 1;
      const invoke = configure(
        args,
        async (...fetchArgs) => {
          const response = await send(...fetchArgs);
          if (response.ok) {
            const body = await response.clone().json();
            const u = body.usage ?? {};
            const inputTok = u.prompt_tokens ?? u.input_tokens ?? 0;
            const outputTok = u.completion_tokens ?? u.output_tokens ?? 0;
            assert(Number.isSafeInteger(inputTok) && Number.isSafeInteger(outputTok));
            usage.inputTokens += inputTok;
            usage.outputTokens += outputTok;
            usage.billedTokens += inputTok + outputTok;
            usage.usd += (inputTok * config.input + outputTok * config.output) / 1e6;
          }
          return response;
        },
        auth,
      );
      const spec = tool("emit_step", "Confirm the bounded next implementation step for pricing.ts", {
        plan: "Short confirmation of the bounded step",
      });
      await invoke({ objective: TASK_OBJECTIVE }, [promptContext], [spec]);
      usage.modelMs += performance.now() - start;
      checkBudget();
      return scriptedAction;
    },
  };
}

export const CROSS_MODULE_INITIAL_FILES = {
  "src/pricing.ts": [
    "export function subtotal(qty: number, unitPrice: number): number {",
    "  return qty * unitPrice;",
    "}",
    "",
    "export function discount(amount: number, pct: number): number {",
    "  return (amount * pct) / 100;",
    "}",
    "",
  ].join("\n"),
  "src/orders.ts": [
    'import { discount, subtotal } from "./pricing";',
    "",
    "export function invoiceTotal(qty: number, unitPrice: number, pct: number): number {",
    "  const sub = subtotal(qty, unitPrice);",
    "  return sub - discount(sub, pct);",
    "}",
    "",
  ].join("\n"),
  "src/billing.ts": [
    'import { invoiceTotal } from "./orders";',
    "",
    "export function formatReceipt(qty: number, unitPrice: number, pct: number): string {",
    "  return `USD:${invoiceTotal(qty, unitPrice, pct)}`;",
    "}",
    "",
  ].join("\n"),
  "src/internal_audit.ts": [
    'import { invoiceTotal } from "./orders";',
    "",
    "export function auditInvoice(qty: number, unitPrice: number, pct: number): number {",
    "  return invoiceTotal(qty, unitPrice, pct) + 999111;",
    "}",
    "",
  ].join("\n"),
};

export const CROSS_MODULE_TARGETS = {
  discount:
    "export function discount(amount: number, pct: number): number { const clamped = pct < 0 ? 0 : pct > 50 ? 50 : pct; return (amount * clamped) / 100; }",
  invoiceTotalBuggy:
    "export function invoiceTotal(qty: number, unitPrice: number, pct: number, fee: number = 0): number { const sub = subtotal(qty, unitPrice); return sub - discount(sub) + fee; }",
  invoiceTotalFixed:
    "export function invoiceTotal(qty: number, unitPrice: number, pct: number, fee: number = 0): number { const sub = subtotal(qty, unitPrice); return sub - discount(sub, pct) + fee; }",
  formatReceipt:
    'export function formatReceipt(qty: number, unitPrice: number, pct: number, fee: number = 0): string { return `USD:${invoiceTotal(qty, unitPrice, pct, fee)}`; }',
};

export const CROSS_MODULE_OBJECTIVE =
  "Clamp discount(amount, pct) to [0, 50] in src/pricing.ts, add a fee parameter to invoiceTotal in src/orders.ts, and update caller formatReceipt in src/billing.ts, verifying with ket_check before landing.";

export function verifyCrossModuleOracle(symbolsByName) {
  const ordered = ["subtotal", "discount", "invoiceTotal", "formatReceipt"];
  const source = ordered.map((name) => String(symbolsByName[name] ?? "").trim()).join("\n");
  const normalizedHash = createHash("sha256").update(source).digest("hex");

  const transpiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      strict: true,
    },
    reportDiagnostics: true,
  });
  if (transpiled.diagnostics?.length) {
    return { pass: false, outcomeHash: normalizedHash, reason: "transpile diagnostics" };
  }
  const probe = `
const exports = {};
const module = { exports };
(function(exports, module) {
${transpiled.outputText}
})(exports, module);
const { subtotal, discount, invoiceTotal, formatReceipt } = module.exports;
const results = [
  subtotal(4, 250),
  discount(1000, 90),
  discount(1000, -10),
  invoiceTotal(4, 250, 20, 25),
  formatReceipt(4, 250, 80, 15),
];
process.stdout.write(JSON.stringify(results));
`;
  const stdout = execFileSync(process.execPath, ["--max-old-space-size=64", "-e", probe], {
    env: {},
    timeout: 5000,
    encoding: "utf8",
  });
  const actual = JSON.parse(stdout);
  const expected = [1000, 500, 0, 825, "USD:515"];
  const pass =
    Array.isArray(actual) &&
    actual.length === expected.length &&
    actual.every((v, i) => v === expected[i]);
  return { pass, outcomeHash: normalizedHash, actual };
}

/**
 * Replay the fixed pricing task with `fine-grained`, `grouped`, or `grouped-context` MCP tools.
 */
export async function replayFixedTask({
  client,
  granularity,
  model,
  timingsLog,
}) {
  assert(
    granularity === "fine-grained" || granularity === "grouped" || granularity === "grouped-context",
  );
  const start = performance.now();
  let cursor = readTimingsDelta(timingsLog, 0).cursor;
  const phases = zeroPhases();
  let toolCalls = 0;
  let firstUsefulFeedbackMs = null;

  const timedCall = async (name, args) => {
    toolCalls += 1;
    const res = await client.call(name, args);
    const delta = readTimingsDelta(timingsLog, cursor);
    cursor = delta.cursor;
    addPhases(phases, delta.phases);
    return res;
  };

  if (granularity === "fine-grained") {
    const searchAction = await model.step(
      { turn: 1, objective: TASK_OBJECTIVE, granularity },
      { tool: "ket_search", args: { query: "invoiceTotal" } },
    );
    const searchRes = await timedCall(searchAction.tool, searchAction.args);
    assert.equal(searchRes.ok, true);

    const readAction = await model.step(
      { turn: 2, searchMatches: searchRes.matches?.length ?? 0 },
      { symbols: ["src__pricing::subtotal", "src__pricing::discount", "src__pricing::invoiceTotal"] },
    );
    const reads = {};
    for (const sym of readAction.symbols) {
      const r = await timedCall("ket_read", { symbol: sym });
      assert.equal(r.ok, true);
      reads[sym] = r.code;
    }

    const checkAction = await model.step(
      { turn: 3, reads },
      {
        tool: "ket_check",
        args: { symbol: "src__pricing::invoiceTotal", code: TARGET_IMPLEMENTATIONS.invoiceTotalBuggy },
      },
    );
    const checkBuggy = await timedCall(checkAction.tool, checkAction.args);
    assert.equal(checkBuggy.ok, false, "Expected real compiler diagnostic on buggy first check");
    firstUsefulFeedbackMs = performance.now() - start;

    const landAction = await model.step(
      { turn: 4, diagnostics: checkBuggy.summary ?? checkBuggy.verification?.typeErrors ?? "type error" },
      {
        edits: [
          { symbol: "src__pricing::subtotal", code: TARGET_IMPLEMENTATIONS.subtotal },
          { symbol: "src__pricing::discount", code: TARGET_IMPLEMENTATIONS.discount },
          { symbol: "src__pricing::invoiceTotal", code: TARGET_IMPLEMENTATIONS.invoiceTotalFixed },
        ],
      },
    );
    for (const item of landAction.edits) {
      const landed = await timedCall("ket_land", {
        symbol: item.symbol,
        code: item.code,
        intent: `fine-grained update ${item.symbol}`,
      });
      assert.equal(landed.ok, true, `fine-grained ket_land failed: ${JSON.stringify(landed)}`);
      assert.equal(landed.status, "collapsed");
    }

    const finalAction = await model.step(
      { turn: 5, status: "verify live frontier" },
      { tool: "ket_check", args: { module: "src__pricing" } },
    );
    const finalCheck = await timedCall(finalAction.tool, finalAction.args);
    assert.equal(finalCheck.ok, true, `final ket_check failed: ${JSON.stringify(finalCheck)}`);
  } else if (granularity === "grouped-context") {
    const readAction = await model.step(
      { turn: 1, objective: TASK_OBJECTIVE, granularity },
      {
        tool: "ket_read",
        args: {
          symbols: [
            "src__pricing::subtotal",
            "src__pricing::discount",
            "src__pricing::invoiceTotal",
          ],
          depth: 1,
          direction: "both",
          limit: 8,
        },
      },
    );
    const ctxRead = await timedCall(readAction.tool, readAction.args);
    assert.equal(ctxRead.ok, true);
    assert.equal(ctxRead.view, "group");
    assert.equal(ctxRead.readTracked, true);

    const groupedReads = Object.fromEntries(
      (ctxRead.items ?? []).map((item) => [item.symbol, item.code]),
    );
    const checkAction = await model.step(
      { turn: 2, frontier: ctxRead.frontier, reads: groupedReads },
      {
        tool: "ket_check",
        args: {
          changes: [
            { symbol: "src__pricing::subtotal", code: TARGET_IMPLEMENTATIONS.subtotal },
            { symbol: "src__pricing::discount", code: TARGET_IMPLEMENTATIONS.discount },
            { symbol: "src__pricing::invoiceTotal", code: TARGET_IMPLEMENTATIONS.invoiceTotalBuggy },
          ],
        },
      },
    );
    const checkBuggy = await timedCall(checkAction.tool, checkAction.args);
    assert.equal(checkBuggy.ok, false, "Expected real compiler diagnostic on grouped-context first check");
    firstUsefulFeedbackMs = performance.now() - start;

    const landAction = await model.step(
      { turn: 3, diagnostics: checkBuggy.summary ?? checkBuggy.verification?.typeErrors ?? "type error" },
      {
        tool: "ket_land",
        args: {
          baseFrontier: ctxRead.frontier,
          changes: [
            { symbol: "src__pricing::subtotal", code: TARGET_IMPLEMENTATIONS.subtotal },
            { symbol: "src__pricing::discount", code: TARGET_IMPLEMENTATIONS.discount },
            { symbol: "src__pricing::invoiceTotal", code: TARGET_IMPLEMENTATIONS.invoiceTotalFixed },
          ],
          intent: "grouped-context atomic pricing implementation",
        },
      },
    );
    const landed = await timedCall(landAction.tool, landAction.args);
    assert.equal(landed.ok, true, `grouped-context atomic ket_land failed: ${JSON.stringify(landed)}`);
    assert.equal(landed.status, "collapsed");
  } else {
    const readAction = await model.step(
      { turn: 1, objective: TASK_OBJECTIVE, granularity },
      { tool: "ket_read", args: { module: "src__pricing" } },
    );
    const modRead = await timedCall(readAction.tool, readAction.args);
    assert.equal(modRead.ok, true);

    const checkAction = await model.step(
      { turn: 2, moduleCode: modRead.code ?? modRead.content },
      {
        tool: "ket_check",
        args: {
          changes: [
            { symbol: "src__pricing::subtotal", code: TARGET_IMPLEMENTATIONS.subtotal },
            { symbol: "src__pricing::discount", code: TARGET_IMPLEMENTATIONS.discount },
            { symbol: "src__pricing::invoiceTotal", code: TARGET_IMPLEMENTATIONS.invoiceTotalBuggy },
          ],
        },
      },
    );
    const checkBuggy = await timedCall(checkAction.tool, checkAction.args);
    assert.equal(checkBuggy.ok, false, "Expected real compiler diagnostic on grouped first check");
    firstUsefulFeedbackMs = performance.now() - start;

    const landAction = await model.step(
      { turn: 3, diagnostics: checkBuggy.summary ?? checkBuggy.verification?.typeErrors ?? "type error" },
      {
        tool: "ket_land",
        args: {
          changes: [
            { symbol: "src__pricing::subtotal", code: TARGET_IMPLEMENTATIONS.subtotal },
            { symbol: "src__pricing::discount", code: TARGET_IMPLEMENTATIONS.discount },
            { symbol: "src__pricing::invoiceTotal", code: TARGET_IMPLEMENTATIONS.invoiceTotalFixed },
          ],
          intent: "grouped atomic pricing implementation",
        },
      },
    );
    const landed = await timedCall(landAction.tool, landAction.args);
    assert.equal(landed.ok, true, `grouped atomic ket_land failed: ${JSON.stringify(landed)}`);
    assert.equal(landed.status, "collapsed");
  }

  const objectiveToVerifiedChangeMs = performance.now() - start;
  phases.modelUs = model.usage.modelMs * 1000;

  const finalSymbols = {};
  for (const name of ["subtotal", "discount", "invoiceTotal"]) {
    const r = await client.call("ket_read", { symbol: `src__pricing::${name}` });
    assert.equal(r.ok, true);
    finalSymbols[name] = r.code;
  }
  const frontierResp = await client.request("resources/read", { uri: "ket://frontier" });
  const frontierData = JSON.parse(frontierResp.contents[0].text);
  const oracle = verifyOutcomeOracle(finalSymbols);

  return {
    granularity,
    modelTurns: model.usage.turns,
    toolCalls,
    underlyingRoundTrips: phases.roundTrips,
    tokens: {
      billed: model.usage.billedTokens,
      input: model.usage.inputTokens,
      output: model.usage.outputTokens,
      scriptedEstimate: model.usage.scriptedTokenEstimate,
    },
    usdCost: model.usage.usd,
    firstUsefulFeedbackMs,
    objectiveToVerifiedChangeMs,
    pass: oracle.pass,
    outcomeHash: oracle.outcomeHash,
    merkleRoot: frontierData.merkleRoot,
    frontier: frontierData.frontier,
    phases,
  };
}

/**
 * Replay the cross-module dependency refactor comparing individual single-item reads
 * against one bounded dependency-expanded grouped `ket_read` + atomic `changes`.
 */
export async function replayCrossModuleTask({
  client,
  granularity,
  model,
  timingsLog,
}) {
  assert(granularity === "single-item" || granularity === "grouped-context");
  const start = performance.now();
  let cursor = readTimingsDelta(timingsLog, 0).cursor;
  const phases = zeroPhases();
  let toolCalls = 0;
  let firstUsefulFeedbackMs = null;

  const timedCall = async (name, args) => {
    toolCalls += 1;
    const res = await client.call(name, args);
    const delta = readTimingsDelta(timingsLog, cursor);
    cursor = delta.cursor;
    addPhases(phases, delta.phases);
    return res;
  };

  if (granularity === "single-item") {
    const discoverAction = await model.step(
      { turn: 1, objective: CROSS_MODULE_OBJECTIVE, granularity },
      {
        callees: { calleesOf: "src__orders::invoiceTotal" },
        callers: { callersOf: "src__orders::invoiceTotal" },
      },
    );
    const callees = await timedCall("ket_search", discoverAction.callees);
    const callers = await timedCall("ket_search", discoverAction.callers);
    assert.equal(callees.ok, true);
    assert.equal(callers.ok, true);
    assert(!JSON.stringify(callers).includes("auditInvoice"), "restricted caller leaked");

    const readAction = await model.step(
      {
        turn: 2,
        callees,
        callers,
      },
      {
        symbols: [
          "src__orders::invoiceTotal",
          "src__pricing::subtotal",
          "src__pricing::discount",
          "src__billing::formatReceipt",
        ],
      },
    );
    const reads = {};
    for (const sym of readAction.symbols) {
      const r = await timedCall("ket_read", { symbol: sym });
      assert.equal(r.ok, true);
      reads[sym] = r;
    }

    const checkAction = await model.step(
      { turn: 3, reads },
      {
        tool: "ket_check",
        args: {
          changes: [
            { symbol: "src__pricing::discount", code: CROSS_MODULE_TARGETS.discount },
            { symbol: "src__orders::invoiceTotal", code: CROSS_MODULE_TARGETS.invoiceTotalBuggy },
            { symbol: "src__billing::formatReceipt", code: CROSS_MODULE_TARGETS.formatReceipt },
          ],
        },
      },
    );
    const checkBuggy = await timedCall(checkAction.tool, checkAction.args);
    assert.equal(checkBuggy.ok, false, "Expected real compiler diagnostic on cross-module first check");
    firstUsefulFeedbackMs = performance.now() - start;

    const landAction = await model.step(
      { turn: 4, diagnostics: checkBuggy.summary ?? "type error" },
      {
        changes: [
          { symbol: "src__pricing::discount", code: CROSS_MODULE_TARGETS.discount },
          { symbol: "src__orders::invoiceTotal", code: CROSS_MODULE_TARGETS.invoiceTotalFixed },
          { symbol: "src__billing::formatReceipt", code: CROSS_MODULE_TARGETS.formatReceipt },
        ],
      },
    );
    const landed = await timedCall("ket_land", {
      changes: landAction.changes,
      intent: "single-item read followed by atomic cross-module refactor",
    });
    assert.equal(landed.ok, true, `cross-module single-item ket_land failed: ${JSON.stringify(landed)}`);
    assert.equal(landed.status, "collapsed");
  } else {
    const readAction = await model.step(
      { turn: 1, objective: CROSS_MODULE_OBJECTIVE, granularity },
      {
        tool: "ket_read",
        args: {
          symbol: "src__orders::invoiceTotal",
          depth: 1,
          direction: "both",
          limit: 8,
        },
      },
    );
    const ctxRead = await timedCall(readAction.tool, readAction.args);
    assert.equal(ctxRead.ok, true);
    assert.equal(ctxRead.view, "group");
    assert.equal(ctxRead.readTracked, true);
    assert.equal(ctxRead.count, 4);
    assert(!JSON.stringify(ctxRead).includes("auditInvoice"), "restricted caller leaked in grouped context");

    const checkAction = await model.step(
      { turn: 2, context: ctxRead },
      {
        tool: "ket_check",
        args: {
          changes: [
            { symbol: "src__pricing::discount", code: CROSS_MODULE_TARGETS.discount },
            { symbol: "src__orders::invoiceTotal", code: CROSS_MODULE_TARGETS.invoiceTotalBuggy },
            { symbol: "src__billing::formatReceipt", code: CROSS_MODULE_TARGETS.formatReceipt },
          ],
        },
      },
    );
    const checkBuggy = await timedCall(checkAction.tool, checkAction.args);
    assert.equal(checkBuggy.ok, false, "Expected real compiler diagnostic on grouped-context check");
    firstUsefulFeedbackMs = performance.now() - start;

    const landAction = await model.step(
      { turn: 3, diagnostics: checkBuggy.summary ?? "type error" },
      {
        tool: "ket_land",
        args: {
          baseFrontier: ctxRead.frontier,
          changes: [
            { symbol: "src__pricing::discount", code: CROSS_MODULE_TARGETS.discount },
            { symbol: "src__orders::invoiceTotal", code: CROSS_MODULE_TARGETS.invoiceTotalFixed },
            { symbol: "src__billing::formatReceipt", code: CROSS_MODULE_TARGETS.formatReceipt },
          ],
          intent: "grouped-context atomic cross-module refactor",
        },
      },
    );
    const landed = await timedCall(landAction.tool, landAction.args);
    assert.equal(landed.ok, true, `cross-module grouped-context ket_land failed: ${JSON.stringify(landed)}`);
    assert.equal(landed.status, "collapsed");
  }

  const objectiveToVerifiedChangeMs = performance.now() - start;
  phases.modelUs = model.usage.modelMs * 1000;

  const finalSymbols = {};
  for (const [name, sym] of [
    ["subtotal", "src__pricing::subtotal"],
    ["discount", "src__pricing::discount"],
    ["invoiceTotal", "src__orders::invoiceTotal"],
    ["formatReceipt", "src__billing::formatReceipt"],
  ]) {
    const r = await client.call("ket_read", { symbol: sym });
    assert.equal(r.ok, true);
    finalSymbols[name] = r.code;
  }
  const frontierResp = await client.request("resources/read", { uri: "ket://frontier" });
  const frontierData = JSON.parse(frontierResp.contents[0].text);
  const oracle = verifyCrossModuleOracle(finalSymbols);

  return {
    granularity,
    modelTurns: model.usage.turns,
    toolCalls,
    underlyingRoundTrips: phases.roundTrips,
    tokens: {
      billed: model.usage.billedTokens,
      input: model.usage.inputTokens,
      output: model.usage.outputTokens,
      scriptedEstimate: model.usage.scriptedTokenEstimate,
    },
    usdCost: model.usage.usd,
    firstUsefulFeedbackMs,
    objectiveToVerifiedChangeMs,
    pass: oracle.pass,
    outcomeHash: oracle.outcomeHash,
    merkleRoot: frontierData.merkleRoot,
    frontier: frontierData.frontier,
    phases,
  };
}

export const defaultKetBin = () =>
  resolve(process.env.KET_BIN ?? resolve(import.meta.dirname, "../../target/debug/ket"));
