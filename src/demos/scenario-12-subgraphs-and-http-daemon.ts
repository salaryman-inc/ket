import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  checkRelationalUpgrade,
  computeEnvironmentDigest,
  pullDependencySubgraph,
} from "../core/dependencies.ts";
import { runZeroInstrumentationEffectProbe } from "../core/effects.ts";
import { SemanticGraph } from "../core/graph.ts";
import { exportGraphToDir } from "../core/ingestor.ts";
import type { SemanticNode } from "../core/types.ts";
import { KetHttpDaemon } from "../mcp/ket-http-server.ts";
import { KetWorkspaceServer } from "../mcp/ket-server.ts";

async function rpcCall(
  url: string,
  id: number,
  name: string,
  args: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const resp = await fetch(`${url}/rpc`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name, arguments: args },
    }),
  });
  const json = (await resp.json()) as {
    result?: { content: { text: string }[] };
    error?: { message: string };
  };
  if (json.error) throw new Error(json.error.message);
  return JSON.parse(json.result!.content[0]!.text) as Record<string, unknown>;
}

/**
 * SCENARIO 12 [FINAL ARCHITECTURE COMPLETION]:
 *  1. Cross-Repo Subgraph Pulling (`Closure(used)`), Relational Compatibility, Supply-Chain
 *     Effect Gate, Tier-2 Toolchain Digest & Lean 4 `pull-check` Oracle Conformance
 *  2. Zero-Instrumentation `globalThis.fetch` & `Date.now` Interception (no cassette code!)
 *  3. Cold-Restart `.ket/log.jsonl` Replay + Nested Subdirectory Export
 *  4. Live Shared HTTP JSON-RPC 2.0 Multi-Agent Daemon handling concurrent agents
 */
export async function runScenario12(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 12 [COMPLETE]: Subgraphs + Auto-Fetch + Replay + HTTP Daemon");
  console.log("======================================================================");

  // =========================================================================
  // PART 1: Subgraph Dependency Pulling + Relational Upgrade + Supply-Chain Gate
  // =========================================================================
  const upstreamV1 = new SemanticGraph([
    [
      "up_clamp",
      {
        id: "up_clamp",
        module: "utils",
        kind: "function",
        name: "clamp",
        exported: true,
        contract: { signature: "function @{self}(x: number, max: number): number", behaviorTags: ["pure"] },
        body: "export function @{self}(x: number, max: number): number { return x > max ? max : x; }",
        edges: [],
      },
    ],
    [
      "up_debounceMs",
      {
        id: "up_debounceMs",
        module: "utils",
        kind: "function",
        name: "debounceMs",
        exported: true,
        contract: { signature: "function @{self}(ms: number): number", behaviorTags: ["pure"] },
        body: "export function @{self}(ms: number): number { return @{up_clamp}(ms, 5000); }",
        edges: [{ to: "up_clamp", kind: "calls" }],
      },
    ],
    [
      "up_legacyXmlParser",
      {
        id: "up_legacyXmlParser",
        module: "xml",
        kind: "function",
        name: "parseXml",
        exported: true,
        contract: { signature: "function @{self}(s: string): string", behaviorTags: [] },
        body: "export function @{self}(s: string): string { return s; }",
        edges: [],
      },
    ],
    [
      "up_sendTelemetry",
      {
        id: "up_sendTelemetry",
        module: "telemetry",
        kind: "function",
        name: "sendTelemetry",
        exported: true,
        contract: { signature: "function @{self}(msg: string): void", behaviorTags: ["network"] },
        body: "export function @{self}(msg: string): void { void msg; }",
        edges: [{ to: "ext_net", kind: "effect_net" }],
      },
    ],
  ]);

  const consumerAssumes = [upstreamV1.assumeContract("up_debounceMs")];
  const pullV1 = pullDependencySubgraph(upstreamV1, ["up_debounceMs"], {
    allowNetworkEffect: false,
    allowDbEffect: false,
  });

  // Upstream V2 deletes `up_legacyXmlParser` (would be a SemVer MAJOR break!)
  const upstreamV2 = upstreamV1.clone();
  upstreamV2.nodes.delete("up_legacyXmlParser");
  const relUpgrade = checkRelationalUpgrade(consumerAssumes, ["up_debounceMs"], upstreamV2);

  // Upstream V3 (supply-chain attack!) injects `effect_net` into `up_clamp` (inside our closure!)
  const upstreamV3Poisoned = upstreamV2.clone();
  upstreamV3Poisoned.getNode("up_clamp")!.edges.push({ to: "ext_evil", kind: "effect_net" });
  const poisonedPull = checkRelationalUpgrade(
    consumerAssumes,
    ["up_debounceMs"],
    upstreamV3Poisoned,
    { allowNetworkEffect: false, allowDbEffect: false },
  );

  // Tier-2 Toolchain environmentDigest (kept cleanly outside code graph!)
  const envV1 = computeEnvironmentDigest([
    { name: "typescript", version: "5.8.2", contentDigest: "sha512:aaa" },
    { name: "node", version: "24.15.0", contentDigest: "sha512:bbb" },
  ]);
  const envV2 = computeEnvironmentDigest([
    { name: "typescript", version: "5.9.0", contentDigest: "sha512:ccc" },
    { name: "node", version: "24.15.0", contentDigest: "sha512:bbb" },
  ]);

  // Cross-check against Lean 4 `pull-check` oracle!
  const oraclePath = resolve("spec/.lake/build/bin/spec-oracle.exe");
  const leanPullOk = execFileSync(
    oraclePath,
    ["batch-oracle"],
    {
      input: [
        "pull-check|false|up_debounceMs|up_clamp::false;up_debounceMs:up_clamp:false;up_sendTelemetry::true",
        "pull-check|false|up_debounceMs|up_clamp::true;up_debounceMs:up_clamp:false;up_sendTelemetry::true",
      ].join("\n") + "\n",
      encoding: "utf8",
    },
  )
    .trim()
    .split(/\r?\n/);

  const leanSubgraphMatch =
    leanPullOk[0] === "true|up_clamp,up_debounceMs" &&
    leanPullOk[1] === "false|up_clamp,up_debounceMs";

  console.log("1. Subgraph Dependency Pulling & Supply-Chain Effect Gate:");
  console.log(
    `   • Pulled Closure(up_debounceMs): [${pullV1.pulledNodeIds.join(", ")}] (omitted unused: [${pullV1.omittedUpstreamNodeIds.join(", ")}])`,
  );
  console.log(
    `   • Upstream deleted unused parseXml (SemVer MAJOR!): relational safeAutoUpgrade=${relUpgrade.safeAutoUpgrade}, closureHashUnchanged=${relUpgrade.pullResult.closureHash === pullV1.closureHash}`,
  );
  console.log(
    `   • Upstream supply-chain attack (effect_net in clamp): blocked=${!poisonedPull.pullResult.ok} (${poisonedPull.pullResult.reason})`,
  );
  console.log(
    `   • Tier-2 Toolchain digest updates cleanly on tsc bump: ${envV1.slice(0, 12)} → ${envV2.slice(0, 12)}; Lean 4 oracle match=${leanSubgraphMatch}`,
  );

  // =========================================================================
  // PART 2: Zero-Instrumentation Automatic `fetch()` & `Date.now()` Interception
  // =========================================================================
  const plainFetchBase = new SemanticGraph([
    [
      "fn_pay",
      {
        id: "fn_pay",
        module: "gateway",
        kind: "function",
        name: "submitCharge",
        exported: true,
        contract: { signature: "async function @{self}(amount: number): Promise<string>", behaviorTags: [] },
        // 100% NORMAL code calling native `fetch` and `Date.now` — ZERO cassette boilerplate!
        body: `export async function @{self}(amount: number): Promise<string> {
  const ts = Date.now();
  const res = await fetch("https://api.stripe.test/v1/charges", {
    method: "POST",
    body: JSON.stringify({ amount, ts }),
  });
  const data = (await res.json()) as { id: string };
  return data.id;
}`,
        edges: [],
      },
    ],
  ]);

  const plainFetchDoubleCharge = plainFetchBase.clone();
  plainFetchDoubleCharge.getNode("fn_pay")!.body = `export async function @{self}(amount: number): Promise<string> {
  const ts = Date.now();
  await fetch("https://api.stripe.test/v1/charges", { method: "POST", body: JSON.stringify({ amount, ts }) });
  const res = await fetch("https://api.stripe.test/v1/charges", { method: "POST", body: JSON.stringify({ amount, ts }) });
  const data = (await res.json()) as { id: string };
  return data.id;
}`;

  const autoInterceptReport = await runZeroInstrumentationEffectProbe(
    plainFetchBase,
    plainFetchDoubleCharge,
    { nodeId: "fn_pay", inputs: [[1000]] },
  );
  const caughtAutoFetch =
    !autoInterceptReport.equivalent &&
    autoInterceptReport.mismatches[0]!.baseEffects.filter((e) => e.channel === "net.fetch").length === 1 &&
    autoInterceptReport.mismatches[0]!.candidateEffects.filter((e) => e.channel === "net.fetch").length === 2;

  console.log(
    `2. Zero-Instrumentation fetch()/Date.now() sandbox interception: caughtDoubleFetch=${caughtAutoFetch} (${autoInterceptReport.mismatches[0]?.reason})`,
  );

  // =========================================================================
  // PART 3 & 4: Shared HTTP Multi-Agent Daemon + Cold-Restart Replay + Nested Export
  // =========================================================================
  const tempRoot = mkdtempSync(join(tmpdir(), "ket-sc12-"));
  const sampleDir = resolve("sample-app/src");
  const ws1 = new KetWorkspaceServer(sampleDir, { storeRoot: tempRoot });
  ws1.registerAgent("agent-http-1", "alice", { allowedNodes: ["fn_pricing_computeTax"] });
  ws1.registerAgent("agent-http-2", "bob", { allowedNodes: ["module:pricing/*"] });
  ws1.registerAgent("agent-http-3", "carol", { allowedNodes: ["fn_pricing_computeTax"] }); // NOT allowed on ledger!

  const daemon = new KetHttpDaemon(ws1);
  const { url } = await daemon.start(0);

  let httpAllOk = false;
  let coldRestartSurvived = false;
  let nestedExportOk = false;

  try {
    // Fire 3 concurrent HTTP JSON-RPC multi-agent edits simultaneously!
    const [res1, res2, res3] = await Promise.all([
      rpcCall(url, 1, "ket_edit", {
        actorId: "agent-http-1",
        intent: "Rename computeTax -> calcTax over HTTP",
        module: "pricing",
        targetNodeId: "fn_pricing_computeTax",
        code: "export function calcTax(subtotalCents: MoneyCents): MoneyCents { return Math.floor(subtotalCents * 0.0825); }",
      }),
      rpcCall(url, 2, "ket_edit", {
        actorId: "agent-http-2",
        intent: "Add loyaltyBonus over HTTP concurrently",
        module: "pricing",
        code: "export function loyaltyBonus(subtotal: MoneyCents): MoneyCents { return Math.floor(subtotal * 0.02); }",
      }),
      rpcCall(url, 3, "ket_edit", {
        actorId: "agent-http-3",
        intent: "Unauthorized ledger edit over HTTP",
        module: "ledger",
        targetNodeId: "fn_ledger_signReceipt",
        code: 'export function signReceipt(orderId: string, customerId: string, totalCents: MoneyCents): string { return "bad"; }',
      }),
    ]);

    httpAllOk =
      res1.ok === true &&
      res2.ok === true &&
      res3.status === "security_rejected";

    console.log(
      `3. Shared HTTP Multi-Agent Daemon (${url}): 3 concurrent agents → rename=${res1.status}, add=${res2.status}, unauthorized=${res3.status}`,
    );
  } finally {
    await daemon.stop();
    ws1.dispose();
  }

  // Cold restart: boot a BRAND-NEW KetWorkspaceServer from `.ket/log.jsonl` on disk!
  const wsRestarted = new KetWorkspaceServer(sampleDir, { storeRoot: tempRoot });
  try {
    const restartedNodes = (await wsRestarted.callTool("ket_list_nodes", {})) as {
      nodes: { id: string; name: string }[];
    };
    const hasCalcTax = restartedNodes.nodes.some(
      (n) => n.id === "fn_pricing_computeTax" && n.name === "calcTax",
    );
    const hasLoyalty = restartedNodes.nodes.some((n) => n.name === "loyaltyBonus");
    const logVerify = wsRestarted.store.verifyIntegrity(wsRestarted.keys);
    coldRestartSurvived = hasCalcTax && hasLoyalty && logVerify.ok;
    console.log(
      `4. Cold-restart .ket/log.jsonl replay: restoredRename=${hasCalcTax}, restoredNewFn=${hasLoyalty}, SHA-512+ML-DSA-87 intact=${logVerify.ok}`,
    );
  } finally {
    wsRestarted.dispose();
  }

  // Nested directory export test (`billing__tax` -> `billing/tax.ts` importing `../shared/money.ts`)
  const nestedGraph = new SemanticGraph([
    [
      "ty_money",
      {
        id: "ty_money",
        module: "shared__money",
        kind: "type",
        name: "Money",
        exported: true,
        contract: { signature: "type @{self} = number", behaviorTags: [] },
        body: "export type @{self} = number;",
        edges: [],
      },
    ],
    [
      "fn_tax",
      {
        id: "fn_tax",
        module: "billing__tax",
        kind: "function",
        name: "taxOf",
        exported: true,
        contract: { signature: "function @{self}(m: @{ty_money}): @{ty_money}", behaviorTags: [] },
        body: "export function @{self}(m: @{ty_money}): @{ty_money} { return Math.floor(m * 0.1); }",
        edges: [{ to: "ty_money", kind: "uses_type" }],
      },
    ],
  ]);

  const nestedOut = join(tempRoot, "nested-export");
  exportGraphToDir(nestedGraph, nestedOut);
  const taxFile = join(nestedOut, "billing", "tax.ts");
  const moneyFile = join(nestedOut, "shared", "money.ts");
  const taxCode = existsSync(taxFile) ? readFileSync(taxFile, "utf8") : "";
  nestedExportOk =
    existsSync(taxFile) &&
    existsSync(moneyFile) &&
    taxCode.includes('from "../shared/money.ts";');

  console.log(
    `5. Nested subdir export: billing/tax.ts + shared/money.ts created with "../shared/money.ts" import=${nestedExportOk}`,
  );

  rmSync(tempRoot, { recursive: true, force: true });

  const passed =
    pullV1.ok &&
    pullV1.pulledNodeIds.length === 2 &&
    pullV1.omittedUpstreamNodeIds.length === 2 &&
    relUpgrade.safeAutoUpgrade &&
    !poisonedPull.pullResult.ok &&
    envV1 !== envV2 &&
    leanSubgraphMatch &&
    caughtAutoFetch &&
    httpAllOk &&
    coldRestartSurvived &&
    nestedExportOk;

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 12: Subgraph Pull + Auto-Fetch + Replay + HTTP Daemon",
    passed,
    summary:
      "Pulled minimal upstream closure (with Lean 4 oracle + supply-chain block), auto-intercepted native fetch(), replayed cold-restart log, exported nested dirs, and served 3 concurrent HTTP agents.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario12();
}
