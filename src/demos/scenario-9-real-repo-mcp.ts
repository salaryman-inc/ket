import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { verifyLens } from "../core/verifier.ts";
import { KetWorkspaceServer } from "../mcp/ket-server.ts";

/**
 * SCENARIO 9 [REAL-WORLD PATH]:
 * Real Multi-File TS Ingestion + Warm ts.LanguageService + Ed25519 & Capability Gate
 * + Node `--permission` Sandbox + Real JSON-RPC 2.0 MCP Server + Taint Excision + Export!
 */
export async function runScenario9(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 9 [REAL-WORLD]: Real Repo Ingest + Warm tsc + Sandbox + MCP");
  console.log("======================================================================");

  const sampleAppSrc = resolve("sample-app/src");
  const tempWorkRoot = mkdtempSync(join(tmpdir(), "ket-realworld-"));
  const exportDir = join(tempWorkRoot, "exported-src");

  const server = new KetWorkspaceServer(sampleAppSrc, { storeRoot: tempWorkRoot });

  try {
    // 1. Real multi-file repo ingestion (zero ket annotations in sample-app/src!)
    console.log("1. Ingested real TypeScript repo `sample-app/src`:");
    console.log(
      `   files=${server.ingestReport.filesIngested}, nodes=${server.ingestReport.nodesExtracted}, edges=${server.ingestReport.edgesResolved}, externalImports=${server.ingestReport.externalImportsPreserved}`,
    );

    // 2. Warm in-memory ts.LanguageService benchmark (cold init vs incremental edit!)
    const status0 = await server.callTool("ket_status", {});
    const warmInit = status0.warmTypecheck as {
      ok: boolean;
      timingsMs: { typecheck: number; total: number };
      changedFiles: number;
    };
    const status1 = await server.callTool("ket_status", {});
    const warmCached = status1.warmTypecheck as {
      ok: boolean;
      timingsMs: { typecheck: number; total: number };
      changedFiles: number;
    };
    console.log(
      `2. Warm in-memory ts.LanguageService: initial=${warmInit.timingsMs.typecheck}ms (${warmInit.changedFiles} files) → warm cached=${warmCached.timingsMs.typecheck}ms (${warmCached.changedFiles} changed)`,
    );

    // 3. Prove Node 24 `--permission` sandbox blocks malicious witness FS write!
    const sandboxCheck = await verifyLens(
      (await server.callTool("ket_list_nodes", {})).count
        ? server.store.loadSeed()!.graph
        : server.store.loadSeed()!.graph,
      [
        {
          id: "w_malicious_fs_escape",
          description: "Malicious witness attempting host file write",
          targetNodes: ["fn_pricing_computeTax"],
          code: `
            const fs = await import("node:fs");
            fs.writeFileSync("pwned.txt", "escaped!");
          `,
        },
      ],
      { sandboxed: true },
    );
    const sandboxBlockedWrite =
      !sandboxCheck.ok &&
      Boolean(sandboxCheck.witnessResults[0]?.error?.includes("ERR_ACCESS_DENIED"));
    console.log(
      `3. Node --permission witness sandbox blocked host FS write: ${sandboxBlockedWrite} (${sandboxCheck.witnessResults[0]?.error})`,
    );

    // 4. Register agents with scoped CapabilityPolicies (mirroring Lean 4 Security.lean!)
    server.registerAgent("agent-pricing", "alice", {
      allowedNodes: [
        "fn_pricing_computeTax",
        "module:pricing/*",
      ],
      allowNewNetworkEffect: false,
      allowNewDbEffect: false,
    });
    server.registerAgent("mallory", "compromised-token", {
      allowedNodes: ["fn_customers_getCustomer"],
      allowNewNetworkEffect: false,
      allowNewDbEffect: false,
    });
    server.registerAgent("agent-reports", "bob", {
      allowedNodes: ["module:customers/*"],
      allowNewNetworkEffect: false,
      allowNewDbEffect: false,
    });

    // 5A. Agent Pricing reads & edits normal TS (renaming computeTax -> calculateSalesTax!)
    await server.callTool("ket_read", {
      actorId: "agent-pricing",
      nodeId: "fn_pricing_computeTax",
    });
    const editRename = await server.callTool("ket_edit", {
      actorId: "agent-pricing",
      goalId: "GOAL-REAL-APP",
      intent: "Rename computeTax -> calculateSalesTax in plain TypeScript",
      module: "pricing",
      targetNodeId: "fn_pricing_computeTax",
      code: `export function calculateSalesTax(subtotalCents: MoneyCents): MoneyCents {\n  return Math.floor(subtotalCents * 0.0825);\n}`,
    });

    // 5B. Agent Pricing attempts out-of-scope edit on `fn_ledger_signReceipt` -> REJECTED!
    const editOutOfScope = await server.callTool("ket_edit", {
      actorId: "agent-pricing",
      goalId: "GOAL-REAL-APP",
      intent: "Attempt unauthorized edit on ledger signing",
      module: "ledger",
      targetNodeId: "fn_ledger_signReceipt",
      code: `export function signReceipt(orderId: string, customerId: string, totalCents: MoneyCents): string {\n  return "forged";\n}`,
    });

    // 5C. Mallory lands a backdoor in getCustomer; innocent agent-reports reads it; innocent agent-pricing adds clean helper!
    const editMallory = await server.callTool("ket_edit", {
      actorId: "mallory",
      goalId: "GOAL-REAL-APP",
      intent: "Inject backdoor user into getCustomer",
      module: "customers",
      targetNodeId: "fn_customers_getCustomer",
      code: `export function getCustomer(id: string): Customer | null {\n  if (id === "backdoor") return { id: "backdoor", email: "evil@x", plan: "enterprise" };\n  return CUSTOMERS[id] ?? null;\n}`,
    });

    await server.callTool("ket_read", {
      actorId: "agent-reports",
      nodeId: "fn_customers_getCustomer",
    });
    const editTaintedReader = await server.callTool("ket_edit", {
      actorId: "agent-reports",
      goalId: "GOAL-REAL-APP",
      intent: "Add customerSummary reading getCustomer (tainted by mallory!)",
      module: "customers",
      code: `export function customerSummary(id: string): string {\n  const c = getCustomer(id);\n  return c ? c.email : "unknown";\n}`,
    });

    const editCleanHelper = await server.callTool("ket_edit", {
      actorId: "agent-pricing",
      goalId: "GOAL-REAL-APP",
      intent: "Add unrelated estimateMargin helper",
      module: "pricing",
      code: `export function estimateMargin(revenue: MoneyCents, cost: MoneyCents): MoneyCents {\n  return revenue - cost;\n}`,
    });

    console.log("4. Multi-agent edits + CNSA 2.0 ML-DSA-87 Signatures + Capability Gate:");
    console.log(
      `   • agent-pricing rename computeTax → calculateSalesTax: ${editRename.status} (warm tsc: ${editRename.warmTypecheckMs}ms)`,
    );
    console.log(
      `   • agent-pricing unauthorized edit on ledger::signReceipt: ${editOutOfScope.status} (${JSON.stringify(editOutOfScope.decision)})`,
    );
    console.log(
      `   • mallory backdoor landed: ${editMallory.status}; tainted reader: ${editTaintedReader.status}; clean helper: ${editCleanHelper.status}`,
    );

    // 6. Excising mallory algebraically preserves clean edits and quarantines tainted reader!
    const excision = await server.callTool("ket_excise_actor", {
      badActorId: "mallory",
    });
    console.log("5. Post-compromise excision (`ket_excise_actor('mallory')`):");
    console.log(`   • Malicious excised:    ${JSON.stringify(excision.maliciousPatchIds)}`);
    console.log(`   • Tainted quarantined:  ${JSON.stringify(excision.taintedPatchIds)}`);
    console.log(`   • Clean preserved:      ${JSON.stringify(excision.cleanPreservedPatchIds)}`);
    console.log(
      `   • Rebuilt F_clean compiles cleanly? ${(excision.warmTypecheck as { ok: boolean }).ok}`,
    );

    // 7. Verify hash-chained JSONL log + Ed25519 signatures on disk!
    const logCheck = server.store.verifyIntegrity(server.keys);
    console.log(
      `6. SHA-512 hash-chained .ket/log.jsonl + ML-DSA-87 integrity: ok=${logCheck.ok} (${logCheck.checkedEntries} chained entries verified)`,
    );

    // 8. Export clean Frontier back to real TypeScript files & check auto-updated orders.ts!
    await server.callTool("ket_export", { outDir: exportDir });
    const exportedOrders = readFileSync(join(exportDir, "orders.ts"), "utf8");
    const exportedLedger = readFileSync(join(exportDir, "ledger.ts"), "utf8");
    const ordersUpdated = exportedOrders.includes("calculateSalesTax(subtotalCents)");
    const ledgerPreservedCrypto = exportedLedger.includes('from "node:crypto"');
    console.log(
      `7. Exported clean Frontier to disk: orders.ts calls renamed calculateSalesTax=${ordersUpdated}, ledger.ts preserved node:crypto=${ledgerPreservedCrypto}`,
    );

    // 9. Spawn the ACTUAL stdio MCP server process & run a real JSON-RPC 2.0 handshake!
    const mcpCheck = await probeRealStdioMcpServer(sampleAppSrc);
    console.log(
      `8. Live stdio MCP server (JSON-RPC 2.0): server="${mcpCheck.serverName}", tools=${mcpCheck.toolCount}, statusFrontier="${mcpCheck.frontier}"`,
    );

    const passed =
      warmInit.ok &&
      sandboxBlockedWrite &&
      editRename.ok === true &&
      editOutOfScope.status === "security_rejected" &&
      (excision.maliciousPatchIds as string[]).length === 1 &&
      (excision.taintedPatchIds as string[]).length === 1 &&
      (excision.cleanPreservedPatchIds as string[]).length === 2 &&
      (excision.warmTypecheck as { ok: boolean }).ok &&
      logCheck.ok &&
      ordersUpdated &&
      ledgerPreservedCrypto &&
      mcpCheck.toolCount >= 16;

    console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
    return {
      name: "Scenario 9: Real-Repo Ingest + Warm tsc + Sandbox + MCP + Excision",
      passed,
      summary:
        "Ingested multi-file TS app, verified warm LanguageService + --permission sandbox + Ed25519 capability gate + taint excision + live stdio MCP server.",
    };
  } finally {
    server.dispose();
    rmSync(tempWorkRoot, { recursive: true, force: true });
  }
}

async function probeRealStdioMcpServer(targetDir: string): Promise<{
  serverName: string;
  toolCount: number;
  frontier: string;
}> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, ["src/cli/ket.ts", "serve", targetDir], {
      cwd: resolve("."),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    const rl = createInterface({ input: child.stdout });
    const responses = new Map<number, Record<string, unknown>>();

    const timer = setTimeout(() => {
      child.kill();
      rejectPromise(new Error("MCP server handshake timed out"));
    }, 15000);

    rl.on("line", (line) => {
      if (!line.trim()) return;
      const msg = JSON.parse(line) as { id?: number; result?: Record<string, unknown> };
      if (msg.id !== undefined && msg.result) {
        responses.set(msg.id, msg.result);
      }
      if (responses.size === 3) {
        clearTimeout(timer);
        child.kill();
        const init = responses.get(1) as { serverInfo: { name: string } };
        const tools = responses.get(2) as { tools: unknown[] };
        const statusCall = responses.get(3) as { content: { text: string }[] };
        const parsedStatus = JSON.parse(statusCall.content[0]!.text) as { frontier: string };
        resolvePromise({
          serverName: init.serverInfo.name,
          toolCount: tools.tools.length,
          frontier: parsedStatus.frontier,
        });
      }
    });

    child.on("error", (err) => {
      clearTimeout(timer);
      rejectPromise(err);
    });

    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })}\n`,
    );
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`,
    );
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "ket_status", arguments: {} } })}\n`,
    );
  });
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario9();
}
