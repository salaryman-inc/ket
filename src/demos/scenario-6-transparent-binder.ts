import { LensSession } from "../core/assumptions.ts";
import { projectGraph } from "../core/projector.ts";
import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 6 [GAP #1 & #2 SOLVED]: Transparent Lens Binder & Implicit Assumption Capture
 *
 * Demonstrates:
 *  1. Agent writes 100% NORMAL TypeScript—ZERO `@{nodeId}` tokens and ZERO `import` lines!
 *     The real `ts.TypeChecker` binds every identifier (`Cents`, `calculateFee`, `findUser`)
 *     back to its stable Graph `NodeID`, lifts edges, and attaches contract `assumes` automatically.
 *  2. Node-scoped edit renaming `calculateFee` → `computeProcessingFee` in plain TypeScript
 *     automatically lifts into `[RenameSymbol, MutateBody]`!
 *  3. Implicit Read-Footprint capture: Agent B reads `fn_calculateFee` via `LensSession.readNode()`,
 *     then writes normal TS calling `calculateFee`. When Agent A mutates `fn_calculateFee`'s body
 *     (keeping the exact same signature!), `detectSoftBodyDrift()` automatically flags the 3-line
 *     behavioral diff on the Strong Read Set without any manual behavior tags!
 */
export async function runScenario6(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 6 [GAPS #1 & #2]: Transparent TS Binder + Implicit Assumptions");
  console.log("======================================================================");

  const { graph, witnesses } = createPaymentsSeed();
  const repo = new AgentForgeRepo(graph, witnesses);

  // --- Part A: Agent writes plain TS (zero @{nodeId}, zero imports) ---
  const sessionA = new LensSession(repo.frontierId, repo.getFrontierGraph(), "agent-normal-ts");
  const readCode = sessionA.readNode("fn_calculateFee");
  console.log("Agent A reads `fn_calculateFee` as plain TS (no @{...} tokens visible):");
  console.log(`  ${readCode.replace(/\n/g, "\n  ")}`);

  const plainTsNewFn = `
export function quoteWithVipDiscount(userId: string, amount: Cents): Cents {
  const user = findUser(userId);
  const fee = calculateFee(amount);
  const discount = user?.tier === "pro" ? Math.floor(fee / 2) : 0;
  return amount + fee - discount;
}
`.trim();

  const { patch: patchQuote, bindResult } = sessionA.createPatchFromCode({
    id: "p6_quote_vip",
    intent: "Add VIP fee discount quote using 100% plain TypeScript",
    goalId: "G-BINDER",
    module: "pricing",
    code: plainTsNewFn,
    witnesses: [
      {
        id: "w_vip_quote",
        description: "Pro user gets 50% off processing fee",
        targetNodes: ["fn_quoteWithVipDiscount"],
        code: `
          // u1 is "pro": fee(1000)=59, discount=29 -> 1030
          if (@{fn_quoteWithVipDiscount}("u1", 1000) !== 1030) {
            throw new Error("Expected 1030 for pro user");
          }
          // u2 is "free": fee(1000)=59, discount=0 -> 1059
          if (@{fn_quoteWithVipDiscount}("u2", 1000) !== 1059) {
            throw new Error("Expected 1059 for free user");
          }
        `,
      },
    ],
  });

  console.log("\nReal ts.TypeChecker transparently bound plain TS identifiers -> NodeIDs:");
  for (const b of bindResult.boundSymbols) {
    console.log(
      `  • "${b.identifier}" → ${b.resolvedNodeId} (module: ${b.resolvedModule}, edge: ${b.edgeKind})`,
    );
  }
  console.log(`Auto-derived contract assumptions (${patchQuote.assumes.length}):`);
  for (const a of patchQuote.assumes) {
    if (a.kind === "contract") console.log(`  • assumes contract(${a.nodeId})`);
  }

  // --- Part B: Concurrent node-scoped rename + body tweak in plain TS! ---
  const sessionRename = new LensSession(
    repo.frontierId,
    repo.getFrontierGraph(),
    "agent-renamer",
  );
  const { patch: patchRenameFee } = sessionRename.createPatchFromCode({
    id: "p6_rename_fee",
    intent: "Rename calculateFee -> computeProcessingFee & change fee formula in plain TS",
    goalId: "G-BINDER",
    module: "payments",
    targetNodeId: "fn_calculateFee",
    code: `
export function computeProcessingFee(amount: Cents): Cents {
  return Math.floor(amount * 0.029) + 30;
}
`.trim(),
  });

  console.log(
    `\nNode-scoped plain TS edit lifted automatically into ops: [${patchRenameFee.mutates.map((o) => o.kind).join(", ")}]`,
  );

  repo.submitBatch([patchQuote, patchRenameFee]);
  const r1 = await repo.solveFrontier();
  const pricingMod = projectGraph(repo.getFrontierGraph()).find(
    (m) => m.moduleName === "pricing",
  );

  console.log(`Frontier: ${r1.previousFrontier} -> ${r1.newFrontier} (advanced: ${r1.advancedPatchIds.join(", ")})`);
  console.log("Projected `pricing.ts` automatically calls renamed `computeProcessingFee` with derived imports:");
  for (const line of pricingMod?.code.split("\n").slice(0, 10) ?? []) {
    console.log(`  ${line}`);
  }

  // --- Part C: Automatic Soft Body-Drift Detection on Strong Read Set ---
  const sessionReader = new LensSession(
    repo.frontierId,
    repo.getFrontierGraph(),
    "agent-ledger",
  );
  sessionReader.readNode("fn_calculateFee"); // inspects implementation body!
  sessionReader.createPatchFromCode({
    id: "p6_reader_draft",
    intent: "Draft ledger check relying on computeProcessingFee",
    module: "pricing",
    code: `
export function ledgerCheck(amount: Cents): Cents {
  return computeProcessingFee(amount);
}
`.trim(),
  });

  // Meanwhile another agent silently tweaks the body of fn_calculateFee (contract UNCHANGED!)
  const silentBodyPatch: CausalPatch = {
    id: "p6_silent_fee_tweak",
    author: "agent-other",
    intent: "Change fee body from Math.floor to Math.round (same signature!)",
    baseFrontier: repo.frontierId,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "MutateBody",
        nodeId: "fn_calculateFee",
        newBody: `export function @{self}(amount: @{ty_cents}): @{ty_cents} {\n  return Math.round(amount * 0.029) + 30;\n}`,
        newEdges: [{ to: "ty_cents", kind: "uses_type" }],
      },
    ],
    witnesses: [],
  };
  repo.submit(silentBodyPatch);
  await repo.solveFrontier();

  const softDrifts = sessionReader.detectSoftBodyDrift(repo.getFrontierGraph());
  console.log(`\nImplicit Read-Footprint Soft Body-Drift Detector (${softDrifts.length} flagged):`);
  for (const d of softDrifts) {
    console.log(`  ⚠ ${d.reason}`);
    console.log(`    old body hash: ${d.oldBodyHash} → new body hash: ${d.newBodyHash}`);
  }

  const passed =
    r1.advancedPatchIds.length === 2 &&
    Boolean(pricingMod?.code.includes("computeProcessingFee(amount)")) &&
    patchRenameFee.mutates.some((o) => o.kind === "RenameSymbol") &&
    softDrifts.length === 1 &&
    softDrifts[0]!.nodeId === "fn_calculateFee";

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 6: Transparent TS Binder + Implicit Assumptions",
    passed,
    summary:
      "Bound plain TS via real ts.TypeChecker, auto-lifted Rename+MutateBody, auto-derived assumes, and detected silent bodyHash drift on read-and-called node.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario6();
}
