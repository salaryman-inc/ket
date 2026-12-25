import { projectGraph } from "../core/projector.ts";
import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 1 (STRENGTH): Zero-Branch Commuting Swarm
 *
 * Five agents hit the SAME logical module (`payments`) concurrently—without branches,
 * without locks, and without editing a single `import` line:
 *  - Agent A: Renames `fn_processPayment` -> `authorizePayment`
 *  - Agent B: Moves `fn_calculateFee` from `payments` -> `pricing` module
 *  - Agent C: Mutates `fn_processPayment` body concurrently (adds max-amount guard)
 *  - Agent D: Adds `refundPayment` to `payments`
 *  - Agent E: Adds `estimateTotal` to `payments` calling `fn_calculateFee`
 *
 * In Git: delete/modify + rename/edit + import list + adjacent-EOF conflicts explode.
 * In AgentForge: RenameSymbol ⇄ MutateBody and MoveNode ⇄ AddNode commute mathematically;
 * all 5 patches advance into Frontier F1 in ONE pass with auto-derived imports & real `tsc`!
 */
export async function runScenario1(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 1 [STRENGTH]: Zero-Branch Commuting Swarm (Same Module!)");
  console.log("======================================================================");

  const { graph, witnesses } = createPaymentsSeed();
  const repo = new AgentForgeRepo(graph, witnesses);
  const base = repo.frontierId;

  const patchRename: CausalPatch = {
    id: "p1_rename_process",
    author: "agent-refactor",
    intent: "Rename processPayment -> authorizePayment",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "RenameSymbol",
        nodeId: "fn_processPayment",
        newName: "authorizePayment",
      },
    ],
    witnesses: [],
  };

  const patchMoveFee: CausalPatch = {
    id: "p2_move_fee",
    author: "agent-arch",
    intent: "Move calculateFee from payments -> pricing module",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "MoveNode",
        nodeId: "fn_calculateFee",
        targetModule: "pricing",
      },
    ],
    witnesses: [],
  };

  const patchMutateBody: CausalPatch = {
    id: "p3_cap_amount",
    author: "agent-risk",
    intent: "Add $10,000 hard cap inside processPayment body (concurrent with Rename!)",
    baseFrontier: base,
    parents: [],
    assumes: [graph.assumeContract("fn_chargeCard")],
    mutates: [
      {
        kind: "MutateBody",
        nodeId: "fn_processPayment",
        newBody: `export function @{self}(
  userId: string,
  amount: @{ty_cents},
  idempotencyKey?: string,
): @{ty_payment_result} {
  if (amount <= 0) {
    return { ok: false, chargedCents: 0, feeCents: 0, ref: "invalid", reason: "amount_must_be_positive" };
  }
  if (amount > 1_000_000) {
    return { ok: false, chargedCents: 0, feeCents: 0, ref: "capped", reason: "exceeds_limit" };
  }
  void idempotencyKey;
  return @{fn_chargeCard}(userId, amount);
}`,
        newEdges: [
          { to: "ty_cents", kind: "uses_type" },
          { to: "ty_payment_result", kind: "uses_type" },
          { to: "fn_chargeCard", kind: "calls" },
        ],
      },
    ],
    witnesses: [
      {
        id: "w_cap_amount",
        description: "Payments above $10,000 are rejected",
        targetNodes: ["fn_processPayment"],
        code: `
          const res = @{fn_processPayment}("u1", 2_000_000);
          if (res.ok || res.reason !== "exceeds_limit") {
            throw new Error("Expected cap rejection, got " + JSON.stringify(res));
          }
        `,
      },
    ],
  };

  const patchAddRefund: CausalPatch = {
    id: "p4_add_refund",
    author: "agent-refunds",
    intent: "Add refundPayment to payments module",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_refundPayment",
          module: "payments",
          kind: "function",
          name: "refundPayment",
          exported: true,
          contract: {
            signature: "function @{self}(ref: string, amount: @{ty_cents}): string",
            behaviorTags: ["pure"],
          },
          body: `export function @{self}(ref: string, amount: @{ty_cents}): string {
  return \`refund:\${ref}:\${amount}\`;
}`,
          edges: [{ to: "ty_cents", kind: "uses_type" }],
        },
      },
    ],
    witnesses: [
      {
        id: "w_refund",
        description: "refundPayment formats refund token",
        targetNodes: ["fn_refundPayment"],
        code: `
          if (@{fn_refundPayment}("chg_1", 500) !== "refund:chg_1:500") {
            throw new Error("Refund mismatch");
          }
        `,
      },
    ],
  };

  const patchAddEstimate: CausalPatch = {
    id: "p5_add_estimate",
    author: "agent-pricing",
    intent: "Add estimateTotal to payments module calling calculateFee (concurrent with MoveNode!)",
    baseFrontier: base,
    parents: [],
    assumes: [graph.assumeContract("fn_calculateFee")],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_estimateTotal",
          module: "payments",
          kind: "function",
          name: "estimateTotal",
          exported: true,
          contract: {
            signature: "function @{self}(amount: @{ty_cents}): @{ty_cents}",
            behaviorTags: ["pure"],
          },
          body: `export function @{self}(amount: @{ty_cents}): @{ty_cents} {
  return amount + @{fn_calculateFee}(amount);
}`,
          edges: [
            { to: "ty_cents", kind: "uses_type" },
            { to: "fn_calculateFee", kind: "calls" },
          ],
        },
      },
    ],
    witnesses: [
      {
        id: "w_estimate",
        description: "estimateTotal includes calculated fee",
        targetNodes: ["fn_estimateTotal"],
        code: `
          if (@{fn_estimateTotal}(1000) !== 1059) {
            throw new Error("Expected 1059");
          }
        `,
      },
    ],
  };

  repo.submitBatch([
    patchRename,
    patchMoveFee,
    patchMutateBody,
    patchAddRefund,
    patchAddEstimate,
  ]);

  const report = await repo.solveFrontier();
  const projected = projectGraph(repo.getFrontierGraph());
  const paymentsMod = projected.find((m) => m.moduleName === "payments");
  const checkoutMod = projected.find((m) => m.moduleName === "checkout");

  console.log(`Frontier: ${report.previousFrontier} -> ${report.newFrontier}`);
  console.log(`Advanced (${report.advancedPatchIds.length}/5): ${report.advancedPatchIds.join(", ")}`);
  for (const comp of report.components) {
    for (const note of comp.notes) console.log(`  • ${note}`);
  }
  console.log("\nAuto-derived imports in projected `payments.ts` (zero hand-edited imports):");
  for (const imp of paymentsMod?.generatedImports ?? []) {
    console.log(`  ${imp}`);
  }
  console.log("\nAuto-updated call site in projected `checkout.ts` (zero caller edits needed):");
  console.log(
    checkoutMod?.code
      .split("\n")
      .filter((l) => l.includes("authorizePayment") || l.includes("import "))
      .map((l) => `  ${l}`)
      .join("\n"),
  );

  const passed =
    report.advancedPatchIds.length === 5 &&
    report.stillPendingPatchIds.length === 0 &&
    Boolean(paymentsMod?.generatedImports.some((i) => i.includes("./pricing.ts"))) &&
    Boolean(checkoutMod?.code.includes("authorizePayment("));

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 1: Zero-Branch Commuting Swarm",
    passed,
    summary:
      "5 concurrent patches (Rename + Move + MutateBody + 2 AddNodes on same module) commuted with 0 conflicts & auto-derived imports.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario1();
}
