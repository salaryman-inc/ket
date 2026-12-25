import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 2 (STRENGTH): Causal Conflict Detection on Disjoint Nodes
 *
 * Three concurrent agents operate on COMPLETELY DISJOINT nodes/modules:
 *  - Agent A (module `users`): Changes `fn_findUser` behavioral contract so missing users
 *    now THROW an error instead of returning `null` (updates contract tags + updates `checkoutOrder`).
 *  - Agent B (module `billing`): Adds a brand new `createInvoice` function that calls `fn_findUser`
 *    and ASSUMES `missing=returns_null` (checks `if (!user) return "guest_invoice"`).
 *  - Agent C (module `audit`): Adds `formatRefundAudit` (completely unrelated).
 *
 * In Git: Agent A and Agent B touch DIFFERENT files—Git merges them silently, shipping a
 * runtime crash in `createInvoice` whenever a guest user hits it!
 * In AgentForge: The VCS sees the causal edge (A mutates `fn_findUser` contract ← B assumes
 * `missing=returns_null`), advances A AND C into the Frontier uninterrupted, and holds B with
 * an exact `(oldReality -> newReality)` delta until B adapts!
 */
export async function runScenario2(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 2 [STRENGTH]: Causal Conflict on Disjoint Nodes (Write-Read)");
  console.log("======================================================================");

  const { graph, witnesses } = createPaymentsSeed();
  const repo = new AgentForgeRepo(graph, witnesses);
  const base = repo.frontierId;

  // Agent A: Change findUser contract from returns_null -> throws_on_missing (and adapt existing checkout caller)
  const patchA: CausalPatch = {
    id: "pA_findUser_throws",
    author: "agent-users",
    intent: "Make findUser throw on missing user instead of returning null",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "ChangeContract",
        nodeId: "fn_findUser",
        newContract: {
          signature: "function @{self}(id: string): @{ty_user}",
          behaviorTags: ["missing=throws_error"],
        },
        newBody: `export function @{self}(id: string): @{ty_user} {
  const found = @{const_users}[id];
  if (!found) throw new Error(\`User not found: \${id}\`);
  return found;
}`,
        newEdges: [
          { to: "ty_user", kind: "uses_type" },
          { to: "const_users", kind: "reads" },
        ],
      },
      {
        kind: "MutateBody",
        nodeId: "fn_checkoutOrder",
        newBody: `export function @{self}(userId: string, subtotal: @{ty_cents}): @{ty_payment_result} {
  try {
    const user = @{fn_findUser}(userId);
    return @{fn_processPayment}(user.id, subtotal);
  } catch {
    return { ok: false, chargedCents: 0, feeCents: 0, ref: "none", reason: "user_not_found" };
  }
}`,
        newEdges: [
          { to: "ty_cents", kind: "uses_type" },
          { to: "ty_payment_result", kind: "uses_type" },
          { to: "fn_findUser", kind: "calls" },
          { to: "fn_processPayment", kind: "calls" },
        ],
      },
    ],
    witnesses: [
      {
        id: "w_findUser_throws",
        description: "findUser throws on unknown id",
        targetNodes: ["fn_findUser"],
        code: `
          let threw = false;
          try { @{fn_findUser}("ghost"); } catch { threw = true; }
          if (!threw) throw new Error("Expected findUser to throw");
        `,
      },
    ],
  };

  // Agent B: Disjoint module `billing`, assumes old `missing=returns_null` behavior!
  const patchB: CausalPatch = {
    id: "pB_createInvoice_stale",
    author: "agent-billing",
    intent: "Add createInvoice assuming findUser returns null for guest users",
    baseFrontier: base,
    parents: [],
    assumes: [
      graph.assumeContract("fn_findUser"),
      graph.assumeBehaviorTag("fn_findUser", "missing=returns_null"),
    ],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_createInvoice",
          module: "billing",
          kind: "function",
          name: "createInvoice",
          exported: true,
          contract: {
            signature: "function @{self}(userId: string, amount: @{ty_cents}): string",
            behaviorTags: ["supports_guest"],
          },
          body: `export function @{self}(userId: string, amount: @{ty_cents}): string {
  const user = @{fn_findUser}(userId);
  if (!user) return \`guest_invoice:\${amount}\`;
  return \`invoice:\${user.email}:\${amount}\`;
}`,
          edges: [
            { to: "ty_cents", kind: "uses_type" },
            { to: "fn_findUser", kind: "calls" },
          ],
        },
      },
    ],
    witnesses: [
      {
        id: "w_invoice_guest",
        description: "createInvoice handles missing user as guest",
        targetNodes: ["fn_createInvoice"],
        code: `
          if (@{fn_createInvoice}("guest_99", 500) !== "guest_invoice:500") {
            throw new Error("Expected guest invoice");
          }
        `,
      },
    ],
  };

  // Agent C: Completely unrelated work in `audit`
  const patchC: CausalPatch = {
    id: "pC_audit_helper",
    author: "agent-audit",
    intent: "Add formatRefundAudit helper in audit module",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_formatRefundAudit",
          module: "audit",
          kind: "function",
          name: "formatRefundAudit",
          exported: true,
          contract: {
            signature: "function @{self}(ref: string): string",
            behaviorTags: ["pure"],
          },
          body: `export function @{self}(ref: string): string {
  return @{fn_formatAuditEntry}("REFUND", ref);
}`,
          edges: [{ to: "fn_formatAuditEntry", kind: "calls" }],
        },
      },
    ],
    witnesses: [
      {
        id: "w_audit_refund",
        description: "formatRefundAudit prefixes REFUND",
        targetNodes: ["fn_formatRefundAudit"],
        code: `
          if (@{fn_formatRefundAudit}("r1") !== "[REFUND] r1") {
            throw new Error("Unexpected refund audit");
          }
        `,
      },
    ],
  };

  repo.submitBatch([patchA, patchB, patchC]);
  const round1 = await repo.solveFrontier();

  console.log(`Round 1 Frontier: ${round1.previousFrontier} -> ${round1.newFrontier}`);
  console.log(`  Advanced (unblocked!): ${round1.advancedPatchIds.join(", ")}`);
  console.log(`  Held pending:          ${round1.stillPendingPatchIds.join(", ")}`);
  console.log("  Causal Conflict Delta surfaced to Agent B:");
  for (const cc of round1.activeCausalConflicts) {
    console.log(`    • [${cc.patchId}] ${cc.reason}`);
    console.log(`      OLD assumption: ${cc.oldReality}`);
    console.log(`      NEW reality:    ${cc.newReality}`);
  }

  // Now Agent B adapts cleanly to the new reality and resubmits
  repo.withdraw(patchB.id);
  const f1Graph = repo.getFrontierGraph();
  const patchBAdapted: CausalPatch = {
    id: "pB_createInvoice_adapted",
    author: "agent-billing",
    intent: "Adapt createInvoice to catch findUser error for guest users",
    baseFrontier: repo.frontierId,
    parents: [],
    assumes: [
      f1Graph.assumeContract("fn_findUser"),
      f1Graph.assumeBehaviorTag("fn_findUser", "missing=throws_error"),
    ],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_createInvoice",
          module: "billing",
          kind: "function",
          name: "createInvoice",
          exported: true,
          contract: {
            signature: "function @{self}(userId: string, amount: @{ty_cents}): string",
            behaviorTags: ["supports_guest"],
          },
          body: `export function @{self}(userId: string, amount: @{ty_cents}): string {
  try {
    const user = @{fn_findUser}(userId);
    return \`invoice:\${user.email}:\${amount}\`;
  } catch {
    return \`guest_invoice:\${amount}\`;
  }
}`,
          edges: [
            { to: "ty_cents", kind: "uses_type" },
            { to: "fn_findUser", kind: "calls" },
          ],
        },
      },
    ],
    witnesses: patchB.witnesses,
  };

  repo.submit(patchBAdapted);
  const round2 = await repo.solveFrontier();
  console.log(`\nRound 2 (after Agent B adapts): ${round2.previousFrontier} -> ${round2.newFrontier}`);
  console.log(`  Advanced: ${round2.advancedPatchIds.join(", ")}`);

  const passed =
    round1.advancedPatchIds.includes("pA_findUser_throws") &&
    round1.advancedPatchIds.includes("pC_audit_helper") &&
    round1.stillPendingPatchIds.includes("pB_createInvoice_stale") &&
    round1.activeCausalConflicts.length > 0 &&
    round2.advancedPatchIds.includes("pB_createInvoice_adapted") &&
    round2.stillPendingPatchIds.length === 0;

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 2: Causal Conflict on Disjoint Nodes",
    passed,
    summary:
      "Caught write-read contract break across disjoint modules (`users` vs `billing`), advanced A & C uninterrupted, and cleanly landed B after adaptation.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario2();
}
