import { analyzePurity, runDifferentialProbe } from "../core/effects.ts";
import {
  assignAtomicMigrationSequences,
  createAutoSequencedMigrationNode,
  createDbColumnNode,
  createHttpRouteNode,
} from "../core/polyglot.ts";
import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch, SemanticNode } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 7 [GAP #3 & #4 SOLVED]: Effect Cassettes & Polyglot Resource Graph
 *
 * Part A (Gap #3 — Effects & Hermetic Realms):
 *  - Transitive purity analysis classifies `fn_calculateFee` as PURE (safe for instant fuzzing)
 *    vs. `fn_chargeStripe` as EFFECTFUL (`effect_net`).
 *  - Deterministic Effect Cassette differential replay compares BOTH return values AND
 *    outbound side-effect logs—catching a subtle bug that returns the EXACT SAME result
 *    object while accidentally calling `stripe.charge` TWICE!
 *
 * Part B (Gap #4 — Polyglot Resource Nodes):
 *  - SQL columns (`db:col:users.email`), HTTP routes (`http:POST:/payments/refund`), and
 *    auto-sequenced DB migrations live in the EXACT SAME SemanticGraph.
 *  - Demonstrates:
 *    1. Dropping `db:col:users.email` while a concurrent TS query reads it → dangling-edge conflict!
 *    2. Two disjoint modules registering the same `POST /payments/refund` route → duplicate collision!
 *    3. Two concurrent agents adding DB migrations → atomically sequenced `0001_...` & `0002_...`!
 */
export async function runScenario7(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 7 [GAPS #3 & #4]: Effect Cassettes + Polyglot Resource Graph");
  console.log("======================================================================");

  // =========================================================================
  // PART A: Effect Edges + Effect Cassette Differential Replay
  // =========================================================================
  console.log("\n--- Part A: Purity Analysis & Effect Cassette Double-Charge Catch ---");

  const { graph, witnesses } = createPaymentsSeed();
  const stripeNetNode: SemanticNode = {
    id: "ext_stripe_api",
    module: "__resources_effects__",
    kind: "env_var",
    name: "STRIPE_GATEWAY",
    exported: true,
    contract: { signature: "EXTERNAL NET stripe.charge", behaviorTags: ["side_effect"] },
    body: "stripe",
    edges: [],
  };
  const fnChargeStripe: SemanticNode = {
    id: "fn_chargeStripe",
    module: "payments",
    kind: "function",
    name: "chargeStripe",
    exported: true,
    contract: {
      signature: "function @{self}(userId: string, amount: @{ty_cents}): @{ty_payment_result}",
      behaviorTags: ["exactly_once_charge"],
    },
    body: `export function @{self}(userId: string, amount: @{ty_cents}): @{ty_payment_result} {
  const cassette = (globalThis as unknown as Record<string, { emit?: (c: string, p: unknown) => void }>).__AGENTFORGE_CASSETTE__;
  const fee = @{fn_calculateFee}(amount);
  cassette?.emit?.("stripe.charge", { userId, total: amount + fee });
  return { ok: true, chargedCents: amount + fee, feeCents: fee, ref: \`str_\${userId}_\${amount}\` };
}`,
    edges: [
      { to: "ty_cents", kind: "uses_type" },
      { to: "ty_payment_result", kind: "uses_type" },
      { to: "fn_calculateFee", kind: "calls" },
      { to: "ext_stripe_api", kind: "effect_net" },
    ],
  };

  graph.nodes.set(stripeNetNode.id, stripeNetNode);
  graph.nodes.set(fnChargeStripe.id, fnChargeStripe);

  const feePurity = analyzePurity(graph, "fn_calculateFee");
  const stripePurity = analyzePurity(graph, "fn_chargeStripe");
  console.log(`  Purity(fn_calculateFee): isPure=${feePurity.isPure} (eligible for instant fuzzing!)`);
  console.log(
    `  Purity(fn_chargeStripe): isPure=${stripePurity.isPure} (effects: ${stripePurity.effects.map((e) => `${e.effectKind}→${e.target}`).join(", ")})`,
  );

  // Candidate accidentally emits `stripe.charge` TWICE (e.g., buggy retry) while returning identical JSON!
  const buggyCandidate = graph.clone();
  buggyCandidate.getNode("fn_chargeStripe")!.body = `export function @{self}(userId: string, amount: @{ty_cents}): @{ty_payment_result} {
  const cassette = (globalThis as unknown as Record<string, { emit?: (c: string, p: unknown) => void }>).__AGENTFORGE_CASSETTE__;
  const fee = @{fn_calculateFee}(amount);
  cassette?.emit?.("stripe.charge", { userId, total: amount + fee });
  cassette?.emit?.("stripe.charge", { userId, total: amount + fee }); // BUG: duplicate charge!
  return { ok: true, chargedCents: amount + fee, feeCents: fee, ref: \`str_\${userId}_\${amount}\` };
}`;

  const diffReport = await runDifferentialProbe(graph, buggyCandidate, {
    nodeId: "fn_chargeStripe",
    inputs: [["u1", 1000]],
  });

  const caughtDoubleCharge =
    !diffReport.equivalent &&
    diffReport.mismatches[0]!.baseEffects.length === 1 &&
    diffReport.mismatches[0]!.candidateEffects.length === 2;

  console.log(
    `  Effect Cassette differential replay: ${caughtDoubleCharge ? "CAUGHT DOUBLE CHARGE!" : "MISSED"}`,
  );
  console.log(
    `    Return value identical? ${JSON.stringify(diffReport.mismatches[0]?.baseOutput) === JSON.stringify(diffReport.mismatches[0]?.candidateOutput)}`,
  );
  console.log(`    Drift reason: ${diffReport.mismatches[0]?.reason}`);

  // =========================================================================
  // PART B: Polyglot Resource Nodes (SQL Column + HTTP Route + Auto Migrations)
  // =========================================================================
  console.log("\n--- Part B: Polyglot Resource Nodes in the Exact Same Graph ---");

  const polyGraph = graph.clone();
  polyGraph.nodes.set("db:col:users.email", createDbColumnNode("users", "email", "TEXT NOT NULL"));
  const polyRepo = new AgentForgeRepo(polyGraph, witnesses);

  // 1. Cross-boundary conflict: Patch A drops SQL column `users.email`, Patch B adds TS query using it!
  const pDropCol: CausalPatch = {
    id: "p7_drop_email_col",
    author: "agent-dba",
    intent: "Drop users.email SQL column",
    baseFrontier: polyRepo.frontierId,
    parents: [],
    assumes: [],
    mutates: [{ kind: "RemoveNode", nodeId: "db:col:users.email" }],
    witnesses: [],
  };

  const pQueryCol: CausalPatch = {
    id: "p7_query_email",
    author: "agent-mailer",
    intent: "Add TS function reading db:col:users.email",
    baseFrontier: polyRepo.frontierId,
    parents: [],
    assumes: [polyGraph.assumeContract("db:col:users.email")],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_getUserEmailSql",
          module: "users",
          kind: "function",
          name: "getUserEmailSql",
          exported: true,
          contract: { signature: "function @{self}(id: string): string", behaviorTags: [] },
          body: `export function @{self}(id: string): string { return \`SELECT email FROM users WHERE id='\${id}'\`; }`,
          edges: [{ to: "db:col:users.email", kind: "uses_resource" }],
        },
      },
    ],
    witnesses: [],
  };

  // 2. Duplicate HTTP route collision across two disjoint handlers!
  const pRouteA: CausalPatch = {
    id: "p7_route_refund_a",
    author: "agent-api-1",
    intent: "Register POST /payments/refund -> processPayment",
    baseFrontier: polyRepo.frontierId,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "AddNode",
        node: createHttpRouteNode("POST", "/payments/refund", "fn_processPayment"),
      },
    ],
    witnesses: [],
  };
  const pRouteB: CausalPatch = {
    id: "p7_route_refund_b",
    author: "agent-api-2",
    intent: "Concurrently register POST /payments/refund -> chargeCard",
    baseFrontier: polyRepo.frontierId,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "AddNode",
        node: createHttpRouteNode("POST", "/payments/refund", "fn_chargeCard"),
      },
    ],
    witnesses: [],
  };

  // 3. Concurrent DB migrations atomically sequenced at collapse!
  const rawMigPatches: CausalPatch[] = [
    {
      id: "p7_mig_invoices",
      author: "agent-billing",
      intent: "Add invoices table migration",
      baseFrontier: polyRepo.frontierId,
      parents: [],
      assumes: [],
      mutates: [
        {
          kind: "AddNode",
          node: createAutoSequencedMigrationNode(
            "add_invoices",
            "CREATE TABLE invoices (id TEXT PRIMARY KEY);",
          ),
        },
      ],
      witnesses: [],
    },
    {
      id: "p7_mig_coupons",
      author: "agent-growth",
      intent: "Add coupons table migration concurrently",
      baseFrontier: polyRepo.frontierId,
      parents: [],
      assumes: [],
      mutates: [
        {
          kind: "AddNode",
          node: createAutoSequencedMigrationNode(
            "add_coupons",
            "CREATE TABLE coupons (code TEXT PRIMARY KEY);",
          ),
        },
      ],
      witnesses: [],
    },
  ];

  const { patchedList: sequencedMigs, assignments } =
    assignAtomicMigrationSequences(polyRepo.getFrontierGraph(), rawMigPatches);

  polyRepo.submitBatch([pDropCol, pQueryCol, pRouteA, pRouteB, ...sequencedMigs]);
  const rPoly = await polyRepo.solveFrontier();

  const routeCollision = rPoly.components.some(
    (c) =>
      c.outcome === "structural_conflict" &&
      c.structuralConflicts.some((sc) => sc.nodeId === "http:POST:/payments/refund"),
  );
  const sqlConflict = rPoly.activeCausalConflicts.some(
    (cc) => cc.patchId === "p7_query_email",
  );
  const migsLanded =
    rPoly.advancedPatchIds.includes("p7_mig_invoices") &&
    rPoly.advancedPatchIds.includes("p7_mig_coupons");

  console.log(
    `  1. Cross-boundary SQL column drop vs TS query: ${sqlConflict ? "CAUGHT as causal conflict!" : "MISSED"}`,
  );
  console.log(
    `  2. Duplicate HTTP route (POST /payments/refund): ${routeCollision ? "CAUGHT as structural conflict!" : "MISSED"}`,
  );
  console.log(`  3. Concurrent DB migrations atomically sequenced & landed: ${migsLanded}`);
  for (const a of assignments) {
    console.log(
      `     • ${a.patchId} → ${a.assignedFileName}${a.orderedAfter ? ` (ordered_after: ${a.orderedAfter})` : ""}`,
    );
  }

  const passed =
    feePurity.isPure &&
    !stripePurity.isPure &&
    caughtDoubleCharge &&
    sqlConflict &&
    routeCollision &&
    migsLanded;

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 7: Effect Cassettes + Polyglot Resource Graph",
    passed,
    summary:
      "Classified purity, caught hidden double-charge via Effect Cassette, caught SQL column & HTTP route conflicts, and auto-sequenced concurrent migrations.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario7();
}
