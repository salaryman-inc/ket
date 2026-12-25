import { SemanticGraph } from "../core/graph.ts";
import { projectGraph } from "../core/projector.ts";
import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch, SemanticNode } from "../core/types.ts";
import { verifyLens } from "../core/verifier.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 5 (HONEST WEAKNESSES): Where the Patch-Algebra Graph Paradigm Hurts
 *
 * Demonstrates three genuine structural weaknesses of the paradigm:
 *
 *  5A. Non-Entity Glue Code & Order-Sensitive Side Effects:
 *      Top-level executable statements that rely on implicit file order break when stored
 *      as an unordered node graph unless explicitly wired with synthetic `ordered_after` edges.
 *      Also, human comments & custom layout outside node bodies are lost on projection.
 *
 *  5B. Unmodeled Hidden Behavioral Causality (The Assumption Gap):
 *      Agent A subtly changes `Math.floor` -> `Math.round` in `calculateFee` without altering
 *      its TypeScript signature or declared behavior tags. Agent B assumes floor rounding
 *      implicitly (without an explicit tag or overlapping edge-case witness).
 *      Result: BOTH pass `tsc`, BOTH pass causal checks, and the silent bug enters the Frontier!
 *
 *  5C. Superposition Combinatorial Blowup (2^k) & Projection Latency Tax:
 *      Stacking k=4 concurrent superpositions across hub nodes yields 2^4 = 16 candidate
 *      variant combinations, and every Lens verification still pays disk projection + `tsc` tax.
 */
export async function runScenario5(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 5 [WEAKNESSES]: Honest Structural Failure Modes");
  console.log("======================================================================");

  // -------------------------------------------------------------------------
  // WEAKNESS 5A: Order-Sensitive Top-Level Glue Code
  // -------------------------------------------------------------------------
  console.log("\n--- 5A. Order-Sensitive Top-Level Glue Code & Lossy Projection ---");

  const glueNodes: SemanticNode[] = [
    {
      id: "stmt_a_register",
      module: "bootstrap",
      kind: "statement",
      name: "registerRoutes",
      exported: false,
      contract: { signature: "statement", behaviorTags: ["side_effect"] },
      // Notice: ID sorts BEFORE `stmt_z_init`! Without an explicit `ordered_after` edge,
      // the graph projector emits this BEFORE the registry is initialized!
      body: `@{const_state}.routes.push("/pay");`,
      edges: [{ to: "const_state", kind: "reads" }],
    },
    {
      id: "stmt_z_init",
      module: "bootstrap",
      kind: "statement",
      name: "initRegistry",
      exported: false,
      contract: { signature: "statement", behaviorTags: ["side_effect"] },
      body: `@{const_state}.routes = [];`,
      edges: [{ to: "const_state", kind: "reads" }],
    },
    {
      id: "const_state",
      module: "bootstrap",
      kind: "const",
      name: "APP_STATE",
      exported: true,
      contract: { signature: "const @{self}: { routes: string[] }", behaviorTags: [] },
      body: `export const @{self}: { routes: string[] } = { routes: undefined as unknown as string[] };`,
      edges: [],
    },
  ];

  const glueGraph = new SemanticGraph(glueNodes.map((n) => [n.id, n]));
  const glueProjected = projectGraph(glueGraph)[0]!;
  const glueCheck = await verifyLens(glueGraph, [
    {
      id: "w_boot",
      description: "APP_STATE.routes contains /pay after bootstrap",
      targetNodes: ["const_state"],
      code: `
        if (!Array.isArray(@{const_state}.routes) || @{const_state}.routes[0] !== "/pay") {
          throw new Error("Bootstrap failed: routes=" + JSON.stringify(@{const_state}.routes));
        }
      `,
    },
  ]);

  console.log("  Projected `bootstrap.ts` emitted statements in NodeID order (no file order!):");
  for (const line of glueProjected.code.trim().split("\n").slice(2)) {
    console.log(`    ${line}`);
  }
  const glueFailedAsExpected = !glueCheck.ok;
  console.log(
    `  Runtime outcome: ${glueFailedAsExpected ? "CRASHED as expected!" : "unexpectedly passed"} (${glueCheck.witnessResults[0]?.error})`,
  );
  console.log(
    "  Lesson: Top-level glue, decorators, macros & human formatting require synthetic ordering edges or a hybrid lossless file substrate.",
  );

  // -------------------------------------------------------------------------
  // WEAKNESS 5B: Unmodeled Behavioral Drift Sneaks Past Causal Graph
  // -------------------------------------------------------------------------
  console.log("\n--- 5B. Unmodeled Hidden Behavioral Causality (The Assumption Gap) ---");

  const { graph, witnesses } = createPaymentsSeed();
  const repo = new AgentForgeRepo(graph, witnesses);
  const base = repo.frontierId;

  // Agent A silently changes Math.floor -> Math.round in calculateFee (same signature, same tags!)
  const patchASilentRounding: CausalPatch = {
    id: "pA_round_fee",
    author: "agent-rounding",
    intent: "Switch calculateFee from Math.floor to Math.round (same signature/tags)",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "MutateBody",
        nodeId: "fn_calculateFee",
        newBody: `export function @{self}(amount: @{ty_cents}): @{ty_cents} {
  return Math.round(amount * 0.029) + 30;
}`,
        newEdges: [{ to: "ty_cents", kind: "uses_type" }],
      },
    ],
    witnesses: [
      {
        id: "w_fee_1000",
        description: "Fee on 1000 cents is 59 (floor(29) === round(29)!)",
        targetNodes: ["fn_calculateFee"],
        code: `
          if (@{fn_calculateFee}(1000) !== 59) throw new Error("Expected 59");
        `,
      },
    ],
  };

  // Agent B adds a reconciler implicitly assuming floor rounding on 100-cent micro-payments,
  // but only records contract assumption (no tag for floor-rounding) and tests 1000 cents.
  const patchBImplicitFloor: CausalPatch = {
    id: "pB_reconcile_floor",
    author: "agent-ledger",
    intent: "Add fee-reconciler implicitly assuming floor rounding",
    baseFrontier: base,
    parents: [],
    assumes: [graph.assumeContract("fn_calculateFee")], // Unchanged!
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_expectedMicroFeeDelta",
          module: "payments",
          kind: "function",
          name: "expectedMicroFeeDelta",
          exported: true,
          contract: {
            signature: "function @{self}(amount: @{ty_cents}): @{ty_cents}",
            behaviorTags: [],
          },
          body: `export function @{self}(amount: @{ty_cents}): @{ty_cents} {
  // Implicit unmodeled assumption: calculateFee uses Math.floor(amount * 0.029) + 30
  const floorExpected = Math.floor(amount * 0.029) + 30;
  return @{fn_calculateFee}(amount) - floorExpected;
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
        id: "w_reconcile_1000",
        description: "Reconcile delta is 0 on 1000 cents (misses 100-cent edge case)",
        targetNodes: ["fn_expectedMicroFeeDelta"],
        code: `
          if (@{fn_expectedMicroFeeDelta}(1000) !== 0) throw new Error("Delta mismatch");
        `,
      },
    ],
  };

  repo.submitBatch([patchASilentRounding, patchBImplicitFloor]);
  const silentReport = await repo.solveFrontier();

  // Now run an external end-to-end invariant check on 100 cents that exposes the slipped bug!
  const e2eProbe = await verifyLens(repo.getFrontierGraph(), [
    {
      id: "w_e2e_micro_rounding",
      description: "Micro-payment (100 cents) fee delta must be 0",
      targetNodes: ["fn_expectedMicroFeeDelta"],
      code: `
        const delta = @{fn_expectedMicroFeeDelta}(100);
        if (delta !== 0) {
          throw new Error(\`SILENT BUG IN FRONTIER: expected 0 delta on 100c, got +\${delta}c (floor=32 vs round=33)\`);
        }
      `,
    },
  ]);

  const bugSlippedIn =
    silentReport.advancedPatchIds.length === 2 && !e2eProbe.ok;
  console.log(
    `  Both patches advanced silently into ${silentReport.newFrontier}: ${silentReport.advancedPatchIds.join(", ")}`,
  );
  console.log(`  Causal conflicts flagged: ${silentReport.activeCausalConflicts.length}`);
  console.log(`  Post-hoc E2E probe caught the leak: ${e2eProbe.witnessResults[0]?.error}`);
  console.log(
    "  Lesson: Causal edges only catch assumptions that are modeled (types/tags/queries) or covered by shared witnesses.",
  );

  // -------------------------------------------------------------------------
  // WEAKNESS 5C: Superposition Combinatorial Blowup (2^k) & Projection Latency
  // -------------------------------------------------------------------------
  console.log("\n--- 5C. Superposition Combinatorial Blowup (2^k) & Projection Tax ---");

  const { graph: g3, witnesses: w3 } = createPaymentsSeed();
  const hubRepo = new AgentForgeRepo(g3, w3);
  const hubNodes = [
    "fn_calculateFee",
    "fn_chargeCard",
    "fn_processPayment",
    "fn_checkoutOrder",
  ];

  // Create 2 competing variants on each of the 4 interdependent pipeline nodes!
  for (const nodeId of hubNodes) {
    const orig = g3.getNode(nodeId)!;
    hubRepo.submit({
      id: `p_${nodeId}_v1`,
      author: "agent-v1",
      intent: `Variant 1 tweak on ${nodeId}`,
      baseFrontier: hubRepo.frontierId,
      parents: [],
      assumes: [],
      mutates: [
        {
          kind: "MutateBody",
          nodeId,
          newBody: `${orig.body}\n// variant 1`,
          newEdges: orig.edges,
        },
      ],
      witnesses: [],
    });
    hubRepo.submit({
      id: `p_${nodeId}_v2`,
      author: "agent-v2",
      intent: `Variant 2 tweak on ${nodeId}`,
      baseFrontier: hubRepo.frontierId,
      parents: [],
      assumes: [],
      mutates: [
        {
          kind: "MutateBody",
          nodeId,
          newBody: `${orig.body}\n// variant 2`,
          newEdges: orig.edges,
        },
      ],
      witnesses: [],
    });
  }

  const spReport = await hubRepo.solveFrontier();
  const k = spReport.activeSuperpositions.length;
  const candidateCombinations = spReport.activeSuperpositions.reduce(
    (acc, sp) => acc * sp.variants.length,
    1,
  );

  // Measure real projection + tsc tax over 4 Lenses to quantify compiler boundary cost
  const sampleRuns = 4;
  let totalProjMs = 0;
  let totalTscMs = 0;
  for (let i = 0; i < sampleRuns; i++) {
    const v = await verifyLens(g3, w3);
    totalProjMs += v.timingsMs.projection;
    totalTscMs += v.timingsMs.typecheck;
  }
  const avgProjMs = Math.round((totalProjMs / sampleRuns) * 100) / 100;
  const avgTscMs = Math.round((totalTscMs / sampleRuns) * 100) / 100;
  const projectedBruteForceMs = Math.round(candidateCombinations * (avgProjMs + avgTscMs));

  console.log(`  Active superpositions across pipeline: k = ${k} nodes (2 variants each)`);
  console.log(`  Candidate variant Lens combinations:   2^${k} = ${candidateCombinations} Lenses`);
  console.log(
    `  Measured per-Lens verification cost:   projection=${avgProjMs}ms, real tsc=${avgTscMs}ms`,
  );
  console.log(
    `  Naive search across all ${candidateCombinations} Lenses:    ~${projectedBruteForceMs}ms (explodes exponentially at k=10 -> 1,024 Lenses!)`,
  );
  console.log(
    "  Lesson: Superpositions must be eagerly resolved/bounded per node; legacy file-based compilers impose a fixed projection+tsc tax per Lens.",
  );

  const passed = glueFailedAsExpected && bugSlippedIn && k === 4 && candidateCombinations === 16;
  console.log(`\nResult: ${passed ? "PASS (all 3 weaknesses reproduced honestly!)" : "FAIL"}`);

  return {
    name: "Scenario 5: Honest Weakness Stress Tests (5A, 5B, 5C)",
    passed,
    summary:
      "Reproduced (5A) order-sensitive glue crash, (5B) unmodeled rounding drift slipping into Frontier, and (5C) 2^k=16 superposition explosion + tsc projection tax.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario5();
}
