import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch, SynthesisResolver } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 3 (STRENGTH): First-Class Superposition & Witness-Guided Synthesis Merge
 *
 * Three concurrent agents:
 *  - Agent A: Mutates `fn_processPayment` to add **idempotency deduplication** (+ witness `w_idempotent`).
 *  - Agent B: Mutates the EXACT SAME `fn_processPayment` node to add **fraud velocity guard** (+ witness `w_fraud`).
 *  - Agent C: Adds an unrelated helper in `audit`.
 *
 * What happens:
 *  1. Agent C advances into Frontier F1 immediately—ZERO queue stall!
 *  2. `fn_processPayment` enters a typed Superposition (`pA_idempotency ⊕ pB_fraud_guard`)—
 *     no broken files, no `<<<<<<<` markers, both variants + witnesses preserved cleanly.
 *  3. First, we test a NAIVE/BAD synthesis merge that drops Agent B's fraud check ->
 *     REJECTED by the Frontier Solver because `w_fraud` fails!
 *  4. Then, a proper Witness-Guided Synthesis Merge unifies both behaviors ->
 *     `tsc` + `w_baseline_checkout` + `w_idempotent` + `w_fraud` ALL PASS -> advances to F2!
 */
export async function runScenario3(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 3 [STRENGTH]: First-Class Superposition + Witness Synthesis");
  console.log("======================================================================");

  const { graph, witnesses } = createPaymentsSeed();
  const repo = new AgentForgeRepo(graph, witnesses);
  const base = repo.frontierId;

  const patchAIdempotency: CausalPatch = {
    id: "pA_idempotency",
    author: "agent-reliability",
    intent: "Add idempotency key cache to processPayment",
    baseFrontier: base,
    parents: [],
    assumes: [graph.assumeContract("fn_chargeCard")],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "const_idem_cache",
          module: "payments",
          kind: "const",
          name: "IDEMPOTENCY_CACHE",
          exported: false,
          contract: {
            signature: "const @{self}: Map<string, @{ty_payment_result}>",
            behaviorTags: [],
          },
          body: "const @{self} = new Map<string, @{ty_payment_result}>();",
          edges: [{ to: "ty_payment_result", kind: "uses_type" }],
        },
      },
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
  if (idempotencyKey && @{const_idem_cache}.has(idempotencyKey)) {
    return @{const_idem_cache}.get(idempotencyKey)!;
  }
  const result = @{fn_chargeCard}(userId, amount);
  if (idempotencyKey) @{const_idem_cache}.set(idempotencyKey, result);
  return result;
}`,
        newEdges: [
          { to: "ty_cents", kind: "uses_type" },
          { to: "ty_payment_result", kind: "uses_type" },
          { to: "const_idem_cache", kind: "reads" },
          { to: "fn_chargeCard", kind: "calls" },
        ],
      },
    ],
    witnesses: [
      {
        id: "w_idempotent",
        description: "Duplicate idempotencyKey returns identical cached PaymentResult",
        targetNodes: ["fn_processPayment"],
        code: `
          const r1 = @{fn_processPayment}("u1", 1000, "idem-key-1");
          const r2 = @{fn_processPayment}("u1", 9999, "idem-key-1");
          if (!r1.ok || r2.chargedCents !== r1.chargedCents || r2.ref !== r1.ref) {
            throw new Error("Idempotency failed: " + JSON.stringify({ r1, r2 }));
          }
        `,
      },
    ],
  };

  const patchBFraud: CausalPatch = {
    id: "pB_fraud_guard",
    author: "agent-fraud",
    intent: "Reject suspicious amounts >= $5,000 in processPayment",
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
  if (amount >= 500_000) {
    return { ok: false, chargedCents: 0, feeCents: 0, ref: "blocked", reason: "fraud_review_required" };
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
        id: "w_fraud",
        description: "Transactions >= $5,000 are blocked for fraud review",
        targetNodes: ["fn_processPayment"],
        code: `
          const res = @{fn_processPayment}("u2", 600_000);
          if (res.ok || res.reason !== "fraud_review_required") {
            throw new Error("Fraud guard failed: " + JSON.stringify(res));
          }
        `,
      },
    ],
  };

  const patchCUnrelated: CausalPatch = {
    id: "pC_audit_tag",
    author: "agent-audit",
    intent: "Add tagged audit formatter",
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_auditTag",
          module: "audit",
          kind: "function",
          name: "auditTag",
          exported: true,
          contract: { signature: "function @{self}(k: string): string", behaviorTags: ["pure"] },
          body: `export function @{self}(k: string): string { return \`#\${k}\`; }`,
          edges: [],
        },
      },
    ],
    witnesses: [],
  };

  repo.submitBatch([patchAIdempotency, patchBFraud, patchCUnrelated]);
  const round1 = await repo.solveFrontier();

  console.log(`Round 1 Frontier: ${round1.previousFrontier} -> ${round1.newFrontier}`);
  console.log(`  Unrelated work advanced immediately: ${round1.advancedPatchIds.join(", ")}`);
  console.log(`  Active Superpositions (${round1.activeSuperpositions.length}):`);
  for (const sp of round1.activeSuperpositions) {
    console.log(
      `    • Node ${sp.nodeId} = ${sp.variants.map((v) => `${v.patchId}(${v.author})`).join(" ⊕ ")}`,
    );
    console.log(
      `      Combined witnesses required for resolution: ${sp.variants
        .flatMap((v) => v.witnesses.map((w) => w.id))
        .join(" ∧ ")}`,
    );
  }

  // Step 2: Demonstrate witness enforcement by trying a lossy resolver (keeps A, drops B)
  const lossyResolver: SynthesisResolver = (sp) => ({
    contract: sp.variants[0]!.contract,
    body: sp.variants[0]!.body,
    edges: sp.variants[0]!.edges,
    rationale: "Naively picked Variant A only (drops fraud guard!)",
  });

  const badSynth = await repo.synthesizeSuperposition(
    "fn_processPayment",
    lossyResolver,
    { patchId: "p_synth_bad" },
  );
  const badRejected = badSynth.solveReport.advancedPatchIds.length === 0;
  console.log(
    `\nAttempt 1 (Lossy merge dropping Variant B): ${badRejected ? "REJECTED by witness gate!" : "UNEXPECTEDLY ACCEPTED"}`,
  );
  const failedWit = badSynth.solveReport.components
    .flatMap((c) => c.verification?.witnessResults ?? [])
    .filter((w) => !w.passed);
  for (const fw of failedWit) {
    console.log(`  ✗ Witness [${fw.witnessId}] failed: ${fw.error}`);
  }
  repo.withdraw(badSynth.resolutionPatchId);
  await repo.solveFrontier(); // restore clean superposition state

  // Step 3: Witness-guided synthesis combining BOTH idempotency AND fraud guard
  const unifiedResolver: SynthesisResolver = (sp) => ({
    contract: {
      signature: sp.base.contract.signature,
      behaviorTags: ["rejects_non_positive", "idempotent", "fraud_guarded"],
    },
    body: `export function @{self}(
  userId: string,
  amount: @{ty_cents},
  idempotencyKey?: string,
): @{ty_payment_result} {
  if (amount <= 0) {
    return { ok: false, chargedCents: 0, feeCents: 0, ref: "invalid", reason: "amount_must_be_positive" };
  }
  if (idempotencyKey && @{const_idem_cache}.has(idempotencyKey)) {
    return @{const_idem_cache}.get(idempotencyKey)!;
  }
  if (amount >= 500_000) {
    return { ok: false, chargedCents: 0, feeCents: 0, ref: "blocked", reason: "fraud_review_required" };
  }
  const result = @{fn_chargeCard}(userId, amount);
  if (idempotencyKey) @{const_idem_cache}.set(idempotencyKey, result);
  return result;
}`,
    edges: [
      { to: "ty_cents", kind: "uses_type" },
      { to: "ty_payment_result", kind: "uses_type" },
      { to: "const_idem_cache", kind: "reads" },
      { to: "fn_chargeCard", kind: "calls" },
    ],
    rationale: "Check idempotency cache before fraud guard & card charge so both invariants hold",
  });

  const goodSynth = await repo.synthesizeSuperposition(
    "fn_processPayment",
    unifiedResolver,
    { patchId: "p_synth_unified" },
  );

  console.log(
    `\nAttempt 2 (Witness-guided unified synthesis): ${goodSynth.solveReport.previousFrontier} -> ${goodSynth.solveReport.newFrontier}`,
  );
  console.log(`  Rationale: ${goodSynth.rationale}`);
  console.log(`  Advanced atomically: ${goodSynth.solveReport.advancedPatchIds.join(", ")}`);
  const passedWits = goodSynth.solveReport.components
    .flatMap((c) => c.verification?.witnessResults ?? [])
    .filter((w) => w.passed);
  console.log(
    `  Verified witnesses (${passedWits.length}): ${passedWits.map((w) => w.witnessId).join(", ")}`,
  );

  const passed =
    round1.advancedPatchIds.includes("pC_audit_tag") &&
    round1.activeSuperpositions.length === 1 &&
    badRejected &&
    goodSynth.solveReport.advancedPatchIds.includes("p_synth_unified") &&
    goodSynth.solveReport.activeSuperpositions.length === 0 &&
    goodSynth.solveReport.stillPendingPatchIds.length === 0;

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 3: Superposition + Witness-Guided Synthesis",
    passed,
    summary:
      "Isolated same-node collision as A ⊕ B while peer C advanced, rejected a lossy merge via witness gate, and landed unified synthesis passing both witnesses.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario3();
}
