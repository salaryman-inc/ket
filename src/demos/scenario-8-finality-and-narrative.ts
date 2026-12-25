import { FinalityController } from "../core/finality.ts";
import { NarrativeLedger } from "../core/narrative.ts";
import type { CausalPatch } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 8 [GAP #5 & #6 SOLVED]:
 * Two-Stage Finality + Loop-2 Fuzz Excision + Live Decoherence + Synthetic PR Narrative
 *
 * Replays the EXACT silent bug from Scenario 5B (`Math.floor` → `Math.round` on `calculateFee`)
 * alongside an unrelated healthy patch (`p8_good_audit`), proving how Loop 2 + Two-Stage
 * Finality closes the Assumption Gap without leaving in-flight agents on ghost realities:
 *
 *  1. Loop 1 collapses BOTH `p8_bad_rounding` and `p8_good_audit` into `F_tentative_1`
 *     (since both compile and pass their local `1000`-cent unit witnesses!).
 *  2. Two in-flight agents open Lenses:
 *       - Agent Safe opens on `F_settled_0` (the safe default!).
 *       - Agent BleedingEdge explicitly opts into `F_tentative_1`.
 *  3. Loop 2 runs a targeted fuzz burst across `[50, 100, 150, 250, 1000]` cents on `fn_calculateFee`:
 *       - Immediately catches `amount = 100` (`32 → 33`)!
 *       - Crystallizes permanent witness `w_repro_p8_bad_rounding_fn_calculateFee`!
 *       - Algebraically excises `p8_bad_rounding` out of `F_tentative` with ZERO revert conflicts,
 *         while promoting `p8_good_audit` cleanly into `F_settled_1`!
 *       - Fires a live `DecoherenceEvent` to Agent BleedingEdge (while Agent Safe stays untouched!).
 *  4. Finally, the Narrative Projector renders a clean, human-readable **Synthetic PR** for the goal!
 */
export async function runScenario8(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 8 [GAPS #5 & #6]: Two-Stage Finality + Fuzz Excision + Story");
  console.log("======================================================================");

  const { graph, witnesses } = createPaymentsSeed();
  const controller = new FinalityController(graph, witnesses);
  const ledger = new NarrativeLedger();
  const goalId = "GOAL-PAYMENTS-Q4";

  // Patch 1: The exact Scenario 5B silent rounding bug (passes Loop 1!)
  const pBadRounding: CausalPatch = {
    id: "p8_bad_rounding",
    author: "agent-rounding",
    intent: "Optimize calculateFee (accidentally switches Math.floor -> Math.round)",
    goalId,
    baseFrontier: controller.settledId,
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
        id: "w_fee_1000_only",
        description: "Fee on 1000c is 59 (misses 100c edge case)",
        targetNodes: ["fn_calculateFee"],
        code: `if (@{fn_calculateFee}(1000) !== 59) throw new Error("Expected 59");`,
      },
    ],
  };

  // Patch 2: Unrelated healthy patch in the same goal
  const pGoodAudit: CausalPatch = {
    id: "p8_good_audit",
    author: "agent-audit",
    intent: "Add structured JSON audit entry helper",
    goalId,
    baseFrontier: controller.settledId,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "AddNode",
        node: {
          id: "fn_formatJsonAudit",
          module: "audit",
          kind: "function",
          name: "formatJsonAudit",
          exported: true,
          contract: { signature: "function @{self}(action: string, ref: string): string", behaviorTags: ["pure"] },
          body: `export function @{self}(action: string, ref: string): string {
  return JSON.stringify({ action, ref });
}`,
          edges: [],
        },
      },
    ],
    witnesses: [
      {
        id: "w_json_audit",
        description: "formatJsonAudit serializes action and ref",
        targetNodes: ["fn_formatJsonAudit"],
        code: `
          const out = JSON.parse(@{fn_formatJsonAudit}("PAY", "r1"));
          if (out.action !== "PAY" || out.ref !== "r1") throw new Error("Bad JSON audit");
        `,
      },
    ],
  };

  // Step 1: Loop 1 collapses both into F_tentative
  const loop1 = await controller.collapseToTentative([pBadRounding, pGoodAudit]);
  for (const p of [pBadRounding, pGoodAudit]) {
    if (loop1.advancedPatchIds.includes(p.id)) {
      ledger.record({
        kind: "patch_collapsed",
        patch: p,
        frontierLabel: controller.tentativeId,
      });
    }
  }
  console.log(
    `Loop 1 (Fast Collapse): ${controller.settledId} unchanged; ${controller.tentativeId} now holds [${controller.getTentativePatchIds().join(", ")}]`,
  );

  // Step 2: Two agents open Lenses while Loop 2 runs asynchronously
  const safeLens = controller.openTrackedLens({
    id: "lens_safe_default",
    author: "agent-safe",
    mode: "settled",
  });
  const tentativeLens = controller.openTrackedLens({
    id: "lens_optin_tentative",
    author: "agent-bleeding-edge",
    mode: "tentative",
  });
  console.log(
    `Opened Lenses: [${safeLens.id}] on ${safeLens.baseLabel} (default safe) & [${tentativeLens.id}] on ${tentativeLens.baseLabel} (opt-in)`,
  );

  // Step 3: Loop 2 runs targeted fuzz burst on mutated pure node `fn_calculateFee`!
  const loop2 = await controller.runLoop2Probes([
    {
      id: "fuzz_calculateFee",
      description: "Targeted differential fuzz burst across edge-case Cents values",
      targetNodeId: "fn_calculateFee",
      inputs: [[50], [100], [150], [250], [1000]],
    },
  ]);

  for (const w of loop2.crystallizedWitnesses) {
    ledger.record({
      kind: "patch_excised",
      goalId,
      patchId: "p8_bad_rounding",
      reason: "Loop-2 fuzz burst caught +1c rounding drift on amount=100 (32 → 33)",
      counterexampleWitness: w,
    });
  }
  if (loop2.settledPatchIds.length > 0) {
    ledger.record({
      kind: "frontier_settled",
      goalId,
      settledId: controller.settledId,
      patchIds: loop2.settledPatchIds,
    });
  }

  console.log("\nLoop 2 (Async Behavioral Fuzz Probe) Results:");
  for (const note of loop2.notes) console.log(`  • ${note}`);
  console.log(`  Safe Lens (${safeLens.id}) decoherence alerts:      ${safeLens.decoherenceInbox.length} (immune!)`);
  console.log(
    `  Tentative Lens (${tentativeLens.id}) decoherence alerts: ${tentativeLens.decoherenceInbox.length}`,
  );
  for (const evt of tentativeLens.decoherenceInbox) {
    console.log(
      `    ⚡ DECOHERENCE [${evt.lensId}]: excised=${evt.excisedPatchId} → action=${evt.recommendedAction}`,
    );
    console.log(`       Crystallized witness: ${evt.counterexampleWitness.id}`);
  }

  // Step 4: Verify that re-submitting the SAME bad rounding patch is now BLOCKED in Loop 1!
  const retryReport = await controller.collapseToTentative([
    { ...pBadRounding, id: "p8_bad_rounding_retry", baseFrontier: controller.settledId },
  ]);
  const retryBlockedByCrystallizedWitness = retryReport.advancedPatchIds.length === 0;
  console.log(
    `\nRe-submitting same rounding bug now blocked mechanically by crystallized witness? ${retryBlockedByCrystallizedWitness}`,
  );

  // Step 5: Render Gap #6 Synthetic PR Narrative!
  console.log("\n--- Gap #6: Intent-Grouped Narrative View (Synthetic PR) ---");
  const renderedPR = ledger.renderSyntheticPR(goalId);
  console.log(renderedPR);

  const passed =
    loop2.excisedPatchIds.includes("p8_bad_rounding") &&
    loop2.settledPatchIds.includes("p8_good_audit") &&
    loop2.crystallizedWitnesses.length === 1 &&
    safeLens.decoherenceInbox.length === 0 &&
    tentativeLens.decoherenceInbox.length === 1 &&
    retryBlockedByCrystallizedWitness &&
    renderedPR.includes("Synthetic PR [Goal: GOAL-PAYMENTS-Q4]");

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 8: Two-Stage Finality + Fuzz Excision + Synthetic PR",
    passed,
    summary:
      "Caught Scenario 5B's silent rounding drift in Loop 2, excised it with 0 revert conflicts, fired live Decoherence to tentative Lens, blocked retries, and projected Synthetic PR.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario8();
}
