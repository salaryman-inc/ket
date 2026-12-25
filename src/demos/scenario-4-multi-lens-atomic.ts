import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 4 (STRENGTH): Multi-Lens Atomic Co-Evolution
 *
 * Agent A wants to make a BREAKING contract change to `fn_chargeCard`:
 * adding a mandatory `currency: "USD" | "EUR"` parameter.
 *  1. Agent A submits `pA_breaking_sig`. The Frontier Solver rejects it from entering
 *     the Blessed Frontier because real `tsc` catches `fn_processPayment` breaking!
 *     The Blessed Frontier remains 100% green and untouched.
 *  2. Agent B opens an explicit speculative **Lens** (`openLens(["pA_breaking_sig"])`),
 *     sees the new `fn_chargeCard` contract directly in-graph without touching branches,
 *     and submits `pB_update_caller` with `parents: ["pA_breaking_sig"]`.
 *  3. The Frontier Solver partitions `{pA_breaking_sig, pB_update_caller}` into ONE
 *     connected component, verifies the combined Lens via real `tsc` + witnesses, and
 *     advances BOTH into Frontier F1 atomically!
 */
export async function runScenario4(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 4 [STRENGTH]: Multi-Lens Speculation & Atomic Co-Evolution");
  console.log("======================================================================");

  const { graph, witnesses } = createPaymentsSeed();
  const repo = new AgentForgeRepo(graph, witnesses);
  const base = repo.frontierId;

  // Step 1: Agent A proposes a breaking signature change on chargeCard
  const patchABreaking: CausalPatch = {
    id: "pA_breaking_sig",
    author: "agent-payments-core",
    intent: 'Require explicit currency ("USD" | "EUR") on chargeCard',
    baseFrontier: base,
    parents: [],
    assumes: [],
    mutates: [
      {
        kind: "ChangeContract",
        nodeId: "fn_chargeCard",
        newContract: {
          signature:
            'function @{self}(userId: string, amount: @{ty_cents}, currency: "USD" | "EUR"): @{ty_payment_result}',
          behaviorTags: ["includes_fee", "multi_currency"],
        },
        newBody: `export function @{self}(
  userId: string,
  amount: @{ty_cents},
  currency: "USD" | "EUR",
): @{ty_payment_result} {
  const fee = @{fn_calculateFee}(amount);
  return {
    ok: true,
    chargedCents: amount + fee,
    feeCents: fee,
    ref: \`chg_\${currency}_\${userId}_\${amount}\`,
  };
}`,
        newEdges: [
          { to: "ty_cents", kind: "uses_type" },
          { to: "ty_payment_result", kind: "uses_type" },
          { to: "fn_calculateFee", kind: "calls" },
        ],
      },
    ],
    witnesses: [
      {
        id: "w_charge_currency",
        description: "chargeCard includes currency code in ref",
        targetNodes: ["fn_chargeCard"],
        code: `
          const res = @{fn_chargeCard}("u1", 1000, "EUR");
          if (!res.ref.startsWith("chg_EUR_")) {
            throw new Error("Missing EUR prefix in ref: " + res.ref);
          }
        `,
      },
    ],
  };

  repo.submit(patchABreaking);
  const round1 = await repo.solveFrontier();
  const frontierCheck1 = await repo.verifyCurrentFrontier();

  console.log(`Round 1 (Agent A submits breaking change alone):`);
  console.log(`  Frontier unchanged: ${round1.previousFrontier} -> ${round1.newFrontier}`);
  console.log(`  Blessed Frontier still green? ${frontierCheck1.ok}`);
  const tsErrors = round1.components.flatMap((c) => c.verification?.typeErrors ?? []);
  console.log(`  Real tsc blocked solo landing (${tsErrors.length} error):`);
  for (const err of tsErrors) console.log(`    ✗ ${err}`);

  // Step 2: Agent B opens a speculative Lens onto Agent A's unmerged patch!
  const lens = repo.openLens(["pA_breaking_sig"]);
  const speculatedChargeCard = lens.graph.getNode("fn_chargeCard")!;
  console.log(
    `\nAgent B opens Lens [Frontier + pA_breaking_sig] -> sees proposed contract:`,
  );
  console.log(`  ${speculatedChargeCard.contract.signature}`);

  const patchBCaller: CausalPatch = {
    id: "pB_update_caller",
    author: "agent-checkout",
    intent: 'Update processPayment to pass default "USD" currency to chargeCard',
    baseFrontier: base,
    parents: ["pA_breaking_sig"],
    assumes: [lens.graph.assumeContract("fn_chargeCard")],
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
  void idempotencyKey;
  return @{fn_chargeCard}(userId, amount, "USD");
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
        id: "w_process_usd",
        description: "processPayment charges in USD through updated chargeCard",
        targetNodes: ["fn_processPayment"],
        code: `
          const res = @{fn_processPayment}("u1", 1000);
          if (!res.ok || !res.ref.startsWith("chg_USD_")) {
            throw new Error("Expected USD charge ref, got " + JSON.stringify(res));
          }
        `,
      },
    ],
  };

  repo.submit(patchBCaller);
  const round2 = await repo.solveFrontier();

  console.log(
    `\nRound 2 (Agent B submits caller patch stacked on Lens): ${round2.previousFrontier} -> ${round2.newFrontier}`,
  );
  console.log(`  Landed atomically as one component: ${round2.advancedPatchIds.join(" + ")}`);
  console.log(`  Remaining pending: ${round2.stillPendingPatchIds.length}`);

  const passed =
    round1.advancedPatchIds.length === 0 &&
    frontierCheck1.ok &&
    tsErrors.length > 0 &&
    round2.advancedPatchIds.includes("pA_breaking_sig") &&
    round2.advancedPatchIds.includes("pB_update_caller") &&
    round2.stillPendingPatchIds.length === 0;

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 4: Multi-Lens Atomic Co-Evolution",
    passed,
    summary:
      "Held breaking signature patch safely out of Frontier via real tsc, let Agent B develop against it via a Lens, and landed both atomically.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario4();
}
