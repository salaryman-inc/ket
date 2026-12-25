import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { BilingualMigrationTracker } from "../core/migration.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

/**
 * SCENARIO 11 [CROSS-LANGUAGE MIGRATION]:
 * Bilingual `TS ⊕ Python 3.14` Nodes + Cross-Language Differential Auto-Fuzzing
 * + Moving-Target Stale Detection + Bottom-Up Cutover + Lean 4 Oracle Conformance!
 */
export async function runScenario11(): Promise<{
  name: string;
  passed: boolean;
  summary: string;
}> {
  console.log("\n======================================================================");
  console.log("SCENARIO 11 [MIGRATION]: Live TypeScript → Python 3.14 Bilingual Graph");
  console.log("======================================================================");

  const { graph } = createPaymentsSeed();
  const tracker = new BilingualMigrationTracker(
    graph,
    ["fn_processPayment", "fn_chargeCard", "fn_calculateFee"],
    "py",
  );

  // 1. Automatic bottom-up topological migration schedule
  const schedule = tracker.getBottomUpSchedule();
  console.log(`1. Automatic bottom-up migration schedule: ${schedule.join(" → ")}`);

  // 2. Attach a BUGGY Python twin for `fn_calculateFee` (uses `round()` instead of `math.floor()`!)
  tracker.attachTargetTwin(
    "fn_calculateFee",
    `def calculateFee(amount):\n    return round(amount * 0.029) + 30\n`,
    "calculateFee",
  );

  const check1 = await tracker.verifyCrossLanguageEquivalence("fn_calculateFee");
  console.log(
    `2. Attempt 1 (Buggy Python twin using round()): equivalent=${check1.equivalent} across ${check1.inputsTested} auto-fuzzed inputs`,
  );
  if (check1.mismatches[0]) {
    console.log(`   ✗ Caught real TS vs Python drift: ${check1.mismatches[0].reason}`);
  }
  if (check1.crystallizedWitness) {
    console.log(
      `   ★ Crystallized language-agnostic JSON DataWitness: ${check1.crystallizedWitness.id} (${JSON.stringify(check1.crystallizedWitness.inputs)} → ${JSON.stringify(check1.crystallizedWitness.expectedOutput)})`,
    );
  }

  // 3. Fix the Python twin using math.floor -> proves 100% cross-language equivalence!
  tracker.attachTargetTwin(
    "fn_calculateFee",
    `import math\ndef calculateFee(amount):\n    return math.floor(amount * 0.029) + 30\n`,
    "calculateFee",
  );
  const check2 = await tracker.verifyCrossLanguageEquivalence("fn_calculateFee");
  console.log(
    `3. Attempt 2 (Fixed Python twin using math.floor): equivalent=${check2.equivalent} (${check2.inputsTested} inputs + JSON DataWitness), status=${check2.newStatus.kind}`,
  );

  // 4. Moving-Target Test: Another agent ships a live TS feature (+30 -> +35 base fee)!
  const updatedGraph = graph.clone();
  updatedGraph.getNode("fn_calculateFee")!.body =
    `export function @{self}(amount: @{ty_cents}): @{ty_cents} {\n  return Math.floor(amount * 0.029) + 35;\n}`;
  const syncRes = tracker.syncSourceGraph(updatedGraph);
  const staleCutover = tracker.cutover("fn_calculateFee");
  console.log(
    `4. Moving-Target TS edit (+30 → +35): invalidated=[${syncRes.invalidatedNodeIds.join(", ")}] → status=${tracker.getState("fn_calculateFee")?.status.kind}`,
  );
  console.log(
    `   Premature cutover on stale Python twin blocked? ${!staleCutover.ok} (${staleCutover.reason})`,
  );

  // 5. Port the 1-line (+35) change to Python -> re-verify equivalence!
  tracker.attachTargetTwin(
    "fn_calculateFee",
    `import math\ndef calculateFee(amount):\n    return math.floor(amount * 0.029) + 35\n`,
    "calculateFee",
  );
  const check3 = await tracker.verifyCrossLanguageEquivalence("fn_calculateFee");

  // Also attach & verify Python twin for `fn_chargeCard`, then test bottom-up cutover order!
  tracker.attachTargetTwin(
    "fn_chargeCard",
    `import math
def chargeCard(user_id, amount):
    fee = math.floor(amount * 0.029) + 35
    return {"ok": True, "chargedCents": amount + fee, "feeCents": fee, "ref": f"chg_{user_id}_{amount}"}
`,
    "chargeCard",
  );
  const checkCharge = await tracker.verifyCrossLanguageEquivalence("fn_chargeCard", {
    extraInputs: [["u1", 1000], ["u2", 100]],
  });

  // Trying to cut over `fn_chargeCard` BEFORE its leaf dependency `fn_calculateFee` MUST be blocked!
  const earlyChargeCutover = tracker.cutover("fn_chargeCard");
  const feeCutover = tracker.cutover("fn_calculateFee");
  const chargeCutover = tracker.cutover("fn_chargeCard");

  console.log(
    `5. After porting +35 to Python: feeEquivalent=${check3.equivalent}, chargeCardEquivalent=${checkCharge.equivalent}`,
  );
  console.log(
    `   Bottom-up guard blocked cutting over chargeCard before calculateFee? ${!earlyChargeCutover.ok}`,
  );
  console.log(
    `   Leaf-to-root cutover succeeded: calculateFee=${feeCutover.ok} (${feeCutover.status.kind}), chargeCard=${chargeCutover.ok} (${chargeCutover.status.kind})`,
  );

  // 6. Cross-check migration state transitions directly against compiled Lean 4 spec-oracle!
  const oraclePath = resolve("spec/.lake/build/bin/spec-oracle.exe");
  const leanStale = execFileSync(
    oraclePath,
    ["batch-oracle"],
    {
      input: [
        "migration|verify|draft|h1|false|",
        "migration|verify|draft|h1|true|",
        "migration|mutate|equivalent|h1|h2|",
        "migration|cutover|stale|h2|true|",
        "migration|cutover|equivalent|h2|false|",
        "migration|cutover|equivalent|h2|true|",
      ].join("\n") + "\n",
      encoding: "utf8",
    },
  )
    .trim()
    .split(/\r?\n/);

  const oracleMatches =
    leanStale[0] === "draft" &&
    leanStale[1] === "equivalent:h1" &&
    leanStale[2] === "stale:h1->h2" &&
    leanStale[3] === "stale:old->h2" &&
    leanStale[4] === "equivalent:h2" &&
    leanStale[5] === "cutover";

  console.log(`6. Lean 4 Migration Oracle conformance (6/6 transitions): ${oracleMatches}`);

  const passed =
    schedule[0] === "fn_calculateFee" &&
    schedule[1] === "fn_chargeCard" &&
    schedule[2] === "fn_processPayment" &&
    !check1.equivalent &&
    Boolean(check1.crystallizedWitness) &&
    check2.equivalent &&
    syncRes.invalidatedNodeIds.includes("fn_calculateFee") &&
    !staleCutover.ok &&
    check3.equivalent &&
    checkCharge.equivalent &&
    !earlyChargeCutover.ok &&
    feeCutover.ok &&
    chargeCutover.ok &&
    oracleMatches;

  console.log(`\nResult: ${passed ? "PASS" : "FAIL"}`);
  return {
    name: "Scenario 11: Live TS → Python 3.14 Bilingual Migration",
    passed,
    summary:
      "Ran real TS vs Python 3.14 differential fuzzing, crystallized JSON DataWitness, caught moving-target stale edit, enforced bottom-up cutover & Lean 4 oracle.",
  };
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  await runScenario11();
}
