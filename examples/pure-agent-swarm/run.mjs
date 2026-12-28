import assert from "node:assert/strict";
import { configure } from "./model.mjs";
import { propose } from "./proposals.mjs";
import { prepare } from "./workers.mjs";
import { withWorkspace, checked } from "./workspace.mjs";

const model = configure(process.argv.slice(2));
const goalId = "eu-vat";
const tags = { goalId, metadata: { ticket: "VAT-20" } };

await withWorkspace(async workspace => {
  const { planner, contract, checkout, receipts, rate, rounding, submitter } = workspace.clients;
  checked(await planner.call("ket_explore"));
  checked(await planner.call("ket_search", { query: "computeTax" }));

  const denied = await rate.call("ket_land", {
    symbol: "signReceipt", edits: [{ old: "16", new: "12" }], ...tags,
  });
  assert.equal(denied.status, "security_rejected");
  assert.equal(denied.decision.reason, "module_out_of_scope");
  console.log("pricing → ledger rejected", denied.decision.reason);

  const plan = (agent, symbol, intent, old, replacement, extra) =>
    prepare(agent, model, { symbol, intent, edit: { old, new: replacement }, tags, ...extra });
  const contractEdit = await plan(contract, "OrderReceipt", 'Add optional taxRegion of literal type "EU"',
    "signature: string;", 'signature: string;\n  taxRegion?: "EU";');
  assert.equal(contractEdit.base, "F0");
  const first = await contractEdit.commit();

  const workers = await Promise.all([
    plan(checkout, "placeOrder", 'Set taxRegion to "EU" in the returned receipt',
      "    signature,", '    signature,\n    taxRegion: "EU",'),
    plan(receipts, "signReceipt", "Prefix the hashed template string with EU:",
      ".update(`", ".update(`EU:"),
    plan(rate, "computeTax", "Only replace the tax rate with 0.20; leave Math.floor intact",
      "0.0825", "0.20", { witnesses: [{
        id: "vat-rate", description: "20% on whole euros", targetNodes: ["fn_src__pricing_computeTax"],
        code: "if (computeTax(100) !== 20) throw Error('VAT rate');",
      }] }),
    plan(rounding, "computeTax", "Only change Math.floor to Math.round", "Math.floor", "Math.round"),
  ]);
  assert(workers.every(worker => worker.base === first.frontier));
  const [orders, ledger, pricing, cents] = workers;
  const clean = await Promise.all([orders.commit(), ledger.commit()]);
  assert.deepEqual(clean.map(r => r.frontier).sort(), ["F2", "F3"]);
  await pricing.commit();
  const conflict = await cents.commit();
  assert.equal(conflict.status, "superposition");
  assert.equal(conflict.canSelfResolve, true);
  const [{ nodeId, variants, resolutionOwner }] = conflict.activeSuperpositions;
  assert.equal(resolutionOwner, "rounding");
  assert.deepEqual(variants.map(v => v.author), ["rate", "rounding"]);
  assert.equal(variants[0].witnessesPassed, 1);
  console.log(variants.map(v => v.code).join(" ⊕ "));
  const resolved = checked(await rounding.call("ket_resolve", {
    nodeId, baseVariant: 1, edits: [{ old: "Math.floor", new: "Math.round" }],
    rationale: "Combine 20% VAT with nearest-cent rounding", ...tags,
  }));
  assert.equal(resolved.remainingSuperpositions, 0);
  console.log("resolved by", resolutionOwner, resolved.frontier);

  await workspace.clients.reviewer.request("resources/subscribe", { uri: "ket://tracks" });
  async function goal() {
    const result = await planner.request("resources/read", { uri: "ket://goals" });
    return JSON.parse(result.contents[0].text).find(g => g.goalId === goalId);
  }
  async function complete() {
    assert.equal((await goal()).status, "open");
    checked(await submitter.call("ket_goal_complete", { goalId }));
    const completed = await goal();
    assert.equal(completed.status, "complete");
    console.log(goalId, completed.status, completed.patchIds.length, "members");
  }
  await complete();
  const feedback = await propose(workspace, goalId, "staging", "failure");
  const fix = await plan(rate, "computeSubtotal", 'Throw Error("Negative quantity") for item.quantity < 0',
    "total += ", 'if (item.quantity < 0) throw Error("Negative quantity");\n    total += ',
    { feedback: { check: feedback.check, guidance: feedback.retryGuidance } });
  await fix.commit();
  await complete();
  await propose(workspace, goalId, "staging", "review-first", 2);
  await propose(workspace, goalId, "qa", "verification-first", 1, model);
  await propose(workspace, goalId, "preview", "automatic");
  const final = await goal();
  assert.deepEqual(final.integrationHistory.map(i => i.destination), ["staging", "qa", "preview"]);
  for (const track of ["dev", "staging", "qa", "preview"]) assert(final.tracks[track].included);
  assert.deepEqual(final.openSuperpositions, []);
  assert.equal(final.tentativeCount, 0);
});
