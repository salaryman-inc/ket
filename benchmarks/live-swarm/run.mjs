import assert from "node:assert/strict";
import { parseArgs } from "node:util";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { arms, trial } from "./arms.mjs";
import { fixture, workloads } from "./workloads.mjs";
import { gates } from "./gates.mjs";
import { provider } from "./model.mjs";
import { report, save } from "./report.mjs";

export function options(args) {
  const string = { type: "string" },
    boolean = { type: "boolean" };
  const { values: v } = parseArgs({
    args,
    options: {
      mock: boolean,
      "dry-run": boolean,
      provider: string,
      model: string,
      runs: string,
      agents: string,
      out: string,
      input: string,
      output: string,
    },
  });
  const mock = Boolean(v.mock || v["dry-run"]);
  const agents = (v.agents ?? (mock ? "3" : "5,10,20")).split(",").map(Number);
  const runs = Number(v.runs ?? 1);
  assert(
    agents.every((n) => Number.isSafeInteger(n) && n >= 3) && new Set(agents).size === agents.length,
    "Choose distinct agent counts >= 3 for the move, fix and caller workload",
  );
  assert(Number.isSafeInteger(runs) && runs > 0, "Expected positive --runs");
  const rates = [v.input, v.output];
  if (mock)
    assert(!v.provider && !v.model && rates.every((r) => r == null), "Mock mode does not take live options");
  else
    assert(
      v.provider && v.model && rates.every((r) => r?.trim() && Number.isFinite(Number(r)) && Number(r) >= 0),
      "Specify --mock or --provider openai|anthropic|gemini --model MODEL --input USD_PER_M --output USD_PER_M",
    );
  return {
    mock,
    agents,
    runs,
    provider: v.provider ?? "mock",
    model: v.model ?? "script",
    input: Number(v.input ?? 0),
    output: Number(v.output ?? 0),
    out: v.out ?? "target/live-swarm",
  };
}

async function main(config) {
  const model = provider(config);
  const trials = [],
    proposals = [];
  for (let run = 1; run <= config.runs; run++)
    for (const n of config.agents) {
      for (const workload of workloads) {
        const task = fixture(workload, n);
        for (let i = 0; i < arms.length; i++) {
          const arm = arms[(i + run - 1) % arms.length];
          const row = await trial(arm, task, model);
          trials.push({ run, ...row });
          console.log(run, n, workload, arm, row.pass ? "green" : "failed", Math.round(row.wallMs), "ms");
        }
      }
      proposals.push({ run, ...(await gates(n, model)) });
      save(config.out, report(config, trials, proposals));
    }
  console.log("Wrote bench-live.json and bench-live.md in", resolve(config.out));
  if (config.mock) {
    assert(
      trials.every((row) => row.pass),
      "Mock acceptance failure",
    );
    for (const { rows } of proposals) assert(rows.every((r) => r.integrated || r.failureFeedbackMs !== null));
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  await main(options(process.argv.slice(2)));
