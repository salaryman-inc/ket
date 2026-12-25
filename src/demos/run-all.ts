import { runScenario1 } from "./scenario-1-commuting-swarm.ts";
import { runScenario2 } from "./scenario-2-causal-conflict.ts";
import { runScenario3 } from "./scenario-3-superposition-merge.ts";
import { runScenario4 } from "./scenario-4-multi-lens-atomic.ts";
import { runScenario5 } from "./scenario-5-weaknesses.ts";
import { runScenario6 } from "./scenario-6-transparent-binder.ts";
import { runScenario7 } from "./scenario-7-effects-and-polyglot.ts";
import { runScenario8 } from "./scenario-8-finality-and-narrative.ts";
import { runScenario9 } from "./scenario-9-real-repo-mcp.ts";
import { runScenario10 } from "./scenario-10-autofuzz-and-lean-fuzz.ts";
import { runScenario11 } from "./scenario-11-cross-language-migration.ts";
import { runScenario12 } from "./scenario-12-subgraphs-and-http-daemon.ts";

console.log("╔════════════════════════════════════════════════════════════════════╗");
console.log("║   AgentForge / ket PoC — Patch-Algebra Semantic Graph VCS          ║");
console.log("║   12 Scenarios: Core • Lean 24x • MCP/HTTP • Subgraphs • Migrate   ║");
console.log("╚════════════════════════════════════════════════════════════════════╝");

const results = [
  await runScenario1(),
  await runScenario2(),
  await runScenario3(),
  await runScenario4(),
  await runScenario5(),
  await runScenario6(),
  await runScenario7(),
  await runScenario8(),
  await runScenario9(),
  await runScenario10(),
  await runScenario11(),
  await runScenario12(),
];

console.log("\n======================================================================");
console.log("EXPERIMENT SCORECARD (12/12 SCENARIOS)");
console.log("======================================================================");
for (const r of results) {
  const badge = r.passed ? "[OK]" : "[FAIL]";
  console.log(`${badge} ${r.name}`);
  console.log(`     ${r.summary}`);
}

const allPassed = results.every((r) => r.passed);
console.log(`\nOverall: ${allPassed ? "ALL 12 SCENARIOS VERIFIED" : "SOME SCENARIOS FAILED"}`);
if (!allPassed) process.exit(1);
