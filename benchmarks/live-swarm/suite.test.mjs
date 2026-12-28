import assert from "node:assert/strict";
import test from "node:test";
import { options } from "./run.mjs";
import { accept } from "./acceptance.mjs";
import { fixture, render, expression } from "./workloads.mjs";
import { provider, edit, meter } from "./model.mjs";
import { distribution } from "./report.mjs";
import { workspace } from "./host.mjs";

test("live mode is explicit and requires prices, mock cannot send", () => {
  assert.throws(() => options([]));
  assert.throws(() => options(["--mock", "--model", "x"]));
  assert.throws(() => options(["--mock", "--agents", "1"]));
  const config = options(["--dry-run", "--agents", "5,10,20", "--runs", "2"]);
  assert.deepEqual(config.agents, [5, 10, 20]);
  assert.equal(config.runs, 2);
  assert.equal(provider(config, assert.fail), null);
});

test("credentials stay at the provider boundary and usage is billed by phase", async () => {
  const config = options(["--provider", "openai", "--model", "fixture", "--input", "2", "--output", "8"]);
  const job = fixture("control", 3).jobs[0];
  const model = provider(
    config,
    async (_, request) => {
      assert.equal(request.headers.Authorization, "Bearer test-only");
      assert(!/test-only|acceptance|repair|expected/.test(request.body));
      return Response.json({
        usage: { prompt_tokens: 20, completion_tokens: 5, total_tokens: 25 },
        choices: [
          { message: { tool_calls: [{ function: { name: "implement", arguments: '{"feature0":"x + 1"}' } }] } },
        ],
      });
    },
    { OPENAI_API_KEY: "test-only" },
  );
  const usage = meter();
  assert.deepEqual(await edit(model, usage, job, {}), { feature0: "x + 1" });
  assert.deepEqual(usage, { tokens: 25, usd: 0.00008 });
  const saved = process.env;
  process.env = { ...saved, OPENAI_API_KEY: "test-only" };
  try {
    await workspace({}, async ({ command, repo }) => {
      assert.equal(process.env.OPENAI_API_KEY, undefined);
      assert.equal(await command(repo, process.execPath, "-p", "process.env.OPENAI_API_KEY"), "undefined\n");
    });
  } finally {
    process.env = saved;
  }
});

test("only a bounded arithmetic AST is accepted", () => {
  for (const value of [
    'import("fs")',
    "x;process.exit()",
    "x.constructor",
    "x++",
    "core() => 1",
    "x//comment",
    "x".repeat(200),
  ])
    assert.throws(() => expression(value));
  assert.equal(expression("core(x,2)+1"), "core ( x , 2 ) + 1");
});

test("hidden checks reject a compiling but incorrect implementation", () => {
  const task = fixture("collision", 3);
  const files = {
    "src/math.ts": Object.values(render(task.kind, { core: "x + 3", feature2: "x + 3" })).join("\n"),
  };
  assert.equal(accept(task, files, "."), false);
  files["src/math.ts"] = files["src/math.ts"].replace("x + 3", "x * 2 + 3");
  assert.equal(accept(task, files, "."), true);
});

test("interpolated percentiles omit unavailable observations", () => {
  assert.deepEqual(distribution([null, 10, 0]), { samples: 2, p50: 5, p90: 9, p95: 9.5 });
  assert.equal(distribution([null]).p50, null);
});
