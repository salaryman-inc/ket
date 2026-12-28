import assert from "node:assert/strict";
import { test } from "node:test";
import { configure, tool } from "./model.mjs";

test("mock is explicit and cannot be mixed with a provider", () => {
  assert.equal(configure(["--mock"]), null);
  assert.throws(() => configure([]));
  assert.throws(() => configure(["--mock", "--provider", "openai", "--model", "test"]));
});

for (const provider of ["openai", "gemini", "anthropic"]) {
  test(provider + " sends only offered tools and rejects invented calls", async () => {
    const env = { [provider.toUpperCase() + "_API_KEY"]: "fixture" };
    const args = { query: "computeTax" };
    let name = "ket_search";
    const model = configure(["--provider", provider, "--model", "test"], async (url, request) => {
      const { tools, messages } = JSON.parse(request.body);
      assert.equal(messages.length, 1);
      assert.equal(tools.length, 1);
      assert(!request.body.includes("fixture"));
      if (provider === "anthropic") {
        assert.equal(request.headers["x-api-key"], "fixture");
        assert.equal(tools[0].name, "ket_search");
        return Response.json({
          content: [{ type: "tool_use", name, input: args }], usage: { input_tokens: 10, output_tokens: 5 },
        });
      }
      assert.equal(request.headers.Authorization, "Bearer fixture");
      assert.equal(tools[0].function.name, "ket_search");
      const call = { function: { name, arguments: JSON.stringify(args) } };
      return Response.json({ choices: [{ message: { tool_calls: [call] } }], usage: { total_tokens: 15 } });
    }, env);
    const turn = () => model("find tax", [], [tool("ket_search", "search", { query: "symbol" })]);
    assert.deepEqual(await turn(), { name, args });
    name = "ket_integrate";
    await assert.rejects(turn, /Unexpected tool/);
  });
}
